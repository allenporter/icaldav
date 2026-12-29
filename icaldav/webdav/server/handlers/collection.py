"""Server collection handlers for MKCOL, PROPPATCH, DELETE, COPY, and MOVE.

RFC References:
    - RFC 4918 §9.2, §9.3, §9.6.1, §9.8.3, §9.9.2.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import NoReturn

from aiohttp import web

from icaldav.webdav.engine.paths import collection_href, segments_path
from icaldav.webdav.engine.principals import principal_collection_exists
from icaldav.webdav.protocol import (
    DAV,
    DavPrivilege,
    Depth,
    HttpHeader,
    HttpMethod,
    MediaType,
)
from icaldav.webdav.server.access import (
    check_bind_on_parent,
    check_privileges,
    reject_unexpected_body,
)
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.copymove_ops import cleanup_collection_sidecars
from icaldav.webdav.server.handlers.copymove import handle_collection_copymove
from icaldav.webdav.server.handlers.options import (
    build_collection_allow_header,
    build_resource_allow_header,
    build_root_or_principal_allow_header,
)
from icaldav.webdav.server.handlers.proppatch import handle_proppatch_target
from icaldav.webdav.server.http import (
    DavHttpError,
    evaluate_collection_preconditions,
    get_request_segments,
    get_request_target,
    parse_depth_header,
    xml_response,
)
from icaldav.webdav.server.locks import (
    enforce_locks_for_paths,
    evaluate_if_header,
)
from icaldav.webdav.server.prefer import minimal_applied_headers
from icaldav.webdav.server.streams import has_request_body, read_xml_request_body
from icaldav.webdav.store.types import (
    CollectionPath,
    PropertyTag,
    ResourcePath,
    parent_collection,
)
from icaldav.webdav.xml.proppatch import build_mkcol_response_xml, parse_mkcol_request

_DEPTH_INFINITY_ONLY: frozenset[Depth] = frozenset({Depth.INFINITY})
_BIND_PRIV = PropertyTag(DAV, DavPrivilege.BIND)
_UNBIND_PRIV = PropertyTag(DAV, DavPrivilege.UNBIND)


def _is_xml_content_type(request: web.Request) -> bool:
    headers = request.headers.getall(HttpHeader.CONTENT_TYPE, [])
    if len(headers) != 1:
        return False
    media = headers[0].split(";", 1)[0].strip().lower()
    return media in (MediaType.XML, "text/xml") or (
        "/" in media and media.endswith("+xml")
    )


async def reject_reserved_collection_create(
    request: web.Request,
    ctx: WebDavContext,
    segments: Sequence[str],
    *,
    mapped_error: Callable[[str, str], DavHttpError],
    forbidden_error: Callable[[], DavHttpError],
    missing_parent_error: Callable[[], DavHttpError] | None = None,
) -> NoReturn:
    """Reject `MKCOL`/`MKCALENDAR` on `/` or `/principals/*` after ACL and `If` checks."""
    await check_privileges(request, ctx, [("/", _BIND_PRIV)])
    allow = build_root_or_principal_allow_header(ctx)
    if not segments:
        await evaluate_if_header(request, ctx, "/", authorized_paths=("/",))
        raise mapped_error(allow, "Method Not Allowed: Collection already exists")
    p_path = segments_path(segments, trailing_slash=True)
    await evaluate_if_header(request, ctx, p_path, authorized_paths=(p_path, "/"))
    if len(segments) == 1:
        raise mapped_error(allow, "Method Not Allowed: Collection already exists")
    if await principal_collection_exists(ctx.principal_store, p_path):
        raise mapped_error(
            allow, "Method Not Allowed: Principal or collection already exists"
        )
    if missing_parent_error is not None and len(segments) >= 3:
        parent_path = segments_path(segments[:-1], trailing_slash=True)
        if not await principal_collection_exists(ctx.principal_store, parent_path):
            raise missing_parent_error()
    raise forbidden_error()


class CollectionHandler:
    """Handler for WebDAV collection operations."""

    def __init__(self, ctx: WebDavContext) -> None:
        self.ctx = ctx

    async def _check_mkcol_state(
        self,
        request: web.Request,
        coll: CollectionPath,
        parent: CollectionPath,
    ) -> None:
        parent_meta = await check_bind_on_parent(request, self.ctx, parent)
        auth = (
            (collection_href(coll), collection_href(parent))
            if parent_meta is not None
            else (collection_href(coll), "/")
        )
        parsed_if = await evaluate_if_header(
            request, self.ctx, collection_href(coll), authorized_paths=auth
        )
        coll_meta = await self.ctx.store.get_collection_meta(coll)
        if (
            coll_meta is not None
            or await self.ctx.store.get_resource_meta(ResourcePath(path=coll.canonical))
            is not None
        ):
            allow_header = (
                build_collection_allow_header(self.ctx)
                if coll_meta is not None
                else build_resource_allow_header(self.ctx)
            )
            raise DavHttpError(
                405,
                "Method Not Allowed: Target already exists",
                headers={HttpHeader.ALLOW: allow_header},
            )
        await self.ctx.policy.check_mkcol(
            request, coll, parent_exists=(parent_meta is not None)
        )
        if parent_meta is None:
            if (
                parent.canonical != "/"
                and await self.ctx.store.get_resource_meta(
                    ResourcePath(path=parent.canonical)
                )
                is not None
            ):
                raise DavHttpError(
                    403, "Forbidden: Parent resource cannot accept collection members"
                )
            raise DavHttpError(409, "Conflict: Parent collection does not exist")
        await enforce_locks_for_paths(request, self.ctx, (parent.canonical,), parsed_if)

    async def _handle_extended_mkcol(
        self,
        request: web.Request,
        coll: CollectionPath,
        parent: CollectionPath,
        *,
        body_bytes: bytes,
    ) -> web.Response:
        try:
            set_props, resourcetypes = parse_mkcol_request(body_bytes)
        except ValueError as err:
            raise DavHttpError(400, str(err)) from err

        async with self.ctx.locked_mutation() as mutations:
            await self._check_mkcol_state(request, coll, parent)
            plan = await self.ctx.policy.validate_extended_mkcol(
                request,
                coll,
                resourcetypes=resourcetypes,
                set_props=set_props,
                property_specs=self.ctx.property_specs,
            )
            if plan.failed_props:
                outer_status = (
                    403
                    if 403 in plan.failed_props.values()
                    else next(iter(plan.failed_props.values()))
                )
                return xml_response(
                    build_mkcol_response_xml(
                        plan.ok_props, plan.failed_props, plan.error_conditions
                    ),
                    status=outer_status,
                )
            if plan.normalized_props and self.ctx.property_store is None:
                failed = {tag: 403 for tag in plan.normalized_props}
                remaining_ok = [tag for tag in plan.ok_props if tag not in failed]
                return xml_response(
                    build_mkcol_response_xml(remaining_ok, failed),
                    status=403,
                )
            created_meta = await self.ctx.policy.create_collection(
                self.ctx.store, coll, collection_kind=plan.collection_kind
            )
            if plan.normalized_props and self.ctx.property_store is not None:
                await self.ctx.property_store.set_properties(
                    coll, plan.normalized_props, []
                )
            await self.ctx.sync_init_collection(coll)
            mutations.collection_created(coll, created_meta)
        return web.Response(
            status=201, headers=minimal_applied_headers(request) or None
        )

    async def handle_mkcol(self, request: web.Request) -> web.Response:
        """Handle `MKCOL` (RFC 4918 §9.3) and extended `MKCOL` (RFC 5689)."""
        segments = get_request_segments(request)
        if not segments or (
            self.ctx.principal_store is not None and segments[0] == "principals"
        ):
            await reject_reserved_collection_create(
                request,
                self.ctx,
                segments,
                mapped_error=lambda allow, text: DavHttpError(
                    405, text, headers={HttpHeader.ALLOW: allow}
                ),
                forbidden_error=lambda: DavHttpError(
                    403, "Forbidden: Cannot create collections under /principals/"
                ),
                missing_parent_error=lambda: DavHttpError(
                    409, "Conflict: Parent collection does not exist"
                ),
            )
        coll = CollectionPath(path=segments_path(segments))
        parent = parent_collection(coll)
        await self._check_mkcol_state(request, coll, parent)
        if _is_xml_content_type(request):
            body_bytes = await read_xml_request_body(request)
            if body_bytes:
                return await self._handle_extended_mkcol(
                    request, coll, parent, body_bytes=body_bytes
                )
        elif await has_request_body(request):
            async with self.ctx.locked_transaction(write=False):
                await self._check_mkcol_state(request, coll, parent)
                raise DavHttpError(
                    415, "Unsupported Media Type: MKCOL body must be XML"
                )
        async with self.ctx.locked_mutation() as mutations:
            await self._check_mkcol_state(request, coll, parent)
            created_meta = await self.ctx.store.create_collection(coll)
            await self.ctx.sync_init_collection(coll)
            mutations.collection_created(coll, created_meta)
        return web.Response(
            status=201, headers=minimal_applied_headers(request) or None
        )

    async def handle_proppatch(self, request: web.Request) -> web.Response:
        """Handle `PROPPATCH` (RFC 4918 §9.2) on a collection."""
        return await handle_proppatch_target(
            self.ctx, request, get_request_target(request).collection_path
        )

    async def handle_delete(self, request: web.Request) -> web.Response:
        """Handle `DELETE` (RFC 4918 §9.6.1) for a non-root collection subtree."""
        coll = get_request_target(request).collection_path
        if coll.canonical == "/":
            await check_privileges(request, self.ctx, [("/", _UNBIND_PRIV)])
            raise DavHttpError(
                405,
                "Method Not Allowed: Cannot delete root collection",
                headers={
                    HttpHeader.ALLOW: build_root_or_principal_allow_header(self.ctx)
                },
            )
        parent = parent_collection(coll)
        parent_href = collection_href(parent)
        coll_href = collection_href(coll)
        await reject_unexpected_body(
            request, self.ctx, [(parent_href, _UNBIND_PRIV)], HttpMethod.DELETE
        )
        async with self.ctx.locked_mutation() as mutations:
            await check_privileges(request, self.ctx, [(parent_href, _UNBIND_PRIV)])
            parse_depth_header(
                request, default=Depth.INFINITY, allowed=_DEPTH_INFINITY_ONLY
            )
            parsed_if = await evaluate_if_header(
                request,
                self.ctx,
                coll_href,
                authorized_paths=(coll_href, parent_href),
            )
            meta = await self.ctx.store.get_collection_meta(coll)
            # RFC 9110 §13.2.1: ignore preconditions when unconditioned DELETE would return 404.
            if meta is not None:
                await evaluate_collection_preconditions(
                    request, self.ctx.store, coll, meta=meta
                )
            await enforce_locks_for_paths(
                request,
                self.ctx,
                (parent.canonical, coll.canonical),
                parsed_if,
                subtree_paths=(coll.canonical,),
            )
            await self.ctx.policy.check_delete(request, coll, is_collection=True)
            if not await self.ctx.store.delete_collection(coll):
                return web.Response(status=404, text="Collection Not Found")
            await cleanup_collection_sidecars(self.ctx, coll, delete_locks=True)
            mutations.collection_deleted(coll)
        return web.Response(status=204)

    async def handle_copy(self, request: web.Request) -> web.Response:
        """Handle `COPY` (RFC 4918 §9.8.3) for a collection."""
        return await handle_collection_copymove(self.ctx, request, is_move=False)

    async def handle_move(self, request: web.Request) -> web.Response:
        """Handle `MOVE` (RFC 4918 §9.9.2) for a collection."""
        return await handle_collection_copymove(self.ctx, request, is_move=True)
