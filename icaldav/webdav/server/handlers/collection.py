"""Server collection handlers for MKCOL, PROPPATCH, DELETE, COPY, and MOVE.

RFC References:
    - RFC 4918 §9.2, §9.3, §9.6.1, §9.8.3, §9.9.2.
"""

from __future__ import annotations

from aiohttp import web

from icaldav.webdav.protocol import Depth, HttpHeader, HttpMethod
from icaldav.webdav.server.access import (
    check_bind_on_parent,
    check_privileges,
    collection_href,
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
    collection_parent,
    evaluate_collection_preconditions,
    get_request_segments,
    get_request_target,
    parse_depth_header,
)
from icaldav.webdav.server.locks import (
    collect_locks_for_paths,
    enforce_write_locks,
    evaluate_if_header,
)
from icaldav.webdav.server.observers import (
    notify_collection_created,
    notify_collection_deleted,
)
from icaldav.webdav.server.streams import (
    has_non_identity_content_encoding,
    has_request_body,
)
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath
from icaldav.webdav.xml.namespaces import DAV, DavPrivilege

_NO_STORE: dict[str, str] = {HttpHeader.CACHE_CONTROL: "no-store"}
_DEPTH_INFINITY_ONLY: frozenset[Depth] = frozenset({Depth.INFINITY})
_BIND_PRIV = PropertyTag(DAV, DavPrivilege.BIND)
_UNBIND_PRIV = PropertyTag(DAV, DavPrivilege.UNBIND)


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
        required_locks = await collect_locks_for_paths(self.ctx, (parent.canonical,))
        enforce_write_locks(request, self.ctx, required_locks, parsed_if)

    async def handle_mkcol(self, request: web.Request) -> web.Response:
        """Handle `MKCOL` (RFC 4918 §9.3), rejecting non-empty request bodies with `415`."""
        segments = get_request_segments(request)
        if not segments:
            await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
            await evaluate_if_header(request, self.ctx, "/", authorized_paths=("/",))
            raise DavHttpError(
                405,
                "Method Not Allowed: Collection already exists",
                headers={
                    HttpHeader.ALLOW: build_root_or_principal_allow_header(self.ctx)
                },
            )
        coll = CollectionPath(path=f"/{'/'.join(segments)}")
        parent = collection_parent(coll)
        await self._check_mkcol_state(request, coll, parent)
        has_body = has_non_identity_content_encoding(request) or await has_request_body(
            request
        )
        async with self.ctx.locked_transaction(write=True):
            await self._check_mkcol_state(request, coll, parent)
            if has_body:
                return web.Response(
                    status=415,
                    text="Unsupported Media Type: MKCOL body not supported",
                    headers=_NO_STORE,
                )
            created_meta = await self.ctx.store.create_collection(coll)
            if self.ctx.external_sync_store is not None:
                await self.ctx.external_sync_store.init_collection(coll)
        await notify_collection_created(self.ctx.observers, coll, created_meta)
        return web.Response(status=201, headers=_NO_STORE)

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
        parent = collection_parent(coll)
        parent_href = collection_href(parent)
        coll_href = collection_href(coll)
        await reject_unexpected_body(
            request, self.ctx, [(parent_href, _UNBIND_PRIV)], HttpMethod.DELETE
        )
        async with self.ctx.locked_transaction(write=True):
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
            required_locks = await collect_locks_for_paths(
                self.ctx,
                (parent.canonical, coll.canonical),
                subtree_paths=(coll.canonical,),
            )
            enforce_write_locks(request, self.ctx, required_locks, parsed_if)
            await self.ctx.policy.check_delete(request, coll, is_collection=True)
            if not await self.ctx.store.delete_collection(coll):
                return web.Response(status=404, text="Collection Not Found")
            await cleanup_collection_sidecars(self.ctx, coll, delete_locks=True)
        await notify_collection_deleted(self.ctx.observers, coll)
        return web.Response(status=204)

    async def handle_copy(self, request: web.Request) -> web.Response:
        """Handle `COPY` (RFC 4918 §9.8.3) for a collection."""
        return await handle_collection_copymove(self.ctx, request, is_move=False)

    async def handle_move(self, request: web.Request) -> web.Response:
        """Handle `MOVE` (RFC 4918 §9.9.2) for a collection."""
        return await handle_collection_copymove(self.ctx, request, is_move=True)
