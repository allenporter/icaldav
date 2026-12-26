"""Server collection handlers for MKCOL, PROPPATCH, DELETE, COPY, and MOVE.

RFC References:
    - RFC 4918 §9.2, §9.3, §9.6.1, §9.8.3, §9.9.2.
"""

from __future__ import annotations

from aiohttp import web

from icaldav.webdav.protocol import Depth, HttpHeader, HttpMethod
from icaldav.webdav.server.access import (
    check_privileges,
    collection_href,
    current_user,
    has_any_privilege,
)
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.copymove_ops import (
    append_copy_read_errors,
    cleanup_collection_sidecars,
    collect_descendant_lock_errors,
    collection_copymove_scopes,
    execute_collection_copymove,
)
from icaldav.webdav.server.handlers.options import build_allow_methods
from icaldav.webdav.server.handlers.proppatch import apply_proppatch
from icaldav.webdav.server.http import (
    DavHttpError,
    collection_parent,
    evaluate_collection_preconditions,
    get_request_segments,
    get_request_target,
    parse_depth_header,
    parse_destination_and_overwrite,
    read_xml_request_body,
    xml_response,
)
from icaldav.webdav.server.locks import (
    collect_locks_for_paths,
    enforce_write_locks,
    evaluate_if_header,
)
from icaldav.webdav.server.observers import (
    emit_mutations,
    notify_collection_created,
    notify_collection_deleted,
)
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
    is_descendant_or_self,
)
from icaldav.webdav.xml.error import build_error_multistatus_xml
from icaldav.webdav.xml.namespaces import DAV, DavPrivilege

_NO_STORE: dict[str, str] = {HttpHeader.CACHE_CONTROL: "no-store"}
_NO_CACHE: dict[str, str] = {HttpHeader.CACHE_CONTROL: "no-cache"}
_DEPTH_INFINITY_ONLY: frozenset[Depth] = frozenset({Depth.INFINITY})
_DEPTH_COPY_ALLOWED: frozenset[Depth] = frozenset({Depth.ZERO, Depth.INFINITY})
_BIND_PRIV = PropertyTag(DAV, DavPrivilege.BIND)
_UNBIND_PRIV = PropertyTag(DAV, DavPrivilege.UNBIND)
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_WRITE_CONTENT_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_CONTENT)
_WRITE_PROPS_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES)


class CollectionHandler:
    """Handler for WebDAV collection operations."""

    def __init__(self, ctx: WebDavContext) -> None:
        self.ctx = ctx

    async def _check_bind_on_parent(
        self,
        request: web.Request,
        parent: CollectionPath,
    ) -> CollectionMeta | None:
        if parent.canonical == "/":
            await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
            return await self.ctx.store.get_collection_meta(parent)
        parent_meta = await self.ctx.store.get_collection_meta(parent)
        target = parent
        if parent_meta is None:
            target = collection_parent(parent)
            while (
                target.canonical != "/"
                and await self.ctx.store.get_collection_meta(target) is None
            ):
                target = collection_parent(target)
        target_h = collection_href(target)
        if await has_any_privilege(request, self.ctx, target_h, (_BIND_PRIV,)):
            return parent_meta
        checks = [("/", _BIND_PRIV)]
        if target.canonical != "/":
            checks.append((target_h, _BIND_PRIV))
        await check_privileges(request, self.ctx, checks)
        return parent_meta

    async def _check_mkcol_state(
        self,
        request: web.Request,
        coll: CollectionPath,
        parent: CollectionPath,
    ) -> None:
        parent_meta = await self._check_bind_on_parent(request, parent)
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
            is_coll_target = coll_meta is not None
            allow = [
                m
                for m in build_allow_methods(self.ctx).split(", ")
                if m not in (HttpMethod.MKCOL, HttpMethod.MKCALENDAR)
                and (
                    not is_coll_target
                    or m not in (HttpMethod.GET, HttpMethod.HEAD, HttpMethod.PUT)
                )
            ]
            raise DavHttpError(
                405,
                "Method Not Allowed: Target already exists",
                headers={HttpHeader.ALLOW: ", ".join(allow)},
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
        try:
            segments = get_request_segments(request)
            if not segments:
                await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
                await evaluate_if_header(
                    request, self.ctx, "/", authorized_paths=("/",)
                )
                allow = [
                    m
                    for m in build_allow_methods(self.ctx).split(", ")
                    if m
                    in (
                        HttpMethod.OPTIONS,
                        HttpMethod.PROPFIND,
                        HttpMethod.REPORT,
                        HttpMethod.ACL,
                        HttpMethod.LOCK,
                        HttpMethod.UNLOCK,
                    )
                ]
                raise DavHttpError(
                    405,
                    "Method Not Allowed: Collection already exists",
                    headers={HttpHeader.ALLOW: ", ".join(allow)},
                )
            coll = CollectionPath(path=f"/{'/'.join(segments)}")
            parent = collection_parent(coll)
            await self._check_mkcol_state(request, coll, parent)
            has_body = (
                HttpHeader.TRANSFER_ENCODING not in request.headers
                and request.content_length is not None
                and request.content_length > 0
            ) or bool(await request.content.read(1))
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
        except DavHttpError as err:
            raise err.with_header(HttpHeader.CACHE_CONTROL, "no-store") from err

    async def _check_proppatch_state(
        self, request: web.Request, coll: CollectionPath
    ) -> None:
        coll_href = collection_href(coll)
        await check_privileges(request, self.ctx, [(coll_href, _WRITE_PROPS_PRIV)])
        parsed_if = await evaluate_if_header(
            request, self.ctx, coll_href, authorized_paths=(coll_href,)
        )
        meta = await self.ctx.store.get_collection_meta(coll)
        if meta is None:
            raise DavHttpError(404, "Collection Not Found")
        await evaluate_collection_preconditions(
            request, self.ctx.store, coll, meta=meta, check_member_etags=False
        )
        required_locks = await collect_locks_for_paths(self.ctx, (coll.canonical,))
        enforce_write_locks(request, self.ctx, required_locks, parsed_if)

    async def handle_proppatch(self, request: web.Request) -> web.Response:
        """Handle `PROPPATCH` (RFC 4918 §9.2) on a collection."""
        coll = get_request_target(request).collection_path
        try:
            await self._check_proppatch_state(request, coll)
            body_bytes = await read_xml_request_body(request)
            async with self.ctx.locked_transaction(write=True):
                await self._check_proppatch_state(request, coll)
                return await apply_proppatch(
                    self.ctx, request, body_bytes, coll, is_collection=True
                )
        except DavHttpError as err:
            raise err.with_header(HttpHeader.CACHE_CONTROL, "no-cache") from err

    async def handle_delete(self, request: web.Request) -> web.Response:
        """Handle `DELETE` (RFC 4918 §9.6.1) for a non-root collection subtree."""
        coll = get_request_target(request).collection_path
        if coll.canonical == "/":
            await check_privileges(request, self.ctx, [("/", _UNBIND_PRIV)])
            allow = [
                m
                for m in build_allow_methods(self.ctx).split(", ")
                if m
                in (
                    HttpMethod.OPTIONS,
                    HttpMethod.PROPFIND,
                    HttpMethod.REPORT,
                    HttpMethod.ACL,
                    HttpMethod.LOCK,
                    HttpMethod.UNLOCK,
                )
            ]
            raise DavHttpError(
                405,
                "Method Not Allowed: Cannot delete root collection",
                headers={HttpHeader.ALLOW: ", ".join(allow)},
            )
        parent = collection_parent(coll)
        parent_href = collection_href(parent)
        coll_href = collection_href(coll)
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

    async def _check_copymove_dest_privileges(
        self,
        request: web.Request,
        dst_parent: CollectionPath,
        dst_href: str,
        *,
        dst_exists: bool,
        is_move: bool,
    ) -> None:
        dst_parent_h = collection_href(dst_parent)
        if is_move:
            await self._check_bind_on_parent(request, dst_parent)
            if dst_exists:
                await check_privileges(
                    request, self.ctx, [(dst_parent_h, _UNBIND_PRIV)]
                )
            return
        if not dst_exists:
            await self._check_bind_on_parent(request, dst_parent)
            return
        try:
            await check_privileges(
                request,
                self.ctx,
                [
                    (dst_href, _WRITE_CONTENT_PRIV),
                    (dst_href, _WRITE_PROPS_PRIV),
                ],
            )
        except DavHttpError:
            await self._check_bind_on_parent(request, dst_parent)
            raise

    async def _check_copymove_policy(
        self,
        request: web.Request,
        src_coll: CollectionPath,
        dst_coll: CollectionPath,
        *,
        depth: Depth,
        overwrite: bool,
        is_move: bool,
        src_meta: CollectionMeta,
        dst_meta: CollectionMeta | ResourceMeta | None,
    ) -> None:
        if is_move:
            await self.ctx.policy.check_move(
                request,
                src_coll,
                dst_coll,
                is_collection=True,
                overwrite=overwrite,
                src_meta=src_meta,
                dst_meta=dst_meta,
            )
        else:
            await self.ctx.policy.check_copy(
                request,
                src_coll,
                dst_coll,
                is_collection=True,
                depth=depth,
                overwrite=overwrite,
                src_meta=src_meta,
                dst_meta=dst_meta,
            )

    async def _validate_collection_copymove(
        self,
        request: web.Request,
        src_coll: CollectionPath,
        dst_coll: CollectionPath,
        *,
        depth: Depth,
        overwrite: bool,
        is_move: bool,
    ) -> tuple[CollectionMeta, CollectionMeta | ResourceMeta | None, frozenset[str]]:
        src_parent = collection_parent(src_coll)
        dst_parent = collection_parent(dst_coll)
        src_href = collection_href(src_coll)
        initial_checks = (
            [(collection_href(src_parent), _UNBIND_PRIV)]
            if is_move
            else [(src_href, _READ_PRIV)]
        )
        await check_privileges(request, self.ctx, initial_checks)
        src_meta = await self.ctx.store.get_collection_meta(src_coll)
        if src_meta is None:
            if is_move:
                await self._check_bind_on_parent(request, dst_parent)
            auth = (src_href, collection_href(src_parent)) if is_move else (src_href,)
            await evaluate_if_header(request, self.ctx, src_href, authorized_paths=auth)
            raise DavHttpError(404, "Source Collection Not Found")
        if src_coll == dst_coll:
            if is_move:
                await self._check_bind_on_parent(request, dst_parent)
            raise DavHttpError(403, "Forbidden: Source and destination are identical")
        if is_descendant_or_self(
            dst_coll.canonical, src_coll.canonical
        ) or is_descendant_or_self(src_coll.canonical, dst_coll.canonical):
            await self._check_copymove_policy(
                request,
                src_coll,
                dst_coll,
                depth=depth,
                overwrite=overwrite,
                is_move=is_move,
                src_meta=src_meta,
                dst_meta=None,
            )
            raise DavHttpError(
                403, "Forbidden: Cannot copy or move collection into overlapping path"
            )
        if await self.ctx.store.get_collection_meta(dst_parent) is None:
            await self._check_bind_on_parent(request, dst_parent)
            await self._check_copymove_policy(
                request,
                src_coll,
                dst_coll,
                depth=depth,
                overwrite=overwrite,
                is_move=is_move,
                src_meta=src_meta,
                dst_meta=None,
            )
            raise DavHttpError(
                409, "Conflict: Destination intermediate collection does not exist"
            )
        dst_res_meta = await self.ctx.store.get_resource_meta(
            ResourcePath(path=dst_coll.canonical)
        )
        dst_meta: CollectionMeta | ResourceMeta | None = (
            dst_res_meta
            if dst_res_meta is not None
            else await self.ctx.store.get_collection_meta(dst_coll)
        )
        dst_href = (
            dst_coll.canonical
            if dst_res_meta is not None
            else collection_href(dst_coll)
        )
        await self._check_copymove_dest_privileges(
            request,
            dst_parent,
            dst_href,
            dst_exists=(dst_meta is not None),
            is_move=is_move,
        )
        auth_paths, scope_paths = collection_copymove_scopes(
            src_coll,
            src_parent,
            dst_coll,
            dst_parent,
            dst_href,
            dst_exists=(dst_meta is not None),
            cross_kind_overwrite=(dst_res_meta is not None),
            is_move=is_move,
        )
        parsed_if = await evaluate_if_header(
            request, self.ctx, src_href, authorized_paths=auth_paths
        )
        if dst_meta is not None and not overwrite:
            raise DavHttpError(
                412,
                "Precondition Failed: Destination exists and Overwrite is F",
            )
        await evaluate_collection_preconditions(
            request,
            self.ctx.store,
            src_coll,
            meta=src_meta,
            check_member_etags=(is_move or depth == Depth.INFINITY),
        )
        required_locks = await collect_locks_for_paths(self.ctx, scope_paths)
        enforce_write_locks(request, self.ctx, required_locks, parsed_if)
        submitted = parsed_if.submitted_tokens if parsed_if is not None else frozenset()
        return src_meta, dst_meta, submitted

    async def _reject_reserved_copymove(
        self,
        request: web.Request,
        src_coll: CollectionPath,
        dest_segments: list[str],
        *,
        depth: Depth,
        overwrite: bool,
        is_move: bool,
    ) -> None:
        src_parent = collection_parent(src_coll)
        src_href = collection_href(src_coll)
        initial_checks = (
            [(collection_href(src_parent), _UNBIND_PRIV)]
            if is_move
            else [(src_href, _READ_PRIV)]
        )
        await check_privileges(request, self.ctx, initial_checks)
        if not dest_segments:
            mapped = True
            dst_coll = CollectionPath(path="/")
        else:
            dst_coll = CollectionPath(path=f"/{'/'.join(dest_segments)}")
            p_path = f"{dst_coll.canonical}/"
            mapped = (
                dest_segments == ["principals"]
                or (
                    self.ctx.principal_store is not None
                    and await self.ctx.principal_store.get_principal_by_path(p_path)
                    is not None
                )
                or (
                    dest_segments[0] in self.ctx.reserved_prefixes
                    and len(dest_segments) >= 2
                )
            )
        await self._check_copymove_dest_privileges(
            request,
            CollectionPath(path="/"),
            collection_href(dst_coll),
            dst_exists=mapped,
            is_move=is_move,
        )
        src_meta = await self.ctx.store.get_collection_meta(src_coll)
        if src_meta is not None:
            auth_paths = (
                (src_href, collection_href(src_parent)) if is_move else (src_href,)
            )
            await evaluate_if_header(
                request, self.ctx, src_href, authorized_paths=auth_paths
            )
            if mapped and not overwrite:
                raise DavHttpError(
                    412,
                    "Precondition Failed: Destination exists and Overwrite is F",
                )
            if dest_segments and dest_segments[0] not in self.ctx.reserved_prefixes:
                await self._check_copymove_policy(
                    request,
                    src_coll,
                    dst_coll,
                    depth=depth,
                    overwrite=overwrite,
                    is_move=is_move,
                    src_meta=src_meta,
                    dst_meta=None,
                )
        if not dest_segments:
            raise DavHttpError(403, "Forbidden: Cannot overwrite root collection")
        raise DavHttpError(
            403, f"Forbidden: Cannot copy or move into /{dest_segments[0]}/"
        )

    async def _handle_copymove(
        self, request: web.Request, *, is_move: bool
    ) -> web.Response:
        src_coll = get_request_target(request).collection_path
        if src_coll.canonical == "/":
            raise DavHttpError(403, "Forbidden: Cannot copy or move root collection")
        allowed_depths = _DEPTH_INFINITY_ONLY if is_move else _DEPTH_COPY_ALLOWED
        depth = parse_depth_header(
            request, default=Depth.INFINITY, allowed=allowed_depths
        )
        dest_segments, overwrite = parse_destination_and_overwrite(
            request, base_path=self.ctx.base_path
        )
        if not dest_segments or (
            (self.ctx.principal_store is not None and dest_segments[0] == "principals")
            or dest_segments[0] in self.ctx.reserved_prefixes
        ):
            async with self.ctx.locked_transaction(write=False):
                await self._reject_reserved_copymove(
                    request,
                    src_coll,
                    dest_segments,
                    depth=depth,
                    overwrite=overwrite,
                    is_move=is_move,
                )
        dst_coll = CollectionPath(path=f"/{'/'.join(dest_segments)}")
        async with self.ctx.locked_transaction(write=True):
            src_meta, dst_meta, submitted = await self._validate_collection_copymove(
                request,
                src_coll,
                dst_coll,
                depth=depth,
                overwrite=overwrite,
                is_move=is_move,
            )
            await self._check_copymove_policy(
                request,
                src_coll,
                dst_coll,
                depth=depth,
                overwrite=overwrite,
                is_move=is_move,
                src_meta=src_meta,
                dst_meta=dst_meta,
            )
            desc_sources = [src_coll] if is_move else []
            if isinstance(dst_meta, CollectionMeta):
                desc_sources.append(dst_coll)
            desc_errors = await collect_descendant_lock_errors(
                self.ctx,
                current_user(request),
                desc_sources,
                (src_coll.canonical, dst_coll.canonical),
                submitted,
            )
            if (
                not is_move
                and depth == Depth.INFINITY
                and self.ctx.acl_store is not None
            ):
                await append_copy_read_errors(self.ctx, request, src_coll, desc_errors)
            if desc_errors:
                return xml_response(
                    build_error_multistatus_xml(
                        desc_errors, base_path=self.ctx.base_path
                    ),
                    status=207,
                    headers=_NO_STORE,
                )
            # RFC 4918 §9.8.4/§9.9.3: no cross-store 2PC; policy & lock checks finish before delete.
            overwritten, events = await execute_collection_copymove(
                self.ctx,
                src_coll,
                dst_coll,
                dst_meta=dst_meta,
                depth=depth,
                overwrite=overwrite,
                is_move=is_move,
            )
            status = 204 if (overwritten or dst_meta is not None) else 201
        await emit_mutations(self.ctx.observers, events)
        return web.Response(status=status, headers=_NO_STORE)

    async def handle_copy(self, request: web.Request) -> web.Response:
        """Handle `COPY` (RFC 4918 §9.8.3) for a collection."""
        try:
            return await self._handle_copymove(request, is_move=False)
        except DavHttpError as err:
            raise err.with_header(HttpHeader.CACHE_CONTROL, "no-store") from err

    async def handle_move(self, request: web.Request) -> web.Response:
        """Handle `MOVE` (RFC 4918 §9.9.2) for a collection."""
        try:
            return await self._handle_copymove(request, is_move=True)
        except DavHttpError as err:
            raise err.with_header(HttpHeader.CACHE_CONTROL, "no-store") from err
