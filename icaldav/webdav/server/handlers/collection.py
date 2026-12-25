"""Server collection handlers for MKCOL, PROPPATCH, DELETE, COPY, and MOVE.

RFC References:
    - RFC 4918 §9.2, §9.3, §9.6.1, §9.8.3, §9.9.2.
"""

from __future__ import annotations

from aiohttp import web

from icaldav.webdav.engine.lock import check_write_locks
from icaldav.webdav.server.access import check_privileges, collection_href, current_user
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.copymove_ops import (
    cleanup_collection_sidecars,
    copy_collection_with_sidecars,
    move_collection_with_sidecars,
)
from icaldav.webdav.server.handlers.proppatch import apply_proppatch
from icaldav.webdav.server.http import (
    DavHttpError,
    collection_parent,
    evaluate_collection_preconditions,
    get_request_segments,
    get_request_target,
    parse_depth_header,
    parse_destination_and_overwrite,
    xml_response,
)
from icaldav.webdav.server.locks import (
    collect_locks_for_paths,
    enforce_write_locks,
    evaluate_if_header,
)
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    PropertyTag,
    ResourcePath,
    is_descendant_or_self,
)
from icaldav.webdav.xml.error import MultiStatusErrorEntry, build_error_multistatus_xml
from icaldav.webdav.xml.namespaces import DAV, DavPrivilege

_NO_STORE = {"Cache-Control": "no-store"}
_NO_CACHE = {"Cache-Control": "no-cache"}
_DEPTH_INFINITY_ONLY: frozenset[str] = frozenset({"infinity"})
_DEPTH_COPY_ALLOWED: frozenset[str] = frozenset({"0", "infinity"})
_BIND_PRIV = PropertyTag(DAV, DavPrivilege.BIND)
_UNBIND_PRIV = PropertyTag(DAV, DavPrivilege.UNBIND)
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_WRITE_CONTENT_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_CONTENT)
_WRITE_PROPS_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES)


def _collection_copymove_scopes(
    src_coll: CollectionPath,
    src_parent: CollectionPath,
    dst_coll: CollectionPath,
    dst_parent: CollectionPath,
    *,
    dst_exists: bool,
    is_move: bool,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    src_h = collection_href(src_coll)
    src_p_h = collection_href(src_parent)
    dst_h = collection_href(dst_coll)
    dst_p_h = collection_href(dst_parent)
    if is_move:
        return (
            (src_h, src_p_h, dst_h, dst_p_h),
            (
                src_coll.canonical,
                src_parent.canonical,
                dst_coll.canonical,
                dst_parent.canonical,
            ),
        )
    if dst_exists:
        return (src_h, dst_h), (dst_coll.canonical,)
    return (src_h, dst_h, dst_p_h), (dst_coll.canonical, dst_parent.canonical)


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
        parent_meta = await self.ctx.store.get_collection_meta(parent)
        await check_privileges(
            request, self.ctx, [(collection_href(parent), _BIND_PRIV)]
        )
        auth = (
            (collection_href(coll), collection_href(parent))
            if parent_meta is not None
            else (collection_href(coll),)
        )
        parsed_if = await evaluate_if_header(
            request, self.ctx, collection_href(coll), authorized_paths=auth
        )
        self.ctx.policy.check_mkcol(
            request, coll, parent_exists=(parent_meta is not None)
        )
        if parent_meta is None:
            raise DavHttpError(409, "Conflict: Parent collection does not exist")
        if (
            await self.ctx.store.get_collection_meta(coll) is not None
            or await self.ctx.store.get_resource_meta(ResourcePath(path=coll.canonical))
            is not None
        ):
            raise DavHttpError(405, "Method Not Allowed: Target already exists")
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
                raise DavHttpError(405, "Method Not Allowed: Collection already exists")
            coll = CollectionPath(path=f"/{'/'.join(segments)}")
            parent = collection_parent(coll)
            await self._check_mkcol_state(request, coll, parent)
            has_body = (
                "Transfer-Encoding" not in request.headers
                and request.content_length is not None
                and request.content_length > 0
            ) or bool(await request.content.read(1))
            async with self.ctx.locks.lock(parent, coll):
                await self._check_mkcol_state(request, coll, parent)
                if has_body:
                    return web.Response(
                        status=415,
                        text="Unsupported Media Type: MKCOL body not supported",
                        headers=_NO_STORE,
                    )
                await self.ctx.store.create_collection(coll)
                if self.ctx.sync_store is not None:
                    await self.ctx.sync_store.init_collection(coll)
                return web.Response(status=201, headers=_NO_STORE)
        except DavHttpError as err:
            raise err.with_header("Cache-Control", "no-store") from err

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
            body_bytes = await request.read()
            async with self.ctx.locks.lock(coll):
                await self._check_proppatch_state(request, coll)
                return await apply_proppatch(
                    self.ctx, request, body_bytes, coll, is_collection=True
                )
        except DavHttpError as err:
            raise err.with_header("Cache-Control", "no-cache") from err

    async def handle_delete(self, request: web.Request) -> web.Response:
        """Handle `DELETE` (RFC 4918 §9.6.1) for a non-root collection subtree."""
        coll = get_request_target(request).collection_path
        if coll.canonical == "/":
            raise DavHttpError(403, "Forbidden: Cannot delete root collection")
        parent = collection_parent(coll)
        parent_href = collection_href(parent)
        coll_href = collection_href(coll)
        async with self.ctx.locks.lock(parent, coll):
            await check_privileges(request, self.ctx, [(parent_href, _UNBIND_PRIV)])
            parse_depth_header(
                request, default="infinity", allowed=_DEPTH_INFINITY_ONLY
            )
            parsed_if = await evaluate_if_header(
                request,
                self.ctx,
                coll_href,
                authorized_paths=(coll_href, parent_href),
            )
            meta = await self.ctx.store.get_collection_meta(coll)
            await evaluate_collection_preconditions(
                request, self.ctx.store, coll, meta=meta
            )
            required_locks = await collect_locks_for_paths(
                self.ctx,
                (parent.canonical, coll.canonical),
                subtree_paths=(coll.canonical,),
            )
            enforce_write_locks(request, self.ctx, required_locks, parsed_if)
            self.ctx.policy.check_delete(request, coll, is_collection=True)
            if not await self.ctx.store.delete_collection(coll):
                return web.Response(status=404, text="Collection Not Found")
            await cleanup_collection_sidecars(self.ctx, coll, delete_locks=True)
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
            await check_privileges(request, self.ctx, [(dst_parent_h, _BIND_PRIV)])
            if dst_exists:
                await check_privileges(
                    request, self.ctx, [(dst_parent_h, _UNBIND_PRIV)]
                )
            return
        if not dst_exists:
            await check_privileges(request, self.ctx, [(dst_parent_h, _BIND_PRIV)])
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
            await check_privileges(request, self.ctx, [(dst_parent_h, _BIND_PRIV)])
            raise

    async def _collect_descendant_lock_roots(
        self,
        src_coll: CollectionPath,
        dst_coll: CollectionPath,
        *,
        dst_exists: bool,
        is_move: bool,
    ) -> dict[str, str]:
        if self.ctx.lock_store is None:
            return {}
        sources = [src_coll] if is_move else []
        if dst_exists:
            sources.append(dst_coll)
        excluded = (src_coll.canonical, dst_coll.canonical)
        desc_roots: dict[str, str] = {}
        for coll in sources:
            for lock in await self.ctx.lock_store.get_locks_in_subtree(coll):
                if lock.lock_root not in excluded:
                    desc_roots[lock.lock_root] = lock.lock_root_href
        return desc_roots

    async def _descendant_lock_errors(
        self,
        request: web.Request,
        src_coll: CollectionPath,
        dst_coll: CollectionPath,
        *,
        dst_exists: bool,
        is_move: bool,
        submitted_tokens: frozenset[str],
    ) -> list[MultiStatusErrorEntry]:
        if self.ctx.lock_store is None:
            return []
        desc_roots = await self._collect_descendant_lock_roots(
            src_coll, dst_coll, dst_exists=dst_exists, is_move=is_move
        )
        errors: list[MultiStatusErrorEntry] = []
        caller = current_user(request)
        allow_anon = self.ctx.acl_store is None
        for lock_root, href in sorted(desc_roots.items()):
            scope_locks = await self.ctx.lock_store.get_locks_in_scope(lock_root)
            missing, non_creator = check_write_locks(
                scope_locks,
                submitted_tokens,
                caller,
                allow_anonymous_creator=allow_anon,
            )
            if missing:
                errors.append(
                    MultiStatusErrorEntry(
                        href=href, status_code=423, lock_token_hrefs=tuple(missing)
                    )
                )
            elif non_creator:
                errors.append(MultiStatusErrorEntry(href=href, status_code=403))
        return errors

    async def _validate_collection_copymove(
        self,
        request: web.Request,
        src_coll: CollectionPath,
        dst_coll: CollectionPath,
        *,
        depth: str,
        overwrite: bool,
        is_move: bool,
    ) -> tuple[CollectionMeta, CollectionMeta | None, frozenset[str]]:
        src_parent = collection_parent(src_coll)
        dst_parent = collection_parent(dst_coll)
        src_href = collection_href(src_coll)
        dst_href = collection_href(dst_coll)
        initial_checks = (
            [(collection_href(src_parent), _UNBIND_PRIV)]
            if is_move
            else [(src_href, _READ_PRIV)]
        )
        await check_privileges(request, self.ctx, initial_checks)
        src_meta = await self.ctx.store.get_collection_meta(src_coll)
        if src_meta is None:
            auth = (src_href, collection_href(src_parent)) if is_move else (src_href,)
            await evaluate_if_header(request, self.ctx, src_href, authorized_paths=auth)
            raise DavHttpError(404, "Source Collection Not Found")
        if src_coll == dst_coll:
            raise DavHttpError(403, "Forbidden: Source and destination are identical")
        if is_descendant_or_self(
            dst_coll.canonical, src_coll.canonical
        ) or is_descendant_or_self(src_coll.canonical, dst_coll.canonical):
            raise DavHttpError(
                403, "Forbidden: Cannot copy or move collection into overlapping path"
            )
        if (
            await self.ctx.store.get_resource_meta(
                ResourcePath(path=dst_coll.canonical)
            )
            is not None
        ):
            raise DavHttpError(
                403, "Forbidden: Cannot overwrite resource with collection"
            )
        if await self.ctx.store.get_collection_meta(dst_parent) is None:
            raise DavHttpError(
                409, "Conflict: Destination intermediate collection does not exist"
            )
        dst_meta = await self.ctx.store.get_collection_meta(dst_coll)
        await self._check_copymove_dest_privileges(
            request,
            dst_parent,
            dst_href,
            dst_exists=(dst_meta is not None),
            is_move=is_move,
        )
        auth_paths, scope_paths = _collection_copymove_scopes(
            src_coll,
            src_parent,
            dst_coll,
            dst_parent,
            dst_exists=(dst_meta is not None),
            is_move=is_move,
        )
        parsed_if = await evaluate_if_header(
            request, self.ctx, src_href, authorized_paths=auth_paths
        )
        if dst_meta is not None and not overwrite:
            raise DavHttpError(
                412,
                "Precondition Failed: Destination collection exists and Overwrite is F",
            )
        await evaluate_collection_preconditions(
            request,
            self.ctx.store,
            src_coll,
            meta=src_meta,
            check_member_etags=(is_move or depth == "infinity"),
        )
        required_locks = await collect_locks_for_paths(self.ctx, scope_paths)
        enforce_write_locks(request, self.ctx, required_locks, parsed_if)
        submitted = parsed_if.submitted_tokens if parsed_if is not None else frozenset()
        return src_meta, dst_meta, submitted

    async def _handle_copymove(
        self, request: web.Request, *, is_move: bool
    ) -> web.Response:
        src_coll = get_request_target(request).collection_path
        if src_coll.canonical == "/":
            raise DavHttpError(403, "Forbidden: Cannot copy or move root collection")
        allowed_depths = _DEPTH_INFINITY_ONLY if is_move else _DEPTH_COPY_ALLOWED
        depth = parse_depth_header(request, default="infinity", allowed=allowed_depths)
        dest_segments, overwrite = parse_destination_and_overwrite(request)
        if not dest_segments:
            raise DavHttpError(403, "Forbidden: Cannot overwrite root collection")
        if self.ctx.principal_store is not None and dest_segments[0] == "principals":
            raise DavHttpError(403, "Forbidden: Cannot copy or move into /principals/")
        dst_coll = CollectionPath(path=f"/{'/'.join(dest_segments)}")
        async with self.ctx.locks.lock(
            collection_parent(src_coll),
            src_coll,
            collection_parent(dst_coll),
            dst_coll,
        ):
            src_meta, dst_meta, submitted = await self._validate_collection_copymove(
                request,
                src_coll,
                dst_coll,
                depth=depth,
                overwrite=overwrite,
                is_move=is_move,
            )
            if is_move:
                self.ctx.policy.check_move(
                    request,
                    src_coll,
                    dst_coll,
                    is_collection=True,
                    overwrite=overwrite,
                    src_meta=src_meta,
                    dst_meta=dst_meta,
                )
            else:
                self.ctx.policy.check_copy(
                    request,
                    src_coll,
                    dst_coll,
                    is_collection=True,
                    depth=depth,
                    overwrite=overwrite,
                    src_meta=src_meta,
                    dst_meta=dst_meta,
                )
            desc_errors = await self._descendant_lock_errors(
                request,
                src_coll,
                dst_coll,
                dst_exists=(dst_meta is not None),
                is_move=is_move,
                submitted_tokens=submitted,
            )
            if desc_errors:
                return xml_response(
                    build_error_multistatus_xml(desc_errors),
                    status=207,
                    headers=_NO_STORE,
                )
            overwritten = (
                await move_collection_with_sidecars(
                    self.ctx, src_coll, dst_coll, overwrite=overwrite
                )
                if is_move
                else await copy_collection_with_sidecars(
                    self.ctx, src_coll, dst_coll, depth=depth, overwrite=overwrite
                )
            )
            return web.Response(status=204 if overwritten else 201, headers=_NO_STORE)

    async def handle_copy(self, request: web.Request) -> web.Response:
        """Handle `COPY` (RFC 4918 §9.8.3) for a collection."""
        try:
            return await self._handle_copymove(request, is_move=False)
        except DavHttpError as err:
            raise err.with_header("Cache-Control", "no-store") from err

    async def handle_move(self, request: web.Request) -> web.Response:
        """Handle `MOVE` (RFC 4918 §9.9.2) for a collection."""
        try:
            return await self._handle_copymove(request, is_move=True)
        except DavHttpError as err:
            raise err.with_header("Cache-Control", "no-store") from err
