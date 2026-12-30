"""Unified WebDAV COPY and MOVE handlers for resources and collections (RFC 4918 §9.8-§9.9)."""

from __future__ import annotations

from dataclasses import dataclass

from aiohttp import web

from icaldav.webdav.engine.paths import collection_href, segments_path
from icaldav.webdav.engine.principals import principal_collection_exists
from icaldav.webdav.protocol import DAV, DavPrivilege, Depth, HttpHeader, HttpMethod
from icaldav.webdav.server.access import (
    check_bind_on_parent,
    check_privileges,
    current_user,
    has_any_privilege,
    reject_unexpected_body,
)
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.copymove_ops import (
    append_copy_read_errors,
    collect_descendant_lock_errors,
    execute_collection_copymove,
    execute_resource_copymove,
)
from icaldav.webdav.server.http import (
    DavHttpError,
    evaluate_collection_preconditions,
    get_request_target,
    parse_depth_header,
    parse_destination_and_overwrite,
    xml_response,
)
from icaldav.webdav.server.locks import (
    enforce_locks_for_paths,
    evaluate_if_header,
)
from icaldav.webdav.server.prefer import (
    evaluate_preconditions_with_prefer,
    parse_prefer_header,
    representation_response,
)
from icaldav.webdav.server.quota import (
    check_collection_copy_quota,
    check_resource_copy_quota,
)
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
    is_descendant_or_self,
    parent_collection,
)
from icaldav.webdav.xml.error import (
    MultiStatusErrorEntry,
    build_error_multistatus_xml,
)

_NO_STORE: dict[str, str] = {HttpHeader.CACHE_CONTROL: "no-store"}
_DEPTH_INFINITY_ONLY: frozenset[Depth] = frozenset({Depth.INFINITY})
_DEPTH_COPY_ALLOWED: frozenset[Depth] = frozenset({Depth.ZERO, Depth.INFINITY})
_BIND_PRIV = PropertyTag(DAV, DavPrivilege.BIND)
_UNBIND_PRIV = PropertyTag(DAV, DavPrivilege.UNBIND)
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_WRITE_CONTENT_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_CONTENT)
_WRITE_PROPS_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES)


@dataclass(frozen=True)
class _CopyMoveOp:
    ctx: WebDavContext
    request: web.Request
    src: CollectionPath | ResourcePath
    dst: CollectionPath | ResourcePath
    depth: Depth
    overwrite: bool
    is_move: bool
    is_collection: bool

    async def check_policy(
        self,
        src_meta: CollectionMeta | ResourceMeta,
        dst_meta: CollectionMeta | ResourceMeta | None,
    ) -> None:
        if self.is_move:
            await self.ctx.policy.check_move(
                self.request,
                self.src,
                self.dst,
                is_collection=self.is_collection,
                overwrite=self.overwrite,
                src_meta=src_meta,
                dst_meta=dst_meta,
            )
            return
        await self.ctx.policy.check_copy(
            self.request,
            self.src,
            self.dst,
            is_collection=self.is_collection,
            depth=self.depth,
            overwrite=self.overwrite,
            src_meta=src_meta,
            dst_meta=dst_meta,
        )


def _copymove_lock_scopes(
    src_href: str,
    src_canonical: str,
    src_parent: CollectionPath,
    dst_href: str,
    dst_canonical: str,
    dst_parent: CollectionPath,
    *,
    dst_exists: bool,
    cross_kind_overwrite: bool,
    is_move: bool,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    src_p_h = collection_href(src_parent)
    dst_p_h = collection_href(dst_parent)
    if is_move:
        return (
            (src_href, src_p_h, dst_href, dst_p_h),
            (src_canonical, src_parent.canonical, dst_canonical, dst_parent.canonical),
        )
    if dst_exists and not cross_kind_overwrite:
        return (src_href, dst_href), (dst_canonical,)
    return (src_href, dst_href, dst_p_h), (dst_canonical, dst_parent.canonical)


async def _check_dst_bind(
    ctx: WebDavContext,
    request: web.Request,
    dst_parent: CollectionPath,
    *,
    is_collection: bool,
) -> None:
    if is_collection:
        await check_bind_on_parent(request, ctx, dst_parent)
        return
    await check_privileges(request, ctx, [(collection_href(dst_parent), _BIND_PRIV)])


async def _check_dest_privileges(
    ctx: WebDavContext,
    request: web.Request,
    dst_parent: CollectionPath,
    dst_href: str,
    *,
    dst_exists: bool,
    is_move: bool,
    is_collection: bool,
) -> None:
    if is_move:
        if is_collection:
            await _check_dst_bind(ctx, request, dst_parent, is_collection=True)
        if dst_exists:
            await check_privileges(
                request, ctx, [(collection_href(dst_parent), _UNBIND_PRIV)]
            )
        return
    if not dst_exists:
        await _check_dst_bind(ctx, request, dst_parent, is_collection=is_collection)
        return
    try:
        await check_privileges(
            request,
            ctx,
            [(dst_href, _WRITE_CONTENT_PRIV), (dst_href, _WRITE_PROPS_PRIV)],
        )
    except DavHttpError:
        await _check_dst_bind(ctx, request, dst_parent, is_collection=is_collection)
        raise


def _multistatus_error_response(
    ctx: WebDavContext, errors: list[MultiStatusErrorEntry]
) -> web.Response:
    return xml_response(
        build_error_multistatus_xml(errors, base_path=ctx.base_path),
        status=207,
        headers=_NO_STORE,
    )


async def _finalize_guards(
    op: _CopyMoveOp,
    *,
    src_meta: ResourceMeta | CollectionMeta,
    src_href: str,
    src_parent: CollectionPath,
    dst_href: str,
    dst_parent: CollectionPath,
    dst_exists: bool,
    cross_kind_overwrite: bool,
) -> frozenset[str]:
    await _check_dest_privileges(
        op.ctx,
        op.request,
        dst_parent,
        dst_href,
        dst_exists=dst_exists,
        is_move=op.is_move,
        is_collection=op.is_collection,
    )
    auth_paths, scope_paths = _copymove_lock_scopes(
        src_href,
        op.src.canonical,
        src_parent,
        dst_href,
        op.dst.canonical,
        dst_parent,
        dst_exists=dst_exists,
        cross_kind_overwrite=cross_kind_overwrite,
        is_move=op.is_move,
    )
    parsed_if = await evaluate_if_header(
        op.request, op.ctx, src_href, authorized_paths=auth_paths
    )
    if dst_exists and not op.overwrite:
        raise DavHttpError(
            412, "Precondition Failed: Destination exists and Overwrite is F"
        )
    if isinstance(src_meta, CollectionMeta):
        await evaluate_collection_preconditions(
            op.request,
            op.ctx.store,
            src_meta.path,
            meta=src_meta,
            check_member_etags=(op.is_move or op.depth == Depth.INFINITY),
        )
    else:
        await evaluate_preconditions_with_prefer(
            op.request, op.ctx, src_meta.path, src_meta
        )
    await enforce_locks_for_paths(op.request, op.ctx, scope_paths, parsed_if)
    return parsed_if.submitted_tokens if parsed_if is not None else frozenset()


async def _validate_resource_copymove(
    op: _CopyMoveOp, src_path: ResourcePath, dst_path: ResourcePath
) -> tuple[ResourceMeta, ResourceMeta | CollectionMeta | None, frozenset[str]]:
    src_coll = collection_href(src_path.collection_path)
    dst_coll = collection_href(dst_path.collection_path)
    await check_privileges(
        op.request,
        op.ctx,
        [(src_coll, _UNBIND_PRIV), (dst_coll, _BIND_PRIV)]
        if op.is_move
        else [(src_path.canonical, _READ_PRIV)],
    )
    src_res = await op.ctx.store.get_resource_meta(src_path)
    if src_res is None:
        auth = (src_path.canonical, src_coll) if op.is_move else (src_path.canonical,)
        await evaluate_if_header(
            op.request, op.ctx, src_path.canonical, authorized_paths=auth
        )
        raise DavHttpError(404, "Source Resource Not Found")
    if src_path == dst_path:
        raise DavHttpError(403, "Forbidden: Source and destination are identical")
    dst_coll_path = CollectionPath(path=dst_path.canonical)
    dst_coll_meta = await op.ctx.store.get_collection_meta(dst_coll_path)
    if dst_coll_meta is not None and is_descendant_or_self(
        src_path.canonical, dst_coll_path.canonical
    ):
        raise DavHttpError(
            403, "Forbidden: Cannot copy or move resource over ancestor collection"
        )
    if await op.ctx.store.get_collection_meta(dst_path.collection_path) is None:
        if not op.is_move:
            await check_privileges(op.request, op.ctx, [(dst_coll, _BIND_PRIV)])
        raise DavHttpError(
            409, "Conflict: Destination intermediate collection does not exist"
        )
    dst_meta: ResourceMeta | CollectionMeta | None = (
        dst_coll_meta
        if dst_coll_meta is not None
        else await op.ctx.store.get_resource_meta(dst_path)
    )
    dst_href = (
        collection_href(dst_coll_path)
        if dst_coll_meta is not None
        else dst_path.canonical
    )

    submitted = await _finalize_guards(
        op,
        src_meta=src_res,
        src_href=src_path.canonical,
        src_parent=src_path.collection_path,
        dst_href=dst_href,
        dst_parent=dst_path.collection_path,
        dst_exists=(dst_meta is not None),
        cross_kind_overwrite=(dst_coll_meta is not None),
    )
    return src_res, dst_meta, submitted


async def handle_resource_copymove(
    ctx: WebDavContext, request: web.Request, *, is_move: bool
) -> web.Response:
    """Handle `COPY` (RFC 4918 §9.8) or `MOVE` (RFC 4918 §9.9) for a single resource."""
    src_path = get_request_target(request).resource_path
    src_checks = (
        [(collection_href(src_path.collection_path), _UNBIND_PRIV)]
        if is_move
        else [(src_path.canonical, _READ_PRIV)]
    )
    await reject_unexpected_body(
        request, ctx, src_checks, HttpMethod.MOVE if is_move else HttpMethod.COPY
    )
    dest_segments, overwrite = parse_destination_and_overwrite(
        request, base_path=ctx.base_path
    )
    if not dest_segments:
        raise DavHttpError(400, "Bad Request: Destination cannot be root collection")
    if ctx.principal_store is not None and dest_segments[0] == "principals":
        raise DavHttpError(403, "Forbidden: Cannot copy or move into /principals/")
    dst_path = ResourcePath(path=segments_path(dest_segments))
    op = _CopyMoveOp(
        ctx, request, src_path, dst_path, Depth.ZERO, overwrite, is_move, False
    )
    async with ctx.locked_mutation() as mutations:
        src_res, dst_meta, submitted = await _validate_resource_copymove(
            op, src_path, dst_path
        )
        await op.check_policy(src_res, dst_meta)
        if isinstance(dst_meta, CollectionMeta) and (
            desc_errors := await collect_descendant_lock_errors(
                ctx,
                current_user(request),
                [dst_meta.path],
                (dst_meta.path.canonical,),
                submitted,
            )
        ):
            return _multistatus_error_response(ctx, desc_errors)
        if not is_move:
            await check_resource_copy_quota(
                ctx.store, ctx.quota_bytes, src_res, dst_meta
            )
        overwritten = await execute_resource_copymove(
            ctx,
            src_path,
            dst_path,
            dst_meta=dst_meta,
            overwrite=overwrite,
            is_move=is_move,
            mutations=mutations,
        )
        status = 204 if (overwritten or dst_meta is not None) else 201
        if parse_prefer_header(
            request
        ).return_mode == "representation" and await has_any_privilege(
            request, ctx, dst_path.canonical, (_READ_PRIV,)
        ):
            new_meta = await ctx.store.get_resource_meta(dst_path)
            if new_meta is not None:
                return await representation_response(
                    ctx.store,
                    dst_path,
                    new_meta,
                    status=200 if status == 204 else 201,
                    extra_headers=_NO_STORE,
                    base_path=ctx.base_path,
                )
    return web.Response(status=status, headers=_NO_STORE)


async def _reject_reserved_collection_copymove(
    ctx: WebDavContext,
    request: web.Request,
    src_coll: CollectionPath,
    dest_segments: list[str],
    *,
    depth: Depth,
    overwrite: bool,
    is_move: bool,
) -> None:
    src_parent = parent_collection(src_coll)
    src_href = collection_href(src_coll)
    await check_privileges(
        request,
        ctx,
        [(collection_href(src_parent), _UNBIND_PRIV)]
        if is_move
        else [(src_href, _READ_PRIV)],
    )
    if not dest_segments:
        mapped, dst_coll = True, CollectionPath(path="/")
    else:
        dst_coll = CollectionPath(path=segments_path(dest_segments))
        mapped = (
            dest_segments == ["principals"]
            or await principal_collection_exists(
                ctx.principal_store, f"{dst_coll.canonical}/"
            )
            or (dest_segments[0] in ctx.reserved_prefixes and len(dest_segments) >= 2)
        )

    await _check_dest_privileges(
        ctx,
        request,
        CollectionPath(path="/"),
        collection_href(dst_coll),
        dst_exists=mapped,
        is_move=is_move,
        is_collection=True,
    )
    src_meta = await ctx.store.get_collection_meta(src_coll)
    if src_meta is not None:
        auth = (src_href, collection_href(src_parent)) if is_move else (src_href,)
        await evaluate_if_header(request, ctx, src_href, authorized_paths=auth)
        if mapped and not overwrite:
            raise DavHttpError(
                412, "Precondition Failed: Destination exists and Overwrite is F"
            )
        if dest_segments and dest_segments[0] not in ctx.reserved_prefixes:
            await _CopyMoveOp(
                ctx, request, src_coll, dst_coll, depth, overwrite, is_move, True
            ).check_policy(src_meta, None)
    if not dest_segments:
        raise DavHttpError(403, "Forbidden: Cannot overwrite root collection")
    raise DavHttpError(403, f"Forbidden: Cannot copy or move into /{dest_segments[0]}/")


async def _validate_collection_paths(
    op: _CopyMoveOp,
    src_coll: CollectionPath,
    dst_coll: CollectionPath,
    src_parent: CollectionPath,
    dst_parent: CollectionPath,
) -> CollectionMeta:
    src_href = collection_href(src_coll)
    await check_privileges(
        op.request,
        op.ctx,
        [(collection_href(src_parent), _UNBIND_PRIV)]
        if op.is_move
        else [(src_href, _READ_PRIV)],
    )
    src_meta = await op.ctx.store.get_collection_meta(src_coll)
    if src_meta is None:
        if op.is_move:
            await check_bind_on_parent(op.request, op.ctx, dst_parent)
        auth = (src_href, collection_href(src_parent)) if op.is_move else (src_href,)
        await evaluate_if_header(op.request, op.ctx, src_href, authorized_paths=auth)
        raise DavHttpError(404, "Source Collection Not Found")
    if src_coll == dst_coll:
        if op.is_move:
            await check_bind_on_parent(op.request, op.ctx, dst_parent)
        raise DavHttpError(403, "Forbidden: Source and destination are identical")
    if is_descendant_or_self(
        dst_coll.canonical, src_coll.canonical
    ) or is_descendant_or_self(src_coll.canonical, dst_coll.canonical):
        await op.check_policy(src_meta, None)
        raise DavHttpError(
            403, "Forbidden: Cannot copy or move collection into overlapping path"
        )
    if await op.ctx.store.get_collection_meta(dst_parent) is None:
        await check_bind_on_parent(op.request, op.ctx, dst_parent)
        await op.check_policy(src_meta, None)
        raise DavHttpError(
            409, "Conflict: Destination intermediate collection does not exist"
        )
    return src_meta


async def _validate_collection_copymove(
    op: _CopyMoveOp, src_coll: CollectionPath, dst_coll: CollectionPath
) -> tuple[CollectionMeta, CollectionMeta | ResourceMeta | None, frozenset[str]]:
    src_parent, dst_parent = parent_collection(src_coll), parent_collection(dst_coll)
    src_meta = await _validate_collection_paths(
        op, src_coll, dst_coll, src_parent, dst_parent
    )
    dst_res_meta = await op.ctx.store.get_resource_meta(
        ResourcePath(path=dst_coll.canonical)
    )
    dst_meta: CollectionMeta | ResourceMeta | None = (
        dst_res_meta
        if dst_res_meta is not None
        else await op.ctx.store.get_collection_meta(dst_coll)
    )
    dst_href = (
        dst_coll.canonical if dst_res_meta is not None else collection_href(dst_coll)
    )

    submitted = await _finalize_guards(
        op,
        src_meta=src_meta,
        src_href=collection_href(src_coll),
        src_parent=src_parent,
        dst_href=dst_href,
        dst_parent=dst_parent,
        dst_exists=(dst_meta is not None),
        cross_kind_overwrite=(dst_res_meta is not None),
    )
    return src_meta, dst_meta, submitted


async def _reject_static_collection_copymove(
    ctx: WebDavContext, request: web.Request, *, is_move: bool
) -> CollectionPath:
    """Validate request body/privileges and forbid COPY/MOVE on `/` and `/principals/*`."""
    target = get_request_target(request)
    src_coll = target.collection_path
    src_href = collection_href(src_coll)
    is_static = src_coll.canonical == "/" or target.is_principal
    if is_static:
        src_checks = [(src_href, _UNBIND_PRIV if is_move else _READ_PRIV)]
    elif is_move:
        src_checks = [(collection_href(parent_collection(src_coll)), _UNBIND_PRIV)]
    else:
        src_checks = [(src_href, _READ_PRIV)]
    await reject_unexpected_body(
        request, ctx, src_checks, HttpMethod.MOVE if is_move else HttpMethod.COPY
    )
    if src_coll.canonical == "/":
        raise DavHttpError(403, "Forbidden: Cannot copy or move root collection")
    if target.is_principal:
        raise DavHttpError(403, "Forbidden: Cannot copy or move principal collection")
    return src_coll


async def handle_collection_copymove(
    ctx: WebDavContext, request: web.Request, *, is_move: bool
) -> web.Response:
    """Handle `COPY` (RFC 4918 §9.8.3) or `MOVE` (RFC 4918 §9.9.2) for a collection."""
    src_coll = await _reject_static_collection_copymove(ctx, request, is_move=is_move)
    depth = parse_depth_header(
        request,
        default=Depth.INFINITY,
        allowed=_DEPTH_INFINITY_ONLY if is_move else _DEPTH_COPY_ALLOWED,
    )
    dest_segments, overwrite = parse_destination_and_overwrite(
        request, base_path=ctx.base_path
    )
    if not dest_segments or (
        (ctx.principal_store is not None and dest_segments[0] == "principals")
        or dest_segments[0] in ctx.reserved_prefixes
    ):
        async with ctx.locked_transaction(write=False):
            await _reject_reserved_collection_copymove(
                ctx,
                request,
                src_coll,
                dest_segments,
                depth=depth,
                overwrite=overwrite,
                is_move=is_move,
            )
    dst_coll = CollectionPath(path=segments_path(dest_segments))
    op = _CopyMoveOp(ctx, request, src_coll, dst_coll, depth, overwrite, is_move, True)
    async with ctx.locked_mutation() as mutations:
        src_meta, dst_meta, submitted = await _validate_collection_copymove(
            op, src_coll, dst_coll
        )
        await op.check_policy(src_meta, dst_meta)
        desc_sources = [src_coll] if is_move else []
        if isinstance(dst_meta, CollectionMeta):
            desc_sources.append(dst_coll)
        desc_errors = await collect_descendant_lock_errors(
            ctx,
            current_user(request),
            desc_sources,
            (src_coll.canonical, dst_coll.canonical),
            submitted,
        )
        if not is_move and depth == Depth.INFINITY and ctx.acl_store is not None:
            await append_copy_read_errors(ctx, request, src_coll, desc_errors)
        if desc_errors:
            return _multistatus_error_response(ctx, desc_errors)
        if not is_move:
            await check_collection_copy_quota(
                ctx.store, ctx.quota_bytes, src_coll, dst_meta, depth=depth
            )
        overwritten = await execute_collection_copymove(
            ctx,
            src_coll,
            dst_coll,
            dst_meta=dst_meta,
            depth=depth,
            overwrite=overwrite,
            is_move=is_move,
            mutations=mutations,
        )
        status = 204 if (overwritten or dst_meta is not None) else 201
    return web.Response(status=status, headers=_NO_STORE)
