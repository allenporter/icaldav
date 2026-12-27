"""Shared COPY/MOVE lock-scope, destination-privilege, policy, and 207 error helpers."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from aiohttp import web

from icaldav.webdav.protocol import DAV, DavPrivilege, Depth, HttpHeader
from icaldav.webdav.server.access import check_privileges, collection_href
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.http import DavHttpError, xml_response
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
)
from icaldav.webdav.xml.error import (
    MultiStatusErrorEntry,
    build_error_multistatus_xml,
)

_UNBIND_PRIV = PropertyTag(DAV, DavPrivilege.UNBIND)
_WRITE_CONTENT_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_CONTENT)
_WRITE_PROPS_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES)
_NO_STORE: dict[str, str] = {HttpHeader.CACHE_CONTROL: "no-store"}


def copymove_lock_scopes(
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
    """Return `(authorized_paths, lock_scope_paths)` for collection or resource COPY/MOVE."""
    src_p_h = collection_href(src_parent)
    dst_p_h = collection_href(dst_parent)
    if is_move:
        return (
            (src_href, src_p_h, dst_href, dst_p_h),
            (
                src_canonical,
                src_parent.canonical,
                dst_canonical,
                dst_parent.canonical,
            ),
        )
    if dst_exists and not cross_kind_overwrite:
        return (src_href, dst_href), (dst_canonical,)
    # New bindings and cross-kind COPY overwrites modify dst_parent membership (RFC 4918 §7, §7.4).
    return (src_href, dst_href, dst_p_h), (dst_canonical, dst_parent.canonical)


async def check_copymove_dest_privileges(
    ctx: WebDavContext,
    request: web.Request,
    dst_parent: CollectionPath,
    dst_href: str,
    *,
    dst_exists: bool,
    is_move: bool,
    check_bind_on_parent: Callable[[], Awaitable[None]],
    check_move_bind: bool,
) -> None:
    """Enforce RFC 3744 destination bind/unbind/write privileges for COPY or MOVE."""
    dst_parent_h = collection_href(dst_parent)
    if is_move:
        if check_move_bind:
            await check_bind_on_parent()
        if dst_exists:
            await check_privileges(request, ctx, [(dst_parent_h, _UNBIND_PRIV)])
        return
    if not dst_exists:
        await check_bind_on_parent()
        return
    try:
        await check_privileges(
            request,
            ctx,
            [
                (dst_href, _WRITE_CONTENT_PRIV),
                (dst_href, _WRITE_PROPS_PRIV),
            ],
        )
    except DavHttpError:
        await check_bind_on_parent()
        raise


async def check_copymove_policy(
    ctx: WebDavContext,
    request: web.Request,
    src: CollectionPath | ResourcePath,
    dst: CollectionPath | ResourcePath,
    *,
    is_collection: bool,
    depth: Depth,
    overwrite: bool,
    is_move: bool,
    src_meta: CollectionMeta | ResourceMeta,
    dst_meta: CollectionMeta | ResourceMeta | None,
) -> None:
    """Dispatch `policy.check_move` or `policy.check_copy` for a collection or resource."""
    if is_move:
        await ctx.policy.check_move(
            request,
            src,
            dst,
            is_collection=is_collection,
            overwrite=overwrite,
            src_meta=src_meta,
            dst_meta=dst_meta,
        )
        return
    await ctx.policy.check_copy(
        request,
        src,
        dst,
        is_collection=is_collection,
        depth=depth,
        overwrite=overwrite,
        src_meta=src_meta,
        dst_meta=dst_meta,
    )


def copymove_multistatus_error_response(
    ctx: WebDavContext, errors: list[MultiStatusErrorEntry]
) -> web.Response:
    """Build a 207 Multi-Status error response for COPY/MOVE descendant lock/ACL errors."""
    return xml_response(
        build_error_multistatus_xml(errors, base_path=ctx.base_path),
        status=207,
        headers=_NO_STORE,
    )
