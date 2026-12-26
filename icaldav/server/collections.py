"""Shared server collection hierarchy, ACL bind, and descendant lookup helpers."""

from __future__ import annotations

from collections.abc import Sequence

from aiohttp import web

from icaldav.engine.collections import (
    list_child_collections,
    list_descendant_collections,
)
from icaldav.server.access import (
    check_privileges,
    collection_href,
    filter_collection_paths,
    filter_collection_resources,
    filter_hrefs_by_privileges,
    has_any_privilege,
)
from icaldav.server.context import ServerContext
from icaldav.server.http import DavHttpError, collection_ancestors, parent_collection
from icaldav.store.types import CalendarResource, CalendarStore, CollectionKind
from icaldav.webdav.protocol import HttpHeader, HttpMethod
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath
from icaldav.webdav.xml.namespaces import DAV, DavPrivilege

_BIND_PRIV = PropertyTag(DAV, DavPrivilege.BIND)
_ALLOW_RESOURCE = ", ".join(
    (
        HttpMethod.OPTIONS,
        HttpMethod.GET,
        HttpMethod.HEAD,
        HttpMethod.PUT,
        HttpMethod.DELETE,
        HttpMethod.PROPFIND,
        HttpMethod.PROPPATCH,
        HttpMethod.COPY,
        HttpMethod.MOVE,
        HttpMethod.REPORT,
        HttpMethod.ACL,
        HttpMethod.LOCK,
        HttpMethod.UNLOCK,
    )
)


async def raise_mkcol_parent_error(
    request: web.Request,
    ctx: ServerContext,
    coll: CollectionPath,
    parent: CollectionPath,
    parent_kind: CollectionKind | None,
    segments: list[str],
) -> None:
    """Raise the appropriate 403/405/409 error when MKCOL targets a disallowed parent."""
    if parent_kind is None:
        if len(segments) >= 2:
            # Enforce DAV:bind on the enclosing calendar before probing a child
            # resource so unauthorized callers cannot distinguish existing
            # resources from missing sibling paths.
            grandparent = parent_collection(parent)
            if (
                grandparent.canonical != "/"
                and await ctx.store.get_collection_kind(grandparent)
                == CollectionKind.CALENDAR
            ):
                await check_privileges(
                    request, ctx, [(collection_href(grandparent), _BIND_PRIV)]
                )
            if (
                await ctx.store.get_resource(ResourcePath(path=parent.canonical))
                is not None
            ):
                raise DavHttpError(
                    403, "Parent resource cannot accept collection members"
                )
        raise DavHttpError(409, "Conflict: Parent collection does not exist")
    if (
        parent_kind == CollectionKind.CALENDAR
        and await ctx.store.get_resource(ResourcePath(path=coll.canonical)) is not None
    ):
        raise DavHttpError(
            405, "Resource already exists", headers={HttpHeader.ALLOW: _ALLOW_RESOURCE}
        )
    raise DavHttpError(403, "Parent collection cannot accept collection members")


async def has_calendar_ancestor(store: CalendarStore, coll: CollectionPath) -> bool:
    """Return True iff `coll` or any non-root ancestor is a calendar collection."""
    for candidate in (*collection_ancestors(coll), coll):
        if candidate.canonical == "/":
            continue
        if await store.get_collection_kind(candidate) == CollectionKind.CALENDAR:
            return True
    return False


async def has_child_collections(store: CalendarStore, coll: CollectionPath) -> bool:
    """Return True iff `coll` contains any descendant collections."""
    return bool(await list_descendant_collections(store, coll))


async def check_bind_on_parent(
    request: web.Request,
    ctx: ServerContext,
    parent: CollectionPath,
) -> CollectionKind | None:
    """Enforce `DAV:bind` on `parent` without leaking private parent existence.

    Callers with delegated `DAV:bind` on an existing ordinary parent succeed even
    without `DAV:bind` on `/`; callers lacking it are checked against `/` first
    so unauthorized probes match missing-parent `403 <D:href>/</D:href>` responses.
    """
    if parent.canonical == "/":
        await check_privileges(request, ctx, [("/", _BIND_PRIV)])
        return CollectionKind.COLLECTION
    parent_kind = await ctx.store.get_collection_kind(parent)
    if parent_kind is None:
        await check_privileges(request, ctx, [("/", _BIND_PRIV)])
        return None
    parent_href = collection_href(parent)
    if parent_kind == CollectionKind.COLLECTION and await has_any_privilege(
        request, ctx, parent_href, (_BIND_PRIV,)
    ):
        return parent_kind
    await check_privileges(request, ctx, [("/", _BIND_PRIV), (parent_href, _BIND_PRIV)])
    return parent_kind


def mkcol_if_auth_paths(
    target_path: str, parent: CollectionPath, parent_kind: CollectionKind | None
) -> tuple[str, str]:
    """Return `If`-header authorized paths using `/` when `parent` does not exist."""
    return (target_path, collection_href(parent) if parent_kind is not None else "/")


def copymove_auth_and_lock_scopes(
    src_coll: CollectionPath,
    src_parent: CollectionPath,
    dst_coll: CollectionPath,
    dst_parent: CollectionPath,
    *,
    dst_exists: bool,
    is_move: bool,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return `(authorized_paths, lock_scope_paths)` for collection COPY/MOVE."""
    src_href = collection_href(src_coll)
    src_parent_href = collection_href(src_parent)
    dst_href = collection_href(dst_coll)
    dst_parent_href = collection_href(dst_parent)
    if is_move:
        return (
            (src_href, dst_href, src_parent_href, dst_parent_href),
            (
                src_parent.canonical,
                dst_parent.canonical,
                src_coll.canonical,
                dst_coll.canonical,
            ),
        )
    if dst_exists:
        return (src_href, dst_href), (dst_coll.canonical,)
    return (
        (src_href, dst_href, dst_parent_href),
        (dst_parent.canonical, dst_coll.canonical),
    )


async def is_valid_copymove_dest(
    store: CalendarStore,
    src_segments: list[str],
    dest_segments: list[str],
    dst_parent: CollectionPath,
) -> bool:
    """Return True iff `dst_parent` exists, is non-calendar-nested, and is outside `src`."""
    if dest_segments[: len(src_segments)] == src_segments:
        return False
    if dst_parent.canonical == "/":
        return True
    if await store.get_collection_kind(dst_parent) is None:
        return False
    return not await has_calendar_ancestor(store, dst_parent)


async def load_expand_depth_targets(
    request: web.Request,
    ctx: ServerContext,
    target_href: str,
    required_privs: tuple[PropertyTag, ...],
    *,
    is_collection_depth1: bool,
) -> tuple[list[CalendarResource] | None, list[CollectionPath] | None]:
    """Load ACL-filtered child resources or collections for Depth: 1 expand-property."""
    if not is_collection_depth1:
        return None, None
    target_coll = CollectionPath(path=target_href.rstrip("/") or "/")
    coll_kind = await ctx.store.get_collection_kind(target_coll)
    if coll_kind == CollectionKind.CALENDAR:
        return (
            await filter_collection_resources(
                request, ctx, target_coll, required_privs, require_all=True
            ),
            None,
        )
    if coll_kind == CollectionKind.COLLECTION:
        return (
            None,
            await filter_collection_paths(
                request,
                ctx,
                await list_child_collections(ctx.store, target_coll),
                required_privs,
                require_all=True,
            ),
        )
    return None, None


async def collect_calendar_resources_under(
    request: web.Request,
    ctx: ServerContext,
    root: CollectionPath | None,
    privileges: Sequence[PropertyTag],
) -> list[tuple[CollectionPath, list[CalendarResource]]]:
    """Load authorized descendant calendar resources beneath `root` (or `/` when None)."""
    candidates = await list_descendant_collections(
        ctx.store, root or CollectionPath(path="/")
    )
    calendar_colls = [
        coll
        for coll in candidates
        if await ctx.store.get_collection_kind(coll) == CollectionKind.CALENDAR
    ]
    allowed_coll_hrefs = await filter_hrefs_by_privileges(
        request,
        ctx,
        (collection_href(coll) for coll in calendar_colls),
        privileges,
    )
    collected: list[tuple[CollectionPath, list[CalendarResource]]] = []
    for coll in calendar_colls:
        if collection_href(coll) not in allowed_coll_hrefs:
            continue
        resources = await filter_collection_resources(request, ctx, coll, privileges)
        if resources:
            collected.append((coll, resources))
    return collected
