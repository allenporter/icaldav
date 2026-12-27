"""Shared server collection hierarchy, ACL bind, and descendant lookup helpers."""

from __future__ import annotations

from collections.abc import Sequence

from aiohttp import web

from icaldav.engine.property_specs import load_calendar_resource_target
from icaldav.engine.reports import calendar_query_metadata_flags
from icaldav.server.context import ServerContext
from icaldav.server.http import collection_ancestors
from icaldav.store.types import CalendarResource, CalendarStore, CollectionKind
from icaldav.webdav.engine.models import PropfindMode
from icaldav.webdav.engine.principals import resolve_caller_principal_and_groups
from icaldav.webdav.engine.property_specs import WebDavResourceTarget
from icaldav.webdav.protocol import DavError
from icaldav.webdav.server.access import (
    check_privileges,
    collection_href,
    filter_hrefs_by_privileges,
    has_any_privilege,
)
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.http import DavHttpError, RequestTarget
from icaldav.webdav.store.types import CollectionPath, PropertyTag
from icaldav.webdav.xml.namespaces import DAV, DavPrivilege

_BIND_PRIV = PropertyTag(DAV, DavPrivilege.BIND)


async def has_calendar_ancestor(store: CalendarStore, coll: CollectionPath) -> bool:
    """Return True iff `coll` or any non-root ancestor is a calendar collection."""
    for candidate in (*collection_ancestors(coll), coll):
        if candidate.canonical == "/":
            continue
        if await store.get_collection_kind(candidate) == CollectionKind.CALENDAR:
            return True
    return False


async def list_descendant_collections(
    store: CalendarStore, parent: CollectionPath
) -> list[CollectionPath]:
    """Return sorted descendant collections strictly beneath `parent`."""
    all_colls = await store.list_collections()
    if parent.canonical == "/":
        return [coll for coll in all_colls if coll.canonical != "/"]
    prefix = f"{parent.canonical}/"
    return [coll for coll in all_colls if coll.canonical.startswith(prefix)]


async def has_child_collections(store: CalendarStore, coll: CollectionPath) -> bool:
    """Return True iff `coll` contains any descendant collections."""
    return bool(await list_descendant_collections(store, coll))


async def filter_collection_resources(
    request: web.Request,
    ctx: ServerContext,
    webdav_ctx: WebDavContext,
    coll: CollectionPath,
    privileges: Sequence[PropertyTag],
    *,
    require_all: bool = False,
) -> list[CalendarResource]:
    """Return child resources in `coll` for which the caller satisfies `privileges`."""
    resources = await ctx.store.get_resources(coll)
    allowed = await filter_hrefs_by_privileges(
        request,
        webdav_ctx,
        (res.href for res in resources),
        privileges,
        require_all=require_all,
    )
    return [res for res in resources if res.href in allowed]


async def check_bind_on_parent(
    request: web.Request,
    ctx: ServerContext,
    webdav_ctx: WebDavContext,
    parent: CollectionPath,
) -> CollectionKind | None:
    """Enforce `DAV:bind` on `parent` without leaking private parent existence.

    Callers with delegated `DAV:bind` on an existing ordinary parent succeed even
    without `DAV:bind` on `/`; callers lacking it are checked against `/` first
    so unauthorized probes match missing-parent `403 <D:href>/</D:href>` responses.
    """
    if parent.canonical == "/":
        await check_privileges(request, webdav_ctx, [("/", _BIND_PRIV)])
        return CollectionKind.COLLECTION
    parent_kind = await ctx.store.get_collection_kind(parent)
    if parent_kind is None:
        await check_privileges(request, webdav_ctx, [("/", _BIND_PRIV)])
        return None
    parent_href = collection_href(parent)
    if parent_kind == CollectionKind.COLLECTION and await has_any_privilege(
        request, webdav_ctx, parent_href, (_BIND_PRIV,)
    ):
        return parent_kind
    await check_privileges(
        request, webdav_ctx, [("/", _BIND_PRIV), (parent_href, _BIND_PRIV)]
    )
    return parent_kind


def mkcol_if_auth_paths(
    target_path: str, parent: CollectionPath, parent_kind: CollectionKind | None
) -> tuple[str, str]:
    """Return `If`-header authorized paths using `/` when `parent` does not exist."""
    return (target_path, collection_href(parent) if parent_kind is not None else "/")


async def snapshot_report_targets(
    ctx: ServerContext,
    resources: Sequence[CalendarResource] | None,
    requested_props: Sequence[PropertyTag],
    user_id: str | None,
    owner_href: str | None,
    *,
    prop_mode: PropfindMode = PropfindMode.PROP,
) -> tuple[dict[str, WebDavResourceTarget] | None, bool | None]:
    """Snapshot per-resource metadata inside the active read transaction when needed."""
    if not resources:
        return None, None
    if prop_mode != PropfindMode.PROP:
        include_props, include_acl, include_locks = True, True, True
    else:
        include_props, include_acl, include_locks = calendar_query_metadata_flags(
            requested_props
        )
        if not (include_props or include_acl or include_locks):
            return None, None
    caller_known, caller, caller_groups = await resolve_caller_principal_and_groups(
        ctx.principal_store, user_id
    )
    targets = {
        res.href: await load_calendar_resource_target(
            ctx.store,
            res,
            caller=caller,
            owner_href=owner_href,
            include_props=include_props,
            include_acl=include_acl,
            include_locks=include_locks,
            principal_groups=caller_groups,
        )
        for res in resources
    }
    return targets, caller_known


async def require_calendar_collection(
    ctx: ServerContext, target: RequestTarget | None, target_href: str
) -> CollectionPath:
    """Validate that the request target is an existing calendar collection (404 / 403)."""
    if target is None or target.is_principal or not target.segments:
        if (
            target_href.startswith("/principals/")
            and target_href != "/principals/"
            and await ctx.principal_store.get_principal_by_path(target_href) is None
        ):
            raise DavHttpError(404, "Collection not found")
        raise DavHttpError.from_dav_error(DAV, DavError.SUPPORTED_REPORT)
    coll = target.collection_path
    coll_kind = await ctx.store.get_collection_kind(coll)
    if coll_kind is None:
        raise DavHttpError(404, "Collection not found")
    if coll_kind != CollectionKind.CALENDAR:
        raise DavHttpError.from_dav_error(DAV, DavError.SUPPORTED_REPORT)
    return coll


async def collect_calendar_resources_under(
    request: web.Request,
    ctx: ServerContext,
    webdav_ctx: WebDavContext,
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
        webdav_ctx,
        (collection_href(coll) for coll in calendar_colls),
        privileges,
    )
    collected: list[tuple[CollectionPath, list[CalendarResource]]] = []
    for coll in calendar_colls:
        if collection_href(coll) not in allowed_coll_hrefs:
            continue
        resources = await filter_collection_resources(
            request, ctx, webdav_ctx, coll, privileges
        )
        if resources:
            collected.append((coll, resources))
    return collected
