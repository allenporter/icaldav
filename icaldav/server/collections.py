"""Shared server collection hierarchy, ACL bind, and descendant lookup helpers."""

from __future__ import annotations

from collections.abc import Sequence

from aiohttp import web

from icaldav.engine.property_specs import load_calendar_resource_target
from icaldav.server.context import ServerContext
from icaldav.server.http import collection_ancestors
from icaldav.store.types import CalendarResource, CalendarStore, CollectionKind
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
from icaldav.webdav.server.http import DavHttpError
from icaldav.webdav.store.protocols import WebDavStore
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath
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


async def snapshot_calendar_resource_targets(
    ctx: ServerContext,
    resources: Sequence[CalendarResource],
    user_id: str | None,
    owner_href: str | None,
    *,
    include_props: bool,
    include_acl: bool,
    include_locks: bool,
) -> tuple[dict[str, WebDavResourceTarget], bool]:
    """Snapshot per-resource metadata inside the active read transaction."""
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


async def _ensure_root_or_principal_target(
    ctx: ServerContext,
    target_href: str,
    *,
    allow_ordinary: bool,
    allow_principal: bool,
) -> None:
    """Validate `/`, `/principals/`, or `/principals/<user>/` REPORT targets."""
    if target_href.startswith("/principals/") and target_href != "/principals/":
        if await ctx.principal_store.get_principal_by_path(target_href) is None:
            raise DavHttpError(404, "Collection not found")
        if not allow_principal:
            raise DavHttpError.from_dav_error(DAV, DavError.SUPPORTED_REPORT)
        return
    if not allow_ordinary:
        raise DavHttpError.from_dav_error(DAV, DavError.SUPPORTED_REPORT)
    if target_href not in ("/", "/principals/"):
        raise DavHttpError(404, "Collection not found")


async def ensure_report_target(
    ctx: ServerContext,
    webdav_store: WebDavStore,
    target_href: str,
    collection_id: str,
    resource_id: str = "",
    *,
    allow_ordinary: bool = True,
    allow_principal: bool = False,
) -> None:
    """Raise 404 for missing targets and 403 `DAV:supported-report` for unsupported target kinds."""
    if resource_id:
        res_path = ResourcePath(path=f"/{collection_id}/{resource_id}")
        if await webdav_store.get_resource_meta(res_path) is None:
            raise DavHttpError(404, "Resource not found")
        raise DavHttpError.from_dav_error(DAV, DavError.SUPPORTED_REPORT)
    if collection_id:
        coll = CollectionPath(path=f"/{collection_id}")
        coll_kind = await ctx.store.get_collection_kind(coll)
        if coll_kind is None:
            raise DavHttpError(404, "Collection not found")
        if not allow_ordinary and coll_kind == CollectionKind.COLLECTION:
            raise DavHttpError.from_dav_error(DAV, DavError.SUPPORTED_REPORT)
        return
    await _ensure_root_or_principal_target(
        ctx,
        target_href,
        allow_ordinary=allow_ordinary,
        allow_principal=allow_principal,
    )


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
