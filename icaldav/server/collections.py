"""Shared server collection hierarchy, target snapshot, and descendant lookup helpers."""

from __future__ import annotations

from collections.abc import AsyncGenerator, Sequence
from contextlib import asynccontextmanager
from datetime import UTC, tzinfo

from aiohttp import web

from icaldav.engine.calendar_data import CalendarDataSpec
from icaldav.engine.property_specs import load_calendar_resource_target
from icaldav.engine.reports import (
    calendar_query_metadata_flags,
    resolve_collection_default_tz,
)
from icaldav.server.context import ServerContext
from icaldav.server.http import collection_ancestors
from icaldav.store.types import CalendarResource, CalendarStore, CollectionKind
from icaldav.webdav.engine.models import PropfindMode
from icaldav.webdav.engine.paths import collection_href
from icaldav.webdav.engine.principals import resolve_caller_principal_and_groups
from icaldav.webdav.engine.property_specs import WebDavResourceTarget
from icaldav.webdav.protocol import DAV, DavError
from icaldav.webdav.server.access import (
    check_privileges,
    current_user,
    filter_hrefs_by_privileges,
    resolve_owner_href,
)
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.http import DavHttpError, RequestTarget
from icaldav.webdav.store.types import CollectionPath, PropertyTag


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


@asynccontextmanager
async def report_read_transaction(
    ctx: ServerContext,
    webdav_ctx: WebDavContext,
    request: web.Request,
    target_href: str,
    required_privs: Sequence[PropertyTag],
) -> AsyncGenerator[tuple[str | None, str | None]]:
    """Resolve caller/owner identity, open a read transaction, and enforce `required_privs`."""
    user_id = current_user(request)
    owner_href = await resolve_owner_href(webdav_ctx)
    async with ctx.store.transaction(write=False):
        await check_privileges(
            request, webdav_ctx, [(target_href, priv) for priv in required_privs]
        )
        yield user_id, owner_href


async def resolve_report_default_tz(
    ctx: ServerContext,
    coll: CollectionPath,
    spec: CalendarDataSpec | None,
) -> tzinfo:
    """Return the collection default timezone when `spec` needs timezone expansion, else UTC."""
    if spec is None or not spec.needs_timezone:
        return UTC
    return await resolve_collection_default_tz(ctx.store, coll)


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
