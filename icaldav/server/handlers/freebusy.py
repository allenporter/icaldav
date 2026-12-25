"""Server handler for CALDAV:free-busy-query REPORT (RFC 4791 §7.10)."""

from __future__ import annotations

from aiohttp import web

from icaldav.engine.filter import (
    MAX_EXPANSION_RANGE,
    ExpansionLimitError,
    parse_time_range,
)
from icaldav.engine.models import FreeBusyQuery
from icaldav.engine.reports import (
    evaluate_free_busy_collections,
    evaluate_free_busy_query,
)
from icaldav.server.access import (
    canonical_target_href,
    collection_href,
    filter_collection_resources,
    filter_hrefs_by_privileges,
    has_any_privilege,
)
from icaldav.server.context import ServerContext
from icaldav.server.http import dav_error_response, parse_depth_header
from icaldav.store.types import (
    CalendarResource,
    CollectionKind,
    CollectionPath,
    PropertyTag,
    ResourcePath,
)
from icaldav.xml.namespaces import CALDAV, DAV, CalDavPrivilege, DavPrivilege
from icaldav.xml.report import parse_free_busy_query

_FREE_BUSY_PRIVS = (
    PropertyTag(CALDAV, CalDavPrivilege.READ_FREE_BUSY),
    PropertyTag(DAV, DavPrivilege.READ),
)


def _expansion_limit_response() -> web.Response:
    """Return 507 Insufficient Storage with `<D:error><D:number-of-matches-within-limits/></D:error>`."""
    return dav_error_response(DAV, "number-of-matches-within-limits", status=507)


def _calendar_response(ics_body: str) -> web.Response:
    """Return a 200 OK `text/calendar` response."""
    return web.Response(
        status=200, text=ics_body, content_type="text/calendar", charset="utf-8"
    )


async def _handle_leaf_free_busy(
    ctx: ServerContext, request: web.Request, collection_id: str, resource_id: str
) -> web.Response:
    """Return 404 for missing/unauthorized leaf resources and 403 when authorized (RFC 4791 §7.10)."""
    res_path = ResourcePath.parse(f"/{collection_id}/{resource_id}")
    if await ctx.store.get_resource(res_path) is None:
        return web.Response(status=404, text="Resource not found")
    if not await has_any_privilege(request, ctx, res_path.canonical, _FREE_BUSY_PRIVS):
        return web.Response(status=404, text="Resource not found")
    return web.Response(
        status=403,
        text="CALDAV:free-busy-query REPORT cannot be run on a calendar object resource",
    )


async def _collect_root_calendar_resources(
    ctx: ServerContext, request: web.Request
) -> list[tuple[CollectionPath, list[CalendarResource]]]:
    """Load authorized child calendar resources for root Depth:infinity rollup."""
    all_colls = await ctx.store.list_collections()
    calendar_colls = [
        coll
        for coll in all_colls
        if coll.canonical != "/"
        and await ctx.store.get_collection_kind(coll) == CollectionKind.CALENDAR
    ]
    allowed_coll_hrefs = await filter_hrefs_by_privileges(
        request,
        ctx,
        (collection_href(coll) for coll in calendar_colls),
        _FREE_BUSY_PRIVS,
    )
    collected: list[tuple[CollectionPath, list[CalendarResource]]] = []
    for coll in calendar_colls:
        if collection_href(coll) not in allowed_coll_hrefs:
            continue
        resources = await filter_collection_resources(
            request, ctx, coll, _FREE_BUSY_PRIVS
        )
        if resources:
            collected.append((coll, resources))
    return collected


async def _evaluate_free_busy_response(
    ctx: ServerContext,
    request: web.Request,
    coll: CollectionPath | None,
    query: FreeBusyQuery,
    depth: str,
) -> web.Response:
    """Validate time-range bounds before loading resources and build the VFREEBUSY response."""
    try:
        parse_time_range(
            query.time_range, require_both=True, max_span=MAX_EXPANSION_RANGE
        )
        if coll is None:
            # Immediate children of '/' are collections, so only Depth:infinity reaches events.
            collections = (
                await _collect_root_calendar_resources(ctx, request)
                if depth == "infinity"
                else ()
            )
            ics_body = await evaluate_free_busy_collections(
                ctx.store,
                collections,
                query,
                max_instances=ctx.max_free_busy_instances,
            )
        else:
            allowed_resources = (
                None
                if depth == "0"
                else await filter_collection_resources(
                    request, ctx, coll, _FREE_BUSY_PRIVS
                )
            )
            ics_body = await evaluate_free_busy_query(
                ctx.store,
                coll,
                query,
                depth=depth,
                resources=allowed_resources,
                max_instances=ctx.max_free_busy_instances,
            )
    except ExpansionLimitError:
        return _expansion_limit_response()
    except ValueError as err:
        return web.Response(status=400, text=str(err))

    return _calendar_response(ics_body)


async def _handle_root_or_principal_free_busy(
    ctx: ServerContext, request: web.Request, query: FreeBusyQuery, depth: str
) -> web.Response:
    """Handle free-busy-query on root `/`, `/principals/`, and principal resources."""
    target_href = canonical_target_href(request)
    is_principal = target_href not in ("/", "/principals/")
    if (
        is_principal
        and await ctx.principal_store.get_principal_by_path(target_href) is None
    ):
        return web.Response(status=404, text="Collection not found")
    if not await has_any_privilege(request, ctx, target_href, _FREE_BUSY_PRIVS):
        return web.Response(status=404, text="Collection not found")
    if is_principal:
        return dav_error_response(DAV, "supported-report")
    effective_depth = "0" if target_href == "/principals/" else depth
    return await _evaluate_free_busy_response(
        ctx, request, None, query, effective_depth
    )


async def handle_free_busy_query(
    ctx: ServerContext,
    request: web.Request,
    collection_id: str,
    resource_id: str,
    body_bytes: bytes,
) -> web.Response:
    """Evaluate a CALDAV:free-busy-query REPORT (RFC 4791 §7.10)."""
    depth = parse_depth_header(request)
    try:
        query = parse_free_busy_query(body_bytes)
    except ValueError as err:
        return web.Response(status=400, text=str(err))

    if resource_id:
        return await _handle_leaf_free_busy(ctx, request, collection_id, resource_id)

    if not collection_id:
        return await _handle_root_or_principal_free_busy(ctx, request, query, depth)

    coll = CollectionPath.parse(f"/{collection_id}")
    if await ctx.store.get_collection_kind(coll) is None:
        return web.Response(status=404, text="Collection not found")

    # RFC 4791 §7.10 opacity: return 404 rather than 403 when the caller
    # lacks read-free-busy / read privilege on the target collection.
    if not await has_any_privilege(
        request, ctx, collection_href(coll), _FREE_BUSY_PRIVS
    ):
        return web.Response(status=404, text="Collection not found")

    return await _evaluate_free_busy_response(ctx, request, coll, query, depth)
