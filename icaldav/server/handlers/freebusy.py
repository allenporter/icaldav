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
from icaldav.protocol import CALENDAR_CONTENT_TYPE
from icaldav.server.collections import (
    collect_calendar_resources_under,
    filter_collection_resources,
)
from icaldav.server.context import ServerContext
from icaldav.server.http import dav_error_response, parse_depth_header
from icaldav.store.types import CollectionKind
from icaldav.webdav.protocol import DavError, Depth
from icaldav.webdav.server.access import (
    canonical_target_href,
    collection_href,
    has_any_privilege,
)
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.locks import evaluate_if_header
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath
from icaldav.webdav.xml.namespaces import DAV, DavPrivilege
from icaldav.xml.namespaces import CALDAV, CalDavPrivilege
from icaldav.xml.report import parse_free_busy_query

_FREE_BUSY_PRIVS = (
    PropertyTag(CALDAV, CalDavPrivilege.READ_FREE_BUSY),
    PropertyTag(DAV, DavPrivilege.READ),
)


def _expansion_limit_response() -> web.Response:
    """Return 507 Insufficient Storage with `<D:error><D:number-of-matches-within-limits/></D:error>`."""
    return dav_error_response(DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS, status=507)


def _calendar_response(ics_body: str) -> web.Response:
    """Return a 200 OK `text/calendar` response."""
    return web.Response(
        status=200,
        text=ics_body,
        content_type=CALENDAR_CONTENT_TYPE,
        charset="utf-8",
    )


async def _handle_leaf_free_busy(
    ctx: ServerContext,
    webdav_ctx: WebDavContext,
    request: web.Request,
    collection_id: str,
    resource_id: str,
    body_bytes: bytes,
) -> web.Response:
    """Return 404 for missing/unauthorized leaf resources and 403 when authorized (RFC 4791 §7.10)."""
    res_path = ResourcePath(path=f"/{collection_id}/{resource_id}")
    if await webdav_ctx.store.get_resource_meta(res_path) is None:
        return web.Response(status=404, text="Resource not found")
    if not await has_any_privilege(
        request, webdav_ctx, res_path.canonical, _FREE_BUSY_PRIVS
    ):
        return web.Response(status=404, text="Resource not found")
    try:
        parse_free_busy_query(body_bytes)
    except ValueError as err:
        return web.Response(status=400, text=str(err))
    await evaluate_if_header(
        request, webdav_ctx, res_path.canonical, authorized_paths=()
    )
    if (
        await ctx.store.get_collection_kind(res_path.collection_path)
        != CollectionKind.CALENDAR
    ):
        return dav_error_response(DAV, DavError.SUPPORTED_REPORT)
    return web.Response(
        status=403,
        text="CALDAV:free-busy-query REPORT cannot be run on a calendar object resource",
    )


async def _evaluate_free_busy_response(
    ctx: ServerContext,
    webdav_ctx: WebDavContext,
    request: web.Request,
    coll: CollectionPath | None,
    query: FreeBusyQuery,
    depth: Depth,
    *,
    is_rollup: bool = False,
) -> web.Response:
    """Validate time-range bounds before loading resources and build the VFREEBUSY response."""
    try:
        parse_time_range(
            query.time_range, require_both=True, max_span=MAX_EXPANSION_RANGE
        )
        if coll is None or is_rollup:
            # Immediate children of `/` or ordinary collections are collections, so only
            # Depth:infinity reaches descendant calendar events.
            collections = (
                await collect_calendar_resources_under(
                    request, ctx, webdav_ctx, coll, _FREE_BUSY_PRIVS
                )
                if depth == Depth.INFINITY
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
                if depth == Depth.ZERO
                else await filter_collection_resources(
                    request, ctx, webdav_ctx, coll, _FREE_BUSY_PRIVS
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
    ctx: ServerContext,
    webdav_ctx: WebDavContext,
    request: web.Request,
    body_bytes: bytes,
) -> web.Response:
    """Handle free-busy-query on root `/`, `/principals/`, and principal resources."""
    target_href = canonical_target_href(request)
    is_principal = target_href not in ("/", "/principals/")
    if (
        is_principal
        and await ctx.principal_store.get_principal_by_path(target_href) is None
    ):
        return web.Response(status=404, text="Collection not found")
    if not await has_any_privilege(request, webdav_ctx, target_href, _FREE_BUSY_PRIVS):
        return web.Response(status=404, text="Collection not found")
    depth = parse_depth_header(request)
    try:
        query = parse_free_busy_query(body_bytes)
    except ValueError as err:
        return web.Response(status=400, text=str(err))
    await evaluate_if_header(request, webdav_ctx, target_href, authorized_paths=())
    if is_principal:
        return dav_error_response(DAV, DavError.SUPPORTED_REPORT)
    effective_depth = Depth.ZERO if target_href == "/principals/" else depth
    return await _evaluate_free_busy_response(
        ctx, webdav_ctx, request, None, query, effective_depth
    )


async def handle_free_busy_query(
    ctx: ServerContext,
    webdav_ctx: WebDavContext,
    request: web.Request,
    collection_id: str,
    resource_id: str,
    body_bytes: bytes,
) -> web.Response:
    """Evaluate a CALDAV:free-busy-query REPORT (RFC 4791 §7.10)."""
    if resource_id:
        # RFC 4918 §10.2: ignore Depth on non-collection leaf targets.
        return await _handle_leaf_free_busy(
            ctx, webdav_ctx, request, collection_id, resource_id, body_bytes
        )

    if not collection_id:
        return await _handle_root_or_principal_free_busy(
            ctx, webdav_ctx, request, body_bytes
        )

    coll = CollectionPath(path=f"/{collection_id}")
    coll_kind = await ctx.store.get_collection_kind(coll)
    if coll_kind is None:
        return web.Response(status=404, text="Collection not found")

    # RFC 4791 §7.10 opacity: return 404 rather than 403 when the caller
    # lacks read-free-busy / read privilege on the target collection.
    target_href = collection_href(coll)
    if not await has_any_privilege(request, webdav_ctx, target_href, _FREE_BUSY_PRIVS):
        return web.Response(status=404, text="Collection not found")
    depth = parse_depth_header(request)
    try:
        query = parse_free_busy_query(body_bytes)
    except ValueError as err:
        return web.Response(status=400, text=str(err))
    await evaluate_if_header(request, webdav_ctx, target_href, authorized_paths=())

    return await _evaluate_free_busy_response(
        ctx,
        webdav_ctx,
        request,
        coll,
        query,
        depth,
        is_rollup=(coll_kind == CollectionKind.COLLECTION),
    )
