"""Server handler for RFC 4791 §7.9 `<CALDAV:calendar-multiget>` REPORT."""

from __future__ import annotations

from datetime import UTC, tzinfo

from aiohttp import web

from icaldav.engine.calendar_data import CalendarDataSpec
from icaldav.engine.filter import ExpansionLimitError
from icaldav.engine.models import CalendarMultigetQuery
from icaldav.engine.reports import (
    calendar_query_metadata_flags,
    calendar_query_props,
    fetch_multiget_resources,
    project_calendar_resources,
    resolve_collection_default_tz,
    resolve_multiget_resource_path,
)
from icaldav.server.collections import (
    ensure_report_target,
    snapshot_calendar_resource_targets,
)
from icaldav.server.context import ServerContext
from icaldav.server.handlers.sync import validate_calendar_data_spec_http
from icaldav.server.http import (
    expansion_limit_response,
    multistatus_response,
)
from icaldav.store.types import CalendarResource, CollectionKind
from icaldav.webdav.engine.models import (
    PropfindMode,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.engine.property_specs import WebDavResourceTarget
from icaldav.webdav.protocol import DavError
from icaldav.webdav.server.access import (
    canonical_target_href,
    check_privileges,
    current_user,
    filter_hrefs_by_privileges,
    resolve_owner_href,
)
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.http import DavHttpError, request_origin
from icaldav.webdav.server.locks import evaluate_if_header
from icaldav.webdav.store.protocols import WebDavStore
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath
from icaldav.webdav.xml.namespaces import DAV, DavPrivilege
from icaldav.xml.report import parse_calendar_multiget, parse_leaf_calendar_multiget

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)


async def require_leaf_calendar_resource(
    ctx: ServerContext, webdav_store: WebDavStore, res_path: ResourcePath
) -> CalendarResource:
    """Return the target calendar object resource or raise 404 / 403 `<D:supported-report/>`."""
    if await webdav_store.get_resource_meta(res_path) is None:
        raise DavHttpError(404, "Resource not found")
    if (
        await ctx.store.get_collection_kind(res_path.collection_path)
        != CollectionKind.CALENDAR
    ):
        raise DavHttpError.from_dav_error(DAV, DavError.SUPPORTED_REPORT)
    res = await ctx.store.get_resource(res_path)
    if res is None:
        raise DavHttpError(404, "Resource not found")
    return res


async def _resolve_default_tz(
    ctx: ServerContext,
    coll: CollectionPath | None,
    spec: CalendarDataSpec | None,
) -> tzinfo:
    if spec is None or not spec.needs_timezone or coll is None:
        return UTC
    return await resolve_collection_default_tz(ctx.store, coll) or UTC


async def _load_resources(
    ctx: ServerContext,
    webdav_ctx: WebDavContext,
    request: web.Request,
    collection_id: str,
    target_href: str,
    query: CalendarMultigetQuery,
    *,
    is_leaf: bool,
) -> tuple[list[CalendarResource], list[str], CollectionPath | None]:
    origin = request_origin(request)
    if is_leaf:
        res_path = ResourcePath(path=target_href)
        res = await require_leaf_calendar_resource(ctx, webdav_ctx.store, res_path)
        if (
            resolve_multiget_resource_path(
                query.hrefs[0], origin, base_path=ctx.base_path
            )
            != res_path
        ):
            raise DavHttpError(
                400,
                "calendar-multiget on a non-collection resource requires a single DAV:href matching the Request-URI",
            )
        validate_calendar_data_spec_http(query.calendar_data_spec)
        return [res], [], res_path.collection_path

    await ensure_report_target(
        ctx, webdav_ctx.store, target_href, collection_id, allow_ordinary=False
    )
    validate_calendar_data_spec_http(query.calendar_data_spec)
    coll = CollectionPath(path=f"/{collection_id}") if collection_id else None
    canonical_hrefs = [
        p.canonical
        for href in query.hrefs
        if (p := resolve_multiget_resource_path(href, origin, base_path=ctx.base_path))
        is not None
    ]
    allowed_hrefs = await filter_hrefs_by_privileges(
        request, webdav_ctx, canonical_hrefs, (_READ_PRIV,)
    )
    try:
        found, missing = await fetch_multiget_resources(
            ctx.store,
            query.hrefs,
            coll,
            allowed_hrefs=allowed_hrefs,
            origin=origin,
            base_path=ctx.base_path,
        )
    except ExpansionLimitError as err:
        raise DavHttpError.from_dav_error(
            DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS, status=507
        ) from err
    except ValueError as err:
        raise DavHttpError(400, str(err)) from err
    return found, missing, coll


async def handle_calendar_multiget(
    ctx: ServerContext,
    webdav_ctx: WebDavContext,
    request: web.Request,
    collection_id: str,
    body_bytes: bytes,
    *,
    is_leaf: bool,
) -> web.Response:
    """Resolve specific resource hrefs for a collection or leaf `calendar-multiget` REPORT."""
    target_href = canonical_target_href(request)
    parser = parse_leaf_calendar_multiget if is_leaf else parse_calendar_multiget
    try:
        query = parser(body_bytes, max_hrefs=ctx.max_multiget_hrefs)
    except ValueError as err:
        await check_privileges(request, webdav_ctx, [(target_href, _READ_PRIV)])
        return web.Response(status=400, text=str(err))

    user_id = current_user(request)
    owner_href = await resolve_owner_href(webdav_ctx)
    is_prop_mode = query.prop_mode == PropfindMode.PROP
    include_props, include_acl, include_locks = (
        calendar_query_metadata_flags(calendar_query_props(query.props))
        if is_prop_mode
        else (True, True, True)
    )
    resource_targets: dict[str, WebDavResourceTarget] | None = None
    caller_known: bool | None = None

    async with ctx.store.transaction(write=False):
        await check_privileges(request, webdav_ctx, [(target_href, _READ_PRIV)])
        await evaluate_if_header(
            request, webdav_ctx, target_href, authorized_paths=(target_href,)
        )
        found, missing, coll = await _load_resources(
            ctx,
            webdav_ctx,
            request,
            collection_id,
            target_href,
            query,
            is_leaf=is_leaf,
        )
        default_tz = await _resolve_default_tz(ctx, coll, query.calendar_data_spec)
        if found and (
            not is_prop_mode or include_props or include_acl or include_locks
        ):
            resource_targets, caller_known = await snapshot_calendar_resource_targets(
                ctx,
                found,
                user_id,
                owner_href,
                include_props=include_props,
                include_acl=include_acl,
                include_locks=include_locks,
            )

    # Apply partial retrieval outside the read transaction so expansion runs unlocked.
    try:
        responses = await project_calendar_resources(
            ctx.store,
            ctx.principal_store,
            found,
            props=query.props,
            prop_mode=query.prop_mode,
            calendar_data_spec=query.calendar_data_spec,
            resolved_tz=default_tz,
            user_id=user_id,
            owner_href=owner_href,
            resource_targets=resource_targets,
            caller_known=caller_known,
        )
    except ExpansionLimitError:
        return expansion_limit_response()
    responses.extend(
        WebDavResourceStatus(href=href, status_code=404) for href in missing
    )
    return multistatus_response(
        WebDavMultiStatus(responses=responses), base_path=ctx.base_path
    )
