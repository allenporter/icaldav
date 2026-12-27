"""Server REPORT handlers for CalDAV queries, multiget, free-busy, and sync-collection."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, tzinfo

from aiohttp import web

from icaldav.engine.filter import (
    ExpansionLimitError,
    InvalidFilterError,
    UnsupportedCollationError,
    UnsupportedFilterError,
    validate_comp_filter,
)
from icaldav.engine.models import CalendarQuery
from icaldav.engine.property_specs import required_privileges_for_props
from icaldav.engine.reports import (
    calendar_query_props,
    evaluate_calendar_query,
    evaluate_sync_collection,
    resolve_collection_default_tz,
)
from icaldav.engine.validation import (
    InvalidCalendarTimezoneError,
    parse_calendar_timezone,
)
from icaldav.protocol import CALDAV, CalDavError
from icaldav.server.collections import (
    filter_collection_resources,
    require_calendar_collection,
    snapshot_report_targets,
)
from icaldav.server.context import ServerContext
from icaldav.server.handlers.freebusy import handle_free_busy_query
from icaldav.server.handlers.multiget import (
    handle_calendar_multiget,
    require_leaf_calendar_resource,
)
from icaldav.server.http import (
    expansion_limit_response,
    multistatus_response,
    validate_calendar_data_spec_http,
)
from icaldav.store.types import CalendarResource
from icaldav.webdav.engine.models import PropfindMode
from icaldav.webdav.engine.property_specs import WebDavResourceTarget
from icaldav.webdav.protocol import DavError, Depth, SyncLevel
from icaldav.webdav.server.access import (
    canonical_target_href,
    check_privileges,
    current_user,
    resolve_owner_href,
)
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.handlers.report import parse_report_or_deny
from icaldav.webdav.server.http import (
    REQUEST_TARGET_KEY,
    DavHttpError,
    RequestTarget,
    dav_error_response,
    parse_depth_header,
)
from icaldav.webdav.server.locks import evaluate_if_header
from icaldav.webdav.store.types import (
    CollectionPath,
    InvalidSyncTokenError,
    PropertyTag,
    ResourcePath,
    SyncLimitError,
)
from icaldav.webdav.xml.namespaces import DAV, DavPrivilege
from icaldav.xml.report import parse_calendar_query, parse_sync_collection

_FILTER_ERROR_CONDITIONS: dict[type[Exception], CalDavError] = {
    UnsupportedFilterError: CalDavError.SUPPORTED_FILTER,
    UnsupportedCollationError: CalDavError.SUPPORTED_COLLATION,
    InvalidFilterError: CalDavError.VALID_FILTER,
}
_DEPTH_ZERO_ONLY: frozenset[Depth] = frozenset({Depth.ZERO})
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)


def _is_leaf_target(target: RequestTarget | None) -> bool:
    return (
        target is not None
        and bool(target.segments)
        and not target.is_collection
        and not target.is_principal
    )


def _validate_calendar_query_filters(query: CalendarQuery) -> tzinfo | None:
    """Validate filter tree, calendar-data spec, and optional request timezone."""
    try:
        validate_comp_filter(query.comp_filter)
        tz = (
            parse_calendar_timezone(query.timezone)
            if query.timezone is not None
            else None
        )
    except InvalidCalendarTimezoneError as err:
        raise DavHttpError.from_dav_error(
            CALDAV, CalDavError.VALID_CALENDAR_DATA
        ) from err
    except ExpansionLimitError as err:
        raise DavHttpError.from_dav_error(
            DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS, status=507
        ) from err
    except (
        UnsupportedFilterError,
        UnsupportedCollationError,
        InvalidFilterError,
    ) as err:
        raise DavHttpError.from_dav_error(
            CALDAV, _FILTER_ERROR_CONDITIONS[type(err)]
        ) from err
    validate_calendar_data_spec_http(query.calendar_data_spec)
    return tz


class ReportHandler:
    """Handler for CalDAV REPORT method queries."""

    def __init__(self, ctx: ServerContext) -> None:
        self.ctx = ctx

    async def handle_calendar_multiget(
        self, webdav_ctx: WebDavContext, request: web.Request, body_bytes: bytes
    ) -> web.Response:
        """Handle `CALDAV:calendar-multiget` REPORT (RFC 4791 §7.9)."""
        return await handle_calendar_multiget(self.ctx, webdav_ctx, request, body_bytes)

    async def handle_free_busy_query(
        self, webdav_ctx: WebDavContext, request: web.Request, body_bytes: bytes
    ) -> web.Response:
        """Handle `CALDAV:free-busy-query` REPORT (RFC 4791 §7.10)."""
        return await handle_free_busy_query(self.ctx, webdav_ctx, request, body_bytes)

    async def _run_calendar_query(
        self,
        coll: CollectionPath,
        query: CalendarQuery,
        *,
        depth: Depth,
        user_id: str | None,
        owner_href: str | None,
        resources: Sequence[CalendarResource] | None,
        resource_targets: dict[str, WebDavResourceTarget] | None,
        default_tz: tzinfo | None,
        caller_known: bool | None,
    ) -> web.Response:
        try:
            result = await evaluate_calendar_query(
                self.ctx.store,
                self.ctx.principal_store,
                coll,
                query,
                depth=depth,
                user_id=user_id,
                owner_href=owner_href,
                resources=resources,
                resource_targets=resource_targets,
                default_tz=default_tz,
                caller_known=caller_known,
            )
        except ExpansionLimitError:
            return expansion_limit_response()
        except (
            UnsupportedFilterError,
            UnsupportedCollationError,
            InvalidFilterError,
        ) as err:
            return dav_error_response(CALDAV, _FILTER_ERROR_CONDITIONS[type(err)])
        return multistatus_response(result, base_path=self.ctx.base_path)

    async def handle_calendar_query(
        self, webdav_ctx: WebDavContext, request: web.Request, body_bytes: bytes
    ) -> web.Response:
        """Evaluate a `CALDAV:calendar-query` REPORT on a collection or leaf resource (RFC 4791 §7.8)."""
        target_href, query = await parse_report_or_deny(
            request, webdav_ctx, parse_calendar_query, body_bytes
        )
        req_target = request.get(REQUEST_TARGET_KEY)
        is_leaf = _is_leaf_target(req_target)
        user_id = current_user(request)
        requested_props = (
            calendar_query_props(query.props)
            if query.prop_mode == PropfindMode.PROP
            else ()
        )
        # Always require DAV:read so filters cannot act as an oracle on read-acl-only grants.
        required_privs = (
            (_READ_PRIV,)
            if query.prop_mode != PropfindMode.PROP
            else (
                _READ_PRIV,
                *(
                    priv
                    for priv in required_privileges_for_props(requested_props)
                    if priv != _READ_PRIV
                ),
            )
        )
        owner_href = await resolve_owner_href(webdav_ctx)

        async with self.ctx.store.transaction(write=False):
            await check_privileges(
                request, webdav_ctx, [(target_href, priv) for priv in required_privs]
            )
            # RFC 4918 §10.2: ignore Depth on leaf targets and evaluate the target resource itself.
            effective_depth = Depth.ONE if is_leaf else parse_depth_header(request)
            await evaluate_if_header(
                request, webdav_ctx, target_href, authorized_paths=(target_href,)
            )
            if is_leaf:
                res_path = ResourcePath(path=target_href)
                coll = res_path.collection_path
                allowed_resources: list[CalendarResource] | None = [
                    await require_leaf_calendar_resource(
                        self.ctx, webdav_ctx.store, res_path
                    )
                ]
            else:
                coll = await require_calendar_collection(
                    self.ctx, req_target, target_href
                )
                allowed_resources = (
                    None
                    if effective_depth == Depth.ZERO
                    else await filter_collection_resources(
                        request,
                        self.ctx,
                        webdav_ctx,
                        coll,
                        required_privs,
                        require_all=True,
                    )
                )
            default_tz = _validate_calendar_query_filters(query)
            if default_tz is None and effective_depth != Depth.ZERO:
                default_tz = await resolve_collection_default_tz(self.ctx.store, coll)
            resource_targets, caller_known = await snapshot_report_targets(
                self.ctx,
                allowed_resources,
                requested_props,
                user_id,
                owner_href,
                prop_mode=query.prop_mode,
            )

        return await self._run_calendar_query(
            coll,
            query,
            depth=effective_depth,
            user_id=user_id,
            owner_href=owner_href,
            resources=allowed_resources,
            resource_targets=resource_targets,
            default_tz=default_tz,
            caller_known=caller_known,
        )

    async def handle_sync_collection(
        self, webdav_ctx: WebDavContext, request: web.Request, body_bytes: bytes
    ) -> web.Response:
        """Evaluate a `<DAV:sync-collection>` REPORT on a calendar collection (RFC 6578)."""
        req_target = request.get(REQUEST_TARGET_KEY)
        if _is_leaf_target(req_target):
            await check_privileges(
                request, webdav_ctx, [(canonical_target_href(request), _READ_PRIV)]
            )
            return web.Response(
                status=405, text="REPORT not supported on calendar object resources"
            )
        target_href, query = await parse_report_or_deny(
            request, webdav_ctx, parse_sync_collection, body_bytes
        )
        user_id = current_user(request)
        owner_href = await resolve_owner_href(webdav_ctx)

        async with self.ctx.store.transaction(write=False):
            await check_privileges(request, webdav_ctx, [(target_href, _READ_PRIV)])
            parse_depth_header(request, default=Depth.ZERO, allowed=_DEPTH_ZERO_ONLY)
            if query.sync_level not in (SyncLevel.ONE, SyncLevel.INFINITE):
                return web.Response(
                    status=400,
                    text="sync-collection REPORT requires DAV:sync-level of '1' or 'infinite'",
                )
            await evaluate_if_header(
                request, webdav_ctx, target_href, authorized_paths=(target_href,)
            )
            coll = await require_calendar_collection(self.ctx, req_target, target_href)
            validate_calendar_data_spec_http(query.calendar_data_spec)
            allowed_resources = await filter_collection_resources(
                request, self.ctx, webdav_ctx, coll, (_READ_PRIV,)
            )
            allowed_hrefs = {res.href for res in allowed_resources}
            try:
                changes = await self.ctx.store.get_changes_since(
                    collection=coll,
                    sync_token=query.sync_token,
                    limit=query.limit,
                )
            except InvalidSyncTokenError:
                return dav_error_response(DAV, DavError.VALID_SYNC_TOKEN)
            except SyncLimitError:
                return expansion_limit_response()

            matched = [res for res in changes.changed if res.href in allowed_hrefs]
            resource_targets, caller_known = await snapshot_report_targets(
                self.ctx,
                matched,
                tuple(dict.fromkeys(query.props)),
                user_id,
                owner_href,
            )
            spec = query.calendar_data_spec
            default_tz: tzinfo = (
                await resolve_collection_default_tz(self.ctx.store, coll)
                if matched and spec is not None and spec.needs_timezone
                else UTC
            )

        try:
            result = await evaluate_sync_collection(
                self.ctx.store,
                coll,
                query,
                principal_store=self.ctx.principal_store,
                user_id=user_id,
                owner_href=owner_href,
                allowed_hrefs=allowed_hrefs,
                changes=changes,
                resource_targets=resource_targets,
                default_tz=default_tz,
                caller_known=caller_known,
            )
        except ExpansionLimitError:
            return expansion_limit_response()
        return multistatus_response(result, base_path=self.ctx.base_path)
