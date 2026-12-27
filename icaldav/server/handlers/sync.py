"""Server handler for RFC 6578 `<DAV:sync-collection>` REPORT."""

from __future__ import annotations

from datetime import UTC, tzinfo

from aiohttp import web

from icaldav.engine.calendar_data import (
    CalendarDataSpec,
    UnsupportedCalendarDataError,
    validate_calendar_data_spec,
)
from icaldav.engine.filter import ExpansionLimitError
from icaldav.engine.models import SyncCollectionQuery
from icaldav.engine.property_specs import load_calendar_resource_target
from icaldav.engine.reports import (
    calendar_query_metadata_flags,
    resolve_collection_default_tz,
)
from icaldav.engine.sync import evaluate_sync_collection
from icaldav.protocol import CALDAV, CalDavError
from icaldav.server.collections import filter_collection_resources
from icaldav.server.context import ServerContext
from icaldav.server.handlers.principal_reports import ensure_report_target
from icaldav.server.http import (
    DavHttpError,
    dav_error_response,
    multistatus_response,
    parse_depth_header,
)
from icaldav.store.types import CalendarResource
from icaldav.webdav.engine.principals import resolve_caller_principal_and_groups
from icaldav.webdav.engine.property_specs import WebDavResourceTarget
from icaldav.webdav.protocol import DavError, Depth, SyncLevel
from icaldav.webdav.server.access import (
    canonical_target_href,
    check_privileges,
    current_user,
    resolve_owner_href,
)
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.locks import evaluate_if_header
from icaldav.webdav.store.types import (
    CollectionPath,
    InvalidSyncTokenError,
    PropertyTag,
    SyncLimitError,
)
from icaldav.webdav.xml.namespaces import DAV, DavPrivilege
from icaldav.xml.sync import parse_sync_collection

_DEPTH_ZERO_ONLY: frozenset[Depth] = frozenset({Depth.ZERO})
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)


def validate_calendar_data_spec_http(spec: CalendarDataSpec | None) -> None:
    """Validate optional `<CALDAV:calendar-data>` directives for HTTP handlers."""
    try:
        validate_calendar_data_spec(spec)
    except UnsupportedCalendarDataError as err:
        raise DavHttpError.from_dav_error(
            CALDAV, CalDavError.SUPPORTED_CALENDAR_DATA
        ) from err
    except ExpansionLimitError as err:
        raise DavHttpError.from_dav_error(
            DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS, status=507
        ) from err
    except ValueError as err:
        raise DavHttpError(status=400, text=str(err)) from err


async def _snapshot_sync_targets(
    ctx: ServerContext,
    matched: list[CalendarResource],
    query: SyncCollectionQuery,
    user_id: str | None,
    owner_href: str | None,
) -> tuple[dict[str, WebDavResourceTarget] | None, bool | None]:
    """Snapshot per-resource metadata inside the active read transaction when needed."""
    requested_props = tuple(dict.fromkeys(query.props))
    include_props, include_acl, include_locks = calendar_query_metadata_flags(
        requested_props
    )
    if not matched or not (include_props or include_acl or include_locks):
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
        for res in matched
    }
    return targets, (caller_known if include_acl else None)


async def handle_sync_collection(
    ctx: ServerContext,
    webdav_ctx: WebDavContext,
    request: web.Request,
    collection_id: str,
    body_bytes: bytes,
) -> web.Response:
    """Evaluate a `<DAV:sync-collection>` REPORT (RFC 6578)."""
    target_href = canonical_target_href(request)
    try:
        query = parse_sync_collection(body_bytes)
    except ValueError as err:
        await check_privileges(request, webdav_ctx, [(target_href, _READ_PRIV)])
        return web.Response(status=400, text=str(err))

    coll = CollectionPath(path=f"/{collection_id}" if collection_id else "/")
    user_id = current_user(request)
    owner_href = await resolve_owner_href(webdav_ctx)

    # Share one read transaction so ACLs, changes, and property metadata share a snapshot.
    async with ctx.store.transaction(write=False):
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
        await ensure_report_target(
            ctx, webdav_ctx.store, target_href, collection_id, allow_ordinary=False
        )
        validate_calendar_data_spec_http(query.calendar_data_spec)

        allowed_resources = await filter_collection_resources(
            request, ctx, webdav_ctx, coll, (_READ_PRIV,)
        )
        allowed_hrefs = {res.href for res in allowed_resources}
        try:
            changes = await ctx.store.get_changes_since(
                collection=coll,
                sync_token=query.sync_token,
                limit=query.limit,
            )
        except InvalidSyncTokenError:
            return dav_error_response(DAV, DavError.VALID_SYNC_TOKEN)
        except SyncLimitError:
            return dav_error_response(
                DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS, status=507
            )

        matched = [res for res in changes.changed if res.href in allowed_hrefs]
        resource_targets, caller_known = await _snapshot_sync_targets(
            ctx, matched, query, user_id, owner_href
        )
        spec = query.calendar_data_spec
        default_tz: tzinfo = (
            await resolve_collection_default_tz(ctx.store, coll)
            if matched and spec is not None and spec.needs_timezone
            else UTC
        )

    try:
        result = await evaluate_sync_collection(
            ctx.store,
            coll,
            query,
            principal_store=ctx.principal_store,
            user_id=user_id,
            owner_href=owner_href,
            allowed_hrefs=allowed_hrefs,
            changes=changes,
            resource_targets=resource_targets,
            default_tz=default_tz,
            caller_known=caller_known,
        )
    except ExpansionLimitError:
        return dav_error_response(
            DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS, status=507
        )

    return multistatus_response(result, base_path=ctx.base_path)
