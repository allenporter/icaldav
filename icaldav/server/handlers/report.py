"""Server REPORT handlers for WebDAV/CalDAV queries, expand-property, sync-collection, and RFC 3744 ACL/principal reports.

RFC Reference:
    - RFC 3253 Section 3.6: REPORT Method.
    - RFC 3253 Section 3.8: DAV:expand-property REPORT.
    - RFC 4791 Section 7.8: calendar-query REPORT.
    - RFC 4791 Section 7.9: calendar-multiget REPORT.
    - RFC 4791 Section 7.10: free-busy-query REPORT.
"""

from collections.abc import Sequence
from datetime import UTC, tzinfo

from aiohttp import web

from icaldav.engine.calendar_data import CalendarDataSpec
from icaldav.engine.filter import (
    ExpansionLimitError,
    InvalidFilterError,
    UnsupportedCollationError,
    UnsupportedFilterError,
    validate_comp_filter,
)
from icaldav.engine.models import CalendarMultigetQuery, CalendarQuery, ResourceTarget
from icaldav.engine.properties import (
    ExpandLimitError,
    evaluate_expand_property,
    load_calendar_resource_target,
    required_privileges_for_props,
    resolve_caller_principal_and_groups,
)
from icaldav.engine.reports import (
    calendar_query_metadata_flags,
    calendar_query_props,
    evaluate_calendar_query,
    fetch_multiget_resources,
    project_multiget_resources,
    resolve_collection_default_tz,
    resolve_multiget_resource_path,
)
from icaldav.engine.validation import (
    InvalidCalendarTimezoneError,
    parse_calendar_timezone,
)
from icaldav.protocol import CalDavError
from icaldav.server.access import (
    canonical_target_href,
    check_privileges,
    current_user,
    filter_collection_resources,
    filter_hrefs_by_privileges,
    resolve_owner_href,
)
from icaldav.server.collections import load_expand_depth_targets
from icaldav.server.context import ServerContext
from icaldav.server.handlers.freebusy import handle_free_busy_query
from icaldav.server.handlers.principal_reports import PRINCIPAL_REPORT_HANDLERS
from icaldav.server.handlers.sync import (
    handle_sync_collection,
    validate_calendar_data_spec_http,
)
from icaldav.server.http import (
    REQUEST_TARGET_KEY,
    DavHttpError,
    dav_error_response,
    multistatus_response,
    parse_depth_header,
    report_response,
    request_origin,
)
from icaldav.store.types import CalendarResource, CollectionKind
from icaldav.webdav.engine.models import ExpandPropertyQuery
from icaldav.webdav.protocol import DavError, Depth
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.locks import evaluate_if_header
from icaldav.webdav.store.protocols import WebDavStore
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath
from icaldav.webdav.xml.codec import peek_root_tag
from icaldav.webdav.xml.namespaces import (
    DAV,
    DAV_EXPAND_PROPERTY,
    DAV_SYNC_COLLECTION,
    DavPrivilege,
)
from icaldav.xml.namespaces import (
    CALDAV,
    CALDAV_CALENDAR_MULTIGET,
    CALDAV_CALENDAR_QUERY,
    CALDAV_FREE_BUSY_QUERY,
)
from icaldav.xml.report import (
    parse_calendar_multiget,
    parse_calendar_query,
    parse_expand_property,
    parse_leaf_calendar_multiget,
)

_FILTER_ERROR_CONDITIONS: dict[type[Exception], CalDavError] = {
    UnsupportedFilterError: CalDavError.SUPPORTED_FILTER,
    UnsupportedCollationError: CalDavError.SUPPORTED_COLLATION,
    InvalidFilterError: CalDavError.VALID_FILTER,
}
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_COLLECTION_REPORTS: frozenset[str] = frozenset(
    {
        CALDAV_CALENDAR_QUERY,
        CALDAV_CALENDAR_MULTIGET,
        DAV_SYNC_COLLECTION,
    }
)


def _expansion_limit_response() -> web.Response:
    """Return 507 Insufficient Storage with `<D:error><D:number-of-matches-within-limits/></D:error>`."""
    return dav_error_response(DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS, status=507)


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

    async def handle_report_body(
        self, webdav_ctx: WebDavContext, request: web.Request, body_bytes: bytes
    ) -> web.Response:
        """Dispatch an already-read REPORT body against `WebDavRouter`'s `RequestTarget`."""
        root_tag = peek_root_tag(body_bytes)
        if not root_tag:
            return web.Response(status=400, text="Invalid XML")

        target = request.get(REQUEST_TARGET_KEY)
        if target is None or target.is_principal or not target.segments:
            collection_id, resource_id = "", ""
        elif target.is_collection:
            collection_id, resource_id = "/".join(target.segments), ""
        else:
            collection_id, resource_id = (
                "/".join(target.segments[:-1]),
                target.segments[-1],
            )

        if root_tag == CALDAV_FREE_BUSY_QUERY:
            return await handle_free_busy_query(
                self.ctx, webdav_ctx, request, collection_id, resource_id, body_bytes
            )
        if root_tag == DAV_EXPAND_PROPERTY:
            return await self._handle_expand_property(
                webdav_ctx, request, collection_id, resource_id, body_bytes
            )
        if (principal_handler := PRINCIPAL_REPORT_HANDLERS.get(root_tag)) is not None:
            return await principal_handler(
                self.ctx, webdav_ctx, request, collection_id, resource_id, body_bytes
            )
        return await self._dispatch_collection_or_leaf_report(
            webdav_ctx, request, collection_id, resource_id, root_tag, body_bytes
        )

    async def _dispatch_collection_or_leaf_report(
        self,
        webdav_ctx: WebDavContext,
        request: web.Request,
        collection_id: str,
        resource_id: str,
        root_tag: str,
        body_bytes: bytes,
    ) -> web.Response:
        """Dispatch calendar-query, calendar-multiget, and sync-collection."""
        if root_tag not in _COLLECTION_REPORTS:
            return dav_error_response(DAV, DavError.SUPPORTED_REPORT)
        if root_tag == CALDAV_CALENDAR_QUERY:
            return await self._handle_calendar_query(
                webdav_ctx,
                request,
                collection_id,
                body_bytes,
                is_leaf=bool(resource_id),
            )
        if root_tag == CALDAV_CALENDAR_MULTIGET:
            return await self._handle_calendar_multiget(
                webdav_ctx,
                request,
                collection_id,
                body_bytes,
                is_leaf=bool(resource_id),
            )
        if resource_id:
            await check_privileges(
                request, self.ctx, [(canonical_target_href(request), _READ_PRIV)]
            )
            return web.Response(
                status=405, text="REPORT not supported on calendar object resources"
            )
        return await handle_sync_collection(
            self.ctx, webdav_ctx, request, collection_id, body_bytes
        )

    async def _handle_expand_property(
        self,
        webdav_ctx: WebDavContext,
        request: web.Request,
        collection_id: str,
        resource_id: str,
        body_bytes: bytes,
    ) -> web.Response:
        """Evaluate an RFC 3253 §3.8 DAV:expand-property REPORT on any resource."""
        depth_str = parse_depth_header(request, default=Depth.ZERO)
        try:
            specs = parse_expand_property(body_bytes)
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        target_href = canonical_target_href(request)
        required_privs = required_privileges_for_props([spec.tag for spec in specs])
        depth = 0 if depth_str == Depth.ZERO else 1
        query = ExpandPropertyQuery(
            href=target_href,
            depth=depth,
            properties=specs,
            user_id=current_user(request),
        )
        owner_href = await resolve_owner_href(self.ctx)
        # Share one store read transaction (ordered before principal_store) so concurrent
        # ACL/membership updates cannot tear snapshots or invert lock order.
        async with self.ctx.store.transaction(write=False):
            await check_privileges(
                request, self.ctx, [(target_href, priv) for priv in required_privs]
            )
            await evaluate_if_header(
                request,
                webdav_ctx,
                target_href,
                authorized_paths=(
                    (target_href,) if _READ_PRIV in required_privs else ()
                ),
            )
            child_resources, child_collections = await load_expand_depth_targets(
                request,
                self.ctx,
                target_href,
                required_privs,
                is_collection_depth1=bool(
                    collection_id and not resource_id and depth > 0
                ),
            )
            try:
                multistatus = await evaluate_expand_property(
                    self.ctx.store,
                    self.ctx.principal_store,
                    query,
                    owner_href=owner_href,
                    max_resource_size=self.ctx.max_resource_size,
                    origin=request_origin(request),
                    base_path=self.ctx.base_path,
                    resources=child_resources,
                    collections=child_collections,
                )
            except ExpandLimitError:
                return _expansion_limit_response()
            except FileNotFoundError as err:
                return web.Response(status=404, text=str(err))

        return multistatus_response(multistatus, base_path=self.ctx.base_path)

    async def _check_report_target(
        self,
        request: web.Request,
        collection_id: str,
        *,
        allow_ordinary: bool,
    ) -> None:
        """Raise 404 for missing collection/principal targets and 403 for unsupported ordinary collections."""
        if collection_id:
            coll = CollectionPath(path=f"/{collection_id}")
            coll_kind = await self.ctx.store.get_collection_kind(coll)
            if coll_kind is None:
                raise DavHttpError(404, "Collection not found")
            if not allow_ordinary and coll_kind == CollectionKind.COLLECTION:
                raise DavHttpError.from_dav_error(DAV, DavError.SUPPORTED_REPORT)
            return
        target_href = canonical_target_href(request)
        if (
            target_href.startswith("/principals/")
            and target_href != "/principals/"
            and await self.ctx.principal_store.get_principal_by_path(target_href)
            is None
        ):
            raise DavHttpError(404, "Collection not found")
        if not allow_ordinary:
            raise DavHttpError.from_dav_error(DAV, DavError.SUPPORTED_REPORT)

    async def _snapshot_calendar_query_targets(
        self,
        resources: Sequence[CalendarResource] | None,
        requested_props: Sequence[PropertyTag],
        user_id: str | None,
        owner_href: str | None,
    ) -> dict[str, ResourceTarget] | None:
        """Snapshot per-resource metadata inside the active read transaction when needed."""
        include_props, include_acl, include_locks = calendar_query_metadata_flags(
            requested_props
        )
        if resources is None or not (include_props or include_acl or include_locks):
            return None
        _, caller, caller_groups = await resolve_caller_principal_and_groups(
            self.ctx.principal_store, user_id
        )
        return {
            res.href: await load_calendar_resource_target(
                self.ctx.store,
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

    async def _calendar_query_access(
        self, request: web.Request, query: CalendarQuery
    ) -> tuple[
        str | None, tuple[PropertyTag, ...], tuple[PropertyTag, ...], str | None
    ]:
        """Resolve caller, requested props, required privileges (including DAV:read), and owner href."""
        user_id = current_user(request)
        requested_props = calendar_query_props(query.props)
        # Always require DAV:read so filters cannot act as an oracle on read-acl-only grants.
        required_privs = (
            _READ_PRIV,
            *(
                priv
                for priv in required_privileges_for_props(requested_props)
                if priv != _READ_PRIV
            ),
        )
        owner_href = await resolve_owner_href(self.ctx)
        return user_id, requested_props, required_privs, owner_href

    async def _run_calendar_query(
        self,
        coll: CollectionPath,
        query: CalendarQuery,
        *,
        depth: Depth,
        user_id: str | None,
        owner_href: str | None,
        resources: Sequence[CalendarResource] | None,
        resource_targets: dict[str, ResourceTarget] | None,
        default_tz: tzinfo | None,
    ) -> web.Response:
        """Evaluate a validated calendar-query REPORT and map engine errors to HTTP responses."""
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
            )
        except ExpansionLimitError:
            return _expansion_limit_response()
        except (
            UnsupportedFilterError,
            UnsupportedCollationError,
            InvalidFilterError,
        ) as err:
            return dav_error_response(CALDAV, _FILTER_ERROR_CONDITIONS[type(err)])

        return multistatus_response(result, base_path=self.ctx.base_path)

    async def _require_leaf_calendar_resource(
        self, webdav_store: WebDavStore, res_path: ResourcePath
    ) -> CalendarResource:
        if await webdav_store.get_resource_meta(res_path) is None:
            raise DavHttpError(404, "Resource not found")
        if (
            await self.ctx.store.get_collection_kind(res_path.collection_path)
            != CollectionKind.CALENDAR
        ):
            raise DavHttpError.from_dav_error(DAV, DavError.SUPPORTED_REPORT)
        res = await self.ctx.store.get_resource(res_path)
        if res is None:
            raise DavHttpError(404, "Resource not found")
        return res

    async def _load_calendar_query_resources(
        self,
        request: web.Request,
        webdav_store: WebDavStore,
        collection_id: str,
        coll: CollectionPath,
        target_href: str,
        required_privs: tuple[PropertyTag, ...],
        depth: Depth,
        *,
        is_leaf: bool,
    ) -> list[CalendarResource] | None:
        """Validate target existence and return authorized resources for calendar-query."""
        if is_leaf:
            return [
                await self._require_leaf_calendar_resource(
                    webdav_store, ResourcePath(path=target_href)
                )
            ]
        await self._check_report_target(request, collection_id, allow_ordinary=False)
        if depth == Depth.ZERO:
            return None
        return await filter_collection_resources(
            request, self.ctx, coll, required_privs, require_all=True
        )

    async def _handle_calendar_query(
        self,
        webdav_ctx: WebDavContext,
        request: web.Request,
        collection_id: str,
        body_bytes: bytes,
        *,
        is_leaf: bool = False,
    ) -> web.Response:
        """Evaluate a calendar-query REPORT against a collection or single calendar object resource."""
        depth = parse_depth_header(request)
        try:
            query = parse_calendar_query(body_bytes)
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        # Pass depth="1" for leaf targets so Depth:0/omitted evaluates the target resource.
        effective_depth = Depth.ONE if is_leaf else depth
        coll = CollectionPath(path=f"/{collection_id}" if collection_id else "/")
        target_href = canonical_target_href(request)
        (
            user_id,
            requested_props,
            required_privs,
            owner_href,
        ) = await self._calendar_query_access(request, query)
        # Snapshot ACLs, existence, resources, and requested property metadata before
        # releasing the read tx so concurrent writes cannot cause TOCTOU leaks and
        # asyncio.to_thread runs unlocked.
        async with self.ctx.store.transaction(write=False):
            await check_privileges(
                request, self.ctx, [(target_href, priv) for priv in required_privs]
            )
            await evaluate_if_header(
                request, webdav_ctx, target_href, authorized_paths=(target_href,)
            )
            allowed_resources = await self._load_calendar_query_resources(
                request,
                webdav_ctx.store,
                collection_id,
                coll,
                target_href,
                required_privs,
                effective_depth,
                is_leaf=is_leaf,
            )
            default_tz = _validate_calendar_query_filters(query)
            if default_tz is None and effective_depth != Depth.ZERO:
                default_tz = await resolve_collection_default_tz(self.ctx.store, coll)
            resource_targets = await self._snapshot_calendar_query_targets(
                allowed_resources, requested_props, user_id, owner_href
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
        )

    async def _resolve_multiget_default_tz(
        self,
        coll: CollectionPath | None,
        spec: CalendarDataSpec | None,
    ) -> tzinfo:
        """Resolve the collection default timezone when partial retrieval requires it."""
        if spec is None or not spec.needs_timezone or coll is None:
            return UTC
        return await resolve_collection_default_tz(self.ctx.store, coll) or UTC

    async def _load_multiget_resources(
        self,
        request: web.Request,
        webdav_store: WebDavStore,
        collection_id: str,
        target_href: str,
        query: CalendarMultigetQuery,
        *,
        is_leaf: bool,
    ) -> tuple[list[CalendarResource], list[str], CollectionPath | None]:
        """Validate target and load authorized multiget resources inside a read transaction."""
        origin = request_origin(request)
        if is_leaf:
            res_path = ResourcePath(path=target_href)
            res = await self._require_leaf_calendar_resource(webdav_store, res_path)
            if (
                resolve_multiget_resource_path(
                    query.hrefs[0], origin, base_path=self.ctx.base_path
                )
                != res_path
            ):
                raise DavHttpError(
                    400,
                    "calendar-multiget on a non-collection resource requires a single DAV:href matching the Request-URI",
                )
            validate_calendar_data_spec_http(query.calendar_data_spec)
            return [res], [], res_path.collection_path

        await self._check_report_target(request, collection_id, allow_ordinary=False)
        validate_calendar_data_spec_http(query.calendar_data_spec)
        coll = CollectionPath(path=f"/{collection_id}") if collection_id else None
        canonical_hrefs = [
            p.canonical
            for href in query.hrefs
            if (
                p := resolve_multiget_resource_path(
                    href, origin, base_path=self.ctx.base_path
                )
            )
            is not None
        ]
        allowed_hrefs = await filter_hrefs_by_privileges(
            request, self.ctx, canonical_hrefs, (_READ_PRIV,)
        )
        try:
            found, missing = await fetch_multiget_resources(
                self.ctx.store,
                query.hrefs,
                coll,
                allowed_hrefs=allowed_hrefs,
                origin=origin,
                base_path=self.ctx.base_path,
            )
        except ExpansionLimitError as err:
            raise DavHttpError.from_dav_error(
                DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS, status=507
            ) from err
        except ValueError as err:
            raise DavHttpError(400, str(err)) from err
        return found, missing, coll

    async def _handle_calendar_multiget(
        self,
        webdav_ctx: WebDavContext,
        request: web.Request,
        collection_id: str,
        body_bytes: bytes,
        *,
        is_leaf: bool = False,
    ) -> web.Response:
        """Resolve specific resource hrefs for a collection or leaf calendar-multiget REPORT."""
        parser = parse_leaf_calendar_multiget if is_leaf else parse_calendar_multiget
        try:
            query = parser(body_bytes, max_hrefs=self.ctx.max_multiget_hrefs)
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        target_href = canonical_target_href(request)
        async with self.ctx.store.transaction(write=False):
            await check_privileges(request, self.ctx, [(target_href, _READ_PRIV)])
            await evaluate_if_header(
                request, webdav_ctx, target_href, authorized_paths=(target_href,)
            )
            found, missing, coll = await self._load_multiget_resources(
                request,
                webdav_ctx.store,
                collection_id,
                target_href,
                query,
                is_leaf=is_leaf,
            )
            default_tz = await self._resolve_multiget_default_tz(
                coll, query.calendar_data_spec
            )

        # Apply partial retrieval outside the read transaction so expansion runs unlocked.
        try:
            result = await project_multiget_resources(
                found, missing, query, default_tz=default_tz
            )
        except ExpansionLimitError:
            return _expansion_limit_response()
        return report_response(result, base_path=self.ctx.base_path)
