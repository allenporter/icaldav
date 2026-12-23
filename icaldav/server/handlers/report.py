"""Server REPORT handlers for expand-property, calendar-query, calendar-multiget, free-busy-query, sync-collection, and principal-property-search.

RFC Reference:
    - RFC 3253 Section 3.6: REPORT Method.
    - RFC 3253 Section 3.8: DAV:expand-property REPORT.
    - RFC 4791 Section 7.8: calendar-query REPORT.
    - RFC 4791 Section 7.9: calendar-multiget REPORT.
    - RFC 4791 Section 7.10: free-busy-query REPORT.
"""

from aiohttp import web

from icaldav.engine.filter import (
    MAX_EXPANSION_RANGE,
    ExpansionLimitError,
    InvalidFilterError,
    UnsupportedCollationError,
    UnsupportedFilterError,
    parse_time_range,
    validate_comp_filter,
)
from icaldav.engine.models import (
    ExpandPropertyQuery,
    FreeBusyQuery,
    PrincipalSearchQuery,
)
from icaldav.engine.properties import (
    ExpandLimitError,
    evaluate_expand_property,
    evaluate_principal_search,
    required_privileges_for_props,
)
from icaldav.engine.reports import (
    evaluate_calendar_multiget,
    evaluate_calendar_query,
    evaluate_free_busy_query,
    evaluate_sync_collection,
)
from icaldav.server.access import (
    check_privileges,
    collection_href,
    current_user,
    filter_hrefs_by_privileges,
    has_any_privilege,
    resolve_owner_href,
)
from icaldav.server.context import ServerContext
from icaldav.server.http import (
    dav_error_response,
    parse_depth_header,
    request_origin,
    resource_path,
    xml_response,
)
from icaldav.store.types import (
    CalendarResource,
    CollectionKind,
    CollectionPath,
    InvalidSyncTokenError,
    PropertyTag,
    ResourcePath,
    SyncLimitError,
)
from icaldav.xml.codec import peek_root_tag
from icaldav.xml.namespaces import (
    CALDAV,
    DAV,
    CalDavPrivilege,
    CalDavReport,
    DavPrivilege,
    DavReport,
)
from icaldav.xml.propfind import build_propfind_response_xml
from icaldav.xml.report import (
    build_report_response,
    parse_calendar_multiget,
    parse_calendar_query,
    parse_expand_property,
    parse_free_busy_query,
    parse_principal_property_search,
    parse_sync_collection,
)

_DEPTH_ZERO_ONLY: frozenset[str] = frozenset({"0"})
_FILTER_ERROR_CONDITIONS: dict[type[Exception], str] = {
    UnsupportedFilterError: "supported-filter",
    UnsupportedCollationError: "supported-collation",
    InvalidFilterError: "valid-filter",
}
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_FREE_BUSY_PRIVS = (
    PropertyTag(CALDAV, CalDavPrivilege.READ_FREE_BUSY),
    _READ_PRIV,
)


def _expansion_limit_response() -> web.Response:
    """Return 507 Insufficient Storage with `<D:error><D:number-of-matches-within-limits/></D:error>`."""
    return dav_error_response(DAV, "number-of-matches-within-limits", status=507)


class ReportHandler:
    """Handler for CalDAV REPORT method queries."""

    def __init__(self, ctx: ServerContext) -> None:
        self.ctx = ctx

    async def handle_report(self, request: web.Request) -> web.Response:
        """Handle REPORT request dispatching to supported WebDAV/CalDAV report types."""
        body_bytes = await request.read()
        if not body_bytes:
            return web.Response(status=400, text="REPORT requires XML body")

        root_tag = peek_root_tag(body_bytes)
        if not root_tag:
            return web.Response(status=400, text="Invalid XML")

        collection_id = request.match_info.get("collection_id", "")
        resource_id = request.match_info.get("resource_id", "")

        if root_tag == CalDavReport.FREE_BUSY_QUERY:
            return await self._handle_free_busy_query(
                request, collection_id, resource_id, body_bytes
            )
        if root_tag == DavReport.EXPAND_PROPERTY:
            return await self._handle_expand_property(
                request, collection_id, resource_id, body_bytes
            )
        if resource_id:
            return web.Response(
                status=405, text="REPORT not supported on calendar object resources"
            )
        return await self._dispatch_collection_report(
            request, collection_id, root_tag, body_bytes
        )

    async def _dispatch_collection_report(
        self,
        request: web.Request,
        collection_id: str,
        root_tag: str,
        body_bytes: bytes,
    ) -> web.Response:
        """Dispatch a collection-scoped REPORT request by root element local name."""
        if root_tag == CalDavReport.CALENDAR_QUERY:
            return await self._handle_calendar_query(request, collection_id, body_bytes)
        if root_tag == CalDavReport.CALENDAR_MULTIGET:
            return await self._handle_calendar_multiget(
                request, collection_id, body_bytes
            )
        if root_tag == DavReport.PRINCIPAL_PROPERTY_SEARCH:
            return await self._handle_principal_property_search(request, body_bytes)
        if root_tag == DavReport.SYNC_COLLECTION:
            return await self._handle_sync_collection(
                request, collection_id, body_bytes
            )
        return web.Response(status=400, text=f"Unsupported REPORT type: {root_tag}")

    def _expand_target_href(
        self, request: web.Request, collection_id: str, resource_id: str
    ) -> str:
        """Return canonical target href for a `DAV:expand-property` request."""
        if resource_id:
            return resource_path(request).canonical
        if collection_id:
            return f"/{collection_id}/"
        return request.path

    async def _handle_expand_property(
        self,
        request: web.Request,
        collection_id: str,
        resource_id: str,
        body_bytes: bytes,
    ) -> web.Response:
        """Evaluate an RFC 3253 §3.8 DAV:expand-property REPORT on any resource."""
        try:
            depth_str = parse_depth_header(request, default="0")
            specs = parse_expand_property(body_bytes)
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        target_href = self._expand_target_href(request, collection_id, resource_id)
        required_privs = required_privileges_for_props([spec.tag for spec in specs])
        if denied := await check_privileges(
            request, self.ctx, [(target_href, priv) for priv in required_privs]
        ):
            return denied

        depth = 0 if depth_str == "0" else 1
        child_resources = (
            await self._allowed_collection_resources(
                request,
                CollectionPath.parse(target_href),
                required_privs,
                depth=depth_str,
                require_all=True,
            )
            if collection_id and not resource_id and depth > 0
            else None
        )
        query = ExpandPropertyQuery(
            href=target_href,
            depth=depth,
            properties=specs,
            user_id=current_user(request),
        )
        owner_href = await resolve_owner_href(self.ctx)
        try:
            multistatus = await evaluate_expand_property(
                self.ctx.store,
                self.ctx.principal_store,
                query,
                owner_href=owner_href,
                max_resource_size=self.ctx.max_resource_size,
                origin=request_origin(request),
                resources=child_resources,
            )
        except ExpandLimitError:
            return _expansion_limit_response()
        except FileNotFoundError as err:
            return web.Response(status=404, text=str(err))

        return xml_response(build_propfind_response_xml(multistatus))

    async def _allowed_collection_resources(
        self,
        request: web.Request,
        coll: CollectionPath,
        privileges: tuple[PropertyTag, ...],
        *,
        depth: str = "1",
        require_all: bool = False,
    ) -> list[CalendarResource] | None:
        """Return child resources in `coll` matching `privileges`."""
        if depth == "0":
            return None
        resources = await self.ctx.store.get_resources(coll)
        allowed = await filter_hrefs_by_privileges(
            request,
            self.ctx,
            (res.href for res in resources),
            privileges,
            require_all=require_all,
        )
        return [res for res in resources if res.href in allowed]

    async def _handle_free_busy_query(
        self,
        request: web.Request,
        collection_id: str,
        resource_id: str,
        body_bytes: bytes,
    ) -> web.Response:
        """Evaluate a CALDAV:free-busy-query REPORT (RFC 4791 §7.10)."""
        try:
            depth = parse_depth_header(request)
            query = parse_free_busy_query(body_bytes)
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        if resource_id:
            res_path = ResourcePath.parse(f"/{collection_id}/{resource_id}")
            if await self.ctx.store.get_resource(res_path) is None:
                return web.Response(status=404, text="Resource not found")
            return web.Response(
                status=403,
                text="CALDAV:free-busy-query REPORT cannot be run on a calendar object resource",
            )

        if not collection_id:
            return dav_error_response(DAV, "supported-report")

        coll = CollectionPath.parse(f"/{collection_id}")
        coll_kind = await self.ctx.store.get_collection_kind(coll)
        if coll_kind is None:
            return web.Response(status=404, text="Collection not found")

        # RFC 4791 §7.10 opacity: return 404 rather than 403 when the caller
        # lacks read-free-busy / read privilege on the target collection.
        if not await has_any_privilege(
            request, self.ctx, collection_href(coll), _FREE_BUSY_PRIVS
        ):
            return web.Response(status=404, text="Collection not found")
        if coll_kind == CollectionKind.COLLECTION:
            return dav_error_response(DAV, "supported-report")

        return await self._evaluate_free_busy_response(request, coll, query, depth)

    async def _evaluate_free_busy_response(
        self,
        request: web.Request,
        coll: CollectionPath,
        query: FreeBusyQuery,
        depth: str,
    ) -> web.Response:
        """Validate time-range bounds before loading resources and build the free-busy response."""
        try:
            parse_time_range(
                query.time_range, require_both=True, max_span=MAX_EXPANSION_RANGE
            )
            allowed_resources = await self._allowed_collection_resources(
                request, coll, _FREE_BUSY_PRIVS, depth=depth
            )
            ics_body = await evaluate_free_busy_query(
                self.ctx.store, coll, query, depth=depth, resources=allowed_resources
            )
        except ExpansionLimitError:
            return _expansion_limit_response()
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        return web.Response(
            status=200, text=ics_body, content_type="text/calendar", charset="utf-8"
        )

    async def _reject_ordinary_collection(
        self, coll: CollectionPath
    ) -> web.Response | None:
        """Return 403 <D:supported-report/> when targeting an ordinary WebDAV collection."""
        if await self.ctx.store.get_collection_kind(coll) == CollectionKind.COLLECTION:
            return dav_error_response(DAV, "supported-report")
        return None

    async def _handle_sync_collection(
        self, request: web.Request, collection_id: str, body_bytes: bytes
    ) -> web.Response:
        """Evaluate a sync-collection REPORT (RFC 6578)."""
        try:
            parse_depth_header(request, default="0", allowed=_DEPTH_ZERO_ONLY)
            query = parse_sync_collection(body_bytes)
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        if query.sync_level not in ("1", "infinite"):
            return web.Response(
                status=400,
                text="sync-collection REPORT requires DAV:sync-level of '1' or 'infinite'",
            )

        coll = CollectionPath.parse(f"/{collection_id}" if collection_id else "/")
        if denied := await check_privileges(
            request, self.ctx, [(collection_href(coll), _READ_PRIV)]
        ):
            return denied
        if collection_id and (err := await self._reject_ordinary_collection(coll)):
            return err

        allowed_resources = await self._allowed_collection_resources(
            request, coll, (_READ_PRIV,)
        )
        allowed_hrefs = (
            {res.href for res in allowed_resources}
            if allowed_resources is not None
            else None
        )
        try:
            result = await evaluate_sync_collection(
                self.ctx.store, coll, query, allowed_hrefs=allowed_hrefs
            )
        except InvalidSyncTokenError:
            return dav_error_response(DAV, "valid-sync-token")
        except SyncLimitError:
            return dav_error_response(
                DAV, "number-of-matches-within-limits", status=507
            )

        return xml_response(build_report_response(result))

    async def _handle_principal_property_search(
        self, request: web.Request, body_bytes: bytes
    ) -> web.Response:
        """Evaluate a principal-property-search REPORT (RFC 3744 §9.4)."""
        if denied := await check_privileges(
            request, self.ctx, [(request.path, _READ_PRIV)]
        ):
            return denied

        try:
            parsed = parse_principal_property_search(body_bytes)
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        query = PrincipalSearchQuery(
            criteria=parsed.criteria,
            props=parsed.props,
            user_id=current_user(request),
        )
        owner_href = await resolve_owner_href(self.ctx)
        multistatus = await evaluate_principal_search(
            self.ctx.principal_store, query, owner_href=owner_href
        )
        return xml_response(build_propfind_response_xml(multistatus))

    async def _handle_calendar_query(
        self, request: web.Request, collection_id: str, body_bytes: bytes
    ) -> web.Response:
        """Evaluate a calendar-query REPORT against stored resources."""
        try:
            depth = parse_depth_header(request)
            query = parse_calendar_query(body_bytes)
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        coll = CollectionPath.parse(f"/{collection_id}" if collection_id else "/")
        if denied := await check_privileges(
            request, self.ctx, [(collection_href(coll), _READ_PRIV)]
        ):
            return denied
        if collection_id and (err := await self._reject_ordinary_collection(coll)):
            return err

        try:
            validate_comp_filter(query.comp_filter)
            allowed_resources = await self._allowed_collection_resources(
                request, coll, (_READ_PRIV,), depth=depth
            )
            result = await evaluate_calendar_query(
                self.ctx.store, coll, query, depth=depth, resources=allowed_resources
            )
        except ExpansionLimitError:
            return _expansion_limit_response()
        except (
            UnsupportedFilterError,
            UnsupportedCollationError,
            InvalidFilterError,
        ) as err:
            return dav_error_response(CALDAV, _FILTER_ERROR_CONDITIONS[type(err)])

        return xml_response(build_report_response(result))

    async def _allowed_multiget_hrefs(
        self, request: web.Request, hrefs: list[str]
    ) -> set[str]:
        """Return canonical hrefs from `hrefs` on which the caller holds DAV:read."""
        canonical_hrefs: list[str] = []
        for href in hrefs:
            try:
                canonical_hrefs.append(ResourcePath.parse(href).canonical)
            except ValueError:
                continue
        return await filter_hrefs_by_privileges(
            request, self.ctx, canonical_hrefs, (_READ_PRIV,)
        )

    async def _handle_calendar_multiget(
        self, request: web.Request, collection_id: str, body_bytes: bytes
    ) -> web.Response:
        """Resolve specific resource hrefs for a calendar-multiget REPORT."""
        try:
            query = parse_calendar_multiget(
                body_bytes, max_hrefs=self.ctx.max_multiget_hrefs
            )
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        coll = CollectionPath.parse(f"/{collection_id}") if collection_id else None
        target_href = collection_href(coll) if coll is not None else "/"
        if denied := await check_privileges(
            request, self.ctx, [(target_href, _READ_PRIV)]
        ):
            return denied
        if coll is not None and (err := await self._reject_ordinary_collection(coll)):
            return err

        allowed_hrefs = await self._allowed_multiget_hrefs(request, query.hrefs)
        result = await evaluate_calendar_multiget(
            self.ctx.store, query, coll, allowed_hrefs=allowed_hrefs
        )
        return xml_response(build_report_response(result))
