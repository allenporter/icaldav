"""Server REPORT handlers for calendar-query, calendar-multiget, free-busy-query, sync-collection, and principal-property-search.

RFC Reference:
    - RFC 3253 Section 3.6: REPORT Method.
    - RFC 4791 Section 7.8: calendar-query REPORT.
    - RFC 4791 Section 7.9: calendar-multiget REPORT.
    - RFC 4791 Section 7.10: free-busy-query REPORT.
"""

from aiohttp import web

from icaldav.engine.core import CoreWebDavEngine
from icaldav.engine.models import PrincipalSearchQuery
from icaldav.filter import (
    InvalidFilterError,
    UnsupportedCollationError,
    UnsupportedFilterError,
)
from icaldav.server.handlers.decorators import path_args
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalStore
from icaldav.store.types import (
    CollectionPath,
    InvalidSyncTokenError,
    LocalStore,
    ResourcePath,
)
from icaldav.xml.error import build_dav_error_xml
from icaldav.xml.namespaces import CALDAV, DAV, CalDavReport, DavReport
from icaldav.xml.propfind.response import build_propfind_response_xml
from icaldav.xml.report.request import (
    parse_calendar_multiget,
    parse_calendar_query,
    parse_free_busy_query,
    parse_principal_property_search,
    parse_report_root_tag,
    parse_sync_collection,
)
from icaldav.xml.report.response import build_report_response


def _parse_depth_header(request: web.Request) -> str:
    """Parse and validate an optional Depth header ('0', '1', or 'infinity'; default '0')."""
    depths = request.headers.getall("Depth", [])
    if len(depths) > 1:
        raise ValueError("Duplicate Depth headers")
    depth = depths[0].strip().lower() if depths else "0"
    if depth not in ("0", "1", "infinity"):
        raise ValueError(f"Invalid Depth header: {depth!r}")
    return depth


class ReportHandler:
    """Handler for CalDAV REPORT method queries."""

    def __init__(
        self,
        store: LocalStore,
        principal_store: PrincipalStore | None = None,
    ) -> None:
        self.store = store
        self.principal_store = principal_store or InMemoryPrincipalStore()
        self.engine = CoreWebDavEngine()

    @path_args
    async def handle_report(
        self,
        request: web.Request,
        collection_id: str = "",
        resource_id: str = "",
        tail: str = "",
    ) -> web.Response:
        """Handle REPORT request dispatching to supported WebDAV/CalDAV report types."""
        body_bytes = await request.read()
        if not body_bytes:
            return web.Response(status=400, text="REPORT requires XML body")

        root_tag = parse_report_root_tag(body_bytes)
        if not root_tag:
            return web.Response(status=400, text="Invalid XML")

        if root_tag == CalDavReport.FREE_BUSY_QUERY:
            return await self._handle_free_busy_query(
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
            return await self._handle_calendar_multiget(collection_id, body_bytes)
        if root_tag == DavReport.PRINCIPAL_PROPERTY_SEARCH:
            return await self._handle_principal_property_search(request, body_bytes)
        if root_tag == DavReport.SYNC_COLLECTION:
            return await self._handle_sync_collection(
                request, collection_id, body_bytes
            )
        return web.Response(status=400, text=f"Unsupported REPORT type: {root_tag}")

    async def _handle_free_busy_query(
        self,
        request: web.Request,
        collection_id: str,
        resource_id: str,
        body_bytes: bytes,
    ) -> web.Response:
        """Evaluate a CALDAV:free-busy-query REPORT (RFC 4791 §7.10)."""
        try:
            depth = _parse_depth_header(request)
            query = parse_free_busy_query(body_bytes)
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        if resource_id:
            res_path = ResourcePath.parse(f"/{collection_id}/{resource_id}")
            if await self.store.get_resource(res_path) is None:
                return web.Response(status=404, text="Resource not found")
            return web.Response(
                status=403,
                text="CALDAV:free-busy-query REPORT cannot be run on a calendar object resource",
            )

        if not collection_id:
            return web.Response(
                status=403,
                body=build_dav_error_xml(DAV, "supported-report"),
                content_type="application/xml",
                charset="utf-8",
            )

        coll = CollectionPath.parse(f"/{collection_id}")
        if not await self.store.collection_exists(coll):
            return web.Response(status=404, text="Collection not found")

        try:
            ics_body = await self.engine.evaluate_free_busy_query(
                self.store, coll, query, depth=depth
            )
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        return web.Response(
            status=200,
            text=ics_body,
            content_type="text/calendar",
            charset="utf-8",
        )

    async def _handle_sync_collection(
        self, request: web.Request, collection_id: str, body_bytes: bytes
    ) -> web.Response:
        """Evaluate a sync-collection REPORT (RFC 6578)."""
        depths = request.headers.getall("Depth", [])
        if len(depths) > 1 or (len(depths) == 1 and depths[0].strip() != "0"):
            return web.Response(
                status=400, text="sync-collection REPORT requires Depth: 0"
            )

        try:
            query = parse_sync_collection(body_bytes)
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        if query.sync_level not in ("1", "infinite"):
            return web.Response(
                status=400,
                text="sync-collection REPORT requires DAV:sync-level of '1' or 'infinite'",
            )

        coll = CollectionPath.parse(f"/{collection_id}" if collection_id else "/")
        try:
            result = await self.engine.evaluate_sync_collection(self.store, coll, query)
        except InvalidSyncTokenError:
            return web.Response(
                status=403,
                body=build_dav_error_xml(DAV, "valid-sync-token"),
                content_type="application/xml",
                charset="utf-8",
            )

        xml_bytes = build_report_response(result)
        return web.Response(
            status=207,
            body=xml_bytes,
            content_type="application/xml",
            charset="utf-8",
        )

    async def _handle_principal_property_search(
        self, request: web.Request, body_bytes: bytes
    ) -> web.Response:
        """Evaluate a principal-property-search REPORT (RFC 3744 §9.4)."""
        query = parse_principal_property_search(body_bytes)
        query = PrincipalSearchQuery(
            criteria=query.criteria,
            props=query.props,
            user_id=request.get("user"),
        )
        multistatus = await self.engine.evaluate_principal_search(
            self.principal_store, query
        )
        xml_bytes = build_propfind_response_xml(multistatus)
        return web.Response(
            status=207,
            body=xml_bytes,
            content_type="application/xml",
            charset="utf-8",
        )

    async def _handle_calendar_query(
        self, request: web.Request, collection_id: str, body_bytes: bytes
    ) -> web.Response:
        """Evaluate a calendar-query REPORT against stored resources."""
        try:
            depth = _parse_depth_header(request)
            query = parse_calendar_query(body_bytes)
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        coll = CollectionPath.parse(f"/{collection_id}" if collection_id else "/")
        try:
            result = await self.engine.evaluate_calendar_query(
                self.store, coll, query, depth=depth
            )
        except UnsupportedFilterError:
            return web.Response(
                status=403,
                body=build_dav_error_xml(CALDAV, "supported-filter"),
                content_type="application/xml",
                charset="utf-8",
            )
        except UnsupportedCollationError:
            return web.Response(
                status=403,
                body=build_dav_error_xml(CALDAV, "supported-collation"),
                content_type="application/xml",
                charset="utf-8",
            )
        except InvalidFilterError:
            return web.Response(
                status=403,
                body=build_dav_error_xml(CALDAV, "valid-filter"),
                content_type="application/xml",
                charset="utf-8",
            )

        xml_bytes = build_report_response(result)
        return web.Response(
            status=207,
            body=xml_bytes,
            content_type="application/xml",
            charset="utf-8",
        )

    async def _handle_calendar_multiget(
        self, collection_id: str, body_bytes: bytes
    ) -> web.Response:
        """Resolve specific resource hrefs for a calendar-multiget REPORT."""
        query = parse_calendar_multiget(body_bytes)
        coll = CollectionPath.parse(f"/{collection_id}") if collection_id else None
        result = await self.engine.evaluate_calendar_multiget(self.store, query, coll)
        xml_bytes = build_report_response(result)
        return web.Response(
            status=207,
            body=xml_bytes,
            content_type="application/xml",
            charset="utf-8",
        )
