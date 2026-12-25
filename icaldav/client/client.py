"""Asynchronous CalDAV client layered on top of `icaldav.webdav.client.WebDavClient`.

RFC References:
  - RFC 4918 Section 9.1: PROPFIND Method.
  - RFC 4918 Section 9.7: DELETE Method.
  - RFC 4791 Section 4.2 & 6.2.1: Calendar Collections & CALDAV:calendar-home-set.
  - RFC 4791 Section 5.2: Calendar Object Resources (GET / PUT).
  - RFC 4791 Section 7.8: calendar-query REPORT.
  - RFC 4791 Section 7.9: calendar-multiget REPORT.
  - RFC 5397 Section 3: DAV:current-user-principal Property.
  - RFC 6764 Sections 5–6: CalDAV Well-Known URI & Client Bootstrapping.
  - RFC 7617: HTTP Basic Authentication.
  - RFC 6750: OAuth 2.0 Bearer Token Usage.
  - RFC 9110 Section 11.6.1: WWW-Authenticate Header Field.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Self

import aiohttp

from icaldav.client import discovery as _discovery
from icaldav.client.discovery import CalendarInfo
from icaldav.engine.models import ReportResource
from icaldav.store.types import PropertyTag
from icaldav.webdav.client.auth import AuthProvider
from icaldav.webdav.client.client import WebDavClient
from icaldav.webdav.client.sync import paginate_sync_collection
from icaldav.webdav.client.transport import DEFAULT_MAX_XML_RESPONSE_BYTES
from icaldav.xml.codec import parse_clark_tag, unquote_etag
from icaldav.xml.namespaces import DAV, DavProp
from icaldav.xml.propfind import (
    PropfindItem,
    build_propfind_xml,
    parse_multistatus_xml,
)
from icaldav.xml.report import (
    SyncCollectionPage,
    build_calendar_multiget_xml,
    build_calendar_query_xml,
    build_free_busy_query_xml,
    build_principal_property_search_xml,
    build_sync_collection_xml,
    parse_report_response,
    parse_sync_collection_page,
)

__all__ = ["CalDavClient", "CalendarInfo"]

_DEFAULT_PROPFIND_PROPS: tuple[PropertyTag, ...] = (
    PropertyTag(DAV, DavProp.RESOURCETYPE),
    PropertyTag(DAV, DavProp.GETETAG),
    PropertyTag(DAV, DavProp.DISPLAYNAME),
)


class CalDavClient:
    """Asynchronous CalDAV client composing `WebDavClient` for HTTP/WebDAV transport."""

    def __init__(
        self,
        session: aiohttp.ClientSession | None = None,
        auth: AuthProvider | None = None,
        *,
        max_xml_response_bytes: int | None = DEFAULT_MAX_XML_RESPONSE_BYTES,
    ) -> None:
        """Initialize CalDavClient backed by a `WebDavClient` instance.

        Args:
            session: Optional existing aiohttp.ClientSession. Caller-owned sessions
                are never closed or replaced by this client.
            auth: Optional AuthProvider supplying per-request `Authorization` headers.
            max_xml_response_bytes: Maximum allowed size in bytes (after content
                decompression) for XML responses. Defaults to 32 MiB; pass `None` to
                disable the limit.
        """
        self.webdav = WebDavClient(
            session=session,
            auth=auth,
            max_xml_response_bytes=max_xml_response_bytes,
        )

    @property
    def auth(self) -> AuthProvider | None:
        """Active per-request authentication provider delegated to `self.webdav`."""
        return self.webdav.auth

    async def close(self) -> None:
        """Close the underlying ClientSession if owned by this client instance."""
        await self.webdav.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        await self.close()

    async def discover_principal(self, url: str) -> str:
        """Discover the authenticated user's principal URL (RFC 6764 §5–§6, RFC 5397 §3)."""
        return await _discovery.discover_principal(self.webdav, url)

    async def discover_calendar_homes(self, principal_url: str) -> list[str]:
        """Discover a principal's calendar home collection URLs (RFC 4791 §6.2.1)."""
        return await _discovery.discover_calendar_homes(self.webdav, principal_url)

    async def list_calendars(self, calendar_home_url: str) -> list[CalendarInfo]:
        """List calendar collections inside a calendar home collection (RFC 4791 §4.2, §6.2.1)."""
        return await _discovery.list_calendars(self.webdav, calendar_home_url)

    async def discover_calendars(self, url: str) -> list[CalendarInfo]:
        """Run full HTTP CalDAV autodiscovery from a server URL to calendar listings."""
        return await _discovery.discover_calendars(self.webdav, url)

    async def propfind(
        self, url: str, depth: int = 1, props: list[str] | None = None
    ) -> list[PropfindItem]:
        """Perform a WebDAV PROPFIND request returning CalDAV-aware `PropfindItem` entries."""
        prop_tags = (
            [parse_clark_tag(p, default_ns=DAV) for p in props]
            if props
            else _DEFAULT_PROPFIND_PROPS
        )
        body = build_propfind_xml(prop_tags)
        content, _ = await self.webdav.xml_request(
            "PROPFIND", url, body, headers={"Depth": str(depth)}
        )
        return parse_multistatus_xml(content)

    async def get_resource(self, url: str) -> tuple[str, str]:
        """Fetch raw iCalendar content and ETag from a calendar resource URL via HTTP GET."""
        headers = {"Accept": "text/calendar, text/plain, */*"}
        async with self.webdav.request(
            "GET", url, headers=headers, expected_status=200
        ) as resp:
            ics_text = await resp.text()
            return ics_text, unquote_etag(resp.headers.get("ETag", ""))

    async def put_resource(
        self, url: str, ics_content: str, etag: str | None = None
    ) -> str:
        """Create or update a calendar object resource via HTTP PUT."""
        return await self.webdav.put_stream(
            url,
            ics_content.encode("utf-8"),
            content_type="text/calendar; charset=utf-8",
            etag=etag,
        )

    async def delete_resource(self, url: str, etag: str | None = None) -> None:
        """Delete a calendar resource via HTTP DELETE."""
        await self.webdav.delete_resource(url, etag=etag)

    async def copy_resource(
        self,
        url: str,
        destination: str,
        overwrite: bool = True,
        etag: str | None = None,
    ) -> int:
        """Copy a calendar resource to a destination URI via HTTP COPY."""
        return await self.webdav.copy_resource(
            url, destination, overwrite=overwrite, etag=etag
        )

    async def move_resource(
        self,
        url: str,
        destination: str,
        overwrite: bool = True,
        etag: str | None = None,
    ) -> int:
        """Move a calendar resource to a destination URI via HTTP MOVE."""
        return await self.webdav.move_resource(
            url, destination, overwrite=overwrite, etag=etag
        )

    async def proppatch(
        self,
        url: str,
        set_props: dict[PropertyTag, str] | None = None,
        remove_props: Sequence[PropertyTag] | None = None,
        etag: str | None = None,
    ) -> dict[PropertyTag, int]:
        """Update or remove custom properties on a resource or collection via PROPPATCH."""
        return await self.webdav.proppatch(
            url, set_props=set_props, remove_props=remove_props, etag=etag
        )

    async def calendar_query(
        self,
        url: str,
        component: str = "VEVENT",
        time_start: str | None = None,
        time_end: str | None = None,
    ) -> list[ReportResource]:
        """Perform a CalDAV calendar-query REPORT to filter resources by type and time range."""
        body = build_calendar_query_xml(
            component=component, time_start=time_start, time_end=time_end
        )
        content, _ = await self.webdav.xml_request(
            "REPORT", url, body, headers={"Depth": "1"}
        )
        return parse_report_response(content)

    async def calendar_multiget(
        self,
        url: str,
        hrefs: list[str],
    ) -> list[ReportResource]:
        """Perform a CalDAV calendar-multiget REPORT to batch-fetch resources by href."""
        body = build_calendar_multiget_xml(hrefs=hrefs)
        content, _ = await self.webdav.xml_request("REPORT", url, body)
        return parse_report_response(content)

    async def free_busy_query(
        self,
        url: str,
        time_start: str,
        time_end: str,
        *,
        depth: str = "1",
    ) -> str:
        """Perform a CalDAV free-busy-query REPORT to retrieve VFREEBUSY data over a time range."""
        body = build_free_busy_query_xml(time_start=time_start, time_end=time_end)
        headers = {
            "Content-Type": "application/xml; charset=utf-8",
            "Depth": depth,
        }
        async with self.webdav.request(
            "REPORT", url, data=body, headers=headers, expected_status=200
        ) as resp:
            return await resp.text()

    async def principal_property_search(
        self,
        url: str = "/",
        match: str = "",
        prop_tag: str = "displayname",
    ) -> list[PropfindItem]:
        """Perform a WebDAV principal-property-search REPORT returning CalDAV `PropfindItem` entries."""
        body = build_principal_property_search_xml(
            match=match, prop_tag=parse_clark_tag(prop_tag, default_ns=DAV)
        )
        content, _ = await self.webdav.xml_request(
            "REPORT", url, body, headers={"Depth": "0"}
        )
        return parse_multistatus_xml(content)

    async def _sync_collection_page(
        self,
        url: str,
        sync_token: str | None = "",
        limit: int | None = None,
    ) -> SyncCollectionPage:
        """Fetch a single page of CalDAV sync-collection REPORT results."""
        body = build_sync_collection_xml(sync_token=sync_token or "", limit=limit)
        content, final_url = await self.webdav.xml_request(
            "REPORT",
            url,
            body,
            headers={"Depth": "0"},
            check_sync_precondition=True,
        )
        return parse_sync_collection_page(content, collection_url=final_url)

    async def sync_collection(
        self,
        url: str,
        sync_token: str | None = "",
        limit: int | None = None,
        auto_paginate: bool = False,
    ) -> SyncCollectionPage:
        """Perform a WebDAV sync-collection REPORT (RFC 6578), returning `ReportResource` entries."""
        if not auto_paginate:
            return await self._sync_collection_page(url, sync_token, limit)
        resources, final_token, deleted_hrefs = await paginate_sync_collection(
            lambda token: self._sync_collection_page(url, token, limit),
            sync_token,
        )
        return SyncCollectionPage(
            resources=resources,
            sync_token=final_token,
            has_more=False,
            deleted_hrefs=deleted_hrefs,
        )
