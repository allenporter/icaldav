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

import ssl
from collections.abc import Sequence
from typing import Self

import aiohttp

from icaldav.client import discovery as _discovery
from icaldav.client.discovery import CalendarInfo
from icaldav.client.exceptions import CALDAV_ERROR_CLASSES
from icaldav.engine.models import ReportResource
from icaldav.protocol import (
    CALENDAR_CONTENT_TYPE,
    DEFAULT_CALENDAR_CONTENT_TYPE,
    ICalComponent,
)
from icaldav.webdav.client.auth import AuthProvider
from icaldav.webdav.client.client import WebDavClient
from icaldav.webdav.client.transport import (
    DEFAULT_MAX_XML_RESPONSE_BYTES,
    RetryPolicy,
)
from icaldav.webdav.protocol import (
    DavProp,
    Depth,
    HttpHeader,
    HttpMethod,
    MediaType,
)
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import unquote_etag
from icaldav.xml.namespaces import CALDAV, CalDavProp
from icaldav.xml.propfind import CALDAV_HREF_SET_PROPS, PropfindItem
from icaldav.xml.report import (
    SyncCollectionPage,
    build_calendar_multiget_xml,
    build_calendar_query_xml,
    build_free_busy_query_xml,
    parse_report_response,
)

__all__ = ["CalDavClient", "CalendarInfo"]

_CALDAV_CALENDAR_DATA_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_DATA)


class CalDavClient:
    """Asynchronous CalDAV client composing `WebDavClient` for HTTP/WebDAV transport."""

    def __init__(
        self,
        session: aiohttp.ClientSession | None = None,
        auth: AuthProvider | None = None,
        *,
        max_xml_response_bytes: int | None = DEFAULT_MAX_XML_RESPONSE_BYTES,
        timeout: aiohttp.ClientTimeout | float | None = None,
        ssl: ssl.SSLContext | bool | None = None,
        retry_policy: RetryPolicy | None = None,
    ) -> None:
        """Initialize CalDavClient backed by a `WebDavClient` instance.

        Args:
            session: Optional existing aiohttp.ClientSession. Caller-owned sessions
                are never closed or replaced by this client.
            auth: Optional AuthProvider supplying per-request `Authorization` headers.
            max_xml_response_bytes: Maximum allowed size in bytes (after content
                decompression) for XML responses. Defaults to 32 MiB; pass `None` to
                disable the limit.
            timeout: Per-attempt timeout as seconds or `aiohttp.ClientTimeout` (note
                that `total` also bounds streaming downloads). When `None`, owned
                sessions default to `DEFAULT_HTTP_TIMEOUT` (30s total) and caller-owned
                sessions keep their own timeout; pass `aiohttp.ClientTimeout(total=None)`
                to disable timeouts explicitly.
            ssl: Optional TLS configuration (`ssl.SSLContext` or `bool`). Applied on the
                owned session's connector or per request on caller-owned sessions.
            retry_policy: Optional `RetryPolicy` controlling retries, exponential backoff,
                and `429`/`Retry-After` handling. Defaults to `None` (no retries).
        """
        self.webdav = WebDavClient(
            session=session,
            auth=auth,
            max_xml_response_bytes=max_xml_response_bytes,
            timeout=timeout,
            ssl=ssl,
            retry_policy=retry_policy,
            error_classes=CALDAV_ERROR_CLASSES,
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
        items = await self.webdav.propfind(
            url,
            depth=depth,
            props=props,
            extra_href_set_props=CALDAV_HREF_SET_PROPS,
        )
        return [PropfindItem(href=i.href, propstats=i.propstats) for i in items]

    async def get_resource(self, url: str) -> tuple[str, str]:
        """Fetch raw iCalendar content and ETag from a calendar resource URL via HTTP GET."""
        headers: dict[str, str] = {
            HttpHeader.ACCEPT: f"{CALENDAR_CONTENT_TYPE}, {MediaType.TEXT_PLAIN}, */*"
        }
        async with self.webdav.request(
            HttpMethod.GET, url, headers=headers, expected_status=200
        ) as resp:
            ics_text = await resp.text()
            return ics_text, unquote_etag(resp.headers.get(HttpHeader.ETAG, ""))

    async def put_resource(
        self,
        url: str,
        ics_content: str,
        etag: str | None = None,
        *,
        if_header: str | None = None,
    ) -> str:
        """Create or update a calendar object resource via HTTP PUT."""
        return await self.webdav.put_stream(
            url,
            ics_content.encode("utf-8"),
            content_type=DEFAULT_CALENDAR_CONTENT_TYPE,
            etag=etag,
            if_header=if_header,
        )

    async def delete_resource(
        self,
        url: str,
        etag: str | None = None,
        *,
        if_header: str | None = None,
    ) -> None:
        """Delete a calendar resource via HTTP DELETE."""
        await self.webdav.delete_resource(url, etag=etag, if_header=if_header)

    async def copy_resource(
        self,
        url: str,
        destination: str,
        overwrite: bool = True,
        etag: str | None = None,
        *,
        if_header: str | None = None,
    ) -> int:
        """Copy a calendar resource to a destination URI via HTTP COPY."""
        return await self.webdav.copy_resource(
            url, destination, overwrite=overwrite, etag=etag, if_header=if_header
        )

    async def move_resource(
        self,
        url: str,
        destination: str,
        overwrite: bool = True,
        etag: str | None = None,
        *,
        if_header: str | None = None,
    ) -> int:
        """Move a calendar resource to a destination URI via HTTP MOVE."""
        return await self.webdav.move_resource(
            url, destination, overwrite=overwrite, etag=etag, if_header=if_header
        )

    async def proppatch(
        self,
        url: str,
        set_props: dict[PropertyTag, str] | None = None,
        remove_props: Sequence[PropertyTag] | None = None,
        etag: str | None = None,
        *,
        if_header: str | None = None,
    ) -> dict[PropertyTag, int]:
        """Update or remove custom properties on a resource or collection via PROPPATCH."""
        return await self.webdav.proppatch(
            url,
            set_props=set_props,
            remove_props=remove_props,
            etag=etag,
            if_header=if_header,
        )

    async def calendar_query(
        self,
        url: str,
        component: str = ICalComponent.VEVENT,
        time_start: str | None = None,
        time_end: str | None = None,
    ) -> list[ReportResource]:
        """Perform a CalDAV calendar-query REPORT to filter resources by type and time range."""
        body = build_calendar_query_xml(
            component=component, time_start=time_start, time_end=time_end
        )
        content, _ = await self.webdav.xml_request(
            HttpMethod.REPORT, url, body, headers={HttpHeader.DEPTH: Depth.ONE}
        )
        return parse_report_response(content)

    async def calendar_multiget(
        self,
        url: str,
        hrefs: list[str],
    ) -> list[ReportResource]:
        """Perform a CalDAV calendar-multiget REPORT to batch-fetch resources by href."""
        body = build_calendar_multiget_xml(hrefs=hrefs)
        content, _ = await self.webdav.xml_request(HttpMethod.REPORT, url, body)
        return parse_report_response(content)

    async def free_busy_query(
        self,
        url: str,
        time_start: str,
        time_end: str,
        *,
        depth: str = Depth.ONE,
    ) -> str:
        """Perform a CalDAV free-busy-query REPORT to retrieve VFREEBUSY data over a time range."""
        body = build_free_busy_query_xml(time_start=time_start, time_end=time_end)
        headers: dict[str, str] = {
            HttpHeader.CONTENT_TYPE: MediaType.XML_UTF8,
            HttpHeader.DEPTH: depth,
        }
        async with self.webdav.request(
            HttpMethod.REPORT, url, data=body, headers=headers, expected_status=200
        ) as resp:
            return await resp.text()

    async def principal_property_search(
        self,
        url: str = "/",
        match: str = "",
        prop_tag: str = DavProp.DISPLAYNAME,
    ) -> list[PropfindItem]:
        """Perform a WebDAV principal-property-search REPORT returning CalDAV `PropfindItem` entries."""
        items = await self.webdav.principal_property_search(
            url=url,
            match=match,
            prop_tag=prop_tag,
            extra_href_set_props=CALDAV_HREF_SET_PROPS,
        )
        return [PropfindItem(href=i.href, propstats=i.propstats) for i in items]

    async def sync_collection(
        self,
        url: str,
        sync_token: str | None = "",
        limit: int | None = None,
        auto_paginate: bool = False,
    ) -> SyncCollectionPage:
        """Perform a WebDAV sync-collection REPORT (RFC 6578), returning `ReportResource` entries."""
        page = await self.webdav.sync_collection(
            url,
            sync_token=sync_token,
            limit=limit,
            auto_paginate=auto_paginate,
        )
        return SyncCollectionPage(
            resources=[
                ReportResource(
                    href=item.href,
                    etag=item.etag,
                    ics_data=item.properties.get(_CALDAV_CALENDAR_DATA_TAG),
                )
                for item in page.resources
            ],
            sync_token=page.sync_token,
            has_more=page.has_more,
            deleted_hrefs=page.deleted_hrefs,
        )
