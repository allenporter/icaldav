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
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Self

import aiohttp

from icaldav.client import discovery
from icaldav.client.discovery import CalendarInfo
from icaldav.client.exceptions import CALDAV_ERROR_CLASSES, CalDavError
from icaldav.client.resources import format_query_timestamp
from icaldav.engine.models import ReportResource
from icaldav.engine.validation import apply_caldav_timezones
from icaldav.protocol import (
    CALDAV,
    CALDAV_NO_TIMEZONE_CLASS,
    CALDAV_TIMEZONES_HEADER,
    CALENDAR_CONTENT_TYPE,
    DEFAULT_CALENDAR_CONTENT_TYPE,
    CalDavProp,
    ICalComponent,
)
from icaldav.webdav.client.auth import AuthProvider
from icaldav.webdav.client.client import AddMemberResult, OptionsResult, WebDavClient
from icaldav.webdav.client.transport import (
    DEFAULT_MAX_XML_RESPONSE_BYTES,
    RetryPolicy,
    apply_precondition_headers,
    read_bounded_body,
)
from icaldav.webdav.protocol import (
    DAV,
    DavProp,
    Depth,
    HttpHeader,
    HttpMethod,
    MediaType,
    Overwrite,
    unquote_etag,
)
from icaldav.webdav.store.types import PropertyTag
from icaldav.xml.codec import normalize_component_name
from icaldav.xml.propfind import CALDAV_HREF_SET_PROPS, PropfindItem
from icaldav.xml.proppatch import (
    build_mkcalendar_xml,
    encode_supported_calendar_component_set,
)
from icaldav.xml.report import (
    DEFAULT_MAX_MULTIGET_HREFS,
    SyncCollectionPage,
    build_calendar_multiget_xml,
    build_calendar_query_xml,
    build_free_busy_query_xml,
    parse_report_response,
)

__all__ = ["CalDavClient"]

_CALDAV_CALENDAR_DATA_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_DATA)
_CALDAV_DESCRIPTION_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_DESCRIPTION)
_CALDAV_TIMEZONE_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE)
_CALDAV_TIMEZONE_ID_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE_ID)
_CALDAV_COMPONENT_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)
_DAV_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)


def _normalize_supported_components(components: Sequence[str]) -> tuple[str, ...]:
    """Validate and uppercase non-empty ASCII calendar component names preserving order."""
    if isinstance(components, (str, bytes)):
        raise TypeError(
            "supported_components must be a sequence of strings, not str or bytes"
        )
    if not components:
        raise ValueError("supported_components must contain at least one component")
    return tuple(dict.fromkeys(normalize_component_name(raw) for raw in components))


def _coerce_query_timestamp(value: str | datetime, *, name: str) -> str:
    """Normalize a raw UTC timestamp string or timezone-aware `datetime` for REPORT queries."""
    if isinstance(value, str):
        return value
    formatted = format_query_timestamp(value, name=name)
    if formatted is None:
        raise ValueError(
            f"{name} must be a non-empty string or timezone-aware datetime"
        )
    return formatted


def _parse_report_response_or_raise(content: bytes) -> list[ReportResource]:
    """Parse a REPORT Multi-Status body or raise `CalDavError` on invalid XML."""
    try:
        return parse_report_response(content)
    except ValueError as err:
        raise CalDavError(f"Invalid Multi-Status response XML: {err}") from err


def _apply_timezones_header(
    headers: dict[str, str], include_timezones: bool | None
) -> None:
    if include_timezones is not None:
        headers[CALDAV_TIMEZONES_HEADER] = "T" if include_timezones else "F"


def _build_mkcalendar_props(
    *,
    displayname: str | None,
    description: str | None,
    supported_components: Sequence[str] | None,
    timezone: str | None,
    timezone_id: str | None,
    set_props: Mapping[PropertyTag, str] | None,
) -> dict[PropertyTag, str]:
    """Merge convenience MKCALENDAR properties with `set_props`, rejecting duplicates."""
    if timezone_id is not None and (
        not timezone_id or timezone_id != timezone_id.strip()
    ):
        raise ValueError(
            "timezone_id must be non-empty without leading or trailing whitespace"
        )
    convenience: dict[PropertyTag, str] = {
        tag: value
        for tag, value in (
            (_DAV_DISPLAYNAME_TAG, displayname),
            (_CALDAV_DESCRIPTION_TAG, description),
            (_CALDAV_TIMEZONE_TAG, timezone),
            (_CALDAV_TIMEZONE_ID_TAG, timezone_id),
        )
        if value is not None
    }
    if supported_components is not None:
        convenience[_CALDAV_COMPONENT_SET_TAG] = (
            encode_supported_calendar_component_set(
                _normalize_supported_components(supported_components)
            )
        )
    merged = convenience if set_props is None else {**convenience, **set_props}
    if set_props is not None and (overlap := convenience.keys() & set_props.keys()):
        tags = ", ".join(f"{{{t.namespace}}}{t.name}" for t in overlap)
        raise ValueError(
            f"Duplicate MKCALENDAR properties in kwargs and set_props: {tags}"
        )
    if {_CALDAV_TIMEZONE_TAG, _CALDAV_TIMEZONE_ID_TAG} <= merged.keys():
        raise ValueError("Cannot specify both timezone and timezone_id on MKCALENDAR")
    return merged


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
                are never closed or replaced by this client. With `auth`, the client
                keeps its own cookies instead of sharing the session's.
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
        self._max_response_bytes = max_xml_response_bytes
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

    async def options(self, url: str) -> OptionsResult:
        """Query server-advertised HTTP methods and DAV capability tokens via OPTIONS (RFC 4791 §5.1)."""
        return await self.webdav.options(url)

    async def supports_timezones_by_reference(self, url: str) -> bool:
        """Return True iff the server advertises RFC 7809 `calendar-no-timezone` on OPTIONS."""
        result = await self.options(url)
        return CALDAV_NO_TIMEZONE_CLASS in result.dav

    async def mkcalendar(
        self,
        url: str,
        *,
        displayname: str | None = None,
        description: str | None = None,
        supported_components: Sequence[str] | None = None,
        timezone: str | None = None,
        timezone_id: str | None = None,
        set_props: Mapping[PropertyTag, str] | None = None,
        if_header: str | None = None,
    ) -> int:
        """Create a new calendar collection via MKCALENDAR (RFC 4791 §5.3.1), returning HTTP 201.

        Omits the request body when no properties are provided. Expects HTTP 201 so
        a `207 Multi-Status` failure response (collection not created) raises loudly.
        """
        props = _build_mkcalendar_props(
            displayname=displayname,
            description=description,
            supported_components=supported_components,
            timezone=timezone,
            timezone_id=timezone_id,
            set_props=set_props,
        )
        headers: dict[str, str] = {}
        body: bytes | None = None
        if props:
            body = build_mkcalendar_xml(props)
            headers[HttpHeader.CONTENT_TYPE] = MediaType.XML_UTF8
        apply_precondition_headers(headers, if_header=if_header)
        async with self.webdav.request(
            HttpMethod.MKCALENDAR,
            url,
            data=body,
            headers=headers,
            expected_status=201,
        ) as resp:
            return resp.status

    async def discover_principal(self, url: str) -> str:
        """Discover the authenticated user's principal URL (RFC 6764 §5–§6, RFC 5397 §3)."""
        return await discovery.discover_principal(self.webdav, url)

    async def discover_calendar_homes(self, principal_url: str) -> list[str]:
        """Discover a principal's calendar home collection URLs (RFC 4791 §6.2.1)."""
        return await discovery.discover_calendar_homes(self.webdav, principal_url)

    async def list_calendars(self, calendar_home_url: str) -> list[CalendarInfo]:
        """List calendar collections inside a calendar home collection (RFC 4791 §4.2, §6.2.1)."""
        return await discovery.list_calendars(self.webdav, calendar_home_url)

    async def discover_calendars(self, url: str) -> list[CalendarInfo]:
        """Run full HTTP CalDAV autodiscovery from a server URL to calendar listings."""
        return await discovery.discover_calendars(self.webdav, url)

    async def propfind(
        self,
        url: str,
        depth: int | Depth = 1,
        props: Sequence[str] | None = None,
    ) -> list[PropfindItem]:
        """Perform a WebDAV PROPFIND request returning CalDAV-aware `PropfindItem` entries."""
        items = await self.webdav.propfind(
            url,
            depth=depth,
            props=props,
            extra_href_set_props=CALDAV_HREF_SET_PROPS,
        )
        return [PropfindItem(href=i.href, propstats=i.propstats) for i in items]

    async def _read_bounded_text(self, resp: aiohttp.ClientResponse) -> str:
        """Read and decode a text response body bounded by `_max_response_bytes`."""
        if self._max_response_bytes is None:
            return await resp.text()
        raw = await read_bounded_body(resp, self._max_response_bytes)
        encoding = resp.charset or "utf-8"
        try:
            return raw.decode(encoding)
        except LookupError:
            return raw.decode("utf-8")

    async def get_resource(
        self, url: str, *, include_timezones: bool | None = None
    ) -> tuple[str, str]:
        """Fetch raw iCalendar content and ETag from a calendar resource URL via HTTP GET."""
        headers: dict[str, str] = {
            HttpHeader.ACCEPT: (
                f"{CALENDAR_CONTENT_TYPE}, {MediaType.TEXT_PLAIN};q=0.8, */*;q=0.5"
            )
        }
        _apply_timezones_header(headers, include_timezones)
        async with self.webdav.request(
            HttpMethod.GET, url, headers=headers, expected_status=200
        ) as resp:
            ics_text = await self._read_bounded_text(resp)
            return ics_text, unquote_etag(resp.headers.get(HttpHeader.ETAG, ""))

    async def put_resource(
        self,
        url: str,
        ics_content: str,
        etag: str | None = None,
        *,
        if_none_match: str | None = None,
        if_header: str | None = None,
        strip_standard_timezones: bool = False,
    ) -> str:
        """Create or update a calendar object resource via HTTP PUT.

        Pass `if_none_match="*"` when creating a new resource to avoid overwriting
        an existing one (RFC 4791 §5.3.2). Pass `strip_standard_timezones=True`
        against RFC 7809 servers to omit standard IANA VTIMEZONE components while
        preserving custom ones.
        """
        payload = (
            apply_caldav_timezones(ics_content, include_timezones=False)
            if strip_standard_timezones
            else ics_content
        )
        return await self.webdav.put_stream(
            url,
            payload.encode("utf-8"),
            content_type=DEFAULT_CALENDAR_CONTENT_TYPE,
            etag=etag,
            if_none_match=if_none_match,
            if_header=if_header,
        )

    async def add_member(
        self,
        url: str,
        ics_content: str,
        *,
        if_header: str | None = None,
        strip_standard_timezones: bool = False,
    ) -> AddMemberResult:
        """Create a new server-named calendar object resource via HTTP POST (RFC 4918 §9.5, RFC 5995)."""
        payload = (
            apply_caldav_timezones(ics_content, include_timezones=False)
            if strip_standard_timezones
            else ics_content
        )
        return await self.webdav.add_member(
            url,
            payload.encode("utf-8"),
            content_type=DEFAULT_CALENDAR_CONTENT_TYPE,
            if_header=if_header,
        )

    async def delete_resource(
        self,
        url: str,
        etag: str | None = None,
        *,
        if_none_match: str | None = None,
        if_header: str | None = None,
    ) -> None:
        """Delete a calendar resource via HTTP DELETE."""
        await self.webdav.delete_resource(
            url, etag=etag, if_none_match=if_none_match, if_header=if_header
        )

    async def copy_resource(
        self,
        url: str,
        destination: str,
        overwrite: bool | Overwrite = True,
        etag: str | None = None,
        *,
        if_none_match: str | None = None,
        if_header: str | None = None,
    ) -> int:
        """Copy a calendar resource to a destination URI via HTTP COPY."""
        return await self.webdav.copy_resource(
            url,
            destination,
            overwrite=overwrite,
            etag=etag,
            if_none_match=if_none_match,
            if_header=if_header,
        )

    async def move_resource(
        self,
        url: str,
        destination: str,
        overwrite: bool | Overwrite = True,
        etag: str | None = None,
        *,
        if_none_match: str | None = None,
        if_header: str | None = None,
    ) -> int:
        """Move a calendar resource to a destination URI via HTTP MOVE."""
        return await self.webdav.move_resource(
            url,
            destination,
            overwrite=overwrite,
            etag=etag,
            if_none_match=if_none_match,
            if_header=if_header,
        )

    async def copy_collection(
        self,
        url: str,
        destination: str,
        *,
        depth: Depth = Depth.INFINITY,
        overwrite: bool | Overwrite = Overwrite.TRUE,
        if_header: str | None = None,
    ) -> int:
        """Copy a collection to `destination` via HTTP COPY (RFC 4918 §9.8.3).

        Supports `Depth.ZERO` and `Depth.INFINITY`. Returns HTTP 201 or 204, and
        raises `CalDavMultiStatusError` on HTTP 207 descendant failures.
        """
        return await self.webdav.copy_collection(
            url,
            destination,
            depth=depth,
            overwrite=overwrite,
            if_header=if_header,
        )

    async def move_collection(
        self,
        url: str,
        destination: str,
        *,
        overwrite: bool | Overwrite = Overwrite.TRUE,
        if_header: str | None = None,
    ) -> int:
        """Move a collection to `destination` via HTTP MOVE with `Depth: infinity` (RFC 4918 §9.9.2).

        Returns HTTP 201 or 204, and raises `CalDavMultiStatusError` on HTTP 207
        descendant failures.
        """
        return await self.webdav.move_collection(
            url,
            destination,
            overwrite=overwrite,
            if_header=if_header,
        )

    async def proppatch(
        self,
        url: str,
        set_props: Mapping[PropertyTag, str] | None = None,
        remove_props: Sequence[PropertyTag] | None = None,
        etag: str | None = None,
        *,
        if_none_match: str | None = None,
        if_header: str | None = None,
    ) -> dict[PropertyTag, int]:
        """Update or remove custom properties on a resource or collection via PROPPATCH."""
        return await self.webdav.proppatch(
            url,
            set_props=set_props,
            remove_props=remove_props,
            etag=etag,
            if_none_match=if_none_match,
            if_header=if_header,
        )

    async def calendar_query(
        self,
        url: str,
        component: str = ICalComponent.VEVENT,
        time_start: str | datetime | None = None,
        time_end: str | datetime | None = None,
        *,
        uid: str | None = None,
        timezone: str | None = None,
        timezone_id: str | None = None,
        include_timezones: bool | None = None,
    ) -> list[ReportResource]:
        """Perform a CalDAV calendar-query REPORT to filter resources by type, time range, or UID.

        `time_start` and `time_end` accept either raw UTC timestamp strings
        (`YYYYMMDDTHHMMSSZ`) or timezone-aware `datetime` instances (naive
        `datetime` values raise `ValueError`).
        """
        body = build_calendar_query_xml(
            component=component,
            time_start=(
                _coerce_query_timestamp(time_start, name="time_start")
                if time_start is not None
                else None
            ),
            time_end=(
                _coerce_query_timestamp(time_end, name="time_end")
                if time_end is not None
                else None
            ),
            uid=uid,
            timezone=timezone,
            timezone_id=timezone_id,
        )
        headers: dict[str, str] = {HttpHeader.DEPTH: Depth.ONE}
        _apply_timezones_header(headers, include_timezones)
        content, _ = await self.webdav.xml_request(
            HttpMethod.REPORT, url, body, headers=headers
        )
        return _parse_report_response_or_raise(content)

    async def calendar_multiget(
        self,
        url: str,
        hrefs: Sequence[str],
        *,
        batch_size: int | None = DEFAULT_MAX_MULTIGET_HREFS,
        include_timezones: bool | None = None,
    ) -> list[ReportResource]:
        """Perform one or more CalDAV calendar-multiget REPORTs to fetch resources by href.

        Returns `[]` without sending an HTTP request when `hrefs` is empty (RFC 4791 §9.10
        requires at least one `DAV:href`). When `batch_size` is set, splits `hrefs`
        sequentially into chunks of at most `batch_size` and concatenates results.
        """
        if batch_size is not None and (
            not isinstance(batch_size, int)
            or isinstance(batch_size, bool)
            or batch_size <= 0
        ):
            raise ValueError(
                f"batch_size must be a positive integer or None, got {batch_size!r}"
            )
        if isinstance(hrefs, (str, bytes)):
            raise TypeError("hrefs must be a sequence of strings, not str or bytes")
        if not hrefs:
            return []
        step = len(hrefs) if batch_size is None else batch_size
        headers: dict[str, str] = {}
        _apply_timezones_header(headers, include_timezones)
        results: list[ReportResource] = []
        for start in range(0, len(hrefs), step):
            body = build_calendar_multiget_xml(hrefs=hrefs[start : start + step])
            content, _ = await self.webdav.xml_request(
                HttpMethod.REPORT, url, body, headers=headers or None
            )
            results.extend(_parse_report_response_or_raise(content))
        return results

    async def free_busy_query(
        self,
        url: str,
        time_start: str | datetime,
        time_end: str | datetime,
        *,
        depth: Depth = Depth.ONE,
    ) -> str:
        """Perform a CalDAV free-busy-query REPORT to retrieve VFREEBUSY data over a time range.

        `time_start` and `time_end` accept either raw UTC timestamp strings
        (`YYYYMMDDTHHMMSSZ`) or timezone-aware `datetime` instances (naive
        `datetime` values raise `ValueError`).
        """
        body = build_free_busy_query_xml(
            time_start=_coerce_query_timestamp(time_start, name="time_start"),
            time_end=_coerce_query_timestamp(time_end, name="time_end"),
        )
        headers: dict[str, str] = {
            HttpHeader.CONTENT_TYPE: MediaType.XML_UTF8,
            HttpHeader.DEPTH: depth,
        }
        async with self.webdav.request(
            HttpMethod.REPORT, url, data=body, headers=headers, expected_status=200
        ) as resp:
            return await self._read_bounded_text(resp)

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
