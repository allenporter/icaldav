"""HTTP Client Transport for WebDAV and CalDAV operations.

RFC References:
  - RFC 4918 Section 9.1: PROPFIND Method.
  - RFC 4918 Section 9.7: DELETE Method.
  - RFC 4791 Section 5.2: Calendar Object Resources (GET / PUT).
  - RFC 4791 Section 7.8: calendar-query REPORT.
  - RFC 4791 Section 7.9: calendar-multiget REPORT.
  - RFC 7617: HTTP Basic Authentication.
  - RFC 6750: OAuth 2.0 Bearer Token Usage.
  - RFC 7235 Section 4.1: WWW-Authenticate Header Field.
"""

import contextlib
import warnings
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Self

import aiohttp

from icaldav.client.auth import AuthProvider
from icaldav.client.exceptions import CalDavAuthError, CalDavError
from icaldav.engine.models import ReportResource
from icaldav.store.types import PropertyTag
from icaldav.xml.codec import format_etag, unquote_etag
from icaldav.xml.propfind import (
    PropfindItem,
    build_propfind_xml,
    parse_multistatus_xml,
)
from icaldav.xml.proppatch import build_proppatch_xml, parse_proppatch_response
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

_MAX_SYNC_PAGES = 10_000
"""Upper bound on 507-paginated sync-collection requests in auto_paginate mode."""

# Strip ".py" to avoid CPython 3.13 gh-126209, where _warnings.c misses exact __file__ matches.
_WARNING_SKIP_PREFIXES = (
    __file__.removesuffix(".py"),
    contextlib.__file__.removesuffix(".py"),
)


def _add_if_match(headers: dict[str, str], etag: str | None) -> None:
    """Set an If-Match header, preserving ``*`` and valid weak or strong ETags."""
    if not etag:
        return
    cleaned = etag.strip()
    if not cleaned:
        raise ValueError("ETag must not be whitespace-only")
    headers["If-Match"] = "*" if cleaned == "*" else format_etag(cleaned)


class CalDavClient:
    """Asynchronous client for interacting with WebDAV / CalDAV servers using aiohttp.

    RFC References:
        - RFC 4918: WebDAV Core Protocols.
        - RFC 4791: CalDAV Extensions.
        - RFC 7617: HTTP Basic Authentication.
        - RFC 6750: Bearer Tokens.
    """

    def __init__(
        self,
        session: aiohttp.ClientSession | None = None,
        auth: AuthProvider | None = None,
    ) -> None:
        """Initialize CalDavClient with optional session and auth provider.

        Args:
            session: Optional existing aiohttp.ClientSession. If None, an internal session
                is created and owned by this client. Caller-owned sessions are never closed
                or replaced by this client.
            auth: Optional AuthProvider supplying per-request ``Authorization`` headers
                (e.g., ``BasicAuth``, ``BearerAuth``, ``OAuthAuth``, or a custom provider).
                Callers must not combine ``auth`` with ``ClientSession(auth=...)``,
                ``trust_env=True`` ``.netrc`` credentials, or credentials embedded in URLs.
        """
        self._session = session
        self._owned_session = session is None
        self.auth = auth

    async def _get_session(self) -> aiohttp.ClientSession:
        """Retrieve the active ClientSession without closing or replacing caller-owned sessions."""
        if self._session is None or self._session.closed:
            if not self._owned_session:
                raise RuntimeError("Client session is closed.")
            self._session = aiohttp.ClientSession()
        return self._session

    @asynccontextmanager
    async def _request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        data: bytes | str | None = None,
        expected_status: int | None = None,
    ) -> AsyncGenerator[aiohttp.ClientResponse]:
        """Execute an HTTP request with per-request auth headers and status checks."""
        # Obtain session before asking auth for a header so a closed caller session
        # fails fast without spending a refresh token, and so OAuth can reuse its connector.
        session = await self._get_session()
        req_headers = dict(headers) if headers else {}
        auth_header = (
            await self.auth.get_auth_header(session=session)
            if self.auth is not None
            else None
        )
        if auth_header:
            req_headers["Authorization"] = auth_header
        self._warn_insecure_auth(url, has_auth=bool(auth_header))
        async with session.request(method, url, data=data, headers=req_headers) as resp:
            self._check_response(resp, expected_status=expected_status)
            yield resp

    async def _xml_request(
        self,
        method: str,
        url: str,
        body: bytes,
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[bytes, str]:
        """Send an XML request expecting 207 Multi-Status and return ``(body, final_url)``."""
        req_headers = {
            **(headers or {}),
            "Content-Type": "application/xml; charset=utf-8",
        }
        async with self._request(
            method, url, data=body, headers=req_headers, expected_status=207
        ) as resp:
            return await resp.read(), str(resp.url)

    def _warn_insecure_auth(self, url: str, *, has_auth: bool) -> None:
        """Emit a warning if credentials are being sent over non-HTTPS."""
        if has_auth and not url.lower().startswith("https://"):
            warnings.warn(
                f"Sending credentials over insecure HTTP connection to {url}. "
                "Use HTTPS to protect credentials in transit.",
                stacklevel=1,
                skip_file_prefixes=_WARNING_SKIP_PREFIXES,
            )

    def _check_response(
        self,
        resp: aiohttp.ClientResponse,
        *,
        expected_status: int | None = None,
    ) -> None:
        """Inspect HTTP response status and raise CalDavAuthError on 401/403 with WWW-Authenticate.

        Args:
            resp: The aiohttp.ClientResponse object.
            expected_status: Optional exact HTTP status code required for success.

        Raises:
            CalDavAuthError: If HTTP status is 401 or 403.
            aiohttp.ClientResponseError: For other 4xx/5xx or mismatched status codes.
        """
        if resp.status in (401, 403):
            challenges: list[str] = []
            if "WWW-Authenticate" in resp.headers:
                challenges = resp.headers.getall("WWW-Authenticate")
            raise CalDavAuthError(
                url=str(resp.url),
                status=resp.status,
                challenges=challenges,
            )
        resp.raise_for_status()
        if expected_status is not None and resp.status != expected_status:
            raise aiohttp.ClientResponseError(
                resp.request_info,
                resp.history,
                status=resp.status,
                message=f"Expected HTTP {expected_status}, got {resp.status}",
                headers=resp.headers,
            )

    async def close(self) -> None:
        """Close the underlying ClientSession if owned by this client instance."""
        if self._owned_session and self._session and not self._session.closed:
            await self._session.close()
            self._session = None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        await self.close()

    async def propfind(
        self, url: str, depth: int = 1, props: list[str] | None = None
    ) -> list[PropfindItem]:
        """Perform a WebDAV PROPFIND request to query collection or resource properties.

        RFC Reference:
            - RFC 4918 Section 9.1: PROPFIND Method.
            - RFC 4918 Section 13: Multi-Status Response.

        Args:
            url: Full or relative target URI path.
            depth: Depth header value (0 for target resource only, 1 for collection children).
            props: Optional list of property names to request.

        Returns:
            List of parsed PropfindItem objects.

        Raises:
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            aiohttp.ClientResponseError: If the server returns another non-207 status code.
        """
        body = build_propfind_xml(props or ["resourcetype", "getetag", "displayname"])
        content, _ = await self._xml_request(
            "PROPFIND", url, body, headers={"Depth": str(depth)}
        )
        return parse_multistatus_xml(content)

    async def get_resource(self, url: str) -> tuple[str, str]:
        """Fetch raw iCalendar content and etag from a calendar resource URL via HTTP GET.

        RFC Reference:
            - RFC 4791 Section 5.2.1: Fetching Calendar Object Resources.

        Args:
            url: Target resource URI path.

        Returns:
            Tuple of (ics_content_string, etag_string). Strong ETags are unquoted;
            weak ETags retain their ``W/"..."`` form.

        Raises:
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            aiohttp.ClientResponseError: If the HTTP response status is not 200 OK.
        """
        headers = {"Accept": "text/calendar, text/plain, */*"}

        async with self._request(
            "GET", url, headers=headers, expected_status=200
        ) as resp:
            ics_text = await resp.text()
            return ics_text, unquote_etag(resp.headers.get("ETag", ""))

    async def put_resource(
        self, url: str, ics_content: str, etag: str | None = None
    ) -> str:
        """Create or update a calendar object resource via HTTP PUT.

        RFC Reference:
            - RFC 4791 Section 5.3.1: Creating Calendar Object Resources.

        Args:
            url: Target resource URI path.
            ics_content: Raw iCalendar payload string.
            etag: Optional ETag for conditional If-Match precondition checks.

        Returns:
            The server-returned or assigned ETag string. Strong ETags are unquoted;
            weak ETags retain their ``W/"..."`` form.

        Raises:
            ValueError: If ``etag`` is whitespace-only or malformed.
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            aiohttp.ClientResponseError: If the server rejects the request.
        """
        headers = {"Content-Type": "text/calendar; charset=utf-8"}
        _add_if_match(headers, etag)

        async with self._request(
            "PUT", url, data=ics_content.encode("utf-8"), headers=headers
        ) as resp:
            return unquote_etag(resp.headers.get("ETag", ""))

    async def delete_resource(self, url: str, etag: str | None = None) -> None:
        """Delete a calendar resource via HTTP DELETE.

        RFC Reference:
            - RFC 4918 Section 9.7: DELETE Method.

        Args:
            url: Target resource URI path.
            etag: Optional ETag for conditional If-Match check.

        Raises:
            ValueError: If ``etag`` is whitespace-only or malformed.
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            aiohttp.ClientResponseError: If the deletion fails.
        """
        headers: dict[str, str] = {}
        _add_if_match(headers, etag)

        async with self._request("DELETE", url, headers=headers):
            pass

    async def _copy_or_move(
        self,
        method: str,
        url: str,
        destination: str,
        overwrite: bool,
        etag: str | None,
    ) -> int:
        headers = {
            "Destination": destination,
            "Overwrite": "T" if overwrite else "F",
        }
        _add_if_match(headers, etag)

        async with self._request(method, url, headers=headers) as resp:
            return resp.status

    async def copy_resource(
        self,
        url: str,
        destination: str,
        overwrite: bool = True,
        etag: str | None = None,
    ) -> int:
        """Copy a calendar resource to a destination URI via HTTP COPY.

        RFC Reference:
            - RFC 4918 Section 9.8: COPY Method.

        Args:
            url: Source resource URI.
            destination: Destination resource URI.
            overwrite: If True, allow overwriting existing destination resource.
            etag: Optional ETag for conditional If-Match check on source.

        Returns:
            HTTP status code (201 for Created, 204 for Overwrite).

        Raises:
            ValueError: If ``etag`` is whitespace-only or malformed.
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            aiohttp.ClientResponseError: If the server returns a 4xx/5xx error status.
        """
        return await self._copy_or_move("COPY", url, destination, overwrite, etag)

    async def move_resource(
        self,
        url: str,
        destination: str,
        overwrite: bool = True,
        etag: str | None = None,
    ) -> int:
        """Move a calendar resource to a destination URI via HTTP MOVE.

        RFC Reference:
            - RFC 4918 Section 9.9: MOVE Method.

        Args:
            url: Source resource URI.
            destination: Destination resource URI.
            overwrite: If True, allow overwriting existing destination resource.
            etag: Optional ETag for conditional If-Match check on source.

        Returns:
            HTTP status code (201 for Created, 204 for Overwrite).

        Raises:
            ValueError: If ``etag`` is whitespace-only or malformed.
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            aiohttp.ClientResponseError: If the server returns a 4xx/5xx error status.
        """
        return await self._copy_or_move("MOVE", url, destination, overwrite, etag)

    async def proppatch(
        self,
        url: str,
        set_props: dict[PropertyTag, str] | None = None,
        remove_props: list[PropertyTag] | None = None,
        etag: str | None = None,
    ) -> dict[PropertyTag, int]:
        """Update or remove custom properties on a resource or collection via PROPPATCH.

        RFC Reference:
            - RFC 4918 Section 9.2: PROPPATCH Method.

        Args:
            url: Target resource or collection URI.
            set_props: Mapping of PropertyTag to string property values to set.
            remove_props: List of PropertyTag items to remove.
            etag: Optional ETag for conditional If-Match check.

        Returns:
            Mapping of PropertyTag to HTTP status code for each property.

        Raises:
            ValueError: If ``etag`` is whitespace-only or malformed.
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            aiohttp.ClientResponseError: If the server returns a non-207 status code.
        """
        body = build_proppatch_xml(set_props=set_props, remove_props=remove_props)
        headers: dict[str, str] = {}
        _add_if_match(headers, etag)

        content, _ = await self._xml_request("PROPPATCH", url, body, headers=headers)
        return parse_proppatch_response(content)

    async def calendar_query(
        self,
        url: str,
        component: str = "VEVENT",
        time_start: str | None = None,
        time_end: str | None = None,
    ) -> list[ReportResource]:
        """Perform a CalDAV calendar-query REPORT to filter resources by type and time range.

        Sends a REPORT request with a <C:calendar-query> body that filters
        calendar resources by component type (VEVENT, VTODO, etc.) and optional
        time-range constraints. Returns matching resources with ETags and iCalendar data.

        RFC Reference:
            - RFC 4791 Section 7.8: CALDAV:calendar-query REPORT.
            - RFC 3253 Section 3.6: REPORT Method.

        Args:
            url: Target collection URI path.
            component: iCalendar component type to filter (default 'VEVENT').
            time_start: Optional UTC start boundary (e.g. '20260701T000000Z').
            time_end: Optional UTC end boundary (e.g. '20260801T000000Z').

        Returns:
            List of ReportResource objects for matching calendar resources.

        Raises:
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            aiohttp.ClientResponseError: If the server returns a non-207 status code.
        """
        body = build_calendar_query_xml(
            component=component, time_start=time_start, time_end=time_end
        )
        content, _ = await self._xml_request(
            "REPORT", url, body, headers={"Depth": "1"}
        )
        return parse_report_response(content)

    async def calendar_multiget(
        self,
        url: str,
        hrefs: list[str],
    ) -> list[ReportResource]:
        """Perform a CalDAV calendar-multiget REPORT to batch-fetch resources by href.

        Sends a REPORT request with a <C:calendar-multiget> body containing
        a list of resource hrefs. Returns the resources with ETags and iCalendar
        data in a single round-trip, avoiding individual GET requests.

        RFC Reference:
            - RFC 4791 Section 7.9: CALDAV:calendar-multiget REPORT.
            - RFC 3253 Section 3.6: REPORT Method.

        Args:
            url: Target collection URI path.
            hrefs: List of resource href paths to retrieve.

        Returns:
            List of ReportResource objects for found resources.

        Raises:
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            aiohttp.ClientResponseError: If the server returns a non-207 status code.
        """
        body = build_calendar_multiget_xml(hrefs=hrefs)
        content, _ = await self._xml_request("REPORT", url, body)
        return parse_report_response(content)

    async def free_busy_query(
        self,
        url: str,
        time_start: str,
        time_end: str,
        *,
        depth: str = "1",
    ) -> str:
        """Perform a CalDAV free-busy-query REPORT to retrieve VFREEBUSY data over a time range.

        RFC Reference:
            - RFC 4791 Section 7.10: CALDAV:free-busy-query REPORT.
            - RFC 3253 Section 3.6: REPORT Method.

        Args:
            url: Target collection URI path.
            time_start: UTC start boundary in iCalendar format (e.g. '20260104T140000Z').
            time_end: UTC end boundary in iCalendar format (e.g. '20260105T220000Z').
            depth: HTTP Depth header value (default '1').

        Returns:
            Raw iCalendar VCALENDAR string containing the server's VFREEBUSY component.

        Raises:
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            aiohttp.ClientResponseError: If the server returns a non-200 status code.
        """
        body = build_free_busy_query_xml(time_start=time_start, time_end=time_end)
        headers = {
            "Content-Type": "application/xml; charset=utf-8",
            "Depth": depth,
        }

        async with self._request(
            "REPORT", url, data=body, headers=headers, expected_status=200
        ) as resp:
            return await resp.text()

    async def principal_property_search(
        self,
        url: str = "/",
        match: str = "",
        prop_tag: str = "displayname",
    ) -> list[PropfindItem]:
        """Perform a WebDAV principal-property-search REPORT (RFC 3744 §9.4).

        Search for principal resources (users, groups, or services) matching property criteria.

        Use Cases for Clients:
            - **User Auto-completion & Invitee Search**: In CalDAV scheduling applications,
              when a user types a name or email in an event invitation field (e.g. "Bernard"),
              the client uses this REPORT to search for matching user principals on the server
              and retrieve their principal paths and calendar user addresses (`mailto:`).
            - **Directory Lookup**: Discovering other users or resource principals available on a
              shared CalDAV server.

        RFC Reference:
            - RFC 3744 Section 9.4: DAV:principal-property-search REPORT.

        Args:
            url: Target principal collection URI path (default '/').
            match: Case-insensitive search string to match against principal properties.
            prop_tag: Local property tag name to search (default 'displayname').

        Returns:
            List of parsed PropfindItem objects representing matching principals.

        Raises:
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            aiohttp.ClientResponseError: If the server returns a non-207 status code.
        """
        body = build_principal_property_search_xml(match=match, prop_tag=prop_tag)
        content, _ = await self._xml_request(
            "REPORT", url, body, headers={"Depth": "0"}
        )
        return parse_multistatus_xml(content)

    async def _sync_collection_page(
        self,
        url: str,
        sync_token: str | None = "",
        limit: int | None = None,
    ) -> SyncCollectionPage:
        """Fetch a single page of sync-collection REPORT results."""
        body = build_sync_collection_xml(sync_token=sync_token or "", limit=limit)
        content, final_url = await self._xml_request(
            "REPORT", url, body, headers={"Depth": "0"}
        )
        return parse_sync_collection_page(content, collection_url=final_url)

    async def sync_collection(
        self,
        url: str,
        sync_token: str | None = "",
        limit: int | None = None,
        auto_paginate: bool = False,
    ) -> tuple[list[ReportResource], str | None]:
        """Perform a WebDAV sync-collection REPORT (RFC 6578).

        Fetch updated calendar resources changed since the specified sync token.

        Use Cases for Clients:
            - **Fast Synchronization**: Allows CalDAV client applications (e.g. mobile/desktop apps)
              to synchronize only resources that have been added, modified, or deleted since the
              last sync, drastically reducing bandwidth and latency compared to full collection scans.
            - **Multi-page Auto-pagination**: When auto_paginate is True, iteratively follows
              RFC 6578 §3.6 507 Insufficient Storage truncation responses until a non-truncated
              page is received.

        RFC Reference:
            - RFC 6578 Section 3, 3.6 & 3.7: WebDAV Sync Protocol, Truncation & DAV:limit.

        Args:
            url: Target calendar collection URI path.
            sync_token: Prior sync token string, or empty string for initial sync.
            limit: Optional result limit integer for paginated sync queries.
            auto_paginate: If True, automatically follow 507 truncation responses until complete.

        Returns:
            Tuple of (list of ReportResource items for updated resources, server sync_token string or None).

        Raises:
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            aiohttp.ClientResponseError: If the server returns a non-207 status code.
            CalDavError: If auto_paginate is True and a 507-truncated page omits/repeats sync_token
                or pagination exceeds the maximum page limit.
        """
        if not auto_paginate:
            page = await self._sync_collection_page(url, sync_token, limit)
            return page.resources, page.sync_token

        all_resources: list[ReportResource] = []
        current_token = (sync_token or "").strip()
        seen_tokens: set[str] = {current_token} if current_token else set()

        for _ in range(_MAX_SYNC_PAGES):
            page = await self._sync_collection_page(url, current_token, limit)
            all_resources.extend(page.resources)

            if not page.has_more:
                return all_resources, page.sync_token

            next_token = page.sync_token
            if not next_token or next_token in seen_tokens:
                raise CalDavError(
                    "Truncated sync-collection response did not return a new sync token"
                )

            seen_tokens.add(next_token)
            current_token = next_token

        raise CalDavError(
            f"sync-collection pagination exceeded max pages ({_MAX_SYNC_PAGES})"
        )
