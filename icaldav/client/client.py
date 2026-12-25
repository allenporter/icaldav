"""HTTP Client Transport for WebDAV and CalDAV operations.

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

from icaldav.client import discovery as _discovery
from icaldav.client.discovery import CalendarInfo
from icaldav.client.exceptions import CalDavError
from icaldav.client.transport import _add_if_match, _HttpTransport
from icaldav.engine.models import ReportResource
from icaldav.store.types import PropertyTag, ResourcePath
from icaldav.xml.codec import parse_clark_tag, unquote_etag
from icaldav.xml.namespaces import DAV, DavProp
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

__all__ = ["CalDavClient", "CalendarInfo"]

_MAX_SYNC_PAGES = 10_000
"""Upper bound on 507-paginated sync-collection requests in auto_paginate mode."""

_DEFAULT_PROPFIND_PROPS: tuple[PropertyTag, ...] = (
    PropertyTag(DAV, DavProp.RESOURCETYPE),
    PropertyTag(DAV, DavProp.GETETAG),
    PropertyTag(DAV, DavProp.DISPLAYNAME),
)


def _merge_sync_page(
    page: SyncCollectionPage,
    changed_by_path: dict[str, ReportResource],
    deleted_by_path: dict[str, str],
) -> None:
    """Fold one sync-collection page into canonical change/delete maps (last-wins).

    Within a single page, a deletion overrides a change for the same member URL
    because `SyncCollectionPage` separates `resources` and `deleted_hrefs`.
    """
    for item in page.resources:
        key = item.normalized_href
        deleted_by_path.pop(key, None)
        changed_by_path[key] = item
    for href in page.deleted_hrefs:
        key = ResourcePath.parse(href).canonical
        changed_by_path.pop(key, None)
        deleted_by_path[key] = href


class CalDavClient(_HttpTransport):
    """Asynchronous client for interacting with WebDAV / CalDAV servers using aiohttp.

    RFC References:
        - RFC 4918: WebDAV Core Protocols.
        - RFC 4791: CalDAV Extensions.
        - RFC 7617: HTTP Basic Authentication.
        - RFC 6750: Bearer Tokens.
    """

    async def discover_principal(self, url: str) -> str:
        """Discover the authenticated user's principal URL (RFC 6764 §5–§6, RFC 5397 §3).

        When `url` points to a bare origin (`/` or empty path) or `/.well-known/caldav`
        (with or without a trailing slash) with no query string, probes
        `/.well-known/caldav` and falls back to `/` on HTTP 404 or 405 directly from
        `/.well-known/caldav` on the initial origin. Non-root paths are probed directly.

        RFC 6764 §6.5 specifies fallback on 404; 405 is also handled for servers that
        only route `GET`/`HEAD` on `/.well-known/caldav`. Redirects across origins strip
        `self.auth` headers (raising `CalDavAuthError` if the target demands auth) and
        HTTPS-to-HTTP downgrades are rejected.

        Args:
            url: Server origin URL, `/.well-known/caldav` URL, or explicit context path URL.

        Returns:
            Resolved absolute HTTP(S) principal URL.

        Raises:
            ValueError: If `url` is malformed, non-HTTP(S), non-ASCII, includes userinfo,
                or has a fragment.
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            CalDavError: If redirects are invalid/excessive, XML is malformed or exceeds
                `max_xml_response_bytes`, or no authenticated `DAV:current-user-principal` is returned.
            aiohttp.ClientResponseError: For other non-207 HTTP responses.
        """
        return await _discovery.discover_principal(self, url)

    async def discover_calendar_homes(self, principal_url: str) -> list[str]:
        """Discover a principal's calendar home collection URLs (RFC 4791 §6.2.1).

        Args:
            principal_url: Absolute HTTP(S) principal URL.

        Returns:
            Deduplicated list of resolved calendar home URLs in server order.

        Raises:
            ValueError: If `principal_url` is malformed, non-HTTP(S), non-ASCII, includes
                userinfo, or has a fragment.
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            CalDavError: If redirects or `<DAV:href>` values are invalid, XML is malformed
                or exceeds `max_xml_response_bytes`, or `CALDAV:calendar-home-set` is missing/empty.
            aiohttp.ClientResponseError: For other non-207 HTTP responses.
        """
        return await _discovery.discover_calendar_homes(self, principal_url)

    async def list_calendars(self, calendar_home_url: str) -> list[CalendarInfo]:
        """List calendar collections inside a calendar home collection (RFC 4791 §4.2, §6.2.1).

        Issues a `Depth: 1` PROPFIND, returning the home collection itself if it is a
        calendar plus any direct child calendar collections (deeper descendants are not
        traversed). Duplicate calendar URLs are collapsed preserving server order.

        Args:
            calendar_home_url: Absolute HTTP(S) calendar home collection URL.

        Returns:
            Deduplicated list of `CalendarInfo` entries whose `DAV:resourcetype` includes
            both `DAV:collection` and `CALDAV:calendar`.

        Raises:
            ValueError: If `calendar_home_url` is malformed, non-HTTP(S), non-ASCII,
                includes userinfo, or has a fragment.
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            CalDavError: If redirects or `<DAV:href>` values are invalid or XML is malformed
                or exceeds `max_xml_response_bytes`.
            aiohttp.ClientResponseError: For other non-207 HTTP responses.
        """
        return await _discovery.list_calendars(self, calendar_home_url)

    async def discover_calendars(self, url: str) -> list[CalendarInfo]:
        """Run full HTTP CalDAV autodiscovery from a server URL to calendar listings.

        Executes `/.well-known/caldav` (or the explicit context path) ->
        `DAV:current-user-principal` -> `CALDAV:calendar-home-set` -> `Depth: 1`
        calendar listing, deduplicating calendars across all returned home collections.

        Auth headers from `self.auth` are only sent to the origin of `url` and are
        permanently disabled for the remainder of the flow once any redirect or
        discovery hop leaves that origin (call `list_calendars(home_url)` directly if
        a server shards calendar homes onto another trusted origin). HTTPS-to-HTTP
        downgrades are rejected throughout.

        Args:
            url: Server origin URL, `/.well-known/caldav` URL, or explicit context path URL.

        Returns:
            Deduplicated list of discovered `CalendarInfo` entries.

        Raises:
            ValueError: If `url` is malformed, non-HTTP(S), non-ASCII, includes userinfo,
                or has a fragment.
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            CalDavError: If discovery fails due to invalid redirects/hrefs, XML that is malformed
                or exceeds `max_xml_response_bytes`, or missing principal/calendar-home-set properties.
            aiohttp.ClientResponseError: For other non-207 HTTP responses.
        """
        return await _discovery.discover_calendars(self, url)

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
            props: Optional list of property names (local `DAV:` names or Clark-notation `{ns}local` tags).

        Returns:
            List of parsed PropfindItem objects.

        Raises:
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            CalDavResponseTooLargeError: If the XML response exceeds `max_xml_response_bytes`.
            aiohttp.ClientResponseError: If the server returns another non-207 status code.
        """
        prop_tags = (
            [parse_clark_tag(p, default_ns=DAV) for p in props]
            if props
            else _DEFAULT_PROPFIND_PROPS
        )
        body = build_propfind_xml(prop_tags)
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
            weak ETags retain their `W/"..."` form.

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
            weak ETags retain their `W/"..."` form.

        Raises:
            ValueError: If `etag` is whitespace-only or malformed.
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
            ValueError: If `etag` is whitespace-only or malformed.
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
            ValueError: If `etag` is whitespace-only or malformed.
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
            ValueError: If `etag` is whitespace-only or malformed.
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
            ValueError: If `etag` is whitespace-only or malformed.
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            CalDavResponseTooLargeError: If the XML response exceeds `max_xml_response_bytes`.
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
            CalDavResponseTooLargeError: If the XML response exceeds `max_xml_response_bytes`.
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
            CalDavResponseTooLargeError: If the XML response exceeds `max_xml_response_bytes`.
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
            prop_tag: Property name to search (local `DAV:` name or Clark-notation `{ns}local` tag; default `'displayname'`).

        Returns:
            List of parsed PropfindItem objects representing matching principals.

        Raises:
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            CalDavResponseTooLargeError: If the XML response exceeds `max_xml_response_bytes`.
            aiohttp.ClientResponseError: If the server returns a non-207 status code.
        """
        body = build_principal_property_search_xml(
            match=match, prop_tag=parse_clark_tag(prop_tag, default_ns=DAV)
        )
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
        """Perform a WebDAV sync-collection REPORT (RFC 6578).

        Fetch changed calendar resources and removed-member 404 tombstones
        since the specified sync token.

        When `auto_paginate` is True, iteratively follows RFC 6578 §3.6 507
        Insufficient Storage truncation responses until a non-truncated page
        is received, reconciling cross-page updates and deletions by canonical
        resource path (last page wins) and returning `has_more=False`.

        RFC Reference:
            - RFC 6578 Section 3, 3.6 & 3.7: WebDAV Sync Protocol, Truncation & DAV:limit.

        Args:
            url: Target calendar collection URI path.
            sync_token: Prior sync token string, or empty string for initial sync.
            limit: Optional result limit integer for paginated sync queries.
            auto_paginate: If True, automatically follow 507 truncation responses until complete.

        Returns:
            SyncCollectionPage containing changed resources, deleted_hrefs,
            the server sync_token (or None), and has_more.

        Raises:
            CalDavPreconditionError: If the server returns a `DAV:valid-sync-token`
                or `DAV:supported-report` `<DAV:error>` response (HTTP 403/409/412).
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
            aiohttp.ClientResponseError: If the server returns another non-207 status code.
            CalDavResponseTooLargeError: If an XML response exceeds `max_xml_response_bytes`.
            CalDavError: If auto_paginate is True and a 507-truncated page omits/repeats sync_token
                or pagination exceeds the maximum page limit.
        """
        if not auto_paginate:
            return await self._sync_collection_page(url, sync_token, limit)

        changed_by_path: dict[str, ReportResource] = {}
        deleted_by_path: dict[str, str] = {}
        current_token = (sync_token or "").strip()
        seen_tokens: set[str] = {current_token} if current_token else set()

        for _ in range(_MAX_SYNC_PAGES):
            page = await self._sync_collection_page(url, current_token, limit)
            _merge_sync_page(page, changed_by_path, deleted_by_path)

            if not page.has_more:
                return SyncCollectionPage(
                    resources=list(changed_by_path.values()),
                    sync_token=page.sync_token,
                    has_more=False,
                    deleted_hrefs=list(deleted_by_path.values()),
                )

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
