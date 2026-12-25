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

from collections.abc import AsyncGenerator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Self
from urllib.parse import urljoin, urlsplit, urlunsplit

import aiohttp
from yarl import URL

from icaldav.client.auth import AuthProvider
from icaldav.client.exceptions import (
    CalDavAuthError,
    CalDavError,
    CalDavPreconditionError,
)
from icaldav.engine.models import ReportResource
from icaldav.engine.properties import normalized_origin
from icaldav.store.types import PropertyTag, ResourcePath
from icaldav.xml.codec import format_etag, parse_clark_tag, unquote_etag
from icaldav.xml.error import DAV_VALID_SYNC_TOKEN, parse_dav_error_conditions
from icaldav.xml.namespaces import CALDAV, DAV, CalDavProp, DavProp
from icaldav.xml.propfind import (
    PropfindItem,
    build_propfind_xml,
    parse_discovery_multistatus_xml,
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

_MAX_REDIRECTS = 10
"""Upper bound on HTTP redirect hops followed during CalDAV discovery."""

_MAX_ERROR_BODY_BYTES = 64 * 1024
"""Upper bound on 403/409/412 error bodies inspected for `<DAV:error>` preconditions."""

_ERROR_READ_CHUNK_SIZE = 8192
_DAV_NEED_PRIVILEGES = PropertyTag(DAV, "need-privileges")
_SYNC_PRECONDITION_TAGS = frozenset(
    {
        DAV_VALID_SYNC_TOKEN,
        PropertyTag(DAV, "supported-report"),
    }
)

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_WELL_KNOWN_CALDAV_PATH = "/.well-known/caldav"
_DEFAULT_PROPFIND_PROPS: tuple[PropertyTag, ...] = (
    PropertyTag(DAV, DavProp.RESOURCETYPE),
    PropertyTag(DAV, DavProp.GETETAG),
    PropertyTag(DAV, DavProp.DISPLAYNAME),
)


type _Origin = tuple[str, str, int]
type _UrlKey = tuple[_Origin, str, str]


@dataclass(frozen=True)
class CalendarInfo:
    """Metadata for a discovered CalDAV calendar collection.

    Attributes:
        url: Resolved absolute HTTP(S) URL of the calendar collection.
        displayname: Non-empty `DAV:displayname` value, or None if absent/empty.
        description: Non-empty `CALDAV:calendar-description` value, or None if absent/empty.
    """

    url: str
    displayname: str | None = None
    description: str | None = None


@dataclass(frozen=True)
class _ValidatedUrl:
    """Validated absolute HTTP(S) URL with precomputed origin and comparison key."""

    url: str
    origin: _Origin
    path: str
    query: str

    @property
    def key(self) -> _UrlKey:
        """Return a canonical `(origin, path_without_trailing_slash, query)` key."""
        return self.origin, self.path.rstrip("/") or "/", self.query


@dataclass(frozen=True)
class _DiscoveryState:
    """Security state carried across redirects and steps of a discovery flow."""

    auth_origin: _Origin
    require_https: bool
    auth_allowed: bool = True

    def advance(self, next_origin: _Origin) -> Self:
        """Return updated state after moving to `next_origin` (sticky HTTPS & auth drop)."""
        return type(self)(
            auth_origin=self.auth_origin,
            require_https=self.require_https or next_origin[0] == "https",
            auth_allowed=self.auth_allowed and next_origin == self.auth_origin,
        )


def _validate_raw_url_chars(raw: str, exc_type: type[Exception]) -> None:
    """Reject empty URLs, backslashes, whitespace, control chars, and non-ASCII chars."""
    if not raw or "\\" in raw:
        raise exc_type(f"Invalid URL: {raw!r}")
    # RFC 4918 §14.7 requires ASCII URIs / relative references (0x21..0x7E).
    if any(ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in raw):
        raise exc_type(f"URL contains disallowed characters: {raw!r}")


def _parse_http_url(
    url: str, *, exc_type: type[Exception], allow_fragment: bool
) -> _ValidatedUrl:
    """Validate an absolute HTTP(S) URL and return its normalized metadata."""
    _validate_raw_url_chars(url, exc_type)
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as err:
        raise exc_type(f"Invalid URL {url!r}: {err}") from err
    if not allow_fragment and (parsed.fragment or "#" in url):
        raise exc_type(f"URL must not include a fragment: {url!r}")
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        raise exc_type(f"URL must not include userinfo: {url!r}")
    origin = normalized_origin(parsed.scheme, parsed.hostname, port)
    if origin is None or origin[0] not in ("http", "https"):
        raise exc_type(f"URL must use http:// or https:// with a host: {url!r}")
    clean_url = urlunsplit(
        (parsed.scheme.lower(), parsed.netloc, parsed.path, parsed.query, "")
    )
    return _ValidatedUrl(
        url=clean_url, origin=origin, path=parsed.path, query=parsed.query
    )


def _format_origin_url(origin: _Origin, path: str) -> _ValidatedUrl:
    """Build an origin-rooted `_ValidatedUrl`, bracketing IPv6 and omitting default ports."""
    scheme, host, port = origin
    host_part = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    netloc = host_part if port == default_port else f"{host_part}:{port}"
    return _ValidatedUrl(
        url=f"{scheme}://{netloc}{path}", origin=origin, path=path, query=""
    )


def _resolve_discovery_url(
    base_url: str, raw_ref: str, *, require_https: bool
) -> _ValidatedUrl:
    """Resolve a server-supplied redirect or `DAV:href` against `base_url` safely."""
    _validate_raw_url_chars(raw_ref, CalDavError)
    joined = urljoin(base_url, raw_ref)
    resolved = _parse_http_url(joined, exc_type=CalDavError, allow_fragment=True)
    if require_https and resolved.origin[0] != "https":
        raise CalDavError(f"Disallowed HTTPS downgrade to {joined!r}")
    return resolved


def _discovery_targets(
    target: _ValidatedUrl,
) -> tuple[_ValidatedUrl, _ValidatedUrl | None]:
    """Return `(initial_target, fallback_root_target)` for principal discovery."""
    if not target.query and target.path in (
        "",
        "/",
        _WELL_KNOWN_CALDAV_PATH,
        f"{_WELL_KNOWN_CALDAV_PATH}/",
    ):
        return (
            _format_origin_url(target.origin, _WELL_KNOWN_CALDAV_PATH),
            _format_origin_url(target.origin, "/"),
        )
    return target, None


def _parse_strict_multistatus(content: bytes) -> list[PropfindItem]:
    """Strictly parse a discovery `<DAV:multistatus>` response in a single pass."""
    try:
        return parse_discovery_multistatus_xml(content)
    except ValueError as err:
        raise CalDavError(f"Invalid Multi-Status XML response: {err}") from err


def _select_propfind_item(
    items: list[PropfindItem], final_target: _ValidatedUrl
) -> PropfindItem:
    """Select the response entry matching `final_target`, or the sole entry if unique."""
    target_key = final_target.key
    for item in items:
        try:
            resolved = _resolve_discovery_url(
                final_target.url, item.href, require_https=False
            )
        except CalDavError:
            continue
        if resolved.key == target_key:
            return item
    if len(items) == 1:
        return items[0]
    raise CalDavError(
        f"PROPFIND response did not include target resource {final_target.url}"
    )


def _get_ok_prop(item: PropfindItem, prop_tag: PropertyTag) -> Any:
    """Return the first 200 OK value for `prop_tag`, or None if absent."""
    for ps in item.propstats:
        if ps.status_code == 200 and prop_tag in ps.properties:
            return ps.properties[prop_tag]
    return None


def _add_if_match(headers: dict[str, str], etag: str | None) -> None:
    """Set an If-Match header, preserving `*` and valid weak or strong ETags."""
    if not etag:
        return
    cleaned = etag.strip()
    if not cleaned:
        raise ValueError("ETag must not be whitespace-only")
    headers["If-Match"] = "*" if cleaned == "*" else format_etag(cleaned)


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


async def _read_bounded_bytes(resp: aiohttp.ClientResponse, limit: int) -> bytes | None:
    """Read up to `limit` bytes from `resp`, returning None on overflow or transport error."""
    chunks: list[bytes] = []
    total = 0
    try:
        while chunk := await resp.content.read(
            min(_ERROR_READ_CHUNK_SIZE, limit + 1 - total)
        ):
            total += len(chunk)
            if total > limit:
                return None
            chunks.append(chunk)
    except aiohttp.ClientError:
        return None
    return b"".join(chunks)


async def _check_sync_precondition(resp: aiohttp.ClientResponse) -> None:
    """Raise CalDavPreconditionError for non-auth sync/report `<DAV:error>` bodies."""
    # RFC 6750 insufficient_scope returns 403 with WWW-Authenticate; treat as auth.
    if resp.status == 403 and "WWW-Authenticate" in resp.headers:
        return
    body = await _read_bounded_bytes(resp, _MAX_ERROR_BODY_BYTES)
    if not body:
        return
    conditions = parse_dav_error_conditions(body)
    if _DAV_NEED_PRIVILEGES not in conditions and any(
        tag in _SYNC_PRECONDITION_TAGS for tag in conditions
    ):
        raise CalDavPreconditionError(
            url=str(resp.url), status=resp.status, conditions=conditions
        )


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
            auth: Optional AuthProvider supplying per-request `Authorization` headers
                (e.g., `BasicAuth`, `BearerAuth`, `OAuthAuth`, or a custom provider).
                Callers must not combine `auth` with `ClientSession(auth=...)`,
                `trust_env=True` `.netrc` credentials, or credentials embedded in URLs.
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
        url: str | URL,
        *,
        headers: dict[str, str] | None = None,
        data: bytes | str | None = None,
        expected_status: int | None = None,
        allow_redirects: bool = True,
        send_auth: bool = True,
        check_sync_precondition: bool = False,
    ) -> AsyncGenerator[aiohttp.ClientResponse]:
        """Execute an HTTP request with per-request auth headers and status checks."""
        # Obtain session before asking auth for a header so a closed caller session
        # fails fast without spending a refresh token, and so OAuth can reuse its connector.
        session = await self._get_session()
        req_headers = dict(headers) if headers else {}
        auth_header = (
            await self.auth.get_auth_header(session=session)
            if send_auth and self.auth is not None
            else None
        )
        if auth_header:
            req_headers["Authorization"] = auth_header
        async with session.request(
            method,
            url,
            data=data,
            headers=req_headers,
            allow_redirects=allow_redirects,
        ) as resp:
            await self._check_response(
                resp,
                expected_status=expected_status,
                check_sync_precondition=check_sync_precondition,
            )
            yield resp

    def _next_redirect_url(
        self,
        resp: aiohttp.ClientResponse,
        current_url: str,
        *,
        require_https: bool,
    ) -> _ValidatedUrl:
        """Validate a discovery redirect response and return its resolved target."""
        locations = resp.headers.getall("Location", [])
        if len(locations) != 1:
            raise CalDavError(
                f"Redirect response ({resp.status}) from {current_url} must include a single Location header"
            )
        # Strip only HTTP OWS (SP/HTAB) so CR/LF or non-ASCII characters fail validation.
        return _resolve_discovery_url(
            current_url, locations[0].strip(" \t"), require_https=require_https
        )

    async def _propfind_follow_redirects(
        self,
        target: _ValidatedUrl,
        props: Sequence[PropertyTag],
        *,
        depth: int,
        state: _DiscoveryState,
    ) -> tuple[list[PropfindItem], _ValidatedUrl, _DiscoveryState]:
        """Send a discovery PROPFIND, preserving method across 301/302/303/307/308 redirects."""
        if state.require_https and target.origin[0] != "https":
            raise CalDavError(f"Disallowed HTTPS downgrade to {target.url!r}")
        current = target
        cur_state = state.advance(current.origin)
        body = build_propfind_xml(props)
        headers = {
            "Depth": str(depth),
            "Content-Type": "application/xml; charset=utf-8",
        }
        for hop in range(_MAX_REDIRECTS + 1):
            async with self._request(
                "PROPFIND",
                URL(current.url, encoded=True),
                data=body,
                headers=headers,
                allow_redirects=False,
                send_auth=cur_state.auth_allowed,
            ) as resp:
                # RFC 6764 §5 lists 301, 303, and 307 for /.well-known/caldav, so
                # preserve PROPFIND on 303 rather than downgrading to GET as aiohttp does.
                if resp.status in _REDIRECT_STATUSES:
                    if hop == _MAX_REDIRECTS:
                        break
                    current = self._next_redirect_url(
                        resp, current.url, require_https=cur_state.require_https
                    )
                    cur_state = cur_state.advance(current.origin)
                    continue
                await self._check_response(resp, expected_status=207)
                content = await resp.read()
                return _parse_strict_multistatus(content), current, cur_state
        raise CalDavError(
            f"Discovery PROPFIND exceeded max redirects ({_MAX_REDIRECTS})"
        )

    async def _xml_request(
        self,
        method: str,
        url: str,
        body: bytes,
        *,
        headers: dict[str, str] | None = None,
        check_sync_precondition: bool = False,
    ) -> tuple[bytes, str]:
        """Send an XML request expecting 207 Multi-Status and return `(body, final_url)`."""
        req_headers = {
            **(headers or {}),
            "Content-Type": "application/xml; charset=utf-8",
        }
        async with self._request(
            method,
            url,
            data=body,
            headers=req_headers,
            expected_status=207,
            check_sync_precondition=check_sync_precondition,
        ) as resp:
            return await resp.read(), str(resp.url)

    async def _check_response(
        self,
        resp: aiohttp.ClientResponse,
        *,
        expected_status: int | None = None,
        check_sync_precondition: bool = False,
    ) -> None:
        """Inspect HTTP response status and classify auth and sync precondition errors.

        Args:
            resp: The aiohttp.ClientResponse object.
            expected_status: Optional exact HTTP status code required for success.
            check_sync_precondition: When True, inspect 403/409/412 bodies for
                `DAV:valid-sync-token` or `DAV:supported-report` preconditions.

        Raises:
            CalDavPreconditionError: If `check_sync_precondition` is True and HTTP
                403/409/412 carries a non-auth `DAV:valid-sync-token` or
                `DAV:supported-report` `<DAV:error>` body (and no `WWW-Authenticate`
                header on 403).
            CalDavAuthError: If HTTP status is 401 or any other 403.
            aiohttp.ClientResponseError: For other 4xx/5xx or mismatched status codes.
        """
        if check_sync_precondition and resp.status in (403, 409, 412):
            await _check_sync_precondition(resp)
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

    async def _discover_principal(
        self,
        target_url: _ValidatedUrl,
        state: _DiscoveryState,
    ) -> tuple[_ValidatedUrl, _DiscoveryState]:
        """Probe well-known/context path and return `(principal_target, updated_state)`."""
        initial, fallback = _discovery_targets(target_url)
        principal_tag = PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL)
        props = [principal_tag]
        try:
            items, final_target, cur_state = await self._propfind_follow_redirects(
                initial, props, depth=0, state=state
            )
        except aiohttp.ClientResponseError as err:
            if fallback is None or err.status not in (404, 405):
                raise
            failed = _parse_http_url(
                str(err.request_info.real_url),
                exc_type=CalDavError,
                allow_fragment=True,
            )
            # Only retry root when /.well-known/caldav itself failed on the initial origin.
            if failed.key != initial.key:
                raise
            items, final_target, cur_state = await self._propfind_follow_redirects(
                fallback, props, depth=0, state=state
            )
        item = _select_propfind_item(items, final_target)
        raw_principal = _get_ok_prop(item, principal_tag)
        if raw_principal is None:
            raise CalDavError(
                f"Server did not return DAV:current-user-principal at {final_target.url}"
            )
        if not isinstance(raw_principal, str) or not raw_principal:
            raise CalDavError(
                f"Server returned an unauthenticated or empty DAV:current-user-principal at {final_target.url}"
            )
        principal = _resolve_discovery_url(
            final_target.url, raw_principal, require_https=cur_state.require_https
        )
        return principal, cur_state.advance(principal.origin)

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
            CalDavError: If redirects are invalid/excessive, XML is malformed, or the server
                returns no authenticated `DAV:current-user-principal`.
            aiohttp.ClientResponseError: For other non-207 HTTP responses.
        """
        target = _parse_http_url(url, exc_type=ValueError, allow_fragment=False)
        state = _DiscoveryState(
            auth_origin=target.origin, require_https=target.origin[0] == "https"
        )
        principal, _ = await self._discover_principal(target, state)
        return principal.url

    async def _discover_calendar_homes(
        self,
        principal: _ValidatedUrl,
        state: _DiscoveryState,
    ) -> tuple[list[_ValidatedUrl], _DiscoveryState]:
        """Query `CALDAV:calendar-home-set` on `principal` and return deduplicated URLs."""
        home_set_tag = PropertyTag(CALDAV, CalDavProp.CALENDAR_HOME_SET)
        items, final_target, cur_state = await self._propfind_follow_redirects(
            principal,
            [home_set_tag],
            depth=0,
            state=state,
        )
        item = _select_propfind_item(items, final_target)
        raw_homes = _get_ok_prop(item, home_set_tag)
        if not isinstance(raw_homes, list) or not raw_homes:
            raise CalDavError(
                f"Server did not return CALDAV:calendar-home-set at {final_target.url}"
            )
        homes: list[_ValidatedUrl] = []
        seen_keys: set[_UrlKey] = set()
        for raw_href in raw_homes:
            home = _resolve_discovery_url(
                final_target.url, raw_href, require_https=cur_state.require_https
            )
            if home.key not in seen_keys:
                seen_keys.add(home.key)
                homes.append(home)
        return homes, cur_state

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
            CalDavError: If redirects or `<DAV:href>` values are invalid, XML is malformed,
                or `CALDAV:calendar-home-set` is missing/empty.
            aiohttp.ClientResponseError: For other non-207 HTTP responses.
        """
        principal = _parse_http_url(
            principal_url, exc_type=ValueError, allow_fragment=False
        )
        state = _DiscoveryState(
            auth_origin=principal.origin, require_https=principal.origin[0] == "https"
        )
        homes, _ = await self._discover_calendar_homes(principal, state)
        return [home.url for home in homes]

    async def _list_calendars(
        self,
        calendar_home: _ValidatedUrl,
        state: _DiscoveryState,
    ) -> tuple[list[tuple[_UrlKey, CalendarInfo]], _DiscoveryState]:
        """List deduplicated calendar collections at `calendar_home` via `Depth: 1` PROPFIND."""
        desc_tag = PropertyTag(CALDAV, CalDavProp.CALENDAR_DESCRIPTION)
        props = [
            PropertyTag(DAV, DavProp.RESOURCETYPE),
            PropertyTag(DAV, DavProp.DISPLAYNAME),
            desc_tag,
        ]
        items, final_target, cur_state = await self._propfind_follow_redirects(
            calendar_home, props, depth=1, state=state
        )
        calendars: list[tuple[_UrlKey, CalendarInfo]] = []
        seen_keys: set[_UrlKey] = set()
        for item in items:
            if not (item.is_collection and item.is_calendar):
                continue
            cal_target = _resolve_discovery_url(
                final_target.url, item.href, require_https=cur_state.require_https
            )
            if cal_target.key in seen_keys:
                continue
            seen_keys.add(cal_target.key)
            raw_desc = _get_ok_prop(item, desc_tag)
            calendars.append(
                (
                    cal_target.key,
                    CalendarInfo(
                        url=cal_target.url,
                        displayname=item.displayname or None,
                        description=(
                            raw_desc if isinstance(raw_desc, str) and raw_desc else None
                        ),
                    ),
                )
            )
        return calendars, cur_state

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
            CalDavError: If redirects or `<DAV:href>` values are invalid or XML is malformed.
            aiohttp.ClientResponseError: For other non-207 HTTP responses.
        """
        home = _parse_http_url(
            calendar_home_url, exc_type=ValueError, allow_fragment=False
        )
        state = _DiscoveryState(
            auth_origin=home.origin, require_https=home.origin[0] == "https"
        )
        calendars, _ = await self._list_calendars(home, state)
        return [cal for _, cal in calendars]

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
            CalDavError: If discovery fails due to invalid redirects/hrefs, malformed XML,
                or missing principal/calendar-home-set properties.
            aiohttp.ClientResponseError: For other non-207 HTTP responses.
        """
        target = _parse_http_url(url, exc_type=ValueError, allow_fragment=False)
        state = _DiscoveryState(
            auth_origin=target.origin, require_https=target.origin[0] == "https"
        )
        principal, state = await self._discover_principal(target, state)
        homes, state = await self._discover_calendar_homes(principal, state)
        calendars: list[CalendarInfo] = []
        seen_keys: set[_UrlKey] = set()
        for home in homes:
            found, state = await self._list_calendars(home, state)
            for key, cal in found:
                if key not in seen_keys:
                    seen_keys.add(key)
                    calendars.append(cal)
        return calendars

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
            prop_tag: Property name to search (local `DAV:` name or Clark-notation `{ns}local` tag; default `'displayname'`).

        Returns:
            List of parsed PropfindItem objects representing matching principals.

        Raises:
            CalDavAuthError: If authentication is required or rejected (HTTP 401/403).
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
