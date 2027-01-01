"""RFC 6764 / 5397 / 4791 HTTP CalDAV autodiscovery and URL validation."""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Self
from urllib.parse import urljoin, urlsplit, urlunsplit

import aiohttp
from yarl import URL

from icaldav.client.exceptions import CalDavError
from icaldav.protocol import CALDAV, WELL_KNOWN_CALDAV, CalDavProp
from icaldav.webdav.client.transport import WebDavTransport
from icaldav.webdav.engine.paths import format_origin, normalized_origin
from icaldav.webdav.protocol import DAV, DavProp, HttpHeader, HttpMethod, MediaType
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.propfind import build_propfind_xml
from icaldav.xml.propfind import PropfindItem, parse_discovery_multistatus_xml

_MAX_REDIRECTS = 10
"""Upper bound on HTTP redirect hops followed during CalDAV discovery."""

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_WELL_KNOWN_CALDAV_PATH = WELL_KNOWN_CALDAV

_PRINCIPAL_TAG = PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL)
_CALENDAR_DESCRIPTION_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_DESCRIPTION)
_CALENDAR_PROPS: tuple[PropertyTag, ...] = (
    PropertyTag(DAV, DavProp.RESOURCETYPE),
    PropertyTag(DAV, DavProp.DISPLAYNAME),
    _CALENDAR_DESCRIPTION_TAG,
    PropertyTag(CALDAV, CalDavProp.MIN_DATE_TIME),
    PropertyTag(CALDAV, CalDavProp.MAX_DATE_TIME),
    PropertyTag(CALDAV, CalDavProp.MAX_INSTANCES),
    PropertyTag(CALDAV, CalDavProp.MAX_ATTENDEES_PER_INSTANCE),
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
        min_date_time: Optional UTC `CALDAV:min-date-time` lower bound (RFC 4791 §5.2.6).
        max_date_time: Optional UTC `CALDAV:max-date-time` upper bound (RFC 4791 §5.2.7).
        max_instances: Optional `CALDAV:max-instances` limit (RFC 4791 §5.2.8).
        max_attendees_per_instance: Optional `CALDAV:max-attendees-per-instance` limit (RFC 4791 §5.2.9).
    """

    url: str
    displayname: str | None = None
    description: str | None = None
    min_date_time: datetime | None = None
    max_date_time: datetime | None = None
    max_instances: int | None = None
    max_attendees_per_instance: int | None = None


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
    return _ValidatedUrl(
        url=f"{format_origin(*origin)}{path}", origin=origin, path=path, query=""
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


def _calendar_info_from_item(
    item: PropfindItem, final_target: _ValidatedUrl, *, require_https: bool
) -> tuple[_UrlKey, CalendarInfo]:
    """Resolve a calendar `PropfindItem` into its deduplication key and `CalendarInfo`."""
    cal_target = _resolve_discovery_url(
        final_target.url, item.href, require_https=require_https
    )
    raw_desc = _get_ok_prop(item, _CALENDAR_DESCRIPTION_TAG)
    return (
        cal_target.key,
        CalendarInfo(
            url=cal_target.url,
            displayname=item.displayname or None,
            description=raw_desc if isinstance(raw_desc, str) and raw_desc else None,
            min_date_time=item.min_date_time,
            max_date_time=item.max_date_time,
            max_instances=item.max_instances,
            max_attendees_per_instance=item.max_attendees_per_instance,
        ),
    )


def _next_redirect_url(
    resp: aiohttp.ClientResponse,
    current_url: str,
    *,
    require_https: bool,
) -> _ValidatedUrl:
    """Validate a discovery redirect response and return its resolved target."""
    locations = resp.headers.getall(HttpHeader.LOCATION, [])
    if len(locations) != 1:
        raise CalDavError(
            f"Redirect response ({resp.status}) from {current_url} must include a single Location header"
        )
    # Strip only HTTP OWS (SP/HTAB) so CR/LF or non-ASCII characters fail validation.
    return _resolve_discovery_url(
        current_url, locations[0].strip(" \t"), require_https=require_https
    )


class _DiscoverySession:
    """Stateful runner for a single CalDAV discovery flow over a `WebDavTransport`."""

    def __init__(self, transport: WebDavTransport, state: _DiscoveryState) -> None:
        self._transport = transport
        self._state = state

    @classmethod
    def start(cls, transport: WebDavTransport, url: str) -> tuple[_ValidatedUrl, Self]:
        """Validate `url` and initialize a discovery session anchored at its origin."""
        target = _parse_http_url(url, exc_type=ValueError, allow_fragment=False)
        state = _DiscoveryState(
            auth_origin=target.origin, require_https=target.origin[0] == "https"
        )
        return target, cls(transport, state)

    async def _propfind_follow_redirects(
        self,
        target: _ValidatedUrl,
        props: Sequence[PropertyTag],
        *,
        depth: int,
    ) -> tuple[list[PropfindItem], _ValidatedUrl]:
        """Send a discovery PROPFIND, preserving method across 301/302/303/307/308 redirects."""
        if self._state.require_https and target.origin[0] != "https":
            raise CalDavError(f"Disallowed HTTPS downgrade to {target.url!r}")
        current = target
        cur_state = self._state.advance(current.origin)
        body = build_propfind_xml(props)
        headers: dict[str, str] = {
            HttpHeader.DEPTH: str(depth),
            HttpHeader.CONTENT_TYPE: MediaType.XML_UTF8,
        }
        for hop in range(_MAX_REDIRECTS + 1):
            async with self._transport.request(
                HttpMethod.PROPFIND,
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
                    current = _next_redirect_url(
                        resp, current.url, require_https=cur_state.require_https
                    )
                    cur_state = cur_state.advance(current.origin)
                    continue
                await self._transport.check_response(resp, expected_status=207)
                content = await self._transport.read_xml_body(resp)
                self._state = cur_state
                return _parse_strict_multistatus(content), current
        raise CalDavError(
            f"Discovery PROPFIND exceeded max redirects ({_MAX_REDIRECTS})"
        )

    async def _probe_initial(
        self, target_url: _ValidatedUrl, props: Sequence[PropertyTag]
    ) -> tuple[PropfindItem, _ValidatedUrl]:
        """Probe well-known/context path (falling back to `/` on initial-origin 404/405)."""
        initial, fallback = _discovery_targets(target_url)
        try:
            items, final_target = await self._propfind_follow_redirects(
                initial, props, depth=0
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
            items, final_target = await self._propfind_follow_redirects(
                fallback, props, depth=0
            )
        return _select_propfind_item(items, final_target), final_target

    def _extract_principal(
        self, item: PropfindItem, final_target: _ValidatedUrl
    ) -> _ValidatedUrl:
        """Validate `DAV:current-user-principal` from `item` and advance session state."""
        raw_principal = _get_ok_prop(item, _PRINCIPAL_TAG)
        if raw_principal is None:
            raise CalDavError(
                f"Server did not return DAV:current-user-principal at {final_target.url}"
            )
        if not isinstance(raw_principal, str) or not raw_principal:
            raise CalDavError(
                f"Server returned an unauthenticated or empty DAV:current-user-principal at {final_target.url}"
            )
        principal = _resolve_discovery_url(
            final_target.url, raw_principal, require_https=self._state.require_https
        )
        self._state = self._state.advance(principal.origin)
        return principal

    async def discover_principal(self, target_url: _ValidatedUrl) -> _ValidatedUrl:
        """Probe well-known/context path and return the resolved principal URL."""
        item, final_target = await self._probe_initial(target_url, (_PRINCIPAL_TAG,))
        return self._extract_principal(item, final_target)

    async def discover_calendar_homes(
        self, principal: _ValidatedUrl
    ) -> list[_ValidatedUrl]:
        """Query `CALDAV:calendar-home-set` on `principal` and return deduplicated URLs."""
        home_set_tag = PropertyTag(CALDAV, CalDavProp.CALENDAR_HOME_SET)
        items, final_target = await self._propfind_follow_redirects(
            principal, (home_set_tag,), depth=0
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
                final_target.url, raw_href, require_https=self._state.require_https
            )
            if home.key not in seen_keys:
                seen_keys.add(home.key)
                homes.append(home)
        return homes

    async def list_calendars(
        self, calendar_home: _ValidatedUrl
    ) -> list[tuple[_UrlKey, CalendarInfo]]:
        """List deduplicated calendar collections at `calendar_home` via `Depth: 1` PROPFIND."""
        items, final_target = await self._propfind_follow_redirects(
            calendar_home, _CALENDAR_PROPS, depth=1
        )
        calendars: list[tuple[_UrlKey, CalendarInfo]] = []
        seen_keys: set[_UrlKey] = set()
        for item in items:
            if not (item.is_collection and item.is_calendar):
                continue
            key, cal = _calendar_info_from_item(
                item, final_target, require_https=self._state.require_https
            )
            if key in seen_keys:
                continue
            seen_keys.add(key)
            calendars.append((key, cal))
        return calendars

    async def discover_calendars(self, target_url: _ValidatedUrl) -> list[CalendarInfo]:
        """Discover calendars from a server URL, short-circuiting direct calendar collections."""
        # Request calendar props alongside current-user-principal so direct/public calendar
        # shares resolve in one round trip without querying a missing calendar-home-set.
        item, final_target = await self._probe_initial(
            target_url, (_PRINCIPAL_TAG, *_CALENDAR_PROPS)
        )
        if item.is_collection and item.is_calendar:
            _, cal = _calendar_info_from_item(
                item, final_target, require_https=self._state.require_https
            )
            return [cal]
        principal = self._extract_principal(item, final_target)
        homes = await self.discover_calendar_homes(principal)
        calendars: list[CalendarInfo] = []
        seen_keys: set[_UrlKey] = set()
        for home in homes:
            for key, cal in await self.list_calendars(home):
                if key not in seen_keys:
                    seen_keys.add(key)
                    calendars.append(cal)
        return calendars


async def discover_principal(transport: WebDavTransport, url: str) -> str:
    """Discover the authenticated user's principal URL (RFC 6764 §5–§6, RFC 5397 §3)."""
    target, session = _DiscoverySession.start(transport, url)
    principal = await session.discover_principal(target)
    return principal.url


async def discover_calendar_homes(
    transport: WebDavTransport, principal_url: str
) -> list[str]:
    """Discover a principal's calendar home collection URLs (RFC 4791 §6.2.1)."""
    principal, session = _DiscoverySession.start(transport, principal_url)
    homes = await session.discover_calendar_homes(principal)
    return [home.url for home in homes]


async def list_calendars(
    transport: WebDavTransport, calendar_home_url: str
) -> list[CalendarInfo]:
    """List calendar collections inside a calendar home collection (RFC 4791 §4.2, §6.2.1)."""
    home, session = _DiscoverySession.start(transport, calendar_home_url)
    calendars = await session.list_calendars(home)
    return [cal for _, cal in calendars]


async def discover_calendars(
    transport: WebDavTransport, url: str
) -> list[CalendarInfo]:
    """Run CalDAV autodiscovery from a server URL, or return a direct calendar collection.

    When `url` itself identifies a calendar collection (`DAV:collection` and
    `CALDAV:calendar`), returns that calendar without querying `CALDAV:calendar-home-set`.
    """
    target, session = _DiscoverySession.start(transport, url)
    return await session.discover_calendars(target)
