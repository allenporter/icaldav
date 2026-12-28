"""RFC 7809 Time Zones by Reference domain helpers.

Provides IANA time zone resolution, `VTIMEZONE` synthesis/stripping for the
`CalDAV-Timezones` header, and `CALDAV:timezone-service-set` URL validation.
"""

from __future__ import annotations

from collections.abc import Sequence
from functools import lru_cache
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

from ical.calendar import Calendar
from ical.calendar_stream import IcsCalendarStream
from ical.exceptions import CalendarError
from ical.parsing.component import ParsedComponent, encode_content, parse_content
from ical.timezone import Timezone

from icaldav.protocol import CalDavHeader, CalDavTimezones, ICalComponent, ICalParam

_STANDARD_TZIDS: frozenset[str] = frozenset(available_timezones())


class InvalidTimezoneError(ValueError):
    """Raised when a TZID is unknown or unsupported (`CALDAV:valid-timezone`, RFC 7809 §3.1.4–§3.1.6)."""


def is_standard_tzid(tzid: str) -> bool:
    """Return True iff `tzid` is a known standard IANA time zone identifier."""
    return bool(tzid) and tzid in _STANDARD_TZIDS


def resolve_timezone_id(tzid: str) -> ZoneInfo:
    """Resolve a standard IANA TZID to `ZoneInfo`, or raise `InvalidTimezoneError`."""
    if not tzid or tzid != tzid.strip() or not is_standard_tzid(tzid):
        raise InvalidTimezoneError(
            f"Unknown or unsupported time zone identifier: {tzid!r}"
        )
    try:
        return ZoneInfo(tzid)
    except (ZoneInfoNotFoundError, ValueError, KeyError) as err:
        raise InvalidTimezoneError(
            f"Unknown or unsupported time zone identifier: {tzid!r}"
        ) from err


@lru_cache(maxsize=128)
def synthesize_vtimezone_calendar(tzid: str) -> str:
    """Build a single-`VTIMEZONE` `VCALENDAR` string for a standard IANA `tzid`.

    Raises:
        InvalidTimezoneError: If `tzid` is not a known standard IANA time zone.
    """
    resolve_timezone_id(tzid)
    try:
        tz = Timezone.from_tzif(tzid)
        return IcsCalendarStream.calendar_to_ics(Calendar(timezones=[tz]))
    except (CalendarError, ValueError, KeyError, FileNotFoundError) as err:
        raise InvalidTimezoneError(
            f"Unable to synthesize VTIMEZONE for {tzid!r}: {err}"
        ) from err


@lru_cache(maxsize=128)
def _synthesize_vtimezone_component(tzid: str) -> ParsedComponent:
    """Build a cached `ParsedComponent` representing `VTIMEZONE` for `tzid`."""
    ics = synthesize_vtimezone_calendar(tzid)
    parsed = parse_content(ics)
    return parsed[0].components[0]


def _extract_vtimezone_tzid(comp: ParsedComponent) -> str | None:
    """Return the non-empty `TZID` property value of a `VTIMEZONE` component, or `None`."""
    for prop in comp.properties:
        if prop.name.upper() == ICalParam.TZID and prop.value and prop.value.strip():
            return prop.value
    return None


def extract_calendar_timezone_id(ics_data: str) -> str | None:
    """Extract the `TZID` from a single-`VTIMEZONE` `CALDAV:calendar-timezone` payload."""
    stripped = ics_data.strip()
    if not stripped:
        return None
    try:
        parsed = parse_content(stripped)
    except (CalendarError, ValueError):
        return None
    if len(parsed) != 1 or parsed[0].name.upper() != ICalComponent.VCALENDAR:
        return None
    vtz_comps = [
        c for c in parsed[0].components if c.name.upper() == ICalComponent.VTIMEZONE
    ]
    if len(vtz_comps) != 1:
        return None
    return _extract_vtimezone_tzid(vtz_comps[0])


def _collect_referenced_tzids(comp: ParsedComponent) -> set[str]:
    """Collect all non-empty `TZID` parameter values in `comp` and its descendants."""
    tzids: set[str] = set()
    for prop in comp.properties:
        for param in prop.params or ():
            if param.name.upper() == ICalParam.TZID and param.values:
                tzids.update(v for v in param.values if v and v.strip())
    for child in comp.components:
        tzids.update(_collect_referenced_tzids(child))
    return tzids


def _strip_standard_vtimezones_from_vcal(vcal: ParsedComponent, ics_data: str) -> str:
    kept: list[ParsedComponent] = []
    removed = False
    for comp in vcal.components:
        if comp.name.upper() == ICalComponent.VTIMEZONE:
            tzid = _extract_vtimezone_tzid(comp)
            if tzid is not None and is_standard_tzid(tzid):
                removed = True
                continue
        kept.append(comp)
    if not removed:
        return ics_data
    updated = ParsedComponent(
        name=vcal.name, properties=vcal.properties, components=kept
    )
    return encode_content([updated])


def _insert_missing_standard_vtimezones(vcal: ParsedComponent, ics_data: str) -> str:
    defined_tzids = {
        tzid
        for comp in vcal.components
        if comp.name.upper() == ICalComponent.VTIMEZONE
        and (tzid := _extract_vtimezone_tzid(comp)) is not None
    }
    referenced_tzids = _collect_referenced_tzids(vcal)
    missing = [
        tzid
        for tzid in sorted(referenced_tzids - defined_tzids)
        if is_standard_tzid(tzid)
    ]
    if not missing:
        return ics_data
    synthesized = [_synthesize_vtimezone_component(tzid) for tzid in missing]
    updated = ParsedComponent(
        name=vcal.name,
        properties=vcal.properties,
        components=[*synthesized, *vcal.components],
    )
    return encode_content([updated])


def apply_timezones_preference(
    ics_data: str, *, include_standard_timezones: bool
) -> str:
    """Shape `VTIMEZONE` components in `ics_data` per RFC 7809 §3.1.3.

    - When `include_standard_timezones` is `False` (`CalDAV-Timezones: F`), removes
      top-level `VTIMEZONE` components whose `TZID` is a known standard IANA time
      zone, preserving nonstandard/custom `VTIMEZONE` components.
    - When `include_standard_timezones` is `True` (`CalDAV-Timezones: T` or default),
      synthesizes and inserts any missing top-level `VTIMEZONE` components for
      referenced standard IANA `TZID`s.
    - Returns `ics_data` unchanged whenever no modification is needed.
    """
    if not ics_data or not ics_data.strip():
        return ics_data
    try:
        parsed = parse_content(ics_data)
    except (CalendarError, ValueError):
        return ics_data
    if len(parsed) != 1 or parsed[0].name.upper() != ICalComponent.VCALENDAR:
        return ics_data
    vcal = parsed[0]
    if not include_standard_timezones:
        return _strip_standard_vtimezones_from_vcal(vcal, ics_data)
    return _insert_missing_standard_vtimezones(vcal, ics_data)


def strip_standard_vtimezones(ics_data: str) -> str:
    """Remove standard IANA `VTIMEZONE` components from `ics_data` (RFC 7809 §4)."""
    return apply_timezones_preference(ics_data, include_standard_timezones=False)


def build_caldav_timezones_header(include_timezones: bool | None) -> dict[str, str]:
    """Build optional `CalDAV-Timezones` request header dict (RFC 7809 §7.1)."""
    if include_timezones is None:
        return {}
    return {
        CalDavHeader.CALDAV_TIMEZONES: (
            CalDavTimezones.TRUE if include_timezones else CalDavTimezones.FALSE
        )
    }


def parse_caldav_timezones_header(raw_values: Sequence[str]) -> bool | None:
    """Parse `CalDAV-Timezones` request header values (`'T'` -> `True`, `'F'` -> `False`, absent -> `None`).

    Raises:
        ValueError: If multiple headers are sent or the value is not `'T'` or `'F'`.
    """
    if not raw_values:
        return None
    if len(raw_values) != 1:
        raise ValueError("Multiple CalDAV-Timezones headers are not allowed")
    val = raw_values[0].strip()
    if val == CalDavTimezones.TRUE:
        return True
    if val == CalDavTimezones.FALSE:
        return False
    raise ValueError(
        f"Invalid CalDAV-Timezones header value {val!r}; expected 'T' or 'F'"
    )


def validate_timezone_service_urls(urls: Sequence[str]) -> tuple[str, ...]:
    """Validate and deduplicate optional `CALDAV:timezone-service-set` HTTP(S) URLs."""
    if isinstance(urls, (str, bytes)):
        raise TypeError(
            "timezone_service_urls must be a sequence of URL strings, not str or bytes"
        )
    validated: list[str] = []
    for raw in urls:
        if (
            not raw
            or raw != raw.strip()
            or any(ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in raw)
        ):
            raise ValueError(f"Invalid timezone service URL: {raw!r}")
        parsed = urlsplit(raw)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            raise ValueError(
                f"Timezone service URL must be an absolute http(s) URI: {raw!r}"
            )
        if raw not in validated:
            validated.append(raw)
    return tuple(validated)
