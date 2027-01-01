"""RFC 4791 §4.1 & §5.3.2.1 calendar object resource validation."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import tzinfo
from zoneinfo import ZoneInfo, available_timezones

from ical.calendar import Calendar
from ical.calendar_stream import EncodeOptions, IcsCalendarStream
from ical.compat import CompatOptions
from ical.exceptions import CalendarError
from ical.parse_context import with_compat_options
from ical.parsing.component import ParsedComponent, encode_content, parse_content
from ical.parsing.property import ParsedPropertyParameter
from ical.timezone import IcsTimezoneInfo, Timezone

from icaldav.engine.filter_spec import ALLOWED_SUBCOMPONENTS
from icaldav.protocol import (
    CALENDAR_CONTENT_TYPE,
    ICAL_VERSION,
    CalDavError,
    ICalComponent,
    ICalParam,
    ICalProp,
)

_HTTP_TOKEN = r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+"
_PARAM_VALUE = rf'(?:{_HTTP_TOKEN}|"(?:[^"\\]|\\.)*")'
_MEDIA_TYPE_RE = re.compile(
    rf"^({_HTTP_TOKEN}/{_HTTP_TOKEN})((?:\s*;\s*{_HTTP_TOKEN}={_PARAM_VALUE})*)\Z"
)
_PARAM_RE = re.compile(rf"\s*;\s*({_HTTP_TOKEN})=({_PARAM_VALUE})")
_ALLOWED_CHARSETS = frozenset({"utf-8", "us-ascii", "ascii"})
_CRLF_OPTIONS = EncodeOptions(crlf=True)


def _extract_content_type_charsets(params_text: str) -> list[str] | None:
    charsets: list[str] = []
    for param_match in _PARAM_RE.finditer(params_text):
        name = param_match.group(1).lower()
        if name.startswith("charset*"):
            return None
        if name != "charset":
            continue
        raw_val = param_match.group(2)
        if raw_val.startswith('"'):
            raw_val = re.sub(r"\\(.)", r"\1", raw_val[1:-1])
        charsets.append(raw_val.lower())
    return charsets


def parse_calendar_content_type_value(raw: str) -> str | None:
    """Return the validated charset for a single `text/calendar` media type string, or `None`."""
    match = _MEDIA_TYPE_RE.match(raw.strip())
    if match is None or match.group(1).lower() != CALENDAR_CONTENT_TYPE:
        return None
    charsets = _extract_content_type_charsets(match.group(2))
    if charsets is None:
        return None
    if not charsets:
        return "utf-8"
    if len(charsets) != 1 or charsets[0] not in _ALLOWED_CHARSETS:
        return None
    return charsets[0]


@dataclass(frozen=True)
class CalendarValidationResult:
    """Result of validating a raw iCalendar payload for a calendar collection."""

    uid: str | None = None
    component_type: str | None = None  # Uppercase non-VTIMEZONE component name
    error_condition: CalDavError | None = None  # CALDAV local-name on failure


def _parse_single_vcalendar(ics_data: str) -> ParsedComponent | None:
    """Parse `ics_data` and return the single root VCALENDAR component, or None."""
    # Keep raw ParsedComponent inspection so callers can map CalDAV preconditions
    # distinctly (valid-calendar-data vs supported-calendar-data vs
    # valid-calendar-object-resource), permit unmodeled RFC 9073 IANA subcomponents
    # (e.g. PARTICIPANT/VRESOURCE), and keep extract_calendar_uid lightweight.
    if not ics_data or not ics_data.strip():
        return None
    try:
        parsed = parse_content(ics_data)
    except (CalendarError, ValueError):
        return None
    if len(parsed) != 1 or parsed[0].name.upper() != ICalComponent.VCALENDAR:
        return None
    return parsed[0]


def _extract_raw_uids(vcal: ParsedComponent) -> tuple[set[str], list[str | None]]:
    """Inspect raw parsed child components without synthesizing default UIDs."""
    # Inspect raw UID properties so missing UID maps to valid-calendar-object-resource
    # (RFC 4791 §4.1) instead of valid-calendar-data, and extract_calendar_uid stays lightweight.
    comp_types: set[str] = set()
    uids: list[str | None] = []
    for comp in vcal.components:
        cname = comp.name.upper()
        if cname == ICalComponent.VTIMEZONE:
            continue
        comp_types.add(cname)
        uid_vals = [
            p.value.strip()
            for p in comp.properties
            if p.name.upper() == ICalProp.UID and p.value and p.value.strip()
        ]
        uids.append(uid_vals[0] if len(uid_vals) == 1 else None)
    return comp_types, uids


def _validate_version(vcal: ParsedComponent) -> CalDavError | None:
    """Return a CALDAV error condition if VCALENDAR lacks a single VERSION:2.0."""
    # Inspect raw VERSION so missing/empty/duplicate maps to valid-calendar-data
    # while non-2.0 maps to supported-calendar-data (RFC 4791 §5.2.4 / §5.3.2.1).
    versions = [p.value for p in vcal.properties if p.name.upper() == ICalProp.VERSION]
    if len(versions) != 1 or not versions[0] or not versions[0].strip():
        return CalDavError.VALID_CALENDAR_DATA
    if versions[0] != ICAL_VERSION:
        return CalDavError.SUPPORTED_CALENDAR_DATA
    return None


def _collect_property_tzids(
    prop_params: Sequence[ParsedPropertyParameter],
) -> tuple[set[str], bool]:
    """Collect TZID parameter values from a property's params; return `(tzids, has_empty)`."""
    tzids: set[str] = set()
    for param in prop_params:
        if param.name.upper() != ICalParam.TZID:
            continue
        if not param.values or any(not v or not v.strip() for v in param.values):
            return tzids, True
        tzids.update(param.values)
    return tzids, False


def _collect_referenced_tzids(comp: ParsedComponent) -> tuple[set[str], bool]:
    """Recursively collect all TZID parameter values in `comp` and its descendants."""
    tzids: set[str] = set()
    for prop in comp.properties:
        prop_tzids, has_empty = _collect_property_tzids(prop.params or [])
        if has_empty:
            return tzids, True
        tzids.update(prop_tzids)
    for child in comp.components:
        child_tzids, has_empty = _collect_referenced_tzids(child)
        if has_empty:
            return tzids, True
        tzids.update(child_tzids)
    return tzids, False


def _validate_timezones(
    vcal: ParsedComponent, *, reject_unknown_timezones: bool = False
) -> CalDavError | None:
    """Validate top-level VTIMEZONEs and verify TZID parameters (RFC 4791 §4.1, RFC 7809 §3.1.4)."""
    # Validate top-level VTIMEZONEs before full Calendar parsing so CalDAV maps
    # missing VTIMEZONEs to valid-calendar-object-resource rather than ical's
    # generic CalendarParseError (valid-calendar-data), and unescaped TZIDs match.
    defined_tzids: set[str] = set()
    for comp in vcal.components:
        if comp.name.upper() != ICalComponent.VTIMEZONE:
            continue
        try:
            tz = Timezone.model_validate(comp.as_dict())
        except (CalendarError, ValueError):
            return CalDavError.VALID_CALENDAR_DATA
        if not tz.tz_id or not tz.tz_id.strip():
            return CalDavError.VALID_CALENDAR_DATA
        defined_tzids.add(tz.tz_id)
    referenced_tzids, has_empty = _collect_referenced_tzids(vcal)
    if has_empty:
        return CalDavError.VALID_CALENDAR_DATA
    if reject_unknown_timezones and not (defined_tzids | referenced_tzids).issubset(
        _KNOWN_TIMEZONES
    ):
        return CalDavError.VALID_TIMEZONE
    missing_tzids = referenced_tzids - defined_tzids
    # RFC 7809 §3.1.4 permits omitting VTIMEZONE components for known standard IANA TZIDs.
    if not missing_tzids.issubset(_KNOWN_TIMEZONES):
        return CalDavError.VALID_CALENDAR_OBJECT_RESOURCE
    return None


def _validate_component_hierarchy(comp: ParsedComponent) -> CalDavError | None:
    """Reject disallowed nested components per RFC 5545 §3.6/§3.6.1–§3.6.6 and RFC 4791 §4.1."""
    parent_name = comp.name.upper()
    allowed = ALLOWED_SUBCOMPONENTS.get(parent_name)
    if allowed is None:
        return None
    for child in comp.components:
        child_name = child.name.upper()
        if child_name.startswith("X-"):
            # RFC 5545 §3.6 permits x-comp only directly inside VCALENDAR, not inside VEVENT/VTODO/etc.
            if parent_name != ICalComponent.VCALENDAR:
                return CalDavError.VALID_CALENDAR_OBJECT_RESOURCE
            continue
        # Allow newer IANA components (e.g. RFC 9073 PARTICIPANT/VLOCATION).
        if child_name not in ALLOWED_SUBCOMPONENTS:
            continue
        if child_name not in allowed:
            return CalDavError.VALID_CALENDAR_OBJECT_RESOURCE
        nested_err = _validate_component_hierarchy(child)
        if nested_err is not None:
            return nested_err
    return None


def _check_uids_and_components(vcal: ParsedComponent) -> CalendarValidationResult:
    """Validate single non-VTIMEZONE component type and uniform explicit UID."""
    comp_types, uids = _extract_raw_uids(vcal)
    if len(comp_types) != 1 or not uids:
        return CalendarValidationResult(
            error_condition=CalDavError.VALID_CALENDAR_OBJECT_RESOURCE
        )
    if any(u is None for u in uids) or len(set(uids)) != 1:
        return CalendarValidationResult(
            error_condition=CalDavError.VALID_CALENDAR_OBJECT_RESOURCE
        )
    return CalendarValidationResult(uid=uids[0], component_type=next(iter(comp_types)))


def validate_calendar_object(
    ics_data: str, *, reject_unknown_timezones: bool = False
) -> CalendarValidationResult:
    """Validate raw iCalendar text against RFC 4791 §4.1, §5.2.4, & §5.3.2.1.

    Checks:
    - Syntactically valid iCalendar with a single `VERSION` property
      (`CALDAV:valid-calendar-data`).
    - `VERSION:2.0` (`CALDAV:supported-calendar-data`).
    - No `METHOD` property (`CALDAV:valid-calendar-object-resource`).
    - Valid component nesting hierarchy (no nested non-VTIMEZONE components such
      as `VTODO` inside `VEVENT`, and no `X-*` subcomponents nested inside
      standard components; top-level `X-*` and RFC 9073 IANA subcomponents
      remain permitted) (`CALDAV:valid-calendar-object-resource`).
    - A matching top-level `VTIMEZONE` component for each non-standard `TZID`
      parameter value (`CALDAV:valid-calendar-object-resource`); known IANA
      `TZID`s may omit `VTIMEZONE` per RFC 7809 §3.1.4. When
      `reject_unknown_timezones=True`, any non-IANA `TZID` fails with
      `CALDAV:valid-timezone`.
    - At least one non-`VTIMEZONE` component, all of a single component type
      (`CALDAV:valid-calendar-object-resource`).
    - Every component explicitly declares a non-empty `UID` (not auto-generated)
      and all share the exact same `UID` (`CALDAV:valid-calendar-object-resource`).
    """
    vcal = _parse_single_vcalendar(ics_data)
    if vcal is None:
        return CalendarValidationResult(error_condition=CalDavError.VALID_CALENDAR_DATA)

    version_err = _validate_version(vcal)
    if version_err is not None:
        return CalendarValidationResult(error_condition=version_err)

    hierarchy_err = _validate_component_hierarchy(vcal)
    if hierarchy_err is not None:
        return CalendarValidationResult(error_condition=hierarchy_err)

    tz_err = _validate_timezones(
        vcal, reject_unknown_timezones=reject_unknown_timezones
    )
    if tz_err is not None:
        return CalendarValidationResult(error_condition=tz_err)

    try:
        cal = IcsCalendarStream.calendar_from_ics(ics_data)
    except (CalendarError, ValueError):
        return CalendarValidationResult(error_condition=CalDavError.VALID_CALENDAR_DATA)

    if cal.method is not None:
        return CalendarValidationResult(
            error_condition=CalDavError.VALID_CALENDAR_OBJECT_RESOURCE
        )

    return _check_uids_and_components(vcal)


def extract_calendar_uid(
    ics_data: str, *, component_type: ICalComponent | None = None
) -> str | None:
    """Lightweight UID extraction without full Pydantic Calendar model construction."""
    vcal = _parse_single_vcalendar(ics_data)
    if vcal is None:
        return None
    comp_types, uids = _extract_raw_uids(vcal)
    if component_type is not None and comp_types != {component_type}:
        return None
    if not uids or any(u is None for u in uids) or len(set(uids)) != 1:
        return None
    return uids[0]


class InvalidCalendarTimezoneError(ValueError):
    """Raised when a CALDAV:calendar-timezone or CALDAV:timezone payload is invalid."""


class InvalidCalendarTimezoneIdError(ValueError):
    """Raised when a CALDAV:calendar-timezone-id or CALDAV:timezone-id value is unknown (RFC 7809 §3.1.5–§3.1.6)."""


_KNOWN_TIMEZONES: frozenset[str] = frozenset(available_timezones())


def parse_calendar_timezone_id(tzid: str) -> ZoneInfo:
    """Validate and resolve a known IANA time zone identifier (RFC 7809 §3.1.5–§3.1.6).

    Raises:
        InvalidCalendarTimezoneIdError: If `tzid` does not match a known IANA time zone.
    """
    if tzid not in _KNOWN_TIMEZONES:
        raise InvalidCalendarTimezoneIdError(f"Unknown time zone identifier: {tzid!r}")
    return ZoneInfo(tzid)


def build_calendar_timezone_ics(tzid: str) -> str:
    """Synthesize an RFC 4791 §5.2.2 VCALENDAR containing a single VTIMEZONE for `tzid`."""
    parse_calendar_timezone_id(tzid)
    try:
        tz = Timezone.from_tzif(tzid)
    except (CalendarError, ValueError) as err:
        raise InvalidCalendarTimezoneIdError(
            f"Unsupported time zone identifier {tzid!r}: {err}"
        ) from err
    return IcsCalendarStream.calendar_to_ics(
        Calendar(timezones=[tz]), options=_CRLF_OPTIONS
    )


def _parse_calendar_timezone_model(ics_data: str) -> Timezone:
    """Validate and return the single `Timezone` model from an RFC 4791 §5.2.2/§9.8 VCALENDAR."""
    stripped = ics_data.strip()
    vcal = _parse_single_vcalendar(stripped)
    if vcal is None:
        raise InvalidCalendarTimezoneError(
            "Calendar timezone must be a single VCALENDAR object"
        )

    comp_names = [c.name.upper() for c in vcal.components]
    if comp_names != [ICalComponent.VTIMEZONE]:
        raise InvalidCalendarTimezoneError(
            "Calendar timezone must contain exactly one VTIMEZONE component"
        )

    try:
        with with_compat_options(CompatOptions.strict()):
            cal = IcsCalendarStream.calendar_from_ics(stripped)
    except (CalendarError, ValueError) as err:
        raise InvalidCalendarTimezoneError(
            f"Invalid VTIMEZONE in calendar timezone: {err}"
        ) from err

    if len(cal.timezones) != 1:
        raise InvalidCalendarTimezoneError(
            "Calendar timezone must define exactly one VTIMEZONE"
        )
    tz = cal.timezones[0]
    if not tz.tz_id or not tz.tz_id.strip():
        raise InvalidCalendarTimezoneError(
            "Calendar timezone VTIMEZONE must define a non-empty TZID"
        )
    return tz


def parse_calendar_timezone(ics_data: str) -> tzinfo:
    """Validate and parse an RFC 4791 §5.2.2 / §9.8 VTIMEZONE VCALENDAR payload.

    Must be a single VCALENDAR object containing exactly one VTIMEZONE component
    and no other calendar components.

    Returns:
        An `IcsTimezoneInfo` usable for floating/DATE time-range resolution.

    Raises:
        InvalidCalendarTimezoneError: If `ics_data` is not a valid single-VTIMEZONE
            iCalendar object.
    """
    return IcsTimezoneInfo(_parse_calendar_timezone_model(ics_data))


def extract_calendar_timezone_id(ics_data: str) -> str | None:
    """Return the `TZID` string from a valid RFC 4791 §5.2.2 calendar-timezone payload, or None."""
    try:
        return _parse_calendar_timezone_model(ics_data).tz_id
    except ValueError:
        return None


def validate_calendar_timezone(ics_data: str) -> str | None:
    """Return None if `ics_data` is a valid RFC 4791 §5.2.2 calendar-timezone, else an error message."""
    try:
        parse_calendar_timezone(ics_data)
    except ValueError as err:
        return str(err)
    return None


def _vtimezone_tzid(comp: ParsedComponent) -> str | None:
    for prop in comp.properties:
        if prop.name.upper() == ICalParam.TZID and prop.value:
            return prop.value
    return None


def apply_caldav_timezones(ics_data: str, *, include_timezones: bool | None) -> str:
    """Apply RFC 7809 §3.1.3 `CalDAV-Timezones` (`T` / `F`) filtering or synthesis to `ics_data`."""
    if include_timezones is None:
        return ics_data
    vcal = _parse_single_vcalendar(ics_data)
    if vcal is None:
        return ics_data

    if include_timezones is False:
        kept = [
            comp
            for comp in vcal.components
            if not (
                comp.name.upper() == ICalComponent.VTIMEZONE
                and _vtimezone_tzid(comp) in _KNOWN_TIMEZONES
            )
        ]
        if len(kept) == len(vcal.components):
            return ics_data
        vcal.components = kept
        return encode_content([vcal], options=_CRLF_OPTIONS)

    defined_tzids = {
        tzid
        for comp in vcal.components
        if comp.name.upper() == ICalComponent.VTIMEZONE
        and (tzid := _vtimezone_tzid(comp)) is not None
    }
    referenced_tzids, _ = _collect_referenced_tzids(vcal)
    missing_std = sorted(
        tzid for tzid in (referenced_tzids - defined_tzids) if tzid in _KNOWN_TIMEZONES
    )
    if not missing_std:
        return ics_data

    synthesized: list[ParsedComponent] = []
    for tzid in missing_std:
        tz_vcal = _parse_single_vcalendar(build_calendar_timezone_ics(tzid))
        if tz_vcal is not None:
            synthesized.extend(tz_vcal.components)
    vcal.components = [*synthesized, *vcal.components]
    return encode_content([vcal], options=_CRLF_OPTIONS)
