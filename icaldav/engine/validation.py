"""RFC 4791 §4.1 & §5.3.2.1 calendar object resource validation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import tzinfo

from ical.calendar import Calendar
from ical.exceptions import CalendarError
from ical.parsing.component import ParsedComponent, parse_content
from ical.timezone import IcsTimezoneInfo


@dataclass(frozen=True)
class CalendarValidationResult:
    """Result of validating a raw iCalendar payload for a calendar collection."""

    uid: str | None = None
    component_type: str | None = None  # Uppercase non-VTIMEZONE component name
    error_condition: str | None = None  # CALDAV local-name on failure


def _parse_single_vcalendar(ics_data: str) -> ParsedComponent | None:
    """Parse `ics_data` and return the single root VCALENDAR component, or None."""
    # TODO(allenporter/ical#993): Replace with strict IcsCalendarStream parsing once
    # ical preserves unknown components and rejects empty / non-VCALENDAR roots.
    if not ics_data or not ics_data.strip():
        return None
    try:
        parsed = parse_content(ics_data)
    except (CalendarError, ValueError):
        return None
    if len(parsed) != 1 or parsed[0].name.lower() != "vcalendar":
        return None
    return parsed[0]


def _extract_raw_uids(vcal: ParsedComponent) -> tuple[set[str], list[str | None]]:
    """Inspect raw parsed child components without synthesizing default UIDs."""
    # TODO(allenporter/ical#995): Drop raw UID inspection once ical supports opt-in
    # strict UID parsing (disabling automatic UUID synthesis).
    comp_types: set[str] = set()
    uids: list[str | None] = []
    for comp in vcal.components:
        cname = comp.name.lower()
        if cname == "vtimezone":
            continue
        comp_types.add(cname)
        uid_vals = [
            p.value.strip()
            for p in comp.properties
            if p.name.lower() == "uid" and p.value and p.value.strip()
        ]
        uids.append(uid_vals[0] if len(uid_vals) == 1 else None)
    return comp_types, uids


def validate_calendar_object(ics_data: str) -> CalendarValidationResult:
    """Validate raw iCalendar text against RFC 4791 §4.1 & §5.3.2.1 in a single parse pass.

    Checks:
    - Syntactically valid iCalendar (`CALDAV:valid-calendar-data`).
    - No `METHOD` property (`CALDAV:valid-calendar-object-resource`).
    - At least one non-`VTIMEZONE` component, all of a single component type
      (`CALDAV:valid-calendar-object-resource`).
    - Every component explicitly declares a non-empty `UID` (not auto-generated)
      and all share the exact same `UID` (`CALDAV:valid-calendar-object-resource`).
    """
    vcal = _parse_single_vcalendar(ics_data)
    if vcal is None:
        return CalendarValidationResult(error_condition="valid-calendar-data")

    try:
        cal = Calendar.model_validate(vcal.as_dict())
    except (CalendarError, ValueError):
        return CalendarValidationResult(error_condition="valid-calendar-data")

    if cal.method is not None:
        return CalendarValidationResult(
            error_condition="valid-calendar-object-resource"
        )

    comp_types, uids = _extract_raw_uids(vcal)
    if len(comp_types) != 1 or not uids:
        return CalendarValidationResult(
            error_condition="valid-calendar-object-resource"
        )

    if any(u is None for u in uids) or len(set(uids)) != 1:
        return CalendarValidationResult(
            error_condition="valid-calendar-object-resource"
        )

    return CalendarValidationResult(
        uid=uids[0], component_type=next(iter(comp_types)).upper()
    )


def extract_calendar_uid(ics_data: str) -> str | None:
    """Lightweight UID extraction without full Pydantic Calendar model construction."""
    vcal = _parse_single_vcalendar(ics_data)
    if vcal is None:
        return None
    _, uids = _extract_raw_uids(vcal)
    if not uids or any(u is None for u in uids) or len(set(uids)) != 1:
        return None
    return uids[0]


class InvalidCalendarTimezoneError(ValueError):
    """Raised when a CALDAV:calendar-timezone or CALDAV:timezone payload is invalid."""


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
    vcal = _parse_single_vcalendar(ics_data.strip())
    if vcal is None:
        raise InvalidCalendarTimezoneError(
            "Calendar timezone must be a single VCALENDAR object"
        )

    comp_names = [c.name.lower() for c in vcal.components]
    if comp_names != ["vtimezone"]:
        raise InvalidCalendarTimezoneError(
            "Calendar timezone must contain exactly one VTIMEZONE component"
        )

    try:
        cal = Calendar.model_validate(vcal.as_dict())
    except (CalendarError, ValueError) as err:
        raise InvalidCalendarTimezoneError(
            f"Invalid VTIMEZONE in calendar timezone: {err}"
        ) from err

    if len(cal.timezones) != 1:
        raise InvalidCalendarTimezoneError(
            "Calendar timezone must define exactly one VTIMEZONE"
        )
    return IcsTimezoneInfo(cal.timezones[0])


def validate_calendar_timezone(ics_data: str) -> str | None:
    """Return None if `ics_data` is a valid RFC 4791 §5.2.2 calendar-timezone, else an error message."""
    try:
        parse_calendar_timezone(ics_data)
    except ValueError as err:
        return str(err)
    return None
