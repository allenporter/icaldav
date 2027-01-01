"""Unit tests for RFC 4791 calendar object and calendar-timezone validation."""

from datetime import UTC, datetime

import pytest

from icaldav.engine.validation import (
    InvalidCalendarTimezoneError,
    apply_caldav_timezones,
    build_calendar_timezone_ics,
    parse_calendar_timezone,
    validate_calendar_object,
    validate_calendar_timezone,
)

VALID_VTIMEZONE = (
    "BEGIN:VCALENDAR\r\n"
    "PRODID:-//Test//EN\r\n"
    "VERSION:2.0\r\n"
    "BEGIN:VTIMEZONE\r\n"
    "TZID:US-Eastern\r\n"
    "BEGIN:STANDARD\r\n"
    "DTSTART:19701101T020000\r\n"
    "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n"
    "TZOFFSETFROM:-0400\r\n"
    "TZOFFSETTO:-0500\r\n"
    "END:STANDARD\r\n"
    "BEGIN:DAYLIGHT\r\n"
    "DTSTART:19700308T020000\r\n"
    "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n"
    "TZOFFSETFROM:-0500\r\n"
    "TZOFFSETTO:-0400\r\n"
    "END:DAYLIGHT\r\n"
    "END:VTIMEZONE\r\n"
    "END:VCALENDAR\r\n"
)


def test_parse_calendar_timezone_valid_vtimezone() -> None:
    """Valid single-VTIMEZONE VCALENDAR produces a DST-aware tzinfo."""
    assert validate_calendar_timezone(VALID_VTIMEZONE) is None
    tz = parse_calendar_timezone(f"\n  {VALID_VTIMEZONE}  \n")
    assert datetime(2026, 7, 15, 10, 0, tzinfo=tz).astimezone(UTC) == datetime(
        2026, 7, 15, 14, 0, tzinfo=UTC
    )
    assert datetime(2026, 1, 15, 10, 0, tzinfo=tz).astimezone(UTC) == datetime(
        2026, 1, 15, 15, 0, tzinfo=UTC
    )


@pytest.mark.parametrize(
    "bad_ics",
    [
        "",
        "   ",
        "NOT-ICALENDAR",
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\nEND:VCALENDAR\r\n",
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:e1\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\n"
            "END:VCALENDAR\r\n"
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:A\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:B\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n"
            "END:VCALENDAR\r\n"
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:A\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n"
            "BEGIN:VEVENT\r\nUID:e1\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\n"
            "END:VCALENDAR\r\n"
        ),
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n",
        (
            "BEGIN:VCALENDAR\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:A\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n"
            "END:VCALENDAR\r\n"
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:1.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:A\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n"
            "END:VCALENDAR\r\n"
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:A\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n"
            "END:VCALENDAR\r\n"
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\nVEVENT:bogus\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:A\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n"
            "END:VCALENDAR\r\n"
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:A\r\n"
            "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\n"
            "BEGIN:X-CUSTOM\r\nX-FOO:bar\r\nEND:X-CUSTOM\r\n"
            "END:VTIMEZONE\r\nEND:VCALENDAR\r\n"
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:\r\n"
            "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\n"
            "END:VTIMEZONE\r\nEND:VCALENDAR\r\n"
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:   \r\n"
            "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\n"
            "END:VTIMEZONE\r\nEND:VCALENDAR\r\n"
        ),
    ],
    ids=[
        "empty",
        "whitespace",
        "garbage",
        "zero-components",
        "vevent-only",
        "two-vtimezones",
        "vtimezone-plus-vevent",
        "malformed-vtimezone",
        "missing-version",
        "version-1-0",
        "duplicate-version",
        "component-named-property",
        "nested-x-in-vtimezone",
        "empty-tzid",
        "whitespace-tzid",
    ],
)
def test_validate_calendar_timezone_rejects_invalid_payloads(bad_ics: str) -> None:
    """RFC 4791 §5.2.2: invalid calendar-timezone payloads fail validation."""
    assert validate_calendar_timezone(bad_ics) is not None
    with pytest.raises(InvalidCalendarTimezoneError):
        parse_calendar_timezone(bad_ics)


@pytest.mark.parametrize(
    ("ics_data", "expected"),
    [
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:UTC\r\n"
            "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\n"
            "END:VTIMEZONE\r\n"
            "BEGIN:VEVENT\r\nUID:e1\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\n"
            "END:VCALENDAR\r\n",
            "VEVENT",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTODO\r\nUID:t1\r\nSUMMARY:Task\r\nEND:VTODO\r\n"
            "END:VCALENDAR\r\n",
            "VTODO",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VFREEBUSY\r\nUID:fb1\r\nDTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\nEND:VFREEBUSY\r\n"
            "END:VCALENDAR\r\n",
            "VFREEBUSY",
        ),
    ],
    ids=["vevent-with-vtimezone", "vtodo", "vfreebusy"],
)
def test_validate_calendar_object_component_type(ics_data: str, expected: str) -> None:
    """validate_calendar_object returns the uppercase single non-VTIMEZONE component name."""
    result = validate_calendar_object(ics_data)
    assert result.error_condition is None
    assert result.component_type == expected


@pytest.mark.parametrize(
    ("ics_data", "expected_error"),
    [
        ("NOT-ICALENDAR", "valid-calendar-data"),
        (VALID_VTIMEZONE, "valid-calendar-object-resource"),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:e1\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\n"
            "BEGIN:VTODO\r\nUID:e1\r\nSUMMARY:Task\r\nEND:VTODO\r\n"
            "END:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:e1\r\nDTSTART:20260715T100000Z\r\n"
            "BEGIN:VTODO\r\nUID:e1\r\nSUMMARY:Nested\r\nEND:VTODO\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:e1\r\nDTSTART:20260715T100000Z\r\n"
            "BEGIN:VEVENT\r\nUID:e1\r\nDTSTART:20260715T110000Z\r\nEND:VEVENT\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VJOURNAL\r\nUID:j1\r\nDTSTART:20260715T100000Z\r\n"
            "BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Hi\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\n"
            "END:VJOURNAL\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:e1\r\nDTSTART:20260715T100000Z\r\n"
            "BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Hi\r\nTRIGGER:-PT5M\r\n"
            "BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Inner\r\nTRIGGER:-PT1M\r\nEND:VALARM\r\n"
            "END:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:Etc/UTC\r\n"
            "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\n"
            "BEGIN:VEVENT\r\nUID:e1\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\n"
            "END:VTIMEZONE\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\n"
            "END:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:x-sub\r\nDTSTART:20260715T100000Z\r\n"
            "BEGIN:X-CUSTOM\r\nX-FOO:bar\r\nEND:X-CUSTOM\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:x-in-alarm\r\nDTSTART:20260715T100000Z\r\n"
            "BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Hi\r\nTRIGGER:-PT5M\r\n"
            "BEGIN:X-CUSTOM\r\nX-FOO:bar\r\nEND:X-CUSTOM\r\n"
            "END:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
    ],
    ids=[
        "invalid-ics",
        "vtimezone-only",
        "mixed-components",
        "vtodo-nested-in-vevent",
        "vevent-nested-in-vevent",
        "valarm-nested-in-vjournal",
        "valarm-nested-in-valarm",
        "vevent-nested-in-vtimezone",
        "standard-at-top-level",
        "x-custom-nested-in-vevent",
        "x-custom-nested-in-valarm",
    ],
)
def test_validate_calendar_object_invalid_clears_component_type(
    ics_data: str, expected_error: str
) -> None:
    """Invalid, VTIMEZONE-only, mixed, or illegally nested payloads leave component_type unset."""
    result = validate_calendar_object(ics_data)
    assert result.error_condition == expected_error
    assert result.component_type is None


@pytest.mark.parametrize(
    ("ics_data", "expected_type", "expected_uid"),
    [
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:ok-nested\r\nDTSTART:20260715T100000Z\r\n"
            "BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Hi\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\n"
            "BEGIN:PARTICIPANT\r\nUID:part-1\r\nPARTICIPANT-TYPE:ACTIVE\r\nEND:PARTICIPANT\r\n"
            "BEGIN:VLOCATION\r\nUID:loc-1\r\nNAME:Room A\r\nEND:VLOCATION\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n",
            "VEVENT",
            "ok-nested",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:X-CUSTOM\r\nUID:x-top-1\r\nX-FOO:bar\r\nEND:X-CUSTOM\r\n"
            "END:VCALENDAR\r\n",
            "X-CUSTOM",
            "x-top-1",
        ),
    ],
    ids=["vevent-with-valarm-and-rfc9073", "top-level-x-custom"],
)
def test_validate_calendar_object_allows_valarm_iana_and_top_level_x_components(
    ics_data: str, expected_type: str, expected_uid: str
) -> None:
    """RFC 5545 §3.6/§3.6.1 & RFC 9073: VALARM and IANA subcomponents inside VEVENT and top-level X-* are valid."""
    result = validate_calendar_object(ics_data)
    assert result.error_condition is None
    assert result.component_type == expected_type
    assert result.uid == expected_uid


@pytest.mark.parametrize(
    ("ics_data", "expected_error"),
    [
        (
            "BEGIN:VCALENDAR\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:v-miss\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\n"
            "END:VCALENDAR\r\n",
            "valid-calendar-data",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:v-empty\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\n"
            "END:VCALENDAR\r\n",
            "valid-calendar-data",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:v-dup\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\n"
            "END:VCALENDAR\r\n",
            "valid-calendar-data",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:1.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:v1\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\n"
            "END:VCALENDAR\r\n",
            "supported-calendar-data",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:3.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:v3\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\n"
            "END:VCALENDAR\r\n",
            "supported-calendar-data",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION: 2.0 \r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:vsp\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\n"
            "END:VCALENDAR\r\n",
            "supported-calendar-data",
        ),
    ],
    ids=[
        "missing-version",
        "empty-version",
        "duplicate-version",
        "version-1-0",
        "version-3-0",
        "version-with-whitespace",
    ],
)
def test_validate_calendar_object_version_checks(
    ics_data: str, expected_error: str
) -> None:
    """RFC 4791 §5.2.4: require exactly one VERSION property equal to '2.0'."""
    result = validate_calendar_object(ics_data)
    assert result.error_condition == expected_error
    assert result.component_type is None


@pytest.mark.parametrize(
    "ics_data",
    [
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:US-Eastern\r\n"
            "BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\n"
            "END:VTIMEZONE\r\n"
            "BEGIN:VEVENT\r\nUID:tz-ok\r\n"
            "DTSTART;TZID=US-Eastern:20260715T100000\r\n"
            'DTEND;tzid="US-Eastern":20260715T110000\r\n'
            "END:VEVENT\r\nEND:VCALENDAR\r\n"
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:A\\,B\r\n"
            "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\n"
            "END:VTIMEZONE\r\n"
            "BEGIN:VEVENT\r\nUID:tz-esc\r\n"
            'DTSTART;TZID="A,B":20260715T100000\r\n'
            "END:VEVENT\r\nEND:VCALENDAR\r\n"
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:/example.org/Zone\r\n"
            "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\n"
            "END:VTIMEZONE\r\n"
            "BEGIN:VEVENT\r\nUID:tz-global\r\n"
            "DTSTART;TZID=/example.org/Zone:20260715T100000\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n"
        ),
    ],
    ids=["matching-quoted-case-param-name", "escaped-comma-tzid", "global-prefix-tzid"],
)
def test_validate_calendar_object_accepts_matching_vtimezones(ics_data: str) -> None:
    """RFC 4791 §4.1: accept payloads providing VTIMEZONE for every unique TZID parameter."""
    result = validate_calendar_object(ics_data)
    assert result.error_condition is None
    assert result.component_type == "VEVENT"


@pytest.mark.parametrize(
    ("ics_data", "expected_error"),
    [
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:tz-miss\r\n"
            "DTSTART;TZID=X-Custom/NoVTimezone:20260715T100000\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n"
            "BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\n"
            "END:VTIMEZONE\r\n"
            "BEGIN:VEVENT\r\nUID:tz-case\r\n"
            "DTSTART;TZID=america/new_york:20260715T100000\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n"
            "BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\n"
            "END:VTIMEZONE\r\n"
            "BEGIN:VEVENT\r\nUID:tz-exdate\r\n"
            "DTSTART;TZID=America/New_York:20260715T100000\r\n"
            "EXDATE;TZID=X-Custom/NoVTimezone:20260716T100000\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n"
            "BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\n"
            "END:VTIMEZONE\r\n"
            "BEGIN:VEVENT\r\nUID:tz-multi\r\n"
            "DTSTART;TZID=America/New_York,X-Custom/NoVTimezone:20260715T100000\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "X-ROOT;TZID=X-Custom/NoVTimezone:20260715T100000\r\n"
            "BEGIN:VEVENT\r\nUID:tz-root\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\n"
            "END:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n"
            "X-NOTE;TZID=X-Custom/NoVTimezone:hi\r\n"
            "BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\n"
            "END:VTIMEZONE\r\n"
            "BEGIN:VEVENT\r\nUID:tz-in-vtz\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\n"
            "END:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:tz-nested-vtz\r\n"
            "DTSTART;TZID=America/New_York:20260715T100000\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n"
            "BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\n"
            "END:VTIMEZONE\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:tz-alarm\r\nDTSTART:20260715T100000Z\r\n"
            "BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Hi\r\n"
            "TRIGGER;TZID=X-Custom/NoVTimezone:20260715T090000\r\n"
            "END:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:tz-empty-param\r\n"
            "DTSTART;TZID=:20260715T100000\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n",
            "valid-calendar-data",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:\r\n"
            "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\n"
            "END:VTIMEZONE\r\n"
            "BEGIN:VEVENT\r\nUID:tz-empty-prop\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\n"
            "END:VCALENDAR\r\n",
            "valid-calendar-data",
        ),
    ],
    ids=[
        "missing-vtimezone",
        "case-mismatch",
        "missing-exdate-tzid",
        "multi-valued-tzid-missing-second",
        "vcalendar-root-tzid-param",
        "vtimezone-internal-tzid-param",
        "nested-vtimezone-ignored",
        "valarm-subcomponent-tzid-param",
        "empty-tzid-param",
        "empty-vtimezone-tzid-prop",
    ],
)
def test_validate_calendar_object_rejects_unmatched_or_empty_tzids(
    ics_data: str, expected_error: str
) -> None:
    """RFC 4791 §4.1: reject missing, unmatched, case-mismatched, nested, or empty TZIDs."""
    result = validate_calendar_object(ics_data)
    assert result.error_condition == expected_error
    assert result.component_type is None


def test_apply_caldav_timezones_strip_emits_crlf() -> None:
    """Stripping standard VTIMEZONEs preserves custom ones and emits RFC 5545 §3.1 CRLF."""
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n"
        "BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\n"
        "END:VTIMEZONE\r\n"
        "BEGIN:VTIMEZONE\r\nTZID:Custom/Zone\r\n"
        "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\n"
        "END:VTIMEZONE\r\n"
        "BEGIN:VEVENT\r\nUID:strip-crlf\r\n"
        "DTSTART;TZID=America/New_York:20260715T100000\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    out = apply_caldav_timezones(ics, include_timezones=False)
    assert "TZID:America/New_York" not in out
    assert "TZID:Custom/Zone" in out
    assert out.endswith("\r\n")
    assert "\n" not in out.replace("\r\n", "")


def test_apply_caldav_timezones_synthesize_emits_crlf() -> None:
    """Synthesizing missing standard VTIMEZONEs emits RFC 5545 §3.1 CRLF."""
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:synth-crlf\r\n"
        "DTSTART;TZID=America/New_York:20260715T100000\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    out = apply_caldav_timezones(ics, include_timezones=True)
    assert "BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n" in out
    assert out.endswith("\r\n")
    assert "\n" not in out.replace("\r\n", "")


def test_build_calendar_timezone_ics_emits_crlf() -> None:
    """Synthesized calendar-timezone VCALENDAR payloads emit RFC 5545 §3.1 CRLF."""
    out = build_calendar_timezone_ics("America/New_York")
    assert "BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n" in out
    assert out.endswith("\r\n")
    assert "\n" not in out.replace("\r\n", "")
