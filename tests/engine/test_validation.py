"""Unit tests for RFC 4791 calendar object and calendar-timezone validation."""

from datetime import UTC, datetime

import pytest

from icaldav.engine.validation import (
    parse_calendar_timezone,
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
    tz = parse_calendar_timezone(VALID_VTIMEZONE)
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
    ],
)
def test_validate_calendar_timezone_rejects_invalid_payloads(bad_ics: str) -> None:
    """RFC 4791 §5.2.2: invalid calendar-timezone payloads fail validation."""
    assert validate_calendar_timezone(bad_ics) is not None
    with pytest.raises(ValueError):
        parse_calendar_timezone(bad_ics)
