"""Unit tests for `icaldav.engine.timezones` (RFC 7809 Time Zones by Reference)."""

from __future__ import annotations

import pytest

from icaldav.engine.timezones import (
    InvalidTimezoneError,
    apply_timezones_preference,
    extract_calendar_timezone_id,
    is_standard_tzid,
    parse_caldav_timezones_header,
    resolve_timezone_id,
    strip_standard_vtimezones,
    synthesize_vtimezone_calendar,
    validate_timezone_service_urls,
)
from icaldav.engine.validation import parse_calendar_timezone

_NY_VTIMEZONE = (
    "BEGIN:VTIMEZONE\r\n"
    "TZID:America/New_York\r\n"
    "BEGIN:STANDARD\r\n"
    "DTSTART:19701101T020000\r\n"
    "TZOFFSETFROM:-0400\r\n"
    "TZOFFSETTO:-0500\r\n"
    "END:STANDARD\r\n"
    "END:VTIMEZONE\r\n"
)

_CUSTOM_VTIMEZONE = (
    "BEGIN:VTIMEZONE\r\n"
    "TZID:X-Custom/Office\r\n"
    "BEGIN:STANDARD\r\n"
    "DTSTART:19700101T000000\r\n"
    "TZOFFSETFROM:+0300\r\n"
    "TZOFFSETTO:+0300\r\n"
    "END:STANDARD\r\n"
    "END:VTIMEZONE\r\n"
)

_EVENT_NY_NO_VTZ = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//Test//EN\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:tzref-1\r\n"
    "DTSTAMP:20260715T000000Z\r\n"
    "DTSTART;TZID=America/New_York:20260715T100000\r\n"
    "DTEND;TZID=America/New_York:20260715T110000\r\n"
    "SUMMARY:NY Meeting\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR\r\n"
)

_EVENT_NY_AND_CUSTOM_WITH_VTZ = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//Test//EN\r\n"
    f"{_NY_VTIMEZONE}"
    f"{_CUSTOM_VTIMEZONE}"
    "BEGIN:VEVENT\r\n"
    "UID:tzref-2\r\n"
    "DTSTAMP:20260715T000000Z\r\n"
    "DTSTART;TZID=America/New_York:20260715T100000\r\n"
    "DTEND;TZID=X-Custom/Office:20260715T180000\r\n"
    "SUMMARY:Mixed TZ\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR\r\n"
)


@pytest.mark.parametrize(
    ("tzid", "expected"),
    [
        ("America/New_York", True),
        ("Europe/Berlin", True),
        ("UTC", True),
        ("america/new_york", False),
        ("X-Custom/Office", False),
        ("", False),
        (" America/New_York ", False),
    ],
)
def test_is_standard_tzid(tzid: str, expected: bool) -> None:
    """Standard IANA TZIDs match exact case-sensitive zoneinfo identifiers."""
    assert is_standard_tzid(tzid) is expected


def test_resolve_timezone_id_returns_zoneinfo() -> None:
    """Known IANA TZID resolves to ZoneInfo."""
    tz = resolve_timezone_id("America/New_York")
    assert tz.key == "America/New_York"


@pytest.mark.parametrize("bad_tzid", ["", " ", "X-Custom/None", "america/new_york"])
def test_resolve_timezone_id_rejects_unknown(bad_tzid: str) -> None:
    """Unknown or malformed TZIDs raise InvalidTimezoneError."""
    with pytest.raises(InvalidTimezoneError):
        resolve_timezone_id(bad_tzid)


def test_synthesize_and_extract_calendar_timezone() -> None:
    """Synthesized VCALENDAR/VTIMEZONE parses as a valid calendar-timezone with matching TZID."""
    ics = synthesize_vtimezone_calendar("America/New_York")
    parse_calendar_timezone(ics)
    assert extract_calendar_timezone_id(ics) == "America/New_York"


def test_apply_timezones_preference_synthesizes_missing_standard_vtimezone() -> None:
    """When include_standard_timezones=True, missing standard VTIMEZONEs are synthesized."""
    shaped = apply_timezones_preference(
        _EVENT_NY_NO_VTZ, include_standard_timezones=True
    )
    assert "BEGIN:VTIMEZONE" in shaped
    assert "TZID:America/New_York" in shaped
    assert "UID:tzref-1" in shaped


def test_apply_timezones_preference_strips_standard_but_keeps_custom() -> None:
    """When include_standard_timezones=False, standard VTIMEZONEs are stripped and custom ones kept."""
    shaped = strip_standard_vtimezones(_EVENT_NY_AND_CUSTOM_WITH_VTZ)
    assert "TZID:America/New_York" not in shaped
    assert "TZID:X-Custom/Office" in shaped
    assert "DTSTART;TZID=America/New_York:20260715T100000" in shaped


def test_apply_timezones_preference_preserves_verbatim_when_unchanged() -> None:
    """Payloads requiring no VTIMEZONE changes are returned verbatim."""
    assert (
        apply_timezones_preference(
            _EVENT_NY_AND_CUSTOM_WITH_VTZ, include_standard_timezones=True
        )
        == _EVENT_NY_AND_CUSTOM_WITH_VTZ
    )
    assert (
        apply_timezones_preference(_EVENT_NY_NO_VTZ, include_standard_timezones=False)
        == _EVENT_NY_NO_VTZ
    )


@pytest.mark.parametrize(
    ("raw_values", "expected"),
    [
        ([], None),
        (["T"], True),
        (["F"], False),
        ([" T "], True),
        ([" F "], False),
    ],
)
def test_parse_caldav_timezones_header_valid(
    raw_values: list[str], expected: bool | None
) -> None:
    """Valid CalDAV-Timezones header values parse to True, False, or None."""
    assert parse_caldav_timezones_header(raw_values) is expected


@pytest.mark.parametrize(
    "bad_values",
    [["t"], ["f"], ["true"], [""], ["T", "F"], ["T", "T"]],
)
def test_parse_caldav_timezones_header_invalid(bad_values: list[str]) -> None:
    """Invalid or duplicate CalDAV-Timezones header values raise ValueError."""
    with pytest.raises(ValueError, match="CalDAV-Timezones"):
        parse_caldav_timezones_header(bad_values)


def test_validate_timezone_service_urls() -> None:
    """Valid HTTP(S) URLs are deduplicated; invalid URLs raise ValueError/TypeError."""
    assert validate_timezone_service_urls(
        ["https://tz.example.com", "https://tz.example.com", "http://tz.local/api"]
    ) == ("https://tz.example.com", "http://tz.local/api")
    with pytest.raises(ValueError, match="http"):
        validate_timezone_service_urls(["ftp://tz.example.com"])
    with pytest.raises(ValueError, match="Invalid"):
        validate_timezone_service_urls(["https://tz.example.com/bad path"])
    with pytest.raises(TypeError, match="sequence"):
        validate_timezone_service_urls("https://tz.example.com")  # type: ignore[arg-type]
