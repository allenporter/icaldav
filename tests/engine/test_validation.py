"""Unit tests for RFC 4791 §4.1 & §5.3.2.1 calendar object validation."""

from __future__ import annotations

import pytest

from icaldav.engine.validation import validate_calendar_object


@pytest.mark.parametrize(
    ("ics", "expected_uid"),
    [
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VEVENT\r\nUID:same-uid\r\nDTSTART:20260715T100000Z\r\n"
            "DTEND:20260715T110000Z\r\nRRULE:FREQ=DAILY;COUNT=2\r\nEND:VEVENT\r\n"
            "BEGIN:VEVENT\r\nUID:same-uid\r\nRECURRENCE-ID:20260716T100000Z\r\n"
            "DTSTART:20260716T120000Z\r\nDTEND:20260716T130000Z\r\nEND:VEVENT\r\n"
            "END:VCALENDAR\r\n",
            "same-uid",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:Etc/UTC\r\nBEGIN:STANDARD\r\n"
            "DTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\n"
            "END:STANDARD\r\nEND:VTIMEZONE\r\n"
            "BEGIN:VEVENT\r\nUID:tz-ev\r\nDTSTART;TZID=Etc/UTC:20260715T100000\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n",
            "tz-ev",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VTODO\r\nUID:todo-1\r\nSUMMARY:Task\r\nEND:VTODO\r\nEND:VCALENDAR\r\n",
            "todo-1",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VJOURNAL\r\nUID:j-1\r\nSUMMARY:Note\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n",
            "j-1",
        ),
    ],
    ids=["vevent-recurrence-override", "vtimezone-plus-vevent", "vtodo", "vjournal"],
)
def test_validate_valid_calendar_objects(ics: str, expected_uid: str) -> None:
    res = validate_calendar_object(ics)
    assert res.error_condition is None
    assert res.uid == expected_uid


@pytest.mark.parametrize(
    ("ics", "expected_error"),
    [
        ("", "valid-calendar-data"),
        ("NOT ICALENDAR", "valid-calendar-data"),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:Etc/UTC\r\nBEGIN:STANDARD\r\n"
            "DTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\n"
            "END:STANDARD\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VEVENT\r\nDTSTART:20260715T100000Z\r\nSUMMARY:MissingUID\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VTODO\r\nSUMMARY:MissingUID\r\nEND:VTODO\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VJOURNAL\r\nSUMMARY:MissingUID\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nMETHOD:REQUEST\r\n"
            "BEGIN:VEVENT\r\nUID:u1\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VEVENT\r\nUID:u1\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\n"
            "BEGIN:VTODO\r\nUID:u1\r\nSUMMARY:T\r\nEND:VTODO\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VEVENT\r\nUID:u1\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\n"
            "BEGIN:VEVENT\r\nUID:u2\r\nDTSTART:20260716T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
    ],
    ids=[
        "empty-string",
        "malformed",
        "empty-vcal",
        "vtimezone-only",
        "missing-uid-vevent",
        "missing-uid-vtodo",
        "missing-uid-vjournal",
        "method",
        "mixed-components",
        "multi-uid",
    ],
)
def test_validate_invalid_calendar_objects(ics: str, expected_error: str) -> None:
    res = validate_calendar_object(ics)
    assert res.uid is None
    assert res.error_condition == expected_error
