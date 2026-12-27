"""Unit tests for RFC 4791 §5.2.6–§5.2.9 calendar limit validation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest

from icaldav.engine.duration import ExpansionLimitError
from icaldav.engine.limits import (
    CalendarLimits,
    format_utc_datetime,
    validate_calendar_limits,
)
from icaldav.protocol import CalDavError


def _vevent(
    extra: str = "",
    *,
    dtstart: str = "DTSTART:20260715T100000Z",
    dtend: str = "DTEND:20260715T110000Z",
    dtstamp: str = "DTSTAMP:20260715T000000Z",
    subcomponents: str = "",
    extra_components: str = "",
    vtimezone: str = "",
) -> str:
    return (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//Test//EN\r\n"
        f"{vtimezone}"
        "BEGIN:VEVENT\r\n"
        "UID:u1@example.com\r\n"
        f"{dtstamp}\r\n"
        f"{dtstart}\r\n"
        f"{dtend}\r\n"
        f"{extra}"
        f"{subcomponents}"
        "END:VEVENT\r\n"
        f"{extra_components}"
        "END:VCALENDAR\r\n"
    )


def test_calendar_limits_normalizes_utc_and_formats() -> None:
    plus_two = timezone(timedelta(hours=2))
    limits = CalendarLimits(
        min_date_time=datetime(2026, 1, 1, 2, 0, 0, tzinfo=plus_two),
        max_date_time=datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC),
        max_instances=10,
        max_attendees_per_instance=5,
    )
    assert limits.min_date_time == datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
    assert limits.min_date_time is not None
    assert format_utc_datetime(limits.min_date_time) == "20260101T000000Z"
    assert limits.has_any() is True
    assert CalendarLimits().has_any() is False


def test_calendar_limits_rejects_naive_microseconds_and_inverted_bounds() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        CalendarLimits(min_date_time=datetime.fromisoformat("2026-01-01T00:00:00"))
    with pytest.raises(ValueError, match="whole-second"):
        CalendarLimits(min_date_time=datetime(2026, 1, 1, 0, 0, 0, 1, tzinfo=UTC))
    with pytest.raises(ValueError, match="must not exceed"):
        CalendarLimits(
            min_date_time=datetime(2026, 2, 1, tzinfo=UTC),
            max_date_time=datetime(2026, 1, 1, tzinfo=UTC),
        )


@pytest.mark.parametrize("bad", [0, -1, True, False, 1.5])
def test_calendar_limits_rejects_invalid_integer_bounds(bad: Any) -> None:
    with pytest.raises(ValueError, match="positive integer"):
        CalendarLimits(max_instances=bad)
    with pytest.raises(ValueError, match="positive integer"):
        CalendarLimits(max_attendees_per_instance=bad)


@pytest.mark.parametrize(
    ("extra", "dtstart", "dtend", "subcomponents", "expected"),
    [
        (
            "EXDATE:20260715T100000Z,20251231T000000Z\r\n",
            "DTSTART:20260715T100000Z",
            "DTEND:20260715T110000Z",
            "",
            CalDavError.MIN_DATE_TIME,
        ),
        (
            "RDATE;VALUE=PERIOD:20260715T100000Z/20270102T000000Z\r\n",
            "DTSTART:20260715T100000Z",
            "DTEND:20260715T110000Z",
            "",
            CalDavError.MAX_DATE_TIME,
        ),
        (
            "RDATE;VALUE=PERIOD:20260715T100000Z/PT1H\r\n",
            "DTSTART:20260715T100000Z",
            "DTEND:20260715T110000Z",
            "",
            None,
        ),
        (
            "X-CUSTOM;VALUE=DATE:20251231\r\n",
            "DTSTART:20260715T100000Z",
            "DTEND:20260715T110000Z",
            "",
            CalDavError.MIN_DATE_TIME,
        ),
        (
            "",
            "DTSTART:20260715T100000Z",
            "DTEND:20260715T110000Z",
            (
                "BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Ping\r\n"
                "TRIGGER;VALUE=DATE-TIME:20251231T235959Z\r\nEND:VALARM\r\n"
            ),
            CalDavError.MIN_DATE_TIME,
        ),
        (
            "RRULE:FREQ=DAILY;UNTIL=20991231T235959Z\r\n",
            "DTSTART:20260715T100000Z",
            "DTEND:20260715T110000Z",
            "",
            None,
        ),
    ],
)
def test_validate_date_limits_covers_lists_periods_alarm_and_until(
    extra: str,
    dtstart: str,
    dtend: str,
    subcomponents: str,
    expected: CalDavError | None,
) -> None:
    limits = CalendarLimits(
        min_date_time=datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC),
        max_date_time=datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC),
    )
    ics = _vevent(extra, dtstart=dtstart, dtend=dtend, subcomponents=subcomponents)
    assert validate_calendar_limits(ics, limits) == expected


def test_validate_date_limits_handles_freebusy_and_tzid_overflow() -> None:
    limits = CalendarLimits(
        min_date_time=datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC),
        max_date_time=datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC),
    )
    fb_late = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VFREEBUSY\r\nUID:fb@ex\r\nDTSTAMP:20260715T000000Z\r\n"
        "FREEBUSY:20260715T100000Z/20270101T000000Z\r\n"
        "END:VFREEBUSY\r\nEND:VCALENDAR\r\n"
    )
    assert validate_calendar_limits(fb_late, limits) == CalDavError.MAX_DATE_TIME

    ny_tz = (
        "BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n"
        "BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\n"
        "TZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\n"
        "END:VTIMEZONE\r\n"
    )
    # 2025-12-31T20:00-05:00 == 2026-01-01T01:00Z (in range).
    in_range_tz = _vevent(
        dtstart="DTSTART;TZID=America/New_York:20251231T200000",
        dtend="DTEND;TZID=America/New_York:20251231T210000",
        vtimezone=ny_tz,
    )
    assert validate_calendar_limits(in_range_tz, limits) is None


def test_validate_max_instances_unbounded_exdate_rdate_and_override() -> None:
    limits = CalendarLimits(max_instances=3)
    assert (
        validate_calendar_limits(_vevent("RRULE:FREQ=DAILY\r\n"), limits)
        == CalDavError.MAX_INSTANCES
    )
    assert (
        validate_calendar_limits(
            _vevent("RRULE:FREQ=DAILY;COUNT=4\r\nEXDATE:20260716T100000Z\r\n"),
            limits,
        )
        is None
    )
    assert (
        validate_calendar_limits(
            _vevent("RRULE:FREQ=DAILY;COUNT=3\r\nRDATE:20260801T100000Z\r\n"),
            limits,
        )
        == CalDavError.MAX_INSTANCES
    )
    override_3 = _vevent(
        "RRULE:FREQ=DAILY;COUNT=3\r\n",
        extra_components=(
            "BEGIN:VEVENT\r\nUID:u1@example.com\r\nDTSTAMP:20260715T000000Z\r\n"
            "RECURRENCE-ID:20260716T100000Z\r\n"
            "DTSTART:20260716T120000Z\r\nDTEND:20260716T130000Z\r\n"
            "END:VEVENT\r\n"
        ),
    )
    assert validate_calendar_limits(override_3, limits) is None


def test_validate_max_instances_byday_decoupled_from_max_steps_and_year_9999() -> None:
    # BYDAY multiplier is 7 (> max_instances=2), must NOT trigger a false 403.
    byday = _vevent("RRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR,SA,SU;COUNT=2\r\n")
    assert validate_calendar_limits(byday, CalendarLimits(max_instances=2)) is None

    # Year-9999 all-day and 23:59:59Z instances must neither overflow nor drop.
    year_9999_date = _vevent(
        dtstart="DTSTART;VALUE=DATE:99991231",
        dtend="",
    )
    assert (
        validate_calendar_limits(year_9999_date, CalendarLimits(max_instances=1))
        is None
    )
    year_9999_rdate = _vevent(
        dtstart="DTSTART:99991231T230000Z",
        dtend="DURATION:PT2H",
        extra="RRULE:FREQ=DAILY;COUNT=1\r\nRDATE:99991231T235959Z\r\n",
    )
    assert (
        validate_calendar_limits(year_9999_rdate, CalendarLimits(max_instances=1))
        == CalDavError.MAX_INSTANCES
    )


def test_validate_max_instances_undated_todo_and_due_rrule() -> None:
    undated_override = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTODO\r\nUID:t1@ex\r\nDTSTAMP:20260715T000000Z\r\n"
        "DTSTART:20260715T100000Z\r\nRRULE:FREQ=DAILY;COUNT=2\r\nEND:VTODO\r\n"
        "BEGIN:VTODO\r\nUID:t1@ex\r\nDTSTAMP:20260715T000000Z\r\n"
        "RECURRENCE-ID:20260716T100000Z\r\nSUMMARY:Moved\r\nEND:VTODO\r\n"
        "END:VCALENDAR\r\n"
    )
    assert (
        validate_calendar_limits(undated_override, CalendarLimits(max_instances=2))
        is None
    )

    due_unbounded = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTODO\r\nUID:t2@ex\r\nDTSTAMP:20260715T000000Z\r\n"
        "DUE:20260715T100000Z\r\nRRULE:FREQ=DAILY\r\nEND:VTODO\r\n"
        "END:VCALENDAR\r\n"
    )
    assert (
        validate_calendar_limits(due_unbounded, CalendarLimits(max_instances=5))
        == CalDavError.MAX_INSTANCES
    )


def test_validate_max_instances_thisandfuture_and_dos_bound() -> None:
    taf = _vevent(
        "RRULE:FREQ=DAILY;COUNT=3\r\n",
        extra_components=(
            "BEGIN:VEVENT\r\nUID:u1@example.com\r\nDTSTAMP:20260715T000000Z\r\n"
            "RECURRENCE-ID;RANGE=THISANDFUTURE:20260716T100000Z\r\n"
            "DTSTART:20260716T120000Z\r\nDTEND:20260716T130000Z\r\n"
            "END:VEVENT\r\n"
        ),
    )
    assert validate_calendar_limits(taf, CalendarLimits(max_instances=3)) is None
    assert (
        validate_calendar_limits(taf, CalendarLimits(max_instances=2))
        == CalDavError.MAX_INSTANCES
    )

    dense_by = _vevent(
        "RRULE:FREQ=YEARLY;BYMONTH=1,2,3,4,5,6,7,8,9,10,11,12;"
        "BYMONTHDAY=1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20;"
        "BYHOUR=0,1,2,3,4,5,6,7,8,9,10,11;BYMINUTE=0,1,2,3,4,5,6,7,8,9,10,11;"
        "BYSECOND=0,10,20,30,40,50;COUNT=1\r\n"
    )
    with pytest.raises(ExpansionLimitError):
        validate_calendar_limits(dense_by, CalendarLimits(max_instances=5))

    # Stray unbounded RRULE on a single-instance override matches ical's 1-instance handling.
    stray_override = _vevent(
        "RRULE:FREQ=DAILY;COUNT=2\r\n",
        extra_components=(
            "BEGIN:VEVENT\r\nUID:u1@example.com\r\nDTSTAMP:20260715T000000Z\r\n"
            "RECURRENCE-ID:20260716T100000Z\r\n"
            "DTSTART:20260716T120000Z\r\nDTEND:20260716T130000Z\r\n"
            "RRULE:FREQ=DAILY\r\nEND:VEVENT\r\n"
        ),
    )
    assert (
        validate_calendar_limits(stray_override, CalendarLimits(max_instances=2))
        is None
    )


def test_validate_max_attendees_excludes_valarm_and_checks_overrides() -> None:
    with_valarm = _vevent(
        "ATTENDEE:mailto:a@ex\r\nATTENDEE:mailto:b@ex\r\n",
        subcomponents=(
            "BEGIN:VALARM\r\nACTION:EMAIL\r\nSUMMARY:Reminder\r\n"
            "DESCRIPTION:Reminder\r\nTRIGGER:-PT10M\r\n"
            "ATTENDEE:mailto:alarm@ex\r\nEND:VALARM\r\n"
        ),
    )
    assert (
        validate_calendar_limits(
            with_valarm, CalendarLimits(max_attendees_per_instance=2)
        )
        is None
    )

    override_too_many = _vevent(
        "RRULE:FREQ=DAILY;COUNT=2\r\nATTENDEE:mailto:a@ex\r\n",
        extra_components=(
            "BEGIN:VEVENT\r\nUID:u1@example.com\r\nDTSTAMP:20260715T000000Z\r\n"
            "RECURRENCE-ID:20260716T100000Z\r\n"
            "DTSTART:20260716T120000Z\r\nDTEND:20260716T130000Z\r\n"
            "ATTENDEE:mailto:a@ex\r\nATTENDEE:mailto:b@ex\r\n"
            "ATTENDEE:mailto:c@ex\r\nEND:VEVENT\r\n"
        ),
    )
    assert (
        validate_calendar_limits(
            override_too_many, CalendarLimits(max_attendees_per_instance=2)
        )
        == CalDavError.MAX_ATTENDEES_PER_INSTANCE
    )
