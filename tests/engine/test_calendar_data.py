"""Unit tests for RFC 4791 §7.6 / §9.6 partial `CALDAV:calendar-data` retrieval."""

from __future__ import annotations

from datetime import UTC, tzinfo
from zoneinfo import ZoneInfo

import pytest

from icaldav.engine.calendar_data import (
    CalendarCompSpec,
    CalendarDataSpec,
    CalendarPropSpec,
    apply_calendar_data_spec,
    validate_calendar_data_spec,
)
from icaldav.engine.duration import ExpansionBudget, ExpansionLimitError
from icaldav.engine.time_range import TimeRange

_SAMPLE_RECURRING_ICS = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//Test//CalDAV//EN\r\n"
    "CALSCALE:GREGORIAN\r\n"
    "X-WR-CALNAME:Team\r\n"
    "BEGIN:VTIMEZONE\r\n"
    "TZID:US/Eastern\r\n"
    "BEGIN:STANDARD\r\n"
    "DTSTART:20001026T020000\r\n"
    "RRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10\r\n"
    "TZNAME:EST\r\n"
    "TZOFFSETFROM:-0400\r\n"
    "TZOFFSETTO:-0500\r\n"
    "END:STANDARD\r\n"
    "BEGIN:DAYLIGHT\r\n"
    "DTSTART:20000404T020000\r\n"
    "RRULE:FREQ=YEARLY;BYDAY=1SU;BYMONTH=4\r\n"
    "TZNAME:EDT\r\n"
    "TZOFFSETFROM:-0500\r\n"
    "TZOFFSETTO:-0400\r\n"
    "END:DAYLIGHT\r\n"
    "END:VTIMEZONE\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:ev-2\r\n"
    "DTSTAMP:20060206T001121Z\r\n"
    "DTSTART;TZID=US/Eastern:20060102T120000\r\n"
    "DURATION:PT1H\r\n"
    "RRULE:FREQ=DAILY;COUNT=5\r\n"
    "EXDATE;TZID=US/Eastern:20060105T120000\r\n"
    "SUMMARY:Event #2\r\n"
    'ATTENDEE;CN="Doe, John";PARTSTAT=ACCEPTED:mailto:john@example.com\r\n'
    "X-CUSTOM-PROP;X-FLAG=yes:hello\r\n"
    "BEGIN:VALARM\r\n"
    "ACTION:DISPLAY\r\n"
    "TRIGGER;VALUE=DATE-TIME:20060102T165000Z\r\n"
    "DESCRIPTION:Reminder\r\n"
    "END:VALARM\r\n"
    "BEGIN:VLOCATION\r\n"
    "UID:loc-1\r\n"
    "NAME:Room A\r\n"
    "END:VLOCATION\r\n"
    "END:VEVENT\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:ev-2\r\n"
    "DTSTAMP:20060206T001121Z\r\n"
    "DTSTART;TZID=US/Eastern:20060104T140000\r\n"
    "DURATION:PT1H\r\n"
    "RECURRENCE-ID;TZID=US/Eastern:20060104T120000\r\n"
    "SUMMARY:Event #2 bis\r\n"
    "END:VEVENT\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:ev-2\r\n"
    "DTSTAMP:20060206T001121Z\r\n"
    "DTSTART;TZID=US/Eastern:20060106T140000\r\n"
    "DURATION:PT1H\r\n"
    "RECURRENCE-ID;TZID=US/Eastern:20060106T120000\r\n"
    "SUMMARY:Event #2 bis bis\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR\r\n"
)


def test_empty_spec_returns_verbatim() -> None:
    assert (
        apply_calendar_data_spec(_SAMPLE_RECURRING_ICS, None) is _SAMPLE_RECURRING_ICS
    )
    assert (
        apply_calendar_data_spec(_SAMPLE_RECURRING_ICS, CalendarDataSpec())
        is _SAMPLE_RECURRING_ICS
    )


def test_comp_projection_with_empty_vtimezone_and_novalue() -> None:
    spec = CalendarDataSpec(
        comp=CalendarCompSpec(
            name="VCALENDAR",
            props=(CalendarPropSpec("version"),),
            comps=(
                CalendarCompSpec(
                    name="VEVENT",
                    props=(
                        CalendarPropSpec("SUMMARY"),
                        CalendarPropSpec("ATTENDEE", novalue=True),
                        CalendarPropSpec("X-CUSTOM-PROP"),
                    ),
                    comps=(CalendarCompSpec(name="VLOCATION"),),
                ),
                CalendarCompSpec(name="VTIMEZONE"),
            ),
        )
    )
    out = apply_calendar_data_spec(_SAMPLE_RECURRING_ICS, spec)
    assert "VERSION:2.0" in out
    assert "PRODID:" not in out
    assert "CALSCALE:" not in out
    assert "DTSTAMP:" not in out
    assert "BEGIN:VTIMEZONE" in out
    assert "BEGIN:STANDARD" in out
    assert "BEGIN:DAYLIGHT" in out
    assert "BEGIN:VALARM" not in out
    assert 'ATTENDEE;CN="Doe, John";PARTSTAT=ACCEPTED:' in out
    assert "mailto:john@example.com" not in out
    assert "X-CUSTOM-PROP;X-FLAG=yes:hello" in out
    assert "BEGIN:VLOCATION" in out
    assert "NAME:Room A" in out


def test_comp_projection_preserves_top_level_x_component() -> None:
    """RFC 4791 §7.7 & RFC 5545 §3.6: top-level X-* component projection under VCALENDAR."""
    ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//Test//CalDAV//EN\r\n"
        "BEGIN:X-CUSTOM\r\n"
        "UID:x-1\r\n"
        "X-NOTE;X-TAG=alpha:abc\r\n"
        "END:X-CUSTOM\r\n"
        "END:VCALENDAR\r\n"
    )
    spec = CalendarDataSpec(
        comp=CalendarCompSpec(
            name="VCALENDAR",
            props=(CalendarPropSpec("VERSION"),),
            comps=(
                CalendarCompSpec(
                    name="X-CUSTOM",
                    props=(CalendarPropSpec("X-NOTE"),),
                ),
            ),
        )
    )
    out = apply_calendar_data_spec(ics, spec)
    assert "VERSION:2.0" in out
    assert "PRODID:" not in out
    assert "BEGIN:X-CUSTOM" in out
    assert "X-NOTE;X-TAG=alpha:abc" in out
    assert "UID:" not in out


def test_comp_allprop_and_allcomp() -> None:
    allprop_only = CalendarDataSpec(
        comp=CalendarCompSpec(
            name="VCALENDAR",
            all_prop=True,
            comps=(CalendarCompSpec(name="VEVENT", all_prop=True),),
        )
    )
    out_props = apply_calendar_data_spec(_SAMPLE_RECURRING_ICS, allprop_only)
    assert "PRODID:-//Test//CalDAV//EN" in out_props
    assert "X-WR-CALNAME:Team" in out_props
    assert "BEGIN:VTIMEZONE" not in out_props
    assert "BEGIN:VALARM" not in out_props
    assert "SUMMARY:Event #2" in out_props

    allcomp = CalendarDataSpec(
        comp=CalendarCompSpec(
            name="VCALENDAR",
            props=(CalendarPropSpec("VERSION"),),
            all_comp=True,
        )
    )
    out_comps = apply_calendar_data_spec(_SAMPLE_RECURRING_ICS, allcomp)
    assert "PRODID:" not in out_comps
    assert "VERSION:2.0" in out_comps
    assert "BEGIN:VTIMEZONE" in out_comps
    assert "BEGIN:VALARM" in out_comps


def test_comp_root_mismatch_returns_empty_string() -> None:
    spec = CalendarDataSpec(comp=CalendarCompSpec(name="VEVENT"))
    assert apply_calendar_data_spec(_SAMPLE_RECURRING_ICS, spec) == ""


def test_expand_recurring_strips_vtimezone_recurrence_and_preserves_x_metadata() -> (
    None
):
    spec = CalendarDataSpec(
        expand=TimeRange(start="20060103T000000Z", end="20060106T000000Z")
    )
    out = apply_calendar_data_spec(_SAMPLE_RECURRING_ICS, spec, default_tz=UTC)
    assert "PRODID:-//Test//CalDAV//EN" in out
    assert "CALSCALE:GREGORIAN" in out
    assert "X-WR-CALNAME:Team" in out
    assert "BEGIN:VTIMEZONE" not in out
    assert "RRULE:" not in out
    assert "EXDATE:" not in out
    assert "TZID=" not in out
    assert "DTSTART:20060103T170000Z" in out
    assert "RECURRENCE-ID:20060103T170000Z" in out
    assert "DTSTART:20060104T190000Z" in out
    assert "RECURRENCE-ID:20060104T170000Z" in out
    # EXDATE on Jan 5 excludes Jan 5 occurrence
    assert "20060105T170000Z" not in out
    assert "X-CUSTOM-PROP;X-FLAG=yes:hello" in out
    assert "BEGIN:VLOCATION" in out
    assert "TRIGGER;VALUE=DATE-TIME:20060102T165000Z" in out


def test_expand_all_day_event_preserves_one_day_duration() -> None:
    ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:allday\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART;VALUE=DATE:20260102\r\n"
        "RRULE:FREQ=DAILY;COUNT=2\r\n"
        "SUMMARY:Holiday\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    spec = CalendarDataSpec(
        expand=TimeRange(start="20260103T000000Z", end="20260104T000000Z")
    )
    out = apply_calendar_data_spec(ics, spec, default_tz=ZoneInfo("America/New_York"))
    assert "DTSTART;VALUE=DATE:20260103" in out
    assert "RECURRENCE-ID;VALUE=DATE:20260103" in out
    assert "DTEND" not in out


def test_expand_non_recurring_preserves_x_params_and_drops_exrule() -> None:
    ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:solo\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART;X-FOO=bar:20260103T100000\r\n"
        "DURATION:PT1H\r\n"
        "EXRULE:FREQ=DAILY\r\n"
        "SUMMARY:Solo\r\n"
        "BEGIN:VLOCATION\r\n"
        "UID:loc-solo\r\n"
        "NAME:Desk\r\n"
        "END:VLOCATION\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    spec = CalendarDataSpec(
        expand=TimeRange(start="20260103T000000Z", end="20260104T000000Z")
    )
    out = apply_calendar_data_spec(ics, spec, default_tz=ZoneInfo("America/New_York"))
    assert "DTSTART;X-FOO=bar:20260103T150000Z" in out
    assert "RECURRENCE-ID" not in out
    assert "EXRULE:" not in out
    assert "BEGIN:VLOCATION" in out


def test_expand_recurring_preserves_x_params() -> None:
    ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:rec-xparam\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART;TZID=America/New_York;X-FOO=bar:20260101T100000\r\n"
        "DURATION:PT1H\r\n"
        "RRULE:FREQ=DAILY;COUNT=2\r\n"
        "SUMMARY;X-TAG=hello:Standup\r\n"
        "ATTENDEE;CN=Alice;X-ROLE=lead:mailto:alice@example.com\r\n"
        "BEGIN:VALARM\r\n"
        "ACTION:DISPLAY\r\n"
        "DESCRIPTION;X-NOTE=1:Reminder\r\n"
        "TRIGGER;X-TRIG=2:-PT15M\r\n"
        "END:VALARM\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    spec = CalendarDataSpec(
        expand=TimeRange(start="20260101T000000Z", end="20260103T000000Z")
    )
    out = apply_calendar_data_spec(ics, spec)
    assert "DTSTART;X-FOO=bar:20260101T150000Z" in out
    assert "DTSTART;X-FOO=bar:20260102T150000Z" in out
    assert out.count("SUMMARY;X-TAG=hello:Standup") == 2
    assert out.count("ATTENDEE;CN=Alice;X-ROLE=lead:mailto:alice@example.com") == 2
    assert out.count("DESCRIPTION;X-NOTE=1:Reminder") == 2
    assert out.count("TRIGGER;X-TRIG=2:-PT15M") == 2


def test_expand_range_this_and_future_and_custom_vtimezone() -> None:
    ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "BEGIN:VTIMEZONE\r\n"
        "TZID:Custom/PlusTwo\r\n"
        "BEGIN:STANDARD\r\n"
        "DTSTART:20000101T000000\r\n"
        "TZOFFSETFROM:+0200\r\n"
        "TZOFFSETTO:+0200\r\n"
        "TZNAME:P2\r\n"
        "END:STANDARD\r\n"
        "END:VTIMEZONE\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:tf\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART;TZID=Custom/PlusTwo:20260101T120000\r\n"
        "DURATION:PT1H\r\n"
        "RRULE:FREQ=DAILY;COUNT=5\r\n"
        "SUMMARY:Orig\r\n"
        "END:VEVENT\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:tf\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART;TZID=Custom/PlusTwo:20260103T140000\r\n"
        "DURATION:PT1H\r\n"
        "RECURRENCE-ID;TZID=Custom/PlusTwo;RANGE=THISANDFUTURE:20260103T120000\r\n"
        "SUMMARY:Shifted\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    spec = CalendarDataSpec(
        expand=TimeRange(start="20260102T000000Z", end="20260105T000000Z")
    )
    out = apply_calendar_data_spec(ics, spec, default_tz=UTC)
    assert "BEGIN:VTIMEZONE" not in out
    assert "RANGE=" not in out
    assert "DTSTART:20260102T100000Z" in out
    assert "DTSTART:20260103T120000Z" in out
    assert "DTSTART:20260104T120000Z" in out
    assert "RECURRENCE-ID:20260103T100000Z" in out
    assert "SUMMARY:Shifted" in out


def test_expand_undated_vtodo_and_boundary_equality() -> None:
    ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "BEGIN:VTODO\r\n"
        "UID:t-undated\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "SUMMARY:Always matches\r\n"
        "END:VTODO\r\n"
        "BEGIN:VTODO\r\n"
        "UID:t-due\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DUE:20260105T000000Z\r\n"
        "SUMMARY:Due at end\r\n"
        "END:VTODO\r\n"
        "END:VCALENDAR\r\n"
    )
    spec = CalendarDataSpec(
        expand=TimeRange(start="20260104T000000Z", end="20260105T000000Z")
    )
    out = apply_calendar_data_spec(ics, spec, default_tz=UTC)
    assert "SUMMARY:Always matches" in out
    # VTODO row 4: (start < DUE) AND (end >= DUE)
    assert "SUMMARY:Due at end" in out


def test_expand_respects_global_instance_budget() -> None:
    ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:busy\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260101T000000Z\r\n"
        "DURATION:PT1H\r\n"
        "RRULE:FREQ=DAILY;COUNT=10\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    spec = CalendarDataSpec(
        expand=TimeRange(start="20260101T000000Z", end="20260110T000000Z")
    )
    budget = ExpansionBudget(remaining=5)
    with pytest.raises(ExpansionLimitError):
        apply_calendar_data_spec(ics, spec, budget=budget)


def test_limit_recurrence_set_current_original_masterless_and_this_and_future() -> None:
    ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:r\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260101T100000Z\r\n"
        "DURATION:PT1H\r\n"
        "RRULE:FREQ=DAILY;COUNT=10\r\n"
        "SUMMARY:Master\r\n"
        "END:VEVENT\r\n"
        # Moved FROM Jan 2 (outside) INTO Jan 4 (inside)
        "BEGIN:VEVENT\r\n"
        "UID:r\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T120000Z\r\n"
        "DURATION:PT1H\r\n"
        "RECURRENCE-ID:20260102T100000Z\r\n"
        "SUMMARY:MovedIn\r\n"
        "END:VEVENT\r\n"
        # Moved FROM Jan 4 (inside) TO Jan 8 (outside)
        "BEGIN:VEVENT\r\n"
        "UID:r\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260108T100000Z\r\n"
        "DURATION:PT1H\r\n"
        "RECURRENCE-ID:20260104T100000Z\r\n"
        "SUMMARY:MovedOut\r\n"
        "END:VEVENT\r\n"
        # Completely unrelated override
        "BEGIN:VEVENT\r\n"
        "UID:r\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260109T100000Z\r\n"
        "DURATION:PT1H\r\n"
        "RECURRENCE-ID:20260109T100000Z\r\n"
        "SUMMARY:Unrelated\r\n"
        "END:VEVENT\r\n"
        # THISANDFUTURE starting Jan 3 impacts Jan 4
        "BEGIN:VEVENT\r\n"
        "UID:r\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260103T150000Z\r\n"
        "DURATION:PT1H\r\n"
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20260103T100000Z\r\n"
        "SUMMARY:FutureImpact\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    spec = CalendarDataSpec(
        limit_recurrence_set=TimeRange(start="20260104T000000Z", end="20260105T000000Z")
    )
    out = apply_calendar_data_spec(ics, spec)
    assert "SUMMARY:Master" in out
    assert "SUMMARY:MovedIn" in out
    assert "SUMMARY:MovedOut" in out
    assert "SUMMARY:FutureImpact" in out
    assert "SUMMARY:Unrelated" not in out

    # Masterless orphan override still matches via its own current/original slot.
    orphan = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:orphan\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260108T100000Z\r\n"
        "DURATION:PT1H\r\n"
        "RECURRENCE-ID:20260104T100000Z\r\n"
        "SUMMARY:Orphan\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    assert "SUMMARY:Orphan" in apply_calendar_data_spec(orphan, spec)


def test_limit_freebusy_set_multi_period_duration_and_x_fbtype() -> None:
    ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "BEGIN:VFREEBUSY\r\n"
        "UID:fb-1\r\n"
        "DTSTAMP:20060101T000000Z\r\n"
        "DTSTART:20060101T000000Z\r\n"
        "DTEND:20060110T000000Z\r\n"
        "FREEBUSY;FBTYPE=BUSY:20060101T100000Z/20060101T120000Z,20060102T100000Z/PT2H\r\n"
        "FREEBUSY;FBTYPE=X-CUSTOM:20060102T230000Z/PT3H\r\n"
        "FREEBUSY;FBTYPE=FREE:20060105T100000Z/20060105T120000Z\r\n"
        "END:VFREEBUSY\r\n"
        "END:VCALENDAR\r\n"
    )
    spec = CalendarDataSpec(
        limit_freebusy_set=TimeRange(start="20060102T000000Z", end="20060103T000000Z")
    )
    out = apply_calendar_data_spec(ics, spec)
    assert "DTSTART:20060101T000000Z" in out
    assert "DTEND:20060110T000000Z" in out
    assert "FREEBUSY;FBTYPE=BUSY:20060102T100000Z/PT2H" in out
    assert "20060101T100000Z" not in out
    assert "FREEBUSY;FBTYPE=X-CUSTOM:20060102T230000Z/PT3H" in out
    assert "FBTYPE=FREE" not in out


def test_validate_calendar_data_spec_bounds() -> None:
    with pytest.raises(ValueError, match="both 'start' and 'end'"):
        validate_calendar_data_spec(
            CalendarDataSpec(expand=TimeRange(start="20260101T000000Z", end=None))
        )
    with pytest.raises(ValueError, match="greater than"):
        validate_calendar_data_spec(
            CalendarDataSpec(
                limit_recurrence_set=TimeRange(
                    start="20260102T000000Z", end="20260102T000000Z"
                )
            )
        )
    with pytest.raises(ExpansionLimitError):
        validate_calendar_data_spec(
            CalendarDataSpec(
                expand=TimeRange(start="20200101T000000Z", end="20300101T000000Z")
            )
        )


def test_limit_recurrence_set_this_and_future_duration_and_allday() -> None:
    duration_ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:dur\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260101T100000Z\r\n"
        "DURATION:PT1H\r\n"
        "RRULE:FREQ=DAILY;COUNT=10\r\n"
        "SUMMARY:Master\r\n"
        "END:VEVENT\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:dur\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260103T100000Z\r\n"
        "DURATION:PT4H\r\n"
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20260103T100000Z\r\n"
        "SUMMARY:Longer\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    out_dur = apply_calendar_data_spec(
        duration_ics,
        CalendarDataSpec(
            limit_recurrence_set=TimeRange(
                start="20260105T120000Z", end="20260105T130000Z"
            )
        ),
    )
    assert "SUMMARY:Longer" in out_dur

    shift_and_longer = duration_ics.replace(
        "DTSTART:20260103T100000Z\r\nDURATION:PT4H",
        "DTSTART:20260103T120000Z\r\nDURATION:PT4H",
    ).replace("SUMMARY:Longer", "SUMMARY:ShiftAndLonger")
    out_shift = apply_calendar_data_spec(
        shift_and_longer,
        CalendarDataSpec(
            limit_recurrence_set=TimeRange(
                start="20260105T150000Z", end="20260105T160000Z"
            )
        ),
    )
    assert "SUMMARY:ShiftAndLonger" in out_shift

    allday_ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:ad\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART;VALUE=DATE:20260101\r\n"
        "RRULE:FREQ=DAILY;COUNT=4\r\n"
        "SUMMARY:MasterDay\r\n"
        "END:VEVENT\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:ad\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART;VALUE=DATE:20260104\r\n"
        "RECURRENCE-ID;VALUE=DATE;RANGE=THISANDFUTURE:20260103\r\n"
        "X-OVERRIDE-ONLY:yes\r\n"
        "SUMMARY:ShiftedAllDay\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    ny = ZoneInfo("America/New_York")
    out_ad_lim = apply_calendar_data_spec(
        allday_ics,
        CalendarDataSpec(
            limit_recurrence_set=TimeRange(
                start="20260105T060000Z", end="20260105T070000Z"
            )
        ),
        default_tz=ny,
    )
    assert "SUMMARY:ShiftedAllDay" in out_ad_lim
    out_ad_exp = apply_calendar_data_spec(
        allday_ics,
        CalendarDataSpec(
            expand=TimeRange(start="20260105T060000Z", end="20260105T070000Z")
        ),
        default_tz=ny,
    )
    assert "SUMMARY:ShiftedAllDay" in out_ad_exp
    assert "X-OVERRIDE-ONLY:yes" in out_ad_exp


def test_expand_undated_vtodo_override_boundary_dates_and_malformed_sibling() -> None:
    ics_todo = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "BEGIN:VTODO\r\n"
        "UID:td-rec\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260101T100000Z\r\n"
        "DUE:20260101T110000Z\r\n"
        "RRULE:FREQ=DAILY;COUNT=5\r\n"
        "SUMMARY:TodoMaster\r\n"
        "END:VTODO\r\n"
        "BEGIN:VTODO\r\n"
        "UID:td-rec\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DUE:20260104T150000Z\r\n"
        "RECURRENCE-ID:20260102T100000Z\r\n"
        "SUMMARY:TodoNoStartOverride\r\n"
        "END:VTODO\r\n"
        "END:VCALENDAR\r\n"
    )
    out_jan2 = apply_calendar_data_spec(
        ics_todo,
        CalendarDataSpec(
            expand=TimeRange(start="20260102T000000Z", end="20260103T000000Z")
        ),
    )
    assert "SUMMARY:TodoMaster" not in out_jan2
    out_jan4 = apply_calendar_data_spec(
        ics_todo,
        CalendarDataSpec(
            expand=TimeRange(start="20260104T000000Z", end="20260105T000000Z")
        ),
    )
    assert "SUMMARY:TodoNoStartOverride" in out_jan4
    assert out_jan4.count("BEGIN:VTODO") == 2

    max_date = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:mx\r\n"
        "DTSTAMP:20260101T000000Z\r\nDTSTART;VALUE=DATE:99991231\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    out_mx = apply_calendar_data_spec(
        max_date,
        CalendarDataSpec(
            expand=TimeRange(start="99991230T000000Z", end="99991231T235959Z")
        ),
    )
    assert "BEGIN:VEVENT" in out_mx

    min_date = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:mn\r\n"
        "DTSTAMP:20260101T000000Z\r\nDTSTART;VALUE=DATE:00010101\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    out_mn = apply_calendar_data_spec(
        min_date,
        CalendarDataSpec(
            expand=TimeRange(start="00010101T000000Z", end="00020101T000000Z")
        ),
        default_tz=ZoneInfo("Asia/Tokyo"),
    )
    assert "BEGIN:VEVENT" in out_mn

    bad_sibling = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        "BEGIN:VEVENT\r\nUID:ok\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260102T100000Z\r\nEND:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:bad\r\nDTSTART:NOTADATE\r\nEND:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    out_bad = apply_calendar_data_spec(
        bad_sibling,
        CalendarDataSpec(
            expand=TimeRange(start="20260101T000000Z", end="20260103T000000Z")
        ),
    )
    assert "UID:ok" in out_bad

    exdate_solo = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        "BEGIN:VEVENT\r\nUID:ex1\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260102T100000Z\r\nEXDATE:20260102T100000Z\r\nEND:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    assert "BEGIN:VEVENT" not in apply_calendar_data_spec(
        exdate_solo,
        CalendarDataSpec(
            expand=TimeRange(start="20260101T000000Z", end="20260103T000000Z")
        ),
    )


def test_limit_recurrence_set_dst_allday_rdate_period_and_overflow_guards() -> None:
    ny = ZoneInfo("America/New_York")
    tokyo = ZoneInfo("Asia/Tokyo")

    dst_allday = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        "BEGIN:VEVENT\r\nUID:dst-ad\r\nDTSTAMP:20260301T000000Z\r\n"
        "DTSTART;VALUE=DATE:20260307\r\nRRULE:FREQ=DAILY;COUNT=4\r\n"
        "SUMMARY:MasterDay\r\nEND:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:dst-ad\r\nDTSTAMP:20260301T000000Z\r\n"
        "DTSTART;VALUE=DATE:20260309\r\n"
        "RECURRENCE-ID;VALUE=DATE;RANGE=THISANDFUTURE:20260308\r\n"
        "SUMMARY:ShiftedAcrossDST\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    out_dst = apply_calendar_data_spec(
        dst_allday,
        CalendarDataSpec(
            limit_recurrence_set=TimeRange(
                start="20260311T100000Z", end="20260311T110000Z"
            )
        ),
        default_tz=ny,
    )
    assert "SUMMARY:ShiftedAcrossDST" in out_dst

    fallback_allday = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        "BEGIN:VEVENT\r\nUID:fb-ad\r\nDTSTAMP:20261001T000000Z\r\n"
        "DTSTART;VALUE=DATE:20261101\r\nRRULE:FREQ=WEEKLY;COUNT=2\r\n"
        "SUMMARY:MasterFall\r\nEND:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:fb-ad\r\nDTSTAMP:20261001T000000Z\r\n"
        "DTSTART;VALUE=DATE:20261102\r\n"
        "RECURRENCE-ID;VALUE=DATE;RANGE=THISANDFUTURE:20261101\r\n"
        "SUMMARY:ShiftedFallBack\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    out_fb = apply_calendar_data_spec(
        fallback_allday,
        CalendarDataSpec(
            limit_recurrence_set=TimeRange(
                start="20261109T050100Z", end="20261109T053000Z"
            )
        ),
        default_tz=ny,
    )
    assert "SUMMARY:ShiftedFallBack" in out_fb

    rdate_short = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        "BEGIN:VEVENT\r\nUID:rp\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260101T100000Z\r\nDURATION:PT2H\r\n"
        "RDATE;VALUE=PERIOD:20260103T100000Z/PT10M,20260105T100000Z/PT10M\r\n"
        "SUMMARY:MasterP\r\nEND:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:rp\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260103T100000Z\r\nDURATION:PT1H\r\n"
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20260103T100000Z\r\n"
        "SUMMARY:TF\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    out_rp = apply_calendar_data_spec(
        rdate_short,
        CalendarDataSpec(
            limit_recurrence_set=TimeRange(
                start="20260105T103000Z", end="20260105T104500Z"
            )
        ),
    )
    assert "SUMMARY:TF" in out_rp

    boundary_override = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        "BEGIN:VEVENT\r\nUID:b1\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART;VALUE=DATE:00010101\r\nRRULE:FREQ=DAILY;COUNT=2\r\nEND:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:b1\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART;VALUE=DATE:00010102\r\nRECURRENCE-ID;VALUE=DATE:00010101\r\n"
        "SUMMARY:BoundaryOv\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    # Neither limit-recurrence-set nor expand may crash on 0001-01-01 in Asia/Tokyo.
    apply_calendar_data_spec(
        boundary_override,
        CalendarDataSpec(
            limit_recurrence_set=TimeRange(
                start="00010101T000000Z", end="00010103T000000Z"
            )
        ),
        default_tz=tokyo,
    )
    apply_calendar_data_spec(
        boundary_override,
        CalendarDataSpec(
            expand=TimeRange(start="00010101T000000Z", end="00010103T000000Z")
        ),
        default_tz=tokyo,
    )

    extreme_shift = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        "BEGIN:VEVENT\r\nUID:es\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260101T100000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=DAILY;COUNT=2\r\nEND:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:es\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:99990101T100000Z\r\nDURATION:PT1H\r\n"
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20260101T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    apply_calendar_data_spec(
        extreme_shift,
        CalendarDataSpec(
            limit_recurrence_set=TimeRange(
                start="00010101T000000Z", end="00010102T000000Z"
            )
        ),
    )

    huge_todo = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        "BEGIN:VTODO\r\nUID:ht\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260101T100000Z\r\nDURATION:P3650000D\r\n"
        "SUMMARY:HugeTodo\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
    )
    out_huge = apply_calendar_data_spec(
        huge_todo,
        CalendarDataSpec(
            expand=TimeRange(start="20260102T000000Z", end="20260103T000000Z")
        ),
    )
    assert "SUMMARY:HugeTodo" in out_huge
    huge_todo_ov = huge_todo.replace(
        "END:VTODO\r\n",
        "END:VTODO\r\nBEGIN:VTODO\r\nUID:ht\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260102T100000Z\r\nDURATION:P3650000D\r\n"
        "RECURRENCE-ID:20260101T100000Z\r\nSUMMARY:HugeOv\r\nEND:VTODO\r\n",
    )
    assert "SUMMARY:HugeOv" in apply_calendar_data_spec(
        huge_todo_ov,
        CalendarDataSpec(
            limit_recurrence_set=TimeRange(
                start="20260103T000000Z", end="20260104T000000Z"
            )
        ),
    )


@pytest.mark.parametrize(
    ("start", "end", "expect_override"),
    [
        # Shifted second occurrence: 2026-01-17 02:00-02:30 EST -> 07:00-07:30Z.
        ("20260117T063000Z", "20260117T080000Z", True),
        # UTC interpretation (02:00-02:30Z) must not match when default_tz is EST.
        ("20260117T013000Z", "20260117T030000Z", False),
    ],
)
def test_limit_recurrence_set_floating_this_and_future(
    start: str, end: str, expect_override: bool
) -> None:
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        "BEGIN:VEVENT\r\nUID:tf-fl\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260110T000000\r\nDURATION:PT1H\r\n"
        "RRULE:FREQ=WEEKLY;INTERVAL=1;COUNT=2\r\n"
        "SUMMARY:Master\r\nEND:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:tf-fl\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260110T020000\r\nDURATION:PT30M\r\n"
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20260110T000000\r\n"
        "SUMMARY:Future\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    out = apply_calendar_data_spec(
        ics,
        CalendarDataSpec(limit_recurrence_set=TimeRange(start=start, end=end)),
        default_tz=ZoneInfo("America/New_York"),
    )
    assert "SUMMARY:Master" in out
    assert ("SUMMARY:Future" in out) is expect_override


@pytest.mark.parametrize(
    ("comp", "dtstart_line", "duration", "win_start", "win_end", "expected"),
    [
        (
            "VEVENT",
            "DTSTART;VALUE=DATE:20260308",
            "P1D",
            "20260309T043000Z",
            "20260309T053000Z",
            False,
        ),
        (
            "VEVENT",
            "DTSTART;VALUE=DATE:20260308",
            "PT24H",
            "20260309T043000Z",
            "20260309T053000Z",
            True,
        ),
        (
            "VEVENT",
            "DTSTART;VALUE=DATE:20260308",
            "P1W",
            "20260315T043000Z",
            "20260315T053000Z",
            False,
        ),
        (
            "VEVENT",
            "DTSTART;TZID=America/New_York:20260308T000000",
            "P1D",
            "20260309T043000Z",
            "20260309T053000Z",
            False,
        ),
        (
            "VEVENT",
            "DTSTART;TZID=America/New_York:20260308T000000",
            "PT24H",
            "20260309T043000Z",
            "20260309T053000Z",
            True,
        ),
        (
            "VEVENT",
            "DTSTART:20261101T000000",
            "P1D",
            "20261102T043000Z",
            "20261102T053000Z",
            True,
        ),
        (
            "VEVENT",
            "DTSTART:20261101T000000",
            "PT24H",
            "20261102T043000Z",
            "20261102T053000Z",
            False,
        ),
        (
            "VTODO",
            "DTSTART;VALUE=DATE:20260308",
            "P1D",
            "20260309T043000Z",
            "20260309T053000Z",
            False,
        ),
        (
            "VTODO",
            "DTSTART;VALUE=DATE:20260308",
            "P1D",
            "20260309T040000Z",
            "20260309T050000Z",
            True,
        ),
        (
            "VTODO",
            "DTSTART;VALUE=DATE:20260308",
            "PT24H",
            "20260309T043000Z",
            "20260309T053000Z",
            True,
        ),
        (
            "VTODO",
            "DTSTART:20261101T000000",
            "P1D",
            "20261102T043000Z",
            "20261102T053000Z",
            True,
        ),
    ],
)
def test_expand_nominal_vs_exact_duration_across_dst(
    comp: str,
    dtstart_line: str,
    duration: str,
    win_start: str,
    win_end: str,
    expected: bool,
) -> None:
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        f"BEGIN:{comp}\r\nUID:dst-1\r\nDTSTAMP:20260101T000000Z\r\n"
        f"{dtstart_line}\r\nDURATION:{duration}\r\nSUMMARY:Match\r\nEND:{comp}\r\n"
        "END:VCALENDAR\r\n"
    )
    out = apply_calendar_data_spec(
        ics,
        CalendarDataSpec(expand=TimeRange(start=win_start, end=win_end)),
        default_tz=ZoneInfo("America/New_York"),
    )
    assert ("SUMMARY:Match" in out) is expected


def test_expand_recurring_nominal_p1d_fallback_uses_padded_window() -> None:
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        "BEGIN:VEVENT\r\nUID:rec-fb\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART;VALUE=DATE:20261101\r\nDURATION:P1D\r\n"
        "RRULE:FREQ=DAILY;COUNT=2\r\nSUMMARY:FallBackDay\r\nEND:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    out = apply_calendar_data_spec(
        ics,
        CalendarDataSpec(
            expand=TimeRange(start="20261102T043000Z", end="20261102T044500Z")
        ),
        default_tz=ZoneInfo("America/New_York"),
    )
    assert "DTSTART;VALUE=DATE:20261101" in out
    assert "RECURRENCE-ID;VALUE=DATE:20261101" in out
    assert "SUMMARY:FallBackDay" in out


def test_expand_recurring_mixed_master_and_override_raw_duration() -> None:
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        "BEGIN:VEVENT\r\nUID:mix-1\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART;TZID=America/New_York:20260307T000000\r\nDURATION:P1D\r\n"
        "RRULE:FREQ=DAILY;COUNT=2\r\nSUMMARY:Master\r\nEND:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:mix-1\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART;TZID=America/New_York:20260308T000000\r\nDURATION:PT24H\r\n"
        "RECURRENCE-ID;TZID=America/New_York:20260308T000000\r\nSUMMARY:Exact24h\r\nEND:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    out = apply_calendar_data_spec(
        ics,
        CalendarDataSpec(
            expand=TimeRange(start="20260309T043000Z", end="20260309T044500Z")
        ),
        default_tz=ZoneInfo("America/New_York"),
    )
    assert "SUMMARY:Exact24h" in out
    assert "SUMMARY:Master" not in out


@pytest.mark.parametrize(
    ("comp", "master_start", "master_end", "ov_rid", "win_start", "win_end", "keep"),
    [
        (
            "VEVENT",
            "DTSTART;VALUE=DATE:20260307",
            "DURATION:P1D",
            "RECURRENCE-ID;VALUE=DATE:20260308",
            "20260309T043000Z",
            "20260309T053000Z",
            False,
        ),
        (
            "VEVENT",
            "DTSTART;VALUE=DATE:20260307",
            "DTEND;VALUE=DATE:20260308",
            "RECURRENCE-ID;VALUE=DATE:20260308",
            "20260309T043000Z",
            "20260309T053000Z",
            False,
        ),
        (
            "VEVENT",
            "DTSTART;VALUE=DATE:20261031",
            "DTEND;VALUE=DATE:20261101",
            "RECURRENCE-ID;VALUE=DATE:20261101",
            "20261102T043000Z",
            "20261102T053000Z",
            True,
        ),
        (
            "VEVENT",
            "DTSTART;VALUE=DATE:20260307",
            "DTEND;VALUE=DATE:20260307",
            "RECURRENCE-ID;VALUE=DATE:20260308",
            "20260308T050000Z",
            "20260308T060000Z",
            False,
        ),
        (
            "VTODO",
            "DTSTART;VALUE=DATE:20260307",
            "DUE;VALUE=DATE:20260308",
            "RECURRENCE-ID;VALUE=DATE:20260308",
            "20260309T043000Z",
            "20260309T053000Z",
            False,
        ),
        (
            "VTODO",
            "DTSTART;VALUE=DATE:20260307",
            "DURATION:P1D",
            "RECURRENCE-ID;VALUE=DATE:20260308",
            "20260309T043000Z",
            "20260309T053000Z",
            False,
        ),
    ],
)
def test_limit_recurrence_set_dst_nominal_duration_and_date_pairs(
    comp: str,
    master_start: str,
    master_end: str,
    ov_rid: str,
    win_start: str,
    win_end: str,
    keep: bool,
) -> None:
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        f"BEGIN:{comp}\r\nUID:lim-dst\r\nDTSTAMP:20260101T000000Z\r\n"
        f"{master_start}\r\n{master_end}\r\nRRULE:FREQ=DAILY;COUNT=3\r\n"
        f"SUMMARY:Master\r\nEND:{comp}\r\n"
        f"BEGIN:{comp}\r\nUID:lim-dst\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART;VALUE=DATE:20261201\r\nDURATION:P1D\r\n"
        f"{ov_rid}\r\nSUMMARY:MovedOut\r\nEND:{comp}\r\n"
        "END:VCALENDAR\r\n"
    )
    out = apply_calendar_data_spec(
        ics,
        CalendarDataSpec(limit_recurrence_set=TimeRange(start=win_start, end=win_end)),
        default_tz=ZoneInfo("America/New_York"),
    )
    assert "SUMMARY:Master" in out
    assert ("SUMMARY:MovedOut" in out) is keep


def test_limit_recurrence_set_this_and_future_master_p1d_to_override_pt24h_spring_forward() -> (
    None
):
    """RANGE=THISANDFUTURE switching from P1D master to PT24H override is kept across spring-forward."""
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        "BEGIN:VEVENT\r\nUID:taf-p1d-pt24h\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART;TZID=America/New_York:20260306T000000\r\nDURATION:P1D\r\n"
        "RRULE:FREQ=DAILY;COUNT=3\r\nSUMMARY:Master\r\nEND:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:taf-p1d-pt24h\r\nDTSTAMP:20260101T000000Z\r\n"
        "RECURRENCE-ID;TZID=America/New_York;RANGE=THISANDFUTURE:20260307T000000\r\n"
        "DTSTART;TZID=America/New_York:20260307T000000\r\nDURATION:PT24H\r\n"
        "SUMMARY:Exact24h\r\nEND:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    out = apply_calendar_data_spec(
        ics,
        CalendarDataSpec(
            limit_recurrence_set=TimeRange(
                start="20260309T043000Z", end="20260309T044500Z"
            )
        ),
        default_tz=ZoneInfo("America/New_York"),
    )
    assert "SUMMARY:Exact24h" in out


@pytest.mark.parametrize(
    (
        "comp",
        "master_start",
        "ov_start",
        "ov_rid",
        "count",
        "win_start",
        "win_end",
        "default_tz",
        "expect_override",
    ),
    [
        (
            "VEVENT",
            "DTSTART;TZID=America/New_York:20261031T000000",
            "DTSTART;TZID=America/New_York:20261031T000000",
            "RECURRENCE-ID;TZID=America/New_York;RANGE=THISANDFUTURE:20261031T000000",
            3,
            "20261102T043000Z",
            "20261102T044500Z",
            UTC,
            True,
        ),
        (
            "VEVENT",
            "DTSTART:20261031T000000",
            "DTSTART:20261031T000000",
            "RECURRENCE-ID;RANGE=THISANDFUTURE:20261031T000000",
            3,
            "20261102T043000Z",
            "20261102T044500Z",
            ZoneInfo("America/New_York"),
            True,
        ),
        (
            "VEVENT",
            "DTSTART;TZID=America/New_York:20260307T000000",
            "DTSTART;TZID=America/New_York:20260307T000000",
            "RECURRENCE-ID;TZID=America/New_York;RANGE=THISANDFUTURE:20260307T000000",
            2,
            "20260309T043000Z",
            "20260309T044500Z",
            UTC,
            False,
        ),
        (
            "VEVENT",
            "DTSTART;TZID=America/New_York:20261030T000000",
            "DTSTART;TZID=America/New_York:20261101T000000",
            "RECURRENCE-ID;TZID=America/New_York;RANGE=THISANDFUTURE:20261031T000000",
            4,
            "20261102T043000Z",
            "20261102T044500Z",
            UTC,
            True,
        ),
        (
            "VTODO",
            "DTSTART;TZID=America/New_York:20261031T000000",
            "DTSTART;TZID=America/New_York:20261031T000000",
            "RECURRENCE-ID;TZID=America/New_York;RANGE=THISANDFUTURE:20261031T000000",
            3,
            "20261102T043000Z",
            "20261102T044500Z",
            UTC,
            True,
        ),
    ],
)
def test_limit_recurrence_set_this_and_future_p1d_dst(
    comp: str,
    master_start: str,
    ov_start: str,
    ov_rid: str,
    count: int,
    win_start: str,
    win_end: str,
    default_tz: tzinfo,
    expect_override: bool,
) -> None:
    # Master uses PT1H so overlap must come from the shifted TF override's nominal P1D.
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        f"BEGIN:{comp}\r\nUID:tf-p1d\r\nDTSTAMP:20260101T000000Z\r\n"
        f"{master_start}\r\nDURATION:PT1H\r\n"
        f"RRULE:FREQ=DAILY;COUNT={count}\r\nSUMMARY:Master\r\nEND:{comp}\r\n"
        f"BEGIN:{comp}\r\nUID:tf-p1d\r\nDTSTAMP:20260101T000000Z\r\n"
        f"{ov_start}\r\nDURATION:P1D\r\n"
        f"{ov_rid}\r\nSUMMARY:FutureP1D\r\nEND:{comp}\r\n"
        "END:VCALENDAR\r\n"
    )
    out = apply_calendar_data_spec(
        ics,
        CalendarDataSpec(limit_recurrence_set=TimeRange(start=win_start, end=win_end)),
        default_tz=default_tz,
    )
    assert "SUMMARY:Master" in out
    assert ("SUMMARY:FutureP1D" in out) is expect_override


def test_limit_recurrence_set_enforces_max_expansion_range() -> None:
    """validate_calendar_data_spec rejects oversized <C:limit-recurrence-set> spans."""
    wide_spec = CalendarDataSpec(
        limit_recurrence_set=TimeRange(start="20000101T000000Z", end="20500101T000000Z")
    )
    with pytest.raises(ExpansionLimitError, match="exceeds maximum allowed duration"):
        validate_calendar_data_spec(wide_spec)


def test_limit_recurrence_set_preserves_raw_params_with_vtimezone_and_x_wr_timezone() -> (
    None
):
    """limit-recurrence-set with VTIMEZONE and X-WR-TIMEZONE preserves unmutated raw params."""
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "X-WR-TIMEZONE:America/New_York\r\n"
        "BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n"
        "BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\n"
        "TZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\n"
        "END:VTIMEZONE\r\n"
        "BEGIN:VEVENT\r\nUID:no-mut\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260715T100000\r\nDURATION:PT1H\r\n"
        "RRULE:FREQ=DAILY;COUNT=2\r\nSUMMARY:Float\r\nEND:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    out = apply_calendar_data_spec(
        ics,
        CalendarDataSpec(
            limit_recurrence_set=TimeRange(
                start="20260715T000000Z", end="20260717T000000Z"
            )
        ),
    )
    assert "DTSTART:20260715T100000" in out
    assert "DTSTART;TZID=" not in out
    assert "BEGIN:VTIMEZONE" in out


def test_expand_rejects_nonuniform_count_exceeding_seek_cap() -> None:
    """Non-uniform COUNT rule exceeding ical's seek scan cap maps RecurrenceError to ExpansionLimitError."""
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:dos-seek\r\nDTSTAMP:20200101T000000Z\r\n"
        "DTSTART:20200101T000000Z\r\nDURATION:PT1S\r\n"
        "RRULE:FREQ=SECONDLY;BYSECOND=0,30;COUNT=200000\r\n"
        "SUMMARY:Master\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    with pytest.raises(ExpansionLimitError, match="seek scan steps"):
        apply_calendar_data_spec(
            ics,
            CalendarDataSpec(
                expand=TimeRange(start="20260101T000000Z", end="20260101T000010Z")
            ),
        )


def test_limit_recurrence_set_rejects_backward_shifted_thisandfuture_dos() -> None:
    """Backward-shifted THISANDFUTURE override on FREQ=SECONDLY triggers backshift DoS guard."""
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:dos-taf\r\nDTSTAMP:20250101T000000Z\r\n"
        "DTSTART:20250101T000000Z\r\nDURATION:PT1S\r\n"
        "RRULE:FREQ=SECONDLY\r\nSUMMARY:Master\r\nEND:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:dos-taf\r\nDTSTAMP:20250101T000000Z\r\n"
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20250101T000020Z\r\n"
        "DTSTART:20241230T000020Z\r\nDURATION:PT1S\r\n"
        "SUMMARY:Shifted Back\r\nEND:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    with pytest.raises(ExpansionLimitError, match="Backward-shifted THISANDFUTURE"):
        apply_calendar_data_spec(
            ics,
            CalendarDataSpec(
                limit_recurrence_set=TimeRange(
                    start="20250101T000000Z", end="20250101T000010Z"
                )
            ),
        )
