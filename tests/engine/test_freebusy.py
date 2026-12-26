"""Unit tests for free-busy rollup calculation (RFC 4791 §7.10)."""

from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest
from ical.calendar_stream import IcsCalendarStream
from ical.types.period import FreeBusyType

from icaldav.engine.filter import ExpansionLimitError, TimeRange, parse_time_range
from icaldav.engine.freebusy import (
    build_free_busy_calendar,
    build_free_busy_calendar_rollup,
)

_WINDOW = TimeRange(start="20260104T140000Z", end="20260105T220000Z")
_NOW = datetime(2026, 1, 4, 12, 0, 0, tzinfo=UTC)


def _vevent_ics(
    uid: str,
    dtstart: str,
    dtend: str | None = None,
    *,
    extra: str = "",
) -> str:
    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//Test//EN",
        "BEGIN:VEVENT",
        f"UID:{uid}",
        "DTSTAMP:20260101T000000Z",
        f"DTSTART{dtstart}",
    ]
    if dtend is not None:
        lines.append(f"DTEND{dtend}")
    if extra:
        lines.append(extra)
    lines.extend(["END:VEVENT", "END:VCALENDAR"])
    return "\r\n".join(lines) + "\r\n"


@pytest.mark.parametrize(
    ("tr", "match"),
    [
        (TimeRange(start=None, end="20260105T220000Z"), "both 'start' and 'end'"),
        (TimeRange(start="20260104T140000Z", end=None), "both 'start' and 'end'"),
        (TimeRange(start="20260104T140000", end="20260105T220000Z"), "UTC DATE-TIME"),
        (TimeRange(start="20260105T220000Z", end="20260104T140000Z"), "greater than"),
        (TimeRange(start="20260104T140000Z", end="20260104T140000Z"), "greater than"),
    ],
)
def test_parse_free_busy_time_range_rejects_invalid(tr: TimeRange, match: str) -> None:
    """Invalid, unbounded, or non-positive time ranges raise ValueError."""
    with pytest.raises(ValueError, match=match):
        parse_time_range(tr, require_both=True)


def test_empty_input_produces_vfreebusy_without_freebusy_props() -> None:
    """Empty resource list yields a single VFREEBUSY with DTSTART/DTEND and no FREEBUSY."""
    ics_out = build_free_busy_calendar((), _WINDOW, now=_NOW)
    cal = IcsCalendarStream.calendar_from_ics(ics_out)
    assert len(cal.freebusy) == 1
    fb = cal.freebusy[0]
    assert fb.dtstamp == _NOW
    assert fb.dtstart == datetime(2026, 1, 4, 14, 0, tzinfo=UTC)
    assert fb.dtend == datetime(2026, 1, 5, 22, 0, tzinfo=UTC)
    assert fb.freebusy == []


@pytest.mark.parametrize(
    ("transp", "status", "expected_fbtype"),
    [
        (None, None, FreeBusyType.BUSY),
        ("OPAQUE", None, FreeBusyType.BUSY),
        ("OPAQUE", "CONFIRMED", FreeBusyType.BUSY),
        ("OPAQUE", "TENTATIVE", FreeBusyType.BUSY_TENTATIVE),
        ("OPAQUE", "CANCELLED", None),
        ("TRANSPARENT", None, None),
        ("TRANSPARENT", "CONFIRMED", None),
        ("TRANSPARENT", "TENTATIVE", None),
        ("TRANSPARENT", "CANCELLED", None),
    ],
)
def test_vevent_transp_and_status_mapping(
    transp: str | None,
    status: str | None,
    expected_fbtype: FreeBusyType | None,
) -> None:
    """RFC 4791 §7.10 TRANSP/STATUS table maps VEVENTs to expected FBTYPE or FREE."""
    extras = []
    if transp is not None:
        extras.append(f"TRANSP:{transp}")
    if status is not None:
        extras.append(f"STATUS:{status}")
    ics = _vevent_ics(
        "ev-matrix",
        ":20260104T150000Z",
        ":20260104T160000Z",
        extra="\r\n".join(extras),
    )
    cal = IcsCalendarStream.calendar_from_ics(
        build_free_busy_calendar([ics], _WINDOW, now=_NOW)
    )
    periods = cal.freebusy[0].freebusy
    if expected_fbtype is None:
        assert periods == []
    else:
        assert len(periods) == 1
        assert periods[0].free_busy_type == expected_fbtype
        assert periods[0].start == datetime(2026, 1, 4, 15, 0, tzinfo=UTC)
        assert periods[0].end == datetime(2026, 1, 4, 16, 0, tzinfo=UTC)


def test_coalesces_overlapping_and_adjacent_same_fbtype_keeps_distinct_types() -> None:
    """Overlapping/consecutive periods of same FBTYPE merge; different FBTYPEs stay separate."""
    items = [
        _vevent_ics("ev-1", ":20260104T150000Z", ":20260104T160000Z"),
        _vevent_ics("ev-2", ":20260104T153000Z", ":20260104T170000Z"),
        _vevent_ics("ev-3", ":20260104T170000Z", ":20260104T180000Z"),
        _vevent_ics(
            "ev-tent",
            ":20260104T160000Z",
            ":20260104T170000Z",
            extra="STATUS:TENTATIVE",
        ),
    ]
    cal = IcsCalendarStream.calendar_from_ics(
        build_free_busy_calendar(items, _WINDOW, now=_NOW)
    )
    periods = cal.freebusy[0].freebusy
    assert len(periods) == 2
    assert periods[0].free_busy_type == FreeBusyType.BUSY
    assert periods[0].start == datetime(2026, 1, 4, 15, 0, tzinfo=UTC)
    assert periods[0].end == datetime(2026, 1, 4, 18, 0, tzinfo=UTC)
    assert periods[1].free_busy_type == FreeBusyType.BUSY_TENTATIVE
    assert periods[1].start == datetime(2026, 1, 4, 16, 0, tzinfo=UTC)
    assert periods[1].end == datetime(2026, 1, 4, 17, 0, tzinfo=UTC)


def test_clamps_partially_overlapping_events_to_query_window() -> None:
    """Events extending outside [start, end) are clamped to the query window."""
    ics = _vevent_ics("ev-wide", ":20260104T100000Z", ":20260106T000000Z")
    cal = IcsCalendarStream.calendar_from_ics(
        build_free_busy_calendar([ics], _WINDOW, now=_NOW)
    )
    periods = cal.freebusy[0].freebusy
    assert len(periods) == 1
    assert periods[0].start == datetime(2026, 1, 4, 14, 0, tzinfo=UTC)
    assert periods[0].end == datetime(2026, 1, 5, 22, 0, tzinfo=UTC)


def test_recurring_event_with_cancelled_override() -> None:
    """Recurring VEVENT expands over window and respects STATUS:CANCELLED RECURRENCE-ID."""
    ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:rec-1\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T150000Z\r\n"
        "DTEND:20260104T160000Z\r\n"
        "RRULE:FREQ=DAILY;COUNT=2\r\n"
        "END:VEVENT\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:rec-1\r\n"
        "RECURRENCE-ID:20260105T150000Z\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260105T150000Z\r\n"
        "DTEND:20260105T160000Z\r\n"
        "STATUS:CANCELLED\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    cal = IcsCalendarStream.calendar_from_ics(
        build_free_busy_calendar([ics], _WINDOW, now=_NOW)
    )
    periods = cal.freebusy[0].freebusy
    assert len(periods) == 1
    assert periods[0].start == datetime(2026, 1, 4, 15, 0, tzinfo=UTC)
    assert periods[0].end == datetime(2026, 1, 4, 16, 0, tzinfo=UTC)


def test_floating_event_uses_default_tz() -> None:
    """Floating DATE-TIME VEVENT resolves against default_tz (RFC 4791 §5.2.2)."""
    ics = _vevent_ics("ev-float", ":20260104T100000", ":20260104T110000")
    est = ZoneInfo("America/New_York")
    cal = IcsCalendarStream.calendar_from_ics(
        build_free_busy_calendar([ics], _WINDOW, default_tz=est, now=_NOW)
    )
    periods = cal.freebusy[0].freebusy
    assert len(periods) == 1
    assert periods[0].start == datetime(2026, 1, 4, 15, 0, tzinfo=UTC)
    assert periods[0].end == datetime(2026, 1, 4, 16, 0, tzinfo=UTC)


def test_vfreebusy_component_included_and_free_periods_excluded() -> None:
    """Existing VFREEBUSY components contribute BUSY/BUSY-UNAVAILABLE; FREE is omitted."""
    ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//Test//EN\r\n"
        "BEGIN:VFREEBUSY\r\n"
        "UID:fb-in\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "FREEBUSY;FBTYPE=BUSY-UNAVAILABLE:20260104T150000Z/PT1H\r\n"
        "FREEBUSY;FBTYPE=FREE:20260104T170000Z/PT1H\r\n"
        "FREEBUSY:20260104T190000Z/20260104T200000Z\r\n"
        "END:VFREEBUSY\r\n"
        "END:VCALENDAR\r\n"
    )
    cal = IcsCalendarStream.calendar_from_ics(
        build_free_busy_calendar([ics], _WINDOW, now=_NOW)
    )
    periods = cal.freebusy[0].freebusy
    assert len(periods) == 2
    assert periods[0].free_busy_type == FreeBusyType.BUSY_UNAVAILABLE
    assert periods[0].start == datetime(2026, 1, 4, 15, 0, tzinfo=UTC)
    assert periods[0].end == datetime(2026, 1, 4, 16, 0, tzinfo=UTC)
    assert periods[1].free_busy_type == FreeBusyType.BUSY
    assert periods[1].start == datetime(2026, 1, 4, 19, 0, tzinfo=UTC)
    assert periods[1].end == datetime(2026, 1, 4, 20, 0, tzinfo=UTC)


def test_vevent_duration_all_day_and_zero_duration() -> None:
    """DURATION, VALUE=DATE (with default_tz), and zero-duration VEVENTs behave per RFC 4791 §7.10."""
    items = [
        _vevent_ics("ev-dur", ":20260104T150000Z", extra="DURATION:PT45M"),
        _vevent_ics("ev-zero", ":20260104T180000Z"),
        _vevent_ics("ev-allday", ";VALUE=DATE:20260105"),
    ]
    est = ZoneInfo("America/New_York")
    cal = IcsCalendarStream.calendar_from_ics(
        build_free_busy_calendar(items, _WINDOW, default_tz=est, now=_NOW)
    )
    periods = cal.freebusy[0].freebusy
    assert len(periods) == 2
    assert periods[0].start == datetime(2026, 1, 4, 15, 0, tzinfo=UTC)
    assert periods[0].end == datetime(2026, 1, 4, 15, 45, tzinfo=UTC)
    # 2026-01-05 00:00 EST = 2026-01-05 05:00 UTC, clamped to window end 22:00 UTC
    assert periods[1].start == datetime(2026, 1, 5, 5, 0, tzinfo=UTC)
    assert periods[1].end == datetime(2026, 1, 5, 22, 0, tzinfo=UTC)


def test_ignores_vtodo_vjournal_and_malformed_ics() -> None:
    """VTODO, VJOURNAL, and malformed payloads are ignored without error."""
    vtodo = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTODO\r\nUID:t-1\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T150000Z\r\nDUE:20260104T160000Z\r\n"
        "END:VTODO\r\nEND:VCALENDAR\r\n"
    )
    vjournal = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VJOURNAL\r\nUID:j-1\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T150000Z\r\n"
        "END:VJOURNAL\r\nEND:VCALENDAR\r\n"
    )
    cal = IcsCalendarStream.calendar_from_ics(
        build_free_busy_calendar([vtodo, vjournal, "NOT VALID ICS"], _WINDOW, now=_NOW)
    )
    assert cal.freebusy[0].freebusy == []


def test_coalesces_vfreebusy_and_vevent_periods_together() -> None:
    """VFREEBUSY and VEVENT BUSY intervals clamp and coalesce together."""
    ev = _vevent_ics("ev-1", ":20260104T150000Z", ":20260104T160000Z")
    fb = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VFREEBUSY\r\nUID:fb-merge\r\nDTSTAMP:20260101T000000Z\r\n"
        "FREEBUSY:20260104T130000Z/20260104T153000Z\r\n"
        "END:VFREEBUSY\r\nEND:VCALENDAR\r\n"
    )
    cal = IcsCalendarStream.calendar_from_ics(
        build_free_busy_calendar([ev, fb], _WINDOW, now=_NOW)
    )
    periods = cal.freebusy[0].freebusy
    assert len(periods) == 1
    assert periods[0].start == datetime(2026, 1, 4, 14, 0, tzinfo=UTC)
    assert periods[0].end == datetime(2026, 1, 4, 16, 0, tzinfo=UTC)


def test_build_free_busy_enforces_max_span() -> None:
    """build_free_busy_calendar allows exact max_span and raises ExpansionLimitError beyond it."""
    build_free_busy_calendar(
        (),
        TimeRange(start="20260101T000000Z", end="20260102T000000Z"),
        max_span=timedelta(days=1),
        now=_NOW,
    )
    with pytest.raises(ExpansionLimitError, match="maximum allowed duration"):
        build_free_busy_calendar(
            (),
            TimeRange(start="20260101T000000Z", end="20260102T000001Z"),
            max_span=timedelta(days=1),
            now=_NOW,
        )


@pytest.mark.parametrize(
    "extra",
    ["", "TRANSP:TRANSPARENT", "STATUS:CANCELLED"],
    ids=["opaque", "transparent", "cancelled"],
)
def test_build_free_busy_enforces_max_instances_for_all_transp_and_status(
    extra: str,
) -> None:
    """max_instances caps total expanded occurrences across resources including TRANSPARENT/CANCELLED."""
    ics = _vevent_ics(
        "rec-cap",
        ":20260104T150000Z",
        ":20260104T150001Z",
        extra="\r\n".join(filter(None, ["RRULE:FREQ=SECONDLY", extra])),
    )
    # Exact boundary (5 occurrences) succeeds
    build_free_busy_calendar(
        [ics],
        TimeRange(start="20260104T150000Z", end="20260104T150005Z"),
        max_instances=5,
        now=_NOW,
    )
    # 6 occurrences exceeds cap
    with pytest.raises(ExpansionLimitError, match="limit of 5 instances"):
        build_free_busy_calendar(
            [ics],
            TimeRange(start="20260104T150000Z", end="20260104T150006Z"),
            max_instances=5,
            now=_NOW,
        )
    # Cumulative across 2 resources (4 + 4 = 8 > 7) exceeds cap
    with pytest.raises(ExpansionLimitError, match="limit of 7 instances"):
        build_free_busy_calendar(
            [ics, ics],
            TimeRange(start="20260104T150000Z", end="20260104T150004Z"),
            max_instances=7,
            now=_NOW,
        )


def test_build_free_busy_calendar_rollup_per_group_tz_and_global_cap() -> None:
    """Rollup applies each group's default_tz, coalesces globally, and shares max_instances."""
    est = ZoneInfo("America/New_York")
    floating = _vevent_ics("grp-est", ":20260104T100000", ":20260104T110000")
    utc_ev = _vevent_ics("grp-utc", ":20260104T153000Z", ":20260104T163000Z")
    cal = IcsCalendarStream.calendar_from_ics(
        build_free_busy_calendar_rollup(
            [([floating], est), ([utc_ev], UTC)],
            _WINDOW,
            now=_NOW,
        )
    )
    periods = cal.freebusy[0].freebusy
    assert len(periods) == 1
    assert periods[0].start == datetime(2026, 1, 4, 15, 0, tzinfo=UTC)
    assert periods[0].end == datetime(2026, 1, 4, 16, 30, tzinfo=UTC)

    sec = _vevent_ics(
        "grp-cap",
        ":20260104T150000Z",
        ":20260104T150001Z",
        extra="RRULE:FREQ=SECONDLY",
    )
    with pytest.raises(ExpansionLimitError, match="limit of 7 instances"):
        build_free_busy_calendar_rollup(
            [([sec], UTC), ([sec], UTC)],
            TimeRange(start="20260104T150000Z", end="20260104T150004Z"),
            max_instances=7,
            now=_NOW,
        )


def test_pre_window_secondly_recurrence_raises_before_ical_materialization() -> None:
    """Historical FREQ=SECONDLY RRULE raises ExpansionLimitError immediately before ical seeks."""
    bomb = _vevent_ics(
        "pre-window-bomb",
        ":20000101T000000Z",
        ":20000101T000001Z",
        extra="RRULE:FREQ=SECONDLY",
    )
    with pytest.raises(ExpansionLimitError, match="pre-window expansion"):
        build_free_busy_calendar(
            [bomb],
            TimeRange(start="20260104T150000Z", end="20260104T150001Z"),
            now=_NOW,
        )


@pytest.mark.parametrize(
    ("dtstart", "rrule"),
    [
        # BYHOUR on FREQ=HOURLY is a filter, not an expander (legitimate work-hours schedule).
        (":20250101T090000Z", "RRULE:FREQ=HOURLY;BYHOUR=9,10,11,12,13,14,15,16,17"),
        # Huge INTERVAL must not overflow timedelta multiplication.
        (":20000101T000000Z", "RRULE:FREQ=DAILY;INTERVAL=1000000000"),
        # COUNT caps pre-window steps even for FREQ=SECONDLY.
        (":20000101T000000Z", "RRULE:FREQ=SECONDLY;COUNT=10"),
    ],
)
def test_pre_window_recurrence_guard_allows_safe_rules(
    dtstart: str, rrule: str
) -> None:
    """Pre-window guard allows BY* filters, huge INTERVAL, and COUNT-bounded rules."""
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        f"BEGIN:VEVENT\r\nUID:safe\r\nDTSTAMP:20260101T000000Z\r\n"
        f"DTSTART{dtstart}\r\nDURATION:PT1H\r\n{rrule}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    out = build_free_busy_calendar(
        [ics], TimeRange(start="20260104T150000Z", end="20260104T160000Z"), now=_NOW
    )
    assert "BEGIN:VFREEBUSY" in out


def test_pre_window_recurrence_guard_rejects_dense_by_expanders() -> None:
    """Dense BY* expanders inside a partial YEARLY period raise ExpansionLimitError."""
    minutes = ",".join(str(m) for m in range(40))
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        "BEGIN:VEVENT\r\nUID:dense\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20250701T000000Z\r\nDURATION:PT1M\r\n"
        "RRULE:FREQ=YEARLY;BYMONTH=1,2,3,4,5,6,7,8,9,10,11,12;"
        f"BYMONTHDAY=1,2,3,4,5,6,7,8,9,10;BYHOUR=0,1,2,3,4,5,6,7,8,9,10,11;BYMINUTE={minutes}\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    with pytest.raises(ExpansionLimitError, match="pre-window expansion"):
        build_free_busy_calendar(
            [ics], TimeRange(start="20260104T150000Z", end="20260104T160000Z"), now=_NOW
        )
