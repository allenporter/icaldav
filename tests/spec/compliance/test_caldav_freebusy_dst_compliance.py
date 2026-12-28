"""Deterministic DST and RFC 5545 compliance tests for `CALDAV:free-busy-query` (`I-FREEBUSY-001`)."""

from __future__ import annotations

from datetime import UTC, date, datetime

import pytest

from icaldav.engine.freebusy import build_free_busy_calendar
from icaldav.engine.validation import validate_calendar_object
from icaldav.protocol import CalDavError
from icaldav.xml.report import TimeRange

from ..freebusy_helpers import eval_oracle_rollup as _eval_oracle_rollup
from ..freebusy_helpers import render_resource as _render_resource
from ..freebusy_helpers import wall_dt as _wall_dt
from ..freebusy_oracle import (
    CollectionGroupSpec,
    EventSpec,
    ResourceSpec,
    RRuleSpec,
    TimeSpec,
    format_utc,
    resolve_tz,
)


@pytest.mark.spec_invariant("I-FREEBUSY-001")
@pytest.mark.parametrize(
    ("day", "win_start", "win_end"),
    [
        pytest.param(
            date(2026, 3, 8),
            datetime(2026, 3, 8, 0, 0, tzinfo=UTC),
            datetime(2026, 3, 10, 0, 0, tzinfo=UTC),
            id="spring-forward-23h",
        ),
        pytest.param(
            date(2026, 11, 1),
            datetime(2026, 11, 1, 0, 0, tzinfo=UTC),
            datetime(2026, 11, 3, 0, 0, tzinfo=UTC),
            id="fall-back-25h",
        ),
    ],
)
def test_tzid_duration_p1d_dst_transition_nominal_day(
    day: date,
    win_start: datetime,
    win_end: datetime,
) -> None:
    """RFC 5545 §3.3.6: TZID VEVENT with DURATION:P1D spans 23h/25h across DST."""
    start_spec = TimeSpec(
        kind="tzid", value=_wall_dt(day, 0, 30), tz_name="America/New_York"
    )
    res = ResourceSpec(
        events=(
            EventSpec(
                uid="tzid-p1d-dst",
                dtstart=start_spec,
                duration_days=1,
                duration_seconds=0,
            ),
        ),
        include_vtimezone_for=("America/New_York",),
    )
    ics_out = build_free_busy_calendar(
        [_render_resource(res)],
        TimeRange(start=format_utc(win_start), end=format_utc(win_end)),
        default_tz=resolve_tz("America/New_York"),
        now=win_start,
    )
    assert (
        _eval_oracle_rollup(
            [CollectionGroupSpec(default_tz_name="America/New_York", resources=(res,))],
            win_start,
            win_end,
            ics_out,
        )
        == []
    )


@pytest.mark.spec_invariant("I-FREEBUSY-001")
def test_vevent_x_name_status_rejected_per_rfc5545() -> None:
    """RFC 5545 §3.8.1.11 restricts VEVENT STATUS to TENTATIVE/CONFIRMED/CANCELLED.

    RFC 4791 §7.10 lists an x-name STATUS row, but iCalendar's `statvalue-event`
    ABNF permits only those three tokens. PUT validation rejects `STATUS:X-CUSTOM`
    with `CALDAV:valid-calendar-data`, and free-busy-query skips any unparsable
    legacy payload rather than crashing.
    """
    win_start = datetime(2026, 6, 1, 0, 0, tzinfo=UTC)
    win_end = datetime(2026, 6, 2, 0, 0, tzinfo=UTC)
    ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//SpecPBT//EN\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:x-status-1\r\n"
        "DTSTAMP:20260601T000000Z\r\n"
        "DTSTART:20260601T090000Z\r\n"
        "DTEND:20260601T100000Z\r\n"
        "STATUS:X-CUSTOM\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    assert (
        validate_calendar_object(ics).error_condition == CalDavError.VALID_CALENDAR_DATA
    )
    ics_out = build_free_busy_calendar(
        [ics],
        TimeRange(start=format_utc(win_start), end=format_utc(win_end)),
        now=win_start,
    )
    assert _eval_oracle_rollup([], win_start, win_end, ics_out) == []


@pytest.mark.spec_invariant("I-FREEBUSY-001")
@pytest.mark.parametrize(
    ("day", "win_start", "win_end"),
    [
        pytest.param(
            date(2026, 3, 8),
            datetime(2026, 3, 8, 0, 0, tzinfo=UTC),
            datetime(2026, 3, 10, 0, 0, tzinfo=UTC),
            id="spring-forward-24h-vs-23h",
        ),
        pytest.param(
            date(2026, 11, 1),
            datetime(2026, 11, 1, 0, 0, tzinfo=UTC),
            datetime(2026, 11, 3, 0, 0, tzinfo=UTC),
            id="fall-back-24h-vs-25h",
        ),
    ],
)
def test_floating_elapsed_duration_across_dst(
    day: date,
    win_start: datetime,
    win_end: datetime,
) -> None:
    """RFC 4791 §7.3 + RFC 5545 §3.3.6: floating PT24H spans exact 24h across DST."""
    res = ResourceSpec(
        events=(
            EventSpec(
                uid="float-pt24h-dst",
                dtstart=TimeSpec(kind="floating", value=_wall_dt(day, 0, 30)),
                duration_days=0,
                duration_seconds=86400,
            ),
        )
    )
    ics_out = build_free_busy_calendar(
        [_render_resource(res)],
        TimeRange(start=format_utc(win_start), end=format_utc(win_end)),
        default_tz=resolve_tz("America/New_York"),
        now=win_start,
    )
    assert (
        _eval_oracle_rollup(
            [CollectionGroupSpec(default_tz_name="America/New_York", resources=(res,))],
            win_start,
            win_end,
            ics_out,
        )
        == []
    )


@pytest.mark.spec_invariant("I-FREEBUSY-001")
def test_floating_recurring_dtend_across_dst() -> None:
    """RFC 4791 §7.3 + RFC 5545 §3.8.5.3: recurring floating DTEND preserves elapsed duration."""
    win_start = datetime(2026, 3, 8, 0, 0, tzinfo=UTC)
    win_end = datetime(2026, 3, 10, 0, 0, tzinfo=UTC)
    res = ResourceSpec(
        events=(
            EventSpec(
                uid="float-rec-dtend-dst",
                dtstart=TimeSpec(
                    kind="floating", value=_wall_dt(date(2026, 3, 8), 0, 30)
                ),
                dtend=TimeSpec(kind="floating", value=_wall_dt(date(2026, 3, 8), 4, 0)),
                rrule=RRuleSpec(freq="DAILY", count=2),
            ),
        )
    )
    ics_out = build_free_busy_calendar(
        [_render_resource(res)],
        TimeRange(start=format_utc(win_start), end=format_utc(win_end)),
        default_tz=resolve_tz("America/New_York"),
        now=win_start,
    )
    assert (
        _eval_oracle_rollup(
            [CollectionGroupSpec(default_tz_name="America/New_York", resources=(res,))],
            win_start,
            win_end,
            ics_out,
        )
        == []
    )


@pytest.mark.spec_invariant("I-FREEBUSY-001")
def test_floating_rdate_duration_across_dst() -> None:
    """RFC 4791 §7.3 + RFC 5545 §3.3.6: floating RDATE with PT2H spans exact 2h on fall-back."""
    win_start = datetime(2026, 10, 31, 0, 0, tzinfo=UTC)
    win_end = datetime(2026, 11, 2, 0, 0, tzinfo=UTC)
    res = ResourceSpec(
        events=(
            EventSpec(
                uid="float-rdate-dst",
                dtstart=TimeSpec(
                    kind="floating", value=_wall_dt(date(2026, 10, 31), 12)
                ),
                duration_days=0,
                duration_seconds=7200,
                rdates=(
                    TimeSpec(kind="floating", value=_wall_dt(date(2026, 11, 1), 0, 30)),
                ),
            ),
        )
    )
    ics_out = build_free_busy_calendar(
        [_render_resource(res)],
        TimeRange(start=format_utc(win_start), end=format_utc(win_end)),
        default_tz=resolve_tz("America/New_York"),
        now=win_start,
    )
    assert (
        _eval_oracle_rollup(
            [CollectionGroupSpec(default_tz_name="America/New_York", resources=(res,))],
            win_start,
            win_end,
            ics_out,
        )
        == []
    )
