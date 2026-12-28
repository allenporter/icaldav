"""Deterministic DST and `THISANDFUTURE` compliance controls for `calendar-query` and `calendar-data`."""

from __future__ import annotations

from datetime import UTC, date, datetime, time, timedelta
from zoneinfo import ZoneInfo

import pytest

from icaldav.engine.calendar_data import apply_calendar_data_spec
from icaldav.engine.filter import matches_comp_filter
from icaldav.engine.filter_spec import CompFilter, PropFilter
from icaldav.engine.time_range import TimeRange
from icaldav.xml.report import CalendarDataSpec

from ..calendar_data_helpers import CALDATA_TZ_MAP as _TZ_MAP
from ..calendar_data_helpers import NY_TZ as _NY
from ..calendar_data_helpers import NY_VTIMEZONE as _NY_VTIMEZONE
from ..calendar_data_helpers import assert_expand_matches as _assert_expand_matches
from ..calendar_data_helpers import vcal as _vcal
from ..calendar_data_helpers import vevent as _vevent
from ..calendar_data_oracle import (
    OracleTimeRange,
    expand_calendar_oracle,
    extract_limit_recurrence_wire_summary,
    format_utc,
    limit_recurrence_set_oracle,
    parse_ics_tree,
)
from ..calendar_query_oracle import (
    DtSpec,
    DurationSpec,
    EventSpec,
    TodoSpec,
    serialize_event,
    serialize_todo,
)

_TZ_LOOKUP = {"America/New_York": ZoneInfo("America/New_York")}


def _naive_wall_dt(day: date, hour: int, minute: int = 0) -> datetime:
    return datetime.combine(day, time(hour, minute))


@pytest.mark.spec_invariant("I-QUERY-004")
@pytest.mark.parametrize(
    ("day", "tr_start", "tr_end", "expected"),
    [
        (date(2026, 3, 8), "20260309T043000Z", "20260309T053000Z", False),
        (date(2026, 11, 1), "20261102T043000Z", "20261102T053000Z", True),
    ],
    ids=["ny-spring-forward", "ny-fall-back"],
)
def test_vevent_date_duration_dst_control(
    day: date, tr_start: str, tr_end: str, expected: bool
) -> None:
    """Passing control: VEVENT DATE+P1D resolves calendar day end across DST transitions."""
    ny = _TZ_LOOKUP["America/New_York"]
    spec = EventSpec(
        uid="dst-evt", dtstart=DtSpec(day, None), duration=DurationSpec(days=1)
    )
    ics = serialize_event(spec, ny, _TZ_LOOKUP)
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(name="VEVENT", time_range=TimeRange(tr_start, tr_end))
        ],
    )
    assert matches_comp_filter(ics, cf, default_tz=ny) is expected


@pytest.mark.spec_invariant("I-QUERY-004")
@pytest.mark.parametrize(
    ("day", "tr_start", "tr_end", "expected"),
    [
        (date(2026, 3, 8), "20260309T043000Z", "20260309T053000Z", False),
        (date(2026, 11, 1), "20261102T043000Z", "20261102T053000Z", True),
    ],
    ids=["ny-spring-forward", "ny-fall-back"],
)
def test_vtodo_date_duration_dst_matches_calendar_day(
    day: date, tr_start: str, tr_end: str, expected: bool
) -> None:
    """Regression (#393): VTODO DATE+P1D ends at local midnight across DST (23h/25h)."""
    ny = _TZ_LOOKUP["America/New_York"]
    spec = TodoSpec(
        uid="dst-todo", dtstart=DtSpec(day, None), duration=DurationSpec(days=1)
    )
    ics = serialize_todo(spec, ny, _TZ_LOOKUP)
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[CompFilter(name="VTODO", time_range=TimeRange(tr_start, tr_end))],
    )
    assert matches_comp_filter(ics, cf, default_tz=ny) is expected


@pytest.mark.spec_invariant("I-QUERY-004")
def test_vevent_comp_filter_pt24h_dst_control() -> None:
    """Passing control: comp-filter VEVENT with TZID+PT24H ends at elapsed 05:00Z across DST."""
    ny = _TZ_LOOKUP["America/New_York"]
    start = DtSpec(_naive_wall_dt(date(2026, 3, 8), 0), "America/New_York")
    spec = EventSpec(
        uid="dst-pt24h-ctrl", dtstart=start, duration=DurationSpec(seconds=24 * 3600)
    )
    ics = serialize_event(spec, ny, _TZ_LOOKUP)
    tr = TimeRange("20260309T043000Z", "20260309T053000Z")
    cf_comp = CompFilter(
        name="VCALENDAR", comp_filters=[CompFilter(name="VEVENT", time_range=tr)]
    )
    assert matches_comp_filter(ics, cf_comp, default_tz=ny) is True


@pytest.mark.spec_invariant("I-QUERY-004")
def test_vevent_prop_filter_effective_dtend_pt24h_dst() -> None:
    """Regression (#393): prop-filter DTEND with TZID+PT24H matches comp-filter (05:00Z)."""
    ny = _TZ_LOOKUP["America/New_York"]
    start = DtSpec(_naive_wall_dt(date(2026, 3, 8), 0), "America/New_York")
    spec = EventSpec(
        uid="dst-pt24h", dtstart=start, duration=DurationSpec(seconds=24 * 3600)
    )
    ics = serialize_event(spec, ny, _TZ_LOOKUP)
    tr = TimeRange("20260309T043000Z", "20260309T053000Z")
    cf_prop = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT", prop_filters=[PropFilter(name="DTEND", time_range=tr)]
            )
        ],
    )
    assert matches_comp_filter(ics, cf_prop, default_tz=ny) is True


@pytest.mark.spec_invariant("I-QUERY-013")
@pytest.mark.parametrize(
    ("todo_lines", "probe_day"),
    [
        (
            ("DTSTART;VALUE=DATE:20260308", "DUE;VALUE=DATE:20260309"),
            (2026, 3, 9),
        ),
        (
            ("DTSTART;VALUE=DATE:20260715", "DURATION:P1D"),
            (2026, 7, 16),
        ),
    ],
)
def test_control_expand_vtodo_due_dst_and_non_dst_p1d(
    todo_lines: tuple[str, ...], probe_day: tuple[int, int, int]
) -> None:
    """Passing control (#399): VTODO `DTSTART+DUE` across DST and non-DST `P1D` pass."""
    ics = _vcal(
        "BEGIN:VTODO",
        "UID:tc-1",
        "DTSTAMP:20260101T000000Z",
        *todo_lines,
        "SUMMARY:TC",
        "END:VTODO",
    )
    win_start = datetime(probe_day[0], probe_day[1], probe_day[2], 4, 30, tzinfo=UTC)
    window = OracleTimeRange(start=win_start, end=win_start + timedelta(hours=1))
    root = parse_ics_tree(ics)
    assert root is not None
    spec = CalendarDataSpec(
        expand=TimeRange(format_utc(window.start), format_utc(window.end))
    )
    _assert_expand_matches(
        apply_calendar_data_spec(ics, spec, default_tz=_NY),
        expand_calendar_oracle(root, window, default_tz=_NY, tz_map=_TZ_MAP),
    )


@pytest.mark.spec_invariant("I-QUERY-015")
@pytest.mark.parametrize(
    ("master_start", "master_end", "ov_rid", "ov_start", "ov_end", "probe_day"),
    [
        (
            "DTSTART;VALUE=DATE:20260714",
            "DTEND;VALUE=DATE:20260715",
            "RECURRENCE-ID;VALUE=DATE:20260715",
            "DTSTART;VALUE=DATE:20260722",
            "DTEND;VALUE=DATE:20260723",
            (2026, 7, 16),
        ),
        (
            "DTSTART;VALUE=DATE:20260714",
            "DURATION:P1D",
            "RECURRENCE-ID;VALUE=DATE:20260715",
            "DTSTART;VALUE=DATE:20260722",
            "DURATION:P1D",
            (2026, 7, 16),
        ),
    ],
)
def test_control_limit_recurrence_set_non_dst_dtend_and_p1d(
    master_start: str,
    master_end: str,
    ov_rid: str,
    ov_start: str,
    ov_end: str,
    probe_day: tuple[int, int, int],
) -> None:
    """Passing control (#399): `<C:limit-recurrence-set>` with non-DST `DTEND` and `P1D` passes."""
    ics = _vcal(
        *_vevent(
            "lrc-1", "Master", master_start, master_end, "RRULE:FREQ=DAILY;COUNT=3"
        ),
        *_vevent("lrc-1", "MovedOut", ov_start, ov_end, ov_rid),
    )
    win_start = datetime(probe_day[0], probe_day[1], probe_day[2], 4, 30, tzinfo=UTC)
    window = OracleTimeRange(start=win_start, end=win_start + timedelta(hours=1))
    root = parse_ics_tree(ics)
    assert root is not None
    actual_root = parse_ics_tree(
        apply_calendar_data_spec(
            ics,
            CalendarDataSpec(
                limit_recurrence_set=TimeRange(
                    format_utc(window.start), format_utc(window.end)
                )
            ),
            default_tz=_NY,
        )
    )
    assert actual_root is not None
    assert extract_limit_recurrence_wire_summary(
        actual_root
    ) == limit_recurrence_set_oracle(root, window, default_tz=_NY, tz_map=_TZ_MAP)


@pytest.mark.spec_invariant("I-QUERY-015")
def test_limit_recurrence_set_value_date_dtend_dst() -> None:
    """Regression (#399): `<C:limit-recurrence-set>` preserves nominal days for `VALUE=DATE` `DTEND`."""
    ics = _vcal(
        *_vevent(
            "lrd-1",
            "Master",
            "DTSTART;VALUE=DATE:20260307",
            "DTEND;VALUE=DATE:20260308",
            "RRULE:FREQ=DAILY;COUNT=3",
        ),
        *_vevent(
            "lrd-1",
            "MovedOut",
            "DTSTART;VALUE=DATE:20260315",
            "DTEND;VALUE=DATE:20260316",
            "RECURRENCE-ID;VALUE=DATE:20260308",
        ),
    )
    window = OracleTimeRange(
        start=datetime(2026, 3, 9, 4, 30, tzinfo=UTC),
        end=datetime(2026, 3, 9, 5, 30, tzinfo=UTC),
    )
    root = parse_ics_tree(ics)
    assert root is not None
    actual_root = parse_ics_tree(
        apply_calendar_data_spec(
            ics,
            CalendarDataSpec(
                limit_recurrence_set=TimeRange(
                    format_utc(window.start), format_utc(window.end)
                )
            ),
            default_tz=_NY,
        )
    )
    assert actual_root is not None
    assert extract_limit_recurrence_wire_summary(
        actual_root
    ) == limit_recurrence_set_oracle(root, window, default_tz=_NY, tz_map=_TZ_MAP)


@pytest.mark.spec_invariant("I-QUERY-013")
@pytest.mark.parametrize(
    ("dtstart_line", "probe_day"),
    [
        ("DTSTART;VALUE=DATE:20260308", (2026, 3, 9)),
        ("DTSTART;TZID=America/New_York:20260308T000000", (2026, 3, 9)),
        ("DTSTART:20261101T000000", (2026, 11, 2)),
    ],
)
def test_expand_vevent_nominal_p1d_dst(
    dtstart_line: str, probe_day: tuple[int, int, int]
) -> None:
    """Regression (#399): `VEVENT` with `DURATION:P1D` uses nominal calendar days across DST."""
    ics = _vcal(*_vevent("p1d-1", "NominalDay", dtstart_line, "DURATION:P1D"))
    win_start = datetime(probe_day[0], probe_day[1], probe_day[2], 4, 30, tzinfo=UTC)
    window = OracleTimeRange(start=win_start, end=win_start + timedelta(hours=1))
    root = parse_ics_tree(ics)
    assert root is not None
    spec = CalendarDataSpec(
        expand=TimeRange(format_utc(window.start), format_utc(window.end))
    )
    _assert_expand_matches(
        apply_calendar_data_spec(ics, spec, default_tz=_NY),
        expand_calendar_oracle(root, window, default_tz=_NY, tz_map=_TZ_MAP),
    )


@pytest.mark.spec_invariant("I-QUERY-013")
def test_expand_vtodo_nominal_p1d_dst() -> None:
    """Regression (#399): `VTODO` with `DURATION:P1D` uses nominal calendar days across DST."""
    ics = _vcal(
        "BEGIN:VTODO",
        "UID:tp1d-1",
        "DTSTAMP:20260101T000000Z",
        "DTSTART;VALUE=DATE:20260308",
        "DURATION:P1D",
        "SUMMARY:TodoDay",
        "END:VTODO",
    )
    window = OracleTimeRange(
        start=datetime(2026, 3, 9, 4, 30, tzinfo=UTC),
        end=datetime(2026, 3, 9, 5, 30, tzinfo=UTC),
    )
    root = parse_ics_tree(ics)
    assert root is not None
    spec = CalendarDataSpec(
        expand=TimeRange(format_utc(window.start), format_utc(window.end))
    )
    _assert_expand_matches(
        apply_calendar_data_spec(ics, spec, default_tz=_NY),
        expand_calendar_oracle(root, window, default_tz=_NY, tz_map=_TZ_MAP),
    )


@pytest.mark.spec_invariant("I-QUERY-015")
def test_limit_recurrence_set_nominal_p1d_dst() -> None:
    """Regression (#399): `<C:limit-recurrence-set>` uses nominal days for `P1D` overrides across DST."""
    ics = _vcal(
        *_vevent(
            "lp1d-1",
            "Master",
            "DTSTART;VALUE=DATE:20260307",
            "DURATION:P1D",
            "RRULE:FREQ=DAILY;COUNT=3",
        ),
        *_vevent(
            "lp1d-1",
            "MovedOut",
            "DTSTART;VALUE=DATE:20260315",
            "DURATION:P1D",
            "RECURRENCE-ID;VALUE=DATE:20260308",
        ),
    )
    window = OracleTimeRange(
        start=datetime(2026, 3, 9, 4, 30, tzinfo=UTC),
        end=datetime(2026, 3, 9, 5, 30, tzinfo=UTC),
    )
    root = parse_ics_tree(ics)
    assert root is not None
    actual_root = parse_ics_tree(
        apply_calendar_data_spec(
            ics,
            CalendarDataSpec(
                limit_recurrence_set=TimeRange(
                    format_utc(window.start), format_utc(window.end)
                )
            ),
            default_tz=_NY,
        )
    )
    assert actual_root is not None
    assert extract_limit_recurrence_wire_summary(
        actual_root
    ) == limit_recurrence_set_oracle(root, window, default_tz=_NY, tz_map=_TZ_MAP)


@pytest.mark.spec_invariant("I-QUERY-015")
def test_control_limit_recurrence_set_tzid_this_and_future() -> None:
    """Passing control (#401): `TZID` `DATE-TIME` with `RANGE=THISANDFUTURE` does not crash."""
    ics = _vcal(
        *_NY_VTIMEZONE,
        *_vevent(
            "tf-ctrl-1",
            "Master",
            "DTSTART;TZID=America/New_York:20260110T000000",
            "DURATION:PT1H",
            "RRULE:FREQ=WEEKLY;INTERVAL=1;COUNT=2",
        ),
        *_vevent(
            "tf-ctrl-1",
            "Future",
            "DTSTART;TZID=America/New_York:20260110T020000",
            "DURATION:PT30M",
            "RECURRENCE-ID;TZID=America/New_York;RANGE=THISANDFUTURE:20260110T000000",
        ),
    )
    window = OracleTimeRange(
        start=datetime(2026, 1, 17, 6, 30, tzinfo=UTC),
        end=datetime(2026, 1, 17, 8, 0, tzinfo=UTC),
    )
    root = parse_ics_tree(ics)
    assert root is not None
    actual_root = parse_ics_tree(
        apply_calendar_data_spec(
            ics,
            CalendarDataSpec(
                limit_recurrence_set=TimeRange(
                    format_utc(window.start), format_utc(window.end)
                )
            ),
            default_tz=_NY,
        )
    )
    assert actual_root is not None
    assert extract_limit_recurrence_wire_summary(
        actual_root
    ) == limit_recurrence_set_oracle(root, window, default_tz=_NY, tz_map=_TZ_MAP)


@pytest.mark.spec_invariant("I-QUERY-015")
def test_limit_recurrence_set_floating_this_and_future() -> None:
    """Regression test (#401): floating `DATE-TIME` with `RANGE=THISANDFUTURE` in `<C:limit-recurrence-set>`."""
    ics = _vcal(
        *_vevent(
            "tf-fl-1",
            "Master",
            "DTSTART:20260110T000000",
            "DURATION:PT1H",
            "RRULE:FREQ=WEEKLY;INTERVAL=1;COUNT=2",
        ),
        *_vevent(
            "tf-fl-1",
            "Future",
            "DTSTART:20260110T020000",
            "DURATION:PT30M",
            "RECURRENCE-ID;RANGE=THISANDFUTURE:20260110T000000",
        ),
    )
    window = OracleTimeRange(
        start=datetime(2026, 1, 17, 6, 30, tzinfo=UTC),
        end=datetime(2026, 1, 17, 8, 0, tzinfo=UTC),
    )
    root = parse_ics_tree(ics)
    assert root is not None
    actual_root = parse_ics_tree(
        apply_calendar_data_spec(
            ics,
            CalendarDataSpec(
                limit_recurrence_set=TimeRange(
                    format_utc(window.start), format_utc(window.end)
                )
            ),
            default_tz=_NY,
        )
    )
    assert actual_root is not None
    assert extract_limit_recurrence_wire_summary(
        actual_root
    ) == limit_recurrence_set_oracle(root, window, default_tz=_NY, tz_map=_TZ_MAP)
