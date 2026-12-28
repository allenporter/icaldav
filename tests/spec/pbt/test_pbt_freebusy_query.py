"""Randomized differential PBT suite for RFC 4791 §7.10 VFREEBUSY calculation.

Compares `icaldav.engine.freebusy` raw iCalendar output against the clean-room
brute-force oracle in `tests/spec/freebusy_oracle.py` and evaluates every
response through the `I-FREEBUSY-001` `rollup` predicate (`evaluate_raw`).
(`open_time_range` and `limit_exceeded` remain covered live in
`test_caldav_freebusy_compliance.py`.)
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

import pytest
from hypothesis import given
from hypothesis import strategies as st

from icaldav.engine.freebusy import (
    build_free_busy_calendar,
    build_free_busy_calendar_rollup,
)
from icaldav.engine.time_range import TimeRange

from ..freebusy_helpers import eval_oracle_rollup as _eval_oracle_rollup
from ..freebusy_helpers import render_resource as _render_resource
from ..freebusy_helpers import wall_dt as _wall_dt
from ..freebusy_oracle import (
    SUPPORTED_TZ_NAMES,
    WEEKDAYS,
    CollectionGroupSpec,
    EventSpec,
    FreeBusyComponentSpec,
    FreeBusyPeriodSpec,
    InputFbType,
    NoiseComponentSpec,
    ResourceSpec,
    RRuleSpec,
    TimeKind,
    TimeSpec,
    format_utc,
    resolve_tz,
)

_TZ_NAMES = SUPPORTED_TZ_NAMES
_NON_UTC_TZ_NAMES = tuple(name for name in _TZ_NAMES if name != "UTC")

# Include normal winter/summer days plus US and UK DST spring-forward/fall-back days.
_BASE_DATES = (
    date(2026, 1, 10),
    date(2026, 3, 7),
    date(2026, 3, 8),
    date(2026, 3, 28),
    date(2026, 3, 29),
    date(2026, 6, 1),
    date(2026, 10, 24),
    date(2026, 10, 25),
    date(2026, 10, 31),
    date(2026, 11, 1),
)
# Exclude 01:xx-03:xx local hours so generated wall-clock times avoid DST gaps/folds.
_SAFE_HOURS = (0, *range(4, 24))
# Floating elapsed durations stay in 04:00..22:45 so they never cross DST (see strict xfails).
_SAFE_FLOATING_HOURS = tuple(range(4, 21))
_MINUTES = (0, 15, 30, 45)
_TRANSP_CHOICES = (None, "OPAQUE", "TRANSPARENT", "opaque", "transparent")
_STATUS_CHOICES = (
    None,
    "CONFIRMED",
    "TENTATIVE",
    "CANCELLED",
    "confirmed",
    "tentative",
    "cancelled",
)
_INPUT_FBTYPE_CHOICES: tuple[InputFbType | None, ...] = (
    None,
    "FREE",
    "BUSY",
    "BUSY-TENTATIVE",
    "BUSY-UNAVAILABLE",
)


def _safe_local_dt(dt: datetime, kind: TimeKind) -> datetime:
    """Keep TZID off 01:xx-03:xx DST gaps/folds and floating inside 04:xx-20:xx."""
    if kind == "tzid" and dt.hour in (1, 2, 3):
        return dt.replace(hour=5)
    if kind == "floating":
        if dt.hour < 4:
            return dt.replace(hour=5)
        if dt.hour > 20:
            return dt.replace(hour=20)
    return dt


def _needed_tzids(specs: list[TimeSpec]) -> tuple[str, ...]:
    return tuple(
        sorted({s.tz_name for s in specs if s.kind == "tzid" and s.tz_name is not None})
    )


_BOOL = st.booleans()
_BASE_DATE_ST = st.sampled_from(_BASE_DATES)
_MINUTES_ST = st.sampled_from(_MINUTES)
_WIN_START_OFFSET_H_ST = st.integers(min_value=-6, max_value=12)
_WIN_SPAN_H_ST = st.integers(min_value=1, max_value=96)
_ALL_KINDS_ST = st.sampled_from(("utc", "tzid", "floating", "date"))
_SAFE_HOURS_ST = st.sampled_from(_SAFE_HOURS)
_SAFE_FLOATING_HOURS_ST = st.sampled_from(_SAFE_FLOATING_HOURS)
_NON_UTC_TZ_ST = st.sampled_from(_NON_UTC_TZ_NAMES)
_OTHER_TZ_ST_BY_NAME = {
    name: st.sampled_from(tuple(z for z in _NON_UTC_TZ_NAMES if z != name))
    for name in _NON_UTC_TZ_NAMES
}
_DAY_OFFSET_M1_4_ST = st.integers(min_value=-1, max_value=4)
_DAY_OFFSET_M3_1_ST = st.integers(min_value=-3, max_value=1)
_DAY_OFFSET_0_2_ST = st.integers(min_value=0, max_value=2)
_FLOAT_DELTA_M_ST = st.sampled_from((15, 30, 60, 90, 120))
_DT_DELTA_M_ST = st.sampled_from((15, 30, 60, 90, 120, 240))
_TZID_END_MODE_ST = st.sampled_from(("same_tzid", "other_tzid", "utc"))
_SINGLE_END_MODE_ST = st.sampled_from(("dtend", "duration", "omitted"))
_INT_1_3_ST = st.integers(min_value=1, max_value=3)
_INT_1_2_ST = st.integers(min_value=1, max_value=2)
_INT_1_4_ST = st.integers(min_value=1, max_value=4)
_INT_1_6_ST = st.integers(min_value=1, max_value=6)
_INT_0_4_ST = st.integers(min_value=0, max_value=4)
_INT_0_5_ST = st.integers(min_value=0, max_value=5)
_SINGLE_DUR_DAYS_ST = st.sampled_from((0, 0, 1))
_SINGLE_DUR_SECS_ST = st.sampled_from((900, 1800, 3600, 5400, 7200, 86400))
_TRANSP_ST = st.sampled_from(_TRANSP_CHOICES)
_STATUS_ST = st.sampled_from(_STATUS_CHOICES)
_FREQ_ST = st.sampled_from(("DAILY", "WEEKLY"))
_WEEKDAY_EXTRAS_ST = st.lists(st.sampled_from(WEEKDAYS), max_size=2, unique=True)
_BOUND_KIND_ST = st.sampled_from(("count", "until", "unbounded"))
_OV_DATE_DUR_DAYS_ST = st.sampled_from((1, 2))
_OV_SHIFT_H_ST = st.sampled_from((-2, 0, 2, 4))
_OV_DUR_SECS_ST = st.sampled_from((1800, 3600, 7200))
_REC_DATE_DUR_DAYS_ST = st.sampled_from((None, 1, 2))
_REC_DUR_SECS_ST = st.sampled_from((1800, 3600, 5400, 7200))
_RDATE_HOUR_SHIFT_ST = st.sampled_from((0, 3, 6))
_RDATE_OFFSETS_OPT_ST = st.lists(
    st.integers(min_value=0, max_value=6), min_size=0, max_size=2, unique=True
)
_RDATE_OFFSETS_REQ_ST = st.lists(
    st.integers(min_value=0, max_value=6), min_size=1, max_size=2, unique=True
)
_EXDATE_OFFSETS_ST = st.lists(
    st.integers(min_value=0, max_value=5), max_size=2, unique=True
)
_INPUT_FBTYPE_ST = st.sampled_from(_INPUT_FBTYPE_CHOICES)
_FB_DUR_SECS_ST = st.sampled_from((900, 1800, 3600, 7200))
_FB_DELTA_M_ST = st.sampled_from((15, 30, 60, 120))
_NOISE_KIND_ST = st.sampled_from(("VTODO", "VJOURNAL"))
_RES_CHOICE_ST = st.sampled_from(("single", "recurring", "vfreebusy", "noise"))


@st.composite
def _window_strategy(draw: st.DrawFn) -> tuple[date, datetime, datetime]:
    base = draw(_BASE_DATE_ST)
    start_offset_h = draw(_WIN_START_OFFSET_H_ST)
    start_offset_m = draw(_MINUTES_ST)
    span_hours = draw(_WIN_SPAN_H_ST)
    span_m = draw(_MINUTES_ST)
    win_start = datetime(base.year, base.month, base.day, tzinfo=UTC) + timedelta(
        hours=start_offset_h, minutes=start_offset_m
    )
    win_end = win_start + timedelta(hours=span_hours, minutes=span_m)
    return base, win_start, win_end


def _draw_timespec_on(
    draw: st.DrawFn,
    base: date,
    *,
    kind: TimeKind | None = None,
    day_offset_st: st.SearchStrategy[int] = _DAY_OFFSET_M1_4_ST,
) -> TimeSpec:
    resolved_kind: TimeKind = draw(_ALL_KINDS_ST) if kind is None else kind
    day = base + timedelta(days=draw(day_offset_st))
    if resolved_kind == "date":
        return TimeSpec(kind="date", value=day)
    hour = draw(
        _SAFE_FLOATING_HOURS_ST if resolved_kind == "floating" else _SAFE_HOURS_ST
    )
    minute = draw(_MINUTES_ST)
    dt = _wall_dt(day, hour, minute)
    if resolved_kind == "tzid":
        return TimeSpec(
            kind="tzid",
            value=dt,
            tz_name=draw(_NON_UTC_TZ_ST),
        )
    return TimeSpec(kind=resolved_kind, value=dt)


def _draw_dtend_for_datetime(draw: st.DrawFn, start: TimeSpec) -> TimeSpec:
    assert isinstance(start.value, datetime)
    # Cap floating spans at 2h so 04:00..20:45 + delta never crosses a DST transition.
    delta_m = draw(_FLOAT_DELTA_M_ST if start.kind == "floating" else _DT_DELTA_M_ST)
    raw_end = start.value + timedelta(minutes=delta_m)
    end_local = _safe_local_dt(raw_end, "tzid") if start.kind == "tzid" else raw_end
    if start.kind == "tzid":
        end_mode = draw(_TZID_END_MODE_ST)
        end_utc = end_local.replace(
            tzinfo=resolve_tz(start.tz_name or "UTC")
        ).astimezone(UTC)
        if end_mode == "other_tzid" and start.tz_name is not None:
            other_tz = draw(_OTHER_TZ_ST_BY_NAME[start.tz_name])
            other_local = end_utc.astimezone(resolve_tz(other_tz)).replace(tzinfo=None)
            if other_local.hour not in (1, 2, 3):
                return TimeSpec(kind="tzid", value=other_local, tz_name=other_tz)
            return TimeSpec(kind="utc", value=end_utc.replace(tzinfo=None))
        if end_mode == "utc":
            return TimeSpec(kind="utc", value=end_utc.replace(tzinfo=None))
    return TimeSpec(kind=start.kind, value=end_local, tz_name=start.tz_name)


def _draw_single_event_resource(draw: st.DrawFn, base: date, uid: str) -> ResourceSpec:
    start = _draw_timespec_on(draw, base)
    end_mode = draw(_SINGLE_END_MODE_ST)
    dtend: TimeSpec | None = None
    dur_days: int | None = None
    dur_secs: int | None = None

    if start.kind == "date":
        if end_mode == "dtend":
            span_d = draw(_INT_1_3_ST)
            assert isinstance(start.value, date)
            dtend = TimeSpec(kind="date", value=start.value + timedelta(days=span_d))
        elif end_mode == "duration":
            dur_days = draw(_INT_1_2_ST)
            dur_secs = 0
    elif end_mode == "dtend":
        dtend = _draw_dtend_for_datetime(draw, start)
    elif end_mode == "duration":
        dur_days = draw(_SINGLE_DUR_DAYS_ST)
        dur_secs = 0 if dur_days else draw(_SINGLE_DUR_SECS_ST)

    ev = EventSpec(
        uid=uid,
        dtstart=start,
        dtend=dtend,
        duration_days=dur_days,
        duration_seconds=dur_secs,
        transp=draw(_TRANSP_ST),
        status=draw(_STATUS_ST),
    )
    tz_refs = [start] + ([dtend] if dtend is not None else [])
    return ResourceSpec(events=(ev,), include_vtimezone_for=_needed_tzids(tz_refs))


def _draw_rrule(
    draw: st.DrawFn,
    base: date,
    anchor_start: TimeSpec,
) -> RRuleSpec:
    freq = draw(_FREQ_ST)
    interval = draw(_INT_1_2_ST)
    anchor_date = anchor_start.local_anchor_date()
    if freq == "WEEKLY" and draw(_BOOL):
        # Include DTSTART's weekday per RFC 5545 §3.8.5.3 so the first instance is well-defined.
        anchor_day = WEEKDAYS[anchor_date.weekday()]
        extras = draw(_WEEKDAY_EXTRAS_ST)
        byday = tuple(sorted({anchor_day, *extras}, key=WEEKDAYS.index))
    else:
        byday = ()
    bound_kind = draw(_BOUND_KIND_ST)
    if bound_kind == "count":
        return RRuleSpec(
            freq=freq,
            interval=interval,
            byday=byday,
            count=draw(_INT_1_6_ST),
        )
    if bound_kind == "unbounded":
        return RRuleSpec(freq=freq, interval=interval, byday=byday)

    end_day = max(base, anchor_date) + timedelta(days=draw(_INT_0_4_ST))
    if anchor_start.kind == "date":
        return RRuleSpec(freq=freq, interval=interval, byday=byday, until_date=end_day)
    assert isinstance(anchor_start.value, datetime)
    if anchor_start.kind == "floating":
        use_exact = draw(_BOOL)
        until_local = max(
            _wall_dt(
                end_day,
                anchor_start.value.hour if use_exact else 23,
                anchor_start.value.minute if use_exact else 0,
            ),
            anchor_start.value,
        )
        return RRuleSpec(
            freq=freq, interval=interval, byday=byday, until_local=until_local
        )
    tz = (
        resolve_tz(anchor_start.tz_name or "UTC")
        if anchor_start.kind == "tzid"
        else UTC
    )
    anchor_utc = anchor_start.to_utc(tz)
    if draw(_BOOL):
        until_utc = (
            _wall_dt(end_day, anchor_start.value.hour, anchor_start.value.minute)
            .replace(tzinfo=tz)
            .astimezone(UTC)
        )
    else:
        until_utc = max(
            datetime(end_day.year, end_day.month, end_day.day, 23, 0, tzinfo=UTC),
            anchor_utc,
        )
    return RRuleSpec(freq=freq, interval=interval, byday=byday, until_utc=until_utc)


def _offset_timespec(
    anchor_start: TimeSpec,
    offset: int,
    *,
    cross_tz_utc: bool = False,
    hour_shift: int = 0,
) -> TimeSpec:
    d = anchor_start.local_anchor_date() + timedelta(days=offset)
    if anchor_start.kind == "date":
        return TimeSpec(kind="date", value=d)
    assert isinstance(anchor_start.value, datetime)
    shifted_dt = _wall_dt(
        d, anchor_start.value.hour, anchor_start.value.minute
    ) + timedelta(hours=hour_shift)
    local_dt = _safe_local_dt(shifted_dt, anchor_start.kind)
    if cross_tz_utc and anchor_start.kind == "tzid":
        utc_dt = local_dt.replace(
            tzinfo=resolve_tz(anchor_start.tz_name or "UTC")
        ).astimezone(UTC)
        return TimeSpec(kind="utc", value=utc_dt.replace(tzinfo=None))
    return TimeSpec(
        kind=anchor_start.kind, value=local_dt, tz_name=anchor_start.tz_name
    )


def _draw_override(draw: st.DrawFn, uid: str, anchor_start: TimeSpec) -> EventSpec:
    rid = _offset_timespec(
        anchor_start,
        draw(_INT_0_5_ST),
        cross_tz_utc=draw(_BOOL),
    )
    shift_days = draw(_DAY_OFFSET_0_2_ST)
    if anchor_start.kind == "date":
        ov_start = TimeSpec(
            kind="date", value=rid.local_anchor_date() + timedelta(days=shift_days)
        )
        ov_dur_days = draw(_OV_DATE_DUR_DAYS_ST)
        ov_dur_secs = 0
    else:
        assert isinstance(anchor_start.value, datetime)
        shift_hours = draw(_OV_SHIFT_H_ST)
        base_ov = _safe_local_dt(
            _wall_dt(
                rid.local_anchor_date(),
                anchor_start.value.hour,
                anchor_start.value.minute,
            )
            + timedelta(days=shift_days, hours=shift_hours),
            anchor_start.kind,
        )
        ov_start = TimeSpec(
            kind=anchor_start.kind, value=base_ov, tz_name=anchor_start.tz_name
        )
        ov_dur_days = 0
        ov_dur_secs = draw(_OV_DUR_SECS_ST)
    return EventSpec(
        uid=uid,
        dtstart=ov_start,
        duration_days=ov_dur_days,
        duration_seconds=ov_dur_secs,
        transp=draw(_TRANSP_ST),
        status=draw(_STATUS_ST),
        recurrence_id=rid,
    )


def _draw_recurring_event_resource(
    draw: st.DrawFn, base: date, uid: str
) -> ResourceSpec:
    # Start a few days before `base` so RRULE expands into and across the window.
    anchor_kind: TimeKind = draw(_ALL_KINDS_ST)
    anchor_start = _draw_timespec_on(
        draw, base, kind=anchor_kind, day_offset_st=_DAY_OFFSET_M3_1_ST
    )
    dtend: TimeSpec | None = None
    dur_days: int | None = None
    dur_secs: int | None = None
    if anchor_kind == "date":
        dur_days = draw(_REC_DATE_DUR_DAYS_ST)
        dur_secs = 0 if dur_days is not None else None
    elif draw(_BOOL):
        dtend = _draw_dtend_for_datetime(draw, anchor_start)
    else:
        dur_days = 0
        dur_secs = draw(_REC_DUR_SECS_ST)

    # Exercise both RRULE-based and RDATE-only recurring masters.
    use_rrule = draw(_BOOL) or draw(_BOOL)
    rrule = _draw_rrule(draw, base, anchor_start) if use_rrule else None
    rdate_st = _RDATE_OFFSETS_OPT_ST if use_rrule else _RDATE_OFFSETS_REQ_ST
    rdates = tuple(
        _offset_timespec(anchor_start, off, hour_shift=draw(_RDATE_HOUR_SHIFT_ST))
        for off in draw(rdate_st)
    )
    exdates = tuple(
        _offset_timespec(anchor_start, off, cross_tz_utc=draw(_BOOL))
        for off in draw(_EXDATE_OFFSETS_ST)
    )
    master = EventSpec(
        uid=uid,
        dtstart=anchor_start,
        dtend=dtend,
        duration_days=dur_days,
        duration_seconds=dur_secs,
        transp=draw(_TRANSP_ST),
        status=draw(_STATUS_ST),
        rrule=rrule,
        rdates=rdates,
        exdates=exdates,
    )

    events = [master]
    tz_specs = [
        anchor_start,
        *([dtend] if dtend is not None else []),
        *rdates,
        *exdates,
    ]
    if draw(_BOOL):
        override = _draw_override(draw, uid, anchor_start)
        events.append(override)
        assert override.recurrence_id is not None
        tz_specs.extend([override.recurrence_id, override.dtstart])

    return ResourceSpec(
        events=tuple(events), include_vtimezone_for=_needed_tzids(tz_specs)
    )


def _draw_vfreebusy_resource(draw: st.DrawFn, base: date, uid: str) -> ResourceSpec:
    count = draw(_INT_1_4_ST)
    periods: list[FreeBusyPeriodSpec] = []
    for _ in range(count):
        start = _draw_timespec_on(
            draw, base, kind="utc", day_offset_st=_DAY_OFFSET_M1_4_ST
        )
        assert isinstance(start.value, datetime)
        fbtype = draw(_INPUT_FBTYPE_ST)
        if draw(_BOOL):
            periods.append(
                FreeBusyPeriodSpec(
                    start=start,
                    duration_seconds=draw(_FB_DUR_SECS_ST),
                    fbtype=fbtype,
                )
            )
        else:
            delta_m = draw(_FB_DELTA_M_ST)
            periods.append(
                FreeBusyPeriodSpec(
                    start=start,
                    end=TimeSpec(
                        kind="utc", value=start.value + timedelta(minutes=delta_m)
                    ),
                    fbtype=fbtype,
                )
            )
    dtstart = None
    dtend = None
    if draw(_BOOL):
        dtstart = TimeSpec(kind="utc", value=_wall_dt(base, 0))
        dtend = TimeSpec(kind="utc", value=_wall_dt(base, 23))
    return ResourceSpec(
        freebusy=(
            FreeBusyComponentSpec(
                uid=uid, periods=tuple(periods), dtstart=dtstart, dtend=dtend
            ),
        )
    )


def _draw_noise_resource(draw: st.DrawFn, base: date, uid: str) -> ResourceSpec:
    kind = draw(_NOISE_KIND_ST)
    start = _draw_timespec_on(draw, base, kind="utc", day_offset_st=_DAY_OFFSET_0_2_ST)
    assert isinstance(start.value, datetime)
    end = (
        TimeSpec(kind="utc", value=start.value + timedelta(hours=1))
        if kind == "VTODO"
        else None
    )
    return ResourceSpec(
        noise=(NoiseComponentSpec(kind=kind, uid=uid, dtstart=start, end=end),)
    )


@st.composite
def _resource_list_strategy(
    draw: st.DrawFn, base: date, *, max_items: int = 5
) -> tuple[ResourceSpec, ...]:
    n = draw(st.integers(min_value=0, max_value=max_items))
    items: list[ResourceSpec] = []
    for idx in range(n):
        uid = f"pbt-{idx}"
        choice = draw(_RES_CHOICE_ST)
        if choice == "single":
            items.append(_draw_single_event_resource(draw, base, uid))
        elif choice == "recurring":
            items.append(_draw_recurring_event_resource(draw, base, uid))
        elif choice == "vfreebusy":
            items.append(_draw_vfreebusy_resource(draw, base, uid))
        else:
            items.append(_draw_noise_resource(draw, base, uid))
    return tuple(items)


@pytest.mark.spec_invariant("I-FREEBUSY-001")
@given(data=st.data())
def test_pbt_free_busy_calendar_matches_clean_room_oracle(data: st.DataObject) -> None:
    """Differential PBT: single-collection VFREEBUSY rollup matches clean-room oracle."""
    base, win_start, win_end = data.draw(_window_strategy())
    default_tz_name = data.draw(st.sampled_from(_TZ_NAMES))
    resources = data.draw(_resource_list_strategy(base, max_items=5))
    ics_items = [_render_resource(res) for res in resources]
    time_range = TimeRange(start=format_utc(win_start), end=format_utc(win_end))
    ics_out = build_free_busy_calendar(
        ics_items,
        time_range,
        default_tz=resolve_tz(default_tz_name),
        now=win_start,
    )
    assert (
        _eval_oracle_rollup(
            [CollectionGroupSpec(default_tz_name=default_tz_name, resources=resources)],
            win_start,
            win_end,
            ics_out,
        )
        == []
    )


@pytest.mark.spec_invariant("I-FREEBUSY-001")
@given(data=st.data())
def test_pbt_free_busy_rollup_multi_timezone_groups(data: st.DataObject) -> None:
    """Differential PBT: multi-collection rollup resolves floating/DATE per group tz and coalesces globally."""
    base, win_start, win_end = data.draw(_window_strategy())
    group_count = data.draw(st.integers(min_value=1, max_value=3))
    groups = [
        CollectionGroupSpec(
            default_tz_name=data.draw(st.sampled_from(_TZ_NAMES)),
            resources=data.draw(_resource_list_strategy(base, max_items=3)),
        )
        for _ in range(group_count)
    ]
    time_range = TimeRange(start=format_utc(win_start), end=format_utc(win_end))
    ics_out = build_free_busy_calendar_rollup(
        [
            ([_render_resource(r) for r in g.resources], resolve_tz(g.default_tz_name))
            for g in groups
        ],
        time_range,
        now=win_start,
    )
    assert _eval_oracle_rollup(groups, win_start, win_end, ics_out) == []


@pytest.mark.spec_invariant("I-FREEBUSY-001")
@given(
    base=st.sampled_from(_BASE_DATES),
    tz_name=st.sampled_from(_TZ_NAMES),
    intervals=st.lists(
        st.tuples(
            st.integers(min_value=0, max_value=48),
            st.integers(min_value=1, max_value=8),
            st.sampled_from(("BUSY", "BUSY-TENTATIVE", "BUSY-UNAVAILABLE", "FREE")),
        ),
        min_size=1,
        max_size=10,
    ),
)
def test_pbt_free_busy_adjacent_overlapping_and_fbtype_coalescing(
    base: date,
    tz_name: str,
    intervals: list[tuple[int, int, InputFbType]],
) -> None:
    """Differential PBT: adjacent/overlapping intervals coalesce per FBTYPE and mix VEVENT/VFREEBUSY."""
    win_start = datetime(base.year, base.month, base.day, 0, 0, tzinfo=UTC)
    win_end = win_start + timedelta(hours=36)
    resources: list[ResourceSpec] = []
    for idx, (offset_q, len_q, fbtype) in enumerate(intervals):
        start_dt = win_start + timedelta(minutes=offset_q * 30 - 120)
        end_dt = start_dt + timedelta(minutes=len_q * 30)
        start_spec = TimeSpec(kind="utc", value=start_dt.replace(tzinfo=None))
        end_spec = TimeSpec(kind="utc", value=end_dt.replace(tzinfo=None))
        if fbtype in ("BUSY", "BUSY-TENTATIVE") and idx % 2 == 0:
            ev = EventSpec(
                uid=f"mix-{idx}",
                dtstart=start_spec,
                dtend=end_spec,
                status="TENTATIVE" if fbtype == "BUSY-TENTATIVE" else "CONFIRMED",
            )
            resources.append(ResourceSpec(events=(ev,)))
        else:
            resources.append(
                ResourceSpec(
                    freebusy=(
                        FreeBusyComponentSpec(
                            uid=f"mix-{idx}",
                            periods=(
                                FreeBusyPeriodSpec(
                                    start=start_spec, end=end_spec, fbtype=fbtype
                                ),
                            ),
                        ),
                    )
                )
            )
    time_range = TimeRange(start=format_utc(win_start), end=format_utc(win_end))
    ics_out = build_free_busy_calendar(
        [_render_resource(r) for r in resources],
        time_range,
        default_tz=resolve_tz(tz_name),
        now=win_start,
    )
    assert (
        _eval_oracle_rollup(
            [CollectionGroupSpec(default_tz_name=tz_name, resources=tuple(resources))],
            win_start,
            win_end,
            ics_out,
        )
        == []
    )
