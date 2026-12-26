"""Differential Hypothesis PBT suite for RFC 4791 §7.5, §9.7.5, §9.8, and §9.9.

Compares `icaldav`'s `calendar-query` filter evaluation (both direct engine
calls and live HTTP/XML wire REPORTs via `CalDavWireBridge`) against the
clean-room brute-force reference evaluator in `calendar_query_oracle.py`.
Known DST `DURATION` defects discovered by this suite are tracked in #393;
the `icaldav` engine defects are pinned below with `@pytest.mark.xfail(strict=True)`
and affected DST cells (including upstream `ical` quirks) are filtered out of
randomized runs.
"""

from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta, timezone, tzinfo
from typing import Literal
from xml.sax.saxutils import escape, quoteattr
from zoneinfo import ZoneInfo

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

from icaldav.engine.filter import (
    CompFilter,
    ParamFilter,
    PropFilter,
    TextMatch,
    TimeRange,
    matches_comp_filter,
)

from .caldav_bridge import (
    CalDavWireBridge,
    StoreBackend,
    parse_http_status_code,
    parse_multistatus_verbatim,
)
from .calendar_query_oracle import (
    AlarmSpec,
    AttendeeSpec,
    DtSpec,
    DurationSpec,
    EventSpec,
    FreeBusyPeriodSpec,
    FreeBusySpec,
    JournalSpec,
    RecurrenceSpec,
    TimeRangeSpec,
    TodoSpec,
    add_duration_utc,
    all_instance_starts,
    build_vtimezone_vcal,
    event_body_lines,
    expand_starts,
    is_ambiguous_or_nonexistent,
    oracle_effective_end_overlaps,
    oracle_event_valarm_overlaps,
    oracle_param_text_match,
    oracle_prop_text_match,
    oracle_prop_time_range_overlaps,
    oracle_text_match,
    oracle_todo_valarm_overlaps,
    oracle_vevent_overlaps,
    oracle_vfreebusy_overlaps,
    oracle_vjournal_overlaps,
    oracle_vtodo_overlaps,
    serialize_event,
    serialize_freebusy,
    serialize_journal,
    serialize_todo,
    wrap_vcalendar,
)
from .wire_helpers import ICS_HEADERS, XML_HEADERS

_TZ_LOOKUP: dict[str, tzinfo] = {
    "UTC": UTC,
    "-//Spec//Minus0500": timezone(timedelta(hours=-5)),
    "-//Spec//Plus0530": timezone(timedelta(hours=5, minutes=30)),
    "-//Spec//Plus0900": timezone(timedelta(hours=9)),
    "America/New_York": ZoneInfo("America/New_York"),
    "Europe/Berlin": ZoneInfo("Europe/Berlin"),
}

_TZID_NAMES = tuple(_TZ_LOOKUP)
_NON_UTC_TZIDS = tuple(k for k in _TZ_LOOKUP if k != "UTC")
_DST_SENSITIVE_DATES = (
    date(2026, 3, 7),
    date(2026, 3, 8),  # America/New_York spring forward
    date(2026, 3, 28),
    date(2026, 3, 29),  # Europe/Berlin spring forward
    date(2026, 7, 15),
    date(2026, 10, 25),  # Europe/Berlin fall back
    date(2026, 10, 31),
    date(2026, 11, 1),  # America/New_York fall back
)
_HOURS = (0, 4, 6, 9, 12, 15, 18, 21, 23)


def _naive_wall_dt(d: date, hour: int, minute: int = 0) -> datetime:
    """Build a naive iCalendar wall-clock datetime (floating or pending TZID binding)."""
    return datetime(d.year, d.month, d.day, hour, minute, 0, tzinfo=UTC).replace(
        tzinfo=None
    )


def _date_strategy() -> st.SearchStrategy[date]:
    return st.one_of(
        st.sampled_from(_DST_SENSITIVE_DATES),
        st.dates(min_value=date(2026, 7, 10), max_value=date(2026, 7, 20)),
    )


def _safe_naive_dt_strategy() -> st.SearchStrategy[datetime]:
    return st.builds(
        _naive_wall_dt,
        _date_strategy(),
        st.sampled_from(_HOURS),
        st.sampled_from((0, 30)),
    )


def _aware_utc_dt_strategy() -> st.SearchStrategy[datetime]:
    return st.builds(lambda dt: dt.replace(tzinfo=UTC), _safe_naive_dt_strategy())


def _dt_spec_strategy(*, allow_date: bool = True) -> st.SearchStrategy[DtSpec]:
    choices: list[st.SearchStrategy[DtSpec]] = [
        st.builds(lambda dt: DtSpec(dt, "UTC"), _aware_utc_dt_strategy()),
        st.builds(lambda dt: DtSpec(dt, None), _safe_naive_dt_strategy()),
        st.builds(
            lambda dt, tzid: DtSpec(dt, tzid),
            _safe_naive_dt_strategy(),
            st.sampled_from(_NON_UTC_TZIDS),
        ),
    ]
    if allow_date:
        choices.append(st.builds(lambda d: DtSpec(d, None), _date_strategy()))
    return st.one_of(*choices)


def _dt_has_dst_ambiguity(dt: DtSpec | None, default_tz: tzinfo) -> bool:
    """Return True if a non-UTC `DATE-TIME` lands in a DST gap or fall-back fold."""
    if dt is None or not isinstance(dt.value, datetime):
        return False
    if dt.tzid == "UTC" or dt.value.tzinfo is not None:
        return False
    tz = _TZ_LOOKUP[dt.tzid] if dt.tzid is not None else default_tz
    return is_ambiguous_or_nonexistent(dt.value, tz)


def _duration_crosses_dst_offset(
    inst_start: DtSpec, dur: DurationSpec, default_tz: tzinfo
) -> bool:
    """Return True when `inst_start + dur` differs between nominal/wall and elapsed UTC."""
    nominal_utc = add_duration_utc(inst_start, dur, default_tz, _TZ_LOOKUP)
    elapsed_utc = inst_start.resolve_utc(default_tz, _TZ_LOOKUP) + dur.as_timedelta()
    return nominal_utc != elapsed_utc


def _is_known_dst_duration_gap(
    starts: list[DtSpec],
    dur: DurationSpec | None,
    default_tz: tzinfo,
    *,
    is_todo: bool,
) -> bool:
    """Return True for DST `comp-filter` `DURATION` cells tracked under #393."""
    if dur is None or not dur.is_positive():
        return False
    for s in starts:
        # todo_overlaps adds elapsed UTC for DATE/floating/TZID P1D; ical.Event.end only for TZID P1D.
        if (is_todo or (not s.is_date and s.tzid is not None)) and (
            _duration_crosses_dst_offset(s, dur, default_tz)
        ):
            return True
        if not s.is_date and s.tzid is None and dur.seconds > 0:
            # Upstream ical adds exact durations on floating DATE-TIME in wall clock.
            wall_end = s.shift(dur.as_timedelta()).resolve_utc(default_tz, _TZ_LOOKUP)
            elapsed_end = s.resolve_utc(default_tz, _TZ_LOOKUP) + dur.as_timedelta()
            if wall_end != elapsed_end:
                return True
    return False


def _is_known_prop_filter_dst_gap(
    dtstart: DtSpec,
    dur: DurationSpec | None,
    default_tz: tzinfo,
    target_prop: str,
) -> bool:
    """Return True for DST `prop-filter` effective `DTEND`/`DUE` cells tracked under #393."""
    if dur is None or target_prop not in ("DTEND", "DUE"):
        return False
    if dtstart.is_date or dur.seconds == 0:
        return False
    # filter.py _effective_end_time uses wall-clock addition on floating and TZID exact durations.
    wall_end = dtstart.shift(dur.as_timedelta()).resolve_utc(default_tz, _TZ_LOOKUP)
    elapsed_end = dtstart.resolve_utc(default_tz, _TZ_LOOKUP) + dur.as_timedelta()
    return wall_end != elapsed_end


def _time_range_around(anchor_utc: datetime) -> st.SearchStrategy[TimeRangeSpec]:
    """Bias bounds near `anchor_utc` so half-open and DST boundary equalities hit frequently."""
    offsets_h = st.sampled_from(
        (-48, -25, -24, -23, -2, -1, 0, 1, 2, 23, 24, 25, 46, 48)
    )

    @st.composite
    def _build(draw: st.DrawFn) -> TimeRangeSpec:
        mode = draw(st.sampled_from(("closed", "closed", "start_only", "end_only")))
        if mode == "start_only":
            return TimeRangeSpec(anchor_utc + timedelta(hours=draw(offsets_h)), None)
        if mode == "end_only":
            return TimeRangeSpec(None, anchor_utc + timedelta(hours=draw(offsets_h)))
        a = draw(offsets_h)
        span = draw(st.sampled_from((1, 2, 6, 12, 24, 48, 72)))
        return TimeRangeSpec(
            anchor_utc + timedelta(hours=a),
            anchor_utc + timedelta(hours=a + span),
        )

    return _build()


def _to_engine_tr(tr: TimeRangeSpec) -> TimeRange:
    start, end = tr.format_attrs()
    return TimeRange(start=start, end=end)


def _alarm_strategy(*, allow_end: bool = True) -> st.SearchStrategy[AlarmSpec]:
    rel_opts = ("START", "END") if allow_end else ("START",)

    @st.composite
    def _build(draw: st.DrawFn) -> AlarmSpec:
        is_abs = draw(st.booleans())
        repeat = draw(st.sampled_from((0, 0, 1, 2, 3)))
        rep_dur = (
            draw(
                st.sampled_from(
                    (timedelta(minutes=15), timedelta(hours=1), timedelta(hours=6))
                )
            )
            if repeat > 0
            else None
        )
        if is_abs:
            return AlarmSpec(
                trigger_abs=draw(_aware_utc_dt_strategy()),
                repeat=repeat,
                repeat_duration=rep_dur,
            )
        rel_trigger = draw(
            st.sampled_from(
                (
                    timedelta(hours=-2),
                    timedelta(minutes=-30),
                    timedelta(0),
                    timedelta(minutes=30),
                    timedelta(hours=2),
                )
            )
        )
        return AlarmSpec(
            trigger_rel=rel_trigger,
            related=draw(st.sampled_from(rel_opts)),
            repeat=repeat,
            repeat_duration=rep_dur,
        )

    return _build()


@st.composite
def _recurrence_strategy(
    draw: st.DrawFn,
    base: DtSpec,
    default_tz: tzinfo,
    *,
    allow_override_tz: bool,
) -> RecurrenceSpec | None:
    if not draw(st.booleans()):
        return None
    freq = draw(st.sampled_from(("DAILY", "WEEKLY")))
    count = draw(st.integers(min_value=2, max_value=4))
    interval = draw(st.sampled_from((1, 2)))
    step_days = 1 if freq == "DAILY" else 7
    rule_starts = [
        base.shift(timedelta(days=i * step_days * interval)) for i in range(count)
    ]
    exdates: tuple[DtSpec, ...] = ()
    if draw(st.booleans()):
        exdates = (rule_starts[draw(st.integers(min_value=0, max_value=count - 1))],)
    rdates: tuple[DtSpec, ...] = ()
    if draw(st.booleans()):
        rdates = (base.shift(timedelta(days=draw(st.sampled_from((3, 5, 10))))),)
    override_idx: int | None = None
    override_shift = timedelta(0)
    override_tzid: str | None = None
    if draw(st.booleans()):
        override_idx = draw(st.integers(min_value=0, max_value=count - 1))
        override_shift = draw(
            st.sampled_from((timedelta(days=-2), timedelta(days=1), timedelta(days=3)))
        )
        if allow_override_tz and not base.is_date and draw(st.booleans()):
            override_tzid = draw(st.sampled_from(_TZID_NAMES))
    rec = RecurrenceSpec(
        freq=freq,
        count=count,
        interval=interval,
        rdates=rdates,
        exdates=exdates,
        override_index=override_idx,
        override_shift=override_shift,
        override_tzid=override_tzid,
    )
    _, override = expand_starts(base, rec, default_tz, _TZ_LOOKUP)
    if override is not None and _dt_has_dst_ambiguity(override[1], default_tz):
        return None
    return rec


def _safe_event_duration(draw: st.DrawFn, dtstart: DtSpec) -> DurationSpec:
    if dtstart.is_date:
        return draw(st.sampled_from((DurationSpec(days=1), DurationSpec(days=2))))
    return draw(
        st.sampled_from(
            (
                DurationSpec(seconds=1800),
                DurationSpec(seconds=3 * 3600),
                DurationSpec(days=1),
                DurationSpec(seconds=24 * 3600),
            )
        )
    )


@st.composite
def _event_case_strategy(draw: st.DrawFn) -> tuple[EventSpec, TimeRangeSpec, str]:
    default_tzid = draw(st.sampled_from(_TZID_NAMES))
    default_tz = _TZ_LOOKUP[default_tzid]
    dtstart = draw(_dt_spec_strategy())
    row = draw(st.sampled_from(("dtend", "dur_pos", "dur_zero", "none")))
    dtend: DtSpec | None = None
    duration: DurationSpec | None = None
    if row == "dtend":
        if dtstart.is_date:
            dtend = dtstart.shift(timedelta(days=draw(st.sampled_from((1, 2, 3)))))
        else:
            dtend = dtstart.shift(
                draw(
                    st.sampled_from(
                        (timedelta(minutes=30), timedelta(hours=2), timedelta(days=1))
                    )
                )
            )
    elif row == "dur_pos":
        duration = _safe_event_duration(draw, dtstart)
    elif row == "dur_zero":
        duration = DurationSpec()
    rec = draw(_recurrence_strategy(dtstart, default_tz, allow_override_tz=True))
    starts = all_instance_starts(dtstart, rec, default_tz, _TZ_LOOKUP)
    if (
        _dt_has_dst_ambiguity(dtend, default_tz)
        or any(_dt_has_dst_ambiguity(s, default_tz) for s in starts)
        or _is_known_dst_duration_gap(starts, duration, default_tz, is_todo=False)
    ):
        duration = None
        dtend = None
    spec = EventSpec(
        uid="evt-pbt-1",
        dtstart=dtstart,
        dtend=dtend,
        duration=duration,
        recurrence=rec,
    )
    anchor_utc = dtstart.resolve_utc(default_tz, _TZ_LOOKUP)
    tr = draw(_time_range_around(anchor_utc))
    return spec, tr, default_tzid


def _draw_dated_todo_fields(
    draw: st.DrawFn,
    row: str,
    default_tz: tzinfo,
) -> tuple[DtSpec, DurationSpec | None, DtSpec | None, RecurrenceSpec | None]:
    dtstart = draw(_dt_spec_strategy())
    duration: DurationSpec | None = None
    due: DtSpec | None = None
    if row == "start_dur":
        duration = (
            draw(st.sampled_from((DurationSpec(days=1), DurationSpec(days=2))))
            if dtstart.is_date
            else draw(
                st.sampled_from(
                    (
                        DurationSpec(),
                        DurationSpec(seconds=1800),
                        DurationSpec(seconds=3 * 3600),
                        DurationSpec(days=1),
                    )
                )
            )
        )
    elif row == "start_due":
        due = (
            dtstart.shift(timedelta(days=draw(st.sampled_from((0, 1, 2)))))
            if dtstart.is_date
            else dtstart.shift(
                draw(st.sampled_from((timedelta(0), timedelta(hours=2))))
            )
        )
    rec = draw(_recurrence_strategy(dtstart, default_tz, allow_override_tz=False))
    starts = all_instance_starts(dtstart, rec, default_tz, _TZ_LOOKUP)
    # Exclude DST gap/fold starts and #393 DST DURATION cells across *all* instances.
    if _dt_has_dst_ambiguity(due, default_tz) or any(
        _dt_has_dst_ambiguity(s, default_tz) for s in starts
    ):
        due = None
        duration = None
        rec = None
    elif _is_known_dst_duration_gap(starts, duration, default_tz, is_todo=True):
        duration = None
    return dtstart, duration, due, rec


@st.composite
def _todo_case_strategy(draw: st.DrawFn) -> tuple[TodoSpec, TimeRangeSpec, str]:
    default_tzid = draw(st.sampled_from(_TZID_NAMES))
    default_tz = _TZ_LOOKUP[default_tzid]
    row = draw(
        st.sampled_from(
            (
                "start_dur",
                "start_due",
                "start_only",
                "due_only",
                "comp_cre",
                "comp_only",
                "cre_only",
                "empty",
            )
        )
    )
    dtstart: DtSpec | None = None
    duration: DurationSpec | None = None
    due: DtSpec | None = None
    completed: DtSpec | None = None
    created: DtSpec | None = None
    rec: RecurrenceSpec | None = None
    anchor_utc = datetime(2026, 7, 15, 12, 0, tzinfo=UTC)

    if row in ("start_dur", "start_due", "start_only"):
        dtstart, duration, due, rec = _draw_dated_todo_fields(draw, row, default_tz)
        anchor_utc = dtstart.resolve_utc(default_tz, _TZ_LOOKUP)
        # RFC 4791 §9.9 rows 1–3 have '*' for COMPLETED/CREATED.
        if draw(st.booleans()):
            completed = DtSpec(draw(_aware_utc_dt_strategy()), "UTC")
        if draw(st.booleans()):
            created = DtSpec(draw(_aware_utc_dt_strategy()), "UTC")
    elif row == "due_only":
        due = draw(_dt_spec_strategy())
        anchor_utc = due.resolve_utc(default_tz, _TZ_LOOKUP)
    elif row in ("comp_cre", "comp_only", "cre_only"):
        if row in ("comp_cre", "comp_only"):
            completed = DtSpec(draw(_aware_utc_dt_strategy()), "UTC")
            anchor_utc = completed.resolve_utc(default_tz, _TZ_LOOKUP)
        if row in ("comp_cre", "cre_only"):
            created = DtSpec(draw(_aware_utc_dt_strategy()), "UTC")
            anchor_utc = created.resolve_utc(default_tz, _TZ_LOOKUP)

    spec = TodoSpec(
        uid="todo-pbt-1",
        dtstart=dtstart,
        duration=duration,
        due=due,
        completed=completed,
        created=created,
        recurrence=rec,
    )
    tr = draw(_time_range_around(anchor_utc))
    return spec, tr, default_tzid


@st.composite
def _journal_case_strategy(draw: st.DrawFn) -> tuple[JournalSpec, TimeRangeSpec, str]:
    default_tzid = draw(st.sampled_from(_TZID_NAMES))
    default_tz = _TZ_LOOKUP[default_tzid]
    has_start = draw(st.sampled_from((True, True, False)))
    if has_start:
        dtstart = draw(_dt_spec_strategy())
        rec = draw(_recurrence_strategy(dtstart, default_tz, allow_override_tz=False))
        starts = all_instance_starts(dtstart, rec, default_tz, _TZ_LOOKUP)
        if any(_dt_has_dst_ambiguity(s, default_tz) for s in starts):
            rec = None
        anchor_utc = dtstart.resolve_utc(default_tz, _TZ_LOOKUP)
    else:
        dtstart = None
        rec = None
        anchor_utc = datetime(2026, 7, 15, 12, 0, tzinfo=UTC)
    spec = JournalSpec(uid="jnl-pbt-1", dtstart=dtstart, recurrence=rec)
    tr = draw(_time_range_around(anchor_utc))
    return spec, tr, default_tzid


def _draw_freebusy_periods(
    draw: st.DrawFn,
    anchor: datetime,
    *,
    min_size: int,
    max_size: int,
) -> list[FreeBusyPeriodSpec]:
    fbtypes = (None, "FREE", "BUSY", "BUSY-UNAVAILABLE", "BUSY-TENTATIVE")
    n_periods = draw(st.integers(min_value=min_size, max_value=max_size))
    periods: list[FreeBusyPeriodSpec] = []
    for _ in range(n_periods):
        p_start = anchor + timedelta(hours=draw(st.sampled_from((-12, -2, 0, 2, 12))))
        p_dur = draw(st.sampled_from((timedelta(minutes=30), timedelta(hours=2))))
        use_end = draw(st.booleans())
        periods.append(
            FreeBusyPeriodSpec(
                start=p_start,
                end=p_start + p_dur if use_end else None,
                duration=None if use_end else p_dur,
                fbtype=draw(st.sampled_from(fbtypes)),
            )
        )
    return periods


@st.composite
def _freebusy_case_strategy(draw: st.DrawFn) -> tuple[FreeBusySpec, TimeRangeSpec]:
    row = draw(st.sampled_from(("start_end", "periods_only", "empty", "start_only")))
    anchor = draw(_aware_utc_dt_strategy())
    dur = draw(st.sampled_from((None, timedelta(hours=5), timedelta(days=2))))
    dtstart: datetime | None = None
    dtend: datetime | None = None
    periods: list[FreeBusyPeriodSpec] = []
    if row == "start_end":
        dtstart = anchor
        dtend = anchor + draw(
            st.sampled_from(
                (timedelta(minutes=30), timedelta(hours=2), timedelta(days=1))
            )
        )
        if draw(st.booleans()):
            periods = _draw_freebusy_periods(draw, anchor, min_size=1, max_size=1)
    elif row == "start_only":
        dtstart = anchor
        periods = _draw_freebusy_periods(draw, anchor, min_size=1, max_size=2)
    elif row == "periods_only":
        periods = _draw_freebusy_periods(draw, anchor, min_size=1, max_size=3)
    spec = FreeBusySpec(
        uid="fb-pbt-1",
        dtstart=dtstart,
        dtend=dtend,
        duration=dur,
        periods=tuple(periods),
    )
    return spec, draw(_time_range_around(anchor))


# Safe text alphabets free of RFC 5545 backslash/comma/semicolon/CRLF delimiters;
# include ASCII case-boundary chars (@ [ ` {), non-ASCII UTF-8, and XML-special chars.
# RFC 5545 QSAFE-CHAR forbids double quotes inside quoted parameter values.
_PARAM_TEXT_CHARS = "abABzZ09@[]`{} _-&<>'" "éÉßΩω" "東京" "📅"
_TEXT_CHARS = _PARAM_TEXT_CHARS + '"'
_PARAM_TEXT_STR = st.text(alphabet=_PARAM_TEXT_CHARS, max_size=12)
_TEXT_STR = st.text(alphabet=_TEXT_CHARS, max_size=12)
_COLLATIONS = (None, "i;ascii-casemap", "i;octet", "default")


@pytest.mark.spec_invariant("I-QUERY-004")
@given(data=_event_case_strategy())
def test_vevent_time_range_differential(
    data: tuple[EventSpec, TimeRangeSpec, str],
) -> None:
    """Differential test: VEVENT §9.9 overlap table (all 5 rows, recurrence, DST)."""
    spec, tr, default_tzid = data
    default_tz = _TZ_LOOKUP[default_tzid]
    ics = serialize_event(spec, default_tz, _TZ_LOOKUP)
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[CompFilter(name="VEVENT", time_range=_to_engine_tr(tr))],
    )
    expected = oracle_vevent_overlaps(spec, tr, default_tz, _TZ_LOOKUP)
    actual = matches_comp_filter(ics, cf, default_tz=default_tz)
    assert actual == expected, f"tz={default_tzid} tr={tr} spec={spec}\n{ics}"


@pytest.mark.spec_invariant("I-QUERY-004")
@given(
    default_tzid=st.sampled_from(_TZID_NAMES),
    s1=_dt_spec_strategy(),
    s2=_dt_spec_strategy(),
    offset_h=st.sampled_from((-24, -1, 0, 1, 24)),
    span_h=st.sampled_from((1, 12, 24)),
)
def test_multi_component_vevent_time_range_differential(
    default_tzid: str,
    s1: DtSpec,
    s2: DtSpec,
    offset_h: int,
    span_h: int,
) -> None:
    """Differential test: two distinct VEVENTs in one resource exercise single-candidate matching."""
    default_tz = _TZ_LOOKUP[default_tzid]
    e1 = EventSpec(uid="multi-1", dtstart=s1, comments=("alpha",))
    e2 = EventSpec(uid="multi-2", dtstart=s2, comments=("beta",))
    tzids: set[str] = set()
    body = event_body_lines(e1, tzids, default_tz, _TZ_LOOKUP) + event_body_lines(
        e2, tzids, default_tz, _TZ_LOOKUP
    )
    ics = wrap_vcalendar(tzids, body)
    anchor_utc = s1.resolve_utc(default_tz, _TZ_LOOKUP)
    tr = TimeRangeSpec(
        anchor_utc + timedelta(hours=offset_h),
        anchor_utc + timedelta(hours=offset_h + span_h),
    )
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=_to_engine_tr(tr),
                prop_filters=[PropFilter(name="COMMENT", text_match=TextMatch("beta"))],
            )
        ],
    )
    # Only e2 carries COMMENT:beta, so e1 overlapping `tr` must NOT cause a match.
    expected = oracle_vevent_overlaps(e2, tr, default_tz, _TZ_LOOKUP)
    assert matches_comp_filter(ics, cf, default_tz=default_tz) == expected


@pytest.mark.spec_invariant("I-QUERY-004")
@given(data=_todo_case_strategy())
def test_vtodo_time_range_differential(
    data: tuple[TodoSpec, TimeRangeSpec, str],
) -> None:
    """Differential test: VTODO §9.9 overlap table (all 8 rows, recurrence, DST)."""
    spec, tr, default_tzid = data
    default_tz = _TZ_LOOKUP[default_tzid]
    ics = serialize_todo(spec, default_tz, _TZ_LOOKUP)
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[CompFilter(name="VTODO", time_range=_to_engine_tr(tr))],
    )
    expected = oracle_vtodo_overlaps(spec, tr, default_tz, _TZ_LOOKUP)
    actual = matches_comp_filter(ics, cf, default_tz=default_tz)
    assert actual == expected, f"tz={default_tzid} tr={tr} spec={spec}\n{ics}"


@pytest.mark.spec_invariant("I-QUERY-004")
@given(data=_journal_case_strategy())
def test_vjournal_time_range_differential(
    data: tuple[JournalSpec, TimeRangeSpec, str],
) -> None:
    """Differential test: VJOURNAL §9.9 overlap table (all 3 rows, recurrence, DST)."""
    spec, tr, default_tzid = data
    default_tz = _TZ_LOOKUP[default_tzid]
    ics = serialize_journal(spec, default_tz, _TZ_LOOKUP)
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[CompFilter(name="VJOURNAL", time_range=_to_engine_tr(tr))],
    )
    expected = oracle_vjournal_overlaps(spec, tr, default_tz, _TZ_LOOKUP)
    actual = matches_comp_filter(ics, cf, default_tz=default_tz)
    assert actual == expected, f"tz={default_tzid} tr={tr} spec={spec}\n{ics}"


@pytest.mark.spec_invariant("I-QUERY-004")
@given(data=_freebusy_case_strategy())
def test_vfreebusy_time_range_differential(
    data: tuple[FreeBusySpec, TimeRangeSpec],
) -> None:
    """Differential test: VFREEBUSY §9.9 overlap table (all 3 rows, DURATION ignored, FBTYPEs)."""
    spec, tr = data
    ics = serialize_freebusy(spec)
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[CompFilter(name="VFREEBUSY", time_range=_to_engine_tr(tr))],
    )
    expected = oracle_vfreebusy_overlaps(spec, tr)
    actual = matches_comp_filter(ics, cf, default_tz=UTC)
    assert actual == expected, f"tr={tr} spec={spec}\n{ics}"


@pytest.mark.spec_invariant("I-QUERY-004")
@given(
    event_data=_event_case_strategy(),
    alarms=st.lists(_alarm_strategy(), min_size=1, max_size=2),
)
def test_vevent_valarm_time_range_differential(
    event_data: tuple[EventSpec, TimeRangeSpec, str],
    alarms: list[AlarmSpec],
) -> None:
    """Differential test: VALARM §9.9 trigger overlap on VEVENT (relative, absolute, repeat, recurrence)."""
    base_spec, tr, default_tzid = event_data
    spec = replace(base_spec, alarms=tuple(alarms))
    default_tz = _TZ_LOOKUP[default_tzid]
    ics = serialize_event(spec, default_tz, _TZ_LOOKUP)
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                comp_filters=[CompFilter(name="VALARM", time_range=_to_engine_tr(tr))],
            )
        ],
    )
    expected = oracle_event_valarm_overlaps(spec, tr, default_tz, _TZ_LOOKUP)
    actual = matches_comp_filter(ics, cf, default_tz=default_tz)
    assert actual == expected, f"tz={default_tzid} tr={tr} spec={spec}\n{ics}"


@pytest.mark.spec_invariant("I-QUERY-004")
@given(
    todo_data=_todo_case_strategy(),
    alarms=st.lists(_alarm_strategy(), min_size=1, max_size=2),
)
def test_vtodo_valarm_time_range_differential(
    todo_data: tuple[TodoSpec, TimeRangeSpec, str],
    alarms: list[AlarmSpec],
) -> None:
    """Differential test: VALARM §9.9 trigger overlap on VTODO (dated/undated, START/END, repeat)."""
    base_spec, tr, default_tzid = todo_data
    spec = replace(base_spec, alarms=tuple(alarms))
    default_tz = _TZ_LOOKUP[default_tzid]
    ics = serialize_todo(spec, default_tz, _TZ_LOOKUP)
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VTODO",
                comp_filters=[CompFilter(name="VALARM", time_range=_to_engine_tr(tr))],
            )
        ],
    )
    expected = oracle_todo_valarm_overlaps(spec, tr, default_tz, _TZ_LOOKUP)
    actual = matches_comp_filter(ics, cf, default_tz=default_tz)
    assert actual == expected, f"tz={default_tzid} tr={tr} spec={spec}\n{ics}"


def _draw_prop_filter_range(
    anchor_utc: datetime, offset_h: int, span_h: int
) -> TimeRangeSpec:
    return TimeRangeSpec(
        anchor_utc + timedelta(hours=offset_h),
        anchor_utc + timedelta(hours=offset_h + span_h),
    )


def _eval_prop_filter_expected(
    dtstart: DtSpec,
    dur: DurationSpec | None,
    target_prop: str,
    effective_end_prop: str,
    prop_map: dict[str, DtSpec | None],
    tr: TimeRangeSpec,
    default_tz: tzinfo,
) -> bool:
    if target_prop == effective_end_prop and dur is not None:
        end_utc = add_duration_utc(dtstart, dur, default_tz, _TZ_LOOKUP)
        date_end = (
            dtstart.shift(timedelta(days=dur.days + 1)).resolve_utc(
                default_tz, _TZ_LOOKUP
            )
            if dtstart.is_date
            else None
        )
        return oracle_effective_end_overlaps(end_utc, dtstart.is_date, date_end, tr)
    return oracle_prop_time_range_overlaps(
        prop_map[target_prop], tr, default_tz, _TZ_LOOKUP
    )


@pytest.mark.spec_invariant("I-QUERY-004")
@given(
    default_tzid=st.sampled_from(_TZID_NAMES),
    dtstart=_dt_spec_strategy(),
    has_explicit_end=st.booleans(),
    target_prop=st.sampled_from(
        ("DTSTART", "DTEND", "DTSTAMP", "CREATED", "LAST-MODIFIED")
    ),
    offset_h=st.sampled_from((-25, -24, -1, 0, 1, 2, 3, 23, 24, 48)),
    span_h=st.sampled_from((1, 12, 24)),
)
def test_vevent_prop_filter_time_range_differential(
    default_tzid: str,
    dtstart: DtSpec,
    has_explicit_end: bool,
    target_prop: str,
    offset_h: int,
    span_h: int,
) -> None:
    """Differential test: VEVENT prop-filter time-range across all 5 applicable §9.9 properties."""
    default_tz = _TZ_LOOKUP[default_tzid]
    dur = (
        None
        if has_explicit_end
        else (DurationSpec(days=1) if dtstart.is_date else DurationSpec(seconds=7200))
    )
    assume(not _is_known_prop_filter_dst_gap(dtstart, dur, default_tz, target_prop))
    dtend = (
        dtstart.shift(timedelta(days=1))
        if (has_explicit_end and dtstart.is_date)
        else (dtstart.shift(timedelta(hours=2)) if has_explicit_end else None)
    )
    assume(not _dt_has_dst_ambiguity(dtend, default_tz))
    stamp = datetime(2026, 7, 15, 10, 0, tzinfo=UTC)
    created = DtSpec(datetime(2026, 7, 14, 12, 0, tzinfo=UTC), "UTC")
    last_mod = DtSpec(datetime(2026, 7, 16, 12, 0, tzinfo=UTC), "UTC")
    spec = EventSpec(
        uid="pf-evt-1",
        dtstart=dtstart,
        dtend=dtend,
        duration=dur,
        created=created,
        last_modified=last_mod,
        dtstamp=stamp,
    )
    ics = serialize_event(spec, default_tz, _TZ_LOOKUP)
    tr = _draw_prop_filter_range(
        dtstart.resolve_utc(default_tz, _TZ_LOOKUP), offset_h, span_h
    )
    expected = _eval_prop_filter_expected(
        dtstart,
        dur,
        target_prop,
        "DTEND",
        {
            "DTSTART": dtstart,
            "DTEND": dtend,
            "DTSTAMP": DtSpec(stamp, "UTC"),
            "CREATED": created,
            "LAST-MODIFIED": last_mod,
        },
        tr,
        default_tz,
    )
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                prop_filters=[
                    PropFilter(name=target_prop, time_range=_to_engine_tr(tr))
                ],
            )
        ],
    )
    assert matches_comp_filter(ics, cf, default_tz=default_tz) == expected


@pytest.mark.spec_invariant("I-QUERY-004")
@given(
    default_tzid=st.sampled_from(_TZID_NAMES),
    dtstart=_dt_spec_strategy(),
    has_explicit_due=st.booleans(),
    target_prop=st.sampled_from(
        ("DTSTART", "DUE", "COMPLETED", "CREATED", "DTSTAMP", "LAST-MODIFIED")
    ),
    offset_h=st.sampled_from((-25, -24, -1, 0, 1, 2, 3, 23, 24, 48)),
    span_h=st.sampled_from((1, 12, 24)),
)
def test_vtodo_prop_filter_time_range_differential(
    default_tzid: str,
    dtstart: DtSpec,
    has_explicit_due: bool,
    target_prop: str,
    offset_h: int,
    span_h: int,
) -> None:
    """Differential test: VTODO prop-filter time-range across all 6 applicable §9.9 properties."""
    default_tz = _TZ_LOOKUP[default_tzid]
    dur = (
        None
        if has_explicit_due
        else (DurationSpec(days=1) if dtstart.is_date else DurationSpec(seconds=7200))
    )
    assume(not _is_known_prop_filter_dst_gap(dtstart, dur, default_tz, target_prop))
    due = (
        dtstart.shift(timedelta(days=1))
        if (has_explicit_due and dtstart.is_date)
        else (dtstart.shift(timedelta(hours=2)) if has_explicit_due else None)
    )
    assume(not _dt_has_dst_ambiguity(due, default_tz))
    stamp = datetime(2026, 7, 15, 10, 0, tzinfo=UTC)
    completed = DtSpec(datetime(2026, 7, 15, 18, 0, tzinfo=UTC), "UTC")
    created = DtSpec(datetime(2026, 7, 14, 12, 0, tzinfo=UTC), "UTC")
    last_mod = DtSpec(datetime(2026, 7, 16, 12, 0, tzinfo=UTC), "UTC")
    spec = TodoSpec(
        uid="pf-todo-1",
        dtstart=dtstart,
        duration=dur,
        due=due,
        completed=completed,
        created=created,
        last_modified=last_mod,
        dtstamp=stamp,
    )
    ics = serialize_todo(spec, default_tz, _TZ_LOOKUP)
    tr = _draw_prop_filter_range(
        dtstart.resolve_utc(default_tz, _TZ_LOOKUP), offset_h, span_h
    )
    expected = _eval_prop_filter_expected(
        dtstart,
        dur,
        target_prop,
        "DUE",
        {
            "DTSTART": dtstart,
            "DUE": due,
            "COMPLETED": completed,
            "CREATED": created,
            "DTSTAMP": DtSpec(stamp, "UTC"),
            "LAST-MODIFIED": last_mod,
        },
        tr,
        default_tz,
    )
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VTODO",
                prop_filters=[
                    PropFilter(name=target_prop, time_range=_to_engine_tr(tr))
                ],
            )
        ],
    )
    assert matches_comp_filter(ics, cf, default_tz=default_tz) == expected


def _tz_fixture_items(
    d: date,
    hour: int,
    active_tz: tzinfo,
    tr: TimeRangeSpec,
) -> dict[str, tuple[str, bytes, bool]]:
    floating_dt = DtSpec(_naive_wall_dt(d, hour), None)
    all_day = DtSpec(d, None)
    evt_float = EventSpec(
        uid="tz-ef", dtstart=floating_dt, duration=DurationSpec(seconds=3600)
    )
    evt_date = EventSpec(uid="tz-ed", dtstart=all_day)
    todo_float = TodoSpec(uid="tz-tf", dtstart=floating_dt)
    jnl_date = JournalSpec(uid="tz-jd", dtstart=all_day)
    return {
        "/cal/ef.ics": (
            "VEVENT",
            serialize_event(evt_float, active_tz, _TZ_LOOKUP).encode(),
            oracle_vevent_overlaps(evt_float, tr, active_tz, _TZ_LOOKUP),
        ),
        "/cal/ed.ics": (
            "VEVENT",
            serialize_event(evt_date, active_tz, _TZ_LOOKUP).encode(),
            oracle_vevent_overlaps(evt_date, tr, active_tz, _TZ_LOOKUP),
        ),
        "/cal/tf.ics": (
            "VTODO",
            serialize_todo(todo_float, active_tz, _TZ_LOOKUP).encode(),
            oracle_vtodo_overlaps(todo_float, tr, active_tz, _TZ_LOOKUP),
        ),
        "/cal/jd.ics": (
            "VJOURNAL",
            serialize_journal(jnl_date, active_tz, _TZ_LOOKUP).encode(),
            oracle_vjournal_overlaps(jnl_date, tr, active_tz, _TZ_LOOKUP),
        ),
    }


@pytest.mark.spec_invariant("I-QUERY-007")
@given(
    req_tzid=st.sampled_from(_TZID_NAMES),
    d=_date_strategy(),
    hour=st.sampled_from(_HOURS),
    offset_h=st.sampled_from((-10, -5, -1, 0, 1, 5, 9, 14)),
    span_h=st.sampled_from((2, 6, 12, 24)),
)
def test_floating_and_date_timezone_resolution_differential(
    req_tzid: str,
    d: date,
    hour: int,
    offset_h: int,
    span_h: int,
) -> None:
    """Differential test: floating DATE-TIME and DATE resolution across default_tz values (including DST)."""
    active_tz = _TZ_LOOKUP[req_tzid]
    base_utc = datetime(d.year, d.month, d.day, 12, 0, tzinfo=UTC)
    tr = TimeRangeSpec(
        base_utc + timedelta(hours=offset_h),
        base_utc + timedelta(hours=offset_h + span_h),
    )
    engine_tr = _to_engine_tr(tr)
    for href, (comp_name, payload, expected) in _tz_fixture_items(
        d, hour, active_tz, tr
    ).items():
        cf = CompFilter(
            name="VCALENDAR",
            comp_filters=[CompFilter(name=comp_name, time_range=engine_tr)],
        )
        assert (
            matches_comp_filter(payload.decode(), cf, default_tz=active_tz) == expected
        ), f"href={href} req={req_tzid} comp={comp_name} tr={tr}"


def _calendar_query_xml(
    *, filter_inner: str, timezone_vcal: str | None = None
) -> bytes:
    tz_elem = (
        f"<C:timezone>{escape(timezone_vcal)}</C:timezone>"
        if timezone_vcal is not None
        else ""
    )
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:prop><D:getetag/></D:prop>"
        f"<C:filter>{filter_inner}</C:filter>"
        f"{tz_elem}"
        "</C:calendar-query>"
    ).encode()


def _verify_multistatus_hrefs(
    status: int,
    body: bytes,
    expected: set[str],
) -> None:
    """Verify 207 Multi-Status strictly: no missing/duplicate hrefs, errors, or extra tags."""
    assert status == 207, f"Expected 207, got {status}: {body!r}"
    ms = parse_multistatus_verbatim(body)
    assert (
        ms.unexpected_children == ()
    ), f"Unexpected multistatus children: {ms.unexpected_children!r}"
    assert ms.sync_tokens == (), f"Unexpected sync-token on REPORT: {ms.sync_tokens!r}"
    raw_hrefs: list[str] = []
    for entry in ms.entries:
        assert entry.href is not None, "Multi-Status <D:response> missing <D:href>"
        assert (
            entry.statuses == ()
        ), f"Unexpected response-level status: {entry.statuses!r}"
        assert entry.errors == (), f"Unexpected entry errors: {entry.errors!r}"
        assert (
            len(entry.propstats) == 1
        ), f"Expected single 200 propstat for {entry.href!r}, got {entry.propstats!r}"
        ps = entry.propstats[0]
        assert ps.errors == (), f"Unexpected propstat errors: {ps.errors!r}"
        assert (
            parse_http_status_code(ps.status) == 200
        ), f"Expected 200 propstat for {entry.href!r}, got {ps.status!r}"
        etags = ps.props_by_tag("{DAV:}getetag")
        assert len(etags) == 1, f"Missing 200 DAV:getetag for {entry.href!r}"
        assert etags[0].text.startswith('"'), f"Unquoted ETag: {etags[0].text!r}"
        assert etags[0].text.endswith('"'), f"Unquoted ETag: {etags[0].text!r}"
        raw_hrefs.append(entry.href)
    assert len(raw_hrefs) == len(
        set(raw_hrefs)
    ), f"Duplicate hrefs on wire: {raw_hrefs!r}"
    assert (
        set(raw_hrefs) == expected
    ), f"actual={sorted(raw_hrefs)} expected={sorted(expected)}"


async def _seed_and_query(
    backend: StoreBackend,
    collection: str,
    resources: dict[str, bytes],
    reports: list[tuple[str, bytes, set[str]]],
    *,
    coll_tzid: str | None = None,
    supported_components: tuple[str, ...] = (),
) -> None:
    mkcal_props: list[str] = []
    if coll_tzid is not None:
        mkcal_props.append(
            f"<C:calendar-timezone>{escape(build_vtimezone_vcal(coll_tzid))}</C:calendar-timezone>"
        )
    if supported_components:
        comps = "".join(f'<C:comp name="{c}"/>' for c in supported_components)
        mkcal_props.append(
            f"<C:supported-calendar-component-set>{comps}</C:supported-calendar-component-set>"
        )
    mkcal_body: bytes | None = None
    mkcal_headers: dict[str, str] = {}
    if mkcal_props:
        mkcal_headers = XML_HEADERS
        mkcal_body = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            f"<D:set><D:prop>{''.join(mkcal_props)}</D:prop></D:set></C:mkcalendar>"
        ).encode()
    async with CalDavWireBridge(backend=backend) as bridge:
        mk_resp = await bridge.request(
            "MKCALENDAR", collection, headers=mkcal_headers, body=mkcal_body
        )
        assert mk_resp.status == 201
        for href, payload in resources.items():
            put_resp = await bridge.request(
                "PUT", href, headers=ICS_HEADERS, body=payload
            )
            assert put_resp.status == 201
        for depth, report_body, expected in reports:
            resp = await bridge.request(
                "REPORT",
                collection,
                headers={"Depth": depth, **XML_HEADERS},
                body=report_body,
            )
            _verify_multistatus_hrefs(resp.status, resp.body, expected)


@pytest.mark.spec_invariant("I-QUERY-007")
@settings(max_examples=20)
@given(
    backend=st.sampled_from(("memory", "sqlite")),
    coll_tzid=st.sampled_from(_NON_UTC_TZIDS),
    req_tzid=st.one_of(st.none(), st.sampled_from(_TZID_NAMES)),
    d=st.sampled_from(_DST_SENSITIVE_DATES),
    hour=st.sampled_from((0, 6, 12, 18)),
    start_offset_h=st.sampled_from((-12, -6, 0, 6)),
    span_h=st.sampled_from((4, 8, 12)),
)
def test_live_calendar_query_timezone_override_differential(
    backend: StoreBackend,
    coll_tzid: str,
    req_tzid: str | None,
    d: date,
    hour: int,
    start_offset_h: int,
    span_h: int,
) -> None:
    """Live wire differential test: <CALDAV:timezone> overrides CALDAV:calendar-timezone per component."""
    active_tzid = req_tzid if req_tzid is not None else coll_tzid
    active_tz = _TZ_LOOKUP[active_tzid]
    base_utc = datetime(d.year, d.month, d.day, 12, 0, tzinfo=UTC)
    tr = TimeRangeSpec(
        base_utc + timedelta(hours=start_offset_h),
        base_utc + timedelta(hours=start_offset_h + span_h),
    )
    start_attr, end_attr = tr.format_attrs()
    items = _tz_fixture_items(d, hour, active_tz, tr)
    resources = {href: payload for href, (_, payload, _) in items.items()}
    tz_vcal = build_vtimezone_vcal(req_tzid) if req_tzid is not None else None
    reports: list[tuple[str, bytes, set[str]]] = []
    for comp_name in ("VEVENT", "VTODO", "VJOURNAL"):
        expected = {
            href
            for href, (c, _, matched) in items.items()
            if c == comp_name and matched
        }
        report_body = _calendar_query_xml(
            filter_inner=(
                '<C:comp-filter name="VCALENDAR">'
                f'<C:comp-filter name="{comp_name}">'
                f'<C:time-range start="{start_attr}" end="{end_attr}"/>'
                "</C:comp-filter></C:comp-filter>"
            ),
            timezone_vcal=tz_vcal,
        )
        reports.append(("1", report_body, expected))
    # Depth:0 must return an empty 207 Multi-Status even with <CALDAV:timezone>.
    reports.append(("0", reports[0][1], set()))
    asyncio.run(
        _seed_and_query(backend, "/cal/", resources, reports, coll_tzid=coll_tzid)
    )


@pytest.mark.spec_invariant("I-QUERY-004")
@settings(max_examples=15)
@given(
    backend=st.sampled_from(("memory", "sqlite")),
    fb_data=_freebusy_case_strategy(),
    evt_data=_event_case_strategy(),
)
def test_live_calendar_query_time_range_differential(
    backend: StoreBackend,
    fb_data: tuple[FreeBusySpec, TimeRangeSpec],
    evt_data: tuple[EventSpec, TimeRangeSpec, str],
) -> None:
    """Live wire differential test: UTC time-range filtering for VEVENT and VFREEBUSY over HTTP/XML."""
    fb_spec, fb_tr = fb_data
    evt_spec, evt_tr, evt_tzid = evt_data
    evt_tz = _TZ_LOOKUP[evt_tzid]
    resources = {
        "/tr/evt.ics": serialize_event(evt_spec, evt_tz, _TZ_LOOKUP).encode(),
        "/tr/fb.ics": serialize_freebusy(fb_spec).encode(),
    }

    def _tr_xml(comp_name: str, tr: TimeRangeSpec) -> bytes:
        s_attr, e_attr = tr.format_attrs()
        attrs = "".join(
            [
                f' start="{s_attr}"' if s_attr is not None else "",
                f' end="{e_attr}"' if e_attr is not None else "",
            ]
        )
        return _calendar_query_xml(
            filter_inner=(
                '<C:comp-filter name="VCALENDAR">'
                f'<C:comp-filter name="{comp_name}">'
                f"<C:time-range{attrs}/>"
                "</C:comp-filter></C:comp-filter>"
            ),
            timezone_vcal=build_vtimezone_vcal(evt_tzid),
        )

    evt_expected = (
        {"/tr/evt.ics"}
        if oracle_vevent_overlaps(evt_spec, evt_tr, evt_tz, _TZ_LOOKUP)
        else set()
    )
    fb_expected = {"/tr/fb.ics"} if oracle_vfreebusy_overlaps(fb_spec, fb_tr) else set()
    reports = [
        ("1", _tr_xml("VEVENT", evt_tr), evt_expected),
        ("1", _tr_xml("VFREEBUSY", fb_tr), fb_expected),
    ]
    asyncio.run(
        _seed_and_query(
            backend,
            "/tr/",
            resources,
            reports,
            supported_components=("VEVENT", "VFREEBUSY"),
        )
    )


def _make_text_match(needle: str, collation: str | None, negate: bool) -> TextMatch:
    if collation is None:
        return TextMatch(text=needle, negate_condition=negate)
    return TextMatch(text=needle, collation=collation, negate_condition=negate)


@pytest.mark.spec_invariant("I-QUERY-006")
@given(
    comp_name=st.sampled_from(("VEVENT", "VTODO", "VJOURNAL")),
    comments=st.lists(_TEXT_STR, max_size=2),
    needle=_TEXT_STR,
    collation=st.sampled_from(_COLLATIONS),
    negate=st.booleans(),
)
def test_prop_text_match_collation_differential(
    comp_name: str,
    comments: list[str],
    needle: str,
    collation: str | None,
    negate: bool,
) -> None:
    """Differential test: prop-filter text-match (collations, default, negate, absent/repeated COMMENT)."""
    base_dt = DtSpec(datetime(2026, 7, 15, 10, 0, 0, tzinfo=UTC), "UTC")
    serializers = {
        "VEVENT": lambda: serialize_event(
            EventSpec(uid="tm-p", dtstart=base_dt, comments=tuple(comments)),
            UTC,
            _TZ_LOOKUP,
        ),
        "VTODO": lambda: serialize_todo(
            TodoSpec(uid="tm-p", dtstart=base_dt, comments=tuple(comments)),
            UTC,
            _TZ_LOOKUP,
        ),
        "VJOURNAL": lambda: serialize_journal(
            JournalSpec(uid="tm-p", dtstart=base_dt, comments=tuple(comments)),
            UTC,
            _TZ_LOOKUP,
        ),
    }
    ics = serializers[comp_name]()
    tm = _make_text_match(needle, collation, negate)
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name=comp_name,
                prop_filters=[PropFilter(name="COMMENT", text_match=tm)],
            )
        ],
    )
    expected = oracle_prop_text_match(comments, needle, collation, negate)
    assert matches_comp_filter(ics, cf, default_tz=UTC) == expected, (
        f"comp={comp_name} coll={collation!r} negate={negate} "
        f"needle={needle!r} comments={comments!r}"
    )


@pytest.mark.spec_invariant("I-QUERY-006")
@given(
    param_name=st.sampled_from(("CN", "MEMBER")),
    attendees=st.lists(
        st.builds(
            AttendeeSpec,
            cn=st.one_of(st.none(), _PARAM_TEXT_STR),
            members=st.lists(
                st.sampled_from(
                    (
                        "mailto:a@example.com",
                        "mailto:ALICE@EXAMPLE.COM",
                        "mailto:b@example.com",
                    )
                ),
                max_size=2,
            ).map(tuple),
        ),
        max_size=2,
    ),
    needle=st.one_of(
        _PARAM_TEXT_STR, st.sampled_from(("alice", "ALICE", "example.com"))
    ),
    collation=st.sampled_from(_COLLATIONS),
    negate=st.booleans(),
)
def test_param_text_match_collation_differential(
    param_name: Literal["CN", "MEMBER"],
    attendees: list[AttendeeSpec],
    needle: str,
    collation: str | None,
    negate: bool,
) -> None:
    """Differential test: param-filter text-match (absent CN, multi-valued MEMBER, collations, negate)."""
    base_dt = DtSpec(datetime(2026, 7, 15, 10, 0, 0, tzinfo=UTC), "UTC")
    ics = serialize_event(
        EventSpec(uid="tm-m", dtstart=base_dt, attendees=tuple(attendees)),
        UTC,
        _TZ_LOOKUP,
    )
    tm = _make_text_match(needle, collation, negate)
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                prop_filters=[
                    PropFilter(
                        name="ATTENDEE",
                        param_filters=[ParamFilter(name=param_name, text_match=tm)],
                    )
                ],
            )
        ],
    )
    expected = oracle_param_text_match(attendees, param_name, needle, collation, negate)
    assert matches_comp_filter(ics, cf, default_tz=UTC) == expected, (
        f"param={param_name} coll={collation!r} negate={negate} "
        f"needle={needle!r} attendees={attendees!r}"
    )


def _text_match_xml(needle: str, collation: str | None, negate: bool | None) -> str:
    coll_attr = f" collation={quoteattr(collation)}" if collation is not None else ""
    neg_attr = (
        f' negate-condition="{"yes" if negate else "no"}"' if negate is not None else ""
    )
    return f"<C:text-match{coll_attr}{neg_attr}>{escape(needle)}</C:text-match>"


@pytest.mark.spec_invariant("I-QUERY-006")
@settings(max_examples=20)
@given(
    backend=st.sampled_from(("memory", "sqlite")),
    needle=_TEXT_STR,
    collation=st.sampled_from(_COLLATIONS),
    negate=st.sampled_from((None, False, True)),
    items=st.lists(st.lists(_TEXT_STR, max_size=2), min_size=1, max_size=4),
)
def test_live_prop_text_match_differential(
    backend: StoreBackend,
    needle: str,
    collation: str | None,
    negate: bool | None,
    items: list[list[str]],
) -> None:
    """Live wire differential test: prop-filter <C:text-match> XML round-trip (Unicode, XML chars, defaults)."""
    base_dt = DtSpec(datetime(2026, 7, 15, 10, 0, 0, tzinfo=UTC), "UTC")
    resources = {
        f"/tm/item-{idx}.ics": serialize_event(
            EventSpec(uid=f"tmp-{idx}", dtstart=base_dt, comments=tuple(vals)),
            UTC,
            _TZ_LOOKUP,
        ).encode()
        for idx, vals in enumerate(items)
    }
    eff_neg = bool(negate)
    expected = {
        f"/tm/item-{idx}.ics"
        for idx, vals in enumerate(items)
        if oracle_prop_text_match(vals, needle, collation, eff_neg)
    }
    report_body = _calendar_query_xml(
        filter_inner=(
            '<C:comp-filter name="VCALENDAR">'
            '<C:comp-filter name="VEVENT">'
            '<C:prop-filter name="COMMENT">'
            f"{_text_match_xml(needle, collation, negate)}"
            "</C:prop-filter></C:comp-filter></C:comp-filter>"
        )
    )
    asyncio.run(
        _seed_and_query(backend, "/tm/", resources, [("1", report_body, expected)])
    )


@pytest.mark.spec_invariant("I-QUERY-006")
@settings(max_examples=20)
@given(
    backend=st.sampled_from(("memory", "sqlite")),
    needle=_PARAM_TEXT_STR,
    collation=st.sampled_from(_COLLATIONS),
    negate=st.sampled_from((None, False, True)),
    items=st.lists(
        st.lists(
            st.builds(AttendeeSpec, cn=st.one_of(st.none(), _PARAM_TEXT_STR)),
            max_size=2,
        ),
        min_size=1,
        max_size=4,
    ),
)
def test_live_param_text_match_differential(
    backend: StoreBackend,
    needle: str,
    collation: str | None,
    negate: bool | None,
    items: list[list[AttendeeSpec]],
) -> None:
    """Live wire differential test: param-filter <C:text-match> XML round-trip (absent CN, Unicode, defaults)."""
    base_dt = DtSpec(datetime(2026, 7, 15, 10, 0, 0, tzinfo=UTC), "UTC")
    resources = {
        f"/tmm/item-{idx}.ics": serialize_event(
            EventSpec(uid=f"tmm-{idx}", dtstart=base_dt, attendees=tuple(atts)),
            UTC,
            _TZ_LOOKUP,
        ).encode()
        for idx, atts in enumerate(items)
    }
    eff_neg = bool(negate)
    expected = {
        f"/tmm/item-{idx}.ics"
        for idx, atts in enumerate(items)
        if oracle_param_text_match(atts, "CN", needle, collation, eff_neg)
    }
    report_body = _calendar_query_xml(
        filter_inner=(
            '<C:comp-filter name="VCALENDAR">'
            '<C:comp-filter name="VEVENT">'
            '<C:prop-filter name="ATTENDEE">'
            '<C:param-filter name="CN">'
            f"{_text_match_xml(needle, collation, negate)}"
            "</C:param-filter></C:prop-filter></C:comp-filter></C:comp-filter>"
        )
    )
    asyncio.run(
        _seed_and_query(backend, "/tmm/", resources, [("1", report_body, expected)])
    )


@pytest.mark.spec_invariant("I-QUERY-006")
@settings(max_examples=12)
@given(
    backend=st.sampled_from(("memory", "sqlite")),
    needle=st.sampled_from(("alice", "ALICE", "example.com", "b@")),
    collation=st.sampled_from(_COLLATIONS),
    negate=st.sampled_from((None, False, True)),
    items=st.lists(
        st.lists(
            st.builds(
                AttendeeSpec,
                members=st.lists(
                    st.sampled_from(
                        (
                            "mailto:a@example.com",
                            "mailto:ALICE@EXAMPLE.COM",
                            "mailto:b@example.com",
                        )
                    ),
                    max_size=2,
                ).map(tuple),
            ),
            max_size=2,
        ),
        min_size=1,
        max_size=3,
    ),
)
def test_live_member_param_text_match_differential(
    backend: StoreBackend,
    needle: str,
    collation: str | None,
    negate: bool | None,
    items: list[list[AttendeeSpec]],
) -> None:
    """Live wire differential test: multi-valued MEMBER param-filter <C:text-match> round-trip."""
    base_dt = DtSpec(datetime(2026, 7, 15, 10, 0, 0, tzinfo=UTC), "UTC")
    resources = {
        f"/tmb/item-{idx}.ics": serialize_event(
            EventSpec(uid=f"tmb-{idx}", dtstart=base_dt, attendees=tuple(atts)),
            UTC,
            _TZ_LOOKUP,
        ).encode()
        for idx, atts in enumerate(items)
    }
    eff_neg = bool(negate)
    expected = {
        f"/tmb/item-{idx}.ics"
        for idx, atts in enumerate(items)
        if oracle_param_text_match(atts, "MEMBER", needle, collation, eff_neg)
    }
    report_body = _calendar_query_xml(
        filter_inner=(
            '<C:comp-filter name="VCALENDAR">'
            '<C:comp-filter name="VEVENT">'
            '<C:prop-filter name="ATTENDEE">'
            '<C:param-filter name="MEMBER">'
            f"{_text_match_xml(needle, collation, negate)}"
            "</C:param-filter></C:prop-filter></C:comp-filter></C:comp-filter>"
        )
    )
    asyncio.run(
        _seed_and_query(backend, "/tmb/", resources, [("1", report_body, expected)])
    )


def test_oracle_self_checks() -> None:
    """Pin key RFC 4790 / §9.9 boundary semantics directly on the clean-room oracle."""
    # RFC 4790 i;ascii-casemap folds ASCII A-Z only, never non-ASCII UTF-8 letters like É/é.
    assert oracle_text_match("Café", "cAFé", "i;ascii-casemap", False) is True
    assert oracle_text_match("CAFÉ", "café", "i;ascii-casemap", False) is False
    assert oracle_text_match("Café", "café", "i;octet", False) is False
    assert oracle_text_match("café", "café", "i;octet", False) is True
    assert oracle_text_match("abc", "b", "i;octet", True) is False
    assert oracle_prop_text_match([], "x", "i;ascii-casemap", True) is False

    # RFC 4791 §9.9 VFREEBUSY: row 1 allows start == DTEND, row 2 requires start < period-end.
    t0 = datetime(2026, 7, 15, 10, 0, tzinfo=UTC)
    t1 = datetime(2026, 7, 15, 11, 0, tzinfo=UTC)
    tr_touch_end = TimeRangeSpec(t1, t1 + timedelta(hours=1))
    fb_row1 = FreeBusySpec(uid="fb1", dtstart=t0, dtend=t1)
    fb_row2 = FreeBusySpec(
        uid="fb2", periods=(FreeBusyPeriodSpec(start=t0, end=t1, fbtype="FREE"),)
    )
    assert oracle_vfreebusy_overlaps(fb_row1, tr_touch_end) is True
    assert oracle_vfreebusy_overlaps(fb_row2, tr_touch_end) is False

    # RFC 5545 §3.3.6: nominal P1D crosses NY spring-forward as 23h; exact PT24H stays 24h.
    ny = _TZ_LOOKUP["America/New_York"]
    ny_day = DtSpec(
        datetime(2026, 3, 8, 0, 0, tzinfo=UTC).replace(tzinfo=None), "America/New_York"
    )
    assert add_duration_utc(ny_day, DurationSpec(days=1), ny, _TZ_LOOKUP) == datetime(
        2026, 3, 9, 4, 0, tzinfo=UTC
    )
    assert add_duration_utc(
        ny_day, DurationSpec(seconds=24 * 3600), ny, _TZ_LOOKUP
    ) == datetime(2026, 3, 9, 5, 0, tzinfo=UTC)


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
@pytest.mark.xfail(
    strict=True,
    reason=(
        "#393: icaldav/engine/time_range.py todo_overlaps computes dtstart_utc + todo.duration "
        "(fixed 24h) instead of nominal calendar-day addition in default_tz on DATE+P1D across DST"
    ),
)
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
    """Known defect (#393): VTODO DATE+P1D should end at local midnight across DST (23h/25h)."""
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
@pytest.mark.xfail(
    strict=True,
    reason=(
        "#393: icaldav/engine/filter.py _effective_end_time uses model.dtstart + model.duration "
        "(wall clock) instead of elapsed UTC for exact PT24H across DST, disagreeing with comp-filter"
    ),
)
def test_vevent_prop_filter_effective_dtend_pt24h_dst() -> None:
    """Known defect (#393): prop-filter DTEND with TZID+PT24H should match comp-filter (05:00Z)."""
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
