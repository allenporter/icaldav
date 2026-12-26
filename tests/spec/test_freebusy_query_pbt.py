"""Randomized differential PBT suite for RFC 4791 §7.10 VFREEBUSY calculation.

Compares `icaldav.engine.freebusy` raw iCalendar output against the clean-room
brute-force oracle in `tests/spec/freebusy_oracle.py` and evaluates every
response through the `I-FREEBUSY-001` `rollup` predicate (`evaluate_raw`).
(`open_time_range` and `limit_exceeded` remain covered live in
`test_caldav_freebusy_compliance.py`.)
"""

from __future__ import annotations

import ast
from datetime import UTC, date, datetime, time, timedelta
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from ical.calendar_stream import IcsCalendarStream

from icaldav.engine.filter import TimeRange
from icaldav.engine.freebusy import (
    build_free_busy_calendar,
    build_free_busy_calendar_rollup,
)

from . import freebusy_oracle
from .freebusy_oracle import (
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
    evaluate_expected_busy,
    format_utc,
    resolve_tz,
    sweep_coalesce,
)
from .invariant_registry import evaluate_raw
from .oracle_policy import ICALDAV_SERVER_POLICY

_TZ_NAMES = SUPPORTED_TZ_NAMES
_NON_UTC_TZ_NAMES = tuple(name for name in _TZ_NAMES if name != "UTC")
_VTIMEZONES: dict[str, str] = {
    "America/New_York": (
        "BEGIN:VTIMEZONE\r\n"
        "TZID:America/New_York\r\n"
        "BEGIN:DAYLIGHT\r\n"
        "TZOFFSETFROM:-0500\r\n"
        "TZOFFSETTO:-0400\r\n"
        "TZNAME:EDT\r\n"
        "DTSTART:19700308T020000\r\n"
        "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n"
        "END:DAYLIGHT\r\n"
        "BEGIN:STANDARD\r\n"
        "TZOFFSETFROM:-0400\r\n"
        "TZOFFSETTO:-0500\r\n"
        "TZNAME:EST\r\n"
        "DTSTART:19701101T020000\r\n"
        "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n"
        "END:STANDARD\r\n"
        "END:VTIMEZONE"
    ),
    "Europe/London": (
        "BEGIN:VTIMEZONE\r\n"
        "TZID:Europe/London\r\n"
        "BEGIN:DAYLIGHT\r\n"
        "TZOFFSETFROM:+0000\r\n"
        "TZOFFSETTO:+0100\r\n"
        "TZNAME:BST\r\n"
        "DTSTART:19700329T010000\r\n"
        "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU\r\n"
        "END:DAYLIGHT\r\n"
        "BEGIN:STANDARD\r\n"
        "TZOFFSETFROM:+0100\r\n"
        "TZOFFSETTO:+0000\r\n"
        "TZNAME:GMT\r\n"
        "DTSTART:19701025T020000\r\n"
        "RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\n"
        "END:STANDARD\r\n"
        "END:VTIMEZONE"
    ),
    "Asia/Tokyo": (
        "BEGIN:VTIMEZONE\r\n"
        "TZID:Asia/Tokyo\r\n"
        "BEGIN:STANDARD\r\n"
        "TZOFFSETFROM:+0900\r\n"
        "TZOFFSETTO:+0900\r\n"
        "TZNAME:JST\r\n"
        "DTSTART:19700101T000000\r\n"
        "END:STANDARD\r\n"
        "END:VTIMEZONE"
    ),
}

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


def _format_time_prop(prop_name: str, spec: TimeSpec) -> str:
    if spec.kind == "date":
        assert isinstance(spec.value, date) and not isinstance(spec.value, datetime)
        return f"{prop_name};VALUE=DATE:{spec.value.strftime('%Y%m%d')}"
    assert isinstance(spec.value, datetime)
    stamp = spec.value.strftime("%Y%m%dT%H%M%S")
    if spec.kind == "utc":
        return f"{prop_name}:{stamp}Z"
    if spec.kind == "tzid":
        assert spec.tz_name is not None
        return f"{prop_name};TZID={spec.tz_name}:{stamp}"
    return f"{prop_name}:{stamp}"


def _format_duration(days: int, seconds: int) -> str:
    parts = ["P"]
    if days:
        parts.append(f"{days}D")
    if seconds or not days:
        hours, rem = divmod(seconds, 3600)
        mins, secs = divmod(rem, 60)
        parts.append("T")
        if hours:
            parts.append(f"{hours}H")
        if mins:
            parts.append(f"{mins}M")
        if secs or (not hours and not mins):
            parts.append(f"{secs}S")
    return "".join(parts)


def _format_rrule(rrule: RRuleSpec) -> str:
    parts = [f"FREQ={rrule.freq}"]
    if rrule.interval != 1:
        parts.append(f"INTERVAL={rrule.interval}")
    if rrule.byday:
        parts.append(f"BYDAY={','.join(rrule.byday)}")
    if rrule.count is not None:
        parts.append(f"COUNT={rrule.count}")
    elif rrule.until_date is not None:
        parts.append(f"UNTIL={rrule.until_date.strftime('%Y%m%d')}")
    elif rrule.until_local is not None:
        parts.append(f"UNTIL={rrule.until_local.strftime('%Y%m%dT%H%M%S')}")
    elif rrule.until_utc is not None:
        parts.append(f"UNTIL={format_utc(rrule.until_utc)}")
    return "RRULE:" + ";".join(parts)


def _wall_dt(day: date, hour: int, minute: int = 0) -> datetime:
    """Build a naive wall-clock datetime for TimeSpec values (no host tz implied)."""
    return datetime.combine(day, time(hour, minute))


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


def _render_event(ev: EventSpec) -> list[str]:
    lines = ["BEGIN:VEVENT", f"UID:{ev.uid}", "DTSTAMP:20260101T000000Z"]
    if ev.recurrence_id is not None:
        lines.append(_format_time_prop("RECURRENCE-ID", ev.recurrence_id))
    lines.append(_format_time_prop("DTSTART", ev.dtstart))
    if ev.dtend is not None:
        lines.append(_format_time_prop("DTEND", ev.dtend))
    elif ev.duration_days is not None or ev.duration_seconds is not None:
        lines.append(
            f"DURATION:{_format_duration(ev.duration_days or 0, ev.duration_seconds or 0)}"
        )
    lines.extend(
        f"{name}:{val}"
        for name, val in (("TRANSP", ev.transp), ("STATUS", ev.status))
        if val is not None
    )
    if ev.rrule is not None:
        lines.append(_format_rrule(ev.rrule))
    lines.extend(_format_time_prop("RDATE", rdate) for rdate in ev.rdates)
    lines.extend(_format_time_prop("EXDATE", exdate) for exdate in ev.exdates)
    lines.append("END:VEVENT")
    return lines


def _render_freebusy(comp: FreeBusyComponentSpec) -> list[str]:
    lines = [
        "BEGIN:VFREEBUSY",
        f"UID:{comp.uid}",
        "DTSTAMP:20260101T000000Z",
    ]
    if comp.dtstart is not None:
        lines.append(_format_time_prop("DTSTART", comp.dtstart))
    if comp.dtend is not None:
        lines.append(_format_time_prop("DTEND", comp.dtend))
    # Group periods sharing an FBTYPE onto one comma-separated line to exercise multi-period parsing.
    grouped: dict[InputFbType | None, list[str]] = {}
    for period in comp.periods:
        assert isinstance(period.start.value, datetime)
        start_tok = format_utc(period.start.to_utc(UTC))
        if period.end is not None:
            end_tok = format_utc(period.end.to_utc(UTC))
        else:
            assert period.duration_seconds is not None
            end_tok = _format_duration(0, period.duration_seconds)
        grouped.setdefault(period.fbtype, []).append(f"{start_tok}/{end_tok}")
    for fbtype, tokens in grouped.items():
        param = f";FBTYPE={fbtype}" if fbtype is not None else ""
        lines.append(f"FREEBUSY{param}:{','.join(tokens)}")
    lines.append("END:VFREEBUSY")
    return lines


def _render_noise(comp: NoiseComponentSpec) -> list[str]:
    lines = [
        f"BEGIN:{comp.kind}",
        f"UID:{comp.uid}",
        "DTSTAMP:20260101T000000Z",
        _format_time_prop("DTSTART", comp.dtstart),
    ]
    if comp.kind == "VTODO" and comp.end is not None:
        lines.append(_format_time_prop("DUE", comp.end))
    lines.append(f"END:{comp.kind}")
    return lines


def _render_resource(resource: ResourceSpec) -> str:
    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//SpecPBT//EN",
    ]
    for tz_name in sorted(set(resource.include_vtimezone_for)):
        if tz_name in _VTIMEZONES:
            lines.append(_VTIMEZONES[tz_name])
    for ev in resource.events:
        lines.extend(_render_event(ev))
    for fb in resource.freebusy:
        lines.extend(_render_freebusy(fb))
    for noise in resource.noise:
        lines.extend(_render_noise(noise))
    lines.append("END:VCALENDAR")
    ics = "\r\n".join(lines) + "\r\n"
    # Fail loudly if the generator emits invalid RFC 5545 that freebusy.py would skip.
    IcsCalendarStream.calendar_from_ics(ics)
    return ics


def _needed_tzids(specs: list[TimeSpec]) -> tuple[str, ...]:
    return tuple(
        sorted({s.tz_name for s in specs if s.kind == "tzid" and s.tz_name is not None})
    )


@st.composite
def _window_strategy(draw: st.DrawFn) -> tuple[date, datetime, datetime]:
    base = draw(st.sampled_from(_BASE_DATES))
    start_offset_h = draw(st.integers(min_value=-6, max_value=12))
    start_offset_m = draw(st.sampled_from(_MINUTES))
    span_hours = draw(st.integers(min_value=1, max_value=96))
    span_m = draw(st.sampled_from(_MINUTES))
    win_start = datetime(base.year, base.month, base.day, tzinfo=UTC) + timedelta(
        hours=start_offset_h, minutes=start_offset_m
    )
    win_end = win_start + timedelta(hours=span_hours, minutes=span_m)
    return base, win_start, win_end


@st.composite
def _timespec_on(
    draw: st.DrawFn,
    base: date,
    *,
    allowed_kinds: tuple[TimeKind, ...] = ("utc", "tzid", "floating", "date"),
    day_offsets: tuple[int, int] = (-1, 4),
) -> TimeSpec:
    kind = draw(st.sampled_from(allowed_kinds))
    day = base + timedelta(
        days=draw(st.integers(min_value=day_offsets[0], max_value=day_offsets[1]))
    )
    if kind == "date":
        return TimeSpec(kind="date", value=day)
    hours = _SAFE_FLOATING_HOURS if kind == "floating" else _SAFE_HOURS
    hour = draw(st.sampled_from(hours))
    minute = draw(st.sampled_from(_MINUTES))
    dt = _wall_dt(day, hour, minute)
    if kind == "tzid":
        return TimeSpec(
            kind="tzid",
            value=dt,
            tz_name=draw(st.sampled_from(_NON_UTC_TZ_NAMES)),
        )
    return TimeSpec(kind=kind, value=dt)


def _draw_dtend_for_datetime(draw: st.DrawFn, start: TimeSpec) -> TimeSpec:
    assert isinstance(start.value, datetime)
    # Cap floating spans at 2h so 04:00..20:45 + delta never crosses a DST transition.
    deltas = (
        (15, 30, 60, 90, 120)
        if start.kind == "floating"
        else (15, 30, 60, 90, 120, 240)
    )
    delta_m = draw(st.sampled_from(deltas))
    raw_end = start.value + timedelta(minutes=delta_m)
    end_local = _safe_local_dt(raw_end, "tzid") if start.kind == "tzid" else raw_end
    if start.kind == "tzid":
        end_mode = draw(st.sampled_from(("same_tzid", "other_tzid", "utc")))
        end_utc = end_local.replace(
            tzinfo=resolve_tz(start.tz_name or "UTC")
        ).astimezone(UTC)
        if end_mode == "other_tzid":
            other_tz = draw(
                st.sampled_from(
                    tuple(z for z in _NON_UTC_TZ_NAMES if z != start.tz_name)
                )
            )
            other_local = end_utc.astimezone(resolve_tz(other_tz)).replace(tzinfo=None)
            if other_local.hour not in (1, 2, 3):
                return TimeSpec(kind="tzid", value=other_local, tz_name=other_tz)
            return TimeSpec(kind="utc", value=end_utc.replace(tzinfo=None))
        if end_mode == "utc":
            return TimeSpec(kind="utc", value=end_utc.replace(tzinfo=None))
    return TimeSpec(kind=start.kind, value=end_local, tz_name=start.tz_name)


@st.composite
def _single_event_resource(draw: st.DrawFn, base: date, uid: str) -> ResourceSpec:
    start = draw(_timespec_on(base))
    end_mode = draw(st.sampled_from(("dtend", "duration", "omitted")))
    dtend: TimeSpec | None = None
    dur_days: int | None = None
    dur_secs: int | None = None

    if start.kind == "date":
        if end_mode == "dtend":
            span_d = draw(st.integers(min_value=1, max_value=3))
            assert isinstance(start.value, date)
            dtend = TimeSpec(kind="date", value=start.value + timedelta(days=span_d))
        elif end_mode == "duration":
            dur_days = draw(st.integers(min_value=1, max_value=2))
            dur_secs = 0
    elif end_mode == "dtend":
        dtend = _draw_dtend_for_datetime(draw, start)
    elif end_mode == "duration":
        # TZID + P1D and floating elapsed DST crossings are pinned as strict xfails below.
        dur_days = 0 if start.kind == "tzid" else draw(st.sampled_from((0, 0, 1)))
        elapsed_choices = (
            (900, 1800, 3600, 5400, 7200)
            if start.kind == "floating"
            else (900, 1800, 3600, 5400, 7200, 86400)
        )
        dur_secs = 0 if dur_days else draw(st.sampled_from(elapsed_choices))

    ev = EventSpec(
        uid=uid,
        dtstart=start,
        dtend=dtend,
        duration_days=dur_days,
        duration_seconds=dur_secs,
        transp=draw(st.sampled_from(_TRANSP_CHOICES)),
        status=draw(st.sampled_from(_STATUS_CHOICES)),
    )
    tz_refs = [start] + ([dtend] if dtend is not None else [])
    return ResourceSpec(events=(ev,), include_vtimezone_for=_needed_tzids(tz_refs))


def _draw_rrule(
    draw: st.DrawFn,
    base: date,
    anchor_start: TimeSpec,
) -> RRuleSpec:
    freq = draw(st.sampled_from(("DAILY", "WEEKLY")))
    interval = draw(st.integers(min_value=1, max_value=2))
    anchor_date = anchor_start.local_anchor_date()
    if freq == "WEEKLY" and draw(st.booleans()):
        # Include DTSTART's weekday per RFC 5545 §3.8.5.3 so the first instance is well-defined.
        anchor_day = WEEKDAYS[anchor_date.weekday()]
        extras = draw(st.lists(st.sampled_from(WEEKDAYS), max_size=2, unique=True))
        byday = tuple(sorted({anchor_day, *extras}, key=WEEKDAYS.index))
    else:
        byday = ()
    bound_kind = draw(st.sampled_from(("count", "until", "unbounded")))
    if bound_kind == "count":
        return RRuleSpec(
            freq=freq,
            interval=interval,
            byday=byday,
            count=draw(st.integers(min_value=1, max_value=6)),
        )
    if bound_kind == "unbounded":
        return RRuleSpec(freq=freq, interval=interval, byday=byday)

    end_day = max(base, anchor_date) + timedelta(
        days=draw(st.integers(min_value=0, max_value=4))
    )
    if anchor_start.kind == "date":
        return RRuleSpec(freq=freq, interval=interval, byday=byday, until_date=end_day)
    assert isinstance(anchor_start.value, datetime)
    if anchor_start.kind == "floating":
        use_exact = draw(st.booleans())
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
    if draw(st.booleans()):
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
        draw(st.integers(min_value=0, max_value=5)),
        cross_tz_utc=draw(st.booleans()),
    )
    shift_days = draw(st.integers(min_value=0, max_value=2))
    if anchor_start.kind == "date":
        ov_start = TimeSpec(
            kind="date", value=rid.local_anchor_date() + timedelta(days=shift_days)
        )
        ov_dur_days = draw(st.sampled_from((1, 2)))
        ov_dur_secs = 0
    else:
        assert isinstance(anchor_start.value, datetime)
        shift_hours = draw(st.sampled_from((-2, 0, 2, 4)))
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
        ov_dur_secs = draw(st.sampled_from((1800, 3600, 7200)))
    return EventSpec(
        uid=uid,
        dtstart=ov_start,
        duration_days=ov_dur_days,
        duration_seconds=ov_dur_secs,
        transp=draw(st.sampled_from(_TRANSP_CHOICES)),
        status=draw(st.sampled_from(_STATUS_CHOICES)),
        recurrence_id=rid,
    )


@st.composite
def _recurring_event_resource(draw: st.DrawFn, base: date, uid: str) -> ResourceSpec:
    # Start a few days before `base` so RRULE expands into and across the window.
    anchor_kind = draw(st.sampled_from(("utc", "tzid", "floating", "date")))
    anchor_start = draw(
        _timespec_on(base, allowed_kinds=(anchor_kind,), day_offsets=(-3, 1))
    )
    dtend: TimeSpec | None = None
    dur_days: int | None = None
    dur_secs: int | None = None
    if anchor_kind == "date":
        dur_days = draw(st.sampled_from((None, 1, 2)))
        dur_secs = 0 if dur_days is not None else None
    elif draw(st.booleans()):
        dtend = _draw_dtend_for_datetime(draw, anchor_start)
    else:
        dur_days = 0
        dur_secs = draw(st.sampled_from((1800, 3600, 5400, 7200)))

    # Exercise both RRULE-based and RDATE-only recurring masters.
    use_rrule = draw(st.booleans()) or draw(st.booleans())
    rrule = _draw_rrule(draw, base, anchor_start) if use_rrule else None
    rdates = tuple(
        _offset_timespec(anchor_start, off, hour_shift=draw(st.sampled_from((0, 3, 6))))
        for off in draw(
            st.lists(
                st.integers(min_value=0, max_value=6),
                min_size=0 if use_rrule else 1,
                max_size=2,
                unique=True,
            )
        )
    )
    exdates = tuple(
        _offset_timespec(anchor_start, off, cross_tz_utc=draw(st.booleans()))
        for off in draw(
            st.lists(st.integers(min_value=0, max_value=5), max_size=2, unique=True)
        )
    )
    master = EventSpec(
        uid=uid,
        dtstart=anchor_start,
        dtend=dtend,
        duration_days=dur_days,
        duration_seconds=dur_secs,
        transp=draw(st.sampled_from(_TRANSP_CHOICES)),
        status=draw(st.sampled_from(_STATUS_CHOICES)),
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
    if draw(st.booleans()):
        override = _draw_override(draw, uid, anchor_start)
        events.append(override)
        assert override.recurrence_id is not None
        tz_specs.extend([override.recurrence_id, override.dtstart])

    return ResourceSpec(
        events=tuple(events), include_vtimezone_for=_needed_tzids(tz_specs)
    )


@st.composite
def _vfreebusy_resource(draw: st.DrawFn, base: date, uid: str) -> ResourceSpec:
    count = draw(st.integers(min_value=1, max_value=4))
    periods: list[FreeBusyPeriodSpec] = []
    for _ in range(count):
        start = draw(_timespec_on(base, allowed_kinds=("utc",), day_offsets=(-1, 4)))
        assert isinstance(start.value, datetime)
        fbtype = draw(st.sampled_from(_INPUT_FBTYPE_CHOICES))
        if draw(st.booleans()):
            periods.append(
                FreeBusyPeriodSpec(
                    start=start,
                    duration_seconds=draw(st.sampled_from((900, 1800, 3600, 7200))),
                    fbtype=fbtype,
                )
            )
        else:
            delta_m = draw(st.sampled_from((15, 30, 60, 120)))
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
    if draw(st.booleans()):
        dtstart = TimeSpec(kind="utc", value=_wall_dt(base, 0))
        dtend = TimeSpec(kind="utc", value=_wall_dt(base, 23))
    return ResourceSpec(
        freebusy=(
            FreeBusyComponentSpec(
                uid=uid, periods=tuple(periods), dtstart=dtstart, dtend=dtend
            ),
        )
    )


@st.composite
def _noise_resource(draw: st.DrawFn, base: date, uid: str) -> ResourceSpec:
    kind = draw(st.sampled_from(("VTODO", "VJOURNAL")))
    start = draw(_timespec_on(base, allowed_kinds=("utc",), day_offsets=(0, 2)))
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
        choice = draw(st.sampled_from(("single", "recurring", "vfreebusy", "noise")))
        if choice == "single":
            items.append(draw(_single_event_resource(base, uid)))
        elif choice == "recurring":
            items.append(draw(_recurring_event_resource(base, uid)))
        elif choice == "vfreebusy":
            items.append(draw(_vfreebusy_resource(base, uid)))
        else:
            items.append(draw(_noise_resource(base, uid)))
    return tuple(items)


def _eval_oracle_rollup(
    groups: list[CollectionGroupSpec],
    win_start: datetime,
    win_end: datetime,
    ics_out: str,
) -> list[str]:
    expected = evaluate_expected_busy(groups, win_start, win_end)
    return evaluate_raw(
        "free_busy_query_rollup_and_bounds",
        policy=ICALDAV_SERVER_POLICY,
        operation={
            "kind": "rollup",
            "query_start": format_utc(win_start),
            "query_end": format_utc(win_end),
            "expected_busy": expected,
        },
        response={
            "status": 200,
            "content_type": "text/calendar; charset=utf-8",
            "body": ics_out,
        },
    )


def test_freebusy_oracle_is_clean_room() -> None:
    """Guardrail: freebusy_oracle.py MUST NOT import icaldav or ical."""
    oracle_path = Path(freebusy_oracle.__file__)
    tree = ast.parse(oracle_path.read_text(encoding="utf-8"), filename=str(oracle_path))
    forbidden: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                if root in ("icaldav", "ical"):
                    forbidden.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            root = node.module.split(".", 1)[0]
            if root in ("icaldav", "ical"):
                forbidden.append(node.module)
    assert forbidden == []


def test_freebusy_oracle_sweep_coalesce_and_dst_self_check() -> None:
    """Self-test oracle endpoint sweep coalescing and DST-aware local-day arithmetic."""
    w0 = datetime(2026, 3, 8, 0, 0, tzinfo=UTC)
    w1 = datetime(2026, 3, 10, 0, 0, tzinfo=UTC)
    merged = sweep_coalesce(
        [
            (
                datetime(2026, 3, 7, 23, 0, tzinfo=UTC),
                datetime(2026, 3, 8, 2, 0, tzinfo=UTC),
            ),
            (
                datetime(2026, 3, 8, 2, 0, tzinfo=UTC),
                datetime(2026, 3, 8, 3, 0, tzinfo=UTC),
            ),
            (
                datetime(2026, 3, 8, 2, 30, tzinfo=UTC),
                datetime(2026, 3, 8, 4, 0, tzinfo=UTC),
            ),
            (
                datetime(2026, 3, 9, 23, 0, tzinfo=UTC),
                datetime(2026, 3, 10, 5, 0, tzinfo=UTC),
            ),
            (
                datetime(2026, 3, 8, 10, 0, tzinfo=UTC),
                datetime(2026, 3, 8, 10, 0, tzinfo=UTC),
            ),
        ],
        w0,
        w1,
    )
    assert merged == [
        (
            datetime(2026, 3, 8, 0, 0, tzinfo=UTC),
            datetime(2026, 3, 8, 4, 0, tzinfo=UTC),
        ),
        (
            datetime(2026, 3, 9, 23, 0, tzinfo=UTC),
            datetime(2026, 3, 10, 0, 0, tzinfo=UTC),
        ),
    ]

    # US spring-forward all-day event (2026-03-08) is 23h; fall-back (2026-11-01) is 25h.
    spring_group = CollectionGroupSpec(
        default_tz_name="America/New_York",
        resources=(
            ResourceSpec(
                events=(
                    EventSpec(
                        uid="dst-spring-allday",
                        dtstart=TimeSpec(kind="date", value=date(2026, 3, 8)),
                    ),
                )
            ),
        ),
    )
    assert evaluate_expected_busy([spring_group], w0, w1) == [
        {"fbtype": "BUSY", "start": "20260308T050000Z", "end": "20260309T040000Z"}
    ]
    fall_group = CollectionGroupSpec(
        default_tz_name="America/New_York",
        resources=(
            ResourceSpec(
                events=(
                    EventSpec(
                        uid="dst-fall-allday",
                        dtstart=TimeSpec(kind="date", value=date(2026, 11, 1)),
                    ),
                    EventSpec(
                        uid="dst-spring-p1d",
                        dtstart=TimeSpec(
                            kind="tzid",
                            value=_wall_dt(date(2026, 3, 8), 0, 30),
                            tz_name="America/New_York",
                        ),
                        duration_days=1,
                        duration_seconds=0,
                    ),
                    EventSpec(
                        uid="dst-spring-pt24h",
                        dtstart=TimeSpec(
                            kind="tzid",
                            value=_wall_dt(date(2026, 3, 8), 0, 30),
                            tz_name="America/New_York",
                        ),
                        duration_days=0,
                        duration_seconds=86400,
                    ),
                )
            ),
        ),
    )
    assert evaluate_expected_busy(
        [fall_group],
        datetime(2026, 11, 1, 0, 0, tzinfo=UTC),
        datetime(2026, 11, 3, 0, 0, tzinfo=UTC),
    ) == [{"fbtype": "BUSY", "start": "20261101T040000Z", "end": "20261102T050000Z"}]
    # Nominal P1D (23h -> 04:30Z) and elapsed PT24H (24h -> 05:30Z) coalesce to 05:30Z.
    assert evaluate_expected_busy([fall_group], w0, w1) == [
        {"fbtype": "BUSY", "start": "20260308T053000Z", "end": "20260309T053000Z"}
    ]
    # RRULE + EXDATE + RECURRENCE-ID override changing STATUS to TENTATIVE.
    recur_group = CollectionGroupSpec(
        default_tz_name="UTC",
        resources=(
            ResourceSpec(
                events=(
                    EventSpec(
                        uid="r-self",
                        dtstart=TimeSpec(
                            kind="utc", value=_wall_dt(date(2026, 6, 1), 9)
                        ),
                        duration_days=0,
                        duration_seconds=3600,
                        rrule=RRuleSpec(freq="DAILY", count=3),
                        exdates=(
                            TimeSpec(kind="utc", value=_wall_dt(date(2026, 6, 2), 9)),
                        ),
                    ),
                    EventSpec(
                        uid="r-self",
                        recurrence_id=TimeSpec(
                            kind="utc", value=_wall_dt(date(2026, 6, 3), 9)
                        ),
                        dtstart=TimeSpec(
                            kind="utc", value=_wall_dt(date(2026, 6, 3), 11)
                        ),
                        duration_days=0,
                        duration_seconds=3600,
                        status="TENTATIVE",
                    ),
                )
            ),
        ),
    )
    assert evaluate_expected_busy(
        [recur_group],
        datetime(2026, 6, 1, 0, 0, tzinfo=UTC),
        datetime(2026, 6, 4, 0, 0, tzinfo=UTC),
    ) == [
        {"fbtype": "BUSY", "start": "20260601T090000Z", "end": "20260601T100000Z"},
        {
            "fbtype": "BUSY-TENTATIVE",
            "start": "20260603T110000Z",
            "end": "20260603T120000Z",
        },
    ]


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
@pytest.mark.xfail(
    strict=True,
    reason=(
        "Upstream ical Event.end adds elapsed timedelta(days=1) to TZID-aware "
        "datetimes instead of a nominal calendar day (RFC 5545 §3.3.6/§3.8.5.3), "
        "emitting 24h instead of 23h/25h across DST transitions."
    ),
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


@pytest.mark.xfail(
    strict=True,
    reason=(
        "RFC 4791 §7.10 lists x-name VEVENT STATUS -> BUSY or x-name, but "
        "RFC 5545 §3.8.1.11 limits statvalue-event to TENTATIVE/CONFIRMED/CANCELLED "
        "and upstream ical rejects STATUS:X-CUSTOM with CalendarParseError, so "
        "build_free_busy_calendar silently skips the entire VCALENDAR resource."
    ),
)
def test_vevent_x_name_status_emits_busy() -> None:
    """RFC 4791 §7.10 maps OPAQUE VEVENT with x-name STATUS to BUSY (or x-name)."""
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
    ics_out = build_free_busy_calendar(
        [ics],
        TimeRange(start=format_utc(win_start), end=format_utc(win_end)),
        now=win_start,
    )
    group = CollectionGroupSpec(
        default_tz_name="UTC",
        resources=(
            ResourceSpec(
                events=(
                    EventSpec(
                        uid="x-status-1",
                        dtstart=TimeSpec(
                            kind="utc", value=_wall_dt(date(2026, 6, 1), 9)
                        ),
                        dtend=TimeSpec(
                            kind="utc", value=_wall_dt(date(2026, 6, 1), 10)
                        ),
                        status="X-CUSTOM",
                    ),
                )
            ),
        ),
    )
    assert _eval_oracle_rollup([group], win_start, win_end, ics_out) == []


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
@pytest.mark.xfail(
    strict=True,
    reason=(
        "Upstream ical computes elapsed DURATION:PT24H on naive floating datetimes "
        "before default_tz is applied (RFC 4791 §7.3, RFC 5545 §3.3.6), yielding "
        "23h/25h instead of 24h elapsed across DST transitions."
    ),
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


@pytest.mark.xfail(
    strict=True,
    reason=(
        "Upstream ical derives recurring floating VEVENT duration from naive "
        "DTEND - DTSTART before applying default_tz (RFC 4791 §7.3, RFC 5545 §3.8.5.3), "
        "expanding subsequent occurrences to 3h30m instead of 2h30m after spring-forward."
    ),
)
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


@pytest.mark.xfail(
    strict=True,
    reason=(
        "Upstream ical applies elapsed DURATION:PT2H to a naive floating RDATE "
        "before applying default_tz (RFC 4791 §7.3, RFC 5545 §3.3.6), emitting "
        "3h instead of 2h on fall-back day."
    ),
)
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
