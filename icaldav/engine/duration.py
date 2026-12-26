"""RFC 5545 §3.3.6 DURATION parsing and DST-aware component overlap helpers."""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta, timezone, tzinfo
from zoneinfo import ZoneInfo

from ical.event import Event
from ical.journal import Journal

# TODO(allenporter/ical#1051): Remove low-level ParsedComponent import once ical
# retains nominal vs exact DURATION units on ComponentModel.
from ical.parsing.component import ParsedComponent
from ical.timeline import generic_timeline
from ical.todo import Todo
from ical.types.period import Period
from ical.types.recur import Frequency, Range, Recur, RecurrenceId

from icaldav.protocol import ICalProp

MIN_DT = datetime(1, 1, 1, tzinfo=UTC)
MAX_DT = datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC)
# Covers arbitrary RFC 5545 VTIMEZONE swings (±24h) and dateline jumps (e.g., Pacific/Apia).
DURATION_WINDOW_PAD = timedelta(days=2)

MAX_PRE_WINDOW_RECURRENCE_STEPS = 50_000
"""Maximum estimated pre-window recurrence steps before invoking ical timelines."""

MAX_TIMELINE_INSTANCES = 50_000
"""Maximum yielded recurrence instances per timeline overlap evaluation."""

_FREQ_MIN_SECONDS: dict[Frequency, int] = {
    Frequency.SECONDLY: 1,
    Frequency.MINUTELY: 60,
    Frequency.HOURLY: 3600,
    Frequency.DAILY: 86_400,
    Frequency.WEEKLY: 7 * 86_400,
    Frequency.MONTHLY: 28 * 86_400,
    Frequency.YEARLY: 365 * 86_400,
}

_FREQ_RANK: dict[Frequency, int] = {
    Frequency.YEARLY: 0,
    Frequency.MONTHLY: 1,
    Frequency.WEEKLY: 2,
    Frequency.DAILY: 3,
    Frequency.HOURLY: 4,
    Frequency.MINUTELY: 5,
    Frequency.SECONDLY: 6,
}


class ExpansionLimitError(ValueError):
    """Raised when a time-range span or recurrence expansion exceeds server limits."""


_DURATION_RE = re.compile(
    r"([-+]?)P(?:([0-9]+)W)?(?:([0-9]+)D)?(?:T(?:([0-9]+)H)?(?:([0-9]+)M)?(?:([0-9]+)S)?)?"
)


# TODO(allenporter/ical#1051): Remove ParsedDuration, parse_duration, and add_duration
# once ical preserves RFC 5545 §3.3.6 nominal vs exact DURATION units.
@dataclass(frozen=True)
class ParsedDuration:
    """RFC 5545 §3.3.6 DURATION split into nominal days and exact elapsed time."""

    days: int
    exact: timedelta

    def is_positive(self) -> bool:
        """Return True if this duration advances time forward."""
        return self.days > 0 or (self.days == 0 and self.exact > timedelta(0))


def to_utc(val: date | datetime, default_tz: tzinfo = UTC) -> datetime:
    """Convert an iCalendar date or datetime to a timezone-aware UTC datetime."""
    if isinstance(val, datetime):
        if val.tzinfo is None:
            return val.replace(tzinfo=default_tz).astimezone(UTC)
        return val.astimezone(UTC)
    return datetime(val.year, val.month, val.day, tzinfo=default_tz).astimezone(UTC)


def pad_time_window(
    start_dt: datetime,
    end_dt: datetime,
    pad: timedelta,
) -> tuple[datetime, datetime]:
    """Expand `[start_dt, end_dt)` by `pad` on both sides without overflowing MIN_DT/MAX_DT."""
    w_start = start_dt - pad if start_dt - MIN_DT > pad else MIN_DT
    w_end = end_dt + pad if MAX_DT - end_dt > pad else MAX_DT
    return w_start, w_end


def parse_duration(raw: str) -> ParsedDuration | None:
    """Parse an RFC 5545 §3.3.6 DURATION string, preserving nominal vs exact units.

    Returns None for invalid forms or overflowing exact time components. Accepts
    bare `"P"` as zero to match legacy `ical` (<= 14.3.1) parsing.
    """
    if raw == "P":
        return ParsedDuration(days=0, exact=timedelta(0))
    match = _DURATION_RE.fullmatch(raw)
    if match is None:
        return None
    sign_str, weeks, days, hours, minutes, seconds = match.groups()
    if not any((weeks, days, hours, minutes, seconds)):
        return None
    if "T" in raw and not any((hours, minutes, seconds)):
        return None
    # RFC 5545 §3.3.6: dur-week cannot be combined with dur-date or dur-time.
    if weeks is not None and any((days, hours, minutes, seconds)):
        return None
    try:
        exact = timedelta(
            hours=int(hours or 0),
            minutes=int(minutes or 0),
            seconds=int(seconds or 0),
        )
        total_days = int(weeks or 0) * 7 + int(days or 0)
        _ = timedelta(days=total_days)
    except (OverflowError, ValueError):
        return None
    sign = -1 if sign_str == "-" else 1
    return ParsedDuration(
        days=-total_days if sign < 0 else total_days,
        exact=-exact if sign < 0 else exact,
    )


def add_duration(
    dtstart: date | datetime,
    duration: ParsedDuration,
    default_tz: tzinfo,
) -> date | datetime:
    """Add an RFC 5545 §3.3.6 duration (nominal days first, then exact elapsed time).

    Preserves a `date` result when `dtstart` is a `DATE` and the duration has no time part.
    Raises `OverflowError` if shifting past `date`/`datetime` bounds.
    """
    base = dtstart + timedelta(days=duration.days) if duration.days else dtstart
    if not isinstance(base, datetime) and duration.exact == timedelta(0):
        return base
    return to_utc(base, default_tz) + duration.exact


def add_duration_utc(
    dtstart: date | datetime,
    duration: ParsedDuration,
    default_tz: tzinfo,
) -> datetime:
    """Add an RFC 5545 §3.3.6 duration and return the result as an aware UTC datetime."""
    return to_utc(add_duration(dtstart, duration, default_tz), default_tz)


def _is_fixed_offset_tz(tz: tzinfo) -> bool:
    """Return True for fixed-offset tzinfo implementations that never undergo DST shifts."""
    return isinstance(tz, timezone) or (isinstance(tz, ZoneInfo) and tz.key == "UTC")


def _dt_needs_window_pad(
    dt: date | datetime,
    raw_duration: ParsedDuration,
    default_tz: tzinfo,
) -> bool:
    """Return True when `ical`'s `add_elapsed_duration` can diverge on `dt + raw_duration`."""
    if not isinstance(dt, datetime):
        # ical truncates sub-day exact durations on `date` and treats PT24H as a nominal day.
        return raw_duration.exact != timedelta(0) or (
            raw_duration.days != 0 and not _is_fixed_offset_tz(default_tz)
        )
    if dt.tzinfo is None:
        return not _is_fixed_offset_tz(default_tz)
    return raw_duration.days != 0 and not _is_fixed_offset_tz(dt.tzinfo)


# TODO(allenporter/ical#1051): Remove ±2-day timeline window padding once ical
# applies nominal vs exact DURATION arithmetic in RecurAdapter and Timespan.
def needs_duration_window_pad(
    items: Sequence[Event | Todo],
    raw_duration: ParsedDuration,
    default_tz: tzinfo,
) -> bool:
    """Return True when `ical`'s elapsed-duration timeline can diverge from RFC 5545 §3.3.6."""
    if raw_duration.days == 0 and raw_duration.exact == timedelta(0):
        return False
    for item in items:
        if item.dtstart is not None and _dt_needs_window_pad(
            item.dtstart, raw_duration, default_tz
        ):
            return True
        if any(
            not isinstance(r, Period)
            and _dt_needs_window_pad(r, raw_duration, default_tz)
            for r in item.rdate
        ):
            return True
    return False


def extract_component_duration(comp: ParsedComponent) -> ParsedDuration | None:
    """Parse a component's single raw DURATION property, or None if absent/duplicate/invalid."""
    dur_props = [p for p in comp.properties if p.name.upper() == ICalProp.DURATION]
    if len(dur_props) != 1:
        return None
    return parse_duration(dur_props[0].value)


def extract_component_durations(
    root_comp: ParsedComponent,
    comp_name: str,
) -> list[ParsedDuration | None]:
    """Extract raw RFC 5545 §3.3.6 DURATION values for direct `comp_name` children."""
    return [
        extract_component_duration(comp)
        for comp in root_comp.components
        if comp.name.upper() == comp_name
    ]


def _normalize_exdate_for_master(
    master_dtstart: date | datetime | None,
    rid_val: date | datetime,
) -> tuple[date | datetime, ...]:
    """Normalize `rid_val` to `master_dtstart`'s kind/tzinfo matching `ical.FilteredRecurrenceIterable`."""
    if master_dtstart is None or type(master_dtstart) is not type(rid_val):
        return ()
    if isinstance(master_dtstart, datetime) and isinstance(rid_val, datetime):
        if master_dtstart.tzinfo is None:
            # Floating series: ical matches RECURRENCE-ID by written wall time (not default_tz).
            return (rid_val.replace(tzinfo=None),)
        if rid_val.tzinfo is None:
            # Aware series + floating override: ical interprets the floating wall time in the series zone.
            first = rid_val.replace(tzinfo=master_dtstart.tzinfo, fold=0)
            second = rid_val.replace(tzinfo=master_dtstart.tzinfo, fold=1)
            return (
                (first,) if first.utcoffset() == second.utcoffset() else (first, second)
            )
        try:
            return (rid_val.astimezone(master_dtstart.tzinfo),)
        except OverflowError:
            return ()
    return (rid_val,)


# CalDAV single-candidate filter/alarm scoping (and mixed-duration splitting until
# TODO(allenporter/ical#1051) lands) expands one master while excluding sibling overrides.
def with_override_exdates[ItemT: (Event, Todo, Journal)](
    master: ItemT,
    items: Sequence[ItemT],
) -> ItemT:
    """Return `master` with sibling RECURRENCE-ID anchor slots excluded via EXDATE matching `ical`."""
    if master.recurrence_id is not None or not master.uid:
        return master
    extra_exdates: list[date | datetime] = []
    for sib in items:
        if sib is master or sib.uid != master.uid or sib.recurrence_id is None:
            continue
        try:
            # to_value returns only date/datetime (stripping RANGE, which is illegal on EXDATE).
            # Full RANGE=THISANDFUTURE series splitting is not yet wired to ical's merge_and_expand_items.
            rid_val = RecurrenceId.to_value(sib.recurrence_id)
        except ValueError:
            continue
        extra_exdates.extend(_normalize_exdate_for_master(master.dtstart, rid_val))
    if not extra_exdates:
        return master
    return master.model_copy(update={"exdate": [*master.exdate, *extra_exdates]})


def has_this_and_future(items: Sequence[Event | Todo]) -> bool:
    """Return True if any item carries `RECURRENCE-ID;RANGE=THISANDFUTURE`."""
    return any(
        item.recurrence_id is not None
        and item.recurrence_id.range == Range.THIS_AND_FUTURE
        for item in items
    )


def group_unique_duration(
    durations: Sequence[ParsedDuration | None],
) -> tuple[bool, ParsedDuration | None]:
    """Return `(has_conflict, unique_duration)` across a UID group's raw DURATION values."""
    unique = {d for d in durations if d is not None}
    if not unique:
        return False, None
    if len(unique) == 1:
        return False, next(iter(unique))
    return True, None


def _event_without_duration_overlaps(
    dtstart: date | datetime,
    dtstart_utc: datetime,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Evaluate RFC 4791 §9.9 VEVENT rows 4–5 (no DTEND and no DURATION)."""
    if isinstance(dtstart, datetime):
        return start_dt <= dtstart_utc < end_dt
    try:
        d_end = to_utc(dtstart + timedelta(days=1), default_tz)
    except OverflowError:
        return end_dt > dtstart_utc
    return start_dt < d_end and end_dt > dtstart_utc


def event_overlaps_with_duration(
    event: Event,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    raw_duration: ParsedDuration,
) -> bool:
    """Evaluate RFC 4791 §9.9 VEVENT overlap using raw nominal/exact DURATION semantics."""
    if event.dtstart is None:
        return False
    try:
        dtstart_utc = to_utc(event.dtstart, default_tz)
    except OverflowError:
        return False
    # Check dtend and duration so DTEND overrides and RDATE;VALUE=PERIOD instances keep their end.
    if event.dtend is not None:
        try:
            return start_dt < to_utc(event.dtend, default_tz) and end_dt > dtstart_utc
        except OverflowError:
            return False
    if event.duration is None:
        return _event_without_duration_overlaps(
            event.dtstart, dtstart_utc, start_dt, end_dt, default_tz
        )
    if not raw_duration.is_positive():
        return start_dt <= dtstart_utc < end_dt
    try:
        end_utc = add_duration_utc(event.dtstart, raw_duration, default_tz)
    except OverflowError:
        return end_dt > dtstart_utc
    return start_dt < end_utc and end_dt > dtstart_utc


def _by_rule_expander_multiplier(rrule: Recur) -> int:
    """Return the per-period expansion factor for BY* parts coarser than `rrule.freq` (RFC 5545 §3.3.10)."""
    rank = _FREQ_RANK.get(rrule.freq, 3)
    parts: tuple[tuple[int, Sequence[object] | None], ...] = (
        (1, rrule.by_month),
        (1, rrule.by_week_no),
        (1, rrule.by_year_day),
        (2, rrule.by_month_day),
        (3, rrule.by_weekday),
        (4, rrule.by_hour),
        (5, rrule.by_minute),
        (6, rrule.by_second),
    )
    mult = 1
    for max_rank, values in parts:
        if rank < max_rank and values:
            mult *= len(values)
    if rrule.by_setpos:
        mult = min(mult, len(rrule.by_setpos))
    return mult


def _estimate_pre_window_steps(
    dtstart_utc: datetime,
    rrule: Recur,
    window_start: datetime,
    default_tz: tzinfo,
) -> int:
    """Estimate how many recurrence steps ical must materialize before `window_start`."""
    cutoff = window_start
    if rrule.until is not None:
        try:
            cutoff = min(cutoff, to_utc(rrule.until, default_tz))
        except OverflowError:
            pass
    if cutoff <= dtstart_utc:
        return 0
    delta_seconds = int((cutoff - dtstart_utc).total_seconds())
    base_seconds = _FREQ_MIN_SECONDS.get(rrule.freq, 86_400)
    step_seconds = base_seconds * max(1, rrule.interval or 1)
    # Ceiling division ensures dense BY* expanders inside a partial period are still counted.
    periods = max(1, (delta_seconds + step_seconds - 1) // step_seconds)
    estimated = periods * _by_rule_expander_multiplier(rrule)
    return min(estimated, rrule.count) if rrule.count is not None else estimated


# TODO(allenporter/ical#1053): Replace static pre-window RRULE step estimator once
# ical enforces native step/iteration bounds in Timeline and RulesetIterable.
def check_pre_window_recurrence(
    items: Sequence[Event | Todo | Journal],
    window_start: datetime,
    default_tz: tzinfo,
    *,
    max_steps: int = MAX_PRE_WINDOW_RECURRENCE_STEPS,
) -> None:
    """Raise `ExpansionLimitError` if any item's RRULE requires too many pre-window steps.

    ical's `LazyCachedIterable.iter_from(cutoff)` materializes and caches every
    occurrence from `dtstart` up to `window_start` before yielding the first
    overlapping instance, so checking before invoking timelines prevents CPU/OOM DoS.
    """
    for item in items:
        if item.rrule is None or item.dtstart is None:
            continue
        try:
            dtstart_utc = to_utc(item.dtstart, default_tz)
        except OverflowError:
            continue
        if (
            _estimate_pre_window_steps(
                dtstart_utc, item.rrule, window_start, default_tz
            )
            > max_steps
        ):
            raise ExpansionLimitError(
                f"Recurrence pre-window expansion exceeds limit of {max_steps} steps"
            )


def bounded_overlapping[ItemT: (Event, Todo, Journal)](
    items: Sequence[ItemT],
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    *,
    max_instances: int = MAX_TIMELINE_INSTANCES,
) -> Iterator[ItemT]:
    """Yield overlapping timeline instances while enforcing pre-window and yield limits."""
    check_pre_window_recurrence(items, start_dt, default_tz, max_steps=max_instances)
    count = 0
    for inst in generic_timeline(list(items), default_tz).overlapping(start_dt, end_dt):
        count += 1
        if count > max_instances:
            raise ExpansionLimitError(
                f"Recurrence expansion exceeds limit of {max_instances} instances"
            )
        yield inst


def vevent_list_overlaps(
    events: list[Event],
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    raw_duration: ParsedDuration | None,
) -> bool:
    """Evaluate timeline overlap for a VEVENT list sharing a single optional raw DURATION."""
    if raw_duration is None:
        return any(bounded_overlapping(events, start_dt, end_dt, default_tz))
    if needs_duration_window_pad(events, raw_duration, default_tz):
        w_start, w_end = pad_time_window(start_dt, end_dt, DURATION_WINDOW_PAD)
    else:
        w_start, w_end = start_dt, end_dt
    return any(
        event_overlaps_with_duration(inst, start_dt, end_dt, default_tz, raw_duration)
        for inst in bounded_overlapping(events, w_start, w_end, default_tz)
    )


def _vevent_group_overlaps(
    group_pairs: list[tuple[Event, ParsedDuration | None]],
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Evaluate overlap for a VEVENT UID group with raw DURATION preservation."""
    events = [ev for ev, _ in group_pairs]
    has_conflict, unique_dur = group_unique_duration([d for _, d in group_pairs])
    if not has_conflict or has_this_and_future(events):
        # Keeps ical's RANGE=THISANDFUTURE splitting intact when durations differ.
        return vevent_list_overlaps(events, start_dt, end_dt, default_tz, unique_dur)
    return any(
        vevent_list_overlaps(
            [with_override_exdates(ev, events)]
            if ev.rrule is not None or ev.rdate
            else [ev],
            start_dt,
            end_dt,
            default_tz,
            ev_dur,
        )
        for ev, ev_dur in group_pairs
    )


def matches_vevent_time_range(
    events: list[Event],
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    raw_durations: Sequence[ParsedDuration | None] | None,
) -> bool:
    """Evaluate RFC 4791 §9.9 VEVENT time-range overlap across all VEVENT components."""
    paired = (
        [
            (e, d)
            for e, d in zip(events, raw_durations, strict=True)
            if e.dtstart is not None
        ]
        if raw_durations is not None and len(raw_durations) == len(events)
        else [(e, None) for e in events if e.dtstart is not None]
    )
    if not paired:
        return False
    if all(dur is None for _, dur in paired):
        return vevent_list_overlaps(
            [e for e, _ in paired], start_dt, end_dt, default_tz, None
        )
    grouped: dict[str, list[tuple[Event, ParsedDuration | None]]] = {}
    ungrouped: list[list[tuple[Event, ParsedDuration | None]]] = []
    for pair in paired:
        if pair[0].uid:
            grouped.setdefault(pair[0].uid, []).append(pair)
        else:
            ungrouped.append([pair])
    return any(
        _vevent_group_overlaps(group_pairs, start_dt, end_dt, default_tz)
        for group_pairs in (*grouped.values(), *ungrouped)
    )


def todo_duration_overlaps(
    dtstart: date | datetime,
    dtstart_utc: datetime,
    duration: timedelta,
    raw_duration: ParsedDuration | None,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Evaluate RFC 4791 §9.9 VTODO row 1 using raw nominal/exact DURATION when available."""
    try:
        end_utc = (
            add_duration_utc(dtstart, raw_duration, default_tz)
            if raw_duration is not None
            else dtstart_utc + duration
        )
    except OverflowError:
        is_pos = (
            raw_duration.is_positive()
            if raw_duration is not None
            else duration > timedelta(0)
        )
        return end_dt > dtstart_utc if is_pos else False
    return start_dt <= end_utc and (end_dt > dtstart_utc or end_dt >= end_utc)
