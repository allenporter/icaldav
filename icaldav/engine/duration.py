"""RFC 5545 §3.3.6 duration helpers, EXDATE scoping, and bounded recurrence iteration."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta, tzinfo
from typing import TypeVar

from ical.event import Event
from ical.journal import Journal
from ical.timeline import generic_timeline
from ical.todo import Todo
from ical.types.duration import add_duration as ical_add_duration
from ical.types.recur import Frequency, Range, Recur, RecurrenceId

from icaldav.protocol import ICalComponent

type RecurringItem = Event | Todo | Journal

COMP_LIST_ATTRS: dict[str, str] = {
    ICalComponent.VEVENT: "events",
    ICalComponent.VTODO: "todos",
    ICalComponent.VJOURNAL: "journal",
}

MAX_EXPAND_INSTANCES = 50_000
"""Maximum total recurrence instances expanded across a single REPORT request."""

MIN_DT = datetime(1, 1, 1, tzinfo=UTC)
MAX_DT = datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC)


def to_micros(delta: timedelta) -> int:
    """Convert a timedelta to exact integer microseconds."""
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


MAX_DT_US = to_micros(MAX_DT - MIN_DT)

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


@dataclass
class ExpansionBudget:
    """Shared remaining recurrence-instance budget across one REPORT request."""

    remaining: int = field(default_factory=lambda: MAX_EXPAND_INSTANCES)

    def consume(self) -> None:
        """Decrement the remaining instance budget or raise `ExpansionLimitError`."""
        self.remaining -= 1
        if self.remaining < 0:
            raise ExpansionLimitError(
                f"Recurrence expansion exceeds limit of {MAX_EXPAND_INSTANCES} instances"
            )


def to_utc(val: date | datetime, default_tz: tzinfo = UTC) -> datetime:
    """Convert an iCalendar date or datetime to a timezone-aware UTC datetime."""
    if isinstance(val, datetime):
        if val.tzinfo is None:
            return val.replace(tzinfo=default_tz).astimezone(UTC)
        return val.astimezone(UTC)
    return datetime(val.year, val.month, val.day, tzinfo=default_tz).astimezone(UTC)


def to_utc_clamped(val: date | datetime, default_tz: tzinfo) -> datetime:
    """Convert `val` to UTC, clamping boundary year 0001/9999 overflows."""
    try:
        return to_utc(val, default_tz)
    except OverflowError:
        return MIN_DT if val.year < 5000 else MAX_DT


def pad_time_window(
    start_dt: datetime,
    end_dt: datetime,
    pad: timedelta,
) -> tuple[datetime, datetime]:
    """Expand `[start_dt, end_dt)` by `pad` on both sides without overflowing MIN_DT/MAX_DT."""
    w_start = start_dt - pad if start_dt - MIN_DT > pad else MIN_DT
    w_end = end_dt + pad if MAX_DT - end_dt > pad else MAX_DT
    return w_start, w_end


def add_duration_utc(
    dtstart: date | datetime,
    duration: timedelta,
    default_tz: tzinfo,
) -> datetime:
    """Add an RFC 5545 §3.3.6 duration and return the result as an aware UTC datetime."""
    return to_utc(ical_add_duration(dtstart, duration, default_tz), default_tz)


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


_BoundItemT = TypeVar("_BoundItemT", bound=Event | Todo | Journal)


def with_override_exdates(
    master: _BoundItemT,
    items: Sequence[Event | Todo | Journal],
) -> _BoundItemT:
    """Return `master` with sibling RECURRENCE-ID anchor slots excluded via EXDATE matching `ical`."""
    if master.recurrence_id is not None or not master.uid:
        return master
    extra_exdates: list[date | datetime] = []
    for sib in items:
        if sib is master or sib.uid != master.uid or sib.recurrence_id is None:
            continue
        try:
            # to_value returns only date/datetime (stripping RANGE, which is illegal on EXDATE).
            rid_val = RecurrenceId.to_value(sib.recurrence_id)
        except ValueError:
            continue
        extra_exdates.extend(_normalize_exdate_for_master(master.dtstart, rid_val))
    if not extra_exdates:
        return master
    return master.model_copy(update={"exdate": [*master.exdate, *extra_exdates]})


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


def bounded_overlapping(
    items: Sequence[_BoundItemT],
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    *,
    max_instances: int = MAX_TIMELINE_INSTANCES,
    budget: ExpansionBudget | None = None,
    pre_window_cutoff: datetime | None = None,
) -> Iterator[_BoundItemT]:
    """Yield overlapping timeline instances while enforcing pre-window and yield limits."""
    cutoff = start_dt if pre_window_cutoff is None else pre_window_cutoff
    check_pre_window_recurrence(items, cutoff, default_tz, max_steps=max_instances)
    count = 0
    for inst in generic_timeline(list(items), default_tz).overlapping(start_dt, end_dt):
        if budget is not None:
            budget.consume()
        else:
            count += 1
            if count > max_instances:
                raise ExpansionLimitError(
                    f"Recurrence expansion exceeds limit of {max_instances} instances"
                )
        yield inst


def is_recurring(item: RecurringItem) -> bool:
    """Return True if `item` defines a recurrence set via RRULE or RDATE."""
    return item.dtstart is not None and (item.rrule is not None or bool(item.rdate))


def is_this_and_future(item: Event | Todo | Journal) -> bool:
    """Return True if `item` carries `RECURRENCE-ID;RANGE=THISANDFUTURE`."""
    return (
        item.recurrence_id is not None
        and item.recurrence_id.range == Range.THIS_AND_FUTURE
    )


def prepare_dated_timeline_items(
    items: Sequence[_BoundItemT],
) -> list[_BoundItemT]:
    """Filter undated VTODOs out of `items` and inject their RECURRENCE-IDs as EXDATEs on recurring masters."""
    undated_todos: list[Todo] = [
        item for item in items if isinstance(item, Todo) and item.dtstart is None
    ]
    dated: list[_BoundItemT] = []
    for item in items:
        if isinstance(item, Todo) and item.dtstart is None:
            continue
        if (
            undated_todos
            and item.recurrence_id is None
            and (item.rrule is not None or item.rdate)
        ):
            dated.append(with_override_exdates(item, undated_todos))
        else:
            dated.append(item)
    return dated


def todo_duration_overlaps(
    dtstart: date | datetime,
    dtstart_utc: datetime,
    duration: timedelta,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Evaluate RFC 4791 §9.9 VTODO row 1 using RFC 5545 §3.3.6 DURATION arithmetic."""
    try:
        end_utc = add_duration_utc(dtstart, duration, default_tz)
    except OverflowError:
        dur_us = to_micros(duration)
        return to_micros(start_dt - dtstart_utc) <= dur_us and (
            end_dt > dtstart_utc or to_micros(end_dt - dtstart_utc) >= dur_us
        )
    return start_dt <= end_utc and (end_dt > dtstart_utc or end_dt >= end_utc)
