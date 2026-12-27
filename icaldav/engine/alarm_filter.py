"""RFC 4791 §9.9 / RFC 5545 §3.6.6 VALARM time-range overlap evaluation."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, tzinfo

from ical.alarm import Alarm, Related
from ical.calendar import Calendar
from ical.event import Event
from ical.exceptions import CalendarError
from ical.timeline import generic_timeline
from ical.todo import Todo
from ical.types.period import Period
from ical.types.recur import Range

from icaldav.engine.duration import (
    add_duration_utc,
    check_pre_window_recurrence,
)
from icaldav.engine.time_range import (
    MAX_DT_US,
    MIN_DT,
    ExpansionLimitError,
    to_micros,
    to_utc,
    with_override_exdates,
)
from icaldav.protocol import ICalComponent

MAX_ALARM_INSTANCES = 50_000
"""Maximum recurrence instances inspected while evaluating a single VALARM time-range."""


@dataclass(frozen=True)
class AlarmOccurrence[ItemT: (Event, Todo)]:
    """A resolved VALARM trigger instant with its source alarm and owning occurrence."""

    time: datetime
    """Resolved UTC trigger datetime."""

    alarm: Alarm
    """Source VALARM definition."""

    item: ItemT
    """Expanded VEVENT or VTODO occurrence that fired this alarm."""


def _alarm_repeat_params(alarm: Alarm) -> tuple[int, int]:
    """Return `(repeat_count, step_micros)` for positive RFC 5545 §3.6.6 alarm repeats."""
    if (
        not alarm.repeat
        or alarm.repeat <= 0
        or alarm.duration is None
        or alarm.duration <= timedelta(0)
    ):
        return 0, 0
    return alarm.repeat, to_micros(alarm.duration)


def _iter_triggers_in_window(
    anchor_utc: datetime,
    trigger_us: int,
    repeat: int,
    step_us: int,
    start_dt: datetime,
    end_dt: datetime,
) -> Iterator[datetime]:
    """Yield trigger datetimes `anchor_utc + trigger_us + k * step_us` in `[start_dt, end_dt)`."""
    lo = to_micros(start_dt - anchor_utc) - trigger_us
    hi = to_micros(end_dt - anchor_utc) - trigger_us
    if repeat == 0:
        if lo <= 0 < hi:
            yield start_dt + timedelta(microseconds=-lo)
        return
    k = max(0, (lo + step_us - 1) // step_us)
    while k <= repeat and k * step_us < hi:
        yield start_dt + timedelta(microseconds=k * step_us - lo)
        k += 1


def _todo_end_anchor_utc(todo: Todo, default_tz: tzinfo) -> datetime | None:
    """Return the UTC end anchor for a VTODO (DUE or DTSTART + DURATION), or None."""
    if todo.due is None and (todo.dtstart is None or todo.duration is None):
        return None
    end = todo.end
    return None if end is None else to_utc(end, default_tz)


def _alarm_anchor_utc(
    item: Event | Todo,
    alarm: Alarm,
    default_tz: tzinfo,
) -> datetime | None:
    """Return the UTC anchor datetime for a relative VALARM trigger, or None if undefined."""
    try:
        if alarm.trigger_related != Related.END:
            return None if item.dtstart is None else to_utc(item.dtstart, default_tz)
        has_explicit_end = (
            item.dtend is not None if isinstance(item, Event) else item.due is not None
        )
        if (
            not has_explicit_end
            and item.dtstart is not None
            and item.duration is not None
        ):
            return add_duration_utc(item.dtstart, item.duration, default_tz)
        if isinstance(item, Event):
            return None if item.dtstart is None else to_utc(item.end, default_tz)
        return _todo_end_anchor_utc(item, default_tz)
    except OverflowError:
        return None


def _alarm_search_window(
    start_dt: datetime,
    end_dt: datetime,
    trigger_us: int,
    repeat: int,
    step_us: int,
) -> tuple[datetime, datetime] | None:
    """Compute the clamped UTC recurrence search window for a relative VALARM, or None if empty."""
    max_offset_us = trigger_us + repeat * step_us
    start_us = to_micros(start_dt - MIN_DT)
    end_us = to_micros(end_dt - MIN_DT)
    # Clamp both ends to [0, MAX_DT_US]; ±1s pad captures zero-duration boundary instances.
    search_start_us = max(0, min(MAX_DT_US, start_us - max_offset_us - 1_000_000))
    search_end_us = max(0, min(MAX_DT_US, end_us - trigger_us + 1_000_000))
    if search_start_us >= search_end_us:
        return None
    return (
        MIN_DT + timedelta(microseconds=search_start_us),
        MIN_DT + timedelta(microseconds=search_end_us),
    )


def _alarm_has_no_end_anchor(item: Event | Todo, alarm: Alarm) -> bool:
    """Return True when a recurring Todo RELATED=END alarm cannot resolve an end anchor."""
    return (
        isinstance(item, Todo)
        and alarm.trigger_related == Related.END
        and item.due is None
        and item.duration is None
        and not any(isinstance(r, Period) for r in item.rdate)
    )


def _is_recurring(item: Event | Todo) -> bool:
    """Return True if `item` defines a recurrence set via RRULE or RDATE."""
    return item.dtstart is not None and (item.rrule is not None or bool(item.rdate))


def _is_this_and_future(item: Event | Todo) -> bool:
    """Return True if `item` carries `RECURRENCE-ID;RANGE=THISANDFUTURE`."""
    return (
        item.recurrence_id is not None
        and item.recurrence_id.range == Range.THIS_AND_FUTURE
    )


def _item_alarms(item: Event | Todo) -> list[Alarm]:
    """Return the VALARM list on an `Event` or `Todo`."""
    return item.alarm if isinstance(item, Event) else item.alarms


def _with_alarms[ItemT: (Event, Todo)](item: ItemT, alarms: list[Alarm]) -> ItemT:
    """Return a shallow copy of `item` with its VALARM list replaced by `alarms`."""
    field = "alarm" if isinstance(item, Event) else "alarms"
    return item.model_copy(update={field: alarms})


def _alarm_timeline_items[ItemT: (Event, Todo)](
    item: ItemT,
    parent_items: Sequence[ItemT],
    alarm: Alarm,
) -> list[ItemT] | None:
    """Return timeline items for evaluating `alarm` on `item`, or None to evaluate `item` directly."""
    if isinstance(item, Todo) and item.dtstart is None:
        return None
    item_is_recurring = _is_recurring(item)
    if item.uid and (item_is_recurring or _is_this_and_future(item)):
        same_uid = [other for other in parent_items if other.uid == item.uid]
        # Keep undated VTODOs out of generic_timeline so they match time_range.py
        # and calendar_expand.py (avoiding Todo.computed_duration's 1-day default).
        undated_todos = [
            other
            for other in same_uid
            if isinstance(other, Todo) and other.dtstart is None
        ]
        dated = [
            other
            for other in same_uid
            if not (isinstance(other, Todo) and other.dtstart is None)
        ]
        if any(_is_this_and_future(other) for other in dated) and (
            item_is_recurring or any(_is_recurring(other) for other in dated)
        ):
            # Tag only `item` with `[alarm]` so generic_timeline handles
            # RANGE=THISANDFUTURE splitting, shifting, and SEQUENCE tie-breaking natively.
            timeline_items: list[ItemT] = []
            for other in dated:
                scoped = (
                    with_override_exdates(other, undated_todos)
                    if undated_todos
                    and other.recurrence_id is None
                    and _is_recurring(other)
                    else other
                )
                timeline_items.append(
                    _with_alarms(scoped, [alarm] if other is item else [])
                )
            return timeline_items
    if item_is_recurring:
        return [with_override_exdates(item, parent_items)]
    return None


def _iter_recurring_alarm_occurrences[ItemT: (Event, Todo)](
    item: ItemT,
    timeline_items: list[ItemT],
    alarm: Alarm,
    trigger_us: int,
    repeat: int,
    step_us: int,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    max_instances: int,
) -> Iterator[AlarmOccurrence[ItemT]]:
    """Expand `timeline_items` and yield matching `AlarmOccurrence`s belonging to `item`."""
    if _alarm_has_no_end_anchor(item, alarm):
        return
    window = _alarm_search_window(start_dt, end_dt, trigger_us, repeat, step_us)
    if window is None:
        return
    search_start, search_end = window
    check_pre_window_recurrence(
        timeline_items, search_start, default_tz, max_steps=max_instances
    )
    for count, inst in enumerate(
        generic_timeline(timeline_items, default_tz).overlapping(
            search_start, search_end
        ),
        start=1,
    ):
        if count > max_instances:
            raise ExpansionLimitError(
                f"Alarm recurrence expansion exceeds limit of {max_instances} instances"
            )
        if not _item_alarms(inst):
            continue
        anchor_utc = _alarm_anchor_utc(inst, alarm, default_tz)
        if anchor_utc is not None:
            for trigger_time in _iter_triggers_in_window(
                anchor_utc, trigger_us, repeat, step_us, start_dt, end_dt
            ):
                yield AlarmOccurrence(time=trigger_time, alarm=alarm, item=inst)


def _iter_item_alarm_occurrences[ItemT: (Event, Todo)](
    item: ItemT,
    parent_items: Sequence[ItemT],
    alarm: Alarm,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    max_instances: int,
) -> Iterator[AlarmOccurrence[ItemT]]:
    """Yield resolved `AlarmOccurrence`s in `[start_dt, end_dt)` for one VALARM on `item`."""
    repeat, step_us = _alarm_repeat_params(alarm)
    if isinstance(alarm.trigger, datetime):
        try:
            trigger_dt = to_utc(alarm.trigger, default_tz)
        except OverflowError:
            return
        for trigger_time in _iter_triggers_in_window(
            trigger_dt, 0, repeat, step_us, start_dt, end_dt
        ):
            yield AlarmOccurrence(time=trigger_time, alarm=alarm, item=item)
        return

    trigger_us = to_micros(alarm.trigger)
    timeline_items = _alarm_timeline_items(item, parent_items, alarm)
    if timeline_items is not None:
        yield from _iter_recurring_alarm_occurrences(
            item,
            timeline_items,
            alarm,
            trigger_us,
            repeat,
            step_us,
            start_dt,
            end_dt,
            default_tz,
            max_instances,
        )
        return
    anchor_utc = _alarm_anchor_utc(item, alarm, default_tz)
    if anchor_utc is not None:
        for trigger_time in _iter_triggers_in_window(
            anchor_utc, trigger_us, repeat, step_us, start_dt, end_dt
        ):
            yield AlarmOccurrence(time=trigger_time, alarm=alarm, item=item)


# TODO: Consider upstreaming an alarm timeline (`alarm_timeline(items, tzinfo)` /
# `Calendar.alarm_timeline_tz(tzinfo)`) to `ical` once it supports `tzinfo`-scoped
# floating/DATE anchors, `Todo`, lazy REPEAT seeking, and bounded recurrence steps.
class AlarmTimeline[ItemT: (Event, Todo)]:
    """Timeline view of resolved VALARM trigger occurrences across Event or Todo items."""

    def __init__(
        self,
        items: Sequence[ItemT],
        default_tz: tzinfo,
        *,
        max_instances: int | None = None,
    ) -> None:
        self._items = items
        self._default_tz = default_tz
        self._max_instances = max_instances

    def overlapping(
        self,
        start_dt: datetime,
        end_dt: datetime,
    ) -> Iterator[AlarmOccurrence[ItemT]]:
        """Yield matching alarm occurrences lazily whose trigger time lies in `[start_dt, end_dt)`."""
        limit = (
            MAX_ALARM_INSTANCES if self._max_instances is None else self._max_instances
        )
        for item in self._items:
            for alarm in _item_alarms(item):
                yield from _iter_item_alarm_occurrences(
                    item,
                    self._items,
                    alarm,
                    start_dt,
                    end_dt,
                    self._default_tz,
                    limit,
                )


def alarm_timeline[ItemT: (Event, Todo)](
    items: Sequence[ItemT],
    default_tz: tzinfo,
    *,
    max_instances: int | None = None,
) -> AlarmTimeline[ItemT]:
    """Return an `AlarmTimeline` resolving VALARM triggers across `items` in `default_tz`."""
    return AlarmTimeline(items, default_tz, max_instances=max_instances)


def _eval_parent_alarms[ItemT: (Event, Todo)](
    parent_items: Sequence[ItemT],
    parent_idx: int,
    alarms: Sequence[Alarm],
    expected_count: int,
    candidate_idx: int | None,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Evaluate VALARM time-range overlap across all alarms or strictly `alarms[candidate_idx]`."""
    if len(alarms) != expected_count:
        return False
    target = parent_items[parent_idx]
    target_alarms = list(alarms) if candidate_idx is None else [alarms[candidate_idx]]
    if target.uid and (_is_recurring(target) or _is_this_and_future(target)):
        scoped = [
            _with_alarms(other, target_alarms if other is target else [])
            for other in parent_items
            if other.uid == target.uid
        ]
    else:
        scoped = [_with_alarms(target, target_alarms)]
    return any(alarm_timeline(scoped, default_tz).overlapping(start_dt, end_dt))


def matches_valarm_time_range(
    calendar: Calendar | None,
    default_tz: tzinfo,
    parent_comp: tuple[str, int, int] | None,
    expected_count: int,
    candidate_idx: int | None,
    start_dt: datetime,
    end_dt: datetime,
) -> bool:
    """Evaluate a VALARM comp-filter time-range against its enclosing VEVENT or VTODO."""
    if parent_comp is None or calendar is None:
        return False
    parent_name, parent_idx, parent_expected_count = parent_comp
    try:
        if (
            parent_name == ICalComponent.VEVENT
            and len(calendar.events) == parent_expected_count
        ):
            return _eval_parent_alarms(
                calendar.events,
                parent_idx,
                calendar.events[parent_idx].alarm,
                expected_count,
                candidate_idx,
                start_dt,
                end_dt,
                default_tz,
            )
        if (
            parent_name == ICalComponent.VTODO
            and len(calendar.todos) == parent_expected_count
        ):
            return _eval_parent_alarms(
                calendar.todos,
                parent_idx,
                calendar.todos[parent_idx].alarms,
                expected_count,
                candidate_idx,
                start_dt,
                end_dt,
                default_tz,
            )
    except CalendarError:
        return False
    return False
