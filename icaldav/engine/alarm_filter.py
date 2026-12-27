"""RFC 4791 §9.9 / RFC 5545 §3.6.6 VALARM time-range overlap evaluation."""

from __future__ import annotations

from collections.abc import Sequence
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


def _trigger_overlaps(
    anchor_utc: datetime,
    trigger_us: int,
    repeat: int,
    step_us: int,
    start_dt: datetime,
    end_dt: datetime,
) -> bool:
    """Return True if any `anchor_utc + trigger_us + k * step_us` (0 <= k <= repeat) lies in `[start_dt, end_dt)`."""
    lo = to_micros(start_dt - anchor_utc) - trigger_us
    hi = to_micros(end_dt - anchor_utc) - trigger_us
    if repeat == 0:
        return lo <= 0 < hi
    k_min = max(0, (lo + step_us - 1) // step_us)
    return k_min <= repeat and k_min * step_us < hi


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


def _recurring_alarm_overlaps[ItemT: (Event, Todo)](
    item: ItemT,
    timeline_items: list[ItemT],
    alarm: Alarm,
    trigger_us: int,
    repeat: int,
    step_us: int,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Expand `timeline_items` for a relative VALARM belonging to `item`."""
    if _alarm_has_no_end_anchor(item, alarm):
        return False
    window = _alarm_search_window(start_dt, end_dt, trigger_us, repeat, step_us)
    if window is None:
        return False
    search_start, search_end = window
    check_pre_window_recurrence(
        timeline_items, search_start, default_tz, max_steps=MAX_ALARM_INSTANCES
    )
    for count, inst in enumerate(
        generic_timeline(timeline_items, default_tz).overlapping(
            search_start, search_end
        ),
        start=1,
    ):
        if count > MAX_ALARM_INSTANCES:
            raise ExpansionLimitError(
                f"Alarm recurrence expansion exceeds limit of {MAX_ALARM_INSTANCES} instances"
            )
        if not _item_alarms(inst):
            continue
        anchor_utc = _alarm_anchor_utc(inst, alarm, default_tz)
        if anchor_utc is not None and _trigger_overlaps(
            anchor_utc, trigger_us, repeat, step_us, start_dt, end_dt
        ):
            return True
    return False


def _alarm_overlaps[ItemT: (Event, Todo)](
    parent_items: Sequence[ItemT],
    parent_idx: int,
    alarm: Alarm,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Evaluate RFC 4791 §9.9 time-range overlap for one VALARM on `parent_items[parent_idx]`."""
    repeat, step_us = _alarm_repeat_params(alarm)
    if isinstance(alarm.trigger, datetime):
        try:
            trigger_dt = to_utc(alarm.trigger, default_tz)
        except OverflowError:
            return False
        return _trigger_overlaps(trigger_dt, 0, repeat, step_us, start_dt, end_dt)

    item = parent_items[parent_idx]
    trigger_us = to_micros(alarm.trigger)
    timeline_items = _alarm_timeline_items(item, parent_items, alarm)
    if timeline_items is not None:
        return _recurring_alarm_overlaps(
            item,
            timeline_items,
            alarm,
            trigger_us,
            repeat,
            step_us,
            start_dt,
            end_dt,
            default_tz,
        )
    anchor_utc = _alarm_anchor_utc(item, alarm, default_tz)
    return anchor_utc is not None and _trigger_overlaps(
        anchor_utc, trigger_us, repeat, step_us, start_dt, end_dt
    )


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
    if candidate_idx is None:
        return any(
            _alarm_overlaps(
                parent_items,
                parent_idx,
                alarm,
                start_dt,
                end_dt,
                default_tz,
            )
            for alarm in alarms
        )
    return _alarm_overlaps(
        parent_items,
        parent_idx,
        alarms[candidate_idx],
        start_dt,
        end_dt,
        default_tz,
    )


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
