"""RFC 4791 §9.9 / RFC 5545 §3.6.6 VALARM time-range overlap evaluation."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta, tzinfo
from typing import TypeVar

from ical.alarm import Alarm, Related
from ical.calendar import Calendar
from ical.event import Event
from ical.exceptions import CalendarError
from ical.todo import Todo
from ical.types.period import Period

from icaldav.engine.duration import (
    add_duration_utc,
    bounded_overlapping,
    is_recurring,
    is_this_and_future,
    prepare_dated_timeline_items,
    to_micros,
    to_utc,
    with_override_exdates,
)
from icaldav.engine.time_range import clamp_shifted_window
from icaldav.protocol import ICalComponent

MAX_ALARM_INSTANCES = 50_000
"""Maximum recurrence instances inspected while evaluating a single VALARM time-range."""

_ItemT = TypeVar("_ItemT", Event, Todo)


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


def _triggers_in_window(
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
    k = max(0, (lo + step_us - 1) // step_us)
    return k <= repeat and k * step_us < hi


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
        if item.due is None and (item.dtstart is None or item.duration is None):
            return None
        return None if item.end is None else to_utc(item.end, default_tz)
    except OverflowError:
        return None


def _alarm_has_no_end_anchor(item: Event | Todo, alarm: Alarm) -> bool:
    """Return True when a recurring Todo RELATED=END alarm cannot resolve an end anchor."""
    return (
        isinstance(item, Todo)
        and alarm.trigger_related == Related.END
        and item.due is None
        and item.duration is None
        and not any(isinstance(r, Period) for r in item.rdate)
    )


def _item_alarms(item: Event | Todo) -> list[Alarm]:
    return item.alarm if isinstance(item, Event) else item.alarms


def _with_alarms(item: _ItemT, alarms: list[Alarm]) -> _ItemT:
    field = "alarm" if isinstance(item, Event) else "alarms"
    return item.model_copy(update={field: alarms})


def _alarm_timeline_items(
    item: _ItemT,
    parent_items: Sequence[_ItemT],
    alarm: Alarm,
) -> list[_ItemT] | None:
    """Return timeline items for evaluating `alarm` on `item`, or None to evaluate `item` directly."""
    if isinstance(item, Todo) and item.dtstart is None:
        return None
    item_is_recurring = is_recurring(item)
    if item.uid and (item_is_recurring or is_this_and_future(item)):
        same_uid = [other for other in parent_items if other.uid == item.uid]
        tagged = [
            _with_alarms(other, [alarm] if other is item else []) for other in same_uid
        ]
        dated = prepare_dated_timeline_items(tagged)
        if any(is_this_and_future(other) for other in dated) and (
            item_is_recurring or any(is_recurring(other) for other in dated)
        ):
            # Tag only `item` with `[alarm]` so generic_timeline handles
            # RANGE=THISANDFUTURE splitting, shifting, and SEQUENCE tie-breaking natively.
            return dated
    if item_is_recurring:
        return [with_override_exdates(item, parent_items)]
    return None


def _recurring_alarm_matches(
    item: _ItemT,
    timeline_items: list[_ItemT],
    alarm: Alarm,
    trigger_us: int,
    repeat: int,
    step_us: int,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    if _alarm_has_no_end_anchor(item, alarm):
        return False
    window = clamp_shifted_window(
        start_dt, end_dt, trigger_us + repeat * step_us, trigger_us
    )
    if window is None:
        return False
    for inst in bounded_overlapping(
        timeline_items, *window, default_tz, max_instances=MAX_ALARM_INSTANCES
    ):
        if not _item_alarms(inst):
            continue
        anchor_utc = _alarm_anchor_utc(inst, alarm, default_tz)
        if anchor_utc is not None and _triggers_in_window(
            anchor_utc, trigger_us, repeat, step_us, start_dt, end_dt
        ):
            return True
    return False


def _alarm_matches_window(
    item: _ItemT,
    parent_items: Sequence[_ItemT],
    alarm: Alarm,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Return True if `alarm` on `item` fires within `[start_dt, end_dt)`."""
    repeat, step_us = _alarm_repeat_params(alarm)
    if isinstance(alarm.trigger, datetime):
        try:
            trigger_dt = to_utc(alarm.trigger, default_tz)
        except OverflowError:
            return False
        return _triggers_in_window(trigger_dt, 0, repeat, step_us, start_dt, end_dt)

    trigger_us = to_micros(alarm.trigger)
    timeline_items = _alarm_timeline_items(item, parent_items, alarm)
    if timeline_items is not None:
        return _recurring_alarm_matches(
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
    return anchor_utc is not None and _triggers_in_window(
        anchor_utc, trigger_us, repeat, step_us, start_dt, end_dt
    )


def _eval_parent_alarms(
    parent_items: Sequence[_ItemT],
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
    return any(
        _alarm_matches_window(target, parent_items, alarm, start_dt, end_dt, default_tz)
        for alarm in target_alarms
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
