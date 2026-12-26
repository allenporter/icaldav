"""Overflow-safe RFC 4791 §9.9 overlap helpers for expand and limit-recurrence-set."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta, tzinfo

from ical.event import Event
from ical.journal import Journal
from ical.todo import Todo

from icaldav.engine.duration import ParsedDuration, add_duration_utc
from icaldav.engine.time_range import (
    MAX_DT,
    MIN_DT,
    journal_overlaps,
    to_micros,
    to_utc,
    todo_overlaps,
)

type RecurringItem = Event | Todo | Journal


def to_utc_clamped(val: date | datetime, default_tz: tzinfo) -> datetime:
    """Convert `val` to UTC, clamping boundary year 0001/9999 overflows."""
    try:
        return to_utc(val, default_tz)
    except OverflowError:
        return MIN_DT if val.year < 5000 else MAX_DT


def date_day_bounds_utc(d: date, default_tz: tzinfo) -> tuple[datetime, datetime]:
    """Return clamped UTC `(start, end)` bounds for a local calendar day."""
    local_start = datetime(d.year, d.month, d.day, tzinfo=default_tz)
    try:
        start_utc = local_start.astimezone(UTC)
    except OverflowError:
        start_utc = MIN_DT
    try:
        end_utc = (local_start + timedelta(days=1)).astimezone(UTC)
    except OverflowError:
        end_utc = MAX_DT
    return start_utc, end_utc


def _event_instant_overlaps(
    dtstart: date | datetime,
    dtstart_utc: datetime,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    if isinstance(dtstart, datetime):
        return start_dt <= dtstart_utc < end_dt
    d_start, d_end = date_day_bounds_utc(dtstart, default_tz)
    return start_dt < d_end and end_dt > d_start


def _event_duration_overlaps(
    event: Event,
    dtstart_utc: datetime,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    raw_duration: ParsedDuration | None,
) -> bool:
    assert event.dtstart is not None and event.duration is not None
    if raw_duration is not None:
        if not raw_duration.is_positive():
            return start_dt <= dtstart_utc < end_dt
        try:
            eff_end_utc = add_duration_utc(event.dtstart, raw_duration, default_tz)
        except OverflowError:
            pass
        else:
            return start_dt < eff_end_utc and end_dt > dtstart_utc
    if event.duration > timedelta(0):
        return (
            to_micros(start_dt - dtstart_utc) < to_micros(event.duration)
            and end_dt > dtstart_utc
        )
    return _event_instant_overlaps(
        event.dtstart, dtstart_utc, start_dt, end_dt, default_tz
    )


def event_overlaps_window(
    event: Event,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    raw_duration: ParsedDuration | None,
) -> bool:
    """Evaluate RFC 4791 §9.9 time-range overlap for a single VEVENT instance."""
    if event.dtstart is None:
        return False
    dtstart_utc = to_utc_clamped(event.dtstart, default_tz)
    if event.dtend is not None:
        return (
            start_dt < to_utc_clamped(event.dtend, default_tz) and end_dt > dtstart_utc
        )
    if event.duration is not None:
        return _event_duration_overlaps(
            event, dtstart_utc, start_dt, end_dt, default_tz, raw_duration
        )
    return _event_instant_overlaps(
        event.dtstart, dtstart_utc, start_dt, end_dt, default_tz
    )


def todo_overlaps_safe(
    todo: Todo,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    raw_duration: ParsedDuration | None,
) -> bool:
    """Evaluate RFC 4791 §9.9 VTODO overlap guarding huge positive durations from overflow."""
    if todo.dtstart is not None and todo.due is None and todo.duration is not None:
        dtstart_utc = to_utc_clamped(todo.dtstart, default_tz)
        if raw_duration is not None:
            try:
                eff_end_utc = add_duration_utc(todo.dtstart, raw_duration, default_tz)
            except OverflowError:
                pass
            else:
                return start_dt <= eff_end_utc and (
                    end_dt > dtstart_utc or end_dt >= eff_end_utc
                )
        dur_us = to_micros(todo.duration)
        return to_micros(start_dt - dtstart_utc) <= dur_us and (
            end_dt > dtstart_utc or to_micros(end_dt - dtstart_utc) >= dur_us
        )
    try:
        return todo_overlaps(todo, start_dt, end_dt, default_tz, raw_duration)
    except OverflowError:
        return False


def item_overlaps_window(
    item: RecurringItem,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    raw_duration: ParsedDuration | None,
) -> bool:
    """Evaluate RFC 4791 §9.9 time-range overlap for an Event, Todo, or Journal instance."""
    try:
        if isinstance(item, Event):
            return event_overlaps_window(
                item, start_dt, end_dt, default_tz, raw_duration
            )
        if isinstance(item, Todo):
            return todo_overlaps_safe(item, start_dt, end_dt, default_tz, raw_duration)
        return journal_overlaps(item, start_dt, end_dt, default_tz)
    except OverflowError:
        return False
