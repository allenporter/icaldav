"""Overflow-safe RFC 4791 §9.9 overlap helpers for expand and limit-recurrence-set."""

from __future__ import annotations

from datetime import date, datetime, timedelta, tzinfo

from ical.event import Event
from ical.journal import Journal
from ical.todo import Todo

from icaldav.engine.duration import add_duration_utc
from icaldav.engine.time_range import (
    MAX_DT,
    MIN_DT,
    date_day_bounds_utc,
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
) -> bool:
    assert event.dtstart is not None and event.duration is not None
    if event.duration <= timedelta(0):
        return start_dt <= dtstart_utc < end_dt
    try:
        eff_end_utc = add_duration_utc(event.dtstart, event.duration, default_tz)
    except OverflowError:
        return (
            to_micros(start_dt - dtstart_utc) < to_micros(event.duration)
            and end_dt > dtstart_utc
        )
    return start_dt < eff_end_utc and end_dt > dtstart_utc


def event_overlaps_window(
    event: Event,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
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
            event, dtstart_utc, start_dt, end_dt, default_tz
        )
    return _event_instant_overlaps(
        event.dtstart, dtstart_utc, start_dt, end_dt, default_tz
    )


def item_overlaps_window(
    item: RecurringItem,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Evaluate RFC 4791 §9.9 time-range overlap for an Event, Todo, or Journal instance."""
    try:
        if isinstance(item, Event):
            return event_overlaps_window(item, start_dt, end_dt, default_tz)
        if isinstance(item, Todo):
            return todo_overlaps(item, start_dt, end_dt, default_tz)
        return journal_overlaps(item, start_dt, end_dt, default_tz)
    except OverflowError:
        return False
