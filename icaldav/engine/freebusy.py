"""Free-busy time rollup calculation for CALDAV:free-busy-query REPORT.

RFC References:
    - RFC 4791 Section 7.10: CALDAV:free-busy-query REPORT.
    - RFC 4791 Section 5.2.2: CALDAV:calendar-timezone Property.
    - RFC 4791 Section 11: Security Considerations (coalescing busy periods).
    - RFC 5545 Section 3.6.4: Free/Busy Component (VFREEBUSY).
"""

from collections import defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta, tzinfo

from ical.calendar import Calendar
from ical.calendar_stream import IcsCalendarStream
from ical.event import Event, EventStatus
from ical.exceptions import CalendarError, RecurrenceError
from ical.freebusy import FreeBusy
from ical.types.period import FreeBusyType, Period

from icaldav.engine.duration import (
    ExpansionLimitError,
    check_recurrence_bounds,
    to_utc,
)
from icaldav.engine.time_range import MAX_EXPANSION_RANGE, TimeRange, parse_time_range
from icaldav.protocol import ICalTransp

_FREEBUSY_PRODID = "-//icaldav//CalDAV Server//EN"
MAX_FREE_BUSY_INSTANCES = 50_000
"""Maximum total VEVENT occurrences expanded across a single free-busy-query."""


def _event_fbtype(event: Event) -> FreeBusyType | None:
    """Map a VEVENT's TRANSP and STATUS to an RFC 4791 §7.10 FBTYPE, or None if FREE."""
    transp = (event.transparency or ICalTransp.OPAQUE).upper()
    if transp == ICalTransp.TRANSPARENT:
        return None
    if event.status == EventStatus.CANCELLED:
        return None
    if event.status == EventStatus.TENTATIVE:
        return FreeBusyType.BUSY_TENTATIVE
    return FreeBusyType.BUSY


def _clamp_interval(
    iv_start: datetime,
    iv_end: datetime,
    win_start: datetime,
    win_end: datetime,
) -> tuple[datetime, datetime] | None:
    """Clamp [iv_start, iv_end) to [win_start, win_end), returning None if empty."""
    clamped_start = max(iv_start, win_start)
    clamped_end = min(iv_end, win_end)
    if clamped_end <= clamped_start:
        return None
    return clamped_start, clamped_end


def _collect_event_periods(
    calendar: Calendar,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    buckets: dict[FreeBusyType, list[tuple[datetime, datetime]]],
    *,
    total_count: int,
    max_instances: int,
) -> int:
    """Collect clamped busy intervals from VEVENTs (including recurrences) into `buckets`."""
    check_recurrence_bounds(calendar.events, default_tz, max_steps=max_instances)
    try:
        for event in calendar.timeline_tz(default_tz).overlapping(start_dt, end_dt):
            total_count += 1
            if total_count > max_instances:
                raise ExpansionLimitError(
                    f"Free-busy recurrence expansion exceeds limit of {max_instances} instances"
                )
            fbtype = _event_fbtype(event)
            if fbtype is None:
                continue
            span = event.timespan_of(default_tz)
            clamped = _clamp_interval(span.start_utc, span.end_utc, start_dt, end_dt)
            if clamped is not None:
                buckets[fbtype].append(clamped)
    except ExpansionLimitError:
        raise
    except RecurrenceError as err:
        raise ExpansionLimitError(str(err)) from err
    except (OverflowError, ValueError):
        return total_count
    return total_count


def _collect_vfreebusy_periods(
    calendar: Calendar,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    buckets: dict[FreeBusyType, list[tuple[datetime, datetime]]],
) -> None:
    """Collect clamped busy intervals from VFREEBUSY components into `buckets`."""
    for fb in calendar.freebusy:
        for period in fb.freebusy:
            fbtype = period.free_busy_type or FreeBusyType.BUSY
            if fbtype == FreeBusyType.FREE:
                continue
            p_start = to_utc(period.start, default_tz)
            if period.end is not None:
                p_end = to_utc(period.end, default_tz)
            elif period.duration is not None:
                p_end = p_start + period.duration
            else:
                continue
            clamped = _clamp_interval(p_start, p_end, start_dt, end_dt)
            if clamped is not None:
                buckets[fbtype].append(clamped)


def _coalesce_intervals(
    intervals: list[tuple[datetime, datetime]],
) -> list[tuple[datetime, datetime]]:
    """Sort, deduplicate, and merge overlapping or consecutive intervals."""
    if not intervals:
        return []
    ordered = sorted(intervals)
    merged: list[tuple[datetime, datetime]] = [ordered[0]]
    for iv_start, iv_end in ordered[1:]:
        prev_start, prev_end = merged[-1]
        if iv_start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, iv_end))
        else:
            merged.append((iv_start, iv_end))
    return merged


def build_free_busy_calendar_rollup(
    groups: Iterable[tuple[Iterable[str], tzinfo]],
    time_range: TimeRange,
    *,
    now: datetime | None = None,
    max_span: timedelta | None = MAX_EXPANSION_RANGE,
    max_instances: int = MAX_FREE_BUSY_INSTANCES,
) -> str:
    """Compute one VFREEBUSY component across `(ics_items, default_tz)` collection groups.

    Each group resolves floating DATE-TIME and DATE values in its own `default_tz`,
    while coalescing and `max_instances` apply globally across all groups.
    """
    start_dt, end_dt = parse_time_range(
        time_range, require_both=True, max_span=max_span
    )
    buckets: dict[FreeBusyType, list[tuple[datetime, datetime]]] = defaultdict(list)
    total_count = 0

    for ics_items, default_tz in groups:
        for ics_data in ics_items:
            try:
                calendar = IcsCalendarStream.calendar_from_ics(ics_data)
            except (CalendarError, ValueError):
                continue
            total_count = _collect_event_periods(
                calendar,
                start_dt,
                end_dt,
                default_tz,
                buckets,
                total_count=total_count,
                max_instances=max_instances,
            )
            _collect_vfreebusy_periods(calendar, start_dt, end_dt, default_tz, buckets)

    sorted_intervals = sorted(
        (
            (iv_start, iv_end, fbtype)
            for fbtype, raw_intervals in buckets.items()
            for iv_start, iv_end in _coalesce_intervals(raw_intervals)
        ),
        key=lambda item: (item[0], item[1], item[2].value),
    )
    periods = [
        Period(start=iv_start, end=iv_end, free_busy_type=fbtype)
        for iv_start, iv_end, fbtype in sorted_intervals
    ]

    dtstamp = (to_utc(now) if now is not None else datetime.now(UTC)).replace(
        microsecond=0
    )
    vfreebusy = FreeBusy(
        dtstamp=dtstamp,
        dtstart=start_dt,
        dtend=end_dt,
        freebusy=periods,
    )
    out_cal = Calendar(prodid=_FREEBUSY_PRODID, freebusy=[vfreebusy])
    return IcsCalendarStream.calendar_to_ics(out_cal)


def build_free_busy_calendar(
    ics_items: Iterable[str],
    time_range: TimeRange,
    *,
    default_tz: tzinfo = UTC,
    now: datetime | None = None,
    max_span: timedelta | None = MAX_EXPANSION_RANGE,
    max_instances: int = MAX_FREE_BUSY_INSTANCES,
) -> str:
    """Compute a VCALENDAR containing one VFREEBUSY component for `ics_items` over `time_range`.

    RFC Reference:
        - RFC 4791 Section 7.10: CALDAV:free-busy-query REPORT.
        - RFC 4791 Section 5.2.2: CALDAV:calendar-timezone Property.

    Args:
        ics_items: Raw iCalendar payloads from target calendar object resources.
        time_range: Bounded UTC TimeRange specifying `[start, end)`.
        default_tz: Timezone for resolving floating DATE-TIME and DATE values.
        now: Optional UTC timestamp for `DTSTAMP` (defaults to current UTC time).
        max_span: Optional maximum allowed duration for `[start, end)`.
        max_instances: Maximum total VEVENT occurrences expanded across all resources.

    Returns:
        Serialized RFC 5545 VCALENDAR string containing exactly one VFREEBUSY component.

    Raises:
        InvalidFilterError: If required bounds are missing, malformed, or `end <= start`.
        ExpansionLimitError: If the time range or expanded occurrence count exceeds limits.
    """
    return build_free_busy_calendar_rollup(
        ((ics_items, default_tz),),
        time_range,
        now=now,
        max_span=max_span,
        max_instances=max_instances,
    )
