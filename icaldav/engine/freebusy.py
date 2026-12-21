"""Free-busy time rollup calculation for CALDAV:free-busy-query REPORT.

RFC References:
    - RFC 4791 Section 7.10: CALDAV:free-busy-query REPORT.
    - RFC 4791 Section 5.2.2: CALDAV:calendar-timezone Property.
    - RFC 4791 Section 11: Security Considerations (coalescing busy periods).
    - RFC 5545 Section 3.6.4: Free/Busy Component (VFREEBUSY).
"""

from collections import defaultdict
from collections.abc import Iterable
from datetime import UTC, date, datetime, tzinfo

from ical.calendar import Calendar
from ical.calendar_stream import IcsCalendarStream
from ical.event import Event, EventStatus
from ical.exceptions import CalendarError
from ical.freebusy import FreeBusy
from ical.types.period import FreeBusyType, Period

from icaldav.filter import TimeRange, parse_strict_utc_timestamp

_FREEBUSY_PRODID = "-//icaldav//CalDAV Server//EN"


def parse_free_busy_time_range(time_range: TimeRange) -> tuple[datetime, datetime]:
    """Validate and parse a bounded UTC time-range for CALDAV:free-busy-query.

    Both `start` and `end` are required to bound recurrence expansion and prevent
    unbounded-range denial of service (RFC 4791 §9.9, §11).

    Raises:
        ValueError: If `start` or `end` is missing, malformed, or `end <= start`.
    """
    if not time_range.start or not time_range.end:
        raise ValueError(
            "CALDAV:free-busy-query time-range requires both 'start' and 'end' UTC attributes"
        )
    start_dt = parse_strict_utc_timestamp(time_range.start, "start")
    end_dt = parse_strict_utc_timestamp(time_range.end, "end")
    if end_dt <= start_dt:
        raise ValueError(
            f"CALDAV:time-range 'end' ({time_range.end!r}) must be greater than 'start' ({time_range.start!r})"
        )
    return start_dt, end_dt


def _to_utc(val: date | datetime, default_tz: tzinfo) -> datetime:
    """Convert a date or datetime to an aware UTC datetime using `default_tz` for floating/DATE values."""
    if isinstance(val, datetime):
        if val.tzinfo is None:
            return val.replace(tzinfo=default_tz).astimezone(UTC)
        return val.astimezone(UTC)
    return datetime(val.year, val.month, val.day, tzinfo=default_tz).astimezone(UTC)


def _event_fbtype(event: Event) -> FreeBusyType | None:
    """Map a VEVENT's TRANSP and STATUS to an RFC 4791 §7.10 FBTYPE, or None if FREE."""
    transp = (event.transparency or "OPAQUE").upper()
    if transp == "TRANSPARENT":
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
) -> None:
    """Collect clamped busy intervals from VEVENTs (including recurrences) into `buckets`."""
    if not calendar.events:
        return
    for event in calendar.timeline_tz(default_tz).overlapping(start_dt, end_dt):
        fbtype = _event_fbtype(event)
        if fbtype is None:
            continue
        ev_start = _to_utc(event.start, default_tz)
        ev_end = _to_utc(event.end, default_tz)
        clamped = _clamp_interval(ev_start, ev_end, start_dt, end_dt)
        if clamped is not None:
            buckets[fbtype].append(clamped)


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
            p_start = _to_utc(period.start, default_tz)
            if period.end is not None:
                p_end = _to_utc(period.end, default_tz)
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


def build_free_busy_calendar(
    ics_items: Iterable[str],
    time_range: TimeRange,
    *,
    default_tz: tzinfo = UTC,
    now: datetime | None = None,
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

    Returns:
        Serialized RFC 5545 VCALENDAR string containing exactly one VFREEBUSY component.
    """
    start_dt, end_dt = parse_free_busy_time_range(time_range)
    buckets: dict[FreeBusyType, list[tuple[datetime, datetime]]] = defaultdict(list)

    for ics_data in ics_items:
        try:
            calendar = IcsCalendarStream.calendar_from_ics(ics_data)
        except (CalendarError, ValueError):
            continue
        _collect_event_periods(calendar, start_dt, end_dt, default_tz, buckets)
        _collect_vfreebusy_periods(calendar, start_dt, end_dt, default_tz, buckets)

    periods: list[Period] = []
    for fbtype, raw_intervals in buckets.items():
        for iv_start, iv_end in _coalesce_intervals(raw_intervals):
            periods.append(Period(start=iv_start, end=iv_end, free_busy_type=fbtype))
    periods.sort(
        key=lambda p: (
            p.start,
            p.end or p.start,
            p.free_busy_type.value if p.free_busy_type else "",
        )
    )

    if now is None:
        dtstamp = datetime.now(UTC).replace(microsecond=0)
    elif now.tzinfo is None:
        dtstamp = now.replace(tzinfo=UTC, microsecond=0)
    else:
        dtstamp = now.astimezone(UTC).replace(microsecond=0)
    vfreebusy = FreeBusy(
        dtstamp=dtstamp,
        dtstart=start_dt,
        dtend=end_dt,
        freebusy=periods,
    )
    out_cal = Calendar(prodid=_FREEBUSY_PRODID, freebusy=[vfreebusy])
    return IcsCalendarStream.calendar_to_ics(out_cal)
