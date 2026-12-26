"""Free-busy time rollup calculation for CALDAV:free-busy-query REPORT.

RFC References:
    - RFC 4791 Section 7.10: CALDAV:free-busy-query REPORT.
    - RFC 4791 Section 5.2.2: CALDAV:calendar-timezone Property.
    - RFC 4791 Section 11: Security Considerations (coalescing busy periods).
    - RFC 5545 Section 3.6.4: Free/Busy Component (VFREEBUSY).
"""

from collections import defaultdict
from collections.abc import Iterable
from datetime import UTC, date, datetime, timedelta, tzinfo

from ical.calendar import Calendar
from ical.calendar_stream import IcsCalendarStream
from ical.event import Event, EventStatus
from ical.exceptions import CalendarError
from ical.freebusy import FreeBusy

# TODO(allenporter/ical#994): Remove low-level parse_content import once ical retains
# nominal vs exact DURATION units on ComponentModel.
from ical.parsing.component import parse_content
from ical.timeline import generic_timeline
from ical.types.period import FreeBusyType, Period
from ical.types.recur import Range, RecurrenceId

from icaldav.engine.duration import (
    DURATION_WINDOW_PAD,
    MAX_DT,
    ParsedDuration,
    add_duration_utc,
    check_pre_window_recurrence,
    extract_component_durations,
    has_this_and_future,
    is_fixed_offset_tz,
    needs_duration_window_pad,
    pad_time_window,
    with_override_exdates,
)
from icaldav.engine.filter import (
    MAX_EXPANSION_RANGE,
    ExpansionLimitError,
    TimeRange,
    parse_time_range,
    to_utc,
)
from icaldav.protocol import ICalComponent, ICalTransp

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


type _EventSource = tuple[Event, ParsedDuration | None, frozenset[datetime]]


def _parse_calendar_with_durations(
    ics_data: str,
) -> tuple[Calendar, list[ParsedDuration | None]] | None:
    """Parse a single VCALENDAR together with raw VEVENT DURATION specs, or None if invalid."""
    try:
        parsed = parse_content(ics_data)
    except (CalendarError, ValueError):
        return None
    if len(parsed) != 1 or parsed[0].name.upper() != ICalComponent.VCALENDAR:
        return None
    root_comp = parsed[0]
    # Extract raw DURATION values before Calendar.model_validate mutates params in place.
    raw_durations = extract_component_durations(root_comp, ICalComponent.VEVENT)
    try:
        calendar = Calendar.model_validate(root_comp.as_dict())
    except (CalendarError, ValueError):
        return None
    if len(raw_durations) != len(calendar.events):
        raw_durations = [None] * len(calendar.events)
    return calendar, raw_durations


def _is_floating_dtend(event: Event) -> bool:
    """Return True when `event` uses DTEND (not DURATION) with floating datetime bounds."""
    return (
        event.dtend is not None
        and event.duration is None
        and isinstance(event.dtstart, datetime)
        and isinstance(event.dtend, datetime)
        and (event.dtstart.tzinfo is None or event.dtend.tzinfo is None)
    )


def _period_rdate_starts(event: Event, default_tz: tzinfo) -> frozenset[datetime]:
    """Return UTC start instants for any RDATE;VALUE=PERIOD entries on a floating DTEND event."""
    if not _is_floating_dtend(event):
        return frozenset()
    starts: set[datetime] = set()
    for entry in event.rdate:
        if isinstance(entry, Period):
            try:
                starts.add(to_utc(entry.start, default_tz))
            except OverflowError:
                continue
    return frozenset(starts)


def _recurrence_id_utc(event: Event, default_tz: tzinfo) -> datetime | None:
    """Return `event`'s RECURRENCE-ID normalized to UTC, or None if absent or invalid."""
    if event.recurrence_id is None:
        return None
    try:
        return to_utc(RecurrenceId.to_value(event.recurrence_id), default_tz)
    except (ValueError, OverflowError):
        return None


def _needs_floating_dtend_pad(event: Event, default_tz: tzinfo) -> bool:
    """Return True when a recurring floating DTEND event can diverge across DST."""
    return (
        _is_floating_dtend(event)
        and (event.rrule is not None or bool(event.rdate))
        and not is_fixed_offset_tz(default_tz)
    )


def _group_needs_window_pad(
    group: list[tuple[Event, ParsedDuration | None]],
    default_tz: tzinfo,
) -> bool:
    """Return True when `ical`'s timeline window start must be padded for DST accuracy."""
    for event, raw_dur in group:
        if raw_dur is not None and needs_duration_window_pad(
            [event], raw_dur, default_tz
        ):
            return True
        if _needs_floating_dtend_pad(event, default_tz):
            return True
    return False


def _normalize_event_groups(
    group: list[tuple[Event, ParsedDuration | None]],
    default_tz: tzinfo,
) -> list[list[tuple[Event, ParsedDuration | None]]]:
    """Split duplicate masters and inject normalized EXDATEs for single-instance overrides."""
    events = [ev for ev, _ in group]
    masters = [(ev, dur) for ev, dur in group if ev.recurrence_id is None]
    overrides = [(ev, dur) for ev, dur in group if ev.recurrence_id is not None]
    if len(masters) > 1 and not has_this_and_future(events):
        normalized: list[list[tuple[Event, ParsedDuration | None]]] = []
        for master, dur in masters:
            scoped = (
                with_override_exdates(master, events, default_tz)
                if overrides and (master.rrule is not None or master.rdate)
                else master
            )
            normalized.append([(scoped, dur)])
        normalized.extend([(ov, dur)] for ov, dur in overrides)
        return normalized
    single_overrides = [
        ev
        for ev, _ in overrides
        if ev.recurrence_id is not None
        and ev.recurrence_id.range != Range.THIS_AND_FUTURE
    ]
    if single_overrides:
        return [
            [
                (
                    with_override_exdates(ev, [ev, *single_overrides], default_tz)
                    if ev.recurrence_id is None and (ev.rrule is not None or ev.rdate)
                    else ev,
                    dur,
                )
                for ev, dur in group
            ]
        ]
    return [group]


def _index_event_group(
    group: list[tuple[Event, ParsedDuration | None]],
    default_tz: tzinfo,
) -> tuple[
    _EventSource | None,
    dict[datetime, _EventSource],
    list[tuple[datetime, _EventSource]],
]:
    """Index a UID group's master, single-instance overrides, and THISANDFUTURE slices."""
    master_entry: _EventSource | None = None
    duplicate_masters = False
    override_by_rid: dict[datetime, _EventSource] = {}
    future_overrides: list[tuple[datetime, _EventSource]] = []
    for event, raw_dur in group:
        entry: _EventSource = (
            event,
            raw_dur,
            _period_rdate_starts(event, default_tz),
        )
        if event.recurrence_id is None:
            if master_entry is not None:
                duplicate_masters = True
            else:
                master_entry = entry
            continue
        rid_key = _recurrence_id_utc(event, default_tz)
        if rid_key is None:
            continue
        if event.recurrence_id.range == Range.THIS_AND_FUTURE:
            future_overrides.append((rid_key, entry))
        else:
            override_by_rid[rid_key] = entry
    if duplicate_masters:
        # Avoid silently applying one duplicate master's DURATION/DTEND to another.
        master_entry = None
    future_overrides.sort(key=lambda item: item[0])
    return master_entry, override_by_rid, future_overrides


def _pick_event_source(
    inst: Event,
    master_entry: _EventSource | None,
    override_by_rid: dict[datetime, _EventSource],
    future_overrides: list[tuple[datetime, _EventSource]],
    default_tz: tzinfo,
) -> _EventSource:
    """Resolve the source `(event, raw_duration, period_starts)` backing `inst`."""
    rid_key = _recurrence_id_utc(inst, default_tz)
    if rid_key is not None:
        if rid_key in override_by_rid:
            return override_by_rid[rid_key]
        for anchor_utc, entry in reversed(future_overrides):
            if rid_key >= anchor_utc:
                return entry
    if master_entry is not None:
        return master_entry
    return (inst, None, frozenset())


def _resolve_event_end_utc(
    inst: Event,
    dtstart: date | datetime,
    source: Event,
    raw_duration: ParsedDuration | None,
    period_starts: frozenset[datetime],
    ev_start: datetime,
    default_tz: tzinfo,
) -> datetime:
    """Compute an event instance's UTC end honoring RFC 5545 §3.3.6 and floating DTEND."""
    # RecurAdapter clears duration and sets dtend for RDATE;VALUE=PERIOD on DURATION masters.
    if raw_duration is not None and inst.dtend is not None and inst.duration is None:
        return to_utc(inst.dtend, default_tz)
    if period_starts and inst.dtend is not None:
        rid_key = _recurrence_id_utc(inst, default_tz)
        if rid_key is not None and rid_key in period_starts:
            return to_utc(inst.dtend, default_tz)
    if raw_duration is not None:
        if not raw_duration.is_positive():
            return ev_start
        try:
            return add_duration_utc(dtstart, raw_duration, default_tz)
        except OverflowError:
            return MAX_DT
    if _is_floating_dtend(source):
        assert isinstance(source.dtstart, datetime) and isinstance(
            source.dtend, datetime
        )
        # Floating DTSTART/DTEND must resolve in default_tz before deriving elapsed duration.
        orig_delta = to_utc(source.dtend, default_tz) - to_utc(
            source.dtstart, default_tz
        )
        return ev_start + orig_delta
    return to_utc(inst.end, default_tz)


def _record_event_instance(
    inst: Event,
    source: Event,
    raw_duration: ParsedDuration | None,
    period_starts: frozenset[datetime],
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    buckets: dict[FreeBusyType, list[tuple[datetime, datetime]]],
    *,
    total_count: int,
    max_instances: int,
) -> int:
    """Count and append `inst` to `buckets` when its corrected span overlaps `[start_dt, end_dt)`."""
    if inst.dtstart is None:
        return total_count
    ev_start = to_utc(inst.dtstart, default_tz)
    ev_end = _resolve_event_end_utc(
        inst, inst.dtstart, source, raw_duration, period_starts, ev_start, default_tz
    )
    overlaps = (ev_start < end_dt and ev_end > start_dt) or (
        ev_start == ev_end and start_dt <= ev_start < end_dt
    )
    if not overlaps:
        return total_count
    total_count += 1
    if total_count > max_instances:
        raise ExpansionLimitError(
            f"Free-busy recurrence expansion exceeds limit of {max_instances} instances"
        )
    fbtype = _event_fbtype(inst)
    if fbtype is None:
        return total_count
    clamped = _clamp_interval(ev_start, ev_end, start_dt, end_dt)
    if clamped is not None:
        buckets[fbtype].append(clamped)
    return total_count


def _collect_group_event_periods(
    group: list[tuple[Event, ParsedDuration | None]],
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    buckets: dict[FreeBusyType, list[tuple[datetime, datetime]]],
    *,
    total_count: int,
    total_scanned: int,
    max_instances: int,
    scanned_cap: int,
) -> tuple[int, int]:
    """Collect clamped busy intervals for a single VEVENT UID group."""
    has_recur = any(
        ev.rrule is not None or bool(ev.rdate) or ev.recurrence_id is not None
        for ev, _ in group
    )
    if not has_recur:
        for event, raw_dur in group:
            total_count = _record_event_instance(
                event,
                event,
                raw_dur,
                frozenset(),
                start_dt,
                end_dt,
                default_tz,
                buckets,
                total_count=total_count,
                max_instances=max_instances,
            )
        return total_count, total_scanned

    events = [ev for ev, _ in group]
    check_pre_window_recurrence(events, start_dt, default_tz)
    master_entry, override_by_rid, future_overrides = _index_event_group(
        group, default_tz
    )
    # Only pad backwards: events starting at or after end_dt cannot overlap [start_dt, end_dt).
    w_start = (
        pad_time_window(start_dt, end_dt, DURATION_WINDOW_PAD)[0]
        if _group_needs_window_pad(group, default_tz)
        else start_dt
    )
    try:
        for inst in generic_timeline(events, default_tz).overlapping(w_start, end_dt):
            total_scanned += 1
            if total_scanned > scanned_cap:
                raise ExpansionLimitError(
                    f"Free-busy recurrence expansion exceeds limit of {scanned_cap} instances"
                )
            source, raw_dur, period_starts = _pick_event_source(
                inst, master_entry, override_by_rid, future_overrides, default_tz
            )
            total_count = _record_event_instance(
                inst,
                source,
                raw_dur,
                period_starts,
                start_dt,
                end_dt,
                default_tz,
                buckets,
                total_count=total_count,
                max_instances=max_instances,
            )
    except ExpansionLimitError:
        raise
    except (OverflowError, ValueError):
        return total_count, total_scanned
    return total_count, total_scanned


def _collect_event_periods(
    calendar: Calendar,
    raw_durations: list[ParsedDuration | None],
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    buckets: dict[FreeBusyType, list[tuple[datetime, datetime]]],
    *,
    total_count: int,
    total_scanned: int,
    max_instances: int,
) -> tuple[int, int]:
    """Collect clamped busy intervals from VEVENTs (including recurrences) into `buckets`."""
    if not calendar.events:
        return total_count, total_scanned
    grouped: dict[str, list[tuple[Event, ParsedDuration | None]]] = {}
    ungrouped: list[list[tuple[Event, ParsedDuration | None]]] = []
    for event, raw_dur in zip(calendar.events, raw_durations, strict=True):
        if event.uid:
            grouped.setdefault(event.uid, []).append((event, raw_dur))
        else:
            ungrouped.append([(event, raw_dur)])

    scanned_cap = max(max_instances, MAX_FREE_BUSY_INSTANCES)
    for raw_group in (*grouped.values(), *ungrouped):
        for group in _normalize_event_groups(raw_group, default_tz):
            total_count, total_scanned = _collect_group_event_periods(
                group,
                start_dt,
                end_dt,
                default_tz,
                buckets,
                total_count=total_count,
                total_scanned=total_scanned,
                max_instances=max_instances,
                scanned_cap=scanned_cap,
            )
    return total_count, total_scanned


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
    total_scanned = 0

    for ics_items, default_tz in groups:
        for ics_data in ics_items:
            parsed = _parse_calendar_with_durations(ics_data)
            if parsed is None:
                continue
            calendar, raw_durations = parsed
            total_count, total_scanned = _collect_event_periods(
                calendar,
                raw_durations,
                start_dt,
                end_dt,
                default_tz,
                buckets,
                total_count=total_count,
                total_scanned=total_scanned,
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
