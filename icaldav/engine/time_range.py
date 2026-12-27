"""RFC 4791 §9.9 time-range parsing, overlap evaluation, and recurrence helpers."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ical.calendar import Calendar
from ical.event import Event
from ical.exceptions import CalendarError
from ical.freebusy import FreeBusy
from ical.journal import Journal
from ical.parsing.component import ParsedComponent
from ical.parsing.property import ParsedProperty
from ical.timezone import IcsTimezoneInfo, Timezone
from ical.todo import Todo
from ical.types.period import Period

from icaldav.engine.duration import (
    MAX_DT,
    MAX_DT_US,
    MIN_DT,
    ExpansionLimitError,
    RecurringItem,
    add_duration_utc,
    bounded_overlapping,
    is_recurring,
    pad_time_window,
    prepare_dated_timeline_items,
    to_micros,
    to_utc,
    to_utc_clamped,
    todo_duration_overlaps,
    with_override_exdates,
)
from icaldav.protocol import ICalComponent, ICalParam

MAX_EXPANSION_RANGE = timedelta(days=366 * 5)
"""Maximum explicit `[start, end)` span allowed for recurrence expansion."""

_UTC_DATETIME_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z")


class InvalidFilterError(ValueError):
    """Raised when a CALDAV:filter element violates RFC 4791 validity rules (CALDAV:valid-filter)."""


@dataclass(frozen=True)
class TimeRange:
    """Represents a CALDAV:time-range filter element (RFC 4791 §9.9).

    Defines a half-open time interval [start, end) used to filter calendar
    components by temporal overlap. A component matches if its effective
    time boundary overlaps the filter interval.

    Overlap condition per RFC 4791 §9.9:
        (filter_start < component_end) AND (filter_end > component_start)

    Open-ended ranges:
        - If start is None, the interval is (-∞, end)
        - If end is None, the interval is [start, +∞)
        - At least one of start or end MUST be specified (RFC 4791 §9.9)
    """

    start: str | None = None
    """Optional UTC start boundary in iCalendar DATE-TIME format (e.g. '20260701T000000Z').

    When present, only components whose effective end time is after this value
    will match. Corresponds to the 'start' attribute of <C:time-range>.
    RFC 4791 §9.9.
    """

    end: str | None = None
    """Optional UTC end boundary in iCalendar DATE-TIME format (e.g. '20260801T000000Z').

    When present, only components whose effective start time is before this value
    will match. Corresponds to the 'end' attribute of <C:time-range>.
    RFC 4791 §9.9.
    """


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


def parse_ical_temporal(raw: str) -> date | datetime | None:
    """Parse an iCalendar DATE or DATE-TIME string, returning None if malformed or empty."""
    text = raw.strip()
    if not text:
        return None
    try:
        if "T" in text.upper():
            return datetime.fromisoformat(text)
        return date.fromisoformat(text)
    except ValueError:
        return None


def resolve_prop_tz(
    prop: ParsedProperty, vtimezones: dict[str, tzinfo], default_tz: tzinfo
) -> tzinfo:
    """Resolve a property's timezone from TZID (ZoneInfo, then embedded VTIMEZONE) or `default_tz`."""
    for param in prop.params or ():
        if param.name.upper() == ICalParam.TZID and param.values:
            tzid = str(param.values[0])
            # Match ical's intentional native-TZID precedence over embedded VTIMEZONE
            # so filter and expand agree.
            try:
                return ZoneInfo(tzid)
            except (ZoneInfoNotFoundError, ValueError):
                return vtimezones.get(tzid, default_tz)
    return default_tz


def clamp_shifted_window(
    start_dt: datetime,
    end_dt: datetime,
    start_offset_us: int,
    end_offset_us: int,
    *,
    pad_us: int = 1_000_000,
) -> tuple[datetime, datetime] | None:
    """Shift `[start_dt, end_dt)` by `(start_offset_us, end_offset_us)` clamped to `[MIN_DT, MAX_DT]`."""
    s_us = max(
        0, min(MAX_DT_US, to_micros(start_dt - MIN_DT) - start_offset_us - pad_us)
    )
    e_us = max(0, min(MAX_DT_US, to_micros(end_dt - MIN_DT) - end_offset_us + pad_us))
    if s_us >= e_us:
        return None
    return (
        MIN_DT + timedelta(microseconds=s_us),
        MIN_DT + timedelta(microseconds=e_us),
    )


def parse_strict_utc_timestamp(value: str, attr_name: str = "value") -> datetime:
    """Parse and validate a CALDAV:time-range UTC DATE-TIME attribute (RFC 4791 §9.9)."""
    if not _UTC_DATETIME_RE.fullmatch(value):
        raise InvalidFilterError(
            f"CALDAV:time-range {attr_name!r} must be UTC DATE-TIME (YYYYMMDDTHHMMSSZ), got {value!r}"
        )
    try:
        return datetime.strptime(value, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    except ValueError as err:
        raise InvalidFilterError(
            f"Invalid CALDAV:time-range {attr_name!r} timestamp: {value!r}"
        ) from err


def parse_time_range(
    tr: TimeRange,
    *,
    require_both: bool = False,
    max_span: timedelta | None = None,
) -> tuple[datetime, datetime]:
    """Validate and parse a CALDAV:time-range into `(start_dt, end_dt)` UTC datetimes.

    Args:
        tr: TimeRange containing `start` and/or `end` UTC DATE-TIME strings.
        require_both: When True (e.g. RFC 4791 §7.10 free-busy-query), both `start`
            and `end` must be present and non-empty.
        max_span: Optional maximum allowed duration when both `start` and `end`
            are specified. Open-ended ranges remain valid per RFC 4791 §9.9.

    Raises:
        InvalidFilterError: If required bounds are missing, malformed, or `end <= start`.
        ExpansionLimitError: If both bounds are present and `end - start > max_span`.
    """
    if require_both and (not tr.start or not tr.end):
        raise InvalidFilterError(
            "CALDAV:time-range requires both 'start' and 'end' UTC attributes"
        )
    if tr.start is None and tr.end is None:
        raise InvalidFilterError(
            "CALDAV:time-range must specify at least one of 'start' or 'end'"
        )
    start_dt = (
        parse_strict_utc_timestamp(tr.start, "start")
        if tr.start is not None
        else MIN_DT
    )
    end_dt = parse_strict_utc_timestamp(tr.end, "end") if tr.end is not None else MAX_DT
    if tr.start is not None and tr.end is not None:
        if end_dt <= start_dt:
            raise InvalidFilterError(
                f"CALDAV:time-range 'end' ({tr.end!r}) must be greater than 'start' ({tr.start!r})"
            )
        if max_span is not None and end_dt - start_dt > max_span:
            raise ExpansionLimitError(
                f"CALDAV:time-range span exceeds maximum allowed duration of {max_span}"
            )
    return start_dt, end_dt


def resolve_vtimezones(vcal: ParsedComponent) -> dict[str, tzinfo]:
    """Build a TZID-to-IcsTimezoneInfo map from embedded VTIMEZONE components."""
    tzinfos: dict[str, tzinfo] = {}
    for comp in vcal.components:
        if comp.name.upper() != "VTIMEZONE":
            continue
        try:
            tz = Timezone.model_validate(comp.as_dict())
        except (CalendarError, ValueError):
            continue
        tzinfos[tz.tz_id] = IcsTimezoneInfo.from_timezone(tz)
    return tzinfos


def temporal_overlaps(
    val: date | datetime,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo = UTC,
) -> bool:
    """Return True if a single DATE (whole day) or DATE-TIME instant overlaps `[start_dt, end_dt)`."""
    if isinstance(val, datetime):
        try:
            dt_utc = to_utc(val, default_tz)
        except OverflowError:
            return False
        return start_dt <= dt_utc < end_dt
    d_start, d_end = date_day_bounds_utc(val, default_tz)
    return start_dt < d_end and end_dt > d_start


# Evaluates RFC 4791 §9.9 0s DATE-TIME VJOURNAL overlap (ical.Journal.computed_duration
# intentionally defaults to 1h for UI timelines).
def journal_overlaps(
    journal: Journal,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo = UTC,
) -> bool:
    """Evaluate RFC 4791 §9.9 time-range overlap for a single VJOURNAL instance."""
    return journal.dtstart is not None and temporal_overlaps(
        journal.dtstart, start_dt, end_dt, default_tz
    )


def event_overlaps_window(
    event: Event,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo = UTC,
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
    return temporal_overlaps(event.dtstart, start_dt, end_dt, default_tz)


def item_overlaps_window(
    item: RecurringItem,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo = UTC,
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


def _todo_overlaps_undated_start(
    todo: Todo,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo = UTC,
) -> bool:
    """Evaluate RFC 4791 §9.9 VTODO rows 4–8 (when DTSTART is absent)."""
    if todo.due is not None:
        due_utc = to_utc(todo.due, default_tz)
        return start_dt < due_utc and end_dt >= due_utc
    if todo.completed is not None and todo.created is not None:
        comp_utc = to_utc(todo.completed, default_tz)
        cre_utc = to_utc(todo.created, default_tz)
        return (start_dt <= cre_utc or start_dt <= comp_utc) and (
            end_dt >= cre_utc or end_dt >= comp_utc
        )
    if todo.completed is not None:
        comp_utc = to_utc(todo.completed, default_tz)
        return start_dt <= comp_utc <= end_dt
    if todo.created is not None:
        return end_dt > to_utc(todo.created, default_tz)
    return True


def todo_overlaps(
    todo: Todo,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo = UTC,
) -> bool:
    """Evaluate RFC 4791 §9.9 VTODO time-range overlap table (all 8 rows)."""
    if todo.dtstart is None:
        return _todo_overlaps_undated_start(todo, start_dt, end_dt, default_tz)
    try:
        dtstart_utc = to_utc(todo.dtstart, default_tz)
    except OverflowError:
        return False
    if todo.due is not None:
        try:
            due_utc = to_utc(todo.due, default_tz)
        except OverflowError:
            return False
        return (start_dt < due_utc or start_dt <= dtstart_utc) and (
            end_dt > dtstart_utc or end_dt >= due_utc
        )
    if todo.duration is not None:
        return todo_duration_overlaps(
            todo.dtstart,
            dtstart_utc,
            todo.duration,
            start_dt,
            end_dt,
            default_tz,
        )
    return start_dt <= dtstart_utc < end_dt


def _expand_recurring_todo_overlaps(
    group: list[Todo],
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Expand a recurring VTODO master (plus any RECURRENCE-ID overrides) and check overlap."""
    # ±1s covers RFC 4791 §9.9 inclusive VTODO boundary equality over ical's half-open overlapping().
    w_start, w_end = pad_time_window(start_dt, end_dt, timedelta(seconds=1))
    return any(
        todo_overlaps(inst, start_dt, end_dt, default_tz)
        for inst in bounded_overlapping(group, w_start, w_end, default_tz)
    )


def _standalone_todo_overlaps(
    todo: Todo, start_dt: datetime, end_dt: datetime, default_tz: tzinfo
) -> bool:
    if is_recurring(todo):
        return _expand_recurring_todo_overlaps([todo], start_dt, end_dt, default_tz)
    return todo_overlaps(todo, start_dt, end_dt, default_tz)


def _matches_vtodo_time_range(
    todos: list[Todo],
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Evaluate RFC 4791 §9.9 VTODO time-range overlap across all VTODO components."""
    recurring_uids = {t.uid for t in todos if is_recurring(t) and t.uid}
    grouped: dict[str, list[Todo]] = {}
    for todo in todos:
        # Evaluate undated VTODOs directly per RFC 4791 §9.9 (ical.Todo.timespan_of
        # intentionally uses today's date for UI timelines).
        if todo.dtstart is None:
            if todo_overlaps(todo, start_dt, end_dt, default_tz):
                return True
            if todo.recurrence_id is not None and todo.uid in recurring_uids:
                grouped.setdefault(todo.uid, []).append(todo)
            continue
        if todo.uid in recurring_uids:
            grouped.setdefault(todo.uid, []).append(todo)
        elif _standalone_todo_overlaps(todo, start_dt, end_dt, default_tz):
            return True
    return any(
        bool(dated := prepare_dated_timeline_items(group))
        and _expand_recurring_todo_overlaps(dated, start_dt, end_dt, default_tz)
        for group in grouped.values()
    )


def _freebusy_period_overlaps(
    period: Period,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Return True if a single FREEBUSY period strictly overlaps `[start_dt, end_dt)`."""
    try:
        p_start = to_utc(period.start, default_tz)
    except OverflowError:
        return False
    if end_dt <= p_start:
        return False
    if period.end is not None:
        try:
            return start_dt < to_utc(period.end, default_tz)
        except OverflowError:
            return False
    # Compare in integer microseconds so durations past year 9999 never overflow.
    return period.duration is not None and to_micros(start_dt - p_start) < to_micros(
        period.duration
    )


def _freebusy_overlaps(
    fb: FreeBusy,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Evaluate RFC 4791 §9.9 time-range overlap for a single VFREEBUSY component."""
    if fb.dtstart is not None and fb.dtend is not None:
        try:
            fb_start = to_utc(fb.dtstart, default_tz)
            fb_end = to_utc(fb.dtend, default_tz)
        except OverflowError:
            return False
        # DURATION is ignored per RFC 4791 §9.9, and DTSTART/DTEND take precedence over FREEBUSY.
        return start_dt <= fb_end and end_dt > fb_start
    return any(
        _freebusy_period_overlaps(period, start_dt, end_dt, default_tz)
        for period in fb.freebusy
    )


def _single_item_overlaps(
    items: Sequence[RecurringItem],
    idx: int,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Evaluate `[start_dt, end_dt)` strictly on `items[idx]`."""
    item = items[idx]
    if isinstance(item, Event):
        if item.dtstart is None:
            return False
        scoped = with_override_exdates(item, items) if is_recurring(item) else item
        return any(bounded_overlapping([scoped], start_dt, end_dt, default_tz))
    if isinstance(item, Todo):
        if not is_recurring(item):
            return todo_overlaps(item, start_dt, end_dt, default_tz)
        return _expand_recurring_todo_overlaps(
            [with_override_exdates(item, items)], start_dt, end_dt, default_tz
        )
    if item.dtstart is None:
        return False
    if not is_recurring(item):
        return journal_overlaps(item, start_dt, end_dt, default_tz)
    scoped_j = with_override_exdates(item, items)
    return any(
        journal_overlaps(j, start_dt, end_dt, default_tz)
        for j in bounded_overlapping([scoped_j], start_dt, end_dt, default_tz)
    )


def _matches_candidate_time_range(
    calendar: Calendar,
    target: str,
    candidate: tuple[int, int],
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    idx, expected_count = candidate
    if target == ICalComponent.VFREEBUSY:
        return len(calendar.freebusy) == expected_count and _freebusy_overlaps(
            calendar.freebusy[idx], start_dt, end_dt, default_tz
        )
    seq_map: dict[str, Sequence[RecurringItem]] = {
        ICalComponent.VEVENT: calendar.events,
        ICalComponent.VTODO: calendar.todos,
        ICalComponent.VJOURNAL: calendar.journal,
    }
    items = seq_map.get(target)
    return (
        items is not None
        and len(items) == expected_count
        and _single_item_overlaps(items, idx, start_dt, end_dt, default_tz)
    )


def _matches_all_comp_time_range(
    calendar: Calendar,
    target: str,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    if target == ICalComponent.VFREEBUSY:
        return any(
            _freebusy_overlaps(fb, start_dt, end_dt, default_tz)
            for fb in calendar.freebusy
        )
    if target == ICalComponent.VEVENT:
        dated_e = [e for e in calendar.events if e.dtstart is not None]
        return bool(dated_e) and any(
            bounded_overlapping(dated_e, start_dt, end_dt, default_tz)
        )
    if target == ICalComponent.VTODO:
        return bool(calendar.todos) and _matches_vtodo_time_range(
            calendar.todos, start_dt, end_dt, default_tz
        )
    if target == ICalComponent.VJOURNAL:
        dated_j = [j for j in calendar.journal if j.dtstart is not None]
        return bool(dated_j) and any(
            journal_overlaps(j, start_dt, end_dt, default_tz)
            for j in bounded_overlapping(dated_j, start_dt, end_dt, default_tz)
        )
    return False


def matches_comp_time_range(
    calendar: Calendar,
    target: str,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    *,
    candidate: tuple[int, int] | None = None,
) -> bool:
    """Evaluate a component-level CALDAV:time-range across all or one `(idx, expected_count)` candidate."""
    try:
        if candidate is not None:
            return _matches_candidate_time_range(
                calendar, target, candidate, start_dt, end_dt, default_tz
            )
        return _matches_all_comp_time_range(
            calendar, target, start_dt, end_dt, default_tz
        )
    except CalendarError:
        return False
