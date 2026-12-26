"""RFC 4791 §9.9 time-range parsing, overlap evaluation, and recurrence helpers."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, tzinfo

from ical.calendar import Calendar
from ical.event import Event
from ical.exceptions import CalendarError
from ical.freebusy import FreeBusy
from ical.journal import Journal

# TODO(allenporter/ical#994): Remove low-level ParsedComponent/ParsedProperty
# imports once ical supports opt-in raw property parameter retention on ComponentModel.
from ical.parsing.component import ParsedComponent
from ical.parsing.property import ParsedProperty, ParsedPropertyParameter
from ical.timeline import generic_timeline
from ical.timezone import IcsTimezoneInfo, Timezone
from ical.todo import Todo
from ical.types.period import Period

from icaldav.engine.duration import (
    DURATION_WINDOW_PAD,
    MAX_DT,
    MIN_DT,
    ParsedDuration,
    group_unique_duration,
    has_this_and_future,
    matches_vevent_time_range,
    needs_duration_window_pad,
    pad_time_window,
    to_utc,
    todo_duration_overlaps,
    vevent_list_overlaps,
    with_override_exdates,
)
from icaldav.protocol import ICalComponent

MAX_EXPANSION_RANGE = timedelta(days=366 * 5)
"""Maximum explicit `[start, end)` span allowed for recurrence expansion."""

_UTC_DATETIME_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z")


class InvalidFilterError(ValueError):
    """Raised when a CALDAV:filter element violates RFC 4791 validity rules (CALDAV:valid-filter)."""


class ExpansionLimitError(ValueError):
    """Raised when a time-range span or recurrence expansion exceeds server limits."""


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


def to_micros(delta: timedelta) -> int:
    """Convert a timedelta to exact integer microseconds."""
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


MAX_DT_US = to_micros(MAX_DT - MIN_DT)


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


def needs_snapshot(root_comp: ParsedComponent) -> bool:
    """Return True if `root_comp` contains VTIMEZONE or X-WR-TIMEZONE that ical mutates in place."""
    return any(p.name.upper() == "X-WR-TIMEZONE" for p in root_comp.properties) or any(
        c.name.upper() == "VTIMEZONE" for c in root_comp.components
    )


def snapshot_component(comp: ParsedComponent) -> ParsedComponent:
    """Clone a ParsedComponent's property parameter lists to isolate it from Calendar mutation."""
    return ParsedComponent(
        name=comp.name,
        properties=[
            ParsedProperty(
                name=prop.name,
                value=prop.value,
                params=[
                    ParsedPropertyParameter(name=param.name, values=list(param.values))
                    for param in prop.params
                ]
                if prop.params is not None
                else None,
            )
            for prop in comp.properties
        ],
        components=[snapshot_component(sub) for sub in comp.components],
    )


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


def journal_overlaps(
    journal: Journal,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo = UTC,
) -> bool:
    """Evaluate RFC 4791 §9.9 time-range overlap for a single VJOURNAL instance."""
    dtstart = journal.dtstart
    if dtstart is None:
        return False
    if isinstance(dtstart, datetime):
        dt_utc = to_utc(dtstart, default_tz)
        return start_dt <= dt_utc < end_dt
    d_start = datetime(
        dtstart.year, dtstart.month, dtstart.day, tzinfo=default_tz
    ).astimezone(UTC)
    d_end = (
        datetime(dtstart.year, dtstart.month, dtstart.day, tzinfo=default_tz)
        + timedelta(days=1)
    ).astimezone(UTC)
    return start_dt < d_end and end_dt > d_start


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
    raw_duration: ParsedDuration | None = None,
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
            raw_duration,
            start_dt,
            end_dt,
            default_tz,
        )
    return start_dt <= dtstart_utc < end_dt


def _todo_is_recurring(todo: Todo) -> bool:
    """Return True if `todo` defines a recurrence set via RRULE or RDATE."""
    return todo.dtstart is not None and (todo.rrule is not None or bool(todo.rdate))


def _expand_recurring_todo_overlaps(
    group: list[Todo],
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    raw_duration: ParsedDuration | None,
) -> bool:
    """Expand a recurring VTODO master (plus any RECURRENCE-ID overrides) and check overlap."""
    # ical's overlapping() is strictly half-open; ±1s captures VTODO row 1-2 boundary equality.
    pad = (
        DURATION_WINDOW_PAD
        if raw_duration is not None
        and needs_duration_window_pad(group, raw_duration, default_tz)
        else timedelta(seconds=1)
    )
    w_start, w_end = pad_time_window(start_dt, end_dt, pad)
    return any(
        todo_overlaps(inst, start_dt, end_dt, default_tz, raw_duration)
        for inst in generic_timeline(group, default_tz).overlapping(w_start, w_end)
    )


def _dated_todo_overlaps(
    todo: Todo,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    raw_duration: ParsedDuration | None,
) -> bool:
    """Evaluate overlap for a standalone dated VTODO (recurring or single)."""
    if _todo_is_recurring(todo):
        return _expand_recurring_todo_overlaps(
            [todo], start_dt, end_dt, default_tz, raw_duration
        )
    return todo_overlaps(todo, start_dt, end_dt, default_tz, raw_duration)


def _todo_group_overlaps(
    group: list[Todo],
    dur_by_id: dict[int, ParsedDuration | None],
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Evaluate overlap for a recurring VTODO UID group with raw DURATION preservation."""
    has_conflict, unique_dur = group_unique_duration(
        [dur_by_id.get(id(t)) for t in group]
    )
    if not has_conflict or has_this_and_future(group):
        return _expand_recurring_todo_overlaps(
            group, start_dt, end_dt, default_tz, unique_dur
        )
    for todo in group:
        if todo.dtstart is None:
            continue
        dur = dur_by_id.get(id(todo))
        if not _todo_is_recurring(todo):
            if todo_overlaps(todo, start_dt, end_dt, default_tz, dur):
                return True
            continue
        scoped = with_override_exdates(todo, group, default_tz)
        if _expand_recurring_todo_overlaps([scoped], start_dt, end_dt, default_tz, dur):
            return True
    return False


def _matches_vtodo_time_range(
    todos: list[Todo],
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    raw_durations: Sequence[ParsedDuration | None] | None,
) -> bool:
    """Evaluate RFC 4791 §9.9 VTODO time-range overlap across all VTODO components."""
    dur_by_id = (
        {id(t): d for t, d in zip(todos, raw_durations, strict=True)}
        if raw_durations is not None and len(raw_durations) == len(todos)
        else {}
    )
    recurring_uids = {t.uid for t in todos if _todo_is_recurring(t) and t.uid}
    grouped: dict[str, list[Todo]] = {}
    for todo in todos:
        # Evaluate undated VTODOs directly so ical's timespan_of() never substitutes today's date.
        if todo.dtstart is None:
            if todo_overlaps(todo, start_dt, end_dt, default_tz):
                return True
            if todo.recurrence_id is not None and todo.uid in recurring_uids:
                grouped.setdefault(todo.uid, []).append(todo)
            continue
        if todo.uid in recurring_uids:
            grouped.setdefault(todo.uid, []).append(todo)
        elif _dated_todo_overlaps(
            todo, start_dt, end_dt, default_tz, dur_by_id.get(id(todo))
        ):
            return True
    return any(
        _todo_group_overlaps(group, dur_by_id, start_dt, end_dt, default_tz)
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


def _event_item_overlaps(
    events: Sequence[Event],
    idx: int,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    raw_duration: ParsedDuration | None,
) -> bool:
    """Evaluate `[start_dt, end_dt)` strictly on `events[idx]`."""
    event = events[idx]
    if event.dtstart is None:
        return False
    scoped = (
        with_override_exdates(event, events, default_tz)
        if event.rrule is not None or event.rdate
        else event
    )
    return vevent_list_overlaps([scoped], start_dt, end_dt, default_tz, raw_duration)


def _todo_item_overlaps(
    todos: Sequence[Todo],
    idx: int,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    raw_duration: ParsedDuration | None,
) -> bool:
    """Evaluate `[start_dt, end_dt)` strictly on `todos[idx]`."""
    todo = todos[idx]
    if not _todo_is_recurring(todo):
        return todo_overlaps(todo, start_dt, end_dt, default_tz, raw_duration)
    scoped = with_override_exdates(todo, todos, default_tz)
    return _expand_recurring_todo_overlaps(
        [scoped], start_dt, end_dt, default_tz, raw_duration
    )


def _journal_item_overlaps(
    journals: Sequence[Journal],
    idx: int,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Evaluate `[start_dt, end_dt)` strictly on `journals[idx]`."""
    journal = journals[idx]
    if journal.dtstart is None:
        return False
    if journal.rrule is None and not journal.rdate:
        return journal_overlaps(journal, start_dt, end_dt, default_tz)
    scoped = with_override_exdates(journal, journals, default_tz)
    return any(
        journal_overlaps(j, start_dt, end_dt, default_tz)
        for j in generic_timeline([scoped], default_tz).overlapping(start_dt, end_dt)
    )


def matches_comp_time_range(
    calendar: Calendar,
    target: str,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    raw_durations: Sequence[ParsedDuration | None] | None,
) -> bool:
    """Evaluate a component-level CALDAV:time-range using parsed ical.Calendar timelines."""
    try:
        if target == ICalComponent.VEVENT:
            return bool(calendar.events) and matches_vevent_time_range(
                calendar.events, start_dt, end_dt, default_tz, raw_durations
            )
        if target == ICalComponent.VTODO:
            return bool(calendar.todos) and _matches_vtodo_time_range(
                calendar.todos, start_dt, end_dt, default_tz, raw_durations
            )
        if target == ICalComponent.VJOURNAL:
            dated_j = [j for j in calendar.journal if j.dtstart is not None]
            return bool(dated_j) and any(
                journal_overlaps(j, start_dt, end_dt, default_tz)
                for j in generic_timeline(dated_j, default_tz).overlapping(
                    start_dt, end_dt
                )
            )
        if target == ICalComponent.VFREEBUSY:
            return bool(calendar.freebusy) and any(
                _freebusy_overlaps(fb, start_dt, end_dt, default_tz)
                for fb in calendar.freebusy
            )
    except CalendarError:
        return False
    return False


def matches_single_comp_time_range(
    calendar: Calendar,
    target: str,
    candidate_idx: int,
    expected_count: int,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    raw_duration: ParsedDuration | None,
) -> bool:
    """Evaluate `[start_dt, end_dt)` scoped strictly to the candidate at `candidate_idx`."""
    try:
        if target == ICalComponent.VEVENT:
            return len(calendar.events) == expected_count and _event_item_overlaps(
                calendar.events,
                candidate_idx,
                start_dt,
                end_dt,
                default_tz,
                raw_duration,
            )
        if target == ICalComponent.VTODO:
            return len(calendar.todos) == expected_count and _todo_item_overlaps(
                calendar.todos,
                candidate_idx,
                start_dt,
                end_dt,
                default_tz,
                raw_duration,
            )
        if target == ICalComponent.VJOURNAL:
            return len(calendar.journal) == expected_count and _journal_item_overlaps(
                calendar.journal, candidate_idx, start_dt, end_dt, default_tz
            )
        if target == ICalComponent.VFREEBUSY:
            return len(calendar.freebusy) == expected_count and _freebusy_overlaps(
                calendar.freebusy[candidate_idx], start_dt, end_dt, default_tz
            )
    except CalendarError:
        return False
    return False
