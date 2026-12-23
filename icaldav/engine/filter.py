"""Generic iCalendar content filtering for server-side REPORT evaluation and local search.

Provides functions to evaluate whether raw iCalendar (RFC 5545) content matches
CalDAV filter criteria such as component type and time range. These functions
are used by the CalDAV REPORT handler but are designed to be reusable for
client-side local calendar search and filtering.

Filtering Lifecycle:
  1. A CalDAV client sends a REPORT request with a <C:filter> element.
  2. The server parses the filter into CompFilter/TimeRange dataclasses.
  3. These functions evaluate each stored iCalendar resource against the filter.
  4. Only matching resources are included in the 207 Multi-Status response.

RFC References:
  - RFC 4791 Section 7.8: calendar-query REPORT.
  - RFC 4791 Section 9.7: CALDAV:comp-filter element.
  - RFC 4791 Section 9.9: CALDAV:time-range element.
  - RFC 5545: Internet Calendaring (iCalendar) format.
"""

from __future__ import annotations

import re
import string
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta, tzinfo
from enum import StrEnum
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ical.calendar import Calendar
from ical.exceptions import CalendarError
from ical.journal import Journal
from ical.parsing.component import ParsedComponent, parse_content
from ical.parsing.property import ParsedProperty
from ical.timeline import generic_timeline
from ical.todo import Todo

_MIN_DT = datetime(1, 1, 1, tzinfo=UTC)
_MAX_DT = datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC)
MAX_EXPANSION_RANGE = timedelta(days=366 * 5)
"""Maximum explicit `[start, end)` span allowed for recurrence expansion."""
_UTC_DATETIME_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z")
_ASCII_LOWER = str.maketrans(
    string.ascii_uppercase,
    string.ascii_lowercase,
)


class Collation(StrEnum):
    """Supported CALDAV:text-match collations (RFC 4791 §7.5)."""

    ASCII_CASEMAP = "i;ascii-casemap"
    OCTET = "i;octet"
    DEFAULT = "default"


class UnsupportedFilterError(ValueError):
    """Raised when a CalDAV filter targets a non-standard (X-*) component, property, or parameter."""


class UnsupportedCollationError(ValueError):
    """Raised when a CALDAV:text-match specifies an unsupported collation (RFC 4791 §7.5)."""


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


@dataclass(frozen=True)
class TextMatch:
    """Represents a CALDAV:text-match filter element (RFC 4791 §9.7.5)."""

    text: str
    """Substring to match against property or parameter values."""

    collation: str = Collation.ASCII_CASEMAP
    """Collation identifier (`i;ascii-casemap` default, `i;octet`, or `default`)."""

    negate_condition: bool = False
    """If True (`negate-condition="yes"`), matches when the substring does not match."""


@dataclass(frozen=True)
class ParamFilter:
    """Represents a CALDAV:param-filter element (RFC 4791 §9.7.3)."""

    name: str
    """iCalendar property parameter name (e.g. 'PARTSTAT', 'CN')."""

    is_not_defined: bool = False
    """If True, matches when the parameter is absent on the enclosing property."""

    text_match: TextMatch | None = None
    """Optional substring match against the parameter value."""


@dataclass(frozen=True)
class PropFilter:
    """Represents a CALDAV:prop-filter element (RFC 4791 §9.7.2)."""

    name: str
    """iCalendar property name (e.g. 'UID', 'SUMMARY', 'ATTENDEE')."""

    is_not_defined: bool = False
    """If True, matches when the property is absent on the enclosing component."""

    time_range: TimeRange | None = None
    """Optional time-range constraint for date/date-time properties."""

    text_match: TextMatch | None = None
    """Optional substring match against the property value."""

    param_filters: list[ParamFilter] = field(default_factory=list)
    """Nested parameter filters that must all match on the matched property."""


@dataclass(frozen=True)
class CompFilter:
    """Represents a CALDAV:comp-filter element for matching iCalendar components (RFC 4791 §9.7).

    Component filters form a tree structure mirroring iCalendar component nesting.
    The top-level filter must match 'VCALENDAR', with nested filters for specific
    component types like 'VEVENT', 'VTODO', or 'VJOURNAL'.

    Filter evaluation (RFC 4791 §9.7.1):
        A comp-filter matches a component if:
        1. The component name matches the 'name' attribute (case-insensitive).
        2. If time_range is specified, the component's time boundary overlaps it.
        3. All nested comp_filters match at least one sub-component.

    Example filter tree for 'all VEVENTs in July 2026':
        CompFilter(name='VCALENDAR', comp_filters=[
            CompFilter(name='VEVENT', time_range=TimeRange(
                start='20260701T000000Z', end='20260801T000000Z'
            ))
        ])
    """

    name: str
    """iCalendar component name to match (e.g. 'VCALENDAR', 'VEVENT', 'VTODO', 'VJOURNAL').

    Matched case-insensitively against BEGIN:xxx lines in iCalendar data.
    The top-level comp-filter MUST have name='VCALENDAR' per RFC 4791 §7.8.
    """

    is_not_defined: bool = False
    """If True, matches when the component does not exist in the current scope (RFC 4791 §9.7.4)."""

    time_range: TimeRange | None = None
    """Optional time range constraint for this component (RFC 4791 §9.9).

    When set, the component must have a time boundary (DTSTART/DTEND or DTSTART/DURATION)
    that overlaps this range. Only meaningful for time-based components (VEVENT, VTODO, VJOURNAL, VFREEBUSY).
    """

    prop_filters: list[PropFilter] = field(default_factory=list)
    """Property filters that must all match on the matched component (RFC 4791 §9.7.2)."""

    comp_filters: list[CompFilter] = field(default_factory=list)
    """Nested component filters that must match sub-components (RFC 4791 §9.7).

    For example, a VCALENDAR comp-filter may contain a VEVENT comp-filter
    to restrict results to calendar objects containing events.
    """


def to_utc(val: date | datetime, default_tz: tzinfo = UTC) -> datetime:
    """Convert an iCalendar date or datetime to a timezone-aware UTC datetime."""
    if isinstance(val, datetime):
        if val.tzinfo is None:
            return val.replace(tzinfo=default_tz).astimezone(UTC)
        return val.astimezone(UTC)
    return datetime(val.year, val.month, val.day, tzinfo=default_tz).astimezone(UTC)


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
        else _MIN_DT
    )
    end_dt = (
        parse_strict_utc_timestamp(tr.end, "end") if tr.end is not None else _MAX_DT
    )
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


def _journal_overlaps(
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


def _todo_overlaps(
    todo: Todo,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo = UTC,
) -> bool:
    """Evaluate RFC 4791 §9.9 VTODO time-range overlap table (all 8 rows)."""
    if todo.dtstart is None:
        return _todo_overlaps_undated_start(todo, start_dt, end_dt, default_tz)
    dtstart_utc = to_utc(todo.dtstart, default_tz)
    if todo.due is not None:
        due_utc = to_utc(todo.due, default_tz)
        return (start_dt < due_utc or start_dt <= dtstart_utc) and (
            end_dt > dtstart_utc or end_dt >= due_utc
        )
    if todo.duration is not None:
        end_utc = dtstart_utc + todo.duration
        return start_dt <= end_utc and (end_dt > dtstart_utc or end_dt >= end_utc)
    return start_dt <= dtstart_utc < end_dt


def _validate_text_match(tm: TextMatch | None) -> None:
    """Validate that an optional TextMatch uses a supported RFC 4791 §7.5 collation."""
    if tm is not None and tm.collation not in Collation:
        raise UnsupportedCollationError(
            f"Unsupported CALDAV:text-match collation: {tm.collation!r}"
        )


def _validate_prop_filter(pf: PropFilter) -> None:
    """Validate that a PropFilter and its nested ParamFilters use supported targets and collations."""
    if pf.name.upper().startswith("X-"):
        raise UnsupportedFilterError(
            f"Unsupported non-standard property filter: {pf.name!r}"
        )
    if pf.time_range is not None:
        parse_time_range(pf.time_range)
    _validate_text_match(pf.text_match)
    for param_f in pf.param_filters:
        if param_f.name.upper().startswith("X-"):
            raise UnsupportedFilterError(
                f"Unsupported non-standard parameter filter: {param_f.name!r}"
            )
        _validate_text_match(param_f.text_match)


def validate_comp_filter(
    comp_filter: CompFilter,
    *,
    max_span: timedelta | None = MAX_EXPANSION_RANGE,
) -> None:
    """Validate that a CompFilter tree contains no unsupported targets, collations, or invalid/oversized time-ranges.

    Raises:
        UnsupportedFilterError: If any component, property, or parameter filter
            references a non-standard `X-*` name (RFC 4791 §7.7).
        UnsupportedCollationError: If any `text-match` specifies an unsupported
            collation (RFC 4791 §7.5).
        InvalidFilterError: If any `time-range` violates RFC 4791 §9.9.
        ExpansionLimitError: If any bounded `comp-filter` `time-range` exceeds `max_span`.
    """
    if comp_filter.name.upper().startswith("X-"):
        raise UnsupportedFilterError(
            f"Unsupported non-standard component filter: {comp_filter.name!r}"
        )
    if comp_filter.time_range is not None:
        parse_time_range(comp_filter.time_range, max_span=max_span)
    for pf in comp_filter.prop_filters:
        _validate_prop_filter(pf)
    for sub in comp_filter.comp_filters:
        validate_comp_filter(sub, max_span=max_span)


def _text_matches(value: str, tm: TextMatch) -> bool:
    """Evaluate a CALDAV:text-match against a property or parameter string value."""
    if tm.collation == Collation.OCTET:
        matched = tm.text in value
    else:
        matched = tm.text.translate(_ASCII_LOWER) in value.translate(_ASCII_LOWER)
    return (not matched) if tm.negate_condition else matched


def _matches_param_filter(prop: ParsedProperty, pf: ParamFilter) -> bool:
    """Evaluate a CALDAV:param-filter against a single parsed iCalendar property."""
    target = pf.name.upper()
    matching = [p for p in (prop.params or []) if p.name.upper() == target]
    if pf.is_not_defined:
        return not matching
    if not matching:
        return False
    if pf.text_match is None:
        return True
    return any(
        _text_matches(str(val), pf.text_match) for p in matching for val in p.values
    )


def _prop_effective_tz(prop: ParsedProperty, default_tz: tzinfo) -> tzinfo:
    """Resolve the timezone for a property from its TZID parameter or `default_tz`."""
    for param in prop.params or []:
        if param.name.upper() == "TZID" and param.values:
            try:
                return ZoneInfo(str(param.values[0]))
            except (ZoneInfoNotFoundError, ValueError):
                return default_tz
    return default_tz


def _prop_time_range_matches(
    prop: ParsedProperty, tr: TimeRange, default_tz: tzinfo = UTC
) -> bool:
    """Evaluate a CALDAV:time-range against a date/date-time property."""
    raw = prop.value.strip()
    if not raw:
        return False
    tz = _prop_effective_tz(prop, default_tz)
    start_dt, end_dt = parse_time_range(tr)
    try:
        if "T" in raw.upper():
            dt = datetime.fromisoformat(raw)
            prop_utc = (
                dt.replace(tzinfo=tz).astimezone(UTC)
                if dt.tzinfo is None
                else dt.astimezone(UTC)
            )
            return start_dt <= prop_utc < end_dt
        d = date.fromisoformat(raw)
        local_start = datetime(d.year, d.month, d.day, tzinfo=tz)
        d_start = local_start.astimezone(UTC)
        d_end = (local_start + timedelta(days=1)).astimezone(UTC)
        return start_dt < d_end and end_dt > d_start
    except ValueError:
        return False


def _matches_prop_filter(
    comp: ParsedComponent, pf: PropFilter, default_tz: tzinfo = UTC
) -> bool:
    """Evaluate a CALDAV:prop-filter against a parsed iCalendar component."""
    target = pf.name.upper()
    matching = [p for p in comp.properties if p.name.upper() == target]
    if pf.is_not_defined:
        return not matching
    for prop in matching:
        if pf.text_match is not None and not _text_matches(prop.value, pf.text_match):
            continue
        if pf.time_range is not None and not _prop_time_range_matches(
            prop, pf.time_range, default_tz
        ):
            continue
        if all(_matches_param_filter(prop, param_f) for param_f in pf.param_filters):
            return True
    return False


def _has_comp_time_range(comp_filter: CompFilter) -> bool:
    """Return True if any CompFilter in the tree specifies a time_range."""
    return comp_filter.time_range is not None or any(
        _has_comp_time_range(sub) for sub in comp_filter.comp_filters
    )


def _todo_is_recurring(todo: Todo) -> bool:
    """Return True if `todo` defines a recurrence set via RRULE or RDATE."""
    return todo.dtstart is not None and (todo.rrule is not None or bool(todo.rdate))


def _expand_recurring_todo_overlaps(
    group: list[Todo],
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo = UTC,
) -> bool:
    """Expand a recurring VTODO master (plus any RECURRENCE-ID overrides) and check overlap."""
    w_start = start_dt - timedelta(seconds=1) if start_dt > _MIN_DT else _MIN_DT
    w_end = end_dt + timedelta(seconds=1) if end_dt < _MAX_DT else _MAX_DT
    master_is_row3 = any(
        t.recurrence_id is None and t.due is None and t.duration is None for t in group
    )
    override_is_row3 = {
        t.recurrence_id: (t.due is None and t.duration is None)
        for t in group
        if t.recurrence_id is not None
    }
    prepared = [
        t.model_copy(update={"duration": timedelta(0)})
        if t.due is None and t.duration is None
        else t
        for t in group
    ]
    for inst in generic_timeline(prepared, default_tz).overlapping(w_start, w_end):
        is_row3 = override_is_row3.get(inst.recurrence_id, master_is_row3)
        if is_row3:
            if (
                inst.dtstart is not None
                and start_dt <= to_utc(inst.dtstart, default_tz) < end_dt
            ):
                return True
        elif _todo_overlaps(inst, start_dt, end_dt, default_tz):
            return True
    return False


def _matches_vtodo_time_range(
    todos: list[Todo],
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo = UTC,
) -> bool:
    """Evaluate RFC 4791 §9.9 VTODO time-range overlap across all VTODO components."""
    recurring_uids = {t.uid for t in todos if _todo_is_recurring(t) and t.uid}
    grouped: dict[str, list[Todo]] = {}
    for todo in todos:
        if todo.uid and todo.uid in recurring_uids:
            grouped.setdefault(todo.uid, []).append(todo)
        elif _todo_is_recurring(todo):
            if _expand_recurring_todo_overlaps([todo], start_dt, end_dt, default_tz):
                return True
        elif _todo_overlaps(todo, start_dt, end_dt, default_tz):
            return True
    return any(
        _expand_recurring_todo_overlaps(group, start_dt, end_dt, default_tz)
        for group in grouped.values()
    )


def _matches_comp_time_range(
    calendar: Calendar,
    comp_name: str,
    time_range: TimeRange,
    default_tz: tzinfo = UTC,
) -> bool:
    """Evaluate a component-level CALDAV:time-range using parsed ical.Calendar timelines."""
    start_dt, end_dt = parse_time_range(time_range, max_span=MAX_EXPANSION_RANGE)
    target = comp_name.upper()
    if target == "VEVENT":
        return bool(calendar.events) and any(
            calendar.timeline_tz(default_tz).overlapping(start_dt, end_dt)
        )
    if target == "VTODO":
        return bool(calendar.todos) and _matches_vtodo_time_range(
            calendar.todos, start_dt, end_dt, default_tz
        )
    if target == "VJOURNAL":
        dated_j = [j for j in calendar.journal if j.dtstart is not None]
        return bool(dated_j) and any(
            _journal_overlaps(j, start_dt, end_dt, default_tz)
            for j in generic_timeline(dated_j, default_tz).overlapping(start_dt, end_dt)
        )
    return False


def _prop_value(comp: ParsedComponent, name: str) -> str | None:
    """Return the first property value matching `name` (case-insensitive), or None."""
    target = name.upper()
    for p in comp.properties:
        if p.name.upper() == target:
            return p.value
    return None


def _override_exdates_for_master(
    parent: ParsedComponent, candidate: ParsedComponent
) -> list[ParsedProperty]:
    """Return synthetic EXDATE properties for sibling RECURRENCE-ID overrides of `candidate`."""
    if _prop_value(candidate, "RECURRENCE-ID") is not None:
        return []
    uid = _prop_value(candidate, "UID")
    if not uid:
        return []
    exdates: list[ParsedProperty] = []
    for sib in parent.components:
        if sib is candidate or sib.name.upper() != candidate.name.upper():
            continue
        if _prop_value(sib, "UID") != uid:
            continue
        for p in sib.properties:
            if p.name.upper() == "RECURRENCE-ID":
                exdates.append(
                    ParsedProperty(name="exdate", value=p.value, params=p.params)
                )
    return exdates


def _matches_single_comp_time_range(
    parent: ParsedComponent,
    candidate: ParsedComponent,
    comp_name: str,
    time_range: TimeRange,
    default_tz: tzinfo = UTC,
) -> bool:
    """Evaluate `time_range` scoped strictly to `candidate` (no cross-component split-brain)."""
    if parent.name.upper() != "VCALENDAR" or comp_name.upper() not in (
        "VEVENT",
        "VTODO",
        "VJOURNAL",
    ):
        return False
    vtimezones = [c for c in parent.components if c.name.upper() == "VTIMEZONE"]
    exdates = _override_exdates_for_master(parent, candidate)
    scoped_candidate = (
        ParsedComponent(
            name=candidate.name,
            properties=[*candidate.properties, *exdates],
            components=candidate.components,
        )
        if exdates
        else candidate
    )
    scoped = ParsedComponent(
        name=parent.name,
        properties=parent.properties,
        components=[*vtimezones, scoped_candidate],
    )
    scoped_cal = Calendar.model_validate(scoped.as_dict())
    return _matches_comp_time_range(scoped_cal, comp_name, time_range, default_tz)


def _matches_comp_candidate(
    parent: ParsedComponent,
    candidate: ParsedComponent,
    comp_filter: CompFilter,
    calendar: Calendar | None,
    *,
    single_match: bool,
    default_tz: tzinfo = UTC,
) -> bool:
    """Evaluate a CompFilter's prop/sub-comp/time-range criteria on a single candidate."""
    if not all(
        _matches_prop_filter(candidate, pf, default_tz)
        for pf in comp_filter.prop_filters
    ):
        return False
    if not all(
        _matches_comp_node(candidate, sub, calendar, default_tz)
        for sub in comp_filter.comp_filters
    ):
        return False
    if comp_filter.time_range is None:
        return True
    if single_match:
        return calendar is not None and _matches_comp_time_range(
            calendar, comp_filter.name, comp_filter.time_range, default_tz
        )
    return _matches_single_comp_time_range(
        parent, candidate, comp_filter.name, comp_filter.time_range, default_tz
    )


def _matches_comp_node(
    parent: ParsedComponent,
    comp_filter: CompFilter,
    calendar: Calendar | None,
    default_tz: tzinfo = UTC,
) -> bool:
    """Evaluate a child CompFilter against the direct sub-components of `parent`."""
    target = comp_filter.name.upper()
    matching = [c for c in parent.components if c.name.upper() == target]
    if comp_filter.is_not_defined:
        return not matching
    if not matching:
        return False

    has_child_criteria = bool(comp_filter.prop_filters or comp_filter.comp_filters)
    if comp_filter.time_range is not None and not has_child_criteria:
        return calendar is not None and _matches_comp_time_range(
            calendar, comp_filter.name, comp_filter.time_range, default_tz
        )

    single_match = len(matching) == 1
    return any(
        _matches_comp_candidate(
            parent,
            candidate,
            comp_filter,
            calendar,
            single_match=single_match,
            default_tz=default_tz,
        )
        for candidate in matching
    )


def matches_comp_filter(
    ics_data: str,
    comp_filter: CompFilter,
    *,
    default_tz: tzinfo = UTC,
) -> bool:
    """Evaluate whether raw iCalendar data matches a comp-filter tree.

    Args:
        ics_data: Raw iCalendar string content.
        comp_filter: The top-level CompFilter to evaluate (usually VCALENDAR).
        default_tz: Timezone used to resolve floating DATE-TIME and DATE values
            (e.g. from `CALDAV:calendar-timezone`, RFC 4791 §5.2.2). Defaults to UTC.

    Returns:
        True if the data matches the filter tree, False otherwise.
    """
    if comp_filter.name.upper() != "VCALENDAR" or comp_filter.is_not_defined:
        return False

    try:
        parsed = parse_content(ics_data)
        if not parsed or parsed[0].name.upper() != "VCALENDAR":
            return False
        root_comp = parsed[0]
        calendar = (
            Calendar.model_validate(root_comp.as_dict())
            if _has_comp_time_range(comp_filter)
            else None
        )
        return all(
            _matches_prop_filter(root_comp, pf, default_tz)
            for pf in comp_filter.prop_filters
        ) and all(
            _matches_comp_node(root_comp, sub, calendar, default_tz)
            for sub in comp_filter.comp_filters
        )
    except ExpansionLimitError:
        raise
    except (CalendarError, ValueError):
        return False
