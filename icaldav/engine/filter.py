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
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta, tzinfo
from enum import StrEnum
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ical.alarm import Alarm, Related
from ical.calendar import Calendar
from ical.component import ComponentModel
from ical.event import Event
from ical.exceptions import CalendarError
from ical.freebusy import FreeBusy
from ical.journal import Journal

# TODO(allenporter/ical#994): Remove low-level ParsedComponent/ParsedProperty
# imports once ical supports opt-in raw property parameter retention on ComponentModel.
from ical.parsing.component import ParsedComponent, parse_content
from ical.parsing.property import ParsedProperty, ParsedPropertyParameter
from ical.timeline import generic_timeline
from ical.timezone import IcsTimezoneInfo, Timezone
from ical.todo import Todo
from ical.types.period import Period
from ical.types.recur import RecurrenceId

_MIN_DT = datetime(1, 1, 1, tzinfo=UTC)
_MAX_DT = datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC)
MAX_EXPANSION_RANGE = timedelta(days=366 * 5)
"""Maximum explicit `[start, end)` span allowed for recurrence expansion."""
MAX_ALARM_INSTANCES = 50_000
"""Maximum recurrence instances inspected while evaluating a single VALARM time-range."""
# Direct VCALENDAR children with component-level time-range tables; VALARM is nested under VEVENT/VTODO.
_TIME_RANGE_COMPONENTS = frozenset({"VEVENT", "VTODO", "VJOURNAL", "VFREEBUSY"})
_TIME_RANGE_VALID_COMPONENTS = frozenset(
    {"VEVENT", "VTODO", "VJOURNAL", "VFREEBUSY", "VALARM"}
)
_ALLOWED_SUBCOMPONENTS: dict[str, frozenset[str]] = {
    "VCALENDAR": frozenset({"VEVENT", "VTODO", "VJOURNAL", "VFREEBUSY", "VTIMEZONE"}),
    "VEVENT": frozenset({"VALARM"}),
    "VTODO": frozenset({"VALARM"}),
    "VJOURNAL": frozenset(),
    "VFREEBUSY": frozenset(),
    "VTIMEZONE": frozenset({"STANDARD", "DAYLIGHT"}),
    "VALARM": frozenset(),
    "STANDARD": frozenset(),
    "DAYLIGHT": frozenset(),
}
_TIME_RANGE_PROP_FIELDS: dict[str, str] = {
    "COMPLETED": "completed",
    "CREATED": "created",
    "DTEND": "dtend",
    "DTSTAMP": "dtstamp",
    "DTSTART": "dtstart",
    "DUE": "due",
    "LAST-MODIFIED": "last_modified",
}
_CALENDAR_COMP_ATTRS: dict[str, str] = {
    "VEVENT": "events",
    "VTODO": "todos",
    "VJOURNAL": "journal",
    "VFREEBUSY": "freebusy",
    "VTIMEZONE": "timezones",
}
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

    When set, the component must overlap this range per the RFC 4791 §9.9 rules
    for VEVENT, VTODO, VJOURNAL, VFREEBUSY, or VALARM.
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
    """Validate that a PropFilter and its nested ParamFilters use supported targets, valid time-range props, and collations."""
    prop_name = pf.name.upper()
    if prop_name.startswith("X-"):
        raise UnsupportedFilterError(
            f"Unsupported non-standard property filter: {pf.name!r}"
        )
    if pf.time_range is not None:
        if prop_name not in _TIME_RANGE_PROP_FIELDS:
            raise InvalidFilterError(
                f"CALDAV:time-range is not valid on property {pf.name!r}"
            )
        parse_time_range(pf.time_range)
    _validate_text_match(pf.text_match)
    for param_f in pf.param_filters:
        if param_f.name.upper().startswith("X-"):
            raise UnsupportedFilterError(
                f"Unsupported non-standard parameter filter: {param_f.name!r}"
            )
        _validate_text_match(param_f.text_match)


def _validate_comp_position(
    raw_name: str, comp_name: str, parent_name: str | None
) -> None:
    """Validate RFC 4791 §7.7/§7.8/§9.7.1 component name and parent-child nesting."""
    # Check X-* before hierarchy/time-range rules to preserve RFC 4791 §7.7 precedence.
    if comp_name.startswith("X-"):
        raise UnsupportedFilterError(
            f"Unsupported non-standard component filter: {raw_name!r}"
        )
    if parent_name is None:
        if comp_name != "VCALENDAR":
            raise InvalidFilterError(
                f"Top-level CALDAV:comp-filter must target 'VCALENDAR', got {raw_name!r}"
            )
    elif comp_name not in _ALLOWED_SUBCOMPONENTS[parent_name]:
        raise InvalidFilterError(
            f"CALDAV:comp-filter {raw_name!r} is not allowed inside {parent_name!r}"
        )


def _validate_comp_filter_node(
    comp_filter: CompFilter,
    parent_name: str | None,
    max_span: timedelta | None,
) -> None:
    """Recursively validate component hierarchy, targets, collations, and time-ranges."""
    comp_name = comp_filter.name.upper()
    _validate_comp_position(comp_filter.name, comp_name, parent_name)
    if comp_filter.time_range is not None:
        if comp_name not in _TIME_RANGE_VALID_COMPONENTS:
            raise InvalidFilterError(
                f"CALDAV:time-range is not valid on component {comp_filter.name!r}"
            )
        parse_time_range(comp_filter.time_range, max_span=max_span)
    for pf in comp_filter.prop_filters:
        _validate_prop_filter(pf)
    for sub in comp_filter.comp_filters:
        _validate_comp_filter_node(sub, comp_name, max_span)


def validate_comp_filter(
    comp_filter: CompFilter,
    *,
    max_span: timedelta | None = MAX_EXPANSION_RANGE,
) -> None:
    """Validate that a CompFilter tree satisfies RFC 4791 filter validity and support rules.

    Raises:
        UnsupportedFilterError: If any component, property, or parameter filter
            references a non-standard `X-*` name (RFC 4791 §7.7).
        UnsupportedCollationError: If any `text-match` specifies an unsupported
            collation (RFC 4791 §7.5).
        InvalidFilterError: If component nesting, root target, or `time-range`
            usage/bounds violate RFC 4791 §7.8 / §9.7 / §9.9.
        ExpansionLimitError: If any bounded `comp-filter` `time-range` exceeds `max_span`.
    """
    _validate_comp_filter_node(comp_filter, None, max_span)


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


def _needs_snapshot(root_comp: ParsedComponent) -> bool:
    """Return True if `root_comp` contains VTIMEZONE or X-WR-TIMEZONE that ical mutates in place."""
    return any(p.name.upper() == "X-WR-TIMEZONE" for p in root_comp.properties) or any(
        c.name.upper() == "VTIMEZONE" for c in root_comp.components
    )


def _snapshot_component(comp: ParsedComponent) -> ParsedComponent:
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
        components=[_snapshot_component(sub) for sub in comp.components],
    )


def _collect_time_ranges(
    comp_filter: CompFilter,
    comp_ranges: dict[TimeRange, tuple[datetime, datetime]],
    prop_ranges: dict[TimeRange, tuple[datetime, datetime]],
) -> None:
    """Pre-parse all comp-filter (span-limited) and prop-filter TimeRanges once."""
    if comp_filter.time_range is not None and comp_filter.time_range not in comp_ranges:
        comp_ranges[comp_filter.time_range] = parse_time_range(
            comp_filter.time_range, max_span=MAX_EXPANSION_RANGE
        )
    for pf in comp_filter.prop_filters:
        if pf.time_range is not None and pf.time_range not in prop_ranges:
            prop_ranges[pf.time_range] = parse_time_range(pf.time_range)
    for sub in comp_filter.comp_filters:
        _collect_time_ranges(sub, comp_ranges, prop_ranges)


@dataclass
class _EvalContext:
    """Per-resource state caching lazy Calendar, VTIMEZONE, and TimeRange parses."""

    root_comp: ParsedComponent
    default_tz: tzinfo
    comp_ranges: dict[TimeRange, tuple[datetime, datetime]]
    prop_ranges: dict[TimeRange, tuple[datetime, datetime]]
    _calendar: Calendar | None = None
    _calendar_parsed: bool = False
    _vtimezones: dict[str, tzinfo] | None = None

    def calendar(self) -> Calendar | None:
        """Lazily validate and cache the Calendar without mutating `root_comp`."""
        if not self._calendar_parsed:
            self._calendar_parsed = True
            source = (
                # ical 14.4.0 mutates ParsedProperty.params in place during timezone propagation.
                _snapshot_component(self.root_comp)
                if _needs_snapshot(self.root_comp)
                else self.root_comp
            )
            try:
                self._calendar = Calendar.model_validate(source.as_dict())
            except (CalendarError, ValueError):
                self._calendar = None
        return self._calendar

    def vtimezones(self) -> dict[str, tzinfo]:
        """Lazily build a TZID-to-IcsTimezoneInfo map from embedded VTIMEZONE components."""
        if self._vtimezones is None:
            if self._calendar is not None:
                self._vtimezones = {
                    tz.tz_id: IcsTimezoneInfo.from_timezone(tz)
                    for tz in self._calendar.timezones
                }
            else:
                tzinfos: dict[str, tzinfo] = {}
                for comp in self.root_comp.components:
                    if comp.name.upper() != "VTIMEZONE":
                        continue
                    try:
                        tz = Timezone.model_validate(comp.as_dict())
                    except (CalendarError, ValueError):
                        continue
                    tzinfos[tz.tz_id] = IcsTimezoneInfo.from_timezone(tz)
                self._vtimezones = tzinfos
        return self._vtimezones


def _prop_effective_tz(prop: ParsedProperty, ctx: _EvalContext) -> tzinfo:
    """Resolve a property's timezone from TZID (ZoneInfo, then embedded VTIMEZONE) or `default_tz`."""
    for param in prop.params or []:
        if param.name.upper() == "TZID" and param.values:
            tzid = str(param.values[0])
            # Match ical's native-TZID precedence so prop-filter and comp-filter agree.
            try:
                return ZoneInfo(tzid)
            except (ZoneInfoNotFoundError, ValueError):
                return ctx.vtimezones().get(tzid, ctx.default_tz)
    return ctx.default_tz


def _prop_time_range_matches(
    prop: ParsedProperty, tr: TimeRange, ctx: _EvalContext
) -> bool:
    """Evaluate a CALDAV:time-range against a date/date-time property."""
    raw = prop.value.strip()
    if not raw:
        return False
    tz = _prop_effective_tz(prop, ctx)
    start_dt, end_dt = ctx.prop_ranges[tr]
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


def _calendar_component_at(
    ctx: _EvalContext,
    parent: ParsedComponent | None,
    comp_name: str,
    idx: int,
    expected_count: int,
) -> ComponentModel | None:
    """Return the parsed high-level model for a VCALENDAR or direct child component."""
    calendar = ctx.calendar()
    if calendar is None or parent is None:
        return calendar
    attr = _CALENDAR_COMP_ATTRS.get(comp_name) if parent is ctx.root_comp else None
    if attr is None:
        return None
    models: Sequence[ComponentModel] = getattr(calendar, attr)
    return models[idx] if len(models) == expected_count else None


def _effective_end_time(
    model: ComponentModel | None, prop_name: str
) -> date | datetime | None:
    """Return RFC 4791 §9.9 effective DTEND/DUE (`DTSTART + DURATION`) when absent."""
    if (
        prop_name == "DTEND"
        and isinstance(model, Event)
        and model.dtstart is not None
        and model.duration is not None
    ):
        return model.dtstart + model.duration
    if (
        prop_name == "DUE"
        and isinstance(model, Todo)
        and model.dtstart is not None
        and model.duration is not None
    ):
        return model.dtstart + model.duration
    return None


def _extract_prop_time_value(
    model: ComponentModel | None, prop_name: str
) -> date | datetime | None:
    """Return the parsed date/date-time value for an RFC 4791 §9.9 time-range property."""
    field_name = _TIME_RANGE_PROP_FIELDS.get(prop_name)
    if model is None or field_name is None:
        return None
    val = getattr(model, field_name, None)
    if isinstance(val, date):
        return val
    return None


def _value_overlaps_time_range(
    val: date | datetime, tr: TimeRange, ctx: _EvalContext
) -> bool:
    """Evaluate a CALDAV:time-range against a parsed date or date-time value."""
    start_dt, end_dt = ctx.prop_ranges[tr]
    if isinstance(val, datetime):
        prop_utc = to_utc(val, ctx.default_tz)
        return start_dt <= prop_utc < end_dt
    local_start = datetime(val.year, val.month, val.day, tzinfo=ctx.default_tz)
    d_start = local_start.astimezone(UTC)
    d_end = (local_start + timedelta(days=1)).astimezone(UTC)
    return start_dt < d_end and end_dt > d_start


def _matches_single_prop(
    prop: ParsedProperty,
    pf: PropFilter,
    time_val: date | datetime | None,
    ctx: _EvalContext,
) -> bool:
    """Evaluate text-match, time-range, and param-filters against one property."""
    if pf.text_match is not None and not _text_matches(prop.value, pf.text_match):
        return False
    if pf.time_range is not None:
        matched_tr = (
            _value_overlaps_time_range(time_val, pf.time_range, ctx)
            if time_val is not None
            else _prop_time_range_matches(prop, pf.time_range, ctx)
        )
        if not matched_tr:
            return False
    return all(_matches_param_filter(prop, param_f) for param_f in pf.param_filters)


def _matches_prop_filter(
    comp: ParsedComponent,
    pf: PropFilter,
    ctx: _EvalContext,
    *,
    parent: ParsedComponent | None = None,
    candidate_idx: int = 0,
    expected_count: int = 1,
) -> bool:
    """Evaluate a CALDAV:prop-filter against a parsed iCalendar component."""
    target = pf.name.upper()
    matching = [p for p in comp.properties if p.name.upper() == target]
    if pf.is_not_defined:
        return not matching
    if not matching:
        # RFC 4791 §9.9: effective DTEND/DUE derived from DTSTART + DURATION.
        if pf.time_range is not None and pf.text_match is None and not pf.param_filters:
            model = _calendar_component_at(
                ctx, parent, comp.name.upper(), candidate_idx, expected_count
            )
            eff_val = _effective_end_time(model, target)
            return eff_val is not None and _value_overlaps_time_range(
                eff_val, pf.time_range, ctx
            )
        return False
    time_val = (
        _extract_prop_time_value(
            _calendar_component_at(
                ctx, parent, comp.name.upper(), candidate_idx, expected_count
            ),
            target,
        )
        if pf.time_range is not None
        else None
    )
    return any(_matches_single_prop(prop, pf, time_val, ctx) for prop in matching)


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
    # ical's overlapping() is strictly half-open; ±1s captures VTODO row 1-2 boundary equality.
    w_start = start_dt - timedelta(seconds=1) if start_dt > _MIN_DT else _MIN_DT
    w_end = end_dt + timedelta(seconds=1) if end_dt < _MAX_DT else _MAX_DT
    return any(
        _todo_overlaps(inst, start_dt, end_dt, default_tz)
        for inst in generic_timeline(group, default_tz).overlapping(w_start, w_end)
    )


def _dated_todo_overlaps(
    todo: Todo, start_dt: datetime, end_dt: datetime, default_tz: tzinfo
) -> bool:
    """Evaluate overlap for a standalone dated VTODO (recurring or single)."""
    if _todo_is_recurring(todo):
        return _expand_recurring_todo_overlaps([todo], start_dt, end_dt, default_tz)
    return _todo_overlaps(todo, start_dt, end_dt, default_tz)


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
        # Evaluate undated VTODOs directly so ical's timespan_of() never substitutes today's date.
        if todo.dtstart is None:
            if _todo_overlaps(todo, start_dt, end_dt, default_tz):
                return True
            if todo.recurrence_id is not None and todo.uid in recurring_uids:
                grouped.setdefault(todo.uid, []).append(todo)
            continue
        if todo.uid in recurring_uids:
            grouped.setdefault(todo.uid, []).append(todo)
        elif _dated_todo_overlaps(todo, start_dt, end_dt, default_tz):
            return True
    return any(
        _expand_recurring_todo_overlaps(group, start_dt, end_dt, default_tz)
        for group in grouped.values()
    )


def _to_micros(delta: timedelta) -> int:
    """Convert a timedelta to exact integer microseconds."""
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


_MAX_DT_US = _to_micros(_MAX_DT - _MIN_DT)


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
    return period.duration is not None and _to_micros(start_dt - p_start) < _to_micros(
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


def _alarm_repeat_params(alarm: Alarm) -> tuple[int, int]:
    """Return `(repeat_count, step_micros)` for positive RFC 5545 §3.6.6 alarm repeats."""
    if (
        not alarm.repeat
        or alarm.repeat <= 0
        or alarm.duration is None
        or alarm.duration <= timedelta(0)
    ):
        return 0, 0
    return alarm.repeat, _to_micros(alarm.duration)


def _trigger_overlaps(
    anchor_utc: datetime,
    trigger_us: int,
    repeat: int,
    step_us: int,
    start_dt: datetime,
    end_dt: datetime,
) -> bool:
    """Return True if any `anchor_utc + trigger_us + k * step_us` (0 <= k <= repeat) lies in `[start_dt, end_dt)`."""
    lo = _to_micros(start_dt - anchor_utc) - trigger_us
    hi = _to_micros(end_dt - anchor_utc) - trigger_us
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
    item: Event | Todo, alarm: Alarm, default_tz: tzinfo
) -> datetime | None:
    """Return the UTC anchor datetime for a relative VALARM trigger, or None if undefined."""
    try:
        if alarm.trigger_related == Related.END:
            if isinstance(item, Event):
                return None if item.dtstart is None else to_utc(item.end, default_tz)
            return _todo_end_anchor_utc(item, default_tz)
        return None if item.dtstart is None else to_utc(item.dtstart, default_tz)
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
    start_us = _to_micros(start_dt - _MIN_DT)
    end_us = _to_micros(end_dt - _MIN_DT)
    # Clamp both ends to [0, _MAX_DT_US]; ±1s pad captures zero-duration boundary instances.
    search_start_us = max(0, min(_MAX_DT_US, start_us - max_offset_us - 1_000_000))
    search_end_us = max(0, min(_MAX_DT_US, end_us - trigger_us + 1_000_000))
    if search_start_us >= search_end_us:
        return None
    return (
        _MIN_DT + timedelta(microseconds=search_start_us),
        _MIN_DT + timedelta(microseconds=search_end_us),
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


def _recurring_alarm_overlaps[ItemT: (Event, Todo)](
    item: ItemT,
    parent_items: Sequence[ItemT],
    alarm: Alarm,
    trigger_us: int,
    repeat: int,
    step_us: int,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Expand a recurring VEVENT/VTODO master (excluding overrides) for a relative VALARM."""
    if _alarm_has_no_end_anchor(item, alarm):
        return False
    window = _alarm_search_window(start_dt, end_dt, trigger_us, repeat, step_us)
    if window is None:
        return False
    search_start, search_end = window
    scoped = _with_override_exdates(item, parent_items, default_tz)
    for count, inst in enumerate(
        generic_timeline([scoped], default_tz).overlapping(search_start, search_end),
        start=1,
    ):
        if count > MAX_ALARM_INSTANCES:
            raise ExpansionLimitError(
                f"Alarm recurrence expansion exceeds limit of {MAX_ALARM_INSTANCES} instances"
            )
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
    trigger_us = _to_micros(alarm.trigger)
    if item.dtstart is not None and (item.rrule is not None or bool(item.rdate)):
        return _recurring_alarm_overlaps(
            item,
            parent_items,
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
                parent_items, parent_idx, alarm, start_dt, end_dt, default_tz
            )
            for alarm in alarms
        )
    return _alarm_overlaps(
        parent_items, parent_idx, alarms[candidate_idx], start_dt, end_dt, default_tz
    )


def _matches_valarm_time_range(
    ctx: _EvalContext,
    parent_comp: tuple[str, int, int] | None,
    expected_count: int,
    candidate_idx: int | None,
    start_dt: datetime,
    end_dt: datetime,
) -> bool:
    """Evaluate a VALARM comp-filter time-range against its enclosing VEVENT or VTODO."""
    if parent_comp is None:
        return False
    calendar = ctx.calendar()
    if calendar is None:
        return False
    parent_name, parent_idx, parent_expected_count = parent_comp
    try:
        if parent_name == "VEVENT" and len(calendar.events) == parent_expected_count:
            return _eval_parent_alarms(
                calendar.events,
                parent_idx,
                calendar.events[parent_idx].alarm,
                expected_count,
                candidate_idx,
                start_dt,
                end_dt,
                ctx.default_tz,
            )
        if parent_name == "VTODO" and len(calendar.todos) == parent_expected_count:
            return _eval_parent_alarms(
                calendar.todos,
                parent_idx,
                calendar.todos[parent_idx].alarms,
                expected_count,
                candidate_idx,
                start_dt,
                end_dt,
                ctx.default_tz,
            )
    except CalendarError:
        return False
    return False


def _matches_comp_time_range(
    calendar: Calendar,
    target: str,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo = UTC,
) -> bool:
    """Evaluate a component-level CALDAV:time-range using parsed ical.Calendar timelines."""
    try:
        if target == "VEVENT":
            dated_e = [e for e in calendar.events if e.dtstart is not None]
            return bool(dated_e) and any(
                generic_timeline(dated_e, default_tz).overlapping(start_dt, end_dt)
            )
        if target == "VTODO":
            return bool(calendar.todos) and _matches_vtodo_time_range(
                calendar.todos, start_dt, end_dt, default_tz
            )
        if target == "VJOURNAL":
            dated_j = [j for j in calendar.journal if j.dtstart is not None]
            return bool(dated_j) and any(
                _journal_overlaps(j, start_dt, end_dt, default_tz)
                for j in generic_timeline(dated_j, default_tz).overlapping(
                    start_dt, end_dt
                )
            )
        if target == "VFREEBUSY":
            return bool(calendar.freebusy) and any(
                _freebusy_overlaps(fb, start_dt, end_dt, default_tz)
                for fb in calendar.freebusy
            )
    except CalendarError:
        return False
    return False


def _normalize_exdate_for_master(
    master_dtstart: date | datetime | None,
    rid_val: date | datetime,
    default_tz: tzinfo,
) -> date | datetime | None:
    """Normalize `rid_val` to match `master_dtstart`'s date/datetime and tzinfo kind, or None."""
    if master_dtstart is None or type(master_dtstart) is not type(rid_val):
        return None
    if isinstance(master_dtstart, datetime) and isinstance(rid_val, datetime):
        if master_dtstart.tzinfo is not None:
            aware_rid = (
                rid_val.replace(tzinfo=default_tz)
                if rid_val.tzinfo is None
                else rid_val
            )
            return aware_rid.astimezone(master_dtstart.tzinfo)
        if rid_val.tzinfo is not None:
            return rid_val.astimezone(default_tz).replace(tzinfo=None)
    return rid_val


def _with_override_exdates[ItemT: (Event, Todo, Journal)](
    master: ItemT,
    items: Sequence[ItemT],
    default_tz: tzinfo,
) -> ItemT:
    """Return `master` with sibling RECURRENCE-ID anchor slots excluded via normalized EXDATEs."""
    if master.recurrence_id is not None or not master.uid:
        return master
    extra_exdates: list[date | datetime] = []
    for sib in items:
        if sib is master or sib.uid != master.uid or sib.recurrence_id is None:
            continue
        try:
            # to_value returns only date/datetime (stripping RANGE, which is illegal on EXDATE).
            # Full RANGE=THISANDFUTURE series splitting is not yet wired to ical's merge_and_expand_items.
            rid_val = RecurrenceId.to_value(sib.recurrence_id)
        except ValueError:
            continue
        normalized = _normalize_exdate_for_master(master.dtstart, rid_val, default_tz)
        if normalized is not None:
            extra_exdates.append(normalized)
    if not extra_exdates:
        return master
    return master.model_copy(update={"exdate": [*master.exdate, *extra_exdates]})


def _event_item_overlaps(
    events: Sequence[Event],
    idx: int,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Evaluate `[start_dt, end_dt)` strictly on `events[idx]`."""
    event = events[idx]
    if event.dtstart is None:
        return False
    scoped = (
        _with_override_exdates(event, events, default_tz)
        if event.rrule is not None or event.rdate
        else event
    )
    return any(generic_timeline([scoped], default_tz).overlapping(start_dt, end_dt))


def _todo_item_overlaps(
    todos: Sequence[Todo],
    idx: int,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Evaluate `[start_dt, end_dt)` strictly on `todos[idx]`."""
    todo = todos[idx]
    if not _todo_is_recurring(todo):
        return _todo_overlaps(todo, start_dt, end_dt, default_tz)
    scoped = _with_override_exdates(todo, todos, default_tz)
    return _expand_recurring_todo_overlaps([scoped], start_dt, end_dt, default_tz)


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
        return _journal_overlaps(journal, start_dt, end_dt, default_tz)
    scoped = _with_override_exdates(journal, journals, default_tz)
    return any(
        _journal_overlaps(j, start_dt, end_dt, default_tz)
        for j in generic_timeline([scoped], default_tz).overlapping(start_dt, end_dt)
    )


def _matches_single_comp_time_range(
    calendar: Calendar,
    target: str,
    candidate_idx: int,
    expected_count: int,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    """Evaluate `[start_dt, end_dt)` scoped strictly to the candidate at `candidate_idx`."""
    try:
        if target == "VEVENT":
            return len(calendar.events) == expected_count and _event_item_overlaps(
                calendar.events, candidate_idx, start_dt, end_dt, default_tz
            )
        if target == "VTODO":
            return len(calendar.todos) == expected_count and _todo_item_overlaps(
                calendar.todos, candidate_idx, start_dt, end_dt, default_tz
            )
        if target == "VJOURNAL":
            return len(calendar.journal) == expected_count and _journal_item_overlaps(
                calendar.journal, candidate_idx, start_dt, end_dt, default_tz
            )
        if target == "VFREEBUSY":
            return len(calendar.freebusy) == expected_count and _freebusy_overlaps(
                calendar.freebusy[candidate_idx], start_dt, end_dt, default_tz
            )
    except CalendarError:
        return False
    return False


def _matches_child_time_range(
    parent: ParsedComponent,
    target: str,
    comp_filter: CompFilter,
    ctx: _EvalContext,
    *,
    parent_comp: tuple[str, int, int] | None,
    expected_count: int,
    candidate_idx: int | None,
    single_match: bool,
) -> bool:
    """Evaluate a child CompFilter's time-range across VALARM or direct VCALENDAR children."""
    assert comp_filter.time_range is not None
    start_dt, end_dt = ctx.comp_ranges[comp_filter.time_range]
    if target == "VALARM":
        return _matches_valarm_time_range(
            ctx, parent_comp, expected_count, candidate_idx, start_dt, end_dt
        )
    if parent is not ctx.root_comp or target not in _TIME_RANGE_COMPONENTS:
        return False
    calendar = ctx.calendar()
    if calendar is None:
        return False
    if single_match or candidate_idx is None:
        return _matches_comp_time_range(
            calendar, target, start_dt, end_dt, ctx.default_tz
        )
    return _matches_single_comp_time_range(
        calendar,
        target,
        candidate_idx,
        expected_count,
        start_dt,
        end_dt,
        ctx.default_tz,
    )


def _matches_comp_candidate(
    parent: ParsedComponent,
    candidate: ParsedComponent,
    candidate_idx: int,
    expected_count: int,
    comp_filter: CompFilter,
    ctx: _EvalContext,
    *,
    single_match: bool,
    parent_comp: tuple[str, int, int] | None = None,
) -> bool:
    """Evaluate a CompFilter's prop/sub-comp/time-range criteria on a single candidate."""
    if not all(
        _matches_prop_filter(
            candidate,
            pf,
            ctx,
            parent=parent,
            candidate_idx=candidate_idx,
            expected_count=expected_count,
        )
        for pf in comp_filter.prop_filters
    ):
        return False
    target = comp_filter.name.upper()
    child_parent_comp = (
        (target, candidate_idx, expected_count)
        if parent is ctx.root_comp and target in {"VEVENT", "VTODO"}
        else None
    )
    if not all(
        _matches_comp_node(candidate, sub, ctx, parent_comp=child_parent_comp)
        for sub in comp_filter.comp_filters
    ):
        return False
    if comp_filter.time_range is None:
        return True
    return _matches_child_time_range(
        parent,
        target,
        comp_filter,
        ctx,
        parent_comp=parent_comp,
        expected_count=expected_count,
        candidate_idx=candidate_idx,
        single_match=single_match,
    )


def _matches_comp_node(
    parent: ParsedComponent,
    comp_filter: CompFilter,
    ctx: _EvalContext,
    *,
    parent_comp: tuple[str, int, int] | None = None,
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
        return _matches_child_time_range(
            parent,
            target,
            comp_filter,
            ctx,
            parent_comp=parent_comp,
            expected_count=len(matching),
            candidate_idx=None,
            single_match=True,
        )

    single_match = len(matching) == 1
    return any(
        _matches_comp_candidate(
            parent,
            candidate,
            idx,
            len(matching),
            comp_filter,
            ctx,
            single_match=single_match,
            parent_comp=parent_comp,
        )
        for idx, candidate in enumerate(matching)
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

    Raises:
        InvalidFilterError: If any `time-range` in `comp_filter` violates RFC 4791 §9.9.
        ExpansionLimitError: If any bounded `comp-filter` `time-range` exceeds `MAX_EXPANSION_RANGE`.
    """
    if comp_filter.name.upper() != "VCALENDAR" or comp_filter.is_not_defined:
        return False

    comp_ranges: dict[TimeRange, tuple[datetime, datetime]] = {}
    prop_ranges: dict[TimeRange, tuple[datetime, datetime]] = {}
    _collect_time_ranges(comp_filter, comp_ranges, prop_ranges)

    try:
        parsed = parse_content(ics_data)
    except (CalendarError, ValueError):
        return False
    if not parsed or parsed[0].name.upper() != "VCALENDAR":
        return False

    ctx = _EvalContext(
        root_comp=parsed[0],
        default_tz=default_tz,
        comp_ranges=comp_ranges,
        prop_ranges=prop_ranges,
    )
    return all(
        _matches_prop_filter(ctx.root_comp, pf, ctx) for pf in comp_filter.prop_filters
    ) and all(
        _matches_comp_node(ctx.root_comp, sub, ctx) for sub in comp_filter.comp_filters
    )
