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

import string
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ical.calendar import Calendar
from ical.component import ComponentModel
from ical.event import Event
from ical.exceptions import CalendarError

# TODO(allenporter/ical#994): Remove low-level ParsedComponent/ParsedProperty
# imports once ical supports opt-in raw property parameter retention on ComponentModel.
from ical.parsing.component import ParsedComponent, parse_content
from ical.parsing.property import ParsedProperty
from ical.timezone import IcsTimezoneInfo
from ical.todo import Todo

from icaldav.engine.alarm_filter import MAX_ALARM_INSTANCES, matches_valarm_time_range
from icaldav.engine.duration import (
    ParsedDuration,
    add_duration,
    extract_component_duration,
    extract_component_durations,
)
from icaldav.engine.filter_spec import (
    TIME_RANGE_PROP_FIELDS,
    Collation,
    CompFilter,
    ParamFilter,
    PropFilter,
    TextMatch,
    UnsupportedCollationError,
    UnsupportedFilterError,
    validate_comp_filter,
)
from icaldav.engine.time_range import (
    MAX_EXPANSION_RANGE,
    ExpansionLimitError,
    InvalidFilterError,
    TimeRange,
    matches_comp_time_range,
    matches_single_comp_time_range,
    needs_snapshot,
    parse_strict_utc_timestamp,
    parse_time_range,
    resolve_vtimezones,
    snapshot_component,
    to_utc,
)
from icaldav.protocol import ICalComponent, ICalParam, ICalProp

__all__ = [
    "Collation",
    "CompFilter",
    "ExpansionLimitError",
    "InvalidFilterError",
    "MAX_ALARM_INSTANCES",
    "MAX_EXPANSION_RANGE",
    "ParamFilter",
    "PropFilter",
    "TextMatch",
    "TimeRange",
    "UnsupportedCollationError",
    "UnsupportedFilterError",
    "matches_comp_filter",
    "parse_strict_utc_timestamp",
    "parse_time_range",
    "to_utc",
    "validate_comp_filter",
]

# Direct VCALENDAR children with component-level time-range tables; VALARM is nested under VEVENT/VTODO.
_TIME_RANGE_COMPONENTS = frozenset(
    {
        ICalComponent.VEVENT,
        ICalComponent.VTODO,
        ICalComponent.VJOURNAL,
        ICalComponent.VFREEBUSY,
    }
)
_CALENDAR_COMP_ATTRS: dict[str, str] = {
    ICalComponent.VEVENT: "events",
    ICalComponent.VTODO: "todos",
    ICalComponent.VJOURNAL: "journal",
    ICalComponent.VFREEBUSY: "freebusy",
    ICalComponent.VTIMEZONE: "timezones",
}
_ASCII_LOWER = str.maketrans(
    string.ascii_uppercase,
    string.ascii_lowercase,
)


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
    _comp_durations: dict[str, list[ParsedDuration | None]] = field(
        default_factory=dict
    )

    def calendar(self) -> Calendar | None:
        """Lazily validate and cache the Calendar without mutating `root_comp`."""
        if not self._calendar_parsed:
            self._calendar_parsed = True
            source = (
                # ical 14.4.0 mutates ParsedProperty.params in place during timezone propagation.
                snapshot_component(self.root_comp)
                if needs_snapshot(self.root_comp)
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
                self._vtimezones = resolve_vtimezones(self.root_comp)
        return self._vtimezones

    def component_durations(self, comp_name: str) -> list[ParsedDuration | None]:
        """Lazily extract raw RFC 5545 §3.3.6 DURATION values for direct `comp_name` children."""
        if comp_name not in self._comp_durations:
            self._comp_durations[comp_name] = extract_component_durations(
                self.root_comp, comp_name
            )
        return self._comp_durations[comp_name]


def _prop_effective_tz(prop: ParsedProperty, ctx: _EvalContext) -> tzinfo:
    """Resolve a property's timezone from TZID (ZoneInfo, then embedded VTIMEZONE) or `default_tz`."""
    for param in prop.params or []:
        if param.name.upper() == ICalParam.TZID and param.values:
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
    model: ComponentModel | None,
    prop_name: str,
    raw_duration: ParsedDuration | None,
    default_tz: tzinfo,
) -> date | datetime | None:
    """Return RFC 4791 §9.9 effective DTEND/DUE (`DTSTART + DURATION`) when absent."""
    is_effective_event = prop_name == ICalProp.DTEND and isinstance(model, Event)
    is_effective_todo = prop_name == ICalProp.DUE and isinstance(model, Todo)
    if (
        (not is_effective_event and not is_effective_todo)
        or model.dtstart is None
        or model.duration is None
    ):
        return None
    try:
        if raw_duration is not None:
            return add_duration(model.dtstart, raw_duration, default_tz)
        return model.dtstart + model.duration
    except OverflowError:
        return None


def _extract_prop_time_value(
    model: ComponentModel | None, prop_name: str
) -> date | datetime | None:
    """Return the parsed date/date-time value for an RFC 4791 §9.9 time-range property."""
    field_name = TIME_RANGE_PROP_FIELDS.get(prop_name)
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
        try:
            prop_utc = to_utc(val, ctx.default_tz)
        except OverflowError:
            return False
        return start_dt <= prop_utc < end_dt
    try:
        d_start = to_utc(val, ctx.default_tz)
    except OverflowError:
        return False
    try:
        d_end = to_utc(val + timedelta(days=1), ctx.default_tz)
    except OverflowError:
        return end_dt > d_start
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
        if (
            target in (ICalProp.DTEND, ICalProp.DUE)
            and pf.time_range is not None
            and pf.text_match is None
            and not pf.param_filters
        ):
            comp_name = comp.name.upper()
            model = _calendar_component_at(
                ctx, parent, comp_name, candidate_idx, expected_count
            )
            if model is None:
                return False
            if parent is ctx.root_comp:
                durs = ctx.component_durations(comp_name)
                raw_dur = durs[candidate_idx] if len(durs) == expected_count else None
            else:
                raw_dur = extract_component_duration(comp)
            eff_val = _effective_end_time(model, target, raw_dur, ctx.default_tz)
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
    if target == ICalComponent.VALARM:
        if parent_comp is None:
            return False
        return matches_valarm_time_range(
            ctx.calendar(),
            ctx.default_tz,
            parent_comp,
            expected_count,
            candidate_idx,
            start_dt,
            end_dt,
            ctx.component_durations(parent_comp[0]),
        )
    if parent is not ctx.root_comp or target not in _TIME_RANGE_COMPONENTS:
        return False
    calendar = ctx.calendar()
    if calendar is None:
        return False
    raw_durations = ctx.component_durations(target)
    if single_match or candidate_idx is None:
        return matches_comp_time_range(
            calendar, target, start_dt, end_dt, ctx.default_tz, raw_durations
        )
    raw_duration = (
        raw_durations[candidate_idx] if len(raw_durations) == expected_count else None
    )
    return matches_single_comp_time_range(
        calendar,
        target,
        candidate_idx,
        expected_count,
        start_dt,
        end_dt,
        ctx.default_tz,
        raw_duration,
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
        if parent is ctx.root_comp
        and target in {ICalComponent.VEVENT, ICalComponent.VTODO}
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
    if (
        comp_filter.name.upper() != ICalComponent.VCALENDAR
        or comp_filter.is_not_defined
    ):
        return False

    comp_ranges: dict[TimeRange, tuple[datetime, datetime]] = {}
    prop_ranges: dict[TimeRange, tuple[datetime, datetime]] = {}
    _collect_time_ranges(comp_filter, comp_ranges, prop_ranges)

    try:
        parsed = parse_content(ics_data)
    except (CalendarError, ValueError):
        return False
    if not parsed or parsed[0].name.upper() != ICalComponent.VCALENDAR:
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
