"""RFC 4791 §7.6 / §9.6 partial retrieval for `CALDAV:calendar-data`."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, tzinfo

from ical.exceptions import CalendarError
from ical.parsing.component import ParsedComponent, encode_content, parse_content
from ical.parsing.property import ParsedProperty
from ical.types.duration import DurationEncoder

from icaldav.engine.calendar_expand import apply_expand
from icaldav.engine.duration import (
    MAX_EXPAND_INSTANCES,
    ExpansionBudget,
)
from icaldav.engine.recurrence_limit import apply_limit_recurrence_set
from icaldav.engine.time_range import (
    MAX_EXPANSION_RANGE,
    TimeRange,
    parse_ical_temporal,
    parse_time_range,
    to_micros,
    to_utc,
)
from icaldav.engine.validation import parse_calendar_content_type_value
from icaldav.protocol import ICAL_VERSION, ICalComponent, ICalProp

__all__ = [
    "CalendarCompSpec",
    "CalendarDataSpec",
    "CalendarPropSpec",
    "ExpansionBudget",
    "MAX_EXPAND_INSTANCES",
    "UnsupportedCalendarDataError",
    "apply_calendar_data_spec",
    "validate_calendar_data_spec",
]


class UnsupportedCalendarDataError(ValueError):
    """Raised when `<C:calendar-data>` specifies an unsupported content-type or version (RFC 4791 §7.8, §7.9, §9.6)."""


@dataclass(frozen=True)
class CalendarPropSpec:
    """Requested calendar property inside `<CALDAV:comp>` (RFC 4791 §9.6.4)."""

    name: str
    novalue: bool = False


@dataclass(frozen=True)
class CalendarCompSpec:
    """Requested calendar component subtree inside `<CALDAV:calendar-data>` (RFC 4791 §9.6.1)."""

    name: str
    all_prop: bool = False
    props: tuple[CalendarPropSpec, ...] = ()
    all_comp: bool = False
    comps: tuple[CalendarCompSpec, ...] = ()

    @property
    def is_empty(self) -> bool:
        """Return True when no property or sub-component constraints are specified."""
        return (
            not self.all_prop
            and not self.props
            and not self.all_comp
            and not self.comps
        )


@dataclass(frozen=True)
class CalendarDataSpec:
    """Partial-retrieval directives inside `<CALDAV:calendar-data>` (RFC 4791 §9.6)."""

    comp: CalendarCompSpec | None = None
    expand: TimeRange | None = None
    limit_recurrence_set: TimeRange | None = None
    limit_freebusy_set: TimeRange | None = None
    content_type: str | None = None
    version: str | None = None

    @property
    def is_empty(self) -> bool:
        """Return True when the full calendar object resource should be returned verbatim."""
        return (
            self.comp is None
            and self.expand is None
            and self.limit_recurrence_set is None
            and self.limit_freebusy_set is None
        )

    @property
    def needs_timezone(self) -> bool:
        """Return True when temporal evaluation may resolve floating or DATE values."""
        return (
            self.expand is not None
            or self.limit_recurrence_set is not None
            or self.limit_freebusy_set is not None
        )


def validate_calendar_data_spec(
    spec: CalendarDataSpec | None,
    *,
    max_span: timedelta | None = MAX_EXPANSION_RANGE,
) -> None:
    """Validate media-type/version and UTC time-range attributes on `<CALDAV:calendar-data>`.

    Raises:
        UnsupportedCalendarDataError: If `content_type` is not `text/calendar`
            (with optional valid charset) or `version` is not `"2.0"`.
        ExpansionLimitError: If `<C:expand>` or `<C:limit-recurrence-set>` exceeds `max_span`.
        ValueError: If any required `start`/`end` attribute is missing, malformed, or `end <= start`.
    """
    if spec is None:
        return
    if spec.content_type is not None and (
        parse_calendar_content_type_value(spec.content_type) is None
    ):
        raise UnsupportedCalendarDataError(
            f"Unsupported CALDAV:calendar-data content-type: {spec.content_type!r}"
        )
    if spec.version is not None and spec.version != ICAL_VERSION:
        raise UnsupportedCalendarDataError(
            f"Unsupported CALDAV:calendar-data version: {spec.version!r}"
        )
    if spec.expand is not None:
        parse_time_range(spec.expand, require_both=True, max_span=max_span)
    if spec.limit_recurrence_set is not None:
        parse_time_range(
            spec.limit_recurrence_set, require_both=True, max_span=max_span
        )
    if spec.limit_freebusy_set is not None:
        parse_time_range(spec.limit_freebusy_set, require_both=True)


def _parse_utc_safe(raw: str, default_tz: tzinfo) -> datetime | None:
    parsed = parse_ical_temporal(raw)
    if parsed is None:
        return None
    try:
        return to_utc(parsed, default_tz)
    except OverflowError:
        return None


def _raw_period_overlaps(
    token: str, start_dt: datetime, end_dt: datetime, default_tz: tzinfo
) -> bool:
    parts = token.strip().split("/")
    if len(parts) != 2:
        return False
    p_start = _parse_utc_safe(parts[0], default_tz)
    if p_start is None or end_dt <= p_start:
        return False
    rhs = parts[1].strip()
    if rhs.upper().startswith(("P", "+P", "-P")):
        try:
            duration = DurationEncoder.__parse_property_value__(
                ParsedProperty(name=ICalProp.DURATION, value=rhs)
            )
        except ValueError:
            return False
        # Compare in integer microseconds so durations past year 9999 never overflow.
        return to_micros(start_dt - p_start) < to_micros(duration)
    p_end = _parse_utc_safe(rhs, default_tz)
    return p_end is not None and start_dt < p_end


def _filter_freebusy_component(
    comp: ParsedComponent, start_dt: datetime, end_dt: datetime, default_tz: tzinfo
) -> ParsedComponent:
    props: list[ParsedProperty] = []
    for prop in comp.properties:
        if prop.name.upper() != ICalProp.FREEBUSY:
            props.append(prop)
            continue
        kept = [
            tok.strip()
            for tok in prop.value.split(",")
            if tok.strip() and _raw_period_overlaps(tok, start_dt, end_dt, default_tz)
        ]
        if kept:
            props.append(
                ParsedProperty(name=prop.name, value=",".join(kept), params=prop.params)
            )
    return ParsedComponent(
        name=comp.name, properties=props, components=list(comp.components)
    )


def _apply_limit_freebusy_set(
    root_comp: ParsedComponent, time_range: TimeRange, default_tz: tzinfo
) -> ParsedComponent:
    start_dt, end_dt = parse_time_range(time_range, require_both=True)
    components = [
        _filter_freebusy_component(comp, start_dt, end_dt, default_tz)
        if comp.name.upper() == ICalComponent.VFREEBUSY
        else comp
        for comp in root_comp.components
    ]
    return ParsedComponent(
        name=root_comp.name,
        properties=list(root_comp.properties),
        components=components,
    )


def _project_component(
    comp: ParsedComponent, spec: CalendarCompSpec
) -> ParsedComponent:
    if spec.is_empty:
        return comp
    prop_rules = {p.name.upper(): p.novalue for p in spec.props}
    if spec.all_prop:
        props = list(comp.properties)
    else:
        props = [
            ParsedProperty(
                name=prop.name,
                value="" if prop_rules[prop.name.upper()] else prop.value,
                params=prop.params,
            )
            for prop in comp.properties
            if prop.name.upper() in prop_rules
        ]
    comp_rules = {c.name.upper(): c for c in spec.comps}
    if spec.all_comp:
        sub_comps = list(comp.components)
    else:
        sub_comps = [
            _project_component(child, comp_rules[child.name.upper()])
            for child in comp.components
            if child.name.upper() in comp_rules
        ]
    return ParsedComponent(name=comp.name, properties=props, components=sub_comps)


def _transform_root_component(
    ics_data: str,
    root_comp: ParsedComponent,
    spec: CalendarDataSpec,
    default_tz: tzinfo,
    budget: ExpansionBudget,
) -> ParsedComponent | None:
    if spec.expand is not None:
        root_comp = apply_expand(ics_data, root_comp, spec.expand, default_tz, budget)
    elif spec.limit_recurrence_set is not None:
        root_comp = apply_limit_recurrence_set(
            ics_data, root_comp, spec.limit_recurrence_set, default_tz, budget
        )
    if spec.limit_freebusy_set is not None:
        root_comp = _apply_limit_freebusy_set(
            root_comp, spec.limit_freebusy_set, default_tz
        )
    if spec.comp is not None:
        if root_comp.name.upper() != spec.comp.name.upper():
            return None
        root_comp = _project_component(root_comp, spec.comp)
    return root_comp


def apply_calendar_data_spec(
    ics_data: str,
    spec: CalendarDataSpec | None,
    *,
    default_tz: tzinfo = UTC,
    budget: ExpansionBudget | None = None,
) -> str:
    """Apply RFC 4791 §7.6 / §9.6 partial retrieval directives to an iCalendar payload.

    Returns `ics_data` verbatim when `spec` is `None` or empty.

    Raises:
        ExpansionLimitError: If `<C:expand>` exceeds `MAX_EXPANSION_RANGE` or `budget`.
        ValueError: If any required `start`/`end` attribute is missing, malformed, or `end <= start`.
    """
    if spec is None or spec.is_empty:
        return ics_data
    validate_calendar_data_spec(spec)
    try:
        parsed = parse_content(ics_data)
    except (CalendarError, ValueError):
        return ics_data
    if not parsed:
        return ics_data
    active_budget = ExpansionBudget() if budget is None else budget
    result = _transform_root_component(
        ics_data, parsed[0], spec, default_tz, active_budget
    )
    if result is None:
        return ""
    encoded = encode_content([result])
    return f"{encoded}\n" if encoded else ""
