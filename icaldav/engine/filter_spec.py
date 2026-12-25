"""CalDAV filter IR dataclasses and RFC 4791 §7.5/§7.7/§7.8/§9.7 validation."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from enum import StrEnum

from icaldav.engine.time_range import (
    MAX_EXPANSION_RANGE,
    InvalidFilterError,
    TimeRange,
    parse_time_range,
)
from icaldav.protocol import ICalComponent, ICalProp

TIME_RANGE_PROP_FIELDS: dict[str, str] = {
    ICalProp.COMPLETED: "completed",
    ICalProp.CREATED: "created",
    ICalProp.DTEND: "dtend",
    ICalProp.DTSTAMP: "dtstamp",
    ICalProp.DTSTART: "dtstart",
    ICalProp.DUE: "due",
    ICalProp.LAST_MODIFIED: "last_modified",
}
_TIME_RANGE_VALID_COMPONENTS = frozenset(
    {
        ICalComponent.VEVENT,
        ICalComponent.VTODO,
        ICalComponent.VJOURNAL,
        ICalComponent.VFREEBUSY,
        ICalComponent.VALARM,
    }
)
_ALLOWED_SUBCOMPONENTS: dict[str, frozenset[str]] = {
    ICalComponent.VCALENDAR: frozenset(
        {
            ICalComponent.VEVENT,
            ICalComponent.VTODO,
            ICalComponent.VJOURNAL,
            ICalComponent.VFREEBUSY,
            ICalComponent.VTIMEZONE,
        }
    ),
    ICalComponent.VEVENT: frozenset({ICalComponent.VALARM}),
    ICalComponent.VTODO: frozenset({ICalComponent.VALARM}),
    ICalComponent.VJOURNAL: frozenset(),
    ICalComponent.VFREEBUSY: frozenset(),
    ICalComponent.VTIMEZONE: frozenset(
        {ICalComponent.STANDARD, ICalComponent.DAYLIGHT}
    ),
    ICalComponent.VALARM: frozenset(),
    ICalComponent.STANDARD: frozenset(),
    ICalComponent.DAYLIGHT: frozenset(),
}


class Collation(StrEnum):
    """Supported CALDAV:text-match collations (RFC 4791 §7.5)."""

    ASCII_CASEMAP = "i;ascii-casemap"
    OCTET = "i;octet"
    DEFAULT = "default"


class UnsupportedFilterError(ValueError):
    """Raised when a CalDAV filter targets a non-standard (X-*) component, property, or parameter."""


class UnsupportedCollationError(ValueError):
    """Raised when a CALDAV:text-match specifies an unsupported collation (RFC 4791 §7.5)."""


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
        if prop_name not in TIME_RANGE_PROP_FIELDS:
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
