"""XML parsing for `<DAV:prop>` and `<CALDAV:calendar-data>` partial-retrieval specs (RFC 4791 §9.6)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from icaldav.engine.calendar_data import (
    CalendarCompSpec,
    CalendarDataSpec,
    CalendarPropSpec,
)
from icaldav.engine.filter import TimeRange
from icaldav.protocol import CalDavAttr, CalDavBool
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import (
    XML_WHITESPACE,
    assert_allowed_children,
    assert_element_only,
    assert_empty_element,
    assert_empty_reserved_element,
    parse_clark_tag,
)
from icaldav.webdav.xml.namespaces import DAV, qname
from icaldav.xml.namespaces import CALDAV, CalDavDataTag, CalDavProp

MAX_COMP_FILTER_DEPTH = 8
"""Maximum allowed nesting depth for recursive `<C:comp-filter>` elements."""

MAX_CALENDAR_DATA_NODES = 256
"""Maximum total `<C:comp>`/`<C:prop>`/`<C:allcomp>`/`<C:allprop>` nodes inside `<C:calendar-data>`."""

_CALDAV_CALENDAR_DATA = qname(CALDAV, CalDavProp.CALENDAR_DATA)
_CALDAV_DATA_COMP = qname(CALDAV, CalDavDataTag.COMP)
_CALDAV_DATA_ALLCOMP = qname(CALDAV, CalDavDataTag.ALLCOMP)
_CALDAV_DATA_ALLPROP = qname(CALDAV, CalDavDataTag.ALLPROP)
_CALDAV_DATA_PROP = qname(CALDAV, CalDavDataTag.PROP)
_CALDAV_DATA_EXPAND = qname(CALDAV, CalDavDataTag.EXPAND)
_CALDAV_DATA_LIMIT_RECURRENCE_SET = qname(CALDAV, CalDavDataTag.LIMIT_RECURRENCE_SET)
_CALDAV_DATA_LIMIT_FREEBUSY_SET = qname(CALDAV, CalDavDataTag.LIMIT_FREEBUSY_SET)


_RESERVED_CALDAV_NS = (DAV, CALDAV)
_ALLOWED_COMP_CHILDREN = frozenset(
    {_CALDAV_DATA_ALLPROP, _CALDAV_DATA_ALLCOMP, _CALDAV_DATA_PROP, _CALDAV_DATA_COMP}
)
_ALLOWED_CALENDAR_DATA_CHILDREN = frozenset(
    {
        _CALDAV_DATA_COMP,
        _CALDAV_DATA_EXPAND,
        _CALDAV_DATA_LIMIT_RECURRENCE_SET,
        _CALDAV_DATA_LIMIT_FREEBUSY_SET,
    }
)


def _parse_required_data_range(elem: ET.Element, label: str) -> TimeRange:
    assert_empty_reserved_element(elem, label, _RESERVED_CALDAV_NS)
    start = (elem.get(CalDavAttr.START) or "").strip(XML_WHITESPACE)
    end = (elem.get(CalDavAttr.END) or "").strip(XML_WHITESPACE)
    if not start or not end:
        raise ValueError(f"{label} requires non-empty 'start' and 'end' attributes")
    return TimeRange(start=start, end=end)


def _parse_calendar_prop_spec(elem: ET.Element) -> CalendarPropSpec:
    assert_empty_reserved_element(elem, "CALDAV:prop", _RESERVED_CALDAV_NS)
    name = (elem.get(CalDavAttr.NAME) or "").strip(XML_WHITESPACE)
    if not name:
        raise ValueError("CALDAV:prop missing required 'name' attribute")
    novalue_raw = elem.get(CalDavAttr.NOVALUE, CalDavBool.NO)
    if novalue_raw not in (CalDavBool.YES, CalDavBool.NO):
        raise ValueError(
            f"CALDAV:prop novalue must be 'yes' or 'no', got {novalue_raw!r}"
        )
    return CalendarPropSpec(name=name, novalue=(novalue_raw == CalDavBool.YES))


@dataclass
class _CompSpecBuilder:
    """Mutable O(N) accumulator for merging duplicate `<CALDAV:comp>` elements."""

    name: str
    is_empty: bool = True
    all_prop: bool = False
    props: dict[str, CalendarPropSpec] = field(default_factory=dict)
    all_comp: bool = False
    comps: dict[str, _CompSpecBuilder] = field(default_factory=dict)

    def freeze(self) -> CalendarCompSpec:
        if self.is_empty:
            return CalendarCompSpec(name=self.name)
        return CalendarCompSpec(
            name=self.name,
            all_prop=self.all_prop,
            props=tuple(self.props.values()),
            all_comp=self.all_comp,
            comps=tuple(child.freeze() for child in self.comps.values()),
        )

    def merge(self, other: _CompSpecBuilder) -> None:
        if self.is_empty or other.is_empty:
            self.is_empty = True
            self.all_prop = False
            self.props.clear()
            self.all_comp = False
            self.comps.clear()
            return
        if (self.all_prop and other.props) or (other.all_prop and self.props):
            raise ValueError(
                f"CALDAV:comp {other.name!r} cannot combine allprop with prop"
            )
        if (self.all_comp and other.comps) or (other.all_comp and self.comps):
            raise ValueError(
                f"CALDAV:comp {other.name!r} cannot combine allcomp with comp"
            )
        self.all_prop = self.all_prop or other.all_prop
        for key, prop in other.props.items():
            prev = self.props.get(key)
            # If any duplicate requests full value, return the value.
            self.props[key] = (
                CalendarPropSpec(
                    name=prev.name, novalue=(prev.novalue and prop.novalue)
                )
                if prev is not None
                else prop
            )
        self.all_comp = self.all_comp or other.all_comp
        for key, child in other.comps.items():
            if key in self.comps:
                self.comps[key].merge(child)
            else:
                self.comps[key] = child


def _count_data_node(node_count: list[int]) -> None:
    node_count[0] += 1
    if node_count[0] > MAX_CALENDAR_DATA_NODES:
        raise ValueError(
            f"CALDAV:calendar-data element count exceeds limit of {MAX_CALENDAR_DATA_NODES}"
        )


def _add_prop_to_builder(
    builder: _CompSpecBuilder, child: ET.Element, node_count: list[int]
) -> None:
    _count_data_node(node_count)
    spec = _parse_calendar_prop_spec(child)
    if builder.all_prop:
        raise ValueError("CALDAV:comp cannot combine allprop with prop")
    builder.is_empty = False
    key = spec.name.upper()
    prev = builder.props.get(key)
    builder.props[key] = (
        CalendarPropSpec(name=prev.name, novalue=(prev.novalue and spec.novalue))
        if prev is not None
        else spec
    )


def _set_builder_wildcard(
    builder: _CompSpecBuilder,
    child: ET.Element,
    label: str,
    node_count: list[int],
    *,
    is_prop: bool,
) -> None:
    _count_data_node(node_count)
    assert_empty_reserved_element(child, f"CALDAV:{label}", _RESERVED_CALDAV_NS)
    if is_prop:
        if builder.all_prop:
            raise ValueError("CALDAV:comp allows at most one allprop element")
        if builder.props:
            raise ValueError("CALDAV:comp cannot combine allprop with prop")
        builder.all_prop = True
    else:
        if builder.all_comp:
            raise ValueError("CALDAV:comp allows at most one allcomp element")
        if builder.comps:
            raise ValueError("CALDAV:comp cannot combine allcomp with comp")
        builder.all_comp = True
    builder.is_empty = False


def _add_nested_comp_to_builder(
    builder: _CompSpecBuilder,
    child: ET.Element,
    depth: int,
    node_count: list[int],
) -> None:
    if builder.all_comp:
        raise ValueError("CALDAV:comp cannot combine allcomp with comp")
    builder.is_empty = False
    nested = _parse_calendar_comp_builder(child, depth + 1, node_count)
    key = nested.name.upper()
    if key in builder.comps:
        builder.comps[key].merge(nested)
    else:
        builder.comps[key] = nested


def _add_comp_child_to_builder(
    builder: _CompSpecBuilder,
    child: ET.Element,
    depth: int,
    node_count: list[int],
) -> None:
    if child.tag == _CALDAV_DATA_ALLPROP:
        _set_builder_wildcard(builder, child, "allprop", node_count, is_prop=True)
    elif child.tag == _CALDAV_DATA_ALLCOMP:
        _set_builder_wildcard(builder, child, "allcomp", node_count, is_prop=False)
    elif child.tag == _CALDAV_DATA_PROP:
        _add_prop_to_builder(builder, child, node_count)
    elif child.tag == _CALDAV_DATA_COMP:
        _add_nested_comp_to_builder(builder, child, depth, node_count)


def _parse_calendar_comp_builder(
    elem: ET.Element, depth: int, node_count: list[int]
) -> _CompSpecBuilder:
    if depth > MAX_COMP_FILTER_DEPTH:
        raise ValueError(
            f"CALDAV:comp nesting depth exceeds limit of {MAX_COMP_FILTER_DEPTH}"
        )
    _count_data_node(node_count)
    assert_allowed_children(
        elem, "CALDAV:comp", _RESERVED_CALDAV_NS, _ALLOWED_COMP_CHILDREN
    )
    name = (elem.get(CalDavAttr.NAME) or "").strip(XML_WHITESPACE)
    if not name:
        raise ValueError("CALDAV:comp missing required 'name' attribute")
    builder = _CompSpecBuilder(name=name)
    for child in elem:
        _add_comp_child_to_builder(builder, child, depth, node_count)
    return builder


def _parse_calendar_comp_spec(elem: ET.Element) -> CalendarCompSpec:
    return _parse_calendar_comp_builder(elem, 1, [0]).freeze()


def _set_unique_data_child[T](current: T | None, value: T, label: str) -> T:
    if current is not None:
        raise ValueError(f"CALDAV:calendar-data allows at most one {label} element")
    return value


def _parse_calendar_data_spec(elem: ET.Element) -> CalendarDataSpec:
    """Parse partial-retrieval directives inside `<CALDAV:calendar-data>` (RFC 4791 §9.6)."""
    assert_allowed_children(
        elem,
        "CALDAV:calendar-data",
        _RESERVED_CALDAV_NS,
        _ALLOWED_CALENDAR_DATA_CHILDREN,
    )
    comp: CalendarCompSpec | None = None
    expand: TimeRange | None = None
    limit_recur: TimeRange | None = None
    limit_fb: TimeRange | None = None

    for child in elem:
        if child.tag == _CALDAV_DATA_COMP:
            comp = _set_unique_data_child(
                comp, _parse_calendar_comp_spec(child), "comp"
            )
        elif child.tag == _CALDAV_DATA_EXPAND:
            expand = _set_unique_data_child(
                expand, _parse_required_data_range(child, "CALDAV:expand"), "expand"
            )
        elif child.tag == _CALDAV_DATA_LIMIT_RECURRENCE_SET:
            limit_recur = _set_unique_data_child(
                limit_recur,
                _parse_required_data_range(child, "CALDAV:limit-recurrence-set"),
                "limit-recurrence-set",
            )
        elif child.tag == _CALDAV_DATA_LIMIT_FREEBUSY_SET:
            limit_fb = _set_unique_data_child(
                limit_fb,
                _parse_required_data_range(child, "CALDAV:limit-freebusy-set"),
                "limit-freebusy-set",
            )

    if expand is not None and limit_recur is not None:
        raise ValueError(
            "CALDAV:calendar-data cannot combine expand with limit-recurrence-set"
        )
    return CalendarDataSpec(
        comp=comp,
        expand=expand,
        limit_recurrence_set=limit_recur,
        limit_freebusy_set=limit_fb,
        content_type=elem.get(CalDavAttr.CONTENT_TYPE),
        version=elem.get(CalDavAttr.VERSION),
    )


def parse_report_props(
    prop_elem: ET.Element,
) -> tuple[list[PropertyTag], CalendarDataSpec | None]:
    """Extract property tags and optional `<CALDAV:calendar-data>` spec from `<DAV:prop>`."""
    assert_element_only(prop_elem, "DAV:prop")
    tags: list[PropertyTag] = []
    cal_data_spec: CalendarDataSpec | None = None
    seen_cal_data = False
    for child in prop_elem:
        tags.append(parse_clark_tag(child.tag))
        if child.tag == _CALDAV_CALENDAR_DATA:
            if seen_cal_data:
                raise ValueError(
                    "DAV:prop allows at most one CALDAV:calendar-data element"
                )
            seen_cal_data = True
            spec = _parse_calendar_data_spec(child)
            if (
                not spec.is_empty
                or spec.content_type is not None
                or spec.version is not None
            ):
                cal_data_spec = spec
        else:
            assert_empty_element(child, child.tag)
    return tags, cal_data_spec
