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
    assert_element_only,
    assert_empty_element,
    assert_empty_reserved_element,
    parse_clark_tag,
)
from icaldav.webdav.xml.dom import Ns, RecursionBudget, XmlReader
from icaldav.webdav.xml.namespaces import DAV
from icaldav.xml.namespaces import CALDAV, CalDavDataTag, CalDavProp

MAX_COMP_FILTER_DEPTH = 8
"""Maximum allowed nesting depth for recursive `<C:comp-filter>` elements."""

MAX_CALENDAR_DATA_NODES = 256
"""Maximum total `<C:comp>`/`<C:prop>`/`<C:allcomp>`/`<C:allprop>` nodes inside `<C:calendar-data>`."""

_C = Ns(CALDAV)
_RESERVED_CALDAV_NS = (DAV, CALDAV)
_CALENDAR_DATA = _C(CalDavProp.CALENDAR_DATA)
_COMP = _C(CalDavDataTag.COMP)
_ALLCOMP = _C(CalDavDataTag.ALLCOMP)
_ALLPROP = _C(CalDavDataTag.ALLPROP)
_PROP = _C(CalDavDataTag.PROP)
_EXPAND = _C(CalDavDataTag.EXPAND)
_LIMIT_RECURRENCE = _C(CalDavDataTag.LIMIT_RECURRENCE_SET)
_LIMIT_FREEBUSY = _C(CalDavDataTag.LIMIT_FREEBUSY_SET)

_ALLOWED_COMP_CHILDREN = frozenset({_ALLPROP, _ALLCOMP, _PROP, _COMP})
_ALLOWED_DATA_CHILDREN = frozenset({_COMP, _EXPAND, _LIMIT_RECURRENCE, _LIMIT_FREEBUSY})


def _parse_required_range(elem: ET.Element | None, label: str) -> TimeRange | None:
    if elem is None:
        return None
    assert_empty_reserved_element(elem, label, _RESERVED_CALDAV_NS)
    start = (elem.get(CalDavAttr.START) or "").strip(XML_WHITESPACE)
    end = (elem.get(CalDavAttr.END) or "").strip(XML_WHITESPACE)
    if not start or not end:
        raise ValueError(f"{label} requires non-empty 'start' and 'end' attributes")
    return TimeRange(start=start, end=end)


def _parse_prop_spec(elem: ET.Element) -> CalendarPropSpec:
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

    def _put_prop(self, key: str, spec: CalendarPropSpec) -> None:
        prev = self.props.get(key)
        # If any duplicate requests full value, return the value.
        self.props[key] = (
            CalendarPropSpec(name=prev.name, novalue=(prev.novalue and spec.novalue))
            if prev is not None
            else spec
        )

    def _put_comp(self, key: str, child: _CompSpecBuilder) -> None:
        if key in self.comps:
            self.comps[key].merge(child)
        else:
            self.comps[key] = child

    def merge(self, other: _CompSpecBuilder) -> None:
        if self.is_empty or other.is_empty:
            self.is_empty = True
            self.all_prop = self.all_comp = False
            self.props.clear()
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
            self._put_prop(key, prop)
        self.all_comp = self.all_comp or other.all_comp
        for key, child in other.comps.items():
            self._put_comp(key, child)


def _parse_wildcard(
    elems: list[ET.Element], name: str, budget: RecursionBudget
) -> bool:
    if not elems:
        return False
    for _ in elems:
        budget.enter(0)
    if len(elems) > 1:
        raise ValueError(f"CALDAV:comp allows at most one {name} element")
    assert_empty_reserved_element(elems[0], f"CALDAV:{name}", _RESERVED_CALDAV_NS)
    return True


def _parse_comp_builder(
    elem: ET.Element, depth: int, budget: RecursionBudget
) -> _CompSpecBuilder:
    budget.enter(depth)
    r = XmlReader(
        elem,
        "CALDAV:comp",
        allowed=_ALLOWED_COMP_CHILDREN,
        reserved=_RESERVED_CALDAV_NS,
    )
    name = r.attr(CalDavAttr.NAME)
    assert name is not None
    all_prop = _parse_wildcard(r.many(_ALLPROP), "allprop", budget)
    all_comp = _parse_wildcard(r.many(_ALLCOMP), "allcomp", budget)
    builder = _CompSpecBuilder(
        name=name,
        is_empty=not (all_prop or all_comp),
        all_prop=all_prop,
        all_comp=all_comp,
    )
    for child in r.many(_PROP):
        budget.enter(depth)
        spec = _parse_prop_spec(child)
        if builder.all_prop:
            raise ValueError("CALDAV:comp cannot combine allprop with prop")
        builder.is_empty = False
        builder._put_prop(spec.name.upper(), spec)
    for child in r.many(_COMP):
        if builder.all_comp:
            raise ValueError("CALDAV:comp cannot combine allcomp with comp")
        builder.is_empty = False
        nested = _parse_comp_builder(child, depth + 1, budget)
        builder._put_comp(nested.name.upper(), nested)
    return builder


def _parse_calendar_data_spec(elem: ET.Element) -> CalendarDataSpec:
    """Parse partial-retrieval directives inside `<CALDAV:calendar-data>` (RFC 4791 §9.6)."""
    r = XmlReader(
        elem,
        "CALDAV:calendar-data",
        allowed=_ALLOWED_DATA_CHILDREN,
        reserved=_RESERVED_CALDAV_NS,
    )
    comp_elem = r.opt(_COMP, "CALDAV:comp")
    comp = (
        _parse_comp_builder(
            comp_elem,
            1,
            RecursionBudget(
                max_depth=MAX_COMP_FILTER_DEPTH,
                max_nodes=MAX_CALENDAR_DATA_NODES,
                label="CALDAV:calendar-data",
            ),
        ).freeze()
        if comp_elem is not None
        else None
    )
    expand = _parse_required_range(r.opt(_EXPAND, "CALDAV:expand"), "CALDAV:expand")
    limit_recur = _parse_required_range(
        r.opt(_LIMIT_RECURRENCE, "CALDAV:limit-recurrence-set"),
        "CALDAV:limit-recurrence-set",
    )
    limit_fb = _parse_required_range(
        r.opt(_LIMIT_FREEBUSY, "CALDAV:limit-freebusy-set"),
        "CALDAV:limit-freebusy-set",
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
        if child.tag == _CALENDAR_DATA:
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
