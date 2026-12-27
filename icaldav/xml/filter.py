"""XML parsing for `<CALDAV:filter>` and nested filter elements (RFC 4791 §9.7)."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from icaldav.engine.filter import (
    Collation,
    CompFilter,
    ParamFilter,
    PropFilter,
    TextMatch,
    TimeRange,
)
from icaldav.protocol import CalDavAttr, CalDavBool
from icaldav.webdav.xml.codec import (
    XML_WHITESPACE,
    assert_allowed_children,
    assert_empty_reserved_element,
    optional_single_child,
    require_single_child,
)
from icaldav.webdav.xml.namespaces import DAV, qname
from icaldav.xml.calendar_data import MAX_COMP_FILTER_DEPTH
from icaldav.xml.namespaces import CALDAV, CalDavFilterTag

_RESERVED_CALDAV_NS = (DAV, CALDAV)
_CALDAV_TIME_RANGE = qname(CALDAV, CalDavFilterTag.TIME_RANGE)
_CALDAV_IS_NOT_DEFINED = qname(CALDAV, CalDavFilterTag.IS_NOT_DEFINED)
_CALDAV_TEXT_MATCH = qname(CALDAV, CalDavFilterTag.TEXT_MATCH)
_CALDAV_PARAM_FILTER = qname(CALDAV, CalDavFilterTag.PARAM_FILTER)
_CALDAV_PROP_FILTER = qname(CALDAV, CalDavFilterTag.PROP_FILTER)
_CALDAV_COMP_FILTER = qname(CALDAV, CalDavFilterTag.COMP_FILTER)

_ALLOWED_FILTER_CHILDREN = frozenset({_CALDAV_COMP_FILTER})
_ALLOWED_COMP_FILTER_CHILDREN = frozenset(
    {
        _CALDAV_IS_NOT_DEFINED,
        _CALDAV_TIME_RANGE,
        _CALDAV_PROP_FILTER,
        _CALDAV_COMP_FILTER,
    }
)
_ALLOWED_PROP_FILTER_CHILDREN = frozenset(
    {
        _CALDAV_IS_NOT_DEFINED,
        _CALDAV_TIME_RANGE,
        _CALDAV_TEXT_MATCH,
        _CALDAV_PARAM_FILTER,
    }
)
_ALLOWED_PARAM_FILTER_CHILDREN = frozenset({_CALDAV_IS_NOT_DEFINED, _CALDAV_TEXT_MATCH})


def _parse_is_not_defined(elem: ET.Element) -> bool:
    """Return True if a valid `<CALDAV:is-not-defined>` child is present."""
    ind_elem = optional_single_child(
        elem, _CALDAV_IS_NOT_DEFINED, "CALDAV:is-not-defined"
    )
    if ind_elem is None:
        return False
    assert_empty_reserved_element(
        ind_elem, "CALDAV:is-not-defined", _RESERVED_CALDAV_NS
    )
    return True


def _parse_optional_time_range(elem: ET.Element) -> TimeRange | None:
    """Parse an optional empty `<CALDAV:time-range>` child element."""
    tr_elem = optional_single_child(elem, _CALDAV_TIME_RANGE, "CALDAV:time-range")
    if tr_elem is None:
        return None
    assert_empty_reserved_element(tr_elem, "CALDAV:time-range", _RESERVED_CALDAV_NS)
    return TimeRange(
        start=tr_elem.get(CalDavAttr.START), end=tr_elem.get(CalDavAttr.END)
    )


def _parse_text_match(elem: ET.Element) -> TextMatch:
    """Parse a `<CALDAV:text-match>` `#PCDATA` element (RFC 4791 §9.7.5)."""
    if len(elem) != 0:
        raise ValueError("CALDAV:text-match must contain only character data")
    collation = elem.get(CalDavAttr.COLLATION, Collation.ASCII_CASEMAP)
    negate_raw = elem.get(CalDavAttr.NEGATE_CONDITION, CalDavBool.NO)
    if negate_raw not in (CalDavBool.YES, CalDavBool.NO):
        raise ValueError(
            f"CALDAV:text-match negate-condition must be 'yes' or 'no', got {negate_raw!r}"
        )
    return TextMatch(
        text=elem.text or "",
        collation=collation,
        negate_condition=(negate_raw == CalDavBool.YES),
    )


def _parse_param_filter(elem: ET.Element) -> ParamFilter:
    """Parse a `<CALDAV:param-filter>` element (RFC 4791 §9.7.3)."""
    assert_allowed_children(
        elem, "CALDAV:param-filter", _RESERVED_CALDAV_NS, _ALLOWED_PARAM_FILTER_CHILDREN
    )
    name = (elem.get(CalDavAttr.NAME) or "").strip(XML_WHITESPACE)
    if not name:
        raise ValueError("CALDAV:param-filter missing required 'name' attribute")

    is_not_defined = _parse_is_not_defined(elem)
    tm_elem = optional_single_child(elem, _CALDAV_TEXT_MATCH, "CALDAV:text-match")
    text_match = _parse_text_match(tm_elem) if tm_elem is not None else None

    if is_not_defined and text_match is not None:
        raise ValueError(
            "CALDAV:param-filter cannot combine is-not-defined with text-match"
        )
    return ParamFilter(name=name, is_not_defined=is_not_defined, text_match=text_match)


def _parse_prop_filter(elem: ET.Element) -> PropFilter:
    """Parse a `<CALDAV:prop-filter>` element (RFC 4791 §9.7.2)."""
    assert_allowed_children(
        elem, "CALDAV:prop-filter", _RESERVED_CALDAV_NS, _ALLOWED_PROP_FILTER_CHILDREN
    )
    name = (elem.get(CalDavAttr.NAME) or "").strip(XML_WHITESPACE)
    if not name:
        raise ValueError("CALDAV:prop-filter missing required 'name' attribute")

    is_not_defined = _parse_is_not_defined(elem)
    time_range = _parse_optional_time_range(elem)
    tm_elem = optional_single_child(elem, _CALDAV_TEXT_MATCH, "CALDAV:text-match")
    text_match = _parse_text_match(tm_elem) if tm_elem is not None else None
    param_filters = [
        _parse_param_filter(child)
        for child in elem
        if child.tag == _CALDAV_PARAM_FILTER
    ]

    if is_not_defined and (time_range or text_match or param_filters):
        raise ValueError(
            "CALDAV:prop-filter cannot combine is-not-defined with other child filters"
        )
    if time_range is not None and text_match is not None:
        raise ValueError("CALDAV:prop-filter cannot combine time-range with text-match")
    return PropFilter(
        name=name,
        is_not_defined=is_not_defined,
        time_range=time_range,
        text_match=text_match,
        param_filters=param_filters,
    )


def _parse_comp_filter(elem: ET.Element, *, depth: int) -> CompFilter:
    """Parse a `<CALDAV:comp-filter>` element recursively (RFC 4791 §9.7.1)."""
    if depth > MAX_COMP_FILTER_DEPTH:
        raise ValueError(
            f"CALDAV:comp-filter nesting depth exceeds limit of {MAX_COMP_FILTER_DEPTH}"
        )
    assert_allowed_children(
        elem, "CALDAV:comp-filter", _RESERVED_CALDAV_NS, _ALLOWED_COMP_FILTER_CHILDREN
    )
    name = (elem.get(CalDavAttr.NAME) or "").strip(XML_WHITESPACE)
    if not name:
        raise ValueError("CALDAV:comp-filter missing required 'name' attribute")

    is_not_defined = _parse_is_not_defined(elem)
    time_range = _parse_optional_time_range(elem)
    prop_filters = [
        _parse_prop_filter(child) for child in elem if child.tag == _CALDAV_PROP_FILTER
    ]
    comp_filters = [
        _parse_comp_filter(child, depth=depth + 1)
        for child in elem
        if child.tag == _CALDAV_COMP_FILTER
    ]

    if is_not_defined and (time_range or prop_filters or comp_filters):
        raise ValueError(
            "CALDAV:comp-filter cannot combine is-not-defined with other child filters"
        )
    return CompFilter(
        name=name,
        is_not_defined=is_not_defined,
        time_range=time_range,
        prop_filters=prop_filters,
        comp_filters=comp_filters,
    )


def parse_calendar_filter(filter_elem: ET.Element) -> CompFilter:
    """Validate `<CALDAV:filter>` and return its required `<CALDAV:comp-filter>`."""
    assert_allowed_children(
        filter_elem, "CALDAV:filter", _RESERVED_CALDAV_NS, _ALLOWED_FILTER_CHILDREN
    )
    comp_filter_elem = require_single_child(
        filter_elem,
        _CALDAV_COMP_FILTER,
        "CALDAV:comp-filter",
        parent_label="CALDAV:filter",
    )
    return _parse_comp_filter(comp_filter_elem, depth=1)
