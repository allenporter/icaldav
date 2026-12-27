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
from icaldav.webdav.xml.codec import assert_empty_reserved_element
from icaldav.webdav.xml.dom import Ns, XmlReader
from icaldav.webdav.xml.namespaces import DAV
from icaldav.xml.calendar_data import MAX_COMP_FILTER_DEPTH
from icaldav.xml.namespaces import CALDAV, CalDavFilterTag

_C = Ns(CALDAV)
_RESERVED_CALDAV_NS = (DAV, CALDAV)
_TIME_RANGE = _C(CalDavFilterTag.TIME_RANGE)
_IS_NOT_DEFINED = _C(CalDavFilterTag.IS_NOT_DEFINED)
_TEXT_MATCH = _C(CalDavFilterTag.TEXT_MATCH)
_PARAM_FILTER = _C(CalDavFilterTag.PARAM_FILTER)
_PROP_FILTER = _C(CalDavFilterTag.PROP_FILTER)
_COMP_FILTER = _C(CalDavFilterTag.COMP_FILTER)

_ALLOWED_COMP = frozenset({_IS_NOT_DEFINED, _TIME_RANGE, _PROP_FILTER, _COMP_FILTER})
_ALLOWED_PROP = frozenset({_IS_NOT_DEFINED, _TIME_RANGE, _TEXT_MATCH, _PARAM_FILTER})
_ALLOWED_PARAM = frozenset({_IS_NOT_DEFINED, _TEXT_MATCH})


def _opt_time_range(reader: XmlReader) -> TimeRange | None:
    tr = reader.opt(_TIME_RANGE, "CALDAV:time-range")
    if tr is None:
        return None
    assert_empty_reserved_element(tr, "CALDAV:time-range", _RESERVED_CALDAV_NS)
    return TimeRange(start=tr.get(CalDavAttr.START), end=tr.get(CalDavAttr.END))


def _parse_text_match(elem: ET.Element) -> TextMatch:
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
    r = XmlReader(
        elem,
        "CALDAV:param-filter",
        allowed=_ALLOWED_PARAM,
        reserved=_RESERVED_CALDAV_NS,
    )
    name = r.attr(CalDavAttr.NAME)
    assert name is not None
    is_not_defined = r.opt_empty(_IS_NOT_DEFINED, "CALDAV:is-not-defined")
    tm = r.opt(_TEXT_MATCH, "CALDAV:text-match")
    text_match = _parse_text_match(tm) if tm is not None else None
    if is_not_defined and text_match is not None:
        raise ValueError(
            "CALDAV:param-filter cannot combine is-not-defined with text-match"
        )
    return ParamFilter(name=name, is_not_defined=is_not_defined, text_match=text_match)


def _parse_prop_filter(elem: ET.Element) -> PropFilter:
    r = XmlReader(
        elem, "CALDAV:prop-filter", allowed=_ALLOWED_PROP, reserved=_RESERVED_CALDAV_NS
    )
    name = r.attr(CalDavAttr.NAME)
    assert name is not None
    is_not_defined = r.opt_empty(_IS_NOT_DEFINED, "CALDAV:is-not-defined")
    time_range = _opt_time_range(r)
    tm = r.opt(_TEXT_MATCH, "CALDAV:text-match")
    text_match = _parse_text_match(tm) if tm is not None else None
    param_filters = [_parse_param_filter(c) for c in r.many(_PARAM_FILTER)]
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
    if depth > MAX_COMP_FILTER_DEPTH:
        raise ValueError(
            f"CALDAV:comp-filter nesting depth exceeds limit of {MAX_COMP_FILTER_DEPTH}"
        )
    r = XmlReader(
        elem, "CALDAV:comp-filter", allowed=_ALLOWED_COMP, reserved=_RESERVED_CALDAV_NS
    )
    name = r.attr(CalDavAttr.NAME)
    assert name is not None
    is_not_defined = r.opt_empty(_IS_NOT_DEFINED, "CALDAV:is-not-defined")
    time_range = _opt_time_range(r)
    prop_filters = [_parse_prop_filter(c) for c in r.many(_PROP_FILTER)]
    comp_filters = [
        _parse_comp_filter(c, depth=depth + 1) for c in r.many(_COMP_FILTER)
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
    r = XmlReader(
        filter_elem,
        "CALDAV:filter",
        allowed=(_COMP_FILTER,),
        reserved=_RESERVED_CALDAV_NS,
    )
    return _parse_comp_filter(r.one(_COMP_FILTER, "CALDAV:comp-filter"), depth=1)
