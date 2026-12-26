"""CalDAV and WebDAV REPORT XML request/response building and parsing.

RFC Reference:
    - RFC 4791 Section 7.8: CALDAV:calendar-query REPORT.
    - RFC 4791 Section 7.9: CALDAV:calendar-multiget REPORT.
    - RFC 4791 Section 7.10: CALDAV:free-busy-query REPORT.
    - RFC 3744 Section 9.4: DAV:principal-property-search REPORT.
    - RFC 6578 Section 3: DAV:sync-collection REPORT.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Sequence

from icaldav.engine.calendar_data import CalendarDataSpec
from icaldav.engine.filter import (
    Collation,
    CompFilter,
    ParamFilter,
    PropFilter,
    TextMatch,
    TimeRange,
)
from icaldav.engine.models import (
    CalendarMultigetQuery,
    CalendarQuery,
    FreeBusyQuery,
    ReportMultiStatus,
    ReportResource,
)
from icaldav.protocol import CalDavAttr, CalDavBool, ICalComponent, ICalProp
from icaldav.webdav.engine.models import PropertyExpandSpec, PropfindMode
from icaldav.webdav.protocol import DavAttr, DavError
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import (
    append_href,
    append_prop_elements,
    append_propstat,
    assert_element_only,
    assert_empty_element,
    format_etag,
    format_http_status,
    optional_single_child,
    parse_xml,
    serialize_xml,
)
from icaldav.webdav.xml.multistatus import parse_multistatus
from icaldav.webdav.xml.namespaces import (
    DAV,
    DAV_ERROR,
    DAV_EXPAND_PROPERTY,
    DAV_HREF,
    DAV_MULTISTATUS,
    DAV_PROP,
    DAV_RESPONSE,
    DAV_STATUS,
    DAV_SYNC_TOKEN,
    DavProp,
    DavTag,
    qname,
)
from icaldav.webdav.xml.principal_report import (
    build_principal_property_search_xml as build_principal_property_search_xml,
)
from icaldav.webdav.xml.principal_report import (
    parse_principal_property_search as parse_principal_property_search,
)
from icaldav.xml.calendar_data import (
    MAX_CALENDAR_DATA_NODES as MAX_CALENDAR_DATA_NODES,
)
from icaldav.xml.calendar_data import (
    MAX_COMP_FILTER_DEPTH as MAX_COMP_FILTER_DEPTH,
)
from icaldav.xml.calendar_data import (
    parse_report_props,
)
from icaldav.xml.namespaces import (
    CALDAV,
    CALDAV_CALENDAR_MULTIGET,
    CALDAV_CALENDAR_QUERY,
    CALDAV_FREE_BUSY_QUERY,
    CalDavFilterTag,
    CalDavProp,
)
from icaldav.xml.sync import (
    SyncCollectionPage as SyncCollectionPage,
)
from icaldav.xml.sync import (
    build_sync_collection_xml as build_sync_collection_xml,
)
from icaldav.xml.sync import (
    parse_report_resource,
)
from icaldav.xml.sync import (
    parse_sync_collection as parse_sync_collection,
)
from icaldav.xml.sync import (
    parse_sync_collection_page as parse_sync_collection_page,
)

MAX_EXPAND_PROPERTY_DEPTH = 8
"""Maximum allowed nesting depth for recursive `<D:property>` elements in expand-property."""

MAX_EXPAND_PROPERTY_NODES = 256
"""Maximum total `<D:property>` elements allowed in a single expand-property REPORT request."""

DEFAULT_MAX_MULTIGET_HREFS = 1000
"""Default maximum number of direct href elements (any namespace) allowed in a calendar-multiget REPORT."""

_PROPERTY_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*\Z")
_INVALID_XML_UID_CHAR_RE = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff\ufffe\uffff]")

_CALDAV_FILTER = qname(CALDAV, CalDavFilterTag.FILTER)
_CALDAV_TIME_RANGE = qname(CALDAV, CalDavFilterTag.TIME_RANGE)
_CALDAV_IS_NOT_DEFINED = qname(CALDAV, CalDavFilterTag.IS_NOT_DEFINED)
_CALDAV_TEXT_MATCH = qname(CALDAV, CalDavFilterTag.TEXT_MATCH)
_CALDAV_PARAM_FILTER = qname(CALDAV, CalDavFilterTag.PARAM_FILTER)
_CALDAV_PROP_FILTER = qname(CALDAV, CalDavFilterTag.PROP_FILTER)
_CALDAV_COMP_FILTER = qname(CALDAV, CalDavFilterTag.COMP_FILTER)
_CALDAV_TIMEZONE = qname(CALDAV, CalDavFilterTag.TIMEZONE)
_CALDAV_CALENDAR_DATA = qname(CALDAV, CalDavProp.CALENDAR_DATA)

_DAV_ALLPROP = qname(DAV, DavTag.ALLPROP)
_DAV_INCLUDE = qname(DAV, DavTag.INCLUDE)
_DAV_PROPNAME = qname(DAV, DavTag.PROPNAME)
_DAV_PROPERTY = qname(DAV, DavTag.PROPERTY)
_DAV_GETETAG = qname(DAV, DavProp.GETETAG)

_DAV_GETETAG_TAG = PropertyTag(DAV, DavProp.GETETAG)
_DEFAULT_REPORT_PROPS: tuple[PropertyTag, ...] = (
    _DAV_GETETAG_TAG,
    PropertyTag(CALDAV, CalDavProp.CALENDAR_DATA),
)


def _parse_report_prop_selector(
    root: ET.Element,
) -> tuple[PropfindMode, list[PropertyTag], CalendarDataSpec | None]:
    """Parse optional `(DAV:allprop | DAV:propname | DAV:prop)` on query/multiget reports."""
    allprop_elem = optional_single_child(root, _DAV_ALLPROP, "DAV:allprop")
    propname_elem = optional_single_child(root, _DAV_PROPNAME, "DAV:propname")
    prop_elem = optional_single_child(root, DAV_PROP, "DAV:prop")
    if optional_single_child(root, _DAV_INCLUDE, "DAV:include") is not None:
        raise ValueError("DAV:include is not permitted in this REPORT element")
    present = sum(e is not None for e in (allprop_elem, propname_elem, prop_elem))
    if present > 1:
        raise ValueError(
            "REPORT allows at most one of DAV:allprop, DAV:propname, or DAV:prop"
        )
    if allprop_elem is not None:
        assert_empty_element(allprop_elem, "DAV:allprop")
        return PropfindMode.ALLPROP, [], None
    if propname_elem is not None:
        assert_empty_element(propname_elem, "DAV:propname")
        return PropfindMode.PROPNAME, [], None
    if prop_elem is not None:
        props, cal_data_spec = parse_report_props(prop_elem)
        return PropfindMode.PROP, props, cal_data_spec
    return PropfindMode.PROP, [], None


def _parse_text_match(elem: ET.Element) -> TextMatch:
    """Parse a <C:text-match> element into a TextMatch dataclass (RFC 4791 §9.7.5)."""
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
    """Parse a <C:param-filter> element into a ParamFilter dataclass (RFC 4791 §9.7.3)."""
    name = (elem.get(CalDavAttr.NAME) or "").strip()
    if not name:
        raise ValueError("CALDAV:param-filter missing required 'name' attribute")

    is_not_defined = (
        optional_single_child(elem, _CALDAV_IS_NOT_DEFINED, "CALDAV:is-not-defined")
        is not None
    )
    tm_elem = optional_single_child(elem, _CALDAV_TEXT_MATCH, "CALDAV:text-match")
    text_match = _parse_text_match(tm_elem) if tm_elem is not None else None

    if is_not_defined and text_match is not None:
        raise ValueError(
            "CALDAV:param-filter cannot combine is-not-defined with text-match"
        )
    return ParamFilter(name=name, is_not_defined=is_not_defined, text_match=text_match)


def _parse_prop_filter(elem: ET.Element) -> PropFilter:
    """Parse a <C:prop-filter> element into a PropFilter dataclass (RFC 4791 §9.7.2)."""
    name = (elem.get(CalDavAttr.NAME) or "").strip()
    if not name:
        raise ValueError("CALDAV:prop-filter missing required 'name' attribute")

    is_not_defined = (
        optional_single_child(elem, _CALDAV_IS_NOT_DEFINED, "CALDAV:is-not-defined")
        is not None
    )
    tr_elem = optional_single_child(elem, _CALDAV_TIME_RANGE, "CALDAV:time-range")
    time_range = (
        TimeRange(start=tr_elem.get(CalDavAttr.START), end=tr_elem.get(CalDavAttr.END))
        if tr_elem is not None
        else None
    )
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


def _parse_comp_filter(elem: ET.Element, *, _depth: int = 1) -> CompFilter:
    """Parse a <C:comp-filter> element recursively into a CompFilter dataclass."""
    if _depth > MAX_COMP_FILTER_DEPTH:
        raise ValueError(
            f"CALDAV:comp-filter nesting depth exceeds limit of {MAX_COMP_FILTER_DEPTH}"
        )
    name = (elem.get(CalDavAttr.NAME) or "").strip()
    if not name:
        raise ValueError("CALDAV:comp-filter missing required 'name' attribute")

    is_not_defined = (
        optional_single_child(elem, _CALDAV_IS_NOT_DEFINED, "CALDAV:is-not-defined")
        is not None
    )
    tr_elem = optional_single_child(elem, _CALDAV_TIME_RANGE, "CALDAV:time-range")
    time_range = (
        TimeRange(start=tr_elem.get(CalDavAttr.START), end=tr_elem.get(CalDavAttr.END))
        if tr_elem is not None
        else None
    )
    prop_filters = [
        _parse_prop_filter(child) for child in elem if child.tag == _CALDAV_PROP_FILTER
    ]
    comp_filters = [
        _parse_comp_filter(child, _depth=_depth + 1)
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


def parse_calendar_query(xml_bytes: bytes) -> CalendarQuery:
    """Parse a <C:calendar-query> REPORT request XML body into a CalendarQuery IR object."""
    root = parse_xml(xml_bytes, expected_root=CALDAV_CALENDAR_QUERY)
    prop_mode, props, cal_data_spec = _parse_report_prop_selector(root)

    comp_filter: CompFilter | None = None
    filter_elem = optional_single_child(root, _CALDAV_FILTER, "CALDAV:filter")
    if filter_elem is not None:
        comp_filter_elem = optional_single_child(
            filter_elem, _CALDAV_COMP_FILTER, "CALDAV:comp-filter"
        )
        if comp_filter_elem is not None:
            comp_filter = _parse_comp_filter(comp_filter_elem)

    tz_elem = optional_single_child(root, _CALDAV_TIMEZONE, "CALDAV:timezone")
    timezone: str | None = None
    if tz_elem is not None:
        if len(tz_elem) != 0:
            raise ValueError("CALDAV:timezone must contain only PCDATA")
        timezone = tz_elem.text or ""

    if comp_filter is None:
        raise ValueError(
            "calendar-query REPORT missing required <C:filter>/<C:comp-filter>"
        )

    return CalendarQuery(
        props=props,
        prop_mode=prop_mode,
        comp_filter=comp_filter,
        timezone=timezone,
        calendar_data_spec=cal_data_spec,
    )


def _parse_calendar_multiget_elements(
    xml_bytes: bytes,
    *,
    max_hrefs: int | None,
) -> tuple[PropfindMode, list[PropertyTag], CalendarDataSpec | None, list[str], int]:
    """Parse a `<C:calendar-multiget>` body returning `(mode, props, spec, non_empty_hrefs, raw_href_count)`."""
    if max_hrefs is not None and (
        not isinstance(max_hrefs, int) or isinstance(max_hrefs, bool) or max_hrefs <= 0
    ):
        raise ValueError(
            f"max_hrefs must be a positive integer or None, got {max_hrefs!r}"
        )
    direct_child_limits = (
        {DavTag.HREF.value: max_hrefs} if max_hrefs is not None else None
    )
    root = parse_xml(
        xml_bytes,
        expected_root=CALDAV_CALENDAR_MULTIGET,
        direct_child_limits=direct_child_limits,
    )
    prop_mode, props, cal_data_spec = _parse_report_prop_selector(root)

    hrefs: list[str] = []
    href_count = 0
    for child in root:
        if child.tag == DAV_HREF:
            href_count += 1
            if child.text:
                stripped = child.text.strip()
                if stripped:
                    hrefs.append(stripped)

    return prop_mode, props, cal_data_spec, hrefs, href_count


def parse_calendar_multiget(
    xml_bytes: bytes,
    *,
    max_hrefs: int | None = DEFAULT_MAX_MULTIGET_HREFS,
) -> CalendarMultigetQuery:
    """Parse a <C:calendar-multiget> REPORT request XML body into a CalendarMultigetQuery IR object.

    Raises:
        ValueError: If `max_hrefs` is not a positive integer or None, if the XML is
            malformed/unsafe, if direct `href` child elements exceed `max_hrefs`, or
            if no non-empty `<DAV:href>` element is provided (RFC 4791 §9.10).
    """
    prop_mode, props, cal_data_spec, hrefs, href_count = (
        _parse_calendar_multiget_elements(xml_bytes, max_hrefs=max_hrefs)
    )
    if not hrefs or href_count != len(hrefs):
        raise ValueError(
            "CALDAV:calendar-multiget requires at least one non-empty DAV:href"
        )
    return CalendarMultigetQuery(
        props=props,
        prop_mode=prop_mode,
        hrefs=hrefs,
        calendar_data_spec=cal_data_spec,
    )


def parse_leaf_calendar_multiget(
    xml_bytes: bytes,
    *,
    max_hrefs: int | None = DEFAULT_MAX_MULTIGET_HREFS,
) -> CalendarMultigetQuery:
    """Parse a `<C:calendar-multiget>` body targeting a non-collection resource (RFC 4791 §7.9).

    Raises:
        ValueError: If the XML is malformed/unsafe, exceeds `max_hrefs`, or does not
            contain exactly one non-empty `<DAV:href>` element.
    """
    prop_mode, props, cal_data_spec, hrefs, href_count = (
        _parse_calendar_multiget_elements(xml_bytes, max_hrefs=max_hrefs)
    )
    if href_count != 1 or len(hrefs) != 1 or not hrefs[0]:
        raise ValueError(
            "calendar-multiget on a non-collection resource requires exactly one DAV:href"
        )
    return CalendarMultigetQuery(
        props=props,
        prop_mode=prop_mode,
        hrefs=hrefs,
        calendar_data_spec=cal_data_spec,
    )


def parse_free_busy_query(xml_bytes: bytes) -> FreeBusyQuery:
    """Parse a <C:free-busy-query> REPORT request XML body into a FreeBusyQuery IR object (RFC 4791 §7.10)."""
    root = parse_xml(xml_bytes, expected_root=CALDAV_FREE_BUSY_QUERY)
    children = list(root)
    if len(children) != 1 or children[0].tag != _CALDAV_TIME_RANGE:
        raise ValueError(
            "CALDAV:free-busy-query MUST contain exactly one CALDAV:time-range element"
        )
    tr_elem = children[0]
    return FreeBusyQuery(
        time_range=TimeRange(
            start=tr_elem.get(CalDavAttr.START), end=tr_elem.get(CalDavAttr.END)
        )
    )


def build_free_busy_query_xml(time_start: str, time_end: str) -> bytes:
    """Build a <C:free-busy-query> REPORT request XML body (RFC 4791 §7.10)."""
    root = ET.Element(CALDAV_FREE_BUSY_QUERY)
    ET.SubElement(
        root,
        _CALDAV_TIME_RANGE,
        attrib={CalDavAttr.START: time_start, CalDavAttr.END: time_end},
    )
    return serialize_xml(root)


def build_calendar_query_xml(
    component: str = ICalComponent.VEVENT,
    time_start: str | None = None,
    time_end: str | None = None,
    props: Sequence[PropertyTag] | None = None,
    uid: str | None = None,
) -> bytes:
    """Build a <C:calendar-query> REPORT request XML body.

    When `uid` is provided, emits an RFC 4791 §7.8.6 `i;octet` `prop-filter` on
    `UID`. Note that `text-match` performs substring matching per RFC 4791 §9.7.5,
    so callers requiring exact equality must verify the returned UIDs locally.
    """
    root = ET.Element(CALDAV_CALENDAR_QUERY)
    append_prop_elements(root, _DEFAULT_REPORT_PROPS if props is None else props)

    filter_elem = ET.SubElement(root, _CALDAV_FILTER)
    vcal_filter = ET.SubElement(
        filter_elem,
        _CALDAV_COMP_FILTER,
        attrib={CalDavAttr.NAME: ICalComponent.VCALENDAR},
    )
    comp_elem = ET.SubElement(
        vcal_filter, _CALDAV_COMP_FILTER, attrib={CalDavAttr.NAME: component}
    )

    if uid is not None:
        if not uid or uid != uid.strip():
            raise ValueError(
                "uid must be non-empty without leading or trailing whitespace"
            )
        if _INVALID_XML_UID_CHAR_RE.search(uid):
            raise ValueError(f"uid contains disallowed characters: {uid!r}")
        prop_filter = ET.SubElement(
            comp_elem, _CALDAV_PROP_FILTER, attrib={CalDavAttr.NAME: ICalProp.UID}
        )
        tm = ET.SubElement(
            prop_filter,
            _CALDAV_TEXT_MATCH,
            attrib={CalDavAttr.COLLATION: Collation.OCTET},
        )
        tm.text = uid

    if time_start or time_end:
        tr_attrib: dict[str, str] = {}
        if time_start:
            tr_attrib[CalDavAttr.START] = time_start
        if time_end:
            tr_attrib[CalDavAttr.END] = time_end
        ET.SubElement(comp_elem, _CALDAV_TIME_RANGE, attrib=tr_attrib)

    return serialize_xml(root)


def build_calendar_multiget_xml(
    hrefs: Sequence[str],
    props: Sequence[PropertyTag] | None = None,
) -> bytes:
    """Build a <C:calendar-multiget> REPORT request XML body."""
    root = ET.Element(CALDAV_CALENDAR_MULTIGET)
    append_prop_elements(root, _DEFAULT_REPORT_PROPS if props is None else props)
    for href in hrefs:
        ET.SubElement(root, DAV_HREF).text = href
    return serialize_xml(root)


def _parse_expand_property_tag(elem: ET.Element) -> PropertyTag:
    """Validate `name` and optional `namespace` attributes on a `<DAV:property>` element."""
    name = elem.get(DavAttr.NAME)
    if name is None or not _PROPERTY_NAME_RE.fullmatch(name):
        raise ValueError(
            f"DAV:property requires a valid 'name' attribute, got {name!r}"
        )
    if DavAttr.NAMESPACE not in elem.attrib:
        return PropertyTag(DAV, name)
    namespace = elem.attrib[DavAttr.NAMESPACE]
    if not namespace or any(
        ord(c) < 0x21 or ord(c) >= 0x7F or c in "{}" for c in namespace
    ):
        raise ValueError(
            f"DAV:property 'namespace' attribute must be a non-empty URI, got {namespace!r}"
        )
    return PropertyTag(namespace, name)


def _merge_expand_specs(
    specs: Sequence[PropertyExpandSpec],
) -> tuple[PropertyExpandSpec, ...]:
    """Merge duplicate `<DAV:property>` entries with the same tag, preserving order."""
    merged: dict[PropertyTag, list[PropertyExpandSpec]] = {}
    for spec in specs:
        merged.setdefault(spec.tag, []).extend(spec.children)
    return tuple(
        PropertyExpandSpec(tag=tag, children=_merge_expand_specs(children))
        for tag, children in merged.items()
    )


def _parse_expand_property_children(
    parent: ET.Element,
    *,
    depth: int,
    node_count: list[int],
) -> tuple[PropertyExpandSpec, ...]:
    """Recursively parse `<DAV:property>` children enforcing depth and total node caps."""
    specs: list[PropertyExpandSpec] = []
    for child in parent:
        if child.tag != _DAV_PROPERTY:
            raise ValueError(
                f"Expected DAV:property child inside {parent.tag!r}, got {child.tag!r}"
            )
        if depth > MAX_EXPAND_PROPERTY_DEPTH:
            raise ValueError(
                f"DAV:property nesting depth exceeds limit of {MAX_EXPAND_PROPERTY_DEPTH}"
            )
        node_count[0] += 1
        if node_count[0] > MAX_EXPAND_PROPERTY_NODES:
            raise ValueError(
                f"DAV:expand-property element count exceeds limit of {MAX_EXPAND_PROPERTY_NODES}"
            )
        assert_element_only(child, "DAV:property")
        tag = _parse_expand_property_tag(child)
        nested = _parse_expand_property_children(
            child, depth=depth + 1, node_count=node_count
        )
        specs.append(PropertyExpandSpec(tag=tag, children=nested))
    return _merge_expand_specs(specs)


def parse_expand_property(xml_bytes: bytes) -> tuple[PropertyExpandSpec, ...]:
    """Parse an RFC 3253 §3.8 `<DAV:expand-property>` REPORT request body.

    Raises:
        ValueError: If the payload is empty, invalid XML, uses the wrong root element
            or namespace, contains invalid `<DAV:property>` attributes/children, or
            exceeds depth/node bounds.
    """
    root = parse_xml(xml_bytes, expected_root=DAV_EXPAND_PROPERTY)
    assert_element_only(root, "DAV:expand-property")
    return _parse_expand_property_children(root, depth=1, node_count=[0])


def build_report_response(
    multistatus: ReportMultiStatus, *, base_path: str = ""
) -> bytes:
    """Build a 207 Multi-Status XML response body for a REPORT result."""
    root = ET.Element(DAV_MULTISTATUS)
    for resource in multistatus.responses:
        resp = ET.SubElement(root, DAV_RESPONSE)
        append_href(resp, resource.href, base_path=base_path)

        prop_elems: list[ET.Element] = []
        if multistatus.include_etag:
            etag_elem = ET.Element(_DAV_GETETAG)
            etag_elem.text = format_etag(resource.etag)
            prop_elems.append(etag_elem)
        if resource.ics_data is not None:
            cal_data = ET.Element(_CALDAV_CALENDAR_DATA)
            cal_data.text = resource.ics_data
            prop_elems.append(cal_data)
        append_propstat(resp, prop_elems, 200)

    for href in (*multistatus.missing_hrefs, *multistatus.deleted_hrefs):
        resp = ET.SubElement(root, DAV_RESPONSE)
        append_href(resp, href, base_path=base_path)
        ET.SubElement(resp, DAV_STATUS).text = format_http_status(404)

    if multistatus.has_more and multistatus.collection_href:
        trunc_resp = ET.SubElement(root, DAV_RESPONSE)
        append_href(trunc_resp, multistatus.collection_href, base_path=base_path)
        ET.SubElement(trunc_resp, DAV_STATUS).text = format_http_status(507)
        trunc_err = ET.SubElement(trunc_resp, DAV_ERROR)
        ET.SubElement(trunc_err, qname(DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS))

    if multistatus.sync_token is not None:
        ET.SubElement(root, DAV_SYNC_TOKEN).text = multistatus.sync_token

    return serialize_xml(root)


def parse_report_response(xml_bytes: bytes) -> list[ReportResource]:
    """Parse a 207 Multi-Status XML response from a REPORT request."""
    multistatus = parse_multistatus(xml_bytes)
    return [
        resource
        for resp in multistatus.responses
        if (resource := parse_report_resource(resp)) is not None
    ]
