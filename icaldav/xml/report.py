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
from dataclasses import dataclass
from typing import NamedTuple

from yarl import URL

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
    PrincipalSearchQuery,
    PropertyExpandSpec,
    ReportMultiStatus,
    ReportResource,
    SearchCriteria,
    SyncCollectionQuery,
)
from icaldav.store.types import PropertyTag
from icaldav.xml.codec import (
    append_propstat,
    assert_element_only,
    format_etag,
    format_http_status,
    optional_single_child,
    parse_clark_tag,
    parse_http_status,
    parse_xml,
    parse_xml_tolerant,
    require_single_child,
    serialize_xml,
    unquote_etag,
)
from icaldav.xml.namespaces import (
    CALDAV,
    DAV,
    DAV_ERROR,
    DAV_HREF,
    DAV_MULTISTATUS,
    DAV_PROP,
    DAV_RESPONSE,
    DAV_STATUS,
    CalDavFilterTag,
    CalDavProp,
    CalDavReport,
    DavProp,
    DavReport,
    DavTag,
    qname,
    strip_ns,
)

MAX_COMP_FILTER_DEPTH = 8
"""Maximum allowed nesting depth for recursive `<C:comp-filter>` elements."""

MAX_EXPAND_PROPERTY_DEPTH = 8
"""Maximum allowed nesting depth for recursive `<D:property>` elements in expand-property."""

MAX_EXPAND_PROPERTY_NODES = 256
"""Maximum total `<D:property>` elements allowed in a single expand-property REPORT request."""

DEFAULT_MAX_MULTIGET_HREFS = 1000
"""Default maximum number of direct href elements (any namespace) allowed in a calendar-multiget REPORT."""

_PROPERTY_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*\Z")

_CALDAV_FILTER = qname(CALDAV, CalDavFilterTag.FILTER)
_CALDAV_TIME_RANGE = qname(CALDAV, CalDavFilterTag.TIME_RANGE)
_CALDAV_FREE_BUSY_QUERY = qname(CALDAV, CalDavReport.FREE_BUSY_QUERY)
_CALDAV_IS_NOT_DEFINED = qname(CALDAV, CalDavFilterTag.IS_NOT_DEFINED)
_CALDAV_TEXT_MATCH = qname(CALDAV, CalDavFilterTag.TEXT_MATCH)
_CALDAV_PARAM_FILTER = qname(CALDAV, CalDavFilterTag.PARAM_FILTER)
_CALDAV_PROP_FILTER = qname(CALDAV, CalDavFilterTag.PROP_FILTER)
_CALDAV_COMP_FILTER = qname(CALDAV, CalDavFilterTag.COMP_FILTER)

_DAV_EXPAND_PROPERTY = qname(DAV, DavReport.EXPAND_PROPERTY)
_DAV_PROPERTY = qname(DAV, "property")
_DAV_PROPERTY_SEARCH = qname(DAV, DavTag.PROPERTY_SEARCH)
_DAV_MATCH = qname(DAV, DavTag.MATCH)
_DAV_SYNC_TOKEN = qname(DAV, DavProp.SYNC_TOKEN)
_DAV_SYNC_LEVEL = qname(DAV, DavTag.SYNC_LEVEL)
_DAV_LIMIT = qname(DAV, DavTag.LIMIT)
_DAV_NRESULTS = qname(DAV, DavTag.NRESULTS)


@dataclass(frozen=True)
class SyncCollectionPage:
    """Parsed page of an RFC 6578 sync-collection 207 Multi-Status response.

    Attributes:
        resources: Changed resources returned with a 200 propstat status.
        sync_token: Server-returned DAV:sync-token URI, or None if absent/empty.
        has_more: True when the response includes a 507 Insufficient Storage
            truncation entry for the collection request-URI (RFC 6578 §3.6).
    """

    resources: list[ReportResource]
    sync_token: str | None
    has_more: bool


def _parse_text_match(elem: ET.Element) -> TextMatch:
    """Parse a <C:text-match> element into a TextMatch dataclass (RFC 4791 §9.7.5)."""
    collation = elem.get("collation", Collation.ASCII_CASEMAP)
    negate_raw = elem.get("negate-condition", "no")
    if negate_raw not in ("yes", "no"):
        raise ValueError(
            f"CALDAV:text-match negate-condition must be 'yes' or 'no', got {negate_raw!r}"
        )
    return TextMatch(
        text=elem.text or "",
        collation=collation,
        negate_condition=(negate_raw == "yes"),
    )


def _parse_param_filter(elem: ET.Element) -> ParamFilter:
    """Parse a <C:param-filter> element into a ParamFilter dataclass (RFC 4791 §9.7.3)."""
    name = (elem.get("name") or "").strip()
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
    name = (elem.get("name") or "").strip()
    if not name:
        raise ValueError("CALDAV:prop-filter missing required 'name' attribute")

    is_not_defined = (
        optional_single_child(elem, _CALDAV_IS_NOT_DEFINED, "CALDAV:is-not-defined")
        is not None
    )
    tr_elem = optional_single_child(elem, _CALDAV_TIME_RANGE, "CALDAV:time-range")
    tm_elem = optional_single_child(elem, _CALDAV_TEXT_MATCH, "CALDAV:text-match")
    time_range = (
        TimeRange(start=tr_elem.get("start"), end=tr_elem.get("end"))
        if tr_elem is not None
        else None
    )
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
    """Recursively parse a <C:comp-filter> element into a CompFilter dataclass."""
    if _depth > MAX_COMP_FILTER_DEPTH:
        raise ValueError(
            f"CALDAV:comp-filter nesting depth exceeds limit of {MAX_COMP_FILTER_DEPTH}"
        )
    name = (elem.get("name") or "").strip()
    if not name:
        raise ValueError("CALDAV:comp-filter missing required 'name' attribute")

    is_not_defined = (
        optional_single_child(elem, _CALDAV_IS_NOT_DEFINED, "CALDAV:is-not-defined")
        is not None
    )
    tr_elem = optional_single_child(elem, _CALDAV_TIME_RANGE, "CALDAV:time-range")
    time_range = (
        TimeRange(start=tr_elem.get("start"), end=tr_elem.get("end"))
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


def _parse_props(prop_elem: ET.Element) -> list[PropertyTag]:
    """Extract PropertyTag list from a <D:prop> element."""
    props: list[PropertyTag] = []
    for child in prop_elem:
        default_ns = CALDAV if strip_ns(child.tag) == CalDavProp.CALENDAR_DATA else DAV
        props.append(parse_clark_tag(child.tag, default_ns=default_ns))
    return props


def _append_report_props(root: ET.Element, props: Sequence[str] | None) -> None:
    """Append a `<DAV:prop>` element to a CalDAV REPORT request root."""
    prop_names = (
        [DavProp.GETETAG, CalDavProp.CALENDAR_DATA] if props is None else list(props)
    )
    prop_elem = ET.SubElement(root, DAV_PROP)
    for prop_name in prop_names:
        ns = CALDAV if prop_name == CalDavProp.CALENDAR_DATA else DAV
        ET.SubElement(prop_elem, qname(ns, prop_name))


def parse_calendar_query(xml_bytes: bytes) -> CalendarQuery:
    """Parse a <C:calendar-query> REPORT request XML body into a CalendarQuery IR object."""
    root = parse_xml(xml_bytes)

    props: list[PropertyTag] = []
    comp_filter: CompFilter | None = None

    for child in root:
        tag = strip_ns(child.tag)
        if tag == DavTag.PROP:
            props = _parse_props(child)
        elif tag == CalDavFilterTag.FILTER:
            comp_filter_elem = optional_single_child(
                child, _CALDAV_COMP_FILTER, "CALDAV:comp-filter"
            )
            if comp_filter_elem is not None:
                comp_filter = _parse_comp_filter(comp_filter_elem)

    if comp_filter is None:
        raise ValueError(
            "calendar-query REPORT missing required <C:filter>/<C:comp-filter>"
        )

    return CalendarQuery(props=props, comp_filter=comp_filter)


def parse_calendar_multiget(
    xml_bytes: bytes,
    *,
    max_hrefs: int | None = DEFAULT_MAX_MULTIGET_HREFS,
) -> CalendarMultigetQuery:
    """Parse a <C:calendar-multiget> REPORT request XML body into a CalendarMultigetQuery IR object.

    Raises:
        ValueError: If `max_hrefs` is not a positive integer or None, if the XML is
            malformed/unsafe, or if direct `href` child elements exceed `max_hrefs`.
    """
    if max_hrefs is not None and (
        not isinstance(max_hrefs, int) or isinstance(max_hrefs, bool) or max_hrefs <= 0
    ):
        raise ValueError(
            f"max_hrefs must be a positive integer or None, got {max_hrefs!r}"
        )
    direct_child_limits = (
        {DavTag.HREF.value: max_hrefs} if max_hrefs is not None else None
    )
    root = parse_xml(xml_bytes, direct_child_limits=direct_child_limits)

    props: list[PropertyTag] = []
    hrefs: list[str] = []

    for child in root:
        tag = strip_ns(child.tag)
        if tag == DavTag.PROP:
            props = _parse_props(child)
        elif tag == DavTag.HREF and child.text:
            hrefs.append(child.text.strip())

    return CalendarMultigetQuery(props=props, hrefs=hrefs)


def parse_free_busy_query(xml_bytes: bytes) -> FreeBusyQuery:
    """Parse a <C:free-busy-query> REPORT request XML body into a FreeBusyQuery IR object (RFC 4791 §7.10)."""
    root = parse_xml(xml_bytes, expected_root=_CALDAV_FREE_BUSY_QUERY)
    children = list(root)
    if len(children) != 1 or children[0].tag != _CALDAV_TIME_RANGE:
        raise ValueError(
            "CALDAV:free-busy-query MUST contain exactly one CALDAV:time-range element"
        )
    tr_elem = children[0]
    return FreeBusyQuery(
        time_range=TimeRange(start=tr_elem.get("start"), end=tr_elem.get("end"))
    )


def build_free_busy_query_xml(time_start: str, time_end: str) -> bytes:
    """Build a <C:free-busy-query> REPORT request XML body (RFC 4791 §7.10)."""
    root = ET.Element(_CALDAV_FREE_BUSY_QUERY)
    ET.SubElement(
        root, _CALDAV_TIME_RANGE, attrib={"start": time_start, "end": time_end}
    )
    return serialize_xml(root)


def build_calendar_query_xml(
    component: str = "VEVENT",
    time_start: str | None = None,
    time_end: str | None = None,
    props: list[str] | None = None,
) -> bytes:
    """Build a <C:calendar-query> REPORT request XML body."""
    root = ET.Element(qname(CALDAV, CalDavReport.CALENDAR_QUERY))
    _append_report_props(root, props)

    filter_elem = ET.SubElement(root, _CALDAV_FILTER)
    vcal_filter = ET.SubElement(
        filter_elem, _CALDAV_COMP_FILTER, attrib={"name": "VCALENDAR"}
    )
    comp_elem = ET.SubElement(
        vcal_filter, _CALDAV_COMP_FILTER, attrib={"name": component}
    )

    if time_start or time_end:
        tr_attrib: dict[str, str] = {}
        if time_start:
            tr_attrib["start"] = time_start
        if time_end:
            tr_attrib["end"] = time_end
        ET.SubElement(comp_elem, _CALDAV_TIME_RANGE, attrib=tr_attrib)

    return serialize_xml(root)


def build_calendar_multiget_xml(
    hrefs: list[str],
    props: list[str] | None = None,
) -> bytes:
    """Build a <C:calendar-multiget> REPORT request XML body."""
    root = ET.Element(qname(CALDAV, CalDavReport.CALENDAR_MULTIGET))
    _append_report_props(root, props)
    for href in hrefs:
        ET.SubElement(root, DAV_HREF).text = href
    return serialize_xml(root)


def build_principal_property_search_xml(
    match: str,
    prop_tag: str = DavProp.DISPLAYNAME,
) -> bytes:
    """Build a <DAV:principal-property-search> REPORT request XML body (RFC 3744 §9.4)."""
    root = ET.Element(qname(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH))
    ps_elem = ET.SubElement(root, _DAV_PROPERTY_SEARCH)
    prop_elem = ET.SubElement(ps_elem, DAV_PROP)
    ET.SubElement(prop_elem, qname(DAV, prop_tag))
    ET.SubElement(ps_elem, _DAV_MATCH).text = match
    return serialize_xml(root)


def build_sync_collection_xml(
    sync_token: str = "",
    limit: int | None = None,
    sync_level: str = "1",
) -> bytes:
    """Build a <DAV:sync-collection> REPORT request XML body (RFC 6578 §3)."""
    root = ET.Element(qname(DAV, DavReport.SYNC_COLLECTION))
    ET.SubElement(root, _DAV_SYNC_TOKEN).text = sync_token
    ET.SubElement(root, _DAV_SYNC_LEVEL).text = sync_level
    if limit is not None:
        limit_elem = ET.SubElement(root, _DAV_LIMIT)
        ET.SubElement(limit_elem, _DAV_NRESULTS).text = str(limit)
    prop_elem = ET.SubElement(root, DAV_PROP)
    ET.SubElement(prop_elem, qname(DAV, DavProp.GETETAG))
    return serialize_xml(root)


def _parse_search_criterion(criterion_elem: ET.Element) -> SearchCriteria | None:
    prop_tag = ""
    match_str = ""
    for child in criterion_elem:
        tag = strip_ns(child.tag)
        if tag == DavTag.PROP:
            for p in child:
                prop_tag = strip_ns(p.tag)
        elif tag == DavTag.MATCH and child.text:
            match_str = child.text.strip()
    if prop_tag and match_str:
        return SearchCriteria(prop_tag=prop_tag, match=match_str)
    return None


def _parse_expand_property_tag(elem: ET.Element) -> PropertyTag:
    """Validate `name` and optional `namespace` attributes on a `<DAV:property>` element."""
    name = elem.get("name")
    if name is None or not _PROPERTY_NAME_RE.fullmatch(name):
        raise ValueError(
            f"DAV:property requires a valid 'name' attribute, got {name!r}"
        )
    if "namespace" not in elem.attrib:
        return PropertyTag(DAV, name)
    namespace = elem.attrib["namespace"]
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
    root = parse_xml(xml_bytes, expected_root=_DAV_EXPAND_PROPERTY)
    assert_element_only(root, "DAV:expand-property")
    return _parse_expand_property_children(root, depth=1, node_count=[0])


def parse_principal_property_search(xml_bytes: bytes) -> PrincipalSearchQuery:
    """Parse a <DAV:principal-property-search> REPORT request XML body."""
    root = parse_xml(xml_bytes, allow_empty=True)
    if root is None:
        return PrincipalSearchQuery(criteria=[], props=[])

    criteria: list[SearchCriteria] = []
    props: list[PropertyTag] = []
    for child in root:
        tag = strip_ns(child.tag)
        if tag == DavTag.PROP:
            props = _parse_props(child)
        elif tag == DavTag.PROPERTY_SEARCH:
            crit = _parse_search_criterion(child)
            if crit is not None:
                criteria.append(crit)

    return PrincipalSearchQuery(criteria=criteria, props=props)


def _parse_sync_limit(limit_elem: ET.Element) -> int:
    """Parse <DAV:limit><DAV:nresults> into a positive ASCII integer (RFC 5323 §5.17)."""
    nresults_elem = require_single_child(
        limit_elem, _DAV_NRESULTS, "DAV:nresults", parent_label="DAV:limit"
    )
    raw = (nresults_elem.text or "").strip()
    if not raw or not raw.isascii() or not raw.isdigit():
        raise ValueError(f"Invalid DAV:nresults value: {raw!r}")
    value = int(raw)
    if value <= 0:
        raise ValueError(f"DAV:nresults must be positive, got {value}")
    return value


def parse_sync_collection(xml_bytes: bytes) -> SyncCollectionQuery:
    """Parse a <DAV:sync-collection> REPORT request XML body into a SyncCollectionQuery IR object."""
    root = parse_xml(xml_bytes)
    token_elem = require_single_child(
        root, _DAV_SYNC_TOKEN, "DAV:sync-token", parent_label="DAV:sync-collection"
    )
    level_elem = require_single_child(
        root, _DAV_SYNC_LEVEL, "DAV:sync-level", parent_label="DAV:sync-collection"
    )
    require_single_child(root, DAV_PROP, "DAV:prop", parent_label="DAV:sync-collection")
    limit_elem = optional_single_child(root, _DAV_LIMIT, "DAV:limit")
    limit = _parse_sync_limit(limit_elem) if limit_elem is not None else None

    return SyncCollectionQuery(
        sync_token=(token_elem.text or "").strip(),
        sync_level=(level_elem.text or "").strip(),
        limit=limit,
    )


def build_report_response(multistatus: ReportMultiStatus) -> bytes:
    """Build a 207 Multi-Status XML response body for a REPORT result."""
    root = ET.Element(DAV_MULTISTATUS)

    for resource in multistatus.responses:
        resp = ET.SubElement(root, DAV_RESPONSE)
        ET.SubElement(resp, DAV_HREF).text = resource.href

        prop_elems: list[ET.Element] = []
        if multistatus.include_etag:
            etag_elem = ET.Element(qname(DAV, DavProp.GETETAG))
            etag_elem.text = format_etag(resource.etag)
            prop_elems.append(etag_elem)
        if resource.ics_data is not None:
            cal_data = ET.Element(qname(CALDAV, CalDavProp.CALENDAR_DATA))
            cal_data.text = resource.ics_data
            prop_elems.append(cal_data)
        append_propstat(resp, prop_elems, 200)

    for href in (*multistatus.missing_hrefs, *multistatus.deleted_hrefs):
        resp = ET.SubElement(root, DAV_RESPONSE)
        ET.SubElement(resp, DAV_HREF).text = href
        ET.SubElement(resp, DAV_STATUS).text = format_http_status(404)

    if multistatus.has_more and multistatus.collection_href:
        trunc_resp = ET.SubElement(root, DAV_RESPONSE)
        ET.SubElement(trunc_resp, DAV_HREF).text = multistatus.collection_href
        ET.SubElement(trunc_resp, DAV_STATUS).text = format_http_status(507)
        trunc_err = ET.SubElement(trunc_resp, DAV_ERROR)
        ET.SubElement(trunc_err, qname(DAV, "number-of-matches-within-limits"))

    if multistatus.sync_token is not None:
        ET.SubElement(root, _DAV_SYNC_TOKEN).text = multistatus.sync_token

    return serialize_xml(root)


def _extract_ok_propstat(propstat_elem: ET.Element) -> tuple[bool, ET.Element | None]:
    """Return `(is_ok, prop_elem)` for a `<DAV:propstat>` element."""
    ps_ok = False
    ps_prop: ET.Element | None = None
    for ps_child in propstat_elem:
        ps_tag = strip_ns(ps_child.tag)
        if ps_tag == DavTag.STATUS:
            ps_ok = parse_http_status(ps_child.text, default=0) == 200
        elif ps_tag == DavTag.PROP:
            ps_prop = ps_child
    return ps_ok, ps_prop


def _extract_report_props(
    ps_prop: ET.Element,
    etag: str,
    ics_data: str | None,
) -> tuple[str, str | None]:
    """Extract `getetag` and `calendar-data` values from a 200 `<DAV:prop>` element."""
    for prop_child in ps_prop:
        prop_tag = strip_ns(prop_child.tag)
        if prop_tag == DavProp.GETETAG and prop_child.text:
            etag = unquote_etag(prop_child.text)
        elif prop_tag == CalDavProp.CALENDAR_DATA and prop_child.text:
            ics_data = prop_child.text
    return etag, ics_data


def _parse_report_resource(resp_elem: ET.Element) -> ReportResource | None:
    """Parse a single `<DAV:response>` element into a ReportResource if it has a 200 propstat."""
    href = ""
    etag = ""
    ics_data: str | None = None
    is_ok = False

    for child in resp_elem:
        tag = strip_ns(child.tag)
        if tag == DavTag.HREF and child.text:
            href = child.text.strip()
        elif tag == DavTag.PROPSTAT:
            ps_ok, ps_prop = _extract_ok_propstat(child)
            if ps_ok:
                is_ok = True
                if ps_prop is not None:
                    etag, ics_data = _extract_report_props(ps_prop, etag, ics_data)

    return (
        ReportResource(href=href, etag=etag, ics_data=ics_data)
        if (href and is_ok)
        else None
    )


def _parse_report_responses(root: ET.Element) -> list[ReportResource]:
    """Extract ReportResource items from a parsed `<DAV:multistatus>` root element."""
    resources: list[ReportResource] = []
    for resp_elem in root:
        if strip_ns(resp_elem.tag) == DavTag.RESPONSE:
            resource = _parse_report_resource(resp_elem)
            if resource is not None:
                resources.append(resource)
    return resources


def parse_report_response(xml_bytes: bytes) -> list[ReportResource]:
    """Parse a 207 Multi-Status XML response from a REPORT request."""
    root = parse_xml_tolerant(xml_bytes)
    return _parse_report_responses(root) if root is not None else []


class _HrefTarget(NamedTuple):
    scheme: str | None
    host: str | None
    port: int | None
    path: str


def _parse_href_target(raw: str) -> _HrefTarget | None:
    """Parse an href or URL into a canonical `_HrefTarget`, or None if empty/invalid."""
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        parsed = URL(cleaned)
    except ValueError:
        return None
    has_origin = bool(parsed.scheme or parsed.host)
    path = parsed.raw_path
    if not path.startswith("/"):
        path = f"/{path}"
    return _HrefTarget(
        scheme=parsed.scheme if has_origin else None,
        host=(parsed.host or "") if has_origin else None,
        port=parsed.port if has_origin else None,
        path=path.rstrip("/") or "/",
    )


def _href_matches_target(href: _HrefTarget, expected: _HrefTarget) -> bool:
    """Return True when `href` matches `expected` path and compatible origin."""
    if href.path != expected.path:
        return False
    href_has_origin = href.scheme is not None or href.host is not None
    exp_has_origin = expected.scheme is not None or expected.host is not None
    if href_has_origin and exp_has_origin:
        return (href.scheme, href.host, href.port) == (
            expected.scheme,
            expected.host,
            expected.port,
        )
    # Reject scheme-relative authority hrefs like `//work/` against a path-only target.
    return not (href_has_origin and href.scheme == "")


def _matches_truncation_hrefs(
    hrefs: list[str], expected_target: _HrefTarget | None
) -> bool:
    """Return True if any non-empty href in a 507 response matches `expected_target`."""
    parsed = [t for h in hrefs if (t := _parse_href_target(h)) is not None]
    if not parsed:
        return False
    if expected_target is None:
        return True
    return any(_href_matches_target(t, expected_target) for t in parsed)


def _parse_sync_response(
    resp_elem: ET.Element,
    expected_target: _HrefTarget | None,
    *,
    check_truncation: bool,
) -> tuple[ReportResource | None, bool]:
    """Parse one `<DAV:response>` in a single pass for both resource data and 507 truncation."""
    hrefs: list[str] = []
    etag = ""
    ics_data: str | None = None
    is_ok = False
    has_propstat = False
    status_codes: list[int] = []

    for child in resp_elem:
        tag = strip_ns(child.tag)
        if tag == DavTag.HREF and child.text:
            hrefs.append(child.text)
        elif tag == DavTag.PROPSTAT:
            has_propstat = True
            ps_ok, ps_prop = _extract_ok_propstat(child)
            if ps_ok:
                is_ok = True
                if ps_prop is not None:
                    etag, ics_data = _extract_report_props(ps_prop, etag, ics_data)
        elif check_truncation and tag == DavTag.STATUS:
            status_codes.append(parse_http_status(child.text, default=0))

    last_href = hrefs[-1].strip() if hrefs else ""
    resource = (
        ReportResource(href=last_href, etag=etag, ics_data=ics_data)
        if (last_href and is_ok)
        else None
    )
    is_truncated = (
        check_truncation
        and not has_propstat
        and status_codes == [507]
        and _matches_truncation_hrefs(hrefs, expected_target)
    )
    return resource, is_truncated


def parse_sync_collection_page(
    xml_bytes: bytes,
    *,
    collection_url: str | None = None,
) -> SyncCollectionPage:
    """Parse a 207 Multi-Status XML page from an RFC 6578 sync-collection REPORT.

    When `collection_url` is provided, a direct 507 `<DAV:response>` only sets
    `has_more=True` when its `<DAV:href>` path (and origin, if both are present)
    matches `collection_url`. When omitted, any direct 507 `<DAV:response>`
    without `<DAV:propstat>` sets `has_more=True`.
    """
    root = parse_xml_tolerant(xml_bytes)
    if root is None:
        return SyncCollectionPage(resources=[], sync_token=None, has_more=False)

    expected_target = (
        _parse_href_target(collection_url) if collection_url is not None else None
    )
    can_match_truncation = collection_url is None or expected_target is not None
    resources: list[ReportResource] = []
    sync_token: str | None = None
    has_more = False

    for child in root:
        tag = strip_ns(child.tag)
        if tag == DavTag.RESPONSE:
            resource, truncated = _parse_sync_response(
                child,
                expected_target,
                check_truncation=can_match_truncation and not has_more,
            )
            if resource is not None:
                resources.append(resource)
            if truncated:
                has_more = True
        elif tag == DavProp.SYNC_TOKEN and sync_token is None and child.text:
            if token := child.text.strip():
                sync_token = token

    return SyncCollectionPage(
        resources=resources, sync_token=sync_token, has_more=has_more
    )


def parse_sync_collection_response(
    xml_bytes: bytes,
) -> tuple[list[ReportResource], str | None]:
    """Parse a 207 Multi-Status XML response from an RFC 6578 sync-collection REPORT."""
    page = parse_sync_collection_page(xml_bytes)
    return page.resources, page.sync_token
