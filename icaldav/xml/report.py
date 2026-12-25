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
from dataclasses import dataclass, field
from typing import NamedTuple
from urllib.parse import unquote, urlsplit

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
    append_prop_elements,
    append_propstat,
    assert_element_only,
    format_etag,
    format_http_status,
    optional_single_child,
    parse_clark_tag,
    parse_http_status,
    parse_xml,
    require_single_child,
    serialize_xml,
    unquote_etag,
)
from icaldav.xml.multistatus import RawMultiStatusResponse, parse_multistatus
from icaldav.xml.namespaces import (
    CALDAV,
    CALDAV_CALENDAR_MULTIGET,
    CALDAV_CALENDAR_QUERY,
    CALDAV_FREE_BUSY_QUERY,
    DAV,
    DAV_ERROR,
    DAV_EXPAND_PROPERTY,
    DAV_HREF,
    DAV_MULTISTATUS,
    DAV_PRINCIPAL_PROPERTY_SEARCH,
    DAV_PROP,
    DAV_RESPONSE,
    DAV_STATUS,
    DAV_SYNC_COLLECTION,
    DAV_SYNC_TOKEN,
    CalDavFilterTag,
    CalDavProp,
    DavProp,
    DavTag,
    qname,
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
_CALDAV_IS_NOT_DEFINED = qname(CALDAV, CalDavFilterTag.IS_NOT_DEFINED)
_CALDAV_TEXT_MATCH = qname(CALDAV, CalDavFilterTag.TEXT_MATCH)
_CALDAV_PARAM_FILTER = qname(CALDAV, CalDavFilterTag.PARAM_FILTER)
_CALDAV_PROP_FILTER = qname(CALDAV, CalDavFilterTag.PROP_FILTER)
_CALDAV_COMP_FILTER = qname(CALDAV, CalDavFilterTag.COMP_FILTER)
_CALDAV_TIMEZONE = qname(CALDAV, CalDavFilterTag.TIMEZONE)
_CALDAV_CALENDAR_DATA = qname(CALDAV, CalDavProp.CALENDAR_DATA)

_DAV_PROPERTY = qname(DAV, "property")
_DAV_GETETAG = qname(DAV, DavProp.GETETAG)
_DAV_PROPERTY_SEARCH = qname(DAV, DavTag.PROPERTY_SEARCH)
_DAV_MATCH = qname(DAV, DavTag.MATCH)
_DAV_SYNC_LEVEL = qname(DAV, DavTag.SYNC_LEVEL)
_DAV_LIMIT = qname(DAV, DavTag.LIMIT)
_DAV_NRESULTS = qname(DAV, DavTag.NRESULTS)

_DAV_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)
_DAV_GETETAG_TAG = PropertyTag(DAV, DavProp.GETETAG)
_DEFAULT_REPORT_PROPS: tuple[PropertyTag, ...] = (
    _DAV_GETETAG_TAG,
    PropertyTag(CALDAV, CalDavProp.CALENDAR_DATA),
)


@dataclass(frozen=True)
class SyncCollectionPage:
    """Parsed page of an RFC 6578 sync-collection 207 Multi-Status response.

    Attributes:
        resources: Changed resources returned with a 200 propstat status.
        sync_token: Server-returned DAV:sync-token URI, or None if absent/empty.
        has_more: True when the response includes a 507 Insufficient Storage
            truncation entry for the collection request-URI (RFC 6578 §3.6).
        deleted_hrefs: Removed member hrefs returned with a direct 404 status
            and no propstat element (RFC 6578 §3.2).
    """

    resources: list[ReportResource]
    sync_token: str | None
    has_more: bool
    deleted_hrefs: list[str] = field(default_factory=list)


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
    """Extract namespace-qualified PropertyTag items from a `<DAV:prop>` element."""
    return [parse_clark_tag(child.tag) for child in prop_elem]


def parse_calendar_query(xml_bytes: bytes) -> CalendarQuery:
    """Parse a <C:calendar-query> REPORT request XML body into a CalendarQuery IR object."""
    root = parse_xml(xml_bytes, expected_root=CALDAV_CALENDAR_QUERY)

    props: list[PropertyTag] = []
    comp_filter: CompFilter | None = None

    for child in root:
        if child.tag == DAV_PROP:
            props = _parse_props(child)
        elif child.tag == _CALDAV_FILTER:
            comp_filter_elem = optional_single_child(
                child, _CALDAV_COMP_FILTER, "CALDAV:comp-filter"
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

    return CalendarQuery(props=props, comp_filter=comp_filter, timezone=timezone)


def _parse_calendar_multiget_elements(
    xml_bytes: bytes,
    *,
    max_hrefs: int | None,
) -> tuple[list[PropertyTag], list[str], int]:
    """Parse a `<C:calendar-multiget>` body returning `(props, non_empty_hrefs, raw_href_count)`."""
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

    props: list[PropertyTag] = []
    hrefs: list[str] = []
    href_count = 0

    for child in root:
        if child.tag == DAV_PROP:
            props = _parse_props(child)
        elif child.tag == DAV_HREF:
            href_count += 1
            if child.text:
                hrefs.append(child.text.strip())

    return props, hrefs, href_count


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
    props, hrefs, _ = _parse_calendar_multiget_elements(xml_bytes, max_hrefs=max_hrefs)
    return CalendarMultigetQuery(props=props, hrefs=hrefs)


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
    props, hrefs, href_count = _parse_calendar_multiget_elements(
        xml_bytes, max_hrefs=max_hrefs
    )
    if href_count != 1 or len(hrefs) != 1 or not hrefs[0]:
        raise ValueError(
            "calendar-multiget on a non-collection resource requires exactly one DAV:href"
        )
    return CalendarMultigetQuery(props=props, hrefs=hrefs)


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
        time_range=TimeRange(start=tr_elem.get("start"), end=tr_elem.get("end"))
    )


def build_free_busy_query_xml(time_start: str, time_end: str) -> bytes:
    """Build a <C:free-busy-query> REPORT request XML body (RFC 4791 §7.10)."""
    root = ET.Element(CALDAV_FREE_BUSY_QUERY)
    ET.SubElement(
        root, _CALDAV_TIME_RANGE, attrib={"start": time_start, "end": time_end}
    )
    return serialize_xml(root)


def build_calendar_query_xml(
    component: str = "VEVENT",
    time_start: str | None = None,
    time_end: str | None = None,
    props: Sequence[PropertyTag] | None = None,
) -> bytes:
    """Build a <C:calendar-query> REPORT request XML body."""
    root = ET.Element(CALDAV_CALENDAR_QUERY)
    append_prop_elements(root, _DEFAULT_REPORT_PROPS if props is None else props)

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
    props: Sequence[PropertyTag] | None = None,
) -> bytes:
    """Build a <C:calendar-multiget> REPORT request XML body."""
    root = ET.Element(CALDAV_CALENDAR_MULTIGET)
    append_prop_elements(root, _DEFAULT_REPORT_PROPS if props is None else props)
    for href in hrefs:
        ET.SubElement(root, DAV_HREF).text = href
    return serialize_xml(root)


def build_principal_property_search_xml(
    match: str,
    prop_tag: PropertyTag = _DAV_DISPLAYNAME_TAG,
) -> bytes:
    """Build a <DAV:principal-property-search> REPORT request XML body (RFC 3744 §9.4)."""
    root = ET.Element(DAV_PRINCIPAL_PROPERTY_SEARCH)
    ps_elem = ET.SubElement(root, _DAV_PROPERTY_SEARCH)
    append_prop_elements(ps_elem, (prop_tag,))
    ET.SubElement(ps_elem, _DAV_MATCH).text = match
    return serialize_xml(root)


def build_sync_collection_xml(
    sync_token: str = "",
    limit: int | None = None,
    sync_level: str = "1",
) -> bytes:
    """Build a <DAV:sync-collection> REPORT request XML body (RFC 6578 §3)."""
    root = ET.Element(DAV_SYNC_COLLECTION)
    ET.SubElement(root, DAV_SYNC_TOKEN).text = sync_token
    ET.SubElement(root, _DAV_SYNC_LEVEL).text = sync_level
    if limit is not None:
        limit_elem = ET.SubElement(root, _DAV_LIMIT)
        ET.SubElement(limit_elem, _DAV_NRESULTS).text = str(limit)
    append_prop_elements(root, (_DAV_GETETAG_TAG,))
    return serialize_xml(root)


def _parse_search_criterion(criterion_elem: ET.Element) -> SearchCriteria | None:
    prop_tag: PropertyTag | None = None
    match_str = ""
    for child in criterion_elem:
        if child.tag == DAV_PROP:
            for p in child:
                prop_tag = parse_clark_tag(p.tag)
        elif child.tag == _DAV_MATCH and child.text:
            match_str = child.text.strip()
    if prop_tag is not None and match_str:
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
    root = parse_xml(xml_bytes, expected_root=DAV_EXPAND_PROPERTY)
    assert_element_only(root, "DAV:expand-property")
    return _parse_expand_property_children(root, depth=1, node_count=[0])


def parse_principal_property_search(xml_bytes: bytes) -> PrincipalSearchQuery:
    """Parse a <DAV:principal-property-search> REPORT request XML body."""
    root = parse_xml(
        xml_bytes,
        expected_root=DAV_PRINCIPAL_PROPERTY_SEARCH,
        allow_empty=True,
    )
    if root is None:
        return PrincipalSearchQuery(criteria=[], props=[])

    criteria: list[SearchCriteria] = []
    props: list[PropertyTag] = []
    for child in root:
        if child.tag == DAV_PROP:
            props = _parse_props(child)
        elif child.tag == _DAV_PROPERTY_SEARCH:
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
    root = parse_xml(xml_bytes, expected_root=DAV_SYNC_COLLECTION)
    token_elem = require_single_child(
        root, DAV_SYNC_TOKEN, "DAV:sync-token", parent_label="DAV:sync-collection"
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
        ET.SubElement(resp, DAV_HREF).text = href
        ET.SubElement(resp, DAV_STATUS).text = format_http_status(404)

    if multistatus.has_more and multistatus.collection_href:
        trunc_resp = ET.SubElement(root, DAV_RESPONSE)
        ET.SubElement(trunc_resp, DAV_HREF).text = multistatus.collection_href
        ET.SubElement(trunc_resp, DAV_STATUS).text = format_http_status(507)
        trunc_err = ET.SubElement(trunc_resp, DAV_ERROR)
        ET.SubElement(trunc_err, qname(DAV, "number-of-matches-within-limits"))

    if multistatus.sync_token is not None:
        ET.SubElement(root, DAV_SYNC_TOKEN).text = multistatus.sync_token

    return serialize_xml(root)


def _extract_report_props(
    ps_prop: ET.Element,
    etag: str,
    ics_data: str | None,
) -> tuple[str, str | None]:
    """Extract `DAV:getetag` and `CALDAV:calendar-data` values from a 200 `<DAV:prop>` element."""
    for prop_child in ps_prop:
        if prop_child.tag == _DAV_GETETAG and prop_child.text:
            etag = unquote_etag(prop_child.text)
        elif prop_child.tag == _CALDAV_CALENDAR_DATA and prop_child.text:
            ics_data = prop_child.text
    return etag, ics_data


def _parse_report_resource(resp: RawMultiStatusResponse) -> ReportResource | None:
    """Adapt a `RawMultiStatusResponse` into a `ReportResource` if it has a 200 propstat."""
    href = resp.href
    if not href:
        return None
    etag = ""
    ics_data: str | None = None
    is_ok = False
    for ps in resp.propstats:
        if ps.status_code(default=0) == 200:
            is_ok = True
            for prop_elem in ps.props:
                etag, ics_data = _extract_report_props(prop_elem, etag, ics_data)
    return ReportResource(href=href, etag=etag, ics_data=ics_data) if is_ok else None


def parse_report_response(xml_bytes: bytes) -> list[ReportResource]:
    """Parse a 207 Multi-Status XML response from a REPORT request."""
    multistatus = parse_multistatus(xml_bytes)
    return [
        resource
        for resp in multistatus.responses
        if (resource := _parse_report_resource(resp)) is not None
    ]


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


def _origin_matches(href: _HrefTarget, expected: _HrefTarget) -> bool:
    """Return True when `href` has an origin compatible with `expected`."""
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


def _href_matches_target(href: _HrefTarget, expected: _HrefTarget) -> bool:
    """Return True when `href` matches `expected` path and compatible origin."""
    return href.path == expected.path and _origin_matches(href, expected)


def _matches_truncation_hrefs(
    hrefs: Sequence[str], expected_target: _HrefTarget | None
) -> bool:
    """Return True if any non-empty href in a 507 response matches `expected_target`."""
    parsed = [t for h in hrefs if (t := _parse_href_target(h)) is not None]
    if not parsed:
        return False
    if expected_target is None:
        return True
    return any(_href_matches_target(t, expected_target) for t in parsed)


def _is_valid_tombstone_path(cleaned: str) -> bool:
    """Return True if `cleaned` has a rooted, traversal-free, query/fragment-free path."""
    if any(ord(c) < 0x20 or ord(c) == 0x7F or c in "\\?#" for c in cleaned):
        return False
    try:
        raw_path = urlsplit(cleaned).path
    except ValueError:
        return False
    if not raw_path.startswith("/"):
        return False
    trimmed = raw_path.rstrip("/")
    if not trimmed:
        return True
    for raw_seg in trimmed.split("/")[1:]:
        seg = unquote(raw_seg)
        if seg in ("", ".", "..") or "/" in seg or "\\" in seg:
            return False
    return True


def _is_deleted_href_allowed(href: str, expected_target: _HrefTarget | None) -> bool:
    """Return True if a direct 404 tombstone `href` is safe and scoped to `expected_target`."""
    cleaned = href.strip()
    if not _is_valid_tombstone_path(cleaned):
        return False
    target = _parse_href_target(cleaned)
    if target is None or target.scheme == "":
        return False
    if expected_target is None:
        return True
    exp_has_origin = (
        expected_target.scheme is not None or expected_target.host is not None
    )
    target_has_origin = target.scheme is not None or target.host is not None
    if not exp_has_origin and target_has_origin:
        return False
    if not _origin_matches(target, expected_target):
        return False
    prefix = "/" if expected_target.path == "/" else f"{expected_target.path}/"
    return target.path.startswith(prefix) and target.path != expected_target.path


def _parse_deleted_hrefs(
    resp: RawMultiStatusResponse,
    expected_target: _HrefTarget | None,
) -> list[str]:
    """Return valid scoped hrefs if `resp` is a direct 404 tombstone entry (RFC 6578 §3.2)."""
    if resp.propstats or [
        parse_http_status(t, default=0) for t in resp.status_texts
    ] != [404]:
        return []
    return [
        href for href in resp.hrefs if _is_deleted_href_allowed(href, expected_target)
    ]


def _is_truncated_response(
    resp: RawMultiStatusResponse,
    expected_target: _HrefTarget | None,
) -> bool:
    """Return True if `resp` is a direct 507 truncation entry matching `expected_target`."""
    return (
        not resp.propstats
        and [parse_http_status(t, default=0) for t in resp.status_texts] == [507]
        and _matches_truncation_hrefs(resp.hrefs, expected_target)
    )


def parse_sync_collection_page(
    xml_bytes: bytes,
    *,
    collection_url: str | None = None,
) -> SyncCollectionPage:
    """Parse a 207 Multi-Status XML page from an RFC 6578 sync-collection REPORT.

    Direct 404 `<DAV:response>` entries without `<DAV:propstat>` are collected
    in `deleted_hrefs`; `<DAV:propstat>` 404s indicate missing properties and
    are never treated as deletions (RFC 6578 §3.2).

    When `collection_url` is provided, direct 507 entries must match its path
    and compatible origin, and direct 404 tombstones must be rooted,
    traversal-free paths strictly beneath `collection_url` with a compatible
    origin. When omitted, any rooted, traversal-free direct 404 (excluding
    scheme-relative authority URLs) or parseable direct 507 entry is accepted.
    """
    multistatus = parse_multistatus(xml_bytes)
    expected_target = (
        _parse_href_target(collection_url) if collection_url is not None else None
    )
    can_match_collection = collection_url is None or expected_target is not None
    resources: list[ReportResource] = []
    deleted_hrefs: list[str] = []
    has_more = False

    for resp in multistatus.responses:
        if (resource := _parse_report_resource(resp)) is not None:
            resources.append(resource)
        elif can_match_collection and (
            tombstones := _parse_deleted_hrefs(resp, expected_target)
        ):
            deleted_hrefs.extend(tombstones)
        elif (
            can_match_collection
            and not has_more
            and _is_truncated_response(resp, expected_target)
        ):
            has_more = True

    return SyncCollectionPage(
        resources=resources,
        sync_token=multistatus.sync_token,
        has_more=has_more,
        deleted_hrefs=deleted_hrefs,
    )
