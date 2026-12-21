"""CalDAV REPORT XML request building and parsing.

RFC Reference:
    - RFC 4791 Section 7.8: CALDAV:calendar-query REPORT.
    - RFC 4791 Section 7.9: CALDAV:calendar-multiget REPORT.
    - RFC 4791 Section 7.10: CALDAV:free-busy-query REPORT.
"""

import xml.etree.ElementTree as ET

from icaldav.engine.models import (
    CalendarMultigetQuery,
    CalendarQuery,
    FreeBusyQuery,
    PrincipalSearchQuery,
    PropertyTag,
    SearchCriteria,
    SyncCollectionQuery,
)
from icaldav.filter import (
    Collation,
    CompFilter,
    ParamFilter,
    PropFilter,
    TextMatch,
    TimeRange,
)
from icaldav.xml.namespaces import (
    CALDAV,
    DAV,
    CalDavFilterTag,
    CalDavProp,
    CalDavReport,
    DavProp,
    DavReport,
    DavTag,
    qname,
    strip_ns,
)

_CALDAV_FILTER = qname(CALDAV, CalDavFilterTag.FILTER)
_CALDAV_TIME_RANGE = qname(CALDAV, CalDavFilterTag.TIME_RANGE)
_CALDAV_FREE_BUSY_QUERY = qname(CALDAV, CalDavReport.FREE_BUSY_QUERY)
_CALDAV_IS_NOT_DEFINED = qname(CALDAV, CalDavFilterTag.IS_NOT_DEFINED)
_CALDAV_TEXT_MATCH = qname(CALDAV, CalDavFilterTag.TEXT_MATCH)
_CALDAV_PARAM_FILTER = qname(CALDAV, CalDavFilterTag.PARAM_FILTER)
_CALDAV_PROP_FILTER = qname(CALDAV, CalDavFilterTag.PROP_FILTER)
_CALDAV_COMP_FILTER = qname(CALDAV, CalDavFilterTag.COMP_FILTER)

_DAV_PROP = qname(DAV, DavTag.PROP)
_DAV_HREF = qname(DAV, DavTag.HREF)
_DAV_PROPERTY_SEARCH = qname(DAV, DavTag.PROPERTY_SEARCH)
_DAV_MATCH = qname(DAV, DavTag.MATCH)
_DAV_SYNC_TOKEN = qname(DAV, DavProp.SYNC_TOKEN)
_DAV_SYNC_LEVEL = qname(DAV, DavTag.SYNC_LEVEL)
_DAV_LIMIT = qname(DAV, DavTag.LIMIT)
_DAV_NRESULTS = qname(DAV, DavTag.NRESULTS)


def _optional_single_child(elem: ET.Element, tag: str, label: str) -> ET.Element | None:
    """Return the unique matching child element if present, or raise ValueError on duplicates."""
    matches = [child for child in elem if child.tag == tag]
    if len(matches) > 1:
        raise ValueError(f"Duplicate {label} element")
    return matches[0] if matches else None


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
        _optional_single_child(elem, _CALDAV_IS_NOT_DEFINED, "CALDAV:is-not-defined")
        is not None
    )
    tm_elem = _optional_single_child(elem, _CALDAV_TEXT_MATCH, "CALDAV:text-match")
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
        _optional_single_child(elem, _CALDAV_IS_NOT_DEFINED, "CALDAV:is-not-defined")
        is not None
    )
    tr_elem = _optional_single_child(elem, _CALDAV_TIME_RANGE, "CALDAV:time-range")
    tm_elem = _optional_single_child(elem, _CALDAV_TEXT_MATCH, "CALDAV:text-match")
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


def _parse_comp_filter(elem: ET.Element) -> CompFilter:
    """Recursively parse a <C:comp-filter> element into a CompFilter dataclass."""
    name = (elem.get("name") or "").strip()
    if not name:
        raise ValueError("CALDAV:comp-filter missing required 'name' attribute")

    is_not_defined = (
        _optional_single_child(elem, _CALDAV_IS_NOT_DEFINED, "CALDAV:is-not-defined")
        is not None
    )
    tr_elem = _optional_single_child(elem, _CALDAV_TIME_RANGE, "CALDAV:time-range")
    time_range = (
        TimeRange(start=tr_elem.get("start"), end=tr_elem.get("end"))
        if tr_elem is not None
        else None
    )
    prop_filters = [
        _parse_prop_filter(child) for child in elem if child.tag == _CALDAV_PROP_FILTER
    ]
    comp_filters = [
        _parse_comp_filter(child) for child in elem if child.tag == _CALDAV_COMP_FILTER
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
    props = []
    for child in prop_elem:
        tag = child.tag
        if tag.startswith("{") and "}" in tag:
            ns, local_tag = tag[1:].split("}", 1)
            props.append(PropertyTag(ns, local_tag))
        else:
            # Map calendar-data to CALDAV namespace as fallback
            ns = CALDAV if strip_ns(tag) == CalDavProp.CALENDAR_DATA else DAV
            props.append(PropertyTag(ns, strip_ns(tag)))
    return props


def parse_report_root_tag(xml_bytes: bytes) -> str:
    """Inspect and return the root tag name of a REPORT request XML body, namespace-stripped.

    Args:
        xml_bytes: Raw XML request byte payload.

    Returns:
        The namespace-stripped root tag name string, or empty string if invalid.
    """
    if not xml_bytes or not xml_bytes.strip():
        return ""
    try:
        root = ET.fromstring(xml_bytes)
        return strip_ns(root.tag)
    except ET.ParseError:
        return ""


def parse_calendar_query(xml_bytes: bytes) -> CalendarQuery:
    """Parse a <C:calendar-query> REPORT request XML body into a CalendarQuery IR object."""
    root = ET.fromstring(xml_bytes)

    props: list[PropertyTag] = []
    comp_filter: CompFilter | None = None

    for child in root:
        tag = strip_ns(child.tag)
        if tag == DavTag.PROP:
            props = _parse_props(child)
        elif tag == CalDavFilterTag.FILTER:
            comp_filter_elem = _optional_single_child(
                child, _CALDAV_COMP_FILTER, "CALDAV:comp-filter"
            )
            if comp_filter_elem is not None:
                comp_filter = _parse_comp_filter(comp_filter_elem)

    if comp_filter is None:
        raise ValueError(
            "calendar-query REPORT missing required <C:filter>/<C:comp-filter>"
        )

    return CalendarQuery(props=props, comp_filter=comp_filter)


def parse_calendar_multiget(xml_bytes: bytes) -> CalendarMultigetQuery:
    """Parse a <C:calendar-multiget> REPORT request XML body into a CalendarMultigetQuery IR object."""
    root = ET.fromstring(xml_bytes)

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
    """Parse a <C:free-busy-query> REPORT request XML body into a FreeBusyQuery IR object.

    RFC Reference:
        - RFC 4791 Section 7.10: CALDAV:free-busy-query REPORT.
        - RFC 4791 Section 9.11: CALDAV:free-busy-query XML Element.
    """
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as err:
        raise ValueError(f"Invalid XML in free-busy-query REPORT: {err}") from err

    if root.tag != _CALDAV_FREE_BUSY_QUERY:
        raise ValueError(
            f"Expected CALDAV:free-busy-query root element, got {root.tag!r}"
        )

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
        root,
        _CALDAV_TIME_RANGE,
        attrib={"start": time_start, "end": time_end},
    )
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def build_calendar_query_xml(
    component: str = "VEVENT",
    time_start: str | None = None,
    time_end: str | None = None,
    props: list[str] | None = None,
) -> bytes:
    """Build a <C:calendar-query> REPORT request XML body."""
    if props is None:
        props = [DavProp.GETETAG, CalDavProp.CALENDAR_DATA]

    root = ET.Element(qname(CALDAV, CalDavReport.CALENDAR_QUERY))

    prop_elem = ET.SubElement(root, _DAV_PROP)
    for prop_name in props:
        ns = CALDAV if prop_name == CalDavProp.CALENDAR_DATA else DAV
        ET.SubElement(prop_elem, qname(ns, prop_name))

    filter_elem = ET.SubElement(root, _CALDAV_FILTER)
    vcal_filter = ET.SubElement(
        filter_elem,
        _CALDAV_COMP_FILTER,
        attrib={"name": "VCALENDAR"},
    )

    comp_filter_attrib: dict[str, str] = {"name": component}
    comp_elem = ET.SubElement(
        vcal_filter, _CALDAV_COMP_FILTER, attrib=comp_filter_attrib
    )

    if time_start or time_end:
        tr_attrib: dict[str, str] = {}
        if time_start:
            tr_attrib["start"] = time_start
        if time_end:
            tr_attrib["end"] = time_end
        ET.SubElement(comp_elem, _CALDAV_TIME_RANGE, attrib=tr_attrib)

    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def build_calendar_multiget_xml(
    hrefs: list[str],
    props: list[str] | None = None,
) -> bytes:
    """Build a <C:calendar-multiget> REPORT request XML body."""
    if props is None:
        props = [DavProp.GETETAG, CalDavProp.CALENDAR_DATA]

    root = ET.Element(qname(CALDAV, CalDavReport.CALENDAR_MULTIGET))

    prop_elem = ET.SubElement(root, _DAV_PROP)
    for prop_name in props:
        ns = CALDAV if prop_name == CalDavProp.CALENDAR_DATA else DAV
        ET.SubElement(prop_elem, qname(ns, prop_name))

    for href in hrefs:
        href_elem = ET.SubElement(root, _DAV_HREF)
        href_elem.text = href

    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def build_principal_property_search_xml(
    match: str,
    prop_tag: str = DavProp.DISPLAYNAME,
) -> bytes:
    """Build a <DAV:principal-property-search> REPORT request XML body (RFC 3744 §9.4)."""
    root = ET.Element(qname(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH))
    ps_elem = ET.SubElement(root, _DAV_PROPERTY_SEARCH)
    prop_elem = ET.SubElement(ps_elem, _DAV_PROP)
    ET.SubElement(prop_elem, qname(DAV, prop_tag))
    match_elem = ET.SubElement(ps_elem, _DAV_MATCH)
    match_elem.text = match
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def build_sync_collection_xml(
    sync_token: str = "",
    limit: int | None = None,
    sync_level: str = "1",
) -> bytes:
    """Build a <DAV:sync-collection> REPORT request XML body (RFC 6578 §3)."""
    root = ET.Element(qname(DAV, DavReport.SYNC_COLLECTION))
    st_elem = ET.SubElement(root, _DAV_SYNC_TOKEN)
    st_elem.text = sync_token

    sl_elem = ET.SubElement(root, _DAV_SYNC_LEVEL)
    sl_elem.text = sync_level

    if limit is not None:
        limit_elem = ET.SubElement(root, _DAV_LIMIT)
        nres_elem = ET.SubElement(limit_elem, _DAV_NRESULTS)
        nres_elem.text = str(limit)
    prop_elem = ET.SubElement(root, _DAV_PROP)
    ET.SubElement(prop_elem, qname(DAV, DavProp.GETETAG))
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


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


def parse_principal_property_search(xml_bytes: bytes) -> PrincipalSearchQuery:
    """Parse a <DAV:principal-property-search> REPORT request XML body into a PrincipalSearchQuery IR object."""
    if not xml_bytes or not xml_bytes.strip():
        return PrincipalSearchQuery(criteria=[], props=[])

    root = ET.fromstring(xml_bytes)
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
    nresults_elems = [child for child in limit_elem if child.tag == _DAV_NRESULTS]
    if len(nresults_elems) != 1:
        raise ValueError("DAV:limit must contain exactly one DAV:nresults element")
    raw = (nresults_elems[0].text or "").strip()
    if not raw or not raw.isascii() or not raw.isdigit():
        raise ValueError(f"Invalid DAV:nresults value: {raw!r}")
    value = int(raw)
    if value <= 0:
        raise ValueError(f"DAV:nresults must be positive, got {value}")
    return value


def _require_single_child(root: ET.Element, tag: str, label: str) -> ET.Element:
    """Return the unique direct child of `root` matching `tag`, or raise ValueError."""
    matches = [child for child in root if child.tag == tag]
    if len(matches) != 1:
        raise ValueError(
            f"DAV:sync-collection must contain exactly one {label} element"
        )
    return matches[0]


def parse_sync_collection(xml_bytes: bytes) -> SyncCollectionQuery:
    """Parse a <DAV:sync-collection> REPORT request XML body into a SyncCollectionQuery IR object."""
    if not xml_bytes or not xml_bytes.strip():
        raise ValueError("Empty DAV:sync-collection request body")

    root = ET.fromstring(xml_bytes)
    token_elem = _require_single_child(root, _DAV_SYNC_TOKEN, "DAV:sync-token")
    level_elem = _require_single_child(root, _DAV_SYNC_LEVEL, "DAV:sync-level")
    _require_single_child(root, _DAV_PROP, "DAV:prop")

    limit_elems = [child for child in root if child.tag == _DAV_LIMIT]
    if len(limit_elems) > 1:
        raise ValueError("DAV:sync-collection must contain at most one DAV:limit")
    limit = _parse_sync_limit(limit_elems[0]) if limit_elems else None

    return SyncCollectionQuery(
        sync_token=(token_elem.text or "").strip(),
        sync_level=(level_elem.text or "").strip(),
        limit=limit,
    )
