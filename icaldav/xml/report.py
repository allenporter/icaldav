"""CalDAV and WebDAV REPORT XML request/response building and parsing.

RFC Reference:
    - RFC 4791 Section 7.8: CALDAV:calendar-query REPORT.
    - RFC 4791 Section 7.9: CALDAV:calendar-multiget REPORT.
    - RFC 4791 Section 7.10: CALDAV:free-busy-query REPORT.
    - RFC 6578 Section 3: DAV:sync-collection REPORT.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass, field

from icaldav.engine.calendar_data import CalendarDataSpec
from icaldav.engine.filter_spec import Collation
from icaldav.engine.models import (
    CalendarMultigetQuery,
    CalendarQuery,
    FreeBusyQuery,
    ReportMultiStatus,
    ReportResource,
    SyncCollectionQuery,
)
from icaldav.engine.time_range import TimeRange
from icaldav.protocol import (
    CALDAV,
    CalDavAttr,
    CalDavFilterTag,
    CalDavProp,
    CalDavReport,
    ICalComponent,
    ICalProp,
)
from icaldav.webdav.engine.models import PropfindMode
from icaldav.webdav.protocol import (
    DAV,
    DavError,
    DavProp,
    DavTag,
    format_etag,
    unquote_etag,
)
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import (
    XML_WHITESPACE,
    append_prop_elements,
    append_propstat,
    assert_empty_reserved_element,
    parse_xml,
    serialize_xml,
)
from icaldav.webdav.xml.dom import Ns, XmlReader, el
from icaldav.webdav.xml.multistatus import (
    RawMultiStatusResponse,
    build_multistatus_xml,
    build_response_element,
    parse_multistatus,
)
from icaldav.webdav.xml.namespaces import DAV_HREF, DAV_PROP
from icaldav.webdav.xml.sync import (
    parse_sync_collection_elements,
)
from icaldav.xml.calendar_data import parse_report_props
from icaldav.xml.filter import parse_calendar_filter

DEFAULT_MAX_MULTIGET_HREFS = 1000
"""Default maximum number of direct href elements (any namespace) allowed in a calendar-multiget REPORT."""

_INVALID_XML_UID_CHAR_RE = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff\ufffe\uffff]")

_C = Ns(CALDAV)
_D = Ns(DAV)

CALDAV_CALENDAR_QUERY = _C(CalDavReport.CALENDAR_QUERY)
CALDAV_CALENDAR_MULTIGET = _C(CalDavReport.CALENDAR_MULTIGET)
CALDAV_FREE_BUSY_QUERY = _C(CalDavReport.FREE_BUSY_QUERY)

_CALDAV_FILTER = _C(CalDavFilterTag.FILTER)
_CALDAV_TIME_RANGE = _C(CalDavFilterTag.TIME_RANGE)
_CALDAV_TEXT_MATCH = _C(CalDavFilterTag.TEXT_MATCH)
_CALDAV_PROP_FILTER = _C(CalDavFilterTag.PROP_FILTER)
_CALDAV_COMP_FILTER = _C(CalDavFilterTag.COMP_FILTER)
_CALDAV_TIMEZONE = _C(CalDavFilterTag.TIMEZONE)
_CALDAV_TIMEZONE_ID = _C(CalDavFilterTag.TIMEZONE_ID)
_CALDAV_CALENDAR_DATA = _C(CalDavProp.CALENDAR_DATA)

_DAV_ALLPROP = _D(DavTag.ALLPROP)
_DAV_PROPNAME = _D(DavTag.PROPNAME)
_DAV_GETETAG = _D(DavProp.GETETAG)

_ALLOWED_QUERY_CHILDREN = frozenset(
    {
        _DAV_ALLPROP,
        _DAV_PROPNAME,
        DAV_PROP,
        _CALDAV_FILTER,
        _CALDAV_TIMEZONE,
        _CALDAV_TIMEZONE_ID,
    }
)
_ALLOWED_MULTIGET_CHILDREN = frozenset(
    {_DAV_ALLPROP, _DAV_PROPNAME, DAV_PROP, DAV_HREF}
)

_CALDAV_CALENDAR_DATA_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_DATA)
_DEFAULT_REPORT_PROPS: tuple[PropertyTag, ...] = (
    PropertyTag(DAV, DavProp.GETETAG),
    _CALDAV_CALENDAR_DATA_TAG,
)


@dataclass(frozen=True)
class SyncCollectionPage:
    """Parsed page of an RFC 6578 sync-collection 207 Multi-Status response."""

    resources: list[ReportResource]
    sync_token: str | None
    has_more: bool
    deleted_hrefs: list[str] = field(default_factory=list)


def _parse_report_prop_selector(
    reader: XmlReader,
) -> tuple[PropfindMode, list[PropertyTag], CalendarDataSpec | None]:
    """Parse optional `(DAV:allprop | DAV:propname | DAV:prop)` on query/multiget reports."""
    choice = reader.opt_one_of(
        _DAV_ALLPROP,
        _DAV_PROPNAME,
        DAV_PROP,
        label="of DAV:allprop, DAV:propname, or DAV:prop",
    )
    if choice is None:
        return PropfindMode.PROP, [], None
    tag, elem = choice
    if tag == _DAV_ALLPROP:
        assert_empty_reserved_element(elem, "DAV:allprop", (DAV,))
        return PropfindMode.ALLPROP, [], None
    if tag == _DAV_PROPNAME:
        assert_empty_reserved_element(elem, "DAV:propname", (DAV,))
        return PropfindMode.PROPNAME, [], None
    props, cal_data_spec = parse_report_props(elem)
    return PropfindMode.PROP, props, cal_data_spec


def parse_calendar_query(xml_bytes: bytes) -> CalendarQuery:
    """Parse a <C:calendar-query> REPORT request XML body into a CalendarQuery IR object."""
    root = parse_xml(xml_bytes, expected_root=CALDAV_CALENDAR_QUERY)
    # Keep only DAV: reserved here so foreign/wrong-context CALDAV: elements (e.g. C:prop) stay ignored per RFC 4918 §17.
    r = XmlReader(
        root,
        "CALDAV:calendar-query",
        allowed=_ALLOWED_QUERY_CHILDREN,
        reserved=(DAV,),
    )
    prop_mode, props, cal_data_spec = _parse_report_prop_selector(r)
    filter_elem = r.opt(_CALDAV_FILTER, "CALDAV:filter")
    if filter_elem is None:
        raise ValueError(
            "calendar-query REPORT missing required <C:filter>/<C:comp-filter>"
        )
    comp_filter = parse_calendar_filter(filter_elem)
    tz_choice = r.opt_one_of(
        _CALDAV_TIMEZONE,
        _CALDAV_TIMEZONE_ID,
        label="of CALDAV:timezone or CALDAV:timezone-id",
    )
    timezone: str | None = None
    timezone_id: str | None = None
    if tz_choice is not None:
        tz_tag, tz_elem = tz_choice
        if list(tz_elem):
            label = (
                "CALDAV:timezone"
                if tz_tag == _CALDAV_TIMEZONE
                else "CALDAV:timezone-id"
            )
            raise ValueError(f"{label} must contain text only, not child elements")
        if tz_tag == _CALDAV_TIMEZONE:
            timezone = tz_elem.text or ""
        else:
            timezone_id = tz_elem.text or ""
    return CalendarQuery(
        props=props,
        prop_mode=prop_mode,
        comp_filter=comp_filter,
        timezone=timezone,
        timezone_id=timezone_id,
        calendar_data_spec=cal_data_spec,
    )


def _parse_calendar_multiget_elements(
    xml_bytes: bytes, *, max_hrefs: int | None
) -> tuple[PropfindMode, list[PropertyTag], CalendarDataSpec | None, list[str], int]:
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
    r = XmlReader(
        root,
        "CALDAV:calendar-multiget",
        allowed=_ALLOWED_MULTIGET_CHILDREN,
        reserved=(DAV,),
    )
    prop_mode, props, cal_data_spec = _parse_report_prop_selector(r)
    href_elems = r.many(DAV_HREF)
    hrefs: list[str] = []
    for child in href_elems:
        if len(child) != 0:
            raise ValueError("DAV:href must contain only character data")
        if child.text and (stripped := child.text.strip(XML_WHITESPACE)):
            hrefs.append(stripped)
    return prop_mode, props, cal_data_spec, hrefs, len(href_elems)


def parse_calendar_multiget(
    xml_bytes: bytes, *, max_hrefs: int | None = DEFAULT_MAX_MULTIGET_HREFS
) -> CalendarMultigetQuery:
    """Parse a <C:calendar-multiget> REPORT request XML body into a CalendarMultigetQuery IR object."""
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
    xml_bytes: bytes, *, max_hrefs: int | None = DEFAULT_MAX_MULTIGET_HREFS
) -> CalendarMultigetQuery:
    """Parse a `<C:calendar-multiget>` body targeting a non-collection resource (RFC 4791 §7.9)."""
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
    r = XmlReader(
        root,
        "CALDAV:free-busy-query",
        allowed=(_CALDAV_TIME_RANGE,),
        reserved=(DAV, CALDAV),
    )
    tr = r.one(_CALDAV_TIME_RANGE, "CALDAV:time-range")
    assert_empty_reserved_element(tr, "CALDAV:time-range", (DAV, CALDAV))
    return FreeBusyQuery(
        time_range=TimeRange(start=tr.get(CalDavAttr.START), end=tr.get(CalDavAttr.END))
    )


def parse_sync_collection(xml_bytes: bytes) -> SyncCollectionQuery:
    """Parse a <DAV:sync-collection> REPORT request XML body into a SyncCollectionQuery IR object."""
    sync_token, sync_level, limit, prop_elem = parse_sync_collection_elements(xml_bytes)
    props, cal_data_spec = parse_report_props(prop_elem)
    return SyncCollectionQuery(
        sync_token=sync_token,
        sync_level=sync_level,
        limit=limit,
        props=props,
        calendar_data_spec=cal_data_spec,
    )


def build_free_busy_query_xml(time_start: str, time_end: str) -> bytes:
    """Build a <C:free-busy-query> REPORT request XML body (RFC 4791 §7.10)."""
    return serialize_xml(
        el(
            CALDAV_FREE_BUSY_QUERY,
            el(
                _CALDAV_TIME_RANGE,
                attrib={CalDavAttr.START: time_start, CalDavAttr.END: time_end},
            ),
        )
    )


def build_calendar_query_xml(
    component: str = ICalComponent.VEVENT,
    time_start: str | None = None,
    time_end: str | None = None,
    props: Sequence[PropertyTag] | None = None,
    uid: str | None = None,
    timezone: str | None = None,
    timezone_id: str | None = None,
) -> bytes:
    """Build a <C:calendar-query> REPORT request XML body."""
    if timezone is not None and timezone_id is not None:
        raise ValueError(
            "Cannot specify both timezone and timezone_id in calendar-query (RFC 7809 §6.1)"
        )
    if timezone_id is not None and (
        not timezone_id or timezone_id != timezone_id.strip()
    ):
        raise ValueError(
            "timezone_id must be non-empty without leading or trailing whitespace"
        )
    uid_el: ET.Element | None = None
    if uid is not None:
        if not uid or uid != uid.strip():
            raise ValueError(
                "uid must be non-empty without leading or trailing whitespace"
            )
        if _INVALID_XML_UID_CHAR_RE.search(uid):
            raise ValueError(f"uid contains disallowed characters: {uid!r}")
        uid_el = el(
            _CALDAV_PROP_FILTER,
            el(
                _CALDAV_TEXT_MATCH,
                text=uid,
                attrib={CalDavAttr.COLLATION: Collation.OCTET},
            ),
            attrib={CalDavAttr.NAME: ICalProp.UID},
        )
    tr_attrib: dict[str, str] = {
        k: v
        for k, v in ((CalDavAttr.START, time_start), (CalDavAttr.END, time_end))
        if v
    }
    tr_el = el(_CALDAV_TIME_RANGE, attrib=tr_attrib) if tr_attrib else None
    comp_el = el(
        _CALDAV_COMP_FILTER, uid_el, tr_el, attrib={CalDavAttr.NAME: component}
    )
    root = el(CALDAV_CALENDAR_QUERY)
    append_prop_elements(root, _DEFAULT_REPORT_PROPS if props is None else props)
    root.append(
        el(
            _CALDAV_FILTER,
            el(
                _CALDAV_COMP_FILTER,
                comp_el,
                attrib={CalDavAttr.NAME: ICalComponent.VCALENDAR},
            ),
        )
    )
    if timezone is not None:
        root.append(el(_CALDAV_TIMEZONE, text=timezone))
    elif timezone_id is not None:
        root.append(el(_CALDAV_TIMEZONE_ID, text=timezone_id))
    return serialize_xml(root)


def build_calendar_multiget_xml(
    hrefs: Sequence[str],
    props: Sequence[PropertyTag] | None = None,
) -> bytes:
    """Build a <C:calendar-multiget> REPORT request XML body."""
    root = el(CALDAV_CALENDAR_MULTIGET)
    append_prop_elements(root, _DEFAULT_REPORT_PROPS if props is None else props)
    root.extend(el(DAV_HREF, text=href) for href in hrefs)
    return serialize_xml(root)


def build_report_response(
    multistatus: ReportMultiStatus, *, base_path: str = ""
) -> bytes:
    """Build a 207 Multi-Status XML response body for a REPORT result."""
    responses: list[ET.Element] = []
    for resource in multistatus.responses:
        resp = build_response_element(resource.href, base_path=base_path)
        prop_elems: list[ET.Element] = []
        if multistatus.include_etag:
            prop_elems.append(el(_DAV_GETETAG, text=format_etag(resource.etag)))
        if resource.ics_data is not None:
            prop_elems.append(el(_CALDAV_CALENDAR_DATA, text=resource.ics_data))
        append_propstat(resp, prop_elems, 200)
        responses.append(resp)

    for href in (*multistatus.missing_hrefs, *multistatus.deleted_hrefs):
        responses.append(
            build_response_element(href, status_code=404, base_path=base_path)
        )

    if multistatus.has_more and multistatus.collection_href:
        responses.append(
            build_response_element(
                multistatus.collection_href,
                status_code=507,
                error_child=el(_D(DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS)),
                base_path=base_path,
            )
        )

    return build_multistatus_xml(responses, sync_token=multistatus.sync_token)


def _parse_report_resource(resp: RawMultiStatusResponse) -> ReportResource | None:
    if not resp.href:
        return None
    etag = ""
    ics_data: str | None = None
    is_ok = False
    for ps in resp.propstats:
        if ps.status_code(default=0) == 200:
            is_ok = True
            for prop_elem in ps.props:
                for child in prop_elem:
                    if child.tag == _DAV_GETETAG and child.text:
                        etag = unquote_etag(child.text)
                    elif child.tag == _CALDAV_CALENDAR_DATA:
                        ics_data = child.text or ""
    return (
        ReportResource(href=resp.href, etag=etag, ics_data=ics_data) if is_ok else None
    )


def parse_report_response(xml_bytes: bytes) -> list[ReportResource]:
    """Parse a 207 Multi-Status XML response from a REPORT request.

    Raises:
        ValueError: If the XML is empty, malformed, unsafe, or non-`DAV:multistatus`.
    """
    return [
        resource
        for resp in parse_multistatus(xml_bytes).responses
        if (resource := _parse_report_resource(resp)) is not None
    ]
