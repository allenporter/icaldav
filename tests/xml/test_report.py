"""Unit tests for CalDAV REPORT XML request/response building and parsing."""

import xml.etree.ElementTree as ET

import pytest

from icaldav.engine.models import (
    CalendarMultigetQuery,
    CalendarQuery,
    ReportMultiStatus,
    ReportResource,
)
from icaldav.xml.namespaces import DAV
from icaldav.xml.report import (
    build_calendar_multiget_xml,
    build_calendar_query_xml,
    build_report_response,
    parse_calendar_multiget,
    parse_calendar_query,
    parse_principal_property_search,
    parse_report_response,
    parse_sync_collection,
    parse_sync_collection_response,
)


def test_build_and_parse_calendar_query() -> None:
    """Test building and parsing a calendar-query REPORT XML body."""
    xml_bytes = build_calendar_query_xml(
        component="VEVENT",
        time_start="20260701T000000Z",
        time_end="20260801T000000Z",
        props=["getetag", "calendar-data"],
    )
    assert b"calendar-query" in xml_bytes
    assert b"20260701T000000Z" in xml_bytes

    req = parse_calendar_query(xml_bytes)
    assert isinstance(req, CalendarQuery)
    prop_names = [p.name for p in req.props]
    assert "getetag" in prop_names
    assert "calendar-data" in prop_names
    assert req.comp_filter.name == "VCALENDAR"
    assert len(req.comp_filter.comp_filters) == 1
    vevent_filter = req.comp_filter.comp_filters[0]
    assert vevent_filter.name == "VEVENT"
    assert vevent_filter.time_range is not None
    assert vevent_filter.time_range.start == "20260701T000000Z"
    assert vevent_filter.time_range.end == "20260801T000000Z"


def test_parse_calendar_query_invalid() -> None:
    """Test parse_calendar_query raises ValueError when missing required filter."""
    invalid_xml = b"""<?xml version="1.0" encoding="utf-8"?>
    <c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">
        <d:prop><d:getetag/></d:prop>
    </c:calendar-query>
    """
    with pytest.raises(ValueError, match="missing required"):
        parse_calendar_query(invalid_xml)


def test_build_and_parse_calendar_multiget() -> None:
    """Test building and parsing a calendar-multiget REPORT XML body."""
    hrefs = ["/work/event1.ics", "/work/event2.ics"]
    xml_bytes = build_calendar_multiget_xml(hrefs=hrefs)
    assert b"calendar-multiget" in xml_bytes
    assert b"/work/event1.ics" in xml_bytes

    req = parse_calendar_multiget(xml_bytes)
    assert isinstance(req, CalendarMultigetQuery)
    assert req.hrefs == hrefs
    prop_names = [p.name for p in req.props]
    assert "getetag" in prop_names
    assert "calendar-data" in prop_names


def test_parse_principal_property_search() -> None:
    """Test parsing a principal-property-search REPORT XML request."""
    search_xml = b"""<?xml version="1.0" encoding="utf-8"?>
    <d:principal-property-search xmlns:d="DAV:">
        <d:property-search>
            <d:prop><d:displayname/></d:prop>
            <d:match>bernard</d:match>
        </d:property-search>
    </d:principal-property-search>
    """
    req = parse_principal_property_search(search_xml)
    assert len(req.criteria) == 1
    assert req.criteria[0].prop_tag == "displayname"
    assert req.criteria[0].match == "bernard"

    assert parse_principal_property_search(b"").criteria == []


def test_parse_calendar_query_prop_and_param_filters() -> None:
    """Parse nested comp-filter, is-not-defined, prop-filter, param-filter, and text-match."""
    xml_bytes = b"""<?xml version="1.0" encoding="utf-8"?>
    <c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">
        <d:prop><c:calendar-data/></d:prop>
        <c:filter>
            <c:comp-filter name="VCALENDAR">
                <c:comp-filter name="VTODO"><c:is-not-defined/></c:comp-filter>
                <c:comp-filter name="VEVENT">
                    <c:prop-filter name="ATTENDEE">
                        <c:text-match collation="i;octet" negate-condition="yes">bob</c:text-match>
                        <c:param-filter name="PARTSTAT">
                            <c:text-match>ACCEPTED</c:text-match>
                        </c:param-filter>
                    </c:prop-filter>
                </c:comp-filter>
            </c:comp-filter>
        </c:filter>
    </c:calendar-query>
    """
    req = parse_calendar_query(xml_bytes)
    assert len(req.comp_filter.comp_filters) == 2
    vtodo_f, vevent_f = req.comp_filter.comp_filters
    assert vtodo_f.name == "VTODO" and vtodo_f.is_not_defined is True
    assert len(vevent_f.prop_filters) == 1
    pf = vevent_f.prop_filters[0]
    assert pf.name == "ATTENDEE"
    assert pf.text_match is not None
    assert pf.text_match.text == "bob"
    assert pf.text_match.collation == "i;octet"
    assert pf.text_match.negate_condition is True
    assert len(pf.param_filters) == 1
    assert pf.param_filters[0].name == "PARTSTAT"
    assert pf.param_filters[0].text_match is not None
    assert pf.param_filters[0].text_match.text == "ACCEPTED"


@pytest.mark.parametrize(
    "filter_inner",
    [
        '<c:comp-filter name="VCALENDAR"><c:comp-filter/></c:comp-filter>',
        '<c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:is-not-defined/><c:comp-filter name="VALARM"/></c:comp-filter></c:comp-filter>',
        '<c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:time-range start="20260701T000000Z"/><c:time-range end="20260801T000000Z"/></c:comp-filter></c:comp-filter>',
        '<c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:prop-filter name="UID"><c:is-not-defined/><c:text-match>a</c:text-match></c:prop-filter></c:comp-filter></c:comp-filter>',
        '<c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:prop-filter name="DTSTART"><c:time-range start="20260701T000000Z"/><c:text-match>2026</c:text-match></c:prop-filter></c:comp-filter></c:comp-filter>',
        '<c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:prop-filter name="UID"><c:text-match>a</c:text-match><c:text-match>b</c:text-match></c:prop-filter></c:comp-filter></c:comp-filter>',
        '<c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:prop-filter name="UID"><c:text-match negate-condition="maybe">a</c:text-match></c:prop-filter></c:comp-filter></c:comp-filter>',
        '<c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT"><c:prop-filter name="ATTENDEE"><c:param-filter name="CN"><c:is-not-defined/><c:is-not-defined/></c:param-filter></c:prop-filter></c:comp-filter></c:comp-filter>',
    ],
    ids=[
        "missing-comp-name",
        "comp-is-not-defined-with-child",
        "comp-duplicate-time-range",
        "prop-is-not-defined-with-text-match",
        "prop-time-range-with-text-match",
        "prop-duplicate-text-match",
        "invalid-negate-condition",
        "param-duplicate-is-not-defined",
    ],
)
def test_parse_calendar_query_rejects_malformed_filters(filter_inner: str) -> None:
    """RFC 4791 §9.7: malformed or duplicate filter child elements raise ValueError."""
    xml_bytes = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
        f"<d:prop><d:getetag/></d:prop><c:filter>{filter_inner}</c:filter>"
        "</c:calendar-query>"
    ).encode()
    with pytest.raises(ValueError):
        parse_calendar_query(xml_bytes)


@pytest.mark.parametrize(
    "parser",
    [
        parse_calendar_query,
        parse_calendar_multiget,
        parse_principal_property_search,
        parse_sync_collection,
    ],
)
def test_report_parsers_convert_parse_error_to_value_error(parser) -> None:
    """Malformed XML raises ValueError instead of leaking ET.ParseError."""
    with pytest.raises(ValueError, match="Invalid XML"):
        parser(b"<unclosed")


def test_build_and_parse_report_response() -> None:
    """Test building a 207 Multi-Status response with resources and missing hrefs, and parsing it."""
    resources = [
        ReportResource(
            href="/work/event1.ics",
            etag='"etag-123"',
            ics_data="BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:1\r\nEND:VEVENT\r\nEND:VCALENDAR",
        )
    ]
    missing = ["/work/missing.ics"]

    response_xml = build_report_response(
        ReportMultiStatus(responses=resources, missing_hrefs=missing)
    )
    assert b"multistatus" in response_xml
    assert b"/work/event1.ics" in response_xml
    assert b"404 Not Found" in response_xml

    parsed = parse_report_response(response_xml)
    assert len(parsed) == 1
    assert parsed[0].href == "/work/event1.ics"
    assert parsed[0].etag == "etag-123"
    assert parsed[0].ics_data is not None
    assert "UID:1" in parsed[0].ics_data


def test_parse_report_response_edge_cases() -> None:
    """Test parse_report_response with empty XML, malformed XML, and non-200 responses."""
    # Empty bytes
    assert parse_report_response(b"") == []
    assert parse_report_response(b"   ") == []

    # Malformed XML
    assert parse_report_response(b"<invalid xml payload") == []

    # XML with non-200 propstat whose reason phrase contains "200"
    false_200_xml = b"""<?xml version="1.0" encoding="utf-8"?>
    <d:multistatus xmlns:d="DAV:">
        <d:response>
            <d:href>/work/error200.ics</d:href>
            <d:propstat>
                <d:status>HTTP/1.1 404 Error 200</d:status>
            </d:propstat>
        </d:response>
    </d:multistatus>
    """
    assert parse_report_response(false_200_xml) == []

    # XML with non-200 propstat only
    non_200_xml = b"""<?xml version="1.0" encoding="utf-8"?>
    <d:multistatus xmlns:d="DAV:">
        <d:response>
            <d:href>/work/missing.ics</d:href>
            <d:propstat>
                <d:status>HTTP/1.1 404 Not Found</d:status>
            </d:propstat>
        </d:response>
    </d:multistatus>
    """
    assert parse_report_response(non_200_xml) == []


def test_parse_report_response_multi_propstat() -> None:
    """Test that a trailing 404 propstat does not clobber a valid 200 propstat."""
    multi_propstat_xml = b"""<?xml version="1.0" encoding="utf-8"?>
    <d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
        <d:response>
            <d:href>/work/event1.ics</d:href>
            <d:propstat>
                <d:prop>
                    <d:getetag>"etag-abc"</d:getetag>
                    <c:calendar-data>BEGIN:VCALENDAR\r\nUID:abc\r\nEND:VCALENDAR</c:calendar-data>
                </d:prop>
                <d:status>HTTP/1.1 200 OK</d:status>
            </d:propstat>
            <d:propstat>
                <d:prop>
                    <d:Schedule-Tag/>
                </d:prop>
                <d:status>HTTP/1.1 404 Not Found</d:status>
            </d:propstat>
        </d:response>
    </d:multistatus>
    """
    parsed = parse_report_response(multi_propstat_xml)
    assert len(parsed) == 1
    assert parsed[0].href == "/work/event1.ics"
    assert parsed[0].etag == "etag-abc"
    assert parsed[0].ics_data is not None
    assert "UID:abc" in parsed[0].ics_data


def test_build_report_response_direct_404_for_deleted_hrefs() -> None:
    """RFC 6578 §3.5.2 & RFC 4791 §7.9: deleted/missing hrefs emit direct 404 status without propstat."""
    ir = ReportMultiStatus(
        responses=[ReportResource(href="/work/a.ics", etag="e1", ics_data=None)],
        deleted_hrefs=["/work/del.ics"],
        sync_token="data:,2",
    )
    xml_bytes = build_report_response(ir)
    root = ET.fromstring(xml_bytes)
    by_href = {
        r.findtext(f"{{{DAV}}}href"): r for r in root.findall(f"{{{DAV}}}response")
    }
    assert set(by_href) == {"/work/a.ics", "/work/del.ics"}

    tomb = by_href["/work/del.ics"]
    assert tomb.findall(f"{{{DAV}}}propstat") == []
    assert tomb.findtext(f"{{{DAV}}}status") == "HTTP/1.1 404 Not Found"

    parsed_res, parsed_tok = parse_sync_collection_response(xml_bytes)
    assert [r.href for r in parsed_res] == ["/work/a.ics"]
    assert parsed_tok == "data:,2"


def test_build_report_response_507_when_truncated() -> None:
    """RFC 6578 §3.7: truncated sync emits 507 collection response with number-of-matches-within-limits."""
    ir = ReportMultiStatus(
        responses=[ReportResource(href="/work/a.ics", etag="e1", ics_data=None)],
        sync_token="data:,2",
        has_more=True,
        collection_href="/work/",
    )
    xml_bytes = build_report_response(ir)
    root = ET.fromstring(xml_bytes)
    by_href = {
        r.findtext(f"{{{DAV}}}href"): r for r in root.findall(f"{{{DAV}}}response")
    }
    assert set(by_href) == {"/work/a.ics", "/work/"}

    trunc = by_href["/work/"]
    assert trunc.findall(f"{{{DAV}}}propstat") == []
    assert trunc.findtext(f"{{{DAV}}}status") == "HTTP/1.1 507 Insufficient Storage"
    assert (
        trunc.find(f"{{{DAV}}}error/{{{DAV}}}number-of-matches-within-limits")
        is not None
    )

    parsed_res, parsed_tok = parse_sync_collection_response(xml_bytes)
    assert [r.href for r in parsed_res] == ["/work/a.ics"]
    assert parsed_tok == "data:,2"


def test_build_report_response_omits_507_when_not_truncated() -> None:
    """Non-truncated sync-collection response omits the 507 collection entry."""
    ir = ReportMultiStatus(
        responses=[ReportResource(href="/work/a.ics", etag="e1", ics_data=None)],
        sync_token="data:,3",
        has_more=False,
        collection_href="/work/",
    )
    root = ET.fromstring(build_report_response(ir))
    assert [
        r.findtext(f"{{{DAV}}}href") for r in root.findall(f"{{{DAV}}}response")
    ] == ["/work/a.ics"]
