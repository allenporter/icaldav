"""Unit tests for CalDAV REPORT Multi-Status XML response generation and parsing."""

import xml.etree.ElementTree as ET

from icaldav.engine.models import ReportMultiStatus
from icaldav.store.types import ReportResource
from icaldav.xml.namespaces import DAV
from icaldav.xml.report.response import (
    build_report_response,
    parse_report_response,
    parse_sync_collection_response,
)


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

    response_xml = build_report_response(resources=resources, missing_hrefs=missing)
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


def test_build_report_response_direct_404_and_507_truncation() -> None:
    """RFC 6578 §3.5.2 & §3.7: tombstones use direct 404 status and truncated sync emits 507 collection entry."""
    ir = ReportMultiStatus(
        responses=[ReportResource(href="/work/a.ics", etag="e1", ics_data=None)],
        deleted_hrefs=["/work/del.ics"],
        sync_token="data:,2",
        has_more=True,
        collection_href="/work/",
    )
    xml_bytes = build_report_response(ir)
    root = ET.fromstring(xml_bytes)
    responses = root.findall(f"{{{DAV}}}response")
    assert len(responses) == 3

    by_href = {r.findtext(f"{{{DAV}}}href"): r for r in responses}
    # Tombstone: direct 404 status, zero propstats
    tomb = by_href["/work/del.ics"]
    assert tomb.findall(f"{{{DAV}}}propstat") == []
    assert tomb.findtext(f"{{{DAV}}}status") == "HTTP/1.1 404 Not Found"

    # Truncated collection: direct 507 status + number-of-matches-within-limits error, zero propstats
    trunc = by_href["/work/"]
    assert trunc.findall(f"{{{DAV}}}propstat") == []
    assert trunc.findtext(f"{{{DAV}}}status") == "HTTP/1.1 507 Insufficient Storage"
    assert (
        trunc.find(f"{{{DAV}}}error/{{{DAV}}}number-of-matches-within-limits")
        is not None
    )

    # Client parser cleanly skips 404 and 507 entries while preserving 200 resources and sync_token
    parsed_res, parsed_tok = parse_sync_collection_response(xml_bytes)
    assert [r.href for r in parsed_res] == ["/work/a.ics"]
    assert parsed_tok == "data:,2"

    # Non-truncated response emits no 507 entry
    ir_done = ReportMultiStatus(
        responses=[ReportResource(href="/work/a.ics", etag="e1", ics_data=None)],
        sync_token="data:,3",
        has_more=False,
        collection_href="/work/",
    )
    root_done = ET.fromstring(build_report_response(ir_done))
    assert [
        r.findtext(f"{{{DAV}}}href") for r in root_done.findall(f"{{{DAV}}}response")
    ] == ["/work/a.ics"]
