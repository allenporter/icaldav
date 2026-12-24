"""Unit tests for CalDAV REPORT Multi-Status XML response generation and parsing."""

import xml.etree.ElementTree as ET

import pytest

from icaldav.engine.models import ReportMultiStatus, ReportResource
from icaldav.xml.namespaces import DAV
from icaldav.xml.report import (
    SyncCollectionPage,
    build_report_response,
    parse_report_response,
    parse_sync_collection_page,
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


def test_parse_sync_collection_page_empty_and_malformed() -> None:
    """Empty, malformed, or whitespace-token payloads return safe defaults."""
    expected = SyncCollectionPage(resources=[], sync_token=None, has_more=False)
    assert parse_sync_collection_page(b"") == expected
    assert parse_sync_collection_page(b"<broken") == expected

    whitespace_tok = b"""<?xml version="1.0" encoding="utf-8"?>
    <d:multistatus xmlns:d="DAV:">
        <d:sync-token>   </d:sync-token>
    </d:multistatus>"""
    assert parse_sync_collection_page(whitespace_tok) == expected


@pytest.mark.parametrize(
    ("resp_href", "collection_url", "expected_has_more"),
    [
        (
            "\n  http://webdav.example.com/work/\n  ",
            "http://webdav.example.com/work/",
            True,
        ),
        ("/work/", "http://example.com/work", True),
        ("/work", "work/", True),
        ("/my%20cal%c3%a9/", "https://example.com/my calé/", True),
        ("/a%2fb/", "https://example.com/a%2Fb/", True),
        ("/a%2Fb/", "https://example.com/a/b/", False),
        ("/a%252Fb/", "https://example.com/a%2Fb/", False),
        ("https://example.com:443/work/", "https://example.com/work/", True),
        ("https://example.com:9443/work/", "https://example.com/work/", False),
        ("https://evil.example/work/", "https://example.com/work/", False),
        ("//work/", "/", False),
        ("/work/", "", False),
        ("/work/", "http://example.com:abc/work/", False),
        ("/work/sub/", "https://example.com/work/", False),
        ("/work/sub/", None, True),
    ],
)
def test_parse_sync_collection_page_507_href_matching(
    resp_href: str,
    collection_url: str | None,
    expected_has_more: bool,
) -> None:
    """RFC 6578 §3.6: 507 truncation matches normalized collection request-URI (without requiring DAV:error)."""
    xml_bytes = f"""<?xml version="1.0" encoding="utf-8"?>
    <d:multistatus xmlns:d="DAV:">
        <d:response>
            <d:href>{resp_href}</d:href>
            <d:status>HTTP/1.1 507 Insufficient Storage</d:status>
        </d:response>
        <d:sync-token>data:,1</d:sync-token>
    </d:multistatus>""".encode()

    page = parse_sync_collection_page(xml_bytes, collection_url=collection_url)
    assert page.has_more is expected_has_more
    assert page.sync_token == "data:,1"


@pytest.mark.parametrize(
    ("response_inner", "collection_url", "expected_has_more"),
    [
        (
            "<d:href>/work/</d:href><d:propstat><d:prop><d:getetag/></d:prop>"
            "<d:status>HTTP/1.1 507 Insufficient Storage</d:status></d:propstat>",
            "/work/",
            False,
        ),
        (
            "<d:href>/work/</d:href><d:status>HTTP/1.1 507 Insufficient Storage</d:status>"
            "<d:status>HTTP/1.1 403 Forbidden</d:status>",
            "/work/",
            False,
        ),
        (
            "<d:href>   </d:href><d:status>HTTP/1.1 507 Insufficient Storage</d:status>",
            None,
            False,
        ),
        (
            "<d:href>/other/</d:href><d:href>/work/</d:href>"
            "<d:status>HTTP/1.1 507 Insufficient Storage</d:status>",
            "/work/",
            True,
        ),
    ],
)
def test_parse_sync_collection_page_507_structure(
    response_inner: str,
    collection_url: str | None,
    expected_has_more: bool,
) -> None:
    """Propstat 507, multi-status, and empty href are ignored; multi-href 507 matches."""
    xml_bytes = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<d:multistatus xmlns:d="DAV:"><d:response>{response_inner}</d:response></d:multistatus>'
    ).encode()
    assert (
        parse_sync_collection_page(xml_bytes, collection_url=collection_url).has_more
        is expected_has_more
    )


def test_report_weak_etag_round_trip() -> None:
    """REPORT XML serialization, parsing, and normalized_etag preserve weak ETags (W/"...")."""
    response_xml = build_report_response(
        ReportMultiStatus(
            responses=[ReportResource(href="/work/event1.ics", etag='W/"weak-1"')]
        )
    )
    assert b'W/"weak-1"' in response_xml
    parsed = parse_report_response(response_xml)
    assert len(parsed) == 1
    assert parsed[0].etag == 'W/"weak-1"'
    assert parsed[0].normalized_etag == 'W/"weak-1"'


def test_parse_report_response_ignores_spoofed_namespaces() -> None:
    """Spoofed multistatus root and non-DAV/CalDAV property namespaces are ignored."""
    spoofed_root = (
        b'<e:multistatus xmlns:e="urn:evil">'
        b"<e:response><e:href>/a.ics</e:href></e:response></e:multistatus>"
    )
    assert parse_report_response(spoofed_root) == []

    xml_bytes = (
        b'<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:e="urn:evil">'
        b"<d:response><d:href>/a.ics</d:href><d:propstat><d:prop>"
        b'<e:getetag>"spoof"</e:getetag>'
        b"<e:calendar-data>SPOOF</e:calendar-data>"
        b'<d:getetag>"real"</d:getetag>'
        b"</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
        b"</d:multistatus>"
    )
    parsed = parse_report_response(xml_bytes)
    assert len(parsed) == 1
    assert parsed[0].etag == "real"
    assert parsed[0].ics_data is None
