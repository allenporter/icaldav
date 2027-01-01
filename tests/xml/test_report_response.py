"""Unit tests for CalDAV REPORT Multi-Status XML response generation and parsing."""

import xml.etree.ElementTree as ET

import pytest

from icaldav.engine.models import ReportMultiStatus, ReportResource
from icaldav.webdav.protocol import DAV
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.sync import (
    WebDavSyncPage,
    parse_sync_collection_page,
)
from icaldav.xml.report import (
    build_report_response,
    parse_report_response,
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
    """Test parse_report_response rejects empty/malformed XML and ignores non-200 responses."""
    with pytest.raises(ValueError, match="Empty XML"):
        parse_report_response(b"")
    with pytest.raises(ValueError, match="Empty XML"):
        parse_report_response(b"   ")
    with pytest.raises(ValueError, match="Invalid XML"):
        parse_report_response(b"<invalid xml payload")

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

    page = parse_sync_collection_page(xml_bytes)
    assert [r.href for r in page.resources] == ["/work/a.ics"]
    assert page.deleted_hrefs == ["/work/del.ics"]
    assert page.sync_token == "data:,2"
    assert page.has_more is False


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

    page = parse_sync_collection_page(xml_bytes)
    assert [r.href for r in page.resources] == ["/work/a.ics"]
    assert page.deleted_hrefs == []
    assert page.sync_token == "data:,2"
    assert page.has_more is True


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
    """Empty/malformed payloads raise ValueError; whitespace sync-token yields None."""
    with pytest.raises(ValueError, match="Empty XML"):
        parse_sync_collection_page(b"")
    with pytest.raises(ValueError, match="Invalid XML"):
        parse_sync_collection_page(b"<broken")

    whitespace_tok = b"""<?xml version="1.0" encoding="utf-8"?>
    <d:multistatus xmlns:d="DAV:">
        <d:sync-token>   </d:sync-token>
    </d:multistatus>"""
    assert parse_sync_collection_page(whitespace_tok) == WebDavSyncPage(
        resources=[], sync_token=None, has_more=False
    )


def test_parse_webdav_sync_collection_page_preserves_null_namespace_props() -> None:
    """RFC 4918 §4.1: null-namespace dead properties are preserved without spoofing DAV:getetag."""
    xml_bytes = (
        b'<d:multistatus xmlns:d="DAV:">'
        b"<d:response><d:href>/work/a.ics</d:href><d:propstat><d:prop>"
        b'<d:getetag>"real-etag"</d:getetag>'
        b'<getetag xmlns="">spoof-etag</getetag>'
        b'<note xmlns="">  raw  </note>'
        b"</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
        b"</d:multistatus>"
    )
    page = parse_sync_collection_page(xml_bytes, collection_url="/work/")
    assert len(page.resources) == 1
    assert page.resources[0].etag == "real-etag"
    assert page.resources[0].properties == {
        PropertyTag("", "getetag"): "spoof-etag",
        PropertyTag("", "note"): "  raw  ",
    }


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
        ("/%7ealice/cal/", "https://example.com/~alice/cal/", True),
        ("/cal/100%/", "https://example.com/cal/100%25/", True),
        ("http://:80/work/", None, False),
        ("http://user@/work/", None, False),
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


@pytest.mark.parametrize(
    ("response_inner", "collection_url", "expected_deleted"),
    [
        (
            "<d:href>/work/del.ics</d:href><d:status>HTTP/1.1 404 Not Found</d:status>",
            "https://example.com/work/",
            ["/work/del.ics"],
        ),
        (
            "<d:href>https://example.com:443/work/del.ics</d:href>"
            "<d:status>HTTP/1.0 404</d:status>",
            "https://example.com/work/",
            ["https://example.com:443/work/del.ics"],
        ),
        (
            "<d:href>/work/a.ics</d:href><d:href>/work/b.ics</d:href>"
            "<d:status>HTTP/1.1 404 Not Found</d:status>",
            "https://example.com/work/",
            ["/work/a.ics", "/work/b.ics"],
        ),
        (
            "<d:href>/work/sub/del.ics</d:href><d:status>HTTP/1.1 404 Not Found</d:status>",
            "https://example.com/work/",
            ["/work/sub/del.ics"],
        ),
        (
            "<d:href>/work/</d:href><d:status>HTTP/1.1 404 Not Found</d:status>",
            "https://example.com/work/",
            [],
        ),
        (
            "<d:href>/personal/del.ics</d:href><d:status>HTTP/1.1 404 Not Found</d:status>",
            "https://example.com/work/",
            [],
        ),
        (
            "<d:href>/workout/del.ics</d:href><d:status>HTTP/1.1 404 Not Found</d:status>",
            "https://example.com/work/",
            [],
        ),
        (
            "<d:href>https://example.com/work/../personal/del.ics</d:href>"
            "<d:status>HTTP/1.1 404 Not Found</d:status>",
            "https://example.com/work/",
            [],
        ),
        (
            "<d:href>/work/%2e%2e/personal/del.ics</d:href>"
            "<d:status>HTTP/1.1 404 Not Found</d:status>",
            "https://example.com/work/",
            [],
        ),
        (
            "<d:href>/work/..%2Fpersonal/del.ics</d:href>"
            "<d:status>HTTP/1.1 404 Not Found</d:status>",
            "https://example.com/work/",
            [],
        ),
        (
            "<d:href>/work/a%2Fb.ics</d:href><d:status>HTTP/1.1 404 Not Found</d:status>",
            "https://example.com/work/",
            [],
        ),
        (
            "<d:href>del.ics</d:href><d:status>HTTP/1.1 404 Not Found</d:status>",
            "https://example.com/work/",
            [],
        ),
        (
            "<d:href>/work/del.ics?foo=bar</d:href><d:status>HTTP/1.1 404 Not Found</d:status>",
            "https://example.com/work/",
            [],
        ),
        (
            "<d:href>/work/del.ics#frag</d:href><d:status>HTTP/1.1 404 Not Found</d:status>",
            "https://example.com/work/",
            [],
        ),
        (
            "<d:href>https://evil.example/work/del.ics</d:href>"
            "<d:status>HTTP/1.1 404 Not Found</d:status>",
            "/work/",
            [],
        ),
        (
            "<d:href>file:///work/del.ics</d:href><d:status>HTTP/1.1 404 Not Found</d:status>",
            "/work/",
            [],
        ),
        (
            "<d:href>//evil.example/work/del.ics</d:href>"
            "<d:status>HTTP/1.1 404 Not Found</d:status>",
            None,
            [],
        ),
        (
            "<d:href>https://evil.example/work/del.ics</d:href>"
            "<d:status>HTTP/1.1 404 Not Found</d:status>",
            "https://example.com/work/",
            [],
        ),
        (
            "<d:href>//work/del.ics</d:href><d:status>HTTP/1.1 404 Not Found</d:status>",
            "/work/",
            [],
        ),
        (
            "<d:href>http://example.com:abc/work/del.ics</d:href>"
            "<d:status>HTTP/1.1 404 Not Found</d:status>",
            None,
            [],
        ),
        (
            "<d:href>http://[bad/work/del.ics</d:href>"
            "<d:status>HTTP/1.1 404 Not Found</d:status>",
            "http://example.com/work/",
            [],
        ),
        (
            "<d:href>/work/del.ics</d:href><d:status>HTTP/1.1 404 Not Found</d:status>",
            "",
            [],
        ),
        (
            "<d:href>/work/live.ics</d:href><d:propstat><d:prop><d:getetag/></d:prop>"
            "<d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>",
            "https://example.com/work/",
            [],
        ),
        (
            "<d:href>/work/bad.ics</d:href><d:status>HTTP/1.1 404 Not Found</d:status>"
            "<d:status>HTTP/1.1 403 Forbidden</d:status>",
            "https://example.com/work/",
            [],
        ),
        (
            "<d:href>/work/sub/</d:href><d:status>HTTP/1.1 403 Forbidden</d:status>",
            "https://example.com/work/",
            [],
        ),
        (
            "<d:href>   </d:href><d:status>HTTP/1.1 404 Not Found</d:status>",
            None,
            [],
        ),
        (
            "<d:href>/dav/cal/admin%40example.org/work/del.ics</d:href>"
            "<d:status>HTTP/1.1 404 Not Found</d:status>",
            "http://example.com/dav/cal/admin@example.org/work/",
            ["/dav/cal/admin%40example.org/work/del.ics"],
        ),
    ],
)
def test_parse_sync_collection_page_deleted_hrefs(
    response_inner: str,
    collection_url: str | None,
    expected_deleted: list[str],
) -> None:
    """RFC 6578 §3.2: only direct 404 responses with valid compatible hrefs emit deleted_hrefs."""
    xml_bytes = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<d:multistatus xmlns:d="DAV:"><d:response>{response_inner}</d:response></d:multistatus>'
    ).encode()
    page = parse_sync_collection_page(xml_bytes, collection_url=collection_url)
    assert page.deleted_hrefs == expected_deleted
    assert page.resources == []
    assert page.has_more is False


def test_parse_sync_collection_page_mixed_200_and_404_propstat_not_deleted() -> None:
    """RFC 6578 §3.9: a 200 propstat paired with a 404 propstat is a changed item, not deleted."""
    xml_bytes = b"""<?xml version="1.0" encoding="utf-8"?>
    <d:multistatus xmlns:d="DAV:" xmlns:r="urn:ns.example.com:boxschema">
        <d:response>
            <d:href>/work/event1.ics</d:href>
            <d:propstat>
                <d:prop><d:getetag>"e2"</d:getetag></d:prop>
                <d:status>HTTP/1.1 200 OK</d:status>
            </d:propstat>
            <d:propstat>
                <d:prop><r:bigbox/></d:prop>
                <d:status>HTTP/1.1 404 Not Found</d:status>
            </d:propstat>
        </d:response>
    </d:multistatus>"""
    page = parse_sync_collection_page(xml_bytes, collection_url="/work/")
    assert [r.href for r in page.resources] == ["/work/event1.ics"]
    assert page.deleted_hrefs == []


def test_parse_sync_collection_page_hybrid_200_propstat_and_direct_404_not_deleted() -> (
    None
):
    """Malformed response combining a 200 propstat with a direct 404 status is not deleted."""
    xml_bytes = b"""<?xml version="1.0" encoding="utf-8"?>
    <d:multistatus xmlns:d="DAV:">
        <d:response>
            <d:href>/work/event1.ics</d:href>
            <d:propstat>
                <d:prop><d:getetag>"e2"</d:getetag></d:prop>
                <d:status>HTTP/1.1 200 OK</d:status>
            </d:propstat>
            <d:status>HTTP/1.1 404 Not Found</d:status>
        </d:response>
    </d:multistatus>"""
    page = parse_sync_collection_page(xml_bytes, collection_url="/work/")
    assert [r.href for r in page.resources] == ["/work/event1.ics"]
    assert page.deleted_hrefs == []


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
    """Spoofed multistatus root raises ValueError; non-DAV/CalDAV property namespaces are ignored."""
    spoofed_root = (
        b'<e:multistatus xmlns:e="urn:evil">'
        b"<e:response><e:href>/a.ics</e:href></e:response></e:multistatus>"
    )
    with pytest.raises(ValueError, match="Expected root tag"):
        parse_report_response(spoofed_root)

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
