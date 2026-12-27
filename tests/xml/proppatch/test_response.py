"""Unit tests for PROPPATCH XML response building and parsing."""

import xml.etree.ElementTree as ET

import pytest

from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.namespaces import DAV, qname
from icaldav.webdav.xml.proppatch import (
    build_proppatch_response_xml,
    parse_proppatch_response,
)


def test_build_and_parse_successful_proppatch_response() -> None:
    """Test 200 OK Multi-Status PROPPATCH response."""
    tag1 = PropertyTag(DAV, "displayname")
    tag2 = PropertyTag("http://example.com/ns", "custom")

    xml_bytes = build_proppatch_response_xml("/work/", [tag1, tag2])
    assert b"200 OK" in xml_bytes

    parsed = parse_proppatch_response(xml_bytes)
    assert parsed[tag1] == 200
    assert parsed[tag2] == 200


def test_build_and_parse_failed_proppatch_response() -> None:
    """Test atomic failure (403 Forbidden + 424 Failed Dependency) response."""
    tag_protected = PropertyTag(DAV, "getetag")
    tag_ok = PropertyTag(DAV, "displayname")

    xml_bytes = build_proppatch_response_xml(
        "/work/event.ics",
        ok_props=[tag_ok],
        failed_props={tag_protected: 403},
    )
    assert b"403 Forbidden" in xml_bytes
    assert b"424 Failed Dependency" in xml_bytes

    parsed = parse_proppatch_response(xml_bytes)
    assert parsed[tag_protected] == 403
    assert parsed[tag_ok] == 424

    root = ET.fromstring(xml_bytes)
    err_elems = root.findall(
        f".//{qname(DAV, 'error')}/{qname(DAV, 'cannot-modify-protected-property')}"
    )
    assert len(err_elems) == 1


@pytest.mark.parametrize(
    ("xml_bytes", "match"),
    [
        (b"", "Empty XML"),
        (b"<broken", "Invalid XML"),
        (
            b'<e:multistatus xmlns:e="urn:evil"><e:response><e:href>/a</e:href></e:response></e:multistatus>',
            "Expected root tag",
        ),
        (b'<d:multistatus xmlns:d="DAV:"/>', "exactly one DAV:response"),
        (
            b'<d:multistatus xmlns:d="DAV:">'
            b"<d:response><d:propstat><d:prop><d:displayname/></d:prop>"
            b"<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
            b"</d:multistatus>",
            "exactly one DAV:href",
        ),
        (
            b'<d:multistatus xmlns:d="DAV:">'
            b"<d:response><d:href>/a</d:href><d:href>/b</d:href><d:propstat><d:prop><d:displayname/></d:prop>"
            b"<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
            b"</d:multistatus>",
            "exactly one DAV:href",
        ),
        (
            b'<d:multistatus xmlns:d="DAV:">'
            b"<d:response><d:href>/a</d:href><d:propstat><d:prop><d:displayname/></d:prop>"
            b"<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
            b"<d:response><d:href>/b</d:href><d:propstat><d:prop><d:displayname/></d:prop>"
            b"<d:status>HTTP/1.1 403 Forbidden</d:status></d:propstat></d:response>"
            b"</d:multistatus>",
            "exactly one DAV:response",
        ),
    ],
    ids=[
        "empty",
        "malformed",
        "spoofed-multistatus-ns",
        "empty-multistatus",
        "missing-href",
        "multiple-hrefs",
        "multiple-responses",
    ],
)
def test_parse_proppatch_response_rejects_invalid_envelopes(
    xml_bytes: bytes,
    match: str,
) -> None:
    """Empty, malformed, spoofed-root, missing/multiple-href, and multi-response bodies raise ValueError."""
    with pytest.raises(ValueError, match=match):
        parse_proppatch_response(xml_bytes)


def test_parse_proppatch_response_no_default_200_and_preserves_null_namespace() -> None:
    """Missing/invalid/duplicate `<DAV:status>` yields 0 (not 200) and preserves `xmlns=""` properties."""
    xml_bytes = (
        b'<d:multistatus xmlns:d="DAV:">'
        b"<d:response><d:href>/a</d:href>"
        b'<d:propstat><d:prop><d:displayname/><foo xmlns=""/></d:prop></d:propstat>'
        b"<d:propstat><d:prop><d:getetag/></d:prop><d:status>BAD</d:status></d:propstat>"
        b"<d:propstat><d:prop><d:owner/></d:prop>"
        b"<d:status>HTTP/1.1 200 OK</d:status><d:status/></d:propstat>"
        b"</d:response></d:multistatus>"
    )
    assert parse_proppatch_response(xml_bytes) == {
        PropertyTag(DAV, "displayname"): 0,
        PropertyTag("", "foo"): 0,
        PropertyTag(DAV, "getetag"): 0,
        PropertyTag(DAV, "owner"): 0,
    }
