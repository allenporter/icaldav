"""Unit tests for the shared low-level `<DAV:multistatus>` XML parser."""

import pytest

from icaldav.webdav.xml.multistatus import parse_multistatus
from icaldav.webdav.xml.namespaces import DAV, qname


def test_parse_multistatus_ignores_spoofed_namespaces() -> None:
    """Spoofed root is rejected; spoofed structural children outside `DAV:` are ignored."""
    spoofed_root = (
        b'<e:multistatus xmlns:e="urn:evil">'
        b"<e:response><e:href>/x</e:href></e:response>"
        b"</e:multistatus>"
    )
    with pytest.raises(ValueError, match="Expected root tag"):
        parse_multistatus(spoofed_root)

    mixed = (
        b'<d:multistatus xmlns:d="DAV:" xmlns:e="urn:evil">'
        b"<e:response><d:href>/ignored</d:href></e:response>"
        b"<e:sync-token>spoof-tok</e:sync-token>"
        b"<d:response>"
        b"<e:href>/spoof</e:href>"
        b"<d:href>/real</d:href>"
        b"<e:status>HTTP/1.1 507 Insufficient Storage</e:status>"
        b"<d:status>HTTP/1.1 404 Not Found</d:status>"
        b"<e:propstat><d:status>HTTP/1.1 200 OK</d:status></e:propstat>"
        b"<d:propstat>"
        b"<e:status>HTTP/1.1 403 Forbidden</e:status>"
        b"<d:status>HTTP/1.1 200 OK</d:status>"
        b"<e:prop><d:getetag>bad</d:getetag></e:prop>"
        b"<d:prop><d:getetag>ok</d:getetag></d:prop>"
        b"</d:propstat>"
        b"</d:response>"
        b"<d:sync-token>real-tok</d:sync-token>"
        b"</d:multistatus>"
    )
    parsed = parse_multistatus(mixed)
    assert parsed.sync_token == "real-tok"
    assert len(parsed.responses) == 1
    resp = parsed.responses[0]
    assert resp.hrefs == ("/real",)
    assert resp.href == "/real"
    assert resp.status_texts == ("HTTP/1.1 404 Not Found",)
    assert len(resp.propstats) == 1
    ps = resp.propstats[0]
    assert ps.status_texts == ("HTTP/1.1 200 OK",)
    assert ps.status_code(default=0) == 200
    assert len(ps.props) == 1
    assert ps.props[0].findtext(qname(DAV, "getetag")) == "ok"


@pytest.mark.parametrize(
    ("payload", "match"),
    [
        (b"", "Empty XML"),
        (b"   \n  ", "Empty XML"),
        (b"<d:multistatus", "Invalid XML"),
        (b'<!DOCTYPE d><d:multistatus xmlns:d="DAV:"/>', "DOCTYPE"),
        (b'<d:prop xmlns:d="DAV:"/>', "Expected root tag"),
    ],
    ids=["empty", "whitespace", "malformed", "doctype", "wrong-root"],
)
def test_parse_multistatus_rejects_invalid_envelopes(
    payload: bytes, match: str
) -> None:
    """RFC 4918 §8.2: empty, malformed, DTD-bearing, or wrong-root Multi-Status raises ValueError."""
    with pytest.raises(ValueError, match=match):
        parse_multistatus(payload)


def test_parse_multistatus_preserves_empty_and_duplicate_statuses_and_strict_hrefs() -> (
    None
):
    """Empty, duplicate, and nested `<DAV:status>` entries are preserved as None; nested `<DAV:href>` and `<DAV:sync-token>` are ignored."""
    xml_bytes = (
        b'<d:multistatus xmlns:d="DAV:">'
        b"<d:response>"
        b"<d:href>/a<d:x/>/b</d:href>"
        b"<d:href>   </d:href>"
        b"<d:status>HTTP/1.1 507 <d:x/>Insufficient Storage</d:status>"
        b"<d:status/>"
        b"<d:propstat>"
        b"<d:status>HTTP/1.1 200 OK</d:status>"
        b"<d:status/>"
        b"<d:prop><d:displayname>X</d:displayname></d:prop>"
        b"</d:propstat>"
        b"<d:propstat>"
        b"<d:status>HTTP/1.1 404 <d:x/>Not Found</d:status>"
        b"<d:prop><d:getetag/></d:prop>"
        b"</d:propstat>"
        b"</d:response>"
        b"<d:sync-token>bad<d:x/></d:sync-token>"
        b"<d:sync-token>data:,2</d:sync-token>"
        b"</d:multistatus>"
    )
    parsed = parse_multistatus(xml_bytes)
    assert parsed.sync_token == "data:,2"
    resp = parsed.responses[0]
    assert resp.hrefs == ()
    assert resp.href == ""
    assert resp.status_texts == (None, None)
    assert resp.propstats[0].status_texts == ("HTTP/1.1 200 OK", None)
    assert resp.propstats[0].status_code(default=0) == 0
    assert resp.propstats[1].status_texts == (None,)
    assert resp.propstats[1].status_code(default=0) == 0
