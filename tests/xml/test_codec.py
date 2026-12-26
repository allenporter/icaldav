"""Unit tests for shared XML codec primitives."""

import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta, timezone
from typing import Any
from unittest.mock import patch

import pytest

from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml import codec as webdav_codec
from icaldav.webdav.xml.codec import (
    MAX_XML_DEPTH,
    _expat_to_clark,
    append_prop_elements,
    append_propstat,
    assert_element_only,
    assert_empty_element,
    decode_infoset,
    encode_infoset,
    extract_plain_text_property_value,
    format_etag,
    format_http_date,
    format_http_status,
    is_infoset_value,
    optional_single_child,
    parse_clark_tag,
    parse_http_status,
    parse_property_tag,
    parse_root_tag,
    parse_xml,
    parse_xml_tolerant,
    peek_root_tag,
    qname_tag,
    require_single_child,
    serialize_xml,
    strip_infoset_prefix,
    unquote_etag,
)
from icaldav.webdav.xml.namespaces import DAV, DAV_RESPONSE, qname


def test_clark_tag_round_trip_and_errors() -> None:
    """Test parse_clark_tag and qname_tag for qualified, default-ns, and invalid tags."""
    tag = PropertyTag(DAV, "getetag")
    clark = f"{{{DAV}}}getetag"
    assert qname_tag(tag) == clark
    assert parse_clark_tag(clark) == tag
    assert parse_clark_tag("getetag", default_ns=DAV) == tag

    with pytest.raises(ValueError, match="namespace-qualified"):
        parse_clark_tag("getetag")
    with pytest.raises(ValueError, match="Invalid Clark-notation"):
        parse_clark_tag("{}getetag")
    with pytest.raises(ValueError, match="Invalid Clark-notation"):
        parse_clark_tag(f"{{{DAV}}}")


def test_parse_property_tag_and_qname_tag_null_namespace() -> None:
    """parse_property_tag and qname_tag round-trip null-namespace tags without xmlns:ns=""."""
    null_tag = PropertyTag("", "nonamespace")
    assert parse_property_tag("nonamespace") == null_tag
    assert parse_property_tag(f"{{{DAV}}}displayname") == PropertyTag(
        DAV, "displayname"
    )
    assert qname_tag(null_tag) == "nonamespace"
    assert qname_tag(PropertyTag(DAV, "displayname")) == f"{{{DAV}}}displayname"

    for bad in ("", "{}foo", f"{{{DAV}}}", "{unclosed", "a}b", "foo{bar"):
        with pytest.raises(ValueError):
            parse_property_tag(bad)


def test_parse_xml_strict_and_tolerant() -> None:
    """Test parse_xml, parse_xml_tolerant, parse_root_tag, and serialize_xml."""
    raw = b'<d:propfind xmlns:d="DAV:"/>'
    root = parse_xml(raw, expected_root=qname(DAV, "propfind"))
    assert root.tag == qname(DAV, "propfind")
    assert parse_xml(b"  ", allow_empty=True) is None
    assert parse_root_tag(raw) == qname(DAV, "propfind")
    assert parse_root_tag(b"<plain/>") == "plain"
    assert parse_root_tag(b"<bad") == ""
    assert parse_root_tag(b"") == ""

    with pytest.raises(ValueError, match="Empty XML"):
        parse_xml(b"")
    with pytest.raises(ValueError, match="Invalid XML"):
        parse_xml(b"<bad")
    with pytest.raises(ValueError, match="Expected root tag"):
        parse_xml(raw, expected_root=qname(DAV, "acl"))

    assert parse_xml_tolerant(b"") is None
    assert parse_xml_tolerant(b"<bad") is None
    assert parse_xml_tolerant(raw, expected_root=qname(DAV, "acl")) is None
    assert parse_xml_tolerant(raw, expected_root="propfind") is None
    assert parse_xml_tolerant(raw, expected_root=qname("urn:evil", "propfind")) is None
    assert parse_xml_tolerant(raw, expected_root=qname(DAV, "propfind")) is not None
    assert serialize_xml(root).startswith(b"<?xml version='1.0' encoding='utf-8'?>")


def test_format_http_date_normalizes_to_gmt() -> None:
    """format_http_date formats naive UTC and offset-aware datetimes as IMF-fixdate GMT."""
    naive_utc = datetime(2026, 12, 24, 16, 37, 16, tzinfo=UTC).replace(tzinfo=None)
    aware_plus_two = datetime(
        2026, 12, 24, 18, 37, 16, tzinfo=timezone(timedelta(hours=2))
    )
    aware_utc = datetime(2026, 12, 24, 16, 37, 16, tzinfo=UTC)
    expected = "Thu, 24 Dec 2026 16:37:16 GMT"
    assert format_http_date(naive_utc) == expected
    assert format_http_date(aware_plus_two) == expected
    assert format_http_date(aware_utc) == expected


def test_http_status_format_and_parse() -> None:
    """Test format_http_status and parse_http_status across standard and edge inputs."""
    assert format_http_status(200) == "HTTP/1.1 200 OK"
    assert format_http_status(403) == "HTTP/1.1 403 Forbidden"
    assert format_http_status(404) == "HTTP/1.1 404 Not Found"
    assert format_http_status(424) == "HTTP/1.1 424 Failed Dependency"
    assert format_http_status(507) == "HTTP/1.1 507 Insufficient Storage"
    assert format_http_status(999) == "HTTP/1.1 999 Error"

    assert parse_http_status("HTTP/1.1 403 Forbidden") == 403
    assert parse_http_status("HTTP/1.1 404 Error 200") == 404
    assert parse_http_status("HTTP/1.1 ²⁰⁰ OK", default=0) == 0
    assert parse_http_status(None, default=0) == 0
    assert parse_http_status("INVALID", default=200) == 200


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("abc", '"abc"'),
        ('"abc"', '"abc"'),
        ('  "abc"  ', '"abc"'),
        ("", '""'),
        ('""', '""'),
        ('W/"abc"', 'W/"abc"'),
        ('  W/"abc"  ', 'W/"abc"'),
        ('W/""', 'W/""'),
        ("*", '"*"'),
        ('"*"', '"*"'),
    ],
)
def test_format_etag_valid(raw: str, expected: str) -> None:
    """format_etag wraps opaque tags and preserves valid strong and weak ETags."""
    assert format_etag(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["W/abc", 'W/"', 'W/"abc', 'W/"a"b"', '"a"b"', '"', 'w/"abc"'],
)
def test_format_etag_rejects_malformed(raw: str) -> None:
    """format_etag rejects unquoted W/ indicators and malformed quotes."""
    with pytest.raises(ValueError, match="Invalid ETag"):
        format_etag(raw)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ('"abc"', "abc"),
        ('  "abc"  ', "abc"),
        ("abc", "abc"),
        ('""', ""),
        ("", ""),
        ('W/"abc"', 'W/"abc"'),
        ('  W/"abc"  ', 'W/"abc"'),
        ('W/""', 'W/""'),
        ('"a"b"', '"a"b"'),
    ],
)
def test_unquote_etag(raw: str, expected: str) -> None:
    """unquote_etag strips matching outer quotes on strong ETags and preserves weak ETags."""
    assert unquote_etag(raw) == expected


def test_append_propstat_and_validators() -> None:
    """Test append_propstat, assert_element_only, assert_empty_element, and child lookups."""
    resp = ET.Element(DAV_RESPONSE)
    ps = append_propstat(
        resp,
        [ET.Element(qname(DAV, "getetag"))],
        403,
        error_condition=(DAV, "cannot-modify-protected-property"),
    )
    assert ps.findtext(qname(DAV, "status")) == "HTTP/1.1 403 Forbidden"
    assert (
        ps.find(
            f"{qname(DAV, 'error')}/{qname(DAV, 'cannot-modify-protected-property')}"
        )
        is not None
    )

    prop_elem = append_prop_elements(
        resp, [PropertyTag(DAV, "displayname"), PropertyTag("urn:x", "custom")]
    )
    assert prop_elem.tag == qname(DAV, "prop")
    assert [child.tag for child in prop_elem] == [
        qname(DAV, "displayname"),
        qname("urn:x", "custom"),
    ]

    parent = ET.fromstring("<root><a/><b/></root>")
    assert_element_only(parent, "root")
    assert_empty_element(parent[0], "a")
    assert optional_single_child(parent, "a", "a") is parent[0]
    assert optional_single_child(parent, "missing", "missing") is None
    assert require_single_child(parent, "b", "b", parent_label="root") is parent[1]

    with pytest.raises(ValueError, match="character data"):
        assert_element_only(ET.fromstring("<root>text<a/></root>"), "root")
    with pytest.raises(ValueError, match="empty element"):
        assert_empty_element(ET.fromstring("<a>text</a>"), "a")
    with pytest.raises(ValueError, match="Duplicate"):
        optional_single_child(ET.fromstring("<root><a/><a/></root>"), "a", "a")
    with pytest.raises(ValueError, match="exactly one"):
        require_single_child(parent, "missing", "missing", parent_label="root")


def test_infoset_helpers() -> None:
    """Test encode_infoset, decode_infoset, is_infoset_value, and extract_plain_text_property_value."""
    elem = ET.fromstring('<x:note xmlns:x="urn:x">hello</x:note>')
    encoded = encode_infoset(elem)
    assert is_infoset_value(encoded)
    assert not is_infoset_value("hello")
    assert decode_infoset(encoded).text == "hello"
    assert strip_infoset_prefix(encoded).startswith("<")
    assert strip_infoset_prefix("plain") == "plain"
    assert extract_plain_text_property_value(encoded) == "hello"
    assert extract_plain_text_property_value("plain") == "plain"


@pytest.mark.parametrize(
    "payload",
    [
        b"<!DOCTYPE foo><root/>",
        b'<!DOCTYPE foo [<!ENTITY a "x">]><root>&a;</root>',
        b'<!DOCTYPE foo SYSTEM "http://example.invalid/ext.dtd"><root/>',
        b'<?xml version="1.0"?><!-- comment --><!DOCTYPE foo><root/>',
        b'<?xml version="1.0"?><?pi data?><!DOCTYPE foo><root/>',
        b"\xef\xbb\xbf<!DOCTYPE foo><root/>",
        '<?xml version="1.0" encoding="utf-16"?><!DOCTYPE foo><root/>'.encode("utf-16"),
        '<?xml version="1.0" encoding="iso-8859-1"?><!DOCTYPE foo><root/>'.encode(
            "iso-8859-1"
        ),
    ],
    ids=[
        "plain-doctype",
        "internal-entity",
        "external-system-dtd",
        "comment-before-doctype",
        "pi-before-doctype",
        "utf8-bom-doctype",
        "utf16-doctype",
        "latin1-doctype",
    ],
)
def test_parse_xml_rejects_doctype_and_entities(payload: bytes) -> None:
    """parse_xml, parse_xml_tolerant, parse_root_tag, and decode_infoset reject DTD/DOCTYPE."""
    with pytest.raises(ValueError, match="DOCTYPE"):
        parse_xml(payload)
    assert parse_xml_tolerant(payload) is None
    assert parse_root_tag(payload) == ""
    if payload.startswith((b"\xff\xfe", b"\xfe\xff")) or b"iso-8859-1" in payload:
        return
    with pytest.raises(ValueError, match="DOCTYPE"):
        decode_infoset(f"\x00xml:{payload.decode('utf-8-sig')}")


def test_parse_xml_allows_literal_doctype_in_text_and_cdata() -> None:
    """Literal '<!DOCTYPE>' inside element text or CDATA is accepted without false positives."""
    from_text = parse_xml(b"<r>&lt;!DOCTYPE html&gt;</r>")
    assert from_text.text == "<!DOCTYPE html>"
    from_cdata = parse_xml(b"<r><![CDATA[<!DOCTYPE html>]]></r>")
    assert from_cdata.text == "<!DOCTYPE html>"
    from_comment = parse_xml(b"<!-- <!DOCTYPE html> --><r>ok</r>")
    assert from_comment.text == "ok"


def test_parse_xml_nesting_depth_cap() -> None:
    """XML nesting depth allows MAX_XML_DEPTH and rejects MAX_XML_DEPTH + 1."""
    exact = (b"<a>" * MAX_XML_DEPTH) + (b"</a>" * MAX_XML_DEPTH)
    assert parse_xml(exact).tag == "a"

    too_deep = (b"<a>" * (MAX_XML_DEPTH + 1)) + (b"</a>" * (MAX_XML_DEPTH + 1))
    with pytest.raises(ValueError, match="nesting depth"):
        parse_xml(too_deep)
    assert parse_xml_tolerant(too_deep) is None
    assert parse_root_tag(too_deep) == ""
    with pytest.raises(ValueError, match="nesting depth"):
        decode_infoset(f"\x00xml:{too_deep.decode('ascii')}")

    extreme = (b"<a>" * 5000) + (b"</a>" * 5000)
    with pytest.raises(ValueError, match="nesting depth"):
        parse_xml(extreme)


def test_decode_infoset_rejects_malformed_and_surrogate() -> None:
    """decode_infoset handles non-UTF-8 declarations like ET.fromstring(str) and rejects bad XML/surrogates."""
    assert (
        decode_infoset(
            '\x00xml:<?xml version="1.0" encoding="iso-8859-1"?><r>é</r>'
        ).text
        == "é"
    )
    assert (
        decode_infoset('\x00xml:<?xml version="1.0" encoding="utf-16"?><r>hi</r>').text
        == "hi"
    )
    with pytest.raises(ValueError, match="DOCTYPE"):
        decode_infoset(
            '\x00xml:<?xml version="1.0" encoding="utf-16"?><!DOCTYPE r><r/>'
        )
    with pytest.raises(ValueError, match="Invalid XML"):
        decode_infoset("\x00xml:<broken")
    with pytest.raises(UnicodeEncodeError):
        decode_infoset("\x00xml:<r>\ud800</r>")


def test_expat_to_clark_rejects_brace_in_namespace() -> None:
    """_expat_to_clark rejects namespace URIs containing '}' and parse_xml rejects them."""
    assert _expat_to_clark("plain") == "plain"
    assert _expat_to_clark("DAV:}propfind") == "{DAV:}propfind"
    with pytest.raises(ValueError, match="namespace URI"):
        _expat_to_clark("urn:a}b}c")
    with pytest.raises(ValueError, match="Invalid XML"):
        parse_xml(b'<x:a xmlns:x="urn:a}b"/>')


def test_peek_root_tag_streaming_and_safety() -> None:
    """peek_root_tag returns local root tag without full DOM parse while rejecting DTD/bad ns."""
    assert peek_root_tag(b"") == ""
    assert peek_root_tag(b"   \n") == ""
    assert peek_root_tag("   ".encode("utf-16")) == ""
    assert peek_root_tag(b"<plain/>") == "plain"
    assert peek_root_tag(b"\xef\xbb\xbf<plain/>") == "plain"
    assert peek_root_tag("<plain/>".encode("utf-16")) == "plain"
    assert peek_root_tag(
        b'<c:calendar-multiget xmlns:c="urn:ietf:params:xml:ns:caldav">'
    ) == qname("urn:ietf:params:xml:ns:caldav", "calendar-multiget")
    assert peek_root_tag(b"<r><broken") == "r"
    too_deep = (b"<a>" * (MAX_XML_DEPTH + 1)) + (b"</a>" * (MAX_XML_DEPTH + 1))
    assert peek_root_tag(too_deep) == "a"
    assert peek_root_tag(b"</not-xml>") == ""
    assert peek_root_tag(b"<!DOCTYPE r><r/>") == ""
    assert peek_root_tag(b"\xef\xbb\xbf<!DOCTYPE r><r/>") == ""
    assert peek_root_tag("<!DOCTYPE r><r/>".encode("utf-16")) == ""
    assert peek_root_tag(b'<r attr="&undeclared;"/>') == ""
    assert peek_root_tag(b'<x:r xmlns:x="urn:a}b"/>') == ""


def test_parse_xml_direct_child_limits_aborts_early_and_scopes_to_depth_2() -> None:
    """direct_child_limits caps depth-2 siblings by local tag and aborts before trailing errors."""
    ok_xml = (
        b'<r xmlns:d="DAV:" xmlns:x="urn:ext"><d:a/><x:a/><d:b><d:a/><d:a/></d:b></r>'
    )
    root = parse_xml(ok_xml, direct_child_limits={"a": 2})
    assert root.tag == "r"

    over_xml = b'<r xmlns:d="DAV:"><d:a/><d:a/><d:a/><broken'
    with pytest.raises(ValueError, match="a element count exceeds limit of 2"):
        parse_xml(over_xml, direct_child_limits={"a": 2})

    bad_limits: list[Any] = [0, -1, True, False, 1.5, float("nan")]
    for bad_limit in bad_limits:
        with pytest.raises(ValueError, match="positive integer"):
            parse_xml(ok_xml, direct_child_limits={"a": bad_limit})


def test_parse_xml_enforces_namespace_uri_and_element_bounds() -> None:
    """parse_xml rejects oversized namespace URIs, element floods, and attribute floods."""
    oversized_ns = "urn:" + ("a" * webdav_codec.MAX_XML_NAMESPACE_URI_LEN)
    with pytest.raises(ValueError, match="namespace URI exceeds limit"):
        parse_xml(f'<p:r xmlns:p="{oversized_ns}"/>'.encode())

    with patch.object(webdav_codec, "MAX_XML_ELEMENTS", 3):
        assert parse_xml(b"<r><a/><b/></r>").tag == "r"
        with pytest.raises(ValueError, match="element count exceeds limit"):
            parse_xml(b"<r><a/><b/><c/></r>")

    with patch.object(webdav_codec, "MAX_XML_ATTRIBUTES", 2):
        assert parse_xml(b'<r a="1" b="2"/>').tag == "r"
        with pytest.raises(ValueError, match="attribute count exceeds limit"):
            parse_xml(b'<r a="1" b="2" c="3"/>')

    with patch.object(webdav_codec, "MAX_XML_TEXT_CHARS", 5):
        assert parse_xml(b"<r>12345</r>").text == "12345"
        with pytest.raises(ValueError, match="character data exceeds limit"):
            parse_xml(b"<r>123456</r>")
