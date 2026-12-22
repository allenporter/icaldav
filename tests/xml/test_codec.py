"""Unit tests for shared XML codec primitives."""

import xml.etree.ElementTree as ET

import pytest

from icaldav.store.types import PropertyTag
from icaldav.xml.codec import (
    append_propstat,
    assert_element_only,
    assert_empty_element,
    decode_infoset,
    encode_infoset,
    extract_plain_text_property_value,
    format_http_status,
    is_infoset_value,
    optional_single_child,
    parse_clark_tag,
    parse_http_status,
    parse_root_tag,
    parse_xml,
    parse_xml_tolerant,
    qname_tag,
    require_single_child,
    serialize_xml,
    strip_infoset_prefix,
)
from icaldav.xml.namespaces import DAV, DAV_RESPONSE, qname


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


def test_parse_xml_strict_and_tolerant() -> None:
    """Test parse_xml, parse_xml_tolerant, parse_root_tag, and serialize_xml."""
    raw = b'<d:propfind xmlns:d="DAV:"/>'
    root = parse_xml(raw, expected_root=qname(DAV, "propfind"))
    assert root.tag == qname(DAV, "propfind")
    assert parse_xml(b"  ", allow_empty=True) is None
    assert parse_root_tag(raw) == "propfind"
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
    assert parse_xml_tolerant(raw, expected_root="acl") is None
    assert parse_xml_tolerant(raw, expected_root="propfind") is not None
    assert serialize_xml(root).startswith(b"<?xml version='1.0' encoding='utf-8'?>")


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
