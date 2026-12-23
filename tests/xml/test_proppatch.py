"""Unit tests for PROPPATCH XML request/response building and parsing."""

import xml.etree.ElementTree as ET

import pytest

from icaldav.store.types import PropertyTag
from icaldav.xml.codec import (
    decode_infoset,
    encode_infoset,
    extract_plain_text_property_value,
    is_infoset_value,
)
from icaldav.xml.namespaces import DAV, XML_NS, qname
from icaldav.xml.propfind import _build_resolved_property_element
from icaldav.xml.proppatch import (
    build_proppatch_response_xml,
    build_proppatch_xml,
    parse_mkcalendar_request,
    parse_proppatch_request,
    parse_proppatch_response,
)


def test_build_and_parse_proppatch_set_and_remove() -> None:
    """Test round-trip building and parsing of <DAV:propertyupdate>."""
    tag_name = PropertyTag(DAV, "displayname")
    tag_custom = PropertyTag("http://example.com/ns", "custom-prop")
    tag_remove = PropertyTag("http://example.com/ns", "old-prop")

    xml_bytes = build_proppatch_xml(
        set_props={tag_name: "My Calendar", tag_custom: "value123"},
        remove_props=[tag_remove],
    )
    assert b"<d:propertyupdate" in xml_bytes or b"<propertyupdate" in xml_bytes

    set_props, remove_props = parse_proppatch_request(xml_bytes)
    assert set_props[tag_name] == "My Calendar"
    assert set_props[tag_custom] == "value123"
    assert tag_remove in remove_props


def test_parse_invalid_proppatch_request() -> None:
    """Test error handling on invalid XML payloads."""
    with pytest.raises(ValueError, match="Invalid XML"):
        parse_proppatch_request(b"<unclosed>")

    with pytest.raises(ValueError, match="Expected root tag"):
        parse_proppatch_request(b"<notpropupdate/>")

    empty_set, empty_rem = parse_proppatch_request(b"")
    assert empty_set == {}
    assert empty_rem == []


def test_parse_proppatch_document_order_folding() -> None:
    """RFC 4918 §9.2: set/remove instructions on the same property fold in document order."""
    tag_a = PropertyTag("urn:x", "a")
    tag_b = PropertyTag("urn:x", "b")
    xml_bytes = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:x">'
        b"<D:remove><D:prop><X:a/></D:prop></D:remove>"
        b"<D:set><D:prop><X:a>v2</X:a><X:b>temp</X:b></D:prop></D:set>"
        b"<D:remove><D:prop><X:b/></D:prop></D:remove>"
        b"</D:propertyupdate>"
    )
    set_props, remove_props = parse_proppatch_request(xml_bytes)
    assert set_props == {tag_a: "v2"}
    assert remove_props == [tag_b]


def test_parse_proppatch_infoset_xml_lang_and_literal_angle_brackets() -> None:
    """RFC 4918 §4.3 & §14.26: preserve inherited xml:lang, respect xml:lang='' reset, and keep literal '<...>' text escaped."""
    tag_inherited = PropertyTag("urn:x", "inherited")
    tag_reset = PropertyTag("urn:x", "reset")
    tag_literal = PropertyTag("urn:x", "literal")
    xml_bytes = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:x" xml:lang="fr">'
        b"  <D:set><D:prop>"
        b"    <X:inherited>Bonjour</X:inherited>\n"
        b"  </D:prop></D:set>"
        b'  <D:set xml:lang=""><D:prop>'
        b"    <X:reset>Plain</X:reset>\n"
        b"    <X:literal>&lt;b&gt;not-xml&lt;/b&gt;</X:literal>\n"
        b"  </D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    set_props, _ = parse_proppatch_request(xml_bytes)

    # Inherited xml:lang="fr" is stored as XML Infoset without trailing whitespace tail
    assert is_infoset_value(set_props[tag_inherited])
    elem = decode_infoset(set_props[tag_inherited])
    assert elem.get(qname(XML_NS, "lang")) == "fr"
    assert elem.text == "Bonjour"
    assert elem.tail is None

    # Ancestor xml:lang="" resets inherited language -> plain text stored verbatim
    assert set_props[tag_reset] == "Plain"
    assert set_props[tag_literal] == "<b>not-xml</b>"

    # Literal angle brackets round-trip as escaped text, NOT child XML elements
    rendered = _build_resolved_property_element(tag_literal, set_props[tag_literal])
    assert rendered is not None
    assert list(rendered) == []
    assert rendered.text == "<b>not-xml</b>"


def test_parse_proppatch_remove_rejects_non_empty_property() -> None:
    """RFC 4918 §14.23: properties inside DAV:remove MUST be empty."""
    with pytest.raises(ValueError, match="must be empty"):
        parse_proppatch_request(
            b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:x">'
            b"<D:remove><D:prop><X:a>value</X:a></D:prop></D:remove>"
            b"</D:propertyupdate>"
        )
    with pytest.raises(ValueError, match="must be empty"):
        parse_proppatch_request(
            b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:x">'
            b"<D:remove><D:prop><X:a><X:child/></X:a></D:prop></D:remove>"
            b"</D:propertyupdate>"
        )


def test_parse_mkcalendar_request_and_extract_plain_text() -> None:
    """RFC 4791 §5.3.1: parse MKCALENDAR XML body and unwrap PCDATA-only Infoset values."""
    assert parse_mkcalendar_request(b"") == {}
    with pytest.raises(ValueError, match="Invalid XML"):
        parse_mkcalendar_request(b"<bad")
    with pytest.raises(ValueError, match="Expected root tag"):
        parse_mkcalendar_request(b'<D:propertyupdate xmlns:D="DAV:"/>')
    with pytest.raises(ValueError, match="does not permit DAV:remove"):
        parse_mkcalendar_request(
            b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:remove><D:prop><D:displayname/></D:prop></D:remove>"
            b"</C:mkcalendar>"
        )

    mk_props = parse_mkcalendar_request(
        b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xml:lang="en">'
        b"<D:set><D:prop><C:calendar-description>Work</C:calendar-description></D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    desc_tag = PropertyTag("urn:ietf:params:xml:ns:caldav", "calendar-description")
    assert extract_plain_text_property_value(mk_props[desc_tag]) == "Work"
    assert extract_plain_text_property_value("plain") == "plain"
    nested_elem = ET.fromstring("<X:a xmlns:X='urn:x'><X:b/></X:a>")
    with pytest.raises(ValueError, match="child XML elements"):
        extract_plain_text_property_value(encode_infoset(nested_elem))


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
