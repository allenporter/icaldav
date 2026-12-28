"""Unit tests for PROPPATCH XML request parsing and building."""

import xml.etree.ElementTree as ET

import pytest

from icaldav.webdav.protocol import DAV, XML_NS, qname
from icaldav.webdav.protocol.infoset import is_infoset_value
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import (
    decode_infoset,
    encode_infoset,
    extract_plain_text_property_value,
)
from icaldav.webdav.xml.propfind import build_resolved_property_element
from icaldav.webdav.xml.proppatch import build_proppatch_xml, parse_proppatch_request
from icaldav.xml.codec import parse_supported_calendar_component_set
from icaldav.xml.proppatch import (
    build_mkcalendar_xml,
    encode_supported_calendar_component_set,
    parse_mkcalendar_request,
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
    rendered = build_resolved_property_element(tag_literal, set_props[tag_literal])
    assert rendered is not None
    assert list(rendered) == []
    assert rendered.text == "<b>not-xml</b>"


def test_parse_proppatch_remove_rejects_non_empty_property() -> None:
    """RFC 4918 §14.23: properties inside DAV:remove MUST be empty (rejecting text, children, and U+00A0)."""
    with pytest.raises(ValueError, match="must be an empty element"):
        parse_proppatch_request(
            b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:x">'
            b"<D:remove><D:prop><X:a>value</X:a></D:prop></D:remove>"
            b"</D:propertyupdate>"
        )
    with pytest.raises(ValueError, match="must be an empty element"):
        parse_proppatch_request(
            b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:x">'
            b"<D:remove><D:prop><X:a><X:child/></X:a></D:prop></D:remove>"
            b"</D:propertyupdate>"
        )
    with pytest.raises(ValueError, match="must be an empty element"):
        parse_proppatch_request(
            '<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:x">'
            "<D:remove><D:prop><X:a>\u00a0</X:a></D:prop></D:remove>"
            "</D:propertyupdate>".encode()
        )


def test_parse_proppatch_remove_allows_xml_whitespace() -> None:
    """DAV:remove accepts XML 1.0 S whitespace inside property tags, matching PROPFIND."""
    set_props, remove_props = parse_proppatch_request(
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:x">'
        b"<D:remove><D:prop><X:a> \t\r\n </X:a></D:prop></D:remove>"
        b"</D:propertyupdate>"
    )
    assert set_props == {}
    assert remove_props == [PropertyTag("urn:x", "a")]


@pytest.mark.parametrize(
    "xml_bytes",
    [
        b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>stray</D:prop></D:set></D:propertyupdate>',
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:x"><D:set><D:prop>stray<X:a>v</X:a></D:prop></D:set></D:propertyupdate>',
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:x"><D:set><D:prop><X:a>v</X:a>stray</D:prop></D:set></D:propertyupdate>',
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:x"><D:remove><D:prop><X:a/>stray</D:prop></D:remove></D:propertyupdate>',
    ],
    ids=[
        "set-text-only",
        "set-leading-text",
        "set-trailing-tail",
        "remove-trailing-tail",
    ],
)
def test_parse_proppatch_rejects_character_data_in_prop(xml_bytes: bytes) -> None:
    """RFC 4918 §14.18: non-whitespace text or tail directly inside DAV:prop is rejected."""
    with pytest.raises(ValueError, match="DAV:prop must not contain character data"):
        parse_proppatch_request(xml_bytes)


def test_parse_mkcalendar_rejects_character_data_in_prop() -> None:
    """RFC 4918 §14.18: MKCALENDAR rejects character data directly inside DAV:prop."""
    xml_bytes = (
        b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop>stray<D:displayname>Work</D:displayname></D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    with pytest.raises(ValueError, match="DAV:prop must not contain character data"):
        parse_mkcalendar_request(xml_bytes)


def test_parse_proppatch_allows_prop_indentation_and_mixed_property_value() -> None:
    """RFC 4918 §4.3 & §14.18: whitespace inside DAV:prop and mixed XML inside a property value are preserved."""
    author_tag = PropertyTag("urn:x", "author")
    xml_bytes = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:x">'
        b"  <D:set>\n"
        b"    <D:prop>\n"
        b'      <X:author xml:lang="en">Jane <X:em>Doe</X:em>!</X:author>\n\t'
        b"    </D:prop>\n"
        b"  </D:set>\n"
        b"</D:propertyupdate>"
    )
    set_props, remove_props = parse_proppatch_request(xml_bytes)
    assert remove_props == []
    assert is_infoset_value(set_props[author_tag])
    elem = decode_infoset(set_props[author_tag])
    assert elem.get(qname(XML_NS, "lang")) == "en"
    assert elem.text == "Jane "
    assert elem[0].tag == qname("urn:x", "em")
    assert elem[0].text == "Doe"
    assert elem[0].tail == "!"
    assert elem.tail is None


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


def test_parse_and_encode_supported_calendar_component_set() -> None:
    """RFC 4791 §5.2.3: parse, uppercase, deduplicate, and canonicalize component sets."""
    mk_props = parse_mkcalendar_request(
        b'<C:mkcalendar xmlns:D="DAV:" xmlns:cal="urn:ietf:params:xml:ns:caldav" '
        b'xmlns:C="urn:ietf:params:xml:ns:caldav" xml:lang="en">'
        b"<D:set><D:prop><cal:supported-calendar-component-set>"
        b'<cal:comp name="vevent"/><cal:comp name="VTODO"/><cal:comp name="VEVENT"/>'
        b"</cal:supported-calendar-component-set></D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    tag = PropertyTag(
        "urn:ietf:params:xml:ns:caldav", "supported-calendar-component-set"
    )
    parsed = parse_supported_calendar_component_set(mk_props[tag])
    assert parsed == ("VEVENT", "VTODO")

    encoded = encode_supported_calendar_component_set(parsed)
    elem = decode_infoset(encoded)
    assert qname(XML_NS, "lang") not in elem.attrib
    assert [child.attrib for child in elem] == [{"name": "VEVENT"}, {"name": "VTODO"}]
    assert parse_supported_calendar_component_set(encoded) == ("VEVENT", "VTODO")


@pytest.mark.parametrize(
    "xml_str",
    [
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav" xml:lang="en"/>',
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:x="urn:ext"><x:ext/></C:supported-calendar-component-set>',
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav" extra="1"><C:comp name="VEVENT"/></C:supported-calendar-component-set>',
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav" C:extra="1"><C:comp name="VEVENT"/></C:supported-calendar-component-set>',
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:" D:extra="1"><C:comp name="VEVENT"/></C:supported-calendar-component-set>',
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav">stray<C:comp name="VEVENT"/></C:supported-calendar-component-set>',
        '<C:other xmlns:C="urn:ietf:params:xml:ns:caldav"><C:comp name="VEVENT"/></C:other>',
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:"><D:comp name="VEVENT"/></C:supported-calendar-component-set>',
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav"><C:comp name="VEVENT"><C:comp name="VALARM"/></C:comp></C:supported-calendar-component-set>',
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:"><C:comp name="VEVENT"><D:foo/></C:comp></C:supported-calendar-component-set>',
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav"><C:comp name="VEVENT">text</C:comp></C:supported-calendar-component-set>',
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav"><C:comp name="VEVENT">\u00a0</C:comp></C:supported-calendar-component-set>',
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:x="urn:ext"><C:comp name="VEVENT"><x:ext/>tail</C:comp></C:supported-calendar-component-set>',
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav"><C:comp/></C:supported-calendar-component-set>',
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav"><C:comp name=""/></C:supported-calendar-component-set>',
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav"><C:comp name=" VEVENT "/></C:supported-calendar-component-set>',
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav"><C:comp name="VEVENT" extra="1"/></C:supported-calendar-component-set>',
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav"><C:comp name="VEVENT" C:extra="1"/></C:supported-calendar-component-set>',
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav"><C:comp name="VFREEBU\u017fY"/></C:supported-calendar-component-set>',
    ],
    ids=[
        "empty-with-xml-lang",
        "only-foreign-ext-child",
        "unexpected-root-attr",
        "reserved-caldav-root-attr",
        "reserved-dav-root-attr",
        "mixed-text",
        "wrong-root",
        "wrong-child-ns",
        "nested-comp",
        "reserved-dav-comp-child",
        "text-in-comp",
        "nbsp-in-comp",
        "foreign-child-tail-text",
        "missing-name",
        "blank-name",
        "padded-name",
        "extra-comp-attr",
        "reserved-caldav-comp-attr",
        "non-ascii-lookalike",
    ],
)
def test_parse_supported_calendar_component_set_rejects_invalid_xml(
    xml_str: str,
) -> None:
    """RFC 4791 §5.2.3: malformed supported-calendar-component-set XML raises ValueError."""
    with pytest.raises(ValueError):
        parse_supported_calendar_component_set(encode_infoset(ET.fromstring(xml_str)))


def test_parse_supported_calendar_component_set_ignores_foreign_extensions() -> None:
    """RFC 4918 §17: foreign-namespace children and attributes are ignored on component-set and comp."""
    xml_str = (
        '<C:supported-calendar-component-set xmlns:C="urn:ietf:params:xml:ns:caldav" '
        'xmlns:x="urn:ext" xml:lang="en" x:note="v1">'
        "<x:ignored><x:nested>data</x:nested></x:ignored>"
        '<C:comp name="vevent" x:flag="1" xml:lang="en">'
        " \t\r\n <x:meta><x:detail>ok</x:detail></x:meta> "
        "</C:comp>"
        '<C:comp name="VTODO"/>'
        "</C:supported-calendar-component-set>"
    )
    assert parse_supported_calendar_component_set(
        encode_infoset(ET.fromstring(xml_str))
    ) == ("VEVENT", "VTODO")


@pytest.mark.parametrize("raw_value", ["", "VEVENT"], ids=["empty", "plain-text"])
def test_parse_supported_calendar_component_set_rejects_non_infoset(
    raw_value: str,
) -> None:
    """RFC 4791 §5.2.3: non-Infoset component-set values raise ValueError."""
    with pytest.raises(ValueError):
        parse_supported_calendar_component_set(raw_value)


def test_parse_proppatch_preserves_null_namespace() -> None:
    """PROPPATCH keeps unqualified tags in the null namespace instead of DAV:."""
    set_props, remove_props = parse_proppatch_request(
        b'<D:propertyupdate xmlns:D="DAV:">'
        b'<D:set><D:prop><displayname xmlns="">evil</displayname></D:prop></D:set>'
        b"</D:propertyupdate>"
    )
    assert set_props == {PropertyTag("", "displayname"): "evil"}
    assert remove_props == []


def test_parse_mkcalendar_rejects_unqualified_property_tags() -> None:
    """MKCALENDAR rejects unqualified property tags."""
    with pytest.raises(ValueError, match="namespace-qualified"):
        parse_mkcalendar_request(
            b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b'<D:set><D:prop><displayname xmlns="">evil</displayname></D:prop></D:set>'
            b"</C:mkcalendar>"
        )


def test_build_mkcalendar_xml_round_trips_text_and_infoset() -> None:
    """build_mkcalendar_xml serializes plain text and Infoset values cleanly."""
    caldav_ns = "urn:ietf:params:xml:ns:caldav"
    display_tag = PropertyTag(DAV, "displayname")
    comp_tag = PropertyTag(caldav_ns, "supported-calendar-component-set")
    xml_bytes = build_mkcalendar_xml(
        {
            display_tag: "Work",
            comp_tag: encode_supported_calendar_component_set(["VEVENT", "VTODO"]),
        }
    )
    parsed = parse_mkcalendar_request(xml_bytes)
    assert parsed[display_tag] == "Work"
    assert parse_supported_calendar_component_set(parsed[comp_tag]) == (
        "VEVENT",
        "VTODO",
    )


def test_build_mkcalendar_xml_rejects_invalid_inputs() -> None:
    """build_mkcalendar_xml rejects empty props, null namespaces, and tag mismatches."""
    caldav_ns = "urn:ietf:params:xml:ns:caldav"
    with pytest.raises(ValueError, match="at least one property"):
        build_mkcalendar_xml({})
    with pytest.raises(ValueError, match="must have a namespace"):
        build_mkcalendar_xml({PropertyTag("", "displayname"): "bad"})
    with pytest.raises(ValueError, match="does not match"):
        build_mkcalendar_xml(
            {
                PropertyTag(caldav_ns, "calendar-description"): (
                    encode_supported_calendar_component_set(["VEVENT"])
                )
            }
        )
