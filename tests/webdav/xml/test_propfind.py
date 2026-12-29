"""Unit tests for PROPFIND XML request generation and parsing."""

import xml.etree.ElementTree as ET

import pytest
from syrupy.assertion import SnapshotAssertion

from icaldav.protocol import CALDAV, CalDavProp
from icaldav.webdav.engine.models import (
    PropfindMode,
    PropfindRequest,
    PropstatBlock,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.protocol import DAV, DavProp, DavTag, qname
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.propfind import (
    build_propfind_response_xml,
    build_propfind_xml,
    parse_propfind_request,
)


def test_build_propfind_xml(snapshot: SnapshotAssertion) -> None:
    """Test generating <d:propfind> XML payload bytes against snapshot."""
    xml_bytes = build_propfind_xml(
        [
            PropertyTag(DAV, "resourcetype"),
            PropertyTag(DAV, "getetag"),
            PropertyTag(DAV, "displayname"),
        ]
    )
    assert xml_bytes.decode("utf-8") == snapshot


def test_build_propfind_xml_allprop() -> None:
    """Test generating <d:propfind> with empty props list produces <allprop> element."""
    xml_bytes = build_propfind_xml(None)
    assert b"allprop" in xml_bytes

    xml_bytes_empty = build_propfind_xml([])
    assert b"allprop" in xml_bytes_empty


def test_build_propfind_xml_qualified_props() -> None:
    """Test generating <d:propfind> with namespace-qualified PropertyTag items."""
    props = [
        PropertyTag(DAV, "displayname"),
        PropertyTag(CALDAV, "calendar-data"),
    ]
    xml_bytes = build_propfind_xml(props)
    assert b"displayname" in xml_bytes
    assert b"calendar-data" in xml_bytes


@pytest.mark.parametrize(
    ("xml_bytes", "expected"),
    [
        (b"", PropfindRequest(mode=PropfindMode.ALLPROP)),
        (b"   \n\t ", PropfindRequest(mode=PropfindMode.ALLPROP)),
        (
            b'<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:allprop/></d:propfind>',
            PropfindRequest(mode=PropfindMode.ALLPROP),
        ),
        (
            b'<?xml version="1.0"?><propfind xmlns="DAV:"><propname/></propfind>',
            PropfindRequest(mode=PropfindMode.PROPNAME),
        ),
        (
            b'<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:propname></d:propname></d:propfind>',
            PropfindRequest(mode=PropfindMode.PROPNAME),
        ),
        (
            b'<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:e="urn:ext"><d:propname/><e:leave-out>*boss*</e:leave-out></d:propfind>',
            PropfindRequest(mode=PropfindMode.PROPNAME),
        ),
        (
            b'<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:allprop/><d:include><d:owner/><c:calendar-description/><d:owner/></d:include></d:propfind>',
            PropfindRequest(
                mode=PropfindMode.ALLPROP,
                props=(
                    PropertyTag(DAV, "owner"),
                    PropertyTag(CALDAV, "calendar-description"),
                ),
            ),
        ),
        (
            b'<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:allprop/><d:include/></d:propfind>',
            PropfindRequest(mode=PropfindMode.ALLPROP),
        ),
        (
            b'<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:e="urn:ext"><d:allprop/><e:ignored/><d:include><d:owner/></d:include></d:propfind>',
            PropfindRequest(
                mode=PropfindMode.ALLPROP,
                props=(PropertyTag(DAV, "owner"),),
            ),
        ),
        (
            b'<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:include><d:owner/></d:include><d:allprop/></d:propfind>',
            PropfindRequest(
                mode=PropfindMode.ALLPROP,
                props=(PropertyTag(DAV, "owner"),),
            ),
        ),
        (
            b"""<?xml version="1.0"?>
<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
    <d:prop>
        <d:resourcetype/>
        <d:owner/>
        <d:resourcetype/>
        <c:calendar-home-set/>
    </d:prop>
</d:propfind>""",
            PropfindRequest(
                mode=PropfindMode.PROP,
                props=(
                    PropertyTag(DAV, "resourcetype"),
                    PropertyTag(DAV, "owner"),
                    PropertyTag(CALDAV, "calendar-home-set"),
                ),
            ),
        ),
        (
            b'<?xml version="1.0"?><propfind xmlns="DAV:"><prop><displayname/></prop></propfind>',
            PropfindRequest(
                mode=PropfindMode.PROP,
                props=(PropertyTag(DAV, "displayname"),),
            ),
        ),
    ],
    ids=[
        "empty-body",
        "whitespace-body",
        "allprop",
        "propname-default-ns",
        "propname-explicit-close",
        "propname-ignores-extension",
        "allprop-include-dedup",
        "allprop-empty-include",
        "allprop-include-ignores-extension",
        "include-before-allprop",
        "prop-dedup",
        "prop-default-ns",
    ],
)
def test_parse_propfind_request(xml_bytes: bytes, expected: PropfindRequest) -> None:
    """parse_propfind_request parses all RFC 4918 §14.20 forms and ignores non-DAV extensions."""
    assert parse_propfind_request(xml_bytes) == expected


@pytest.mark.parametrize(
    "xml_bytes",
    [
        b'<wrong xmlns="urn:other"><allprop/></wrong>',
        b'<propfind xmlns="urn:other"><propname/></propfind>',
        b'<d:propfind xmlns:d="DAV:"/>',
        b'<d:propfind xmlns:d="DAV:" xmlns:e="urn:ext"><e:expired-props/></d:propfind>',
        b'<d:propfind xmlns:d="DAV:"><d:expired-props/></d:propfind>',
        b'<d:propfind xmlns:d="DAV:">text<d:allprop/></d:propfind>',
        b'<d:propfind xmlns:d="DAV:"><d:allprop/><d:propname/></d:propfind>',
        b'<d:propfind xmlns:d="DAV:"><d:allprop/><d:prop><d:displayname/></d:prop></d:propfind>',
        b'<d:propfind xmlns:d="DAV:"><d:propname/><d:include><d:owner/></d:include></d:propfind>',
        b'<d:propfind xmlns:d="DAV:"><d:prop><d:displayname/></d:prop><d:include><d:owner/></d:include></d:propfind>',
        b'<d:propfind xmlns:d="DAV:"><d:include><d:owner/></d:include></d:propfind>',
        b'<d:propfind xmlns:d="DAV:"><d:allprop/><d:include/><d:include/></d:propfind>',
        b'<d:propfind xmlns:d="DAV:"><d:allprop/><d:allprop/></d:propfind>',
        b'<d:propfind xmlns:d="DAV:"><d:propname><d:displayname/></d:propname></d:propfind>',
        b'<d:propfind xmlns:d="DAV:"><d:propname>text</d:propname></d:propfind>',
        b'<d:propfind xmlns:d="DAV:"><d:allprop><d:displayname/></d:allprop></d:propfind>',
        b'<d:propfind xmlns:d="DAV:"><d:allprop/><d:include>text</d:include></d:propfind>',
        b'<d:propfind xmlns:d="DAV:"><d:allprop/><d:include><d:owner/>tail</d:include></d:propfind>',
        b'<d:propfind xmlns:d="DAV:"><d:allprop/><d:include><d:owner>value</d:owner></d:include></d:propfind>',
        b'<d:propfind xmlns:d="DAV:"><d:prop><d:displayname>value</d:displayname></d:prop></d:propfind>',
    ],
    ids=[
        "wrong-root-tag",
        "wrong-root-namespace",
        "empty-propfind",
        "only-unknown-extension",
        "unknown-dav-child",
        "propfind-text",
        "allprop-and-propname",
        "allprop-and-prop",
        "propname-and-include",
        "prop-and-include",
        "include-alone",
        "duplicate-include",
        "duplicate-allprop",
        "propname-with-child",
        "propname-with-text",
        "allprop-with-child",
        "include-with-text",
        "include-mixed-content",
        "include-child-with-value",
        "prop-child-with-value",
    ],
)
def test_parse_propfind_request_rejects_invalid_grammar(xml_bytes: bytes) -> None:
    """Invalid PROPFIND XML forms raise ValueError per RFC 4918 §14.20 and Appendix A."""
    with pytest.raises(ValueError):
        parse_propfind_request(xml_bytes)


def test_propfind_request_rejects_propname_with_props() -> None:
    """PropfindRequest rejects combining PROPNAME mode with property tags."""
    with pytest.raises(ValueError, match="propname"):
        PropfindRequest(
            mode=PropfindMode.PROPNAME,
            props=(PropertyTag(DAV, "displayname"),),
        )


@pytest.mark.parametrize(
    ("bad_xml", "error_match"),
    [
        (b'<e:propfind xmlns:e="urn:evil"><e:allprop/></e:propfind>', "Expected root"),
        (b'<d:acl xmlns:d="DAV:"/>', "Expected root"),
    ],
    ids=["spoofed-root", "wrong-root"],
)
def test_parse_propfind_request_rejects_wrong_root(
    bad_xml: bytes,
    error_match: str,
) -> None:
    """parse_propfind_request rejects wrong and spoofed root elements."""
    with pytest.raises(ValueError, match=error_match):
        parse_propfind_request(bad_xml)


@pytest.mark.parametrize(
    ("xml_bytes", "expected"),
    [
        (
            b'<d:propfind xmlns:d="DAV:"><d:prop><foo/></d:prop></d:propfind>',
            PropfindRequest(mode=PropfindMode.PROP, props=(PropertyTag("", "foo"),)),
        ),
        (
            b'<d:propfind xmlns:d="DAV:"><d:allprop/><d:include><foo/></d:include></d:propfind>',
            PropfindRequest(mode=PropfindMode.ALLPROP, props=(PropertyTag("", "foo"),)),
        ),
        (
            b'<d:propfind xmlns:d="DAV:"><d:prop><displayname xmlns=""/></d:prop></d:propfind>',
            PropfindRequest(
                mode=PropfindMode.PROP, props=(PropertyTag("", "displayname"),)
            ),
        ),
    ],
    ids=["prop-null-ns", "include-null-ns", "reset-default-ns"],
)
def test_parse_propfind_request_preserves_null_namespace(
    xml_bytes: bytes,
    expected: PropfindRequest,
) -> None:
    """Unqualified property tags stay in the null namespace and never spoof DAV:."""
    parsed = parse_propfind_request(xml_bytes)
    assert parsed == expected


def test_build_propfind_response_xml_supported_live_property_set() -> None:
    """build_propfind_response_xml serializes DAV:supported-live-property-set per RFC 3253 §3.1.4 erratum DTD."""
    slps_tag = PropertyTag(DAV, DavProp.SUPPORTED_LIVE_PROPERTY_SET)
    ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/cal/",
                propstats=[
                    PropstatBlock(
                        status_code=200,
                        properties={
                            slps_tag: [
                                PropertyTag(DAV, DavProp.ADD_MEMBER),
                                PropertyTag(CALDAV, CalDavProp.CALENDAR_DESCRIPTION),
                            ]
                        },
                    )
                ],
            )
        ]
    )
    root = ET.fromstring(build_propfind_response_xml(ms))
    slps_el = root.find(f".//{qname(DAV, DavProp.SUPPORTED_LIVE_PROPERTY_SET)}")
    assert slps_el is not None
    entries = list(slps_el)
    assert [e.tag for e in entries] == [
        qname(DAV, DavTag.SUPPORTED_LIVE_PROPERTY),
        qname(DAV, DavTag.SUPPORTED_LIVE_PROPERTY),
    ]
    wrapped_tags: list[str] = []
    for entry in entries:
        prop_el = entry.find(qname(DAV, DavTag.PROP))
        assert prop_el is not None
        wrapped_tags.append(list(prop_el)[0].tag)
    assert wrapped_tags == [
        qname(DAV, DavProp.ADD_MEMBER),
        qname(CALDAV, CalDavProp.CALENDAR_DESCRIPTION),
    ]
