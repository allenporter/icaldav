"""Unit tests for PROPFIND XML request generation and parsing."""

import xml.etree.ElementTree as ET

import pytest
from syrupy.assertion import SnapshotAssertion

from icaldav.protocol import CALDAV, CalDavProp
from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
    SupportedPrivilege,
)
from icaldav.webdav.engine.models import (
    PropfindMode,
    PropfindRequest,
    PropstatBlock,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.protocol import DAV, DavPrivilege, DavProp, DavTag, qname
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.propfind import (
    build_propfind_response_xml,
    build_propfind_xml,
    parse_multistatus_xml,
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


def test_parse_multistatus_xml_acl_properties_200() -> None:
    """PropfindItem exposes typed owner, privilege sets, and ACL entries on 200 OK."""
    xml = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:multistatus xmlns:D="DAV:">'
        b"  <D:response>"
        b"    <D:href>/work/</D:href>"
        b"    <D:propstat>"
        b"      <D:prop>"
        b"        <D:owner><D:href>/principals/alice/</D:href></D:owner>"
        b"        <D:current-user-privilege-set>"
        b"          <D:privilege><D:read/></D:privilege>"
        b"        </D:current-user-privilege-set>"
        b"        <D:supported-privilege-set>"
        b"          <D:supported-privilege>"
        b"            <D:privilege><D:read/></D:privilege>"
        b'            <D:description xml:lang="en">Read</D:description>'
        b"          </D:supported-privilege>"
        b"        </D:supported-privilege-set>"
        b"        <D:acl>"
        b"          <D:ace>"
        b"            <D:principal><D:all/></D:principal>"
        b"            <D:grant><D:privilege><D:read/></D:privilege></D:grant>"
        b"            <D:protected/>"
        b"          </D:ace>"
        b"        </D:acl>"
        b"      </D:prop>"
        b"      <D:status>HTTP/1.1 200 OK</D:status>"
        b"    </D:propstat>"
        b"  </D:response>"
        b"</D:multistatus>"
    )
    items = parse_multistatus_xml(xml)
    assert len(items) == 1
    item = items[0]
    assert item.owner == "/principals/alice/"
    assert item.current_user_privilege_set == [PropertyTag(DAV, DavPrivilege.READ)]
    assert item.supported_privilege_set == [
        SupportedPrivilege(tag=PropertyTag(DAV, DavPrivilege.READ), description="Read")
    ]
    assert item.acl == [
        AccessControlEntry(
            principal_kind=PrincipalMatchKind.ALL,
            grant=(PropertyTag(DAV, DavPrivilege.READ),),
            protected=True,
        )
    ]


@pytest.mark.parametrize(
    "status_line",
    ["HTTP/1.1 403 Forbidden", "HTTP/1.1 404 Not Found"],
    ids=["403", "404"],
)
def test_parse_multistatus_xml_acl_properties_non_200_and_empty_owner(
    status_line: str,
) -> None:
    """Non-200 ACL propstats and empty `<DAV:owner/>` yield None on PropfindItem."""
    xml = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:multistatus xmlns:D="DAV:">'
        b"  <D:response>"
        b"    <D:href>/work/</D:href>"
        b"    <D:propstat>"
        b"      <D:prop><D:owner/></D:prop>"
        b"      <D:status>HTTP/1.1 200 OK</D:status>"
        b"    </D:propstat>"
        b"    <D:propstat>"
        b"      <D:prop>"
        b"        <D:current-user-privilege-set/>"
        b"        <D:supported-privilege-set/>"
        b"        <D:acl/>"
        b"      </D:prop>"
        b"      <D:status>" + status_line.encode("ascii") + b"</D:status>"
        b"    </D:propstat>"
        b"  </D:response>"
        b"</D:multistatus>"
    )
    item = parse_multistatus_xml(xml)[0]
    assert item.owner is None
    assert item.current_user_privilege_set is None
    assert item.supported_privilege_set is None
    assert item.acl is None
