"""Unit tests for PROPFIND Multi-Status XML response building and parsing."""

import xml.etree.ElementTree as ET
from datetime import UTC, datetime

import pytest
from syrupy.assertion import SnapshotAssertion

from icaldav.engine.acl import DEFAULT_SUPPORTED_PRIVILEGES
from icaldav.protocol import CALDAV, CALSERVER, CalDavProp, CalDavReport, CalServerProp
from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    SupportedPrivilege,
    flatten_non_abstract_privileges,
)
from icaldav.webdav.engine.expand import extract_property_hrefs
from icaldav.webdav.engine.models import (
    ExpandedPropertyValue,
    PropstatBlock,
    SpecialPropertyValue,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.protocol import DAV, DavPrivilege, DavProp, qname, strip_ns
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import MAX_XML_DEPTH, encode_infoset
from icaldav.webdav.xml.propfind import (
    PropfindItem,
)
from icaldav.webdav.xml.propfind import (
    parse_multistatus_xml as _parse_webdav_multistatus_xml,
)
from icaldav.xml.propfind import (
    CALDAV_HREF_SET_PROPS,
    build_propfind_response_xml,
    parse_discovery_multistatus_xml,
)


def parse_multistatus_xml(xml_bytes: bytes) -> list[PropfindItem]:
    return _parse_webdav_multistatus_xml(
        xml_bytes, extra_href_set_props=CALDAV_HREF_SET_PROPS
    )


ALL_NON_ABSTRACT_PRIVILEGES = tuple(
    flatten_non_abstract_privileges(DEFAULT_SUPPORTED_PRIVILEGES)
)

# Billion Laughs (exponential entity expansion) attack payload.
BILLION_LAUGHS_XML = b"""\
<?xml version="1.0"?>
<!DOCTYPE lolz [
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
  <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
  <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
  <!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">
  <!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">
  <!ENTITY lol7 "&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;">
  <!ENTITY lol8 "&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;">
  <!ENTITY lol9 "&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;">
]>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>&lol9;</d:href>
  </d:response>
</d:multistatus>
"""


def test_parse_multistatus_xml(snapshot: SnapshotAssertion) -> None:
    """Test parsing a WebDAV <DAV:multistatus> XML response against snapshot."""
    sample_xml = b"""<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
    <d:response>
        <d:href>/calendars/work/</d:href>
        <d:propstat>
            <d:prop>
                <d:resourcetype>
                    <d:collection/>
                    <c:calendar/>
                </d:resourcetype>
                <d:displayname>Work Calendar</d:displayname>
            </d:prop>
            <d:status>HTTP/1.1 200 OK</d:status>
        </d:propstat>
    </d:response>
    <d:response>
        <d:href>/calendars/work/event1.ics</d:href>
        <d:propstat>
            <d:prop>
                <d:resourcetype/>
                <d:getetag>"etag-123"</d:getetag>
            </d:prop>
            <d:status>HTTP/1.1 200 OK</d:status>
        </d:propstat>
    </d:response>
</d:multistatus>
"""
    items = parse_multistatus_xml(sample_xml)
    assert items == snapshot


def test_billion_laughs_rejected_by_parser() -> None:
    """Verify that Python's expat (>=2.4.1) rejects the Billion Laughs entity expansion bomb."""
    with pytest.raises(ET.ParseError):
        ET.fromstring(BILLION_LAUGHS_XML)


def test_parse_multistatus_billion_laughs_raises() -> None:
    """Verify parse_multistatus_xml rejects a Billion Laughs payload with ValueError."""
    with pytest.raises(ValueError, match="DOCTYPE"):
        parse_multistatus_xml(BILLION_LAUGHS_XML)


def test_parse_multistatus_xml_edge_cases() -> None:
    """Test parse_multistatus_xml rejects empty/whitespace payloads and maps non-numeric status to 0."""
    with pytest.raises(ValueError, match="Empty XML"):
        parse_multistatus_xml(b"")
    with pytest.raises(ValueError, match="Empty XML"):
        parse_multistatus_xml(b"   \n  ")

    non_numeric_status_xml = b"""<?xml version="1.0" encoding="utf-8"?>
    <d:multistatus xmlns:d="DAV:">
        <d:response>
            <d:href>/work/test.ics</d:href>
            <d:propstat>
                <d:prop><d:getetag>abc</d:getetag></d:prop>
                <d:status>HTTP/1.1 INVALID_STATUS OK</d:status>
            </d:propstat>
        </d:response>
    </d:multistatus>
    """
    items = parse_multistatus_xml(non_numeric_status_xml)
    assert len(items) == 1
    assert items[0].propstats[0].status_code == 0


@pytest.mark.parametrize(
    ("types", "expected_tags"),
    [
        (["collection", "principal"], ["collection", "principal"]),
        (["collection"], ["collection"]),
        (["collection", "calendar"], ["collection", "calendar"]),
        ([], []),
    ],
)
def test_build_propfind_response_resourcetype_variants(
    types: list[str],
    expected_tags: list[str],
) -> None:
    """Test resourcetype serialization for principal, root, calendar, and leaf resources."""
    ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/work/",
                propstats=[
                    PropstatBlock(
                        status_code=200,
                        properties={PropertyTag(DAV, DavProp.RESOURCETYPE): types},
                    )
                ],
            )
        ]
    )
    root = ET.fromstring(build_propfind_response_xml(ms))
    rt = root.find(f".//{qname(DAV, DavProp.RESOURCETYPE)}")
    assert rt is not None
    assert [strip_ns(child.tag) for child in rt] == expected_tags


def test_build_propfind_response_calendar_and_principal_properties() -> None:
    """Test serialization of calendar, principal, and server live properties."""
    ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/work/",
                propstats=[
                    PropstatBlock(
                        status_code=200,
                        properties={
                            PropertyTag(DAV, DavProp.DISPLAYNAME): "Work",
                            PropertyTag(DAV, DavProp.GETETAG): "etag-1",
                            PropertyTag(DAV, DavProp.OWNER): "/principals/bernard/",
                            PropertyTag(
                                DAV, DavProp.CURRENT_USER_PRINCIPAL
                            ): "/principals/bernard/",
                            PropertyTag(
                                DAV, DavProp.CURRENT_USER_PRIVILEGE_SET
                            ): ALL_NON_ABSTRACT_PRIVILEGES,
                            PropertyTag(DAV, DavProp.SUPPORTED_REPORT_SET): [
                                PropertyTag(CALDAV, CalDavReport.CALENDAR_QUERY),
                                PropertyTag(CALDAV, CalDavReport.CALENDAR_MULTIGET),
                                PropertyTag(CALDAV, CalDavReport.FREE_BUSY_QUERY),
                            ],
                            PropertyTag(
                                DAV, DavProp.SYNC_TOKEN
                            ): "http://icaldav.org/ns/sync-tokens/123",
                            PropertyTag(
                                CALDAV, CalDavProp.CALENDAR_HOME_SET
                            ): "/calendars/bernard/",
                            PropertyTag(
                                CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
                            ): ["VEVENT", "VTODO", "VJOURNAL"],
                            PropertyTag(CALDAV, CalDavProp.MAX_RESOURCE_SIZE): 10485760,
                            PropertyTag(CALSERVER, CalServerProp.GETCTAG): '"ctag-abc"',
                        },
                    ),
                    PropstatBlock(
                        status_code=403,
                        properties={PropertyTag(DAV, DavProp.ACL): None},
                    ),
                    PropstatBlock(
                        status_code=404,
                        properties={PropertyTag("urn:x", "missing"): None},
                    ),
                ],
            )
        ]
    )
    root = ET.fromstring(build_propfind_response_xml(ms))

    assert root.findtext(f".//{qname(DAV, DavProp.DISPLAYNAME)}") == "Work"
    assert root.findtext(f".//{qname(DAV, DavProp.GETETAG)}") == '"etag-1"'
    assert (
        root.findtext(f".//{qname(DAV, DavProp.OWNER)}/{qname(DAV, 'href')}")
        == "/principals/bernard/"
    )
    assert (
        root.findtext(
            f".//{qname(CALDAV, CalDavProp.CALENDAR_HOME_SET)}/{qname(DAV, 'href')}"
        )
        == "/calendars/bernard/"
    )
    assert (
        root.findtext(f".//{qname(CALSERVER, CalServerProp.GETCTAG)}") == '"ctag-abc"'
    )
    assert (
        root.findtext(f".//{qname(CALDAV, CalDavProp.MAX_RESOURCE_SIZE)}") == "10485760"
    )
    assert (
        root.findtext(f".//{qname(DAV, DavProp.SYNC_TOKEN)}")
        == "http://icaldav.org/ns/sync-tokens/123"
    )

    sccs = root.find(f".//{qname(CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET)}")
    assert sccs is not None
    assert [child.attrib.get("name") for child in sccs] == [
        "VEVENT",
        "VTODO",
        "VJOURNAL",
    ]

    cups = root.find(f".//{qname(DAV, DavProp.CURRENT_USER_PRIVILEGE_SET)}")
    assert cups is not None
    priv_tags = [strip_ns(p[0].tag) for p in cups.findall(qname(DAV, "privilege"))]
    assert {"read", "write", "all"}.issubset(priv_tags)

    srs = root.find(f".//{qname(DAV, DavProp.SUPPORTED_REPORT_SET)}")
    assert srs is not None
    reports = [strip_ns(r[0].tag) for r in srs.findall(f".//{qname(DAV, 'report')}")]
    assert reports == ["calendar-query", "calendar-multiget", "free-busy-query"]

    statuses = [el.text for el in root.findall(f".//{qname(DAV, 'status')}")]
    assert statuses == [
        "HTTP/1.1 200 OK",
        "HTTP/1.1 403 Forbidden",
        "HTTP/1.1 404 Not Found",
    ]


def test_build_dav_acl_xml_serialization_variants() -> None:
    """Test ACL XML builders for abstract privileges, deny/protected ACEs, and empty owner."""
    sps = [
        SupportedPrivilege(
            tag=PropertyTag(DAV, DavPrivilege.ALL),
            description="All",
            abstract=True,
        )
    ]
    aces = [
        AccessControlEntry(
            principal_href="/principals/bob/",
            deny=(PropertyTag(DAV, DavPrivilege.WRITE),),
            protected=True,
        )
    ]
    ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/work/",
                propstats=[
                    PropstatBlock(
                        status_code=200,
                        properties={
                            PropertyTag(
                                DAV, DavProp.OWNER
                            ): SpecialPropertyValue.EMPTY_HREF,
                            PropertyTag(DAV, DavProp.SUPPORTED_PRIVILEGE_SET): sps,
                            PropertyTag(DAV, DavProp.ACL): aces,
                            PropertyTag(DAV, DavProp.ACL_RESTRICTIONS): ["grant-only"],
                            PropertyTag(DAV, DavProp.INHERITED_ACL_SET): ["/"],
                        },
                    )
                ],
            )
        ]
    )
    root = ET.fromstring(build_propfind_response_xml(ms))
    owner = root.find(f".//{qname(DAV, 'owner')}")
    assert owner is not None
    assert len(owner) == 0
    assert (
        root.find(f".//{qname(DAV, 'supported-privilege')}/{qname(DAV, 'abstract')}")
        is not None
    )
    assert (
        root.find(
            f".//{qname(DAV, 'ace')}/{qname(DAV, 'deny')}/{qname(DAV, 'privilege')}/{qname(DAV, 'write')}"
        )
        is not None
    )
    assert root.find(f".//{qname(DAV, 'ace')}/{qname(DAV, 'protected')}") is not None
    assert (
        root.find(f".//{qname(DAV, 'acl-restrictions')}/{qname(DAV, 'grant-only')}")
        is not None
    )
    assert (
        root.find(f".//{qname(DAV, 'inherited-acl-set')}/{qname(DAV, 'href')}")
        is not None
    )


@pytest.mark.parametrize(
    ("prop_tag", "bad_value"),
    [
        (PropertyTag(DAV, DavProp.OWNER), ""),
        (PropertyTag(DAV, DavProp.OWNER), SpecialPropertyValue.UNAUTHENTICATED),
        (PropertyTag(DAV, DavProp.GROUP), ""),
        (PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL), ""),
        (
            PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL),
            SpecialPropertyValue.EMPTY_HREF,
        ),
        (
            PropertyTag(DAV, DavProp.PRINCIPAL_URL),
            SpecialPropertyValue.UNAUTHENTICATED,
        ),
    ],
    ids=[
        "owner-empty-str",
        "owner-unauth",
        "group-empty-str",
        "cup-empty-str",
        "cup-empty-href",
        "principal-url-unauth",
    ],
)
def test_build_propfind_response_rejects_invalid_href_sentinels(
    prop_tag: PropertyTag,
    bad_value: str | SpecialPropertyValue,
) -> None:
    """XML builders reject empty strings and mismatched SpecialPropertyValue markers."""
    ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/work/",
                propstats=[
                    PropstatBlock(status_code=200, properties={prop_tag: bad_value})
                ],
            )
        ]
    )
    with pytest.raises(ValueError):
        build_propfind_response_xml(ms)


def test_parse_multistatus_empty_displayname_and_404_getetag() -> None:
    """Empty <d:displayname/> and 404 <d:getetag/> preserve empty string values."""
    xml_bytes = b"""<?xml version="1.0" encoding="utf-8"?>
    <d:multistatus xmlns:d="DAV:">
        <d:response>
            <d:href>/work/</d:href>
            <d:propstat>
                <d:prop><d:displayname/></d:prop>
                <d:status>HTTP/1.1 200 OK</d:status>
            </d:propstat>
            <d:propstat>
                <d:prop><d:getetag/></d:prop>
                <d:status>HTTP/1.1 404 Not Found</d:status>
            </d:propstat>
        </d:response>
    </d:multistatus>
    """
    items = parse_multistatus_xml(xml_bytes)
    assert len(items) == 1
    assert items[0].displayname == ""
    assert items[0].propstats[1].status_code == 404
    assert items[0].propstats[1].properties == {PropertyTag(DAV, DavProp.GETETAG): ""}


@pytest.mark.parametrize(
    ("raw_value", "expected_text"),
    [
        ("\x00xml:<broken", "<broken"),
        ("\x00xml:<!DOCTYPE x><x/>", "<!DOCTYPE x><x/>"),
        (
            f"\x00xml:{'<a>' * (MAX_XML_DEPTH + 1)}{'</a>' * (MAX_XML_DEPTH + 1)}",
            f"{'<a>' * (MAX_XML_DEPTH + 1)}{'</a>' * (MAX_XML_DEPTH + 1)}",
        ),
    ],
    ids=["broken", "doctype", "excessive-depth"],
)
def test_build_propfind_response_malformed_infoset_strips_nul_prefix(
    raw_value: str,
    expected_text: str,
) -> None:
    """Corrupted or unsafe Infoset payloads fall back to escaped text without illegal NUL bytes."""
    tag = PropertyTag("urn:x", "corrupt")
    ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/work/",
                propstats=[PropstatBlock(status_code=200, properties={tag: raw_value})],
            )
        ]
    )
    xml_bytes = build_propfind_response_xml(ms)
    assert b"\x00" not in xml_bytes
    root = ET.fromstring(xml_bytes)
    assert root.findtext(f".//{qname('urn:x', 'corrupt')}") == expected_text


@pytest.mark.parametrize(
    ("prop_xml", "prop_key", "expected"),
    [
        (
            "<d:current-user-principal>\n  <d:href> /principals/alice/ </d:href>\n</d:current-user-principal>",
            PropertyTag(DAV, "current-user-principal"),
            "/principals/alice/",
        ),
        (
            '<DAV:current-user-principal xmlns:DAV="DAV:"><DAV:href>/principals/bob/</DAV:href></DAV:current-user-principal>',
            PropertyTag(DAV, "current-user-principal"),
            "/principals/bob/",
        ),
        (
            '<n0:principal-URL xmlns:n0="DAV:"><n0:href>/principals/alice/</n0:href></n0:principal-URL>',
            PropertyTag(DAV, "principal-URL"),
            "/principals/alice/",
        ),
        (
            '<owner xmlns="DAV:"><href>/principals/alice/</href></owner>',
            PropertyTag(DAV, "owner"),
            "/principals/alice/",
        ),
        (
            "<d:group><d:href>/principals/team/</d:href></d:group>",
            PropertyTag(DAV, "group"),
            "/principals/team/",
        ),
        (
            "<d:current-user-principal><d:unauthenticated/></d:current-user-principal>",
            PropertyTag(DAV, "current-user-principal"),
            "",
        ),
        (
            "<d:current-user-principal/>",
            PropertyTag(DAV, "current-user-principal"),
            "",
        ),
        (
            "<d:current-user-principal>ignored<d:href>/principals/alice/</d:href></d:current-user-principal>",
            PropertyTag(DAV, "current-user-principal"),
            "/principals/alice/",
        ),
        (
            "<d:owner><d:href>/principals/first/</d:href><d:href>/principals/second/</d:href></d:owner>",
            PropertyTag(DAV, "owner"),
            "/principals/first/",
        ),
        (
            "<d:owner><d:href/><d:href>   </d:href><d:href>/principals/valid/</d:href></d:owner>",
            PropertyTag(DAV, "owner"),
            "/principals/valid/",
        ),
        (
            "<d:owner><d:href>/a<d:x/>/b</d:href></d:owner>",
            PropertyTag(DAV, "owner"),
            "",
        ),
        (
            '<d:owner><x:href xmlns:x="urn:example">/not-dav/</x:href></d:owner>',
            PropertyTag(DAV, "owner"),
            "",
        ),
        (
            '<x:owner xmlns:x="urn:example"><d:href>/spoof/</d:href></x:owner>',
            PropertyTag("urn:example", "owner"),
            "",
        ),
        (
            '<d:owner><href xmlns="">/unqualified/</href></d:owner>',
            PropertyTag(DAV, "owner"),
            "",
        ),
        (
            "<d:owner><d:wrapper><d:href>/nested/</d:href></d:wrapper></d:owner>",
            PropertyTag(DAV, "owner"),
            "",
        ),
        (
            '<d:owner><x:href xmlns:x="urn:example">/spoof/</x:href><d:href>/real/</d:href></d:owner>',
            PropertyTag(DAV, "owner"),
            "/real/",
        ),
    ],
    ids=[
        "current-user-principal-whitespace",
        "current-user-principal-DAV-prefix",
        "principal-URL-n0-prefix",
        "owner-default-ns",
        "group",
        "unauthenticated",
        "empty-current-user-principal",
        "surrounding-text-with-href",
        "single-href-multiple-takes-first",
        "skips-empty-and-whitespace-hrefs",
        "ignores-href-with-child-element",
        "ignores-non-dav-href-child",
        "ignores-non-dav-property-namespace",
        "ignores-unqualified-href",
        "ignores-indirect-nested-href",
        "mixed-spoofed-and-valid-href",
    ],
)
def test_parse_multistatus_single_href_properties(
    prop_xml: str,
    prop_key: PropertyTag,
    expected: str,
) -> None:
    """Single-href WebDAV properties preserve nested DAV:href strings across prefixes and edge cases."""
    xml_bytes = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
        "<d:response><d:href>/</d:href><d:propstat>"
        f"<d:prop>{prop_xml}</d:prop>"
        "<d:status>HTTP/1.1 200 OK</d:status>"
        "</d:propstat></d:response></d:multistatus>"
    ).encode()
    items = parse_multistatus_xml(xml_bytes)
    assert len(items) == 1
    assert items[0].propstats[0].properties[prop_key] == expected


@pytest.mark.parametrize(
    ("prop_xml", "prop_key", "expected"),
    [
        ("<c:calendar-home-set/>", PropertyTag(CALDAV, "calendar-home-set"), []),
        (
            "<c:calendar-home-set><d:href>/calendars/alice/</d:href></c:calendar-home-set>",
            PropertyTag(CALDAV, "calendar-home-set"),
            ["/calendars/alice/"],
        ),
        (
            "<c:calendar-home-set><d:href>/cal1/</d:href><d:href>/cal2/</d:href></c:calendar-home-set>",
            PropertyTag(CALDAV, "calendar-home-set"),
            ["/cal1/", "/cal2/"],
        ),
        (
            "<c:calendar-home-set><d:href>  </d:href><d:href>/cal1/</d:href></c:calendar-home-set>",
            PropertyTag(CALDAV, "calendar-home-set"),
            ["/cal1/"],
        ),
        (
            '<c:calendar-home-set><x:href xmlns:x="urn:example">/bad/</x:href></c:calendar-home-set>',
            PropertyTag(CALDAV, "calendar-home-set"),
            [],
        ),
        (
            "<c:calendar-user-address-set><d:href>mailto:alice@example.com</d:href><d:href>/principals/alice/</d:href></c:calendar-user-address-set>",
            PropertyTag(CALDAV, "calendar-user-address-set"),
            ["mailto:alice@example.com", "/principals/alice/"],
        ),
        (
            "<d:inherited-acl-set/>",
            PropertyTag(DAV, "inherited-acl-set"),
            [],
        ),
        (
            "<d:principal-collection-set><d:href>/principals/</d:href></d:principal-collection-set>",
            PropertyTag(DAV, "principal-collection-set"),
            ["/principals/"],
        ),
        (
            "<d:alternate-URI-set><d:href>ldap://example.com/uid=alice</d:href></d:alternate-URI-set>",
            PropertyTag(DAV, "alternate-URI-set"),
            ["ldap://example.com/uid=alice"],
        ),
        (
            "<d:group-member-set><d:href>/principals/alice/</d:href></d:group-member-set>",
            PropertyTag(DAV, "group-member-set"),
            ["/principals/alice/"],
        ),
        (
            "<d:group-membership><d:href>/principals/group1/</d:href></d:group-membership>",
            PropertyTag(DAV, "group-membership"),
            ["/principals/group1/"],
        ),
        (
            "<c:calendar-home-set><d:href>/cal1/</d:href><d:href>/cal1/</d:href></c:calendar-home-set>",
            PropertyTag(CALDAV, "calendar-home-set"),
            ["/cal1/", "/cal1/"],
        ),
        (
            '<c:calendar-home-set><x:href xmlns:x="urn:example">/bad/</x:href><d:href>/cal1/</d:href></c:calendar-home-set>',
            PropertyTag(CALDAV, "calendar-home-set"),
            ["/cal1/"],
        ),
    ],
    ids=[
        "calendar-home-set-empty",
        "calendar-home-set-one",
        "calendar-home-set-two",
        "calendar-home-set-skips-whitespace",
        "calendar-home-set-ignores-non-dav-href",
        "calendar-user-address-set-two",
        "inherited-acl-set-empty",
        "principal-collection-set-one",
        "alternate-URI-set-one",
        "group-member-set-one",
        "group-membership-one",
        "calendar-home-set-preserves-duplicates",
        "calendar-home-set-mixed-spoofed-and-valid",
    ],
)
def test_parse_multistatus_href_set_properties(
    prop_xml: str,
    prop_key: PropertyTag,
    expected: list[str],
) -> None:
    """RFC (href*) properties always parse as list[str] regardless of cardinality."""
    xml_bytes = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
        "<d:response><d:href>/</d:href><d:propstat>"
        f"<d:prop>{prop_xml}</d:prop>"
        "<d:status>HTTP/1.1 200 OK</d:status>"
        "</d:propstat></d:response></d:multistatus>"
    ).encode()
    items = parse_multistatus_xml(xml_bytes)
    assert len(items) == 1
    assert items[0].propstats[0].properties[prop_key] == expected


def test_parse_multistatus_pcdata_ignores_nested_href() -> None:
    """PCDATA properties such as getetag and displayname never extract nested DAV:href lists."""
    xml_bytes = b"""<?xml version="1.0" encoding="utf-8"?>
    <d:multistatus xmlns:d="DAV:">
        <d:response>
            <d:href>/work/event.ics</d:href>
            <d:propstat>
                <d:prop>
                    <d:getetag><d:href>a</d:href><d:href>b</d:href></d:getetag>
                    <d:displayname><d:href>Name</d:href></d:displayname>
                </d:prop>
                <d:status>HTTP/1.1 200 OK</d:status>
            </d:propstat>
        </d:response>
    </d:multistatus>
    """
    items = parse_multistatus_xml(xml_bytes)
    assert len(items) == 1
    assert items[0].etag == ""
    assert items[0].normalized_etag == ""
    assert items[0].displayname == ""


def test_parse_multistatus_404_href_properties() -> None:
    """404 propstat entries keep schema-consistent empty values for href properties."""
    xml_bytes = b"""<?xml version="1.0" encoding="utf-8"?>
    <d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
        <d:response>
            <d:href>/work/</d:href>
            <d:propstat>
                <d:prop>
                    <d:current-user-principal/>
                    <c:calendar-home-set/>
                </d:prop>
                <d:status>HTTP/1.1 404 Not Found</d:status>
            </d:propstat>
        </d:response>
    </d:multistatus>
    """
    items = parse_multistatus_xml(xml_bytes)
    assert len(items) == 1
    assert items[0].propstats[0].status_code == 404
    assert items[0].propstats[0].properties == {
        PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL): "",
        PropertyTag(CALDAV, CalDavProp.CALENDAR_HOME_SET): [],
    }


@pytest.mark.parametrize(
    "href_list",
    [
        [],
        ["/principals/"],
        ["/principals/", "/groups/"],
    ],
    ids=["zero", "one", "two"],
)
def test_propfind_href_properties_round_trip(href_list: list[str]) -> None:
    """build_propfind_response_xml -> parse_multistatus_xml preserves href values and set cardinality.

    Note: _build_caldav_property still serializes single strings for calendar-home-set and
    calendar-user-address-set, so re-serialization is verified for the Sequence[str] DAV set
    properties (inherited-acl-set and principal-collection-set) alongside single-href properties.
    """
    ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/principals/alice/",
                propstats=[
                    PropstatBlock(
                        status_code=200,
                        properties={
                            PropertyTag(
                                DAV, DavProp.CURRENT_USER_PRINCIPAL
                            ): "/principals/alice/",
                            PropertyTag(
                                DAV, DavProp.PRINCIPAL_URL
                            ): "/principals/alice/",
                            PropertyTag(DAV, DavProp.OWNER): "/principals/alice/",
                            PropertyTag(DAV, DavProp.INHERITED_ACL_SET): href_list,
                            PropertyTag(
                                DAV, DavProp.PRINCIPAL_COLLECTION_SET
                            ): href_list,
                            PropertyTag(
                                CALDAV, CalDavProp.CALENDAR_HOME_SET
                            ): "/calendars/alice/",
                            PropertyTag(
                                CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET
                            ): "mailto:alice@example.com",
                        },
                    )
                ],
            )
        ]
    )
    xml_bytes = build_propfind_response_xml(ms)
    items = parse_multistatus_xml(xml_bytes)
    assert len(items) == 1
    props = items[0].propstats[0].properties
    assert props[PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL)] == (
        "/principals/alice/"
    )
    assert props[PropertyTag(DAV, DavProp.PRINCIPAL_URL)] == "/principals/alice/"
    assert props[PropertyTag(DAV, DavProp.OWNER)] == "/principals/alice/"
    assert props[PropertyTag(DAV, DavProp.INHERITED_ACL_SET)] == href_list
    assert props[PropertyTag(DAV, DavProp.PRINCIPAL_COLLECTION_SET)] == href_list
    assert props[PropertyTag(CALDAV, CalDavProp.CALENDAR_HOME_SET)] == [
        "/calendars/alice/"
    ]
    assert props[PropertyTag(CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET)] == [
        "mailto:alice@example.com"
    ]

    # Re-serializing parsed href-set properties must preserve list cardinality (no char iteration).
    rebuilt = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/principals/alice/",
                propstats=[
                    PropstatBlock(
                        status_code=200,
                        properties={
                            PropertyTag(DAV, DavProp.INHERITED_ACL_SET): props[
                                PropertyTag(DAV, DavProp.INHERITED_ACL_SET)
                            ],
                            PropertyTag(DAV, DavProp.PRINCIPAL_COLLECTION_SET): props[
                                PropertyTag(DAV, DavProp.PRINCIPAL_COLLECTION_SET)
                            ],
                        },
                    )
                ],
            )
        ]
    )
    reparsed = parse_multistatus_xml(build_propfind_response_xml(rebuilt))
    assert (
        reparsed[0].propstats[0].properties[PropertyTag(DAV, DavProp.INHERITED_ACL_SET)]
        == href_list
    )
    assert (
        reparsed[0]
        .propstats[0]
        .properties[PropertyTag(DAV, DavProp.PRINCIPAL_COLLECTION_SET)]
        == href_list
    )


def test_propfind_weak_etag_round_trip() -> None:
    """PROPFIND XML serialization and normalized_etag preserve weak ETags (W/"...")."""
    ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/work/event.ics",
                propstats=[
                    PropstatBlock(
                        status_code=200,
                        properties={PropertyTag(DAV, DavProp.GETETAG): 'W/"weak-1"'},
                    )
                ],
            )
        ]
    )
    xml_bytes = build_propfind_response_xml(ms)
    assert b'W/"weak-1"' in xml_bytes
    items = parse_multistatus_xml(xml_bytes)
    assert len(items) == 1
    assert items[0].etag == 'W/"weak-1"'
    assert items[0].normalized_etag == 'W/"weak-1"'


def test_expanded_property_value_replaces_descendant_hrefs_and_preserves_tail() -> None:
    """ExpandedPropertyValue replaces leaf DAV:href descendants (including ACL and Infoset) without replacing root DAV:href."""
    alice_resp = WebDavResourceStatus(
        href="/principals/alice/",
        propstats=[
            PropstatBlock(
                status_code=200,
                properties={PropertyTag(DAV, DavProp.DISPLAYNAME): "Alice"},
            )
        ],
    )
    missing_resp = WebDavResourceStatus(href="/missing/", status_code=404)
    infoset_elem = ET.fromstring(
        '<x:refs xmlns:x="urn:x" xmlns:d="DAV:">'
        "<d:href>\n  /principals/alice/\n</d:href>, "
        "<d:href>/missing/</d:href>, "
        "<d:href>mailto:alice@example.com</d:href>"
        "</x:refs>"
    )
    infoset_val = encode_infoset(infoset_elem)
    root_href_val = encode_infoset(
        ET.fromstring('<d:href xmlns:d="DAV:">/principals/alice/</d:href>')
    )
    acl_val = [
        AccessControlEntry(
            principal_href="/principals/alice/",
            grant=(PropertyTag(DAV, DavPrivilege.READ),),
        )
    ]

    assert extract_property_hrefs(PropertyTag("urn:x", "refs"), infoset_val) == [
        "/principals/alice/",
        "/missing/",
        "mailto:alice@example.com",
    ]
    assert extract_property_hrefs(PropertyTag(DAV, "href"), root_href_val) == []
    assert extract_property_hrefs(PropertyTag(DAV, DavProp.ACL), acl_val) == [
        "/principals/alice/"
    ]
    assert (
        extract_property_hrefs(
            PropertyTag(DAV, "group-member-set"), "/principals/alice/"
        )
        == []
    )

    ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/work/",
                propstats=[
                    PropstatBlock(
                        status_code=200,
                        properties={
                            PropertyTag("urn:x", "refs"): ExpandedPropertyValue(
                                raw_value=infoset_val,
                                expanded_hrefs={
                                    "/principals/alice/": alice_resp,
                                    "/missing/": missing_resp,
                                },
                            ),
                            PropertyTag(DAV, DavProp.ACL): ExpandedPropertyValue(
                                raw_value=acl_val,
                                expanded_hrefs={"/principals/alice/": alice_resp},
                            ),
                            PropertyTag(DAV, "href"): ExpandedPropertyValue(
                                raw_value=root_href_val,
                                expanded_hrefs={"/principals/alice/": alice_resp},
                            ),
                        },
                    )
                ],
            )
        ]
    )
    root = ET.fromstring(build_propfind_response_xml(ms))
    refs = root.find(f".//{qname('urn:x', 'refs')}")
    assert refs is not None
    assert [c.tag for c in refs] == [
        qname(DAV, "response"),
        qname(DAV, "response"),
        qname(DAV, "href"),
    ]
    assert refs[0].tail == ", "
    assert refs[1].findtext(qname(DAV, "status")) == "HTTP/1.1 404 Not Found"
    assert refs[2].text == "mailto:alice@example.com"

    acl_resp = root.find(
        f".//{qname(DAV, 'acl')}/{qname(DAV, 'ace')}/{qname(DAV, 'principal')}/{qname(DAV, 'response')}"
    )
    assert acl_resp is not None
    assert acl_resp.findtext(f".//{qname(DAV, 'displayname')}") == "Alice"

    dead_href = root.find(f".//{qname(DAV, 'prop')}/{qname(DAV, 'href')}")
    assert dead_href is not None and len(dead_href) == 0


def test_webdav_resource_status_rejects_status_with_propstats() -> None:
    """WebDavResourceStatus forbids combining direct status_code with propstats."""
    with pytest.raises(ValueError, match="status_code"):
        WebDavResourceStatus(
            href="/work/",
            status_code=404,
            propstats=[PropstatBlock(status_code=200, properties={})],
        )


def test_expanded_property_skips_nested_dav_response_hrefs() -> None:
    """Dead properties embedding <DAV:response> keep their inner <DAV:href> untouched."""
    embedded = encode_infoset(
        ET.fromstring(
            '<x:log xmlns:x="urn:x" xmlns:d="DAV:">'
            "<d:response><d:href>/principals/alice/</d:href>"
            "<d:status>HTTP/1.1 200 OK</d:status></d:response>"
            "<d:href>/principals/alice/</d:href>"
            "</x:log>"
        )
    )
    assert extract_property_hrefs(PropertyTag("urn:x", "log"), embedded) == [
        "/principals/alice/"
    ]
    alice_resp = WebDavResourceStatus(href="/principals/alice/", status_code=403)
    ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/work/",
                propstats=[
                    PropstatBlock(
                        status_code=200,
                        properties={
                            PropertyTag("urn:x", "log"): ExpandedPropertyValue(
                                raw_value=embedded,
                                expanded_hrefs={"/principals/alice/": alice_resp},
                            )
                        },
                    )
                ],
            )
        ]
    )
    log_el = ET.fromstring(build_propfind_response_xml(ms)).find(
        f".//{qname('urn:x', 'log')}"
    )
    assert log_el is not None
    assert [c.tag for c in log_el] == [qname(DAV, "response"), qname(DAV, "response")]
    assert log_el[0].find(qname(DAV, "response")) is None
    assert log_el[0].findtext(qname(DAV, "status")) == "HTTP/1.1 200 OK"
    assert log_el[0].findtext(qname(DAV, "href")) == "/principals/alice/"
    assert log_el[1].findtext(qname(DAV, "status")) == "HTTP/1.1 403 Forbidden"


def test_build_propfind_response_name_only_emits_empty_elements() -> None:
    """200 OK propstat entries marked NAME_ONLY serialize as empty elements without text."""
    ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/work/",
                propstats=[
                    PropstatBlock(
                        status_code=200,
                        properties={
                            PropertyTag(
                                DAV, DavProp.RESOURCETYPE
                            ): SpecialPropertyValue.NAME_ONLY,
                            PropertyTag(
                                DAV, DavProp.DISPLAYNAME
                            ): SpecialPropertyValue.NAME_ONLY,
                            PropertyTag(
                                CALDAV, CalDavProp.CALENDAR_DESCRIPTION
                            ): SpecialPropertyValue.NAME_ONLY,
                        },
                    )
                ],
            )
        ]
    )
    root = ET.fromstring(build_propfind_response_xml(ms))
    prop = root.find(f".//{qname(DAV, 'prop')}")
    assert prop is not None
    assert [child.tag for child in prop] == [
        qname(DAV, DavProp.RESOURCETYPE),
        qname(DAV, DavProp.DISPLAYNAME),
        qname(CALDAV, CalDavProp.CALENDAR_DESCRIPTION),
    ]
    assert all(len(child) == 0 and child.text is None for child in prop)


def test_parse_multistatus_preserves_distinct_and_null_namespaces() -> None:
    """Properties sharing a local name across namespaces (including null) do not collide or spoof DAV:."""
    xml_bytes = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<d:multistatus xmlns:d="DAV:" xmlns:x="urn:custom">'
        b"<d:response><d:href>/work/</d:href><d:propstat><d:prop>"
        b"<d:displayname>Real</d:displayname>"
        b"<x:displayname>Custom</x:displayname>"
        b'<displayname xmlns="">Spoof</displayname>'
        b'<d:resourcetype><x:collection/><collection xmlns=""/></d:resourcetype>'
        b"</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
        b"</d:multistatus>"
    )
    items = parse_multistatus_xml(xml_bytes)
    assert len(items) == 1
    assert items[0].displayname == "Real"
    assert items[0].is_collection is False
    props = items[0].propstats[0].properties
    assert props[PropertyTag(DAV, DavProp.DISPLAYNAME)] == "Real"
    assert props[PropertyTag("urn:custom", "displayname")] == "Custom"
    assert props[PropertyTag("", "displayname")] == "Spoof"
    assert props[PropertyTag(DAV, DavProp.RESOURCETYPE)] == [
        PropertyTag("urn:custom", "collection")
    ]


def test_build_propfind_response_supported_collation_set() -> None:
    """Serialize CALDAV:supported-collation-set with CALDAV:supported-collation children."""
    ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/work/",
                propstats=[
                    PropstatBlock(
                        status_code=200,
                        properties={
                            PropertyTag(CALDAV, CalDavProp.SUPPORTED_COLLATION_SET): [
                                "i;ascii-casemap",
                                "i;octet",
                            ]
                        },
                    )
                ],
            )
        ]
    )
    root = ET.fromstring(build_propfind_response_xml(ms))
    scs = root.find(f".//{qname(CALDAV, CalDavProp.SUPPORTED_COLLATION_SET)}")
    assert scs is not None
    assert scs.attrib == {}
    assert [child.tag for child in scs] == [qname(CALDAV, "supported-collation")] * 2
    assert [child.text for child in scs] == ["i;ascii-casemap", "i;octet"]
    assert all(len(child) == 0 and not child.attrib for child in scs)


def test_build_propfind_response_sync_token_and_direct_error_condition() -> None:
    """Multi-Status emits trailing DAV:sync-token and direct-status DAV:error when provided."""
    with pytest.raises(ValueError, match="error_condition"):
        WebDavResourceStatus(
            href="/work/",
            propstats=[PropstatBlock(status_code=200, properties={})],
            error_condition=(DAV, "valid-sync-token"),
        )

    ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/work/gone.ics",
                status_code=404,
            ),
            WebDavResourceStatus(
                href="/work/sub/",
                status_code=403,
                error_condition=(DAV, "valid-sync-token"),
            ),
        ],
        sync_token="data:,next:2",
    )
    root = ET.fromstring(build_propfind_response_xml(ms))
    sync_tok = root.find(qname(DAV, "sync-token"))
    assert sync_tok is not None and sync_tok.text == "data:,next:2"
    responses = root.findall(qname(DAV, "response"))
    assert [r.findtext(qname(DAV, "href")) for r in responses] == [
        "/work/gone.ics",
        "/work/sub/",
    ]
    assert (
        responses[1].find(f"{qname(DAV, 'error')}/{qname(DAV, 'valid-sync-token')}")
        is not None
    )


def test_propfind_serializes_and_parses_calendar_limits() -> None:
    """PROPFIND serializes and parses optional RFC 4791 §5.2.6–§5.2.9 limit properties."""
    ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/cal/",
                propstats=[
                    PropstatBlock(
                        status_code=200,
                        properties={
                            PropertyTag(DAV, DavProp.RESOURCETYPE): [
                                "collection",
                                "calendar",
                            ],
                            PropertyTag(
                                CALDAV, CalDavProp.MIN_DATE_TIME
                            ): "20260101T000000Z",
                            PropertyTag(
                                CALDAV, CalDavProp.MAX_DATE_TIME
                            ): "20261231T235959Z",
                            PropertyTag(CALDAV, CalDavProp.MAX_INSTANCES): "10",
                            PropertyTag(
                                CALDAV, CalDavProp.MAX_ATTENDEES_PER_INSTANCE
                            ): "25",
                        },
                    )
                ],
            )
        ]
    )
    xml_bytes = build_propfind_response_xml(ms)
    items = parse_discovery_multistatus_xml(xml_bytes)
    assert len(items) == 1
    item = items[0]
    assert item.min_date_time == datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
    assert item.max_date_time == datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC)
    assert item.max_instances == 10
    assert item.max_attendees_per_instance == 25


def test_propfind_limit_accessors_ignore_malformed_values() -> None:
    """PropfindItem limit accessors return None for non-UTC or non-positive values."""
    xml_bytes = (
        f'<d:multistatus xmlns:d="DAV:" xmlns:c="{CALDAV}">'
        "<d:response><d:href>/cal/</d:href><d:propstat><d:prop>"
        "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>"
        "<c:min-date-time>2026-01-01T00:00:00Z</c:min-date-time>"
        "<c:max-date-time>20260230T000000Z</c:max-date-time>"
        "<c:max-instances>0</c:max-instances>"
        f"<c:max-attendees-per-instance>{'9' * 5000}</c:max-attendees-per-instance>"
        "</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
        "</d:multistatus>"
    ).encode()
    item = parse_discovery_multistatus_xml(xml_bytes)[0]
    assert item.min_date_time is None
    assert item.max_date_time is None
    assert item.max_instances is None
    assert item.max_attendees_per_instance is None

    unicode_digit_xml = (
        f'<d:multistatus xmlns:d="DAV:" xmlns:c="{CALDAV}">'
        "<d:response><d:href>/cal/</d:href><d:propstat><d:prop>"
        "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>"
        "<c:max-attendees-per-instance>\u0662</c:max-attendees-per-instance>"
        "</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
        "</d:multistatus>"
    ).encode()
    assert (
        parse_discovery_multistatus_xml(unicode_digit_xml)[0].max_attendees_per_instance
        is None
    )
