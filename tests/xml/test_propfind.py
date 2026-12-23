"""Unit tests for PROPFIND XML request/response building and parsing."""

import xml.etree.ElementTree as ET

import pytest
from syrupy.assertion import SnapshotAssertion

from icaldav.engine.acl import (
    ALL_NON_ABSTRACT_PRIVILEGES,
    AccessControlEntry,
    SupportedPrivilege,
)
from icaldav.engine.models import (
    PropstatBlock,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.store.types import PropertyTag
from icaldav.xml.namespaces import (
    CALDAV,
    CALSERVER,
    DAV,
    CalDavProp,
    CalDavReport,
    CalServerProp,
    DavPrivilege,
    DavProp,
    qname,
    strip_ns,
)
from icaldav.xml.propfind import (
    build_propfind_response_xml,
    build_propfind_xml,
    parse_multistatus_xml,
    parse_propfind_request,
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


def test_build_propfind_xml(snapshot: SnapshotAssertion) -> None:
    """Test generating <d:propfind> XML payload bytes against snapshot."""
    xml_bytes = build_propfind_xml(["resourcetype", "getetag", "displayname"])
    assert xml_bytes.decode("utf-8") == snapshot


def test_build_propfind_xml_allprop() -> None:
    """Test generating <d:propfind> with empty props list produces <allprop> element."""
    xml_bytes = build_propfind_xml(None)
    assert b"allprop" in xml_bytes

    xml_bytes_empty = build_propfind_xml([])
    assert b"allprop" in xml_bytes_empty


def test_build_propfind_xml_qualified_props() -> None:
    """Test generating <d:propfind> with Clark-notation namespace qualified properties."""
    props = ["{DAV:}displayname", "{urn:ietf:params:xml:ns:caldav}calendar-data"]
    xml_bytes = build_propfind_xml(props)
    assert b"displayname" in xml_bytes
    assert b"calendar-data" in xml_bytes


def test_parse_propfind_request() -> None:
    """Test parsing PROPFIND request XML bodies."""
    # Empty / no body
    assert parse_propfind_request(b"") is None

    # <allprop/> body
    allprop_xml = (
        b'<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:allprop/></d:propfind>'
    )
    assert parse_propfind_request(allprop_xml) is None

    # <prop> body with DAV and CalDAV properties
    prop_xml = b"""<?xml version="1.0"?>
<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
    <d:prop>
        <d:resourcetype/>
        <d:owner/>
        <c:calendar-home-set/>
    </d:prop>
</d:propfind>"""
    parsed = parse_propfind_request(prop_xml)
    assert parsed == [
        PropertyTag(DAV, "resourcetype"),
        PropertyTag(DAV, "owner"),
        PropertyTag(CALDAV, "calendar-home-set"),
    ]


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


def test_parse_multistatus_billion_laughs_returns_empty() -> None:
    """Verify parse_multistatus_xml gracefully handles a Billion Laughs payload."""
    items = parse_multistatus_xml(BILLION_LAUGHS_XML)
    assert items == []


def test_parse_multistatus_xml_edge_cases() -> None:
    """Test parse_multistatus_xml with empty bytes, whitespace, and non-numeric status code."""
    assert parse_multistatus_xml(b"") == []
    assert parse_multistatus_xml(b"   \n  ") == []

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
    assert items[0].propstats[0].status_code == 200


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
                            PropertyTag(DAV, DavProp.OWNER): "",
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
    assert items[0].propstats[1].properties == {"getetag": ""}


def test_build_propfind_response_malformed_infoset_strips_nul_prefix() -> None:
    """Corrupted Infoset payloads fall back to escaped text without illegal NUL bytes."""
    tag = PropertyTag("urn:x", "corrupt")
    ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/work/",
                propstats=[
                    PropstatBlock(status_code=200, properties={tag: "\x00xml:<broken"})
                ],
            )
        ]
    )
    xml_bytes = build_propfind_response_xml(ms)
    assert b"\x00" not in xml_bytes
    root = ET.fromstring(xml_bytes)
    assert root.findtext(f".//{qname('urn:x', 'corrupt')}") == "<broken"
