"""Unit tests for RFC 3744 §8.1 ACL request XML parsing."""

import xml.etree.ElementTree as ET

import pytest

from icaldav.protocol import CALDAV, CalDavPrivilege
from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
    SupportedPrivilege,
)
from icaldav.webdav.protocol import DAV, DavPrivilege, DavProp, qname
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.acl import (
    build_acl_request_xml,
    parse_acl_element,
    parse_acl_request,
    parse_current_user_privilege_set_element,
    parse_dav_acl_property,
    parse_supported_privilege_set_element,
)
from icaldav.webdav.xml.codec import parse_xml


def test_parse_acl_request_empty_acl() -> None:
    """Empty <DAV:acl/> parses to an empty ACE list."""
    assert parse_acl_request(b'<D:acl xmlns:D="DAV:"/>') == []


def test_parse_acl_request_allows_pretty_printed_whitespace() -> None:
    """Pretty-printed whitespace inside element-only containers parses cleanly."""
    xml = (
        b'<D:acl xmlns:D="DAV:">\n'
        b"  <D:ace>\n"
        b"    <D:principal>\n"
        b"      <D:all/>\n"
        b"    </D:principal>\n"
        b"    <D:grant>\n"
        b"      <D:privilege>\n"
        b"        <D:read/>\n"
        b"      </D:privilege>\n"
        b"    </D:grant>\n"
        b"  </D:ace>\n"
        b"</D:acl>\n"
    )
    aces = parse_acl_request(xml)
    assert len(aces) == 1
    assert aces[0].principal_kind == PrincipalMatchKind.ALL
    assert aces[0].grant == (PropertyTag(DAV, DavPrivilege.READ),)


def test_parse_acl_request_all_principal_kinds_and_invert() -> None:
    """Parses href, all, authenticated, unauthenticated, self, property, and invert."""
    xml = (
        b'<D:acl xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:authenticated/></D:principal>"
        b"<D:grant><D:privilege><C:read-free-busy/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:invert><D:principal><D:property><D:owner/></D:property></D:principal></D:invert>"
        b"<D:deny><D:privilege><D:write/></D:privilege></D:deny></D:ace>"
        b"</D:acl>"
    )
    aces = parse_acl_request(xml)
    assert len(aces) == 3
    assert aces[0].principal_kind == PrincipalMatchKind.HREF
    assert aces[0].principal_href == "/principals/alice/"
    assert aces[0].grant == (PropertyTag(DAV, DavPrivilege.ALL),)
    assert aces[1].principal_kind == PrincipalMatchKind.AUTHENTICATED
    assert aces[1].grant == (PropertyTag(CALDAV, CalDavPrivilege.READ_FREE_BUSY),)
    assert aces[2].principal_kind == PrincipalMatchKind.PROPERTY
    assert aces[2].principal_property == PropertyTag(DAV, DavProp.OWNER)
    assert aces[2].invert is True
    assert aces[2].deny == (PropertyTag(DAV, DavPrivilege.WRITE),)


@pytest.mark.parametrize(
    "bad_xml",
    [
        b"",
        b"<not-xml",
        b'<D:propfind xmlns:D="DAV:"/>',
        b'<D:acl xmlns:D="DAV:"><D:bogus/></D:acl>',
        b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant><D:deny><D:privilege><D:write/></D:privilege></D:deny></D:ace></D:acl>',
        b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant><D:protected/></D:ace></D:acl>',
        b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant><D:inherited><D:href>/</D:href></D:inherited></D:ace></D:acl>',
        b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:grant><D:privilege><D:read>junk</D:read></D:privilege></D:grant></D:ace></D:acl>',
        b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:property><D:owner>junk</D:owner></D:property></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:grant/></D:ace></D:acl>',
        b'<D:acl xmlns:D="DAV:"><D:ace><D:invert><D:href>/p/</D:href></D:invert><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        b'<D:acl xmlns:D="DAV:">not-an-ace</D:acl>',
        b'<D:acl xmlns:D="DAV:"><D:ace>junk<D:principal><D:all/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal>tail<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        b'<D:acl xmlns:D="DAV:"><D:ace><D:invert>junk<D:principal><D:all/></D:principal></D:invert><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        b'<D:acl xmlns:D="DAV:"><D:ace><D:principal>junk<D:all/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:property>junk<D:owner/></D:property></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:grant>junk<D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:grant><D:privilege>junk<D:read/></D:privilege></D:grant></D:ace></D:acl>',
    ],
)
def test_parse_acl_request_rejects_malformed_xml(bad_xml: bytes) -> None:
    """Malformed ACL XML or ACE syntax raises ValueError."""
    with pytest.raises(ValueError):
        parse_acl_request(bad_xml)


@pytest.mark.parametrize(
    ("bad_xml", "match"),
    [
        (
            b'<D:acl xmlns:D="DAV:"><D:ace><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
            "DAV:principal or DAV:invert",
        ),
        (
            b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:invert><D:principal><D:self/></D:principal></D:invert><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
            "DAV:principal or DAV:invert",
        ),
        (
            b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal></D:ace></D:acl>',
            "DAV:grant or DAV:deny",
        ),
        (
            b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant><D:deny><D:privilege><D:write/></D:privilege></D:deny></D:ace></D:acl>',
            "DAV:grant or DAV:deny",
        ),
        (b'<!DOCTYPE D:acl><D:acl xmlns:D="DAV:"/>', "DOCTYPE"),
    ],
    ids=[
        "missing-principal",
        "both-principal-and-invert",
        "missing-action",
        "both-grant-and-deny",
        "doctype",
    ],
)
def test_parse_acl_request_validation_error_messages(
    bad_xml: bytes, match: str
) -> None:
    """Explicit ValueError messages are raised without relying on assert statements."""
    with pytest.raises(ValueError, match=match):
        parse_acl_request(bad_xml)


def test_parse_acl_request_ignores_foreign_namespace_extensions() -> None:
    """RFC 3744 §10 ignores unknown foreign-namespace children while preserving privilege/property tags."""
    xml = (
        b'<D:acl xmlns:D="DAV:" xmlns:X="urn:example:ext" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"  <X:metadata><D:ace>ignored-subtree</D:ace></X:metadata>"
        b"  <D:ace>"
        b"    <X:note>hello</X:note>"
        b"    <D:invert>"
        b"      <X:inv-ext/>"
        b"      <D:principal><X:p-ext/><D:property><X:owner-ext/></D:property></D:principal>"
        b"    </D:invert>"
        b"    <D:grant>"
        b"      <X:g-ext/>"
        b"      <D:privilege><C:read-free-busy/></D:privilege>"
        b"    </D:grant>"
        b"  </D:ace>"
        b"</D:acl>"
    )
    aces = parse_acl_request(xml)
    assert len(aces) == 1
    assert aces[0].invert is True
    assert aces[0].principal_kind == PrincipalMatchKind.PROPERTY
    assert aces[0].principal_property == PropertyTag("urn:example:ext", "owner-ext")
    assert aces[0].grant == (PropertyTag(CALDAV, CalDavPrivilege.READ_FREE_BUSY),)


def test_parse_acl_request_rejects_empty_grant_after_filtering_extensions() -> None:
    """Filtering foreign extensions must not make an empty DAV:grant valid."""
    xml = (
        b'<D:acl xmlns:D="DAV:" xmlns:X="urn:example:ext">'
        b"<D:ace><D:principal><D:all/></D:principal>"
        b"<D:grant><X:ext/></D:grant></D:ace></D:acl>"
    )
    with pytest.raises(ValueError, match="at least one DAV:privilege"):
        parse_acl_request(xml)


def test_parse_acl_request_ignores_foreign_extensions_in_empty_elements() -> None:
    """RFC 4918 §17 allows foreign extension children inside DTD-EMPTY DAV: elements."""
    xml = (
        b'<D:acl xmlns:D="DAV:" xmlns:X="urn:example:ext">'
        b"<D:ace>"
        b"<D:principal><D:all><X:ext/></D:all></D:principal>"
        b"<D:grant><D:privilege><D:read><X:ext/></D:read></D:privilege></D:grant>"
        b"</D:ace>"
        b"<D:ace>"
        b"<D:principal><D:property><D:owner><X:ext/></D:owner></D:property></D:principal>"
        b"<D:deny><D:privilege><D:write/></D:privilege></D:deny>"
        b"</D:ace>"
        b"</D:acl>"
    )
    aces = parse_acl_request(xml)
    assert len(aces) == 2
    assert aces[0].principal_kind == PrincipalMatchKind.ALL
    assert aces[0].grant == (PropertyTag(DAV, DavPrivilege.READ),)
    assert aces[1].principal_property == PropertyTag(DAV, DavProp.OWNER)

    bad_dav_inside_empty = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:all><D:read/></D:all></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"
    )
    with pytest.raises(ValueError, match="Unexpected child element"):
        parse_acl_request(bad_dav_inside_empty)


def test_parse_acl_element_reads_protected_and_inherited_metadata() -> None:
    """parse_acl_element parses RFC 3744 §5.5 protected and inherited ACE elements."""
    elem = parse_xml(
        b'<D:acl xmlns:D="DAV:">'
        b"  <D:ace>"
        b"    <D:principal><D:href>/principals/alice%20smith/</D:href></D:principal>"
        b"    <D:grant><D:privilege><D:all/></D:privilege></D:grant>"
        b"    <D:protected/>"
        b"  </D:ace>"
        b"  <D:ace>"
        b"    <D:principal><D:authenticated/></D:principal>"
        b"    <D:grant><D:privilege><D:read/></D:privilege></D:grant>"
        b"    <D:inherited><D:href>/shared/</D:href></D:inherited>"
        b"  </D:ace>"
        b"</D:acl>"
    )
    aces = parse_acl_element(elem)
    assert aces == [
        AccessControlEntry(
            principal_href="/principals/alice%20smith/",
            grant=(PropertyTag(DAV, DavPrivilege.ALL),),
            protected=True,
        ),
        AccessControlEntry(
            principal_kind=PrincipalMatchKind.AUTHENTICATED,
            grant=(PropertyTag(DAV, DavPrivilege.READ),),
            inherited_href="/shared/",
        ),
    ]


def test_build_acl_request_xml_round_trip_and_preserves_percent_encoding() -> None:
    """build_acl_request_xml round-trips all ACE kinds and preserves `%XX` escapes."""
    aces = [
        AccessControlEntry(
            principal_href="/dav/principals/alice%20smith/",
            grant=(
                PropertyTag(DAV, DavPrivilege.READ),
                PropertyTag(CALDAV, CalDavPrivilege.READ_FREE_BUSY),
            ),
        ),
        AccessControlEntry(
            principal_kind=PrincipalMatchKind.PROPERTY,
            principal_property=PropertyTag(DAV, DavProp.OWNER),
            invert=True,
            deny=(PropertyTag(DAV, DavPrivilege.WRITE),),
        ),
        AccessControlEntry(
            principal_kind=PrincipalMatchKind.SELF,
            grant=(PropertyTag(DAV, DavPrivilege.READ_ACL),),
        ),
    ]
    xml_bytes = build_acl_request_xml(aces)
    assert b"/dav/principals/alice%20smith/" in xml_bytes
    assert b"%2520" not in xml_bytes
    assert parse_acl_request(xml_bytes) == aces


def test_build_acl_request_xml_encodes_spaces_and_unicode_without_double_encoding() -> (
    None
):
    """Literal spaces and non-ASCII characters are encoded once while `%C3%A9` stays intact."""
    aces = [
        AccessControlEntry(
            principal_href="/principals/rené user/",
            grant=(PropertyTag(DAV, DavPrivilege.READ),),
        ),
        AccessControlEntry(
            principal_href="/principals/ren%C3%A9%20user/",
            grant=(PropertyTag(DAV, DavPrivilege.READ),),
        ),
        AccessControlEntry(
            principal_href="/principals/100%/",
            grant=(PropertyTag(DAV, DavPrivilege.READ),),
        ),
    ]
    xml_bytes = build_acl_request_xml(aces)
    parsed = parse_acl_request(xml_bytes)
    assert parsed[0].principal_href == "/principals/ren%C3%A9%20user/"
    assert parsed[1].principal_href == "/principals/ren%C3%A9%20user/"
    assert parsed[2].principal_href == "/principals/100%25/"


@pytest.mark.parametrize(
    ("ace", "match"),
    [
        (
            AccessControlEntry(
                principal_kind=PrincipalMatchKind.ALL,
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
                protected=True,
            ),
            "protected ACE",
        ),
        (
            AccessControlEntry(
                principal_kind=PrincipalMatchKind.ALL,
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
                inherited_href="/parent/",
            ),
            "inherited ACE",
        ),
        (
            AccessControlEntry(
                principal_kind=PrincipalMatchKind.ALL,
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
                inherited_href="",
            ),
            "inherited ACE",
        ),
        (
            AccessControlEntry(
                principal_href="   ",
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
            ),
            "non-empty",
        ),
        (
            AccessControlEntry(
                principal_href=" /principals/alice/ ",
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
            ),
            "surrounding whitespace",
        ),
        (
            AccessControlEntry(
                principal_href="/principals/alice\r\n/",
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
            ),
            "control characters",
        ),
    ],
    ids=[
        "protected",
        "inherited",
        "inherited-empty",
        "whitespace-href",
        "padded-href",
        "control-char-href",
    ],
)
def test_build_acl_request_xml_rejects_invalid_aces(
    ace: AccessControlEntry, match: str
) -> None:
    """build_acl_request_xml rejects immutable ACEs and invalid principal hrefs."""
    with pytest.raises(ValueError, match=match):
        build_acl_request_xml([ace])


def test_parse_current_user_privilege_set_element_deduplicates_and_ignores_ext() -> (
    None
):
    """Parses unique privileges in order and ignores foreign-namespace siblings."""
    elem = parse_xml(
        b'<D:current-user-privilege-set xmlns:D="DAV:" '
        b'xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:X="urn:example:ext">'
        b"  <X:meta/>"
        b"  <D:privilege><D:read/></D:privilege>"
        b"  <D:privilege><C:read-free-busy/></D:privilege>"
        b"  <D:privilege><D:read/></D:privilege>"
        b"</D:current-user-privilege-set>"
    )
    assert parse_current_user_privilege_set_element(elem) == [
        PropertyTag(DAV, DavPrivilege.READ),
        PropertyTag(CALDAV, CalDavPrivilege.READ_FREE_BUSY),
    ]


def test_parse_supported_privilege_set_element_handles_order_and_empty() -> None:
    """Accepts `<D:description>` before `<D:abstract/>` (RFC 3744 §5.3.1) and empty sets."""
    empty = parse_xml(b'<D:supported-privilege-set xmlns:D="DAV:"/>')
    assert parse_supported_privilege_set_element(empty) == []

    elem = parse_xml(
        b'<D:supported-privilege-set xmlns:D="DAV:" xmlns:X="urn:example:ext">'
        b"  <X:ext/>"
        b"  <D:supported-privilege>"
        b"    <D:privilege><D:all/></D:privilege>"
        b'    <D:description xml:lang="en">Any operation</D:description>'
        b"    <D:abstract/>"
        b"    <D:supported-privilege>"
        b"      <D:privilege><D:read/></D:privilege>"
        b'      <D:description xml:lang="en"/>'
        b"    </D:supported-privilege>"
        b"    <D:supported-privilege>"
        b"      <D:privilege><D:unlock/></D:privilege>"
        b"    </D:supported-privilege>"
        b"  </D:supported-privilege>"
        b"</D:supported-privilege-set>"
    )
    assert parse_supported_privilege_set_element(elem) == [
        SupportedPrivilege(
            tag=PropertyTag(DAV, DavPrivilege.ALL),
            description="Any operation",
            abstract=True,
            children=(
                SupportedPrivilege(
                    tag=PropertyTag(DAV, DavPrivilege.READ),
                    description="",
                ),
                SupportedPrivilege(
                    tag=PropertyTag(DAV, DavPrivilege.UNLOCK),
                    description="",
                ),
            ),
        )
    ]


def test_parse_supported_privilege_set_element_enforces_recursion_budget() -> None:
    """Deeply nested supported-privilege trees exceeding the budget raise ValueError."""
    root = ET.Element(qname(DAV, DavProp.SUPPORTED_PRIVILEGE_SET))
    parent = root
    for _ in range(35):
        node = ET.SubElement(parent, qname(DAV, "supported-privilege"))
        priv = ET.SubElement(node, qname(DAV, "privilege"))
        ET.SubElement(priv, qname(DAV, DavPrivilege.READ))
        desc = ET.SubElement(node, qname(DAV, "description"))
        desc.text = "level"
        parent = node
    with pytest.raises(ValueError, match="nesting depth exceeds limit"):
        parse_supported_privilege_set_element(root)


def test_parse_dav_acl_property_dispatches_and_gates_on_200() -> None:
    """parse_dav_acl_property returns [] on non-200 status and None for non-ACL tags."""
    acl_el = parse_xml(
        b'<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal>'
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"
    )
    assert parse_dav_acl_property(acl_el, status_code=403) == []
    assert len(parse_dav_acl_property(acl_el, status_code=200) or []) == 1
    assert (
        parse_dav_acl_property(parse_xml(b'<D:owner xmlns:D="DAV:"/>'), status_code=200)
        is None
    )
