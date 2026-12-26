"""Unit tests for RFC 3744 §8.1 ACL request XML parsing."""

import pytest

from icaldav.webdav.engine.acl import PrincipalMatchKind
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.acl import parse_acl_request
from icaldav.webdav.xml.namespaces import DAV, DavPrivilege, DavProp
from icaldav.xml.namespaces import CALDAV, CalDavPrivilege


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
    with pytest.raises(ValueError, match="must not contain DAV: child elements"):
        parse_acl_request(bad_dav_inside_empty)
