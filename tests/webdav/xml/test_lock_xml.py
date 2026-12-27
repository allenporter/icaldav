"""Unit tests for WebDAV Level 2 lock XML parsing and serialization (RFC 4918 §14–§15)."""

import xml.etree.ElementTree as ET

import pytest

from icaldav.webdav.protocol import DAV, LockScope, LockType, qname
from icaldav.webdav.store.types import LockRecord
from icaldav.webdav.xml.codec import decode_infoset
from icaldav.webdav.xml.lock import (
    LockEntry,
    build_lock_prop_response_xml,
    build_lockdiscovery_element,
    build_supportedlock_element,
    parse_lock_request,
    parse_lockdiscovery_element,
    parse_supportedlock_element,
)
from icaldav.webdav.xml.namespaces import XML_LANG


def test_parse_lock_request_exclusive_and_shared() -> None:
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:lockinfo xmlns:D="DAV:">'
        b"<D:lockscope><D:shared/></D:lockscope>"
        b"<D:locktype><D:write/></D:locktype>"
        b"</D:lockinfo>"
    )
    req = parse_lock_request(body)
    assert req.scope == "shared"
    assert req.lock_type == "write"
    assert req.owner_xml is None


def test_parse_lock_request_accepts_locktype_before_lockscope() -> None:
    """RFC 4918 §9.10.9 places locktype before lockscope."""
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:lockinfo xmlns:D="DAV:">'
        b"<D:locktype><D:write/></D:locktype>"
        b"<D:lockscope><D:exclusive/></D:lockscope>"
        b"</D:lockinfo>"
    )
    req = parse_lock_request(body)
    assert req.scope == "exclusive"
    assert req.lock_type == "write"


def test_parse_lock_request_ignores_foreign_extension_elements_and_attrs() -> None:
    """RFC 4918 §17: ignore unknown non-DAV extension children (and subtrees) and attributes."""
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:lockinfo xmlns:D="DAV:" xmlns:X="urn:example:ext" X:hint="1" xml:lang="en">'
        b"  <X:ext>ignored text<D:lockscope><D:shared/></D:lockscope>"
        b"  <D:owner>decoy</D:owner></X:ext>"
        b"  <null-ext/>"
        b"  <D:lockscope><D:exclusive/></D:lockscope>"
        b"  <D:locktype><D:write/></D:locktype>"
        b"  <D:owner><D:href>mailto:alice@example.com</D:href></D:owner>"
        b"</D:lockinfo>"
    )
    req = parse_lock_request(body)
    assert req.scope == "exclusive"
    assert req.lock_type == "write"
    assert req.owner_xml is not None
    owner_el = decode_infoset(req.owner_xml)
    assert owner_el.tag == qname(DAV, "owner")
    assert owner_el.attrib.get(XML_LANG) == "en"
    assert len(owner_el) == 1
    href_el = owner_el.find(qname(DAV, "href"))
    assert href_el is not None and href_el.text == "mailto:alice@example.com"


def test_parse_lock_request_preserves_owner_infoset_and_inherited_xml_lang() -> None:
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:lockinfo xmlns:D="DAV:" xml:lang="fr">'
        b"<D:lockscope><D:exclusive/></D:lockscope>"
        b"<D:locktype><D:write/></D:locktype>"
        b"<D:owner><D:href>mailto:alice@example.com</D:href></D:owner>\n  "
        b"</D:lockinfo>"
    )
    req = parse_lock_request(body)
    assert req.owner_xml is not None
    lock = LockRecord(
        token="urn:uuid:11111111-1111-1111-1111-111111111111",
        lock_root="/cal/ev.ics",
        lock_root_href="/cal/ev.ics",
        scope=req.scope,
        lock_type=req.lock_type,
        depth="0",
        owner_xml=req.owner_xml,
        creator_user_id="alice",
        timeout_seconds=3600,
        expires_at=4600.0,
        created_at=1000.0,
    )
    elem = build_lockdiscovery_element([lock], now=1000.0)
    activelock = elem.find(qname(DAV, "activelock"))
    assert activelock is not None
    assert [c.tag for c in activelock] == [
        qname(DAV, "lockscope"),
        qname(DAV, "locktype"),
        qname(DAV, "depth"),
        qname(DAV, "owner"),
        qname(DAV, "timeout"),
        qname(DAV, "locktoken"),
        qname(DAV, "lockroot"),
    ]
    owner = activelock.find(qname(DAV, "owner"))
    assert owner is not None
    assert owner.attrib.get(XML_LANG) == "fr"
    assert owner.tail is None
    href = owner.find(qname(DAV, "href"))
    assert href is not None and href.text == "mailto:alice@example.com"


@pytest.mark.parametrize(
    ("owner_fragment", "is_none"),
    [
        (b"<D:owner/>", True),
        (b"<D:owner>   </D:owner>", False),
        (b'<D:owner xml:lang="en"/>', False),
    ],
)
def test_parse_lock_request_owner_empty_semantics(
    owner_fragment: bytes, is_none: bool
) -> None:
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:lockinfo xmlns:D="DAV:">'
        b"<D:lockscope><D:exclusive/></D:lockscope>"
        b"<D:locktype><D:write/></D:locktype>" + owner_fragment + b"</D:lockinfo>"
    )
    req = parse_lock_request(body)
    assert (req.owner_xml is None) is is_none


@pytest.mark.parametrize(
    "bad_xml",
    [
        b"",
        b"<not-xml",
        b'<!DOCTYPE foo [<!ENTITY xxe "bar">]><D:lockinfo xmlns:D="DAV:"/>',
        b'<D:wrong xmlns:D="DAV:"/>',
        b'<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope></D:lockinfo>',
        b'<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:bogus/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>',
        b'<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:read/></D:locktype></D:lockinfo>',
        b'<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>a</D:owner><D:owner>b</D:owner></D:lockinfo>',
        b'<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:extra/></D:lockinfo>',
        b'<D:lockinfo xmlns:D="DAV:" xmlns:X="urn:example:ext"><X:only-ext/></D:lockinfo>',
        b'<D:lockinfo xmlns:D="DAV:" xmlns:X="urn:example:ext"><X:ext/><D:lockscope><D:exclusive/></D:lockscope><D:lockscope><D:shared/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>',
        b'<D:lockinfo xmlns:D="DAV:">stray<D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>',
    ],
)
def test_parse_lock_request_rejects_invalid_xml(bad_xml: bytes) -> None:
    with pytest.raises(ValueError):
        parse_lock_request(bad_xml)


def test_build_supportedlock_and_lock_prop_response() -> None:
    sup = build_supportedlock_element([("exclusive", "write"), ("shared", "write")])
    assert len(sup) == 2
    lock = LockRecord(
        token="urn:uuid:22222222-2222-2222-2222-222222222222",
        lock_root="/cal",
        lock_root_href="/cal/",
        scope="exclusive",
        lock_type="write",
        depth="infinity",
        owner_xml=None,
        creator_user_id=None,
        timeout_seconds=None,
        expires_at=None,
        created_at=100.0,
    )
    raw = build_lock_prop_response_xml([lock], now=100.0)
    root = ET.fromstring(raw)
    assert root.tag == qname(DAV, "prop")
    timeout = root.find(f".//{qname(DAV, 'timeout')}")
    assert timeout is not None and timeout.text == "Infinite"
    lockroot_href = root.find(f".//{qname(DAV, 'lockroot')}/{qname(DAV, 'href')}")
    assert lockroot_href is not None and lockroot_href.text == "/cal/"


def test_parse_supportedlock_element_round_trip_and_extensions() -> None:
    """parse_supportedlock_element decodes LockEntry pairs and ignores foreign extensions."""
    sup = build_supportedlock_element([("exclusive", "write"), ("shared", "write")])
    assert parse_supportedlock_element(sup) == [
        LockEntry(scope=LockScope.EXCLUSIVE, lock_type=LockType.WRITE),
        LockEntry(scope=LockScope.SHARED, lock_type=LockType.WRITE),
    ]
    assert (
        parse_supportedlock_element(ET.fromstring('<D:supportedlock xmlns:D="DAV:"/>'))
        == []
    )

    with_ext = ET.fromstring(
        '<D:supportedlock xmlns:D="DAV:" xmlns:X="urn:example:ext">'
        "<X:note>ignored</X:note>"
        "<D:lockentry>"
        "<X:meta/>"
        "<D:lockscope><D:shared/></D:lockscope>"
        "<D:locktype><D:write/></D:locktype>"
        "</D:lockentry>"
        "</D:supportedlock>"
    )
    assert parse_supportedlock_element(with_ext) == [
        LockEntry(scope=LockScope.SHARED, lock_type=LockType.WRITE)
    ]


@pytest.mark.parametrize(
    "bad_xml",
    [
        b'<D:supportedlock xmlns:D="DAV:">stray</D:supportedlock>',
        b'<D:supportedlock xmlns:D="DAV:"><D:extra/></D:supportedlock>',
        b'<D:supportedlock xmlns:D="DAV:"><D:lockentry><D:lockscope><D:exclusive/></D:lockscope></D:lockentry></D:supportedlock>',
        b'<D:supportedlock xmlns:D="DAV:"><D:lockentry><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>',
        b'<D:supportedlock xmlns:D="DAV:"><D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:lockscope><D:shared/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>',
    ],
)
def test_parse_supportedlock_element_rejects_invalid_dav_xml(bad_xml: bytes) -> None:
    """parse_supportedlock_element rejects malformed DAV: children and values."""
    with pytest.raises(ValueError):
        parse_supportedlock_element(ET.fromstring(bad_xml))


def test_parse_lockdiscovery_element_round_trip_and_root_lang() -> None:
    """parse_lockdiscovery_element round-trips built locks and inherits root_lang."""
    lock = LockRecord(
        token="urn:uuid:33333333-3333-3333-3333-333333333333",
        lock_root="/cal/ev.ics",
        lock_root_href="/cal/ev.ics",
        scope=LockScope.EXCLUSIVE,
        lock_type=LockType.WRITE,
        depth="0",
        owner_xml='\x00xml:<d:owner xmlns:d="DAV:">Alice</d:owner>',
        creator_user_id="alice",
        timeout_seconds=120,
        expires_at=1120.0,
        created_at=1000.0,
    )
    elem = build_lockdiscovery_element([lock], now=1000.0)
    parsed = parse_lockdiscovery_element(elem, root_lang="fr")
    assert len(parsed) == 1
    assert parsed[0].scope is LockScope.EXCLUSIVE
    assert parsed[0].lock_type is LockType.WRITE
    assert parsed[0].depth == "0"
    assert parsed[0].timeout == "Second-120"
    assert parsed[0].token == lock.token
    assert parsed[0].lock_root == "/cal/ev.ics"
    assert (
        parsed[0].owner_xml == '<d:owner xmlns:d="DAV:" xml:lang="fr">Alice</d:owner>'
    )
