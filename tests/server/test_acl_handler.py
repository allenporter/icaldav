"""Unit and integration tests for AclHandler edge cases (RFC 3744 §8.1)."""

import asyncio
import xml.etree.ElementTree as ET
from collections.abc import AsyncIterator

import pytest
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request

from icaldav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
    deserialize_acl,
    serialize_acl,
)
from icaldav.server.handlers.acl import _resolve_principal_lookup_path
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.types import PropertyTag
from icaldav.xml.namespaces import DAV, DavPrivilege, qname

_XML_HEADERS = {"Content-Type": "application/xml; charset=utf-8"}


@pytest.mark.parametrize(
    ("href", "expected"),
    [
        ("/principals/user/", "/principals/user/"),
        ("http://example.com/principals/user/", "/principals/user/"),
        ("http://example.com:80/principals/user/", "/principals/user/"),
        ("http://EXAMPLE.COM:80/principals/user/", "/principals/user/"),
        ("http://example.com:8080/principals/user/", None),
        ("https://example.com/principals/user/", None),
        ("http://evil.example/principals/user/", None),
        ("//evil.example/principals/user/", None),
        ("http://[::1/", None),
        ("http://example.com:notaport/principals/user/", None),
        ("http://user:pass@example.com/principals/user/", None),
        ("/principals/user/?bogus=1", None),
        ("/principals/user/#frag", None),
        ("principals/user/", None),
    ],
)
def test_resolve_principal_lookup_path(href: str, expected: str | None) -> None:
    """_resolve_principal_lookup_path enforces same-origin, no query/fragment/userinfo, and safe parsing."""
    req = make_mocked_request("ACL", "/cal/", headers={"Host": "example.com"})
    assert _resolve_principal_lookup_path(req, href) == expected


@pytest.mark.parametrize(
    "bad_href",
    [
        "http://[::1/",
        "//evil.example/principals/user/",
        "/principals/user/?bogus=1",
        "/principals/user/#frag",
    ],
)
async def test_acl_handler_rejects_invalid_principal_hrefs_with_403(
    bad_href: str,
) -> None:
    """Malformed, scheme-relative, or query/fragment principal hrefs fail with 403 recognized-principal."""
    app = create_app(store=MemoryStore(), default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        body = (
            b'<D:acl xmlns:D="DAV:">'
            b"<D:ace><D:principal><D:href>"
            + bad_href.encode("utf-8")
            + b"</D:href></D:principal>"
            b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
            b"</D:acl>"
        )
        resp = await client.request("ACL", "/cal/", headers=_XML_HEADERS, data=body)
        assert resp.status == 403
        root = ET.fromstring(await resp.read())
        assert root.find(qname(DAV, "recognized-principal")) is not None


async def test_acl_handler_accepts_same_origin_absolute_principal_url() -> None:
    """ACL accepts a same-origin absolute principal URL and rejects non-whitespace text with 400."""
    app = create_app(store=MemoryStore(), default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        abs_url = str(client.make_url("/principals/user/"))
        body = (
            b'<D:acl xmlns:D="DAV:">\n'
            b"  <D:ace>\n"
            b"    <D:principal><D:href>"
            + abs_url.encode("utf-8")
            + b"</D:href></D:principal>\n"
            b"    <D:grant><D:privilege><D:all/></D:privilege></D:grant>\n"
            b"  </D:ace>\n"
            b"</D:acl>\n"
        )
        resp = await client.request("ACL", "/cal/", headers=_XML_HEADERS, data=body)
        assert resp.status == 200

        bad = await client.request(
            "ACL",
            "/cal/",
            headers=_XML_HEADERS,
            data=b'<D:acl xmlns:D="DAV:">not-an-ace</D:acl>',
        )
        assert bad.status == 400


async def test_acl_handler_preserves_protected_and_inherited_aces() -> None:
    """ACL replaces mutable ACEs while preserving existing protected and inherited ACEs."""
    store = MemoryStore()
    protected_ace = AccessControlEntry(
        principal_href="/principals/user/",
        grant=(PropertyTag(DAV, DavPrivilege.ALL),),
        protected=True,
    )
    inherited_ace = AccessControlEntry(
        principal_kind=PrincipalMatchKind.AUTHENTICATED,
        grant=(PropertyTag(DAV, DavPrivilege.READ),),
        inherited_href="/",
    )
    mutable_ace = AccessControlEntry(
        principal_kind=PrincipalMatchKind.ALL,
        deny=(PropertyTag(DAV, DavPrivilege.WRITE),),
    )
    app = create_app(store=store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        await store.set_acl(
            "/cal/", serialize_acl([mutable_ace, protected_ace, inherited_ace])
        )
        resp = await client.request(
            "ACL",
            "/cal/",
            headers=_XML_HEADERS,
            data=b'<D:acl xmlns:D="DAV:"/>',
        )
        assert resp.status == 200
        raw = await store.get_acl("/cal/")
        assert raw is not None
        assert deserialize_acl(raw) == [protected_ace, inherited_ace]


async def test_propfind_depth_1_returns_child_custom_acl() -> None:
    """PROPFIND Depth: 1 returns a child calendar resource's custom DAV:acl."""
    app = create_app(store=MemoryStore(), default_user="user")
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:depth1-acl\r\nDTSTAMP:20260101T000000Z\r\n"
        b"DTSTART:20260104T150000Z\r\nDTEND:20260104T160000Z\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    child_acl = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/user/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:unauthenticated/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    propfind_body = b'<D:propfind xmlns:D="DAV:"><D:prop><D:acl/></D:prop></D:propfind>'
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        assert (await client.request("PUT", "/cal/ev.ics", data=ics)).status == 201
        assert (
            await client.request(
                "ACL", "/cal/ev.ics", headers=_XML_HEADERS, data=child_acl
            )
        ).status == 200

        resp = await client.request(
            "PROPFIND",
            "/cal/",
            headers={**_XML_HEADERS, "Depth": "1"},
            data=propfind_body,
        )
        assert resp.status == 207
        root = ET.fromstring(await resp.read())
        by_href = {
            (r.findtext(qname(DAV, "href")) or ""): r
            for r in root.findall(qname(DAV, "response"))
        }
        child_resp = by_href["/cal/ev.ics"]
        acl_elem = child_resp.find(f".//{qname(DAV, 'acl')}")
        assert acl_elem is not None
        assert acl_elem.find(f".//{qname(DAV, 'unauthenticated')}") is not None


async def _stalled_chunks(
    payload: bytes, started: asyncio.Event, release: asyncio.Event
) -> AsyncIterator[bytes]:
    yield payload[:16]
    started.set()
    await release.wait()
    yield payload[16:]


async def test_acl_slow_body_does_not_block_same_collection() -> None:
    """Slow chunked ACL request does not hold the collection lock across body read."""
    app = create_app(store=MemoryStore(), default_user="user")
    acl_body = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/user/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:acl-slow\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    started = asyncio.Event()
    release = asyncio.Event()

    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        slow_task = asyncio.create_task(
            client.request(
                "ACL",
                "/cal/",
                headers=_XML_HEADERS,
                data=_stalled_chunks(acl_body, started, release),
            )
        )
        await asyncio.wait_for(started.wait(), timeout=2.0)
        put_resp = await asyncio.wait_for(
            client.put("/cal/ev.ics", data=ics), timeout=2.0
        )
        assert put_resp.status == 201
        release.set()
        acl_resp = await asyncio.wait_for(slow_task, timeout=2.0)
        assert acl_resp.status == 200


async def test_acl_error_precedence_and_mid_upload_revocation() -> None:
    """404/403 beat malformed XML and 413, including when WRITE_ACL is revoked mid-upload."""
    store = MemoryStore()
    app = create_app(store=store, client_max_size=64, default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (
            await client.request("ACL", "/missing/", headers=_XML_HEADERS, data=b"<bad")
        ).status == 404
        assert (
            await client.request(
                "ACL", "/missing/", headers=_XML_HEADERS, data=b"x" * 128
            )
        ).status == 404

        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        started = asyncio.Event()
        release = asyncio.Event()
        slow_task = asyncio.create_task(
            client.request(
                "ACL",
                "/cal/",
                headers=_XML_HEADERS,
                data=_stalled_chunks(
                    b"<D:acl xmlns:D='DAV:'><broken", started, release
                ),
            )
        )
        await asyncio.wait_for(started.wait(), timeout=2.0)
        await store.set_acl("/cal/", serialize_acl([]))
        release.set()
        revoked = await asyncio.wait_for(slow_task, timeout=2.0)
        assert revoked.status == 403
        root = ET.fromstring(await revoked.read())
        assert root.find(f".//{qname(DAV, 'need-privileges')}") is not None


@pytest.mark.parametrize("body", [b"<bad", b"x" * 128], ids=["malformed", "oversized"])
async def test_acl_unauth_beats_body_errors(body: bytes) -> None:
    """Unauthenticated ACL returns 403 need-privileges over malformed XML and 413."""
    store = MemoryStore()
    await store.create_collection("/cal")
    unauth_app = create_app(store=store, client_max_size=64)
    async with TestClient(TestServer(unauth_app)) as client:
        resp = await client.request("ACL", "/cal/", headers=_XML_HEADERS, data=body)
        assert resp.status == 403
        root = ET.fromstring(await resp.read())
        assert root.find(f".//{qname(DAV, 'need-privileges')}") is not None
