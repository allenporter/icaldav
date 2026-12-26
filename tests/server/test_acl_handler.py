"""Unit and integration tests for AclHandler edge cases (RFC 3744 §8.1)."""

import asyncio
import xml.etree.ElementTree as ET
from unittest.mock import patch

import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.types import CollectionKind
from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
    deserialize_acl,
    serialize_acl,
)
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath
from icaldav.webdav.xml.namespaces import DAV, DavPrivilege, qname

from .conftest import ANON_AUTH, ClientFactory, ServerTestClient, StalledBodyFactory

_XML_HEADERS = {"Content-Type": "application/xml; charset=utf-8"}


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
        assert (
            await client.request(
                "PUT",
                "/cal/ev.ics",
                data=ics,
                headers={"Content-Type": "text/calendar"},
            )
        ).status == 201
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


async def test_acl_slow_body_does_not_block_same_collection(
    client: ServerTestClient,
    stalled_body: StalledBodyFactory,
) -> None:
    """Slow chunked ACL request does not hold the collection lock across body read."""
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
    chunks, started, release = stalled_body(acl_body)

    assert (await client.request("MKCALENDAR", "/cal/")).status == 201
    slow_task = asyncio.create_task(
        client.request("ACL", "/cal/", headers=_XML_HEADERS, data=chunks)
    )
    await asyncio.wait_for(started.wait(), timeout=2.0)
    put_resp = await asyncio.wait_for(
        client.put("/cal/ev.ics", data=ics, headers={"Content-Type": "text/calendar"}),
        timeout=2.0,
    )
    assert put_resp.status == 201
    release.set()
    acl_resp = await asyncio.wait_for(slow_task, timeout=2.0)
    assert acl_resp.status == 200


async def test_acl_error_precedence_and_mid_upload_revocation(
    store: MemoryStore,
    make_client: ClientFactory,
    stalled_body: StalledBodyFactory,
) -> None:
    """404/403 beat malformed XML and 413, including when WRITE_ACL is revoked mid-upload."""
    client = await make_client(client_max_size=64)
    assert (
        await client.request("ACL", "/missing/", headers=_XML_HEADERS, data=b"<bad")
    ).status == 404
    assert (
        await client.request("ACL", "/missing/", headers=_XML_HEADERS, data=b"x" * 128)
    ).status == 404

    assert (await client.request("MKCALENDAR", "/cal/")).status == 201
    chunks, started, release = stalled_body(b"<D:acl xmlns:D='DAV:'><broken")
    slow_task = asyncio.create_task(
        client.request("ACL", "/cal/", headers=_XML_HEADERS, data=chunks)
    )
    await asyncio.wait_for(started.wait(), timeout=2.0)
    await store.set_acl("/cal/", serialize_acl([]))
    release.set()
    revoked = await asyncio.wait_for(slow_task, timeout=2.0)
    assert revoked.status == 403
    root = ET.fromstring(await revoked.read())
    assert root.find(f".//{qname(DAV, 'need-privileges')}") is not None


@pytest.mark.parametrize("body", [b"<bad", b"x" * 128], ids=["malformed", "oversized"])
async def test_acl_unauth_beats_body_errors(
    store: MemoryStore,
    make_client: ClientFactory,
    body: bytes,
) -> None:
    """Unauthenticated ACL returns 403 need-privileges over malformed XML and 413."""
    await store.create_collection("/cal", kind=CollectionKind.CALENDAR)
    unauth_client = await make_client(
        default_user=None, auth=ANON_AUTH, client_max_size=64
    )
    resp = await unauth_client.request("ACL", "/cal/", headers=_XML_HEADERS, data=body)
    assert resp.status == 403
    root = ET.fromstring(await resp.read())
    assert root.find(f".//{qname(DAV, 'need-privileges')}") is not None


async def test_acl_canonicalizes_collection_and_principal_hrefs(
    store: MemoryStore,
    make_client: ClientFactory,
) -> None:
    """ACL canonicalizes slashless collection/principal paths and treats /principals/ as existing."""
    await store.create_collection("/cal", kind=CollectionKind.CALENDAR)
    unauth_client = await make_client(default_user=None, auth=ANON_AUTH)
    for raw_path, expected_href in (
        ("/cal", "/cal/"),
        ("/principals/user", "/principals/user/"),
        ("/principals", "/principals/"),
    ):
        denied = await unauth_client.request(
            "ACL", raw_path, headers=_XML_HEADERS, data=b'<D:acl xmlns:D="DAV:"/>'
        )
        assert denied.status == 403
        root = ET.fromstring(await denied.read())
        assert root.findtext(f".//{qname(DAV, 'href')}") == expected_href

    owner_client = await make_client()
    ok = await owner_client.request(
        "ACL",
        "/principals/",
        headers=_XML_HEADERS,
        data=(
            b'<D:acl xmlns:D="DAV:">'
            b"<D:ace><D:principal><D:href>/principals/user/</D:href></D:principal>"
            b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
            b"</D:acl>"
        ),
    )
    assert ok.status == 200


@pytest.mark.parametrize(
    "bad_href",
    [
        "http://evil.example/principals/user/",
        "/principals/user/?bogus=1",
        "/principals/user/#frag",
    ],
)
async def test_acl_handler_rejects_bad_href_mixed_with_valid_same_principal(
    bad_href: str,
) -> None:
    """A valid same-origin href in another ACE must not mask a cross-origin/query/fragment href."""
    app = create_app(store=MemoryStore(), default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        body = (
            b'<D:acl xmlns:D="DAV:">'
            b"<D:ace><D:principal><D:href>/principals/user/</D:href></D:principal>"
            b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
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


async def test_acl_handler_rejects_unsupported_property_principal() -> None:
    """Unsupported DAV:property (including wrapped in DAV:invert) returns 403 allowed-principal."""
    app = create_app(store=MemoryStore(), default_user="user")
    body = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:invert><D:principal><D:property><D:group/></D:property></D:principal></D:invert>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        resp = await client.request("ACL", "/cal/", headers=_XML_HEADERS, data=body)
        assert resp.status == 403
        root = ET.fromstring(await resp.read())
        assert root.find(qname(DAV, "allowed-principal")) is not None


async def test_acl_handler_holds_write_transaction() -> None:
    """AclHandler reads immutable ACEs and writes the new ACL inside a write transaction."""
    store = MemoryStore()
    app = create_app(store=store, default_user="user")
    body = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:all/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        get_in_write_tx: list[bool] = []
        set_in_write_tx: list[bool] = []
        orig_get_acl = store.get_acl
        orig_set_acl = store.set_acl

        async def _wrapped_get_acl(
            path: CollectionPath | ResourcePath | str,
        ) -> str | None:
            get_in_write_tx.append(
                store.in_transaction() and not store.in_read_only_transaction()
            )
            return await orig_get_acl(path)

        async def _wrapped_set_acl(
            path: CollectionPath | ResourcePath | str, acl_json: str
        ) -> None:
            set_in_write_tx.append(
                store.in_transaction() and not store.in_read_only_transaction()
            )
            await orig_set_acl(path, acl_json)

        with (
            patch.object(store, "get_acl", side_effect=_wrapped_get_acl),
            patch.object(store, "set_acl", side_effect=_wrapped_set_acl),
        ):
            resp = await client.request("ACL", "/cal/", headers=_XML_HEADERS, data=body)

    assert resp.status == 200
    assert get_in_write_tx[-1] is True
    assert set_in_write_tx == [True]


async def test_acl_handler_rejects_protected_conflict_with_absolute_url_and_allows_inherited_conflict() -> (
    None
):
    """Protected ACE conflicts fail with 403 no-protected-ace-conflict; inherited ACE conflicts are allowed."""
    store = MemoryStore()
    protected_grant = AccessControlEntry(
        principal_href="/principals/user/",
        grant=(PropertyTag(DAV, DavPrivilege.WRITE),),
        protected=True,
    )
    write_acl_grant = AccessControlEntry(
        principal_href="/principals/user/",
        grant=(
            PropertyTag(DAV, DavPrivilege.READ_ACL),
            PropertyTag(DAV, DavPrivilege.WRITE_ACL),
        ),
    )
    inherited_grant = AccessControlEntry(
        principal_kind=PrincipalMatchKind.AUTHENTICATED,
        grant=(PropertyTag(DAV, DavPrivilege.READ),),
        inherited_href="/",
    )
    app = create_app(store=store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        await store.set_acl(
            "/cal/", serialize_acl([protected_grant, inherited_grant, write_acl_grant])
        )
        abs_url = str(client.make_url("/principals/user/"))
        conflict_body = (
            '<D:acl xmlns:D="DAV:">'
            f"<D:ace><D:principal><D:href>{abs_url}</D:href></D:principal>"
            "<D:deny><D:privilege><D:write-content/></D:privilege></D:deny></D:ace>"
            "</D:acl>"
        ).encode()
        resp = await client.request(
            "ACL", "/cal/", headers=_XML_HEADERS, data=conflict_body
        )
        assert resp.status == 403
        root = ET.fromstring(await resp.read())
        assert root.find(qname(DAV, "no-protected-ace-conflict")) is not None

        # Inherited ACE conflict is allowed (RFC 3744 §8.1.1) because immutable ACEs precede mutable ones.
        inh_conflict = (
            b'<D:acl xmlns:D="DAV:">'
            b"<D:ace><D:principal><D:authenticated/></D:principal>"
            b"<D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace>"
            b"</D:acl>"
        )
        ok = await client.request(
            "ACL", "/cal/", headers=_XML_HEADERS, data=inh_conflict
        )
        assert ok.status == 200
        raw_after = await store.get_acl("/cal/")
        assert raw_after is not None
        assert deserialize_acl(raw_after)[:2] == [protected_grant, inherited_grant]
