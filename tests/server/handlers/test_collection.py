"""Unit tests for server collection handlers (MKCALENDAR)."""

import asyncio
import xml.etree.ElementTree as ET
from collections.abc import AsyncIterator

import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.xml.namespaces import DAV, qname


@pytest.mark.asyncio
async def test_mkcalendar_create_collection() -> None:
    """Test MKCALENDAR handler creates a collection."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    server = TestServer(app)
    async with TestClient(server) as client:
        resp = await client.request("MKCALENDAR", "/newcal")
        assert resp.status == 201
        assert await store.collection_exists("newcal") is True


@pytest.mark.asyncio
async def test_mkcalendar_duplicate_collection() -> None:
    """Test MKCALENDAR returns 405 when collection already exists."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    server = TestServer(app)
    async with TestClient(server) as client:
        resp = await client.request("MKCALENDAR", "/work")
        assert resp.status == 201
        resp_dup = await client.request("MKCALENDAR", "/work")
        assert resp_dup.status == 405


@pytest.mark.asyncio
async def test_collection_proppatch() -> None:
    """Test PROPPATCH on calendar collections."""
    store = MemoryStore()
    app = create_app(store, default_user="user")

    async with (
        TestServer(app) as server,
        TestClient(server) as client,
    ):
        # PROPPATCH on non-existent collection returns 404
        patch_body = (
            '<?xml version="1.0"?>'
            '<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            "<D:set><D:prop><D:displayname>Work Team Calendar</D:displayname></D:prop></D:set>"
            "</D:propertyupdate>"
        )
        resp_404 = await client.request("PROPPATCH", "/work", data=patch_body)
        assert resp_404.status == 404

        # Create collection
        assert (await client.request("MKCALENDAR", "/work")).status == 201

        # PROPPATCH sets displayname
        resp_207 = await client.request("PROPPATCH", "/work", data=patch_body)
        assert resp_207.status == 207
        assert "200 OK" in await resp_207.text()

        # PROPFIND discovers new displayname
        propfind_resp = await client.request(
            "PROPFIND", "/work", headers={"Depth": "0"}
        )
        assert propfind_resp.status == 207
        assert "Work Team Calendar" in await propfind_resp.text()


async def _stalled_chunks(
    payload: bytes, started: asyncio.Event, release: asyncio.Event
) -> AsyncIterator[bytes]:
    yield payload[:16]
    started.set()
    await release.wait()
    yield payload[16:]


@pytest.mark.asyncio
async def test_mkcalendar_slow_body_does_not_hold_lock() -> None:
    """Slow MKCALENDAR body does not block a concurrent MKCALENDAR on the same path."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    body = (
        b'<C:mkcalendar xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
        b"<D:set><D:prop><D:displayname>Slow</D:displayname></D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    started = asyncio.Event()
    release = asyncio.Event()

    async with TestClient(TestServer(app)) as client:
        slow_task = asyncio.create_task(
            client.request(
                "MKCALENDAR", "/race", data=_stalled_chunks(body, started, release)
            )
        )
        await asyncio.wait_for(started.wait(), timeout=2.0)
        winner = await asyncio.wait_for(
            client.request("MKCALENDAR", "/race"), timeout=2.0
        )
        assert winner.status == 201
        release.set()
        loser = await asyncio.wait_for(slow_task, timeout=2.0)
        assert loser.status == 405


@pytest.mark.asyncio
async def test_collection_proppatch_slow_body_does_not_block_mutation() -> None:
    """Slow collection PROPPATCH does not block unrelated PUTs in the same collection."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    patch = (
        b'<D:propertyupdate xmlns:D="DAV:">'
        b"<D:set><D:prop><D:displayname>Updated</D:displayname></D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:coll-slow\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    started = asyncio.Event()
    release = asyncio.Event()

    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/work")).status == 201
        slow_task = asyncio.create_task(
            client.request(
                "PROPPATCH", "/work", data=_stalled_chunks(patch, started, release)
            )
        )
        await asyncio.wait_for(started.wait(), timeout=2.0)
        put_resp = await asyncio.wait_for(
            client.put("/work/e.ics", data=ics), timeout=2.0
        )
        assert put_resp.status == 201
        release.set()
        patch_resp = await asyncio.wait_for(slow_task, timeout=2.0)
        assert patch_resp.status == 207


@pytest.mark.asyncio
async def test_mkcalendar_and_collection_proppatch_error_precedence() -> None:
    """404/405 beat malformed XML and 413; MKCALENDAR 400/413 set Cache-Control: no-cache."""
    store = MemoryStore()
    app = create_app(store, client_max_size=64, default_user="user")
    async with TestClient(TestServer(app)) as client:
        bad_mk = await client.request("MKCALENDAR", "/badxml", data=b"<bad")
        assert bad_mk.status == 400
        assert bad_mk.headers.get("Cache-Control") == "no-cache"

        big_mk = await client.request("MKCALENDAR", "/toobig", data=b"x" * 128)
        assert big_mk.status == 413
        assert big_mk.headers.get("Cache-Control") == "no-cache"

        assert (await client.request("MKCALENDAR", "/exists")).status == 201
        assert (
            await client.request("MKCALENDAR", "/exists", data=b"<bad")
        ).status == 405
        assert (
            await client.request("MKCALENDAR", "/exists", data=b"x" * 128)
        ).status == 405

        assert (
            await client.request("PROPPATCH", "/missing", data=b"<bad")
        ).status == 404
        assert (
            await client.request("PROPPATCH", "/missing", data=b"x" * 128)
        ).status == 404


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("MKCALENDAR", "/new", b"<bad"),
        ("MKCALENDAR", "/new", b"x" * 128),
        ("PROPPATCH", "/exists", b"<bad"),
        ("PROPPATCH", "/exists", b"x" * 128),
    ],
)
async def test_mkcalendar_and_proppatch_unauth_beats_body_errors(
    method: str, path: str, body: bytes
) -> None:
    """Unauthenticated MKCALENDAR and collection PROPPATCH return 403 over 400/413."""
    store = MemoryStore()
    await store.create_collection("/exists")
    unauth_app = create_app(store, client_max_size=64)
    async with TestClient(TestServer(unauth_app)) as client:
        resp = await client.request(method, path, data=body)
        assert resp.status == 403
        root = ET.fromstring(await resp.read())
        assert root.find(f".//{qname(DAV, 'need-privileges')}") is not None
