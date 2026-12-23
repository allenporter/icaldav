"""Unit tests for server collection handlers (MKCALENDAR)."""

import asyncio
import xml.etree.ElementTree as ET

import pytest
from aiohttp.test_utils import TestClient, TestServer
from multidict import CIMultiDict

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.xml.namespaces import DAV, qname

from ..conftest import ClientFactory, ServerTestClient, StalledBodyFactory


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


async def test_mkcalendar_slow_body_does_not_hold_lock(
    client: ServerTestClient,
    stalled_body: StalledBodyFactory,
) -> None:
    """Slow MKCALENDAR body does not block a concurrent MKCALENDAR on the same path."""
    body = (
        b'<C:mkcalendar xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
        b"<D:set><D:prop><D:displayname>Slow</D:displayname></D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    chunks, started, release = stalled_body(body)

    slow_task = asyncio.create_task(client.request("MKCALENDAR", "/race", data=chunks))
    await asyncio.wait_for(started.wait(), timeout=2.0)
    winner = await asyncio.wait_for(client.request("MKCALENDAR", "/race"), timeout=2.0)
    assert winner.status == 201
    release.set()
    loser = await asyncio.wait_for(slow_task, timeout=2.0)
    assert loser.status == 405


async def test_collection_proppatch_slow_body_does_not_block_mutation(
    client: ServerTestClient,
    stalled_body: StalledBodyFactory,
) -> None:
    """Slow collection PROPPATCH does not block unrelated PUTs in the same collection."""
    patch = (
        b'<D:propertyupdate xmlns:D="DAV:">'
        b"<D:set><D:prop><D:displayname>Updated</D:displayname></D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:coll-slow\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    chunks, started, release = stalled_body(patch)

    assert (await client.request("MKCALENDAR", "/work")).status == 201
    slow_task = asyncio.create_task(client.request("PROPPATCH", "/work", data=chunks))
    await asyncio.wait_for(started.wait(), timeout=2.0)
    put_resp = await asyncio.wait_for(client.put("/work/e.ics", data=ics), timeout=2.0)
    assert put_resp.status == 201
    release.set()
    patch_resp = await asyncio.wait_for(slow_task, timeout=2.0)
    assert patch_resp.status == 207


async def test_mkcalendar_and_collection_proppatch_error_precedence(
    make_client: ClientFactory,
) -> None:
    """404/405 beat malformed XML and 413; MKCALENDAR 400 sets Cache-Control: no-cache."""
    client = await make_client(client_max_size=64)
    bad_mk = await client.request("MKCALENDAR", "/badxml", data=b"<bad")
    assert bad_mk.status == 400
    assert bad_mk.headers.get("Cache-Control") == "no-cache"

    big_mk = await client.request("MKCALENDAR", "/toobig", data=b"x" * 128)
    assert big_mk.status == 413

    assert (await client.request("MKCALENDAR", "/exists")).status == 201
    assert (await client.request("MKCALENDAR", "/exists", data=b"<bad")).status == 405
    assert (
        await client.request("MKCALENDAR", "/exists", data=b"x" * 128)
    ).status == 405

    assert (await client.request("PROPPATCH", "/missing", data=b"<bad")).status == 404
    assert (
        await client.request("PROPPATCH", "/missing", data=b"x" * 128)
    ).status == 404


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
    store: MemoryStore,
    make_client: ClientFactory,
    method: str,
    path: str,
    body: bytes,
) -> None:
    """Unauthenticated MKCALENDAR and collection PROPPATCH return 403 over 400/413."""
    await store.create_collection("/exists")
    unauth_client = await make_client(default_user=None, client_max_size=64)
    resp = await unauth_client.request(method, path, data=body)
    assert resp.status == 403
    root = ET.fromstring(await resp.read())
    assert root.find(f".//{qname(DAV, 'need-privileges')}") is not None


_SAMPLE_ICS = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:del-coll-1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)


@pytest.mark.parametrize("path", ["/work", "/work/"])
async def test_delete_collection_removes_collection_and_members(
    client: ServerTestClient,
    store: MemoryStore,
    path: str,
) -> None:
    """DELETE removes an existing collection and its members; repeat DELETE returns 404."""
    assert (await client.request("MKCALENDAR", "/work")).status == 201
    assert (await client.put("/work/ev.ics", data=_SAMPLE_ICS)).status == 201

    resp = await client.delete(path)
    assert resp.status == 204
    assert await store.collection_exists("/work") is False
    assert (await client.get("/work/ev.ics")).status == 404
    assert (await client.delete(path)).status == 404


@pytest.mark.parametrize("depth", ["0", "1", "invalid"])
async def test_delete_collection_rejects_invalid_depth(
    client: ServerTestClient,
    store: MemoryStore,
    depth: str,
) -> None:
    """DELETE on a collection rejects any Depth header other than infinity (RFC 4918 §9.6.1)."""
    assert (await client.request("MKCALENDAR", "/work")).status == 201
    resp = await client.delete("/work/", headers={"Depth": depth})
    assert resp.status == 400
    assert await store.collection_exists("/work") is True


async def test_delete_collection_depth_headers_and_root_405(
    client: ServerTestClient,
    store: MemoryStore,
) -> None:
    """Duplicate Depth returns 400, Depth: infinity succeeds, and DELETE / returns 405."""
    assert (await client.delete("/")).status == 405
    assert (await client.request("MKCALENDAR", "/work")).status == 201

    dup_headers: CIMultiDict[str] = CIMultiDict(
        [("Depth", "infinity"), ("Depth", "infinity")]
    )
    assert (await client.delete("/work/", headers=dup_headers)).status == 400
    assert await store.collection_exists("/work") is True

    assert (await client.delete("/work/", headers={"Depth": "Infinity"})).status == 204
    assert await store.collection_exists("/work") is False


async def test_delete_collection_preconditions(
    client: ServerTestClient,
    store: MemoryStore,
) -> None:
    """Collection DELETE evaluates If-Match and If-None-Match preconditions atomically."""
    assert (await client.delete("/missing/", headers={"If-Match": "*"})).status == 412
    assert (
        await client.delete("/missing/", headers={"If-None-Match": "*"})
    ).status == 404

    assert (await client.request("MKCALENDAR", "/work")).status == 201
    put_resp = await client.put("/work/ev.ics", data=_SAMPLE_ICS)
    assert put_resp.status == 201
    etag = put_resp.headers["ETag"]

    for headers in (
        {"If-Match": etag},
        {"If-Match": '"wrong", *'},
        CIMultiDict([("If-Match", "*"), ("If-Match", '"wrong"')]),
        {"If-None-Match": "*"},
        {"If-None-Match": etag},
        {"If-None-Match": f"W/{etag}"},
        CIMultiDict([("If-None-Match", '"other"'), ("If-None-Match", etag)]),
    ):
        resp = await client.delete("/work/", headers=headers)
        assert resp.status == 412
        assert await store.collection_exists("/work") is True

    assert (
        await client.delete("/work/", headers={"If-None-Match": '"other-etag"'})
    ).status == 204
    assert await store.collection_exists("/work") is False

    assert (await client.request("MKCALENDAR", "/work2")).status == 201
    assert (await client.delete("/work2/", headers={"If-Match": "  *  "})).status == 204
    assert await store.collection_exists("/work2") is False


@pytest.mark.parametrize("path", ["/%2F", "/%2F/", "/%252F"])
async def test_delete_collection_rejects_encoded_slash_root(
    client: ServerTestClient,
    path: str,
) -> None:
    """Encoded slashes targeting root return 400 rather than crashing with 500."""
    assert (await client.delete(path)).status == 400


@pytest.mark.parametrize(
    ("path", "headers"),
    [
        ("/work/", {"Depth": "0"}),
        ("/missing/", {}),
    ],
)
async def test_delete_collection_unauth_returns_403_unbind_before_depth_and_404(
    store: MemoryStore,
    make_client: ClientFactory,
    path: str,
    headers: dict[str, str],
) -> None:
    """Unauthenticated collection DELETE returns 403 DAV:unbind before 400/404."""
    await store.create_collection("/work")
    unauth_client = await make_client(default_user=None)
    resp = await unauth_client.delete(path, headers=headers)
    assert resp.status == 403
    root = ET.fromstring(await resp.read())
    assert root.find(f".//{qname(DAV, 'need-privileges')}") is not None
    assert root.find(f".//{qname(DAV, 'unbind')}") is not None
    assert await store.collection_exists("/work") is True
