"""Unit tests for server collection handlers (MKCALENDAR)."""

import asyncio
import xml.etree.ElementTree as ET
from collections.abc import AsyncIterator
from pathlib import Path
from unittest.mock import patch

import pytest
from aiohttp.test_utils import TestClient, TestServer
from multidict import CIMultiDict

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalInfo
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CollectionKind
from icaldav.webdav.engine.acl import AccessControlEntry, serialize_acl
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath
from icaldav.webdav.xml.namespaces import DAV, DavPrivilege, qname
from icaldav.xml.namespaces import CALDAV

from ..conftest import ANON_AUTH, ClientFactory, ServerTestClient, StalledBodyFactory

_ICS_HEADERS = {"Content-Type": "text/calendar"}
_SAMPLE_ICS = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:mkcol-ev\r\nDTSTAMP:20260101T000000Z\r\n"
    b"DTSTART:20260101T100000Z\r\nDTEND:20260101T110000Z\r\n"
    b"END:VEVENT\r\nEND:VCALENDAR\r\n"
)


async def test_mkcalendar_create_collection() -> None:
    """Test MKCALENDAR handler creates a collection."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    server = TestServer(app)
    async with TestClient(server) as client:
        resp = await client.request("MKCALENDAR", "/newcal")
        assert resp.status == 201
        assert await store.collection_exists("newcal") is True


async def test_mkcalendar_duplicate_collection() -> None:
    """Test MKCALENDAR returns 405 with DAV:resource-must-be-null when collection already exists."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    server = TestServer(app)
    async with TestClient(server) as client:
        resp = await client.request("MKCALENDAR", "/work")
        assert resp.status == 201
        resp_dup = await client.request("MKCALENDAR", "/work")
        assert resp_dup.status == 405
        assert resp_dup.headers.get("Cache-Control") == "no-cache"
        assert resp_dup.content_type == "application/xml"
        allow = {
            m.strip() for m in resp_dup.headers.get("Allow", "").split(",") if m.strip()
        }
        assert allow and "MKCALENDAR" not in allow
        root = ET.fromstring(await resp_dup.read())
        assert root.tag == qname(DAV, "error")
        assert root.find(qname(DAV, "resource-must-be-null")) is not None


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
    put_resp = await asyncio.wait_for(
        client.put("/work/e.ics", data=ics, headers=_ICS_HEADERS), timeout=2.0
    )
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
    await store.create_collection("/exists", kind=CollectionKind.CALENDAR)
    unauth_client = await make_client(
        default_user=None, auth=ANON_AUTH, client_max_size=64
    )
    resp = await unauth_client.request(method, path, data=body)
    assert resp.status == 403
    root = ET.fromstring(await resp.read())
    assert root.find(f".//{qname(DAV, 'need-privileges')}") is not None


@pytest.mark.parametrize("path", ["/work", "/work/"])
async def test_delete_collection_removes_collection_and_members(
    client: ServerTestClient,
    store: MemoryStore,
    path: str,
) -> None:
    """DELETE removes an existing collection and its members; repeat DELETE returns 404."""
    assert (await client.request("MKCALENDAR", "/work")).status == 201
    assert (
        await client.put("/work/ev.ics", data=_SAMPLE_ICS, headers=_ICS_HEADERS)
    ).status == 201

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
    # RFC 9110 §13.2.1: ignore preconditions when unconditioned DELETE would return 404.
    assert (await client.delete("/missing/", headers={"If-Match": "*"})).status == 404
    assert (
        await client.delete("/missing/", headers={"If-Match": '"never-issued"'})
    ).status == 404
    assert (
        await client.delete("/missing/", headers={"If-None-Match": "*"})
    ).status == 404

    assert (await client.request("MKCALENDAR", "/work")).status == 201
    put_resp = await client.put("/work/ev.ics", data=_SAMPLE_ICS, headers=_ICS_HEADERS)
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
        ("/missing/", {"If-Match": '"stale"'}),
    ],
)
async def test_delete_collection_unauth_returns_403_unbind_before_depth_and_404(
    store: MemoryStore,
    make_client: ClientFactory,
    path: str,
    headers: dict[str, str],
) -> None:
    """Unauthenticated collection DELETE returns 403 DAV:unbind before 400/404."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    unauth_client = await make_client(default_user=None, auth=ANON_AUTH)
    resp = await unauth_client.delete(path, headers=headers)
    assert resp.status == 403
    root = ET.fromstring(await resp.read())
    assert root.find(f".//{qname(DAV, 'need-privileges')}") is not None
    assert root.find(f".//{qname(DAV, 'unbind')}") is not None
    assert await store.collection_exists("/work") is True


@pytest.mark.parametrize(
    ("path", "headers", "body"),
    [
        ("/plain", {}, None),
        ("/plain-slash/", {}, None),
        ("/plain-empty-cl", {"Content-Length": "0"}, b""),
        (
            "/plain-empty-xml-ct",
            {"Content-Type": "application/xml", "Content-Length": "0"},
            b"",
        ),
    ],
)
async def test_mkcol_creates_ordinary_collection(
    store: MemoryStore,
    client: ServerTestClient,
    path: str,
    headers: dict[str, str],
    body: bytes | None,
) -> None:
    """MKCOL without a request body creates an ordinary DAV:collection with no-store."""
    resp = await client.request("MKCOL", path, headers=headers, data=body)
    assert resp.status == 201
    assert resp.headers.get("Cache-Control") == "no-store"
    assert await store.collection_exists(path) is True

    pf = await client.request(
        "PROPFIND",
        f"{path.rstrip('/')}/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        data=(
            b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:prop><D:resourcetype/><D:sync-token/><D:supported-report-set/>"
            b"<C:supported-calendar-component-set/><C:max-resource-size/></D:prop>"
            b"</D:propfind>"
        ),
    )
    assert pf.status == 207
    root = ET.fromstring(await pf.read())
    rt = root.find(f".//{qname(DAV, 'resourcetype')}")
    assert rt is not None
    assert rt.find(qname(DAV, "collection")) is not None
    assert rt.find("{urn:ietf:params:xml:ns:caldav}calendar") is None
    ok_props = next(
        ps
        for ps in root.findall(f".//{qname(DAV, 'propstat')}")
        if "200" in (ps.findtext(qname(DAV, "status")) or "")
    )
    assert ok_props.find(f".//{qname(DAV, 'sync-token')}") is None
    assert (
        ok_props.find(
            ".//{urn:ietf:params:xml:ns:caldav}supported-calendar-component-set"
        )
        is None
    )
    assert ok_props.find(".//{urn:ietf:params:xml:ns:caldav}max-resource-size") is None
    assert ok_props.find(f".//{qname(DAV, 'supported-report-set')}") is not None


async def test_mkcol_empty_chunked_body_succeeds_and_nonempty_chunked_returns_415(
    client: ServerTestClient,
) -> None:
    """Empty chunked MKCOL returns 201; non-empty chunked MKCOL returns 415."""

    async def _empty_gen() -> AsyncIterator[bytes]:
        if False:
            yield b""

    async def _one_byte_gen() -> AsyncIterator[bytes]:
        yield b"x"

    resp_empty = await client.request("MKCOL", "/chunk-empty", data=_empty_gen())
    assert resp_empty.status == 201
    assert resp_empty.headers.get("Cache-Control") == "no-store"

    resp_nonempty = await client.request("MKCOL", "/chunk-data", data=_one_byte_gen())
    assert resp_nonempty.status == 415
    assert resp_nonempty.headers.get("Cache-Control") == "no-store"


async def test_mkcol_mapped_targets_return_405_with_allow(
    client: ServerTestClient,
) -> None:
    """MKCOL on /, /principals/, mapped principal, existing collections, resources, and .well-known/caldav returns 405."""
    assert (await client.request("MKCOL", "/plain")).status == 201
    assert (await client.request("MKCALENDAR", "/cal")).status == 201
    assert (
        await client.put("/cal/ev.ics", data=_SAMPLE_ICS, headers=_ICS_HEADERS)
    ).status == 201

    for mapped in (
        "/",
        "/principals/",
        "/principals/user/",
        "/.well-known/caldav",
        "/plain",
        "/plain/",
        "/cal",
        "/cal/ev.ics",
    ):
        resp = await client.request("MKCOL", mapped)
        assert resp.status == 405, f"Expected 405 on {mapped}, got {resp.status}"
        assert resp.headers.get("Cache-Control") == "no-store"
        allow = {
            m.strip() for m in resp.headers.get("Allow", "").split(",") if m.strip()
        }
        assert allow and "MKCOL" not in allow

    # Cross-method conflict: MKCALENDAR on an MKCOL collection also returns 405.
    assert (await client.request("MKCALENDAR", "/plain")).status == 405


@pytest.mark.parametrize(
    ("path", "expected_status"),
    [
        ("/missing/child", 409),
        ("/a/b/c/d/", 409),
        ("/plain/missing/nested/", 409),
        ("/principals/nobody/sub", 409),
        ("/cal/sub", 403),
        ("/cal/ev.ics/sub", 403),
        ("/principals/nobody", 403),
        ("/principals/user/sub", 403),
        ("/.well-known", 403),
        ("/.well-known/other", 403),
    ],
)
async def test_mkcol_missing_ancestors_and_disallowed_locations(
    store: MemoryStore,
    client: ServerTestClient,
    path: str,
    expected_status: int,
) -> None:
    """MKCOL returns 409 on missing ancestors and 403 on disallowed locations without creating parents."""
    assert (await client.request("MKCALENDAR", "/cal")).status == 201
    assert (await client.request("MKCOL", "/plain")).status == 201
    assert (
        await client.put("/cal/ev.ics", data=_SAMPLE_ICS, headers=_ICS_HEADERS)
    ).status == 201

    resp = await client.request("MKCOL", path)
    assert resp.status == expected_status
    assert resp.headers.get("Cache-Control") == "no-store"
    assert await store.collection_exists("/missing") is False
    assert await store.collection_exists("/a") is False
    assert await store.collection_exists("/plain/missing") is False


@pytest.mark.parametrize(
    "raw_path",
    [
        "//",
        "/a//b",
        "/a//",
        "/.",
        "/..",
        "/%2e",
        "/%2e%2e/x",
        "/a/../b",
        "/a/./b",
        "/a%2Fb",
        "/cal%23frag",
        "/cal%3Ffoo",
        "/a%20",
        "/files/a%20",
        "/files/x%23y",
        "/files/x%3Fy",
        "/files/a%2520b",
        "/%20",
        "/a%2520b",
        "/foo%80",
    ],
)
async def test_mkcol_rejects_malformed_raw_paths(
    client: ServerTestClient,
    raw_path: str,
) -> None:
    """MKCOL rejects dot-segments, encoded separators/delimiters, empty segments, and edge whitespace."""
    reader, writer = await asyncio.open_connection(client.host, client.port)
    try:
        req = (
            f"MKCOL {raw_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        writer.write(req.encode("ascii"))
        await writer.drain()
        raw_resp = await reader.read()
    finally:
        writer.close()
        await writer.wait_closed()
    status_line = raw_resp.split(b"\r\n", 1)[0].decode("ascii")
    assert " 400 " in status_line, f"{raw_path!r} got {status_line!r}"
    assert b"cache-control: no-store" in raw_resp.lower()


async def test_mkcol_rejects_nonempty_body_with_415(
    make_client: ClientFactory,
) -> None:
    """MKCOL returns 415 on non-empty/oversized bodies while keeping the session usable."""
    client = await make_client(client_max_size=64)
    for body, headers in (
        (b" ", {}),
        (b'<D:mkcol xmlns:D="DAV:"/>', {"Content-Type": "application/xml"}),
        (b"x" * 128, {"Content-Type": "text/plain"}),
    ):
        resp = await client.request("MKCOL", "/body-rej", headers=headers, data=body)
        assert resp.status == 415
        assert resp.headers.get("Cache-Control") == "no-store"

    assert (await client.request("MKCOL", "/after-415")).status == 201


async def test_mkcol_error_precedence_beats_415(
    make_client: ClientFactory,
) -> None:
    """403, 405, and 409 take precedence over 415 on MKCOL with a body."""
    client = await make_client(client_max_size=64)
    assert (await client.request("MKCOL", "/exists")).status == 201
    assert (await client.request("MKCOL", "/exists", data=b"body")).status == 405
    assert (await client.request("MKCOL", "/no-parent/c", data=b"body")).status == 409

    unauth = await make_client(default_user=None, auth=ANON_AUTH, client_max_size=64)
    denied = await unauth.request("MKCOL", "/new", data=b"x" * 128)
    assert denied.status == 403
    assert denied.headers.get("Cache-Control") == "no-store"
    assert (
        ET.fromstring(await denied.read()).find(f".//{qname(DAV, 'need-privileges')}")
        is not None
    )


async def test_mkcol_slow_body_does_not_hold_lock(
    client: ServerTestClient,
) -> None:
    """MKCOL stalled before byte 1 does not block a concurrent MKCOL on the same path."""
    started = asyncio.Event()
    release = asyncio.Event()

    # Shared stalled_body fixture yields bytes 0..15 immediately, which satisfies
    # MKCOL's 1-byte probe before pausing; pause prior to byte 1 here.
    async def _delayed_first_byte() -> AsyncIterator[bytes]:
        started.set()
        await release.wait()
        yield b"payload"

    slow_task = asyncio.create_task(
        client.request("MKCOL", "/mk-race", data=_delayed_first_byte())
    )
    await asyncio.wait_for(started.wait(), timeout=2.0)
    winner = await asyncio.wait_for(client.request("MKCOL", "/mk-race"), timeout=2.0)
    assert winner.status == 201
    release.set()
    loser = await asyncio.wait_for(slow_task, timeout=2.0)
    assert loser.status == 405


async def test_mkcol_ordinary_collection_rejects_calendar_operations(
    client: ServerTestClient,
) -> None:
    """Ordinary MKCOL collections reject PUT, COPY, MOVE, calendar REPORTs, and calendar-only PROPPATCH props."""
    assert (await client.request("MKCOL", "/plain")).status == 201
    assert (await client.request("MKCALENDAR", "/cal")).status == 201
    assert (
        await client.put("/cal/ev.ics", data=_SAMPLE_ICS, headers=_ICS_HEADERS)
    ).status == 201

    assert (
        await client.put("/plain/ev.ics", data=_SAMPLE_ICS, headers=_ICS_HEADERS)
    ).status == 403
    assert (
        await client.request(
            "COPY", "/cal/ev.ics", headers={"Destination": "/plain/ev.ics"}
        )
    ).status == 403
    assert (
        await client.request(
            "MOVE", "/cal/ev.ics", headers={"Destination": "/plain/ev.ics"}
        )
    ).status == 403

    for report_body in (
        b'<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop></D:sync-collection>',
        b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:"><D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter></C:calendar-query>',
        b'<C:calendar-multiget xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:"><D:prop><D:getetag/></D:prop><D:href>/plain/ev.ics</D:href></C:calendar-multiget>',
    ):
        resp = await client.request(
            "REPORT",
            "/plain/",
            headers={"Depth": "0", "Content-Type": "application/xml"},
            data=report_body,
        )
        assert resp.status == 403
        assert (
            ET.fromstring(await resp.read()).find(qname(DAV, "supported-report"))
            is not None
        )

    fb_resp = await client.request(
        "REPORT",
        "/plain/",
        headers={"Depth": "1", "Content-Type": "application/xml"},
        data=b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:time-range start="20260101T000000Z" end="20260102T000000Z"/></C:free-busy-query>',
    )
    assert fb_resp.status == 200
    assert fb_resp.content_type == "text/calendar"
    fb_text = await fb_resp.text()
    assert "BEGIN:VFREEBUSY" in fb_text
    assert "FREEBUSY;" not in fb_text and "FREEBUSY:" not in fb_text

    # Dead properties and displayname work, while calendar-description is rejected with 403.
    ok_pp = await client.request(
        "PROPPATCH",
        "/plain/",
        headers={"Content-Type": "application/xml"},
        data=(
            b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>'
            b"<D:displayname>Docs</D:displayname></D:prop></D:set></D:propertyupdate>"
        ),
    )
    assert ok_pp.status == 207
    assert "200 OK" in await ok_pp.text()

    cal_pp = await client.request(
        "PROPPATCH",
        "/plain/",
        headers={"Content-Type": "application/xml"},
        data=(
            b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:set><D:prop><C:calendar-description>Nope</C:calendar-description></D:prop></D:set>"
            b"</D:propertyupdate>"
        ),
    )
    assert cal_pp.status == 207
    pp_root = ET.fromstring(await cal_pp.read())
    assert "403" in (pp_root.findtext(f".//{qname(DAV, 'status')}") or "")
    assert (
        pp_root.find(f".//{qname(DAV, 'cannot-modify-protected-property')}") is not None
    )


async def test_mkcalendar_mapped_targets_return_405_resource_must_be_null(
    client: ServerTestClient,
) -> None:
    """MKCALENDAR on mapped targets returns 405 with Allow, no-cache, and DAV:resource-must-be-null."""
    assert (await client.request("MKCOL", "/plain")).status == 201
    assert (await client.request("MKCALENDAR", "/cal")).status == 201
    assert (
        await client.put("/cal/ev.ics", data=_SAMPLE_ICS, headers=_ICS_HEADERS)
    ).status == 201

    for mapped in (
        "/",
        "/principals",
        "/principals/",
        "/principals/user/",
        "/.well-known/caldav",
        "/plain",
        "/plain/",
        "/cal",
        "/cal/",
        "/cal/ev.ics",
    ):
        resp = await client.request("MKCALENDAR", mapped)
        assert resp.status == 405, f"Expected 405 on {mapped}, got {resp.status}"
        assert resp.headers.get("Cache-Control") == "no-cache"
        assert resp.content_type == "application/xml"
        allow = {
            m.strip() for m in resp.headers.get("Allow", "").split(",") if m.strip()
        }
        assert allow and "MKCALENDAR" not in allow
        root = ET.fromstring(await resp.read())
        assert root.tag == qname(DAV, "error")
        assert root.find(qname(DAV, "resource-must-be-null")) is not None


async def test_mkcalendar_three_segment_registered_principal_returns_405() -> None:
    """MKCALENDAR targeting a registered multi-segment principal returns 405 resource-must-be-null."""
    principal_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/users/alice/",
                calendar_home_path="/",
                email="mailto:alice@example.com",
            )
        ]
    )
    store = MemoryStore()
    app = create_app(store, principal_store=principal_store, default_user="alice")
    try:
        async with TestClient(TestServer(app)) as client:
            resp = await client.request("MKCALENDAR", "/principals/users/alice/")
            assert resp.status == 405
            assert resp.headers.get("Cache-Control") == "no-cache"
            assert resp.content_type == "application/xml"
            allow = {
                m.strip() for m in resp.headers.get("Allow", "").split(",") if m.strip()
            }
            assert allow and "MKCALENDAR" not in allow
            root = ET.fromstring(await resp.read())
            assert root.tag == qname(DAV, "error")
            assert root.find(qname(DAV, "resource-must-be-null")) is not None
    finally:
        await principal_store.close()
        await store.close()


@pytest.mark.parametrize(
    "path",
    [
        "/cal/sub",
        "/cal/sub/",
        "/cal/sub/nested/",
        "/cal/ev.ics/sub",
        "/missing/sub",
        "/a/b/c/d/",
        "/principals/nobody",
        "/principals/user/sub",
        "/principals/nobody/sub",
        "/.well-known",
        "/.well-known/other",
    ],
)
async def test_mkcalendar_disallowed_locations_return_403_location_ok(
    store: MemoryStore,
    client: ServerTestClient,
    path: str,
) -> None:
    """MKCALENDAR on disallowed locations returns 403 CALDAV:calendar-collection-location-ok."""
    assert (await client.request("MKCALENDAR", "/cal")).status == 201
    assert (await client.request("MKCOL", "/plain")).status == 201
    assert (
        await client.put("/cal/ev.ics", data=_SAMPLE_ICS, headers=_ICS_HEADERS)
    ).status == 201

    resp = await client.request("MKCALENDAR", path)
    assert resp.status == 403
    assert resp.headers.get("Cache-Control") == "no-cache"
    assert resp.content_type == "application/xml"
    root = ET.fromstring(await resp.read())
    assert root.tag == qname(DAV, "error")
    assert root.find(qname(CALDAV, "calendar-collection-location-ok")) is not None
    assert await store.collection_exists("/missing") is False
    assert await store.collection_exists("/a") is False


async def test_mkcalendar_location_ok_beats_body_errors(
    make_client: ClientFactory,
) -> None:
    """Disallowed MKCALENDAR path returns 403 location-ok before parsing or size-limiting the body."""
    client = await make_client(client_max_size=64)
    assert (await client.request("MKCALENDAR", "/cal")).status == 201

    for body in (b"<bad", b"x" * 128):
        resp = await client.request("MKCALENDAR", "/cal/sub", data=body)
        assert resp.status == 403
        assert resp.headers.get("Cache-Control") == "no-cache"
        assert (
            ET.fromstring(await resp.read()).find(
                qname(CALDAV, "calendar-collection-location-ok")
            )
            is not None
        )


@pytest.mark.parametrize(
    "raw_path",
    [
        "/%2F",
        "/a/../b",
        "/a%2520b",
        "/foo%80",
        "/a%3Fb",
    ],
)
async def test_mkcalendar_rejects_malformed_raw_paths(
    client: ServerTestClient,
    raw_path: str,
) -> None:
    """MKCALENDAR rejects malformed raw paths with 400 and Cache-Control: no-cache."""
    reader, writer = await asyncio.open_connection(client.host, client.port)
    try:
        req = (
            f"MKCALENDAR {raw_path} HTTP/1.1\r\n"
            "Host: localhost\r\nConnection: close\r\n\r\n"
        )
        writer.write(req.encode("ascii"))
        await writer.drain()
        raw_resp = await reader.read()
    finally:
        writer.close()
        await writer.wait_closed()
    status_line = raw_resp.split(b"\r\n", 1)[0].decode("ascii")
    assert " 400 " in status_line, f"{raw_path!r} got {status_line!r}"
    assert b"cache-control: no-cache" in raw_resp.lower()


@pytest.mark.parametrize(
    "raw_path",
    [
        "/%70rincipals/user/",
        "/%2e%77ell-known/caldav",
    ],
)
async def test_mkcalendar_percent_encoded_reserved_paths_return_405(
    client: ServerTestClient,
    raw_path: str,
) -> None:
    """Percent-encoded unreserved chars cannot bypass /principals/ or /.well-known/ guards."""
    reader, writer = await asyncio.open_connection(client.host, client.port)
    try:
        req = (
            f"MKCALENDAR {raw_path} HTTP/1.1\r\n"
            "Host: localhost\r\nConnection: close\r\n\r\n"
        )
        writer.write(req.encode("ascii"))
        await writer.drain()
        raw_resp = await reader.read()
    finally:
        writer.close()
        await writer.wait_closed()
    headers, _, body = raw_resp.partition(b"\r\n\r\n")
    status_line = headers.split(b"\r\n", 1)[0].decode("ascii")
    header_map = {
        k.decode("ascii").lower(): v.decode("ascii").strip()
        for line in headers.split(b"\r\n")[1:]
        for k, _, v in [line.partition(b":")]
    }
    assert " 405 " in status_line, f"{raw_path!r} got {status_line!r}"
    assert header_map.get("cache-control") == "no-cache"
    assert header_map.get("content-type", "").startswith("application/xml")
    allow = {m.strip() for m in header_map.get("allow", "").split(",") if m.strip()}
    assert allow and "MKCALENDAR" not in allow
    root = ET.fromstring(body)
    assert root.tag == qname(DAV, "error")
    assert root.find(qname(DAV, "resource-must-be-null")) is not None


@pytest.mark.parametrize("path", ["/cal/sub", "/cal/ev.ics", "/missing/sub"])
async def test_mkcalendar_unauth_nested_does_not_leak_collection_existence(
    store: MemoryStore,
    make_client: ClientFactory,
    path: str,
) -> None:
    """Unauthenticated nested MKCALENDAR reports DAV:bind need-privileges on '/' uniformly."""
    await store.create_collection("/cal", kind=CollectionKind.CALENDAR)
    unauth = await make_client(default_user=None, auth=ANON_AUTH)
    resp = await unauth.request("MKCALENDAR", path)
    assert resp.status == 403
    assert resp.headers.get("Cache-Control") == "no-cache"
    root = ET.fromstring(await resp.read())
    assert root.find(f".//{qname(DAV, 'need-privileges')}") is not None
    assert root.findtext(f".//{qname(DAV, 'href')}") == "/"


async def test_mkcalendar_nested_if_header_authorizes_parent_without_read() -> None:
    """Tagged-list If header referencing root or parent does not require DAV:read when caller has DAV:bind."""
    store = MemoryStore()
    principal_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/",
                email="mailto:alice@example.com",
            ),
            PrincipalInfo(
                user_id="bob",
                principal_path="/principals/bob/",
                calendar_home_path="/",
                email="mailto:bob@example.com",
            ),
        ]
    )
    bind_acl = serialize_acl(
        [
            AccessControlEntry(
                principal_href="/principals/bob/",
                grant=(PropertyTag(DAV, DavPrivilege.BIND),),
            )
        ]
    )
    bob_app = create_app(
        store,
        principal_store=principal_store,
        default_user="bob",
        owner_href="/principals/alice/",
    )
    try:
        await store.create_collection("/cal", kind=CollectionKind.CALENDAR)
        await store.set_acl("/", bind_acl)
        await store.set_acl("/cal/", bind_acl)
        async with TestClient(TestServer(bob_app)) as bob_client:
            for path, tag in (
                ("/cal/sub", "/cal/"),
                ("/missing/sub", "/"),
            ):
                resp = await bob_client.request(
                    "MKCALENDAR",
                    path,
                    headers={"If": f"<{tag}> (<urn:uuid:missing>)"},
                )
                assert resp.status == 412
                assert resp.headers.get("Cache-Control") == "no-cache"
    finally:
        await principal_store.close()
        await store.close()


@pytest.mark.parametrize("backend", ["memory", "sqlite"])
async def test_mkcalendar_rolls_back_collection_when_set_properties_fails(
    tmp_path: Path,
    backend: str,
) -> None:
    """If set_properties fails after create_collection, MKCALENDAR leaves no collection or properties."""
    store: SQLiteStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(tmp_path / "mkcal.db")
    )
    app = create_app(store, default_user="user")
    orig_set_properties = store.set_properties

    async def _fail_after_write(
        path: CollectionPath | ResourcePath | str,
        set_props: dict[PropertyTag, str],
        remove_props: list[PropertyTag] | None = None,
    ) -> None:
        await orig_set_properties(path, set_props, remove_props)
        raise RuntimeError("injected property write failure")

    body = (
        b'<C:mkcalendar xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
        b"<D:set><D:prop><D:displayname>Rollback Me</D:displayname></D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    try:
        async with TestClient(TestServer(app)) as client:
            with patch.object(store, "set_properties", _fail_after_write):
                resp = await client.request("MKCALENDAR", "/rollback", data=body)
            assert resp.status == 500
            assert await store.collection_exists("/rollback") is False
            assert await store.get_properties(CollectionPath.parse("/rollback")) == {}

            retry = await client.request("MKCALENDAR", "/rollback", data=body)
            assert retry.status == 201
            assert await store.collection_exists("/rollback") is True
    finally:
        await store.close()


@pytest.mark.parametrize("method", ["COPY", "MOVE"])
@pytest.mark.parametrize(
    ("headers", "expected_status"),
    [
        ({}, 400),
        ({"Destination": "http://other.example/dst/"}, 502),
        ({"Destination": "../dst/"}, 400),
        ({"Destination": "/src/"}, 403),
        ({"Destination": "/src/sub/"}, 403),
        ({"Destination": "/dst/", "Overwrite": "MAYBE"}, 400),
        ({"Destination": "/dst/%3Fbad/"}, 400),
    ],
)
async def test_collection_copymove_header_and_destination_errors(
    client: ServerTestClient,
    method: str,
    headers: dict[str, str],
    expected_status: int,
) -> None:
    """Collection COPY/MOVE validate Destination, Overwrite, and self/descendant targets with no-store."""
    assert (await client.request("MKCALENDAR", "/src/")).status == 201
    resp = await client.request(method, "/src/", headers=headers)
    assert resp.status == expected_status
    assert resp.headers.get("Cache-Control") == "no-store"


@pytest.mark.parametrize(
    ("method", "src", "dest", "overwrite", "expected_status", "expect_location_ok"),
    [
        ("COPY", "/cal/", "/missing/sub/", "T", 403, True),
        ("COPY", "/ord/", "/missing/sub/", "T", 409, False),
        ("MOVE", "/cal/", "/other_cal/sub/", "T", 403, True),
        ("COPY", "/ord/", "/cal/ev.ics", "F", 412, False),
    ],
)
async def test_collection_copymove_non_top_level_locations(
    client: ServerTestClient,
    method: str,
    src: str,
    dest: str,
    overwrite: str,
    expected_status: int,
    expect_location_ok: bool,
) -> None:
    """Calendar destinations return location-ok; ordinary missing ancestors return 409; mapped leaf Overwrite:F returns 412."""
    assert (await client.request("MKCALENDAR", "/cal/")).status == 201
    assert (await client.request("MKCALENDAR", "/other_cal/")).status == 201
    assert (await client.request("MKCOL", "/ord/")).status == 201
    assert (
        await client.put("/cal/ev.ics", data=_SAMPLE_ICS, headers=_ICS_HEADERS)
    ).status == 201

    resp = await client.request(
        method, src, headers={"Destination": dest, "Overwrite": overwrite}
    )
    assert resp.status == expected_status
    assert resp.headers.get("Cache-Control") == "no-store"
    if expect_location_ok:
        assert (
            ET.fromstring(await resp.read()).find(
                qname(CALDAV, "calendar-collection-location-ok")
            )
            is not None
        )


@pytest.mark.parametrize("method", ["COPY", "MOVE"])
@pytest.mark.parametrize(
    "dest", ["/", "/principals/", "/principals/user/", "/.well-known/caldav"]
)
@pytest.mark.parametrize(("overwrite", "expected_status"), [("F", 412), ("T", 403)])
async def test_collection_copymove_reserved_destinations(
    client: ServerTestClient,
    method: str,
    dest: str,
    overwrite: str,
    expected_status: int,
) -> None:
    """Reserved mapped destinations return 412 on Overwrite:F and 403 on Overwrite:T."""
    assert (await client.request("MKCOL", "/ord/")).status == 201
    resp = await client.request(
        method, "/ord/", headers={"Destination": dest, "Overwrite": overwrite}
    )
    assert resp.status == expected_status
    assert resp.headers.get("Cache-Control") == "no-store"


async def test_collection_copymove_acl_existence_oracles_closed() -> None:
    """Unauthorized callers cannot enumerate private collections via nested dest or MOVE source."""
    store = MemoryStore()
    principal_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/",
                email="mailto:alice@example.com",
            ),
            PrincipalInfo(
                user_id="bob",
                principal_path="/principals/bob/",
                calendar_home_path="/",
                email="mailto:bob@example.com",
            ),
        ]
    )
    bob_app = create_app(
        store,
        principal_store=principal_store,
        default_user="bob",
        owner_href="/principals/alice/",
    )
    try:
        await store.create_collection("/src", kind=CollectionKind.CALENDAR)
        await store.create_collection("/private", kind=CollectionKind.CALENDAR)
        await store.set_acl(
            "/src/",
            serialize_acl(
                [
                    AccessControlEntry(
                        principal_href="/principals/bob/",
                        grant=(PropertyTag(DAV, DavPrivilege.READ),),
                    )
                ]
            ),
        )
        await store.set_acl(
            "/",
            serialize_acl(
                [
                    AccessControlEntry(
                        principal_href="/principals/bob/",
                        grant=(PropertyTag(DAV, DavPrivilege.UNBIND),),
                    )
                ]
            ),
        )
        async with TestClient(TestServer(bob_app)) as bob:
            # Without DAV:bind on '/', /private/sub/ and /missing/sub/ return identical 403 on '/'.
            priv_resp = await bob.request(
                "COPY", "/src/", headers={"Destination": "/private/sub/"}
            )
            miss_resp = await bob.request(
                "COPY", "/src/", headers={"Destination": "/missing/sub/"}
            )
            priv_body = await priv_resp.read()
            miss_body = await miss_resp.read()
            assert priv_resp.status == miss_resp.status == 403
            assert priv_body == miss_body
            assert b"bind" in priv_body and b"/private/" not in priv_body

            # Without DAV:bind on '/', MOVE /src/ and MOVE /missing/ return identical 403 on '/'.
            move_src = await bob.request(
                "MOVE", "/src/", headers={"Destination": "/moved/"}
            )
            move_miss = await bob.request(
                "MOVE", "/missing/", headers={"Destination": "/moved/"}
            )
            move_src_body = await move_src.read()
            move_miss_body = await move_miss.read()
            assert move_src.status == move_miss.status == 403
            assert move_src_body == move_miss_body
            assert b"bind" in move_src_body
    finally:
        await principal_store.close()
        await store.close()


async def test_collection_move_nested_shared_locks_and_non_creator_root_lock() -> None:
    """Nested shared locks follow covering-scope rules and non-creator root lock fails 403."""
    store = MemoryStore()
    principal_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/",
                email="mailto:alice@example.com",
            ),
            PrincipalInfo(
                user_id="bob",
                principal_path="/principals/bob/",
                calendar_home_path="/",
                email="mailto:bob@example.com",
            ),
        ]
    )
    alice_app = create_app(
        store,
        principal_store=principal_store,
        default_user="alice",
        owner_href="/principals/alice/",
    )
    bob_app = create_app(
        store,
        principal_store=principal_store,
        default_user="bob",
        owner_href="/principals/alice/",
    )
    shared_lock_xml = (
        b'<D:lockinfo xmlns:D="DAV:">'
        b"<D:lockscope><D:shared/></D:lockscope>"
        b"<D:locktype><D:write/></D:locktype>"
        b"</D:lockinfo>"
    )
    try:
        await store.create_collection("/src", kind=CollectionKind.CALENDAR)
        await store.set_acl(
            "/",
            serialize_acl(
                [
                    AccessControlEntry(
                        principal_href="/principals/alice/",
                        grant=(PropertyTag(DAV, DavPrivilege.ALL),),
                    ),
                    AccessControlEntry(
                        principal_href="/principals/bob/",
                        grant=(
                            PropertyTag(DAV, DavPrivilege.BIND),
                            PropertyTag(DAV, DavPrivilege.UNBIND),
                        ),
                    ),
                ]
            ),
        )
        await store.set_acl(
            "/src/",
            serialize_acl(
                [
                    AccessControlEntry(
                        principal_href="/principals/alice/",
                        grant=(PropertyTag(DAV, DavPrivilege.ALL),),
                    ),
                    AccessControlEntry(
                        principal_href="/principals/bob/",
                        grant=(PropertyTag(DAV, DavPrivilege.ALL),),
                    ),
                ]
            ),
        )
        async with (
            TestClient(TestServer(alice_app)) as alice,
            TestClient(TestServer(bob_app)) as bob,
        ):
            assert (
                await alice.put("/src/ev.ics", data=_SAMPLE_ICS, headers=_ICS_HEADERS)
            ).status == 201
            await store.set_acl(
                "/src/ev.ics",
                serialize_acl(
                    [
                        AccessControlEntry(
                            principal_href="/principals/alice/",
                            grant=(PropertyTag(DAV, DavPrivilege.ALL),),
                        ),
                        AccessControlEntry(
                            principal_href="/principals/bob/",
                            grant=(PropertyTag(DAV, DavPrivilege.ALL),),
                        ),
                    ]
                ),
            )
            parent_lock = await alice.request(
                "LOCK", "/src/", headers={"Depth": "infinity"}, data=shared_lock_xml
            )
            child_lock = await bob.request(
                "LOCK", "/src/ev.ics", headers={"Depth": "0"}, data=shared_lock_xml
            )
            assert parent_lock.status == child_lock.status == 200
            parent_tok = parent_lock.headers["Lock-Token"]
            child_tok = child_lock.headers["Lock-Token"]

            # Bob holding only his Depth:0 child token cannot satisfy /src/'s Depth:infinity lock.
            bob_miss = await bob.request(
                "MOVE",
                "/src/",
                headers={
                    "Destination": "/moved/",
                    "If": f"</src/ev.ics> ({child_tok})",
                },
            )
            assert bob_miss.status == 423
            assert bob_miss.headers.get("Cache-Control") == "no-store"

            # Bob submitting Alice's /src/ lock token gets 403 non-creator.
            bob_forged = await bob.request(
                "MOVE",
                "/src/",
                headers={"Destination": "/moved/", "If": f"({parent_tok})"},
            )
            assert bob_forged.status == 403
            assert bob_forged.headers.get("Cache-Control") == "no-store"

            # Alice's Depth:infinity shared token covers Bob's Depth:0 child shared lock.
            alice_ok = await alice.request(
                "MOVE",
                "/src/",
                headers={"Destination": "/moved/", "If": f"({parent_tok})"},
            )
            assert alice_ok.status == 201
            assert alice_ok.headers.get("Cache-Control") == "no-store"
    finally:
        await principal_store.close()
        await store.close()


async def test_collection_copy_depth_zero_ignores_member_etag_in_if_none_match(
    client: ServerTestClient,
) -> None:
    """COPY Depth:0 ignores member ETags in If-None-Match; Depth:infinity rejects matching member ETag."""
    assert (await client.request("MKCALENDAR", "/src/")).status == 201
    put_resp = await client.put("/src/ev.ics", data=_SAMPLE_ICS, headers=_ICS_HEADERS)
    assert put_resp.status == 201
    etag = put_resp.headers["ETag"]

    inf_resp = await client.request(
        "COPY",
        "/src/",
        headers={"Destination": "/dst-inf/", "If-None-Match": etag},
    )
    assert inf_resp.status == 412
    assert inf_resp.headers.get("Cache-Control") == "no-store"

    zero_resp = await client.request(
        "COPY",
        "/src/",
        headers={"Destination": "/dst-zero/", "Depth": "0", "If-None-Match": etag},
    )
    assert zero_resp.status == 201
    assert zero_resp.headers.get("Cache-Control") == "no-store"


async def test_collection_copymove_acl_enforcement() -> None:
    """MOVE requires both DAV:unbind and DAV:bind on '/'; COPY overwrite hides existence without bind/write."""
    store = MemoryStore()
    principal_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/",
                email="mailto:alice@example.com",
            ),
            PrincipalInfo(
                user_id="bob",
                principal_path="/principals/bob/",
                calendar_home_path="/",
                email="mailto:bob@example.com",
            ),
        ]
    )
    unbind_only = serialize_acl(
        [
            AccessControlEntry(
                principal_href="/principals/bob/",
                grant=(PropertyTag(DAV, DavPrivilege.UNBIND),),
            )
        ]
    )
    bob_app = create_app(
        store,
        principal_store=principal_store,
        default_user="bob",
        owner_href="/principals/alice/",
    )
    try:
        await store.create_collection("/src", kind=CollectionKind.CALENDAR)
        await store.create_collection("/dst", kind=CollectionKind.CALENDAR)
        await store.set_acl("/", unbind_only)
        async with TestClient(TestServer(bob_app)) as bob:
            move_resp = await bob.request(
                "MOVE", "/src/", headers={"Destination": "/moved/"}
            )
            assert move_resp.status == 403
            assert move_resp.headers.get("Cache-Control") == "no-store"
            move_root = ET.fromstring(await move_resp.read())
            assert move_root.find(f".//{qname(DAV, 'bind')}") is not None

            await store.set_acl(
                "/src/",
                serialize_acl(
                    [
                        AccessControlEntry(
                            principal_href="/principals/bob/",
                            grant=(PropertyTag(DAV, DavPrivilege.READ),),
                        )
                    ]
                ),
            )
            copy_existing = await bob.request(
                "COPY", "/src/", headers={"Destination": "/dst/"}
            )
            copy_missing = await bob.request(
                "COPY", "/src/", headers={"Destination": "/missing/"}
            )
            assert copy_existing.status == copy_missing.status == 403
            assert (
                ET.fromstring(await copy_existing.read()).find(
                    f".//{qname(DAV, 'bind')}"
                )
                is not None
            )
            assert (
                ET.fromstring(await copy_missing.read()).find(
                    f".//{qname(DAV, 'bind')}"
                )
                is not None
            )
    finally:
        await principal_store.close()
        await store.close()


async def test_collection_copy_raw_path_rejects_encoded_question_mark(
    client: ServerTestClient,
) -> None:
    """Raw COPY request-target containing %3F returns 400 with Cache-Control: no-store."""
    assert (await client.request("MKCALENDAR", "/src/")).status == 201
    reader, writer = await asyncio.open_connection(client.host, client.port)
    try:
        req = (
            "COPY /src%3Ffoo HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Destination: /dst/\r\n"
            "Connection: close\r\n\r\n"
        )
        writer.write(req.encode("ascii"))
        await writer.drain()
        raw_resp = await reader.read()
    finally:
        writer.close()
        await writer.wait_closed()
    status_line = raw_resp.split(b"\r\n", 1)[0].decode("ascii")
    assert " 400 " in status_line, status_line
    assert b"cache-control: no-store" in raw_resp.lower()


@pytest.mark.parametrize("backend", ["memory", "sqlite"])
async def test_mkcol_and_mkcalendar_nested_under_ordinary_collections(
    tmp_path: Path,
    backend: str,
) -> None:
    """Ordinary collections allow nested MKCOL/MKCALENDAR; calendar ancestors reject nesting at any depth."""
    store: SQLiteStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(tmp_path / "nested.db")
    )
    app = create_app(store, default_user="user")
    try:
        async with TestClient(TestServer(app)) as client:
            for path in ("/files/", "/files/sub/", "/files/sub/nested/"):
                resp = await client.request("MKCOL", path)
                assert resp.status == 201
                assert resp.headers.get("Cache-Control") == "no-store"

            pf = await client.request(
                "PROPFIND",
                "/files/sub/nested/",
                headers={"Depth": "0", "Content-Type": "application/xml"},
                data=(
                    b'<D:propfind xmlns:D="DAV:">'
                    b"<D:prop><D:resourcetype/></D:prop></D:propfind>"
                ),
            )
            assert pf.status == 207
            rt = ET.fromstring(await pf.read()).find(f".//{qname(DAV, 'resourcetype')}")
            assert rt is not None
            assert rt.find(qname(DAV, "collection")) is not None
            assert rt.find(qname(CALDAV, "calendar")) is None

            dup = await client.request("MKCOL", "/files/sub/nested/")
            assert dup.status == 405
            assert dup.headers.get("Cache-Control") == "no-store"
            allow = {
                m.strip() for m in dup.headers.get("Allow", "").split(",") if m.strip()
            }
            assert allow
            assert not allow & {"MKCOL", "MKCALENDAR", "GET", "HEAD", "PUT"}

            assert (await client.request("MKCALENDAR", "/files/sub/cal/")).status == 201

            mkcol_under_cal = await client.request("MKCOL", "/files/sub/cal/sub/")
            assert mkcol_under_cal.status == 403
            assert mkcol_under_cal.headers.get("Cache-Control") == "no-store"
            mkcal_under_cal = await client.request("MKCALENDAR", "/files/sub/cal/sub/")
            assert mkcal_under_cal.status == 403
            assert (
                ET.fromstring(await mkcal_under_cal.read()).find(
                    qname(CALDAV, "calendar-collection-location-ok")
                )
                is not None
            )
            assert (
                await client.request("MKCOL", "/files/sub/cal/sub/nested/")
            ).status == 409
            assert (
                await client.request("MKCALENDAR", "/files/sub/cal/sub/nested/")
            ).status == 403
    finally:
        await store.close()


async def test_delegated_bind_and_unbind_on_nested_calendar_homes() -> None:
    """Bob with BIND/UNBIND only on /calendars/bob/ manages his home without leaking /calendars/alice/."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/calendars/alice/",
                email="mailto:alice@example.com",
            ),
            PrincipalInfo(
                user_id="bob",
                principal_path="/principals/bob/",
                calendar_home_path="/calendars/bob/",
                email="mailto:bob@example.com",
            ),
        ]
    )
    await store.create_collection("/calendars", kind=CollectionKind.COLLECTION)
    await store.create_collection("/calendars/alice", kind=CollectionKind.COLLECTION)
    await store.create_collection("/calendars/alice/dst", kind=CollectionKind.CALENDAR)
    await store.create_collection("/calendars/bob", kind=CollectionKind.COLLECTION)
    bob_bind_unbind = serialize_acl(
        [
            AccessControlEntry(
                principal_href="/principals/bob/",
                grant=(
                    PropertyTag(DAV, DavPrivilege.BIND),
                    PropertyTag(DAV, DavPrivilege.UNBIND),
                ),
            )
        ]
    )
    bob_bind_only = serialize_acl(
        [
            AccessControlEntry(
                principal_href="/principals/bob/",
                grant=(PropertyTag(DAV, DavPrivilege.BIND),),
            )
        ]
    )
    await store.set_acl("/calendars/bob/", bob_bind_unbind)
    bob_app = create_app(
        store,
        principal_store=p_store,
        default_user="bob",
        owner_href="/principals/alice/",
    )
    try:
        async with TestClient(TestServer(bob_app)) as bob:
            assert (await bob.request("MKCOL", "/calendars/bob/proj/")).status == 201
            assert (
                await bob.request("MKCALENDAR", "/calendars/bob/work/")
            ).status == 201
            assert (
                await bob.request("MKCALENDAR", "/calendars/bob/src/")
            ).status == 201

            # Denied probes on /calendars/alice/ and /calendars/missing/ match byte-for-byte.
            alice_probe = await bob.request("MKCALENDAR", "/calendars/alice/x/")
            miss_probe = await bob.request("MKCALENDAR", "/calendars/missing/x/")
            alice_body = await alice_probe.read()
            miss_body = await miss_probe.read()
            assert alice_probe.status == miss_probe.status == 403
            assert alice_body == miss_body
            assert ET.fromstring(alice_body).findtext(f".//{qname(DAV, 'href')}") == "/"

            # Granting BIND without UNBIND on /calendars/alice/ must still block MOVE overwrite.
            await store.set_acl("/calendars/alice/", bob_bind_only)
            denied_move = await bob.request(
                "MOVE",
                "/calendars/bob/src/",
                headers={"Destination": "/calendars/alice/dst/", "Overwrite": "T"},
            )
            assert denied_move.status == 403
            denied_body = await denied_move.read()
            assert (
                ET.fromstring(denied_body).find(f".//{qname(DAV, 'unbind')}")
                is not None
            )
            assert await store.collection_exists("/calendars/bob/src") is True
            assert await store.collection_exists("/calendars/alice/dst") is True

            assert (await bob.delete("/calendars/bob/work/")).status == 204
            assert await store.collection_exists("/calendars/bob/work") is False
    finally:
        await p_store.close()
        await store.close()


async def test_nested_mkcol_under_resource_does_not_leak_resource_existence() -> None:
    """Caller with BIND on '/' only cannot probe resources in /calendars/alice/work/ via MKCOL."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/calendars/alice/",
                email="mailto:alice@example.com",
            ),
            PrincipalInfo(
                user_id="bob",
                principal_path="/principals/bob/",
                calendar_home_path="/calendars/bob/",
                email="mailto:bob@example.com",
            ),
        ]
    )
    await store.create_collection("/calendars", kind=CollectionKind.COLLECTION)
    await store.create_collection("/calendars/alice", kind=CollectionKind.COLLECTION)
    await store.create_collection("/calendars/alice/work", kind=CollectionKind.CALENDAR)
    await store.set_acl(
        "/",
        serialize_acl(
            [
                AccessControlEntry(
                    principal_href="/principals/bob/",
                    grant=(PropertyTag(DAV, DavPrivilege.BIND),),
                )
            ]
        ),
    )
    alice_app = create_app(
        store,
        principal_store=p_store,
        default_user="alice",
        owner_href="/principals/alice/",
    )
    bob_app = create_app(
        store,
        principal_store=p_store,
        default_user="bob",
        owner_href="/principals/alice/",
    )
    async with TestClient(TestServer(alice_app)) as alice:
        assert (
            await alice.put(
                "/calendars/alice/work/ev.ics",
                data=_SAMPLE_ICS,
                headers=_ICS_HEADERS,
            )
        ).status == 201
        async with TestClient(TestServer(bob_app)) as bob:
            existing_res = await bob.request(
                "MKCOL", "/calendars/alice/work/ev.ics/sub"
            )
            missing_res = await bob.request(
                "MKCOL", "/calendars/alice/work/missing/sub"
            )
            existing_body = await existing_res.read()
            missing_body = await missing_res.read()
            assert existing_res.status == missing_res.status == 403
            assert existing_body == missing_body
            assert (
                ET.fromstring(existing_body).findtext(f".//{qname(DAV, 'href')}")
                == "/calendars/alice/work/"
            )


async def test_nested_collection_delete_cascade_and_descendant_etag_precondition(
    store: MemoryStore,
    client: ServerTestClient,
) -> None:
    """DELETE /calendars/ enforces descendant member ETags and cascades across nested subtrees."""
    assert (await client.request("MKCOL", "/calendars/")).status == 201
    assert (await client.request("MKCOL", "/calendars/alice/")).status == 201
    assert (await client.request("MKCALENDAR", "/calendars/alice/work/")).status == 201
    put_resp = await client.put(
        "/calendars/alice/work/ev.ics", data=_SAMPLE_ICS, headers=_ICS_HEADERS
    )
    assert put_resp.status == 201
    ev_etag = put_resp.headers["ETag"]

    blocked = await client.delete("/calendars/", headers={"If-None-Match": ev_etag})
    assert blocked.status == 412
    assert await store.collection_exists("/calendars/alice/work") is True

    assert (await client.delete("/calendars/")).status == 204
    assert await store.collection_exists("/calendars") is False
    assert await store.collection_exists("/calendars/alice") is False
    assert await store.collection_exists("/calendars/alice/work") is False
    assert await store.get_resource("/calendars/alice/work/ev.ics") is None


async def test_nested_collection_copymove_leaf_and_non_leaf_errors(
    client: ServerTestClient,
) -> None:
    """Leaf nested collections COPY/MOVE cleanly; non-leaf and ancestor/descendant transfers return 403."""
    assert (await client.request("MKCOL", "/ord/")).status == 201
    assert (await client.request("MKCOL", "/other/")).status == 201
    assert (
        await client.request("MOVE", "/ord/", headers={"Destination": "/other/sub/"})
    ).status == 201

    assert (await client.request("MKCOL", "/calendars/")).status == 201
    assert (await client.request("MKCOL", "/calendars/alice/")).status == 201
    assert (await client.request("MKCALENDAR", "/calendars/alice/work/")).status == 201
    assert (
        await client.request(
            "COPY",
            "/calendars/alice/work/",
            headers={"Destination": "/calendars/alice/backup/"},
        )
    ).status == 201
    assert (
        await client.request(
            "MOVE",
            "/calendars/alice/backup/",
            headers={"Destination": "/calendars/alice/archive/"},
        )
    ).status == 201

    assert (
        await client.request(
            "COPY", "/calendars/alice/", headers={"Destination": "/flat-copy/"}
        )
    ).status == 403
    assert (
        await client.request(
            "MOVE", "/other/sub/", headers={"Destination": "/calendars/alice/"}
        )
    ).status == 403
    assert (
        await client.request(
            "MOVE", "/other/", headers={"Destination": "/other/nested/"}
        )
    ).status == 403


@pytest.mark.parametrize(
    (
        "method",
        "target",
        "headers",
        "body",
        "write_method",
        "expected_status",
        "expect_all_meta",
    ),
    [
        ("MKCOL", "/tx-new/", {}, None, "create_collection", 201, False),
        (
            "PROPPATCH",
            "/tx-coll/",
            {"Content-Type": "application/xml"},
            b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><D:displayname>X</D:displayname></D:prop></D:set></D:propertyupdate>',
            "set_properties",
            207,
            False,
        ),
        ("DELETE", "/tx-coll/", {}, None, "delete_collection", 204, True),
        (
            "COPY",
            "/tx-coll/",
            {"Destination": "/tx-copy/"},
            None,
            "copy_collection",
            201,
            True,
        ),
        (
            "MOVE",
            "/tx-coll/",
            {"Destination": "/tx-move/"},
            None,
            "move_collection",
            201,
            True,
        ),
    ],
    ids=["mkcol", "proppatch", "delete", "copy", "move"],
)
async def test_collection_mutations_hold_write_transaction(
    store: MemoryStore,
    client: ServerTestClient,
    method: str,
    target: str,
    headers: dict[str, str],
    body: bytes | None,
    write_method: str,
    expected_status: int,
    expect_all_meta: bool,
) -> None:
    """Collection mutating handlers wrap checks and writes in a write transaction."""
    assert (await client.request("MKCOL", "/tx-coll/")).status == 201

    meta_in_write_tx: list[bool] = []
    write_in_write_tx: list[bool] = []
    orig_get_meta = store.get_collection_meta
    orig_write = getattr(store, write_method)

    async def _wrapped_get_meta(path: CollectionPath | str) -> object:
        meta_in_write_tx.append(
            store.in_transaction() and not store.in_read_only_transaction()
        )
        return await orig_get_meta(path)

    async def _wrapped_write(*args: object, **kwargs: object) -> object:
        write_in_write_tx.append(
            store.in_transaction() and not store.in_read_only_transaction()
        )
        return await orig_write(*args, **kwargs)

    with (
        patch.object(store, "get_collection_meta", side_effect=_wrapped_get_meta),
        patch.object(store, write_method, side_effect=_wrapped_write),
    ):
        resp = await client.request(method, target, headers=headers, data=body)

    assert resp.status == expected_status
    # Index 0 is pre-flight (WebDavRouter._classify_target, or handle_mkcol before reading body).
    assert meta_in_write_tx[1:]
    assert all(meta_in_write_tx[1:]) is expect_all_meta
    assert meta_in_write_tx[-1] is True
    assert write_in_write_tx == [True]


async def test_cross_router_mkcol_is_linearizable(tmp_path: Path) -> None:
    """Two routers sharing one SQLite file admit exactly one 201 and one 405 on concurrent MKCOL."""
    db_path = tmp_path / "shared-mkcol.db"
    store_a = SQLiteStore(db_path)
    store_b = SQLiteStore(db_path)
    app_a = create_app(store_a, default_user="user")
    app_b = create_app(store_b, default_user="user")
    async with (
        TestClient(TestServer(app_a)) as client_a,
        TestClient(TestServer(app_b)) as client_b,
    ):
        for round_idx in range(5):
            path = f"/race-mkcol-{round_idx}/"
            resp_a, resp_b = await asyncio.gather(
                client_a.request("MKCOL", path),
                client_b.request("MKCOL", path),
            )
            assert sorted((resp_a.status, resp_b.status)) == [201, 405]
