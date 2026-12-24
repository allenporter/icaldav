"""Unit tests for server GET/PUT/DELETE resource handlers."""

import asyncio
import xml.etree.ElementTree as ET

import pytest
from aiohttp.base_protocol import BaseProtocol
from aiohttp.streams import StreamReader
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request

from icaldav.engine.acl import serialize_acl
from icaldav.server.context import ServerContext
from icaldav.server.handlers.resource import ResourceHandler
from icaldav.server.http import DavHttpError
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.types import CalendarResource, ResourcePath
from icaldav.xml.namespaces import DAV, qname

from ..conftest import ClientFactory, ServerTestClient, StalledBodyFactory


async def test_resource_get_put_delete_flow() -> None:
    """Test full HTTP GET, PUT, and DELETE flow on calendar resources."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        # GET non-existent returns 404
        assert (await client.get("/work/event1.ics")).status == 404

        # DELETE non-existent returns 404
        assert (await client.delete("/work/event1.ics")).status == 404

        # PUT resource
        ics_payload = (
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:123\r\nEND:VEVENT\r\nEND:VCALENDAR"
        )
        put_resp = await client.put("/work/event1.ics", data=ics_payload)
        assert put_resp.status == 201

        # PUT update existing resource returns 204
        put_update = await client.put("/work/event1.ics", data=ics_payload)
        assert put_update.status == 204

        # GET returns 200 OK
        get_resp = await client.get("/work/event1.ics")
        assert get_resp.status == 200
        assert await get_resp.text() == ics_payload

        # DELETE returns 204
        del_resp = await client.delete("/work/event1.ics")
        assert del_resp.status == 204


async def test_resource_preconditions() -> None:
    """Test If-Match and If-None-Match HTTP conditional requests."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    ics_payload = (
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:123\r\nEND:VEVENT\r\nEND:VCALENDAR"
    )

    async with TestClient(TestServer(app)) as client:
        # If-Match: * on non-existent resource fails with 412
        resp = await client.put(
            "/work/event1.ics", data=ics_payload, headers={"If-Match": "*"}
        )
        assert resp.status == 412

        # If-None-Match: * on non-existent resource succeeds (201 Created)
        resp = await client.put(
            "/work/event1.ics", data=ics_payload, headers={"If-None-Match": "*"}
        )
        assert resp.status == 201
        etag = resp.headers.get("ETag")
        assert etag is not None

        # If-None-Match: * on existing resource fails with 412
        resp = await client.put(
            "/work/event1.ics", data=ics_payload, headers={"If-None-Match": "*"}
        )
        assert resp.status == 412

        # If-Match with matching ETag succeeds (204 No Content)
        resp = await client.put(
            "/work/event1.ics", data=ics_payload, headers={"If-Match": etag}
        )
        assert resp.status == 204

        # If-Match with wrong ETag fails with 412
        resp = await client.put(
            "/work/event1.ics",
            data=ics_payload,
            headers={"If-Match": '"wrong-etag"'},
        )
        assert resp.status == 412

        # DELETE with wrong ETag fails with 412
        resp = await client.delete(
            "/work/event1.ics", headers={"If-Match": '"wrong-etag"'}
        )
        assert resp.status == 412

        # DELETE with matching ETag succeeds with 204
        resp = await client.delete("/work/event1.ics", headers={"If-Match": etag})
        assert resp.status == 204


async def test_resource_copy_and_move() -> None:
    """Test COPY and MOVE HTTP handlers on resources."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    ics_payload = (
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:123\r\nEND:VEVENT\r\nEND:VCALENDAR"
    )

    async with (
        TestServer(app) as server,
        TestClient(server) as client,
    ):
        await store.create_collection("/work")
        await store.create_collection("/archive")

        # PUT initial resource in /work
        assert (await client.put("/work/event.ics", data=ics_payload)).status == 201

        # COPY without Destination header fails with 400
        resp_no_dest = await client.request("COPY", "/work/event.ics")
        assert resp_no_dest.status == 400

        # COPY with invalid Overwrite header fails with 400
        resp_bad_ow = await client.request(
            "COPY",
            "/work/event.ics",
            headers={"Destination": "/archive/event.ics", "Overwrite": "INVALID"},
        )
        assert resp_bad_ow.status == 400

        # COPY to external host fails with 502
        resp_502 = await client.request(
            "COPY",
            "/work/event.ics",
            headers={"Destination": "http://other-host.example.com/archive/event.ics"},
        )
        assert resp_502.status == 502

        # COPY to same URI fails with 403
        resp_same = await client.request(
            "COPY",
            "/work/event.ics",
            headers={"Destination": "/work/event.ics"},
        )
        assert resp_same.status == 403

        # COPY to non-existent collection fails with 409
        resp_no_coll = await client.request(
            "COPY",
            "/work/event.ics",
            headers={"Destination": "/nonexistent/event.ics"},
        )
        assert resp_no_coll.status == 409

        # COPY creates new resource in /archive (201 Created)
        resp_copy = await client.request(
            "COPY",
            "/work/event.ics",
            headers={"Destination": "/archive/event.ics"},
        )
        assert resp_copy.status == 201

        # Verify resource exists in both places
        assert (await client.get("/work/event.ics")).status == 200
        assert (await client.get("/archive/event.ics")).status == 200

        # COPY to existing with Overwrite: F fails with 412
        resp_ow_f = await client.request(
            "COPY",
            "/work/event.ics",
            headers={"Destination": "/archive/event.ics", "Overwrite": "F"},
        )
        assert resp_ow_f.status == 412

        # COPY to existing with Overwrite: T overwrites (204 No Content)
        resp_ow_t = await client.request(
            "COPY",
            "/work/event.ics",
            headers={"Destination": "/archive/event.ics", "Overwrite": "T"},
        )
        assert resp_ow_t.status == 204

        # Remove /archive/event.ics first so MOVE to /archive/moved.ics has no UID conflict
        assert (await client.delete("/archive/event.ics")).status == 204

        # MOVE resource from /work to /archive/moved.ics (201 Created)
        resp_move = await client.request(
            "MOVE",
            "/work/event.ics",
            headers={"Destination": "/archive/moved.ics"},
        )
        assert resp_move.status == 201

        # Source is gone, destination exists
        assert (await client.get("/work/event.ics")).status == 404
        assert (await client.get("/archive/moved.ics")).status == 200


async def test_resource_proppatch() -> None:
    """Test PROPPATCH HTTP handler on resources."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    ics_payload = (
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:123\r\nEND:VEVENT\r\nEND:VCALENDAR"
    )

    async with (
        TestServer(app) as server,
        TestClient(server) as client,
    ):
        await store.create_collection("/work")
        await client.put("/work/event.ics", data=ics_payload)

        # 1. PROPPATCH on non-existent returns 404
        proppatch_body = (
            '<?xml version="1.0"?>'
            '<D:propertyupdate xmlns:D="DAV:" xmlns:Z="http://example.com/ns">'
            "<D:set><D:prop><Z:tag>urgent</Z:tag></D:prop></D:set>"
            "</D:propertyupdate>"
        )
        resp_404 = await client.request(
            "PROPPATCH", "/work/missing.ics", data=proppatch_body
        )
        assert resp_404.status == 404

        # 2. PROPPATCH custom dead property succeeds with 207 Multi-Status
        resp_207 = await client.request(
            "PROPPATCH", "/work/event.ics", data=proppatch_body
        )
        assert resp_207.status == 207
        assert "200 OK" in await resp_207.text()

        # 3. PROPPATCH protected property (DAV:getetag) fails with 403 & 424
        protected_patch = (
            '<?xml version="1.0"?>'
            '<D:propertyupdate xmlns:D="DAV:" xmlns:Z="http://example.com/ns">'
            "<D:set><D:prop><D:getetag>fake-etag</D:getetag><Z:other>val</Z:other></D:prop></D:set>"
            "</D:propertyupdate>"
        )
        resp_prot = await client.request(
            "PROPPATCH", "/work/event.ics", data=protected_patch
        )
        assert resp_prot.status == 207
        resp_text = await resp_prot.text()
        assert "403 Forbidden" in resp_text
        assert "424 Failed Dependency" in resp_text


@pytest.mark.parametrize(
    ("dest", "expected"),
    [
        ("/work/../archive/e.ics", 400),
        ("/work/%2e%2e/archive/e.ics", 400),
        ("/archive/%2e%2e%2fwork%2fe.ics", 400),
        ("/archive/a%2Fb.ics", 400),
        ("/work/./e.ics", 400),
        ("//other-host/archive/e.ics", 400),
        ("/archive/e.ics#frag", 400),
        ("http://127.0.0.1:abc/archive/e.ics", 400),
        ("http://[::1/a/b.ics", 400),
        ("http://:8080/archive/e.ics", 400),
        ("/archive/nonascii-\u00e9.ics", 400),
        ("https://127.0.0.1/archive/e.ics", 502),
        ("/", 400),
    ],
    ids=[
        "dot-dot-segment",
        "percent-encoded-dot-dot",
        "percent-encoded-dot-dot-slash",
        "percent-encoded-slash",
        "dot-segment",
        "protocol-relative",
        "fragment",
        "invalid-port",
        "malformed-ipv6",
        "empty-hostname-with-port",
        "non-ascii-dest",
        "cross-scheme-502",
        "root-destination",
    ],
)
async def test_resource_copy_destination_validation_edge_cases(
    dest: str, expected: int
) -> None:
    """RFC 4918 §8.3 & §10.3: strict Destination Simple-ref and origin validation."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    ics_payload = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:dest-test\r\nEND:VEVENT\r\nEND:VCALENDAR"
    )
    async with TestServer(app) as server, TestClient(server) as client:
        await store.create_collection("/work")
        await store.create_collection("/archive")
        assert (await client.put("/work/e.ics", data=ics_payload)).status == 201

        resp = await client.request(
            "COPY", "/work/e.ics", headers={"Destination": dest}
        )
        assert resp.status == expected


async def test_resource_copy_same_origin_absolute_destination_succeeds() -> None:
    """RFC 4918 §10.3: same-origin absolute Destination URI succeeds with 201."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    ics_payload = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:abs-ok\r\nEND:VEVENT\r\nEND:VCALENDAR"
    )
    async with TestServer(app) as server, TestClient(server) as client:
        await store.create_collection("/work")
        await store.create_collection("/archive")
        assert (await client.put("/work/e.ics", data=ics_payload)).status == 201

        same_origin_dest = str(server.make_url("/archive/e.ics"))
        resp = await client.request(
            "COPY", "/work/e.ics", headers={"Destination": same_origin_dest}
        )
        assert resp.status == 201

        # Empty path on same-origin absolute URI -> 400
        empty_path_dest = f"http://{server.host}:{server.port}"
        resp_empty = await client.request(
            "COPY", "/work/e.ics", headers={"Destination": empty_path_dest}
        )
        assert resp_empty.status == 400

        # Duplicate Destination header -> 400
        resp_dup_dest = await client.request(
            "COPY",
            "/work/e.ics",
            headers=[
                ("Destination", "/archive/e1.ics"),
                ("Destination", "/archive/e2.ics"),
            ],
        )
        assert resp_dup_dest.status == 400

        # Duplicate Overwrite header -> 400
        resp_dup_ow = await client.request(
            "COPY",
            "/work/e.ics",
            headers=[
                ("Destination", "/archive/e3.ics"),
                ("Overwrite", "T"),
                ("Overwrite", "F"),
            ],
        )
        assert resp_dup_ow.status == 400

        # Percent-encoded '?' in filename is preserved (not truncated as query string)
        assert (await client.delete("/archive/e.ics")).status == 204
        resp_pct = await client.request(
            "COPY", "/work/e.ics", headers={"Destination": "/archive/e%3F1.ics"}
        )
        assert resp_pct.status == 201
        assert await store.get_resource("/archive/e") is None
        assert await store.get_resource("/archive/e%3F1.ics") is not None


async def test_put_slow_body_does_not_block_same_collection(
    store: MemoryStore,
    client: ServerTestClient,
    stalled_body: StalledBodyFactory,
) -> None:
    """Slow chunked PUT does not hold the collection lock across body transfer."""
    await store.create_collection("/work")
    slow_ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:slow-put\r\nDTSTAMP:20260101T000000Z\r\n"
        b"DTSTART:20260104T100000Z\r\nDTEND:20260104T110000Z\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    fast_ics = slow_ics.replace(b"slow-put", b"fast-put")
    chunks, started, release = stalled_body(slow_ics)

    slow_task = asyncio.create_task(client.put("/work/slow.ics", data=chunks))
    await asyncio.wait_for(started.wait(), timeout=2.0)
    fast_resp = await asyncio.wait_for(
        client.put("/work/fast.ics", data=fast_ics), timeout=2.0
    )
    assert fast_resp.status == 201
    release.set()
    slow_resp = await asyncio.wait_for(slow_task, timeout=2.0)
    assert slow_resp.status == 201


async def test_put_slow_body_rechecks_if_none_match_under_lock(
    store: MemoryStore,
    client: ServerTestClient,
    stalled_body: StalledBodyFactory,
) -> None:
    """Slow PUT rechecks If-None-Match:* after lock acquisition."""
    await store.create_collection("/work")
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:race-put\r\nDTSTAMP:20260101T000000Z\r\n"
        b"DTSTART:20260104T100000Z\r\nDTEND:20260104T110000Z\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    winner_ics = ics.replace(b"race-put", b"winner-put")
    chunks, started, release = stalled_body(ics)

    slow_task = asyncio.create_task(
        client.put("/work/race.ics", headers={"If-None-Match": "*"}, data=chunks)
    )
    await asyncio.wait_for(started.wait(), timeout=2.0)
    winner = await asyncio.wait_for(
        client.put("/work/race.ics", data=winner_ics), timeout=2.0
    )
    assert winner.status == 201
    release.set()
    loser = await asyncio.wait_for(slow_task, timeout=2.0)
    assert loser.status == 412
    assert await (await client.get("/work/race.ics")).read() == winner_ics


async def test_put_slow_body_rechecks_acl_under_lock(
    store: MemoryStore,
    client: ServerTestClient,
    stalled_body: StalledBodyFactory,
) -> None:
    """ACL revocation mid-upload wins over invalid iCalendar body errors."""
    await store.create_collection("/work")
    chunks, started, release = stalled_body(b"not-valid-icalendar-data")

    slow_invalid = asyncio.create_task(client.put("/work/revoked.ics", data=chunks))
    await asyncio.wait_for(started.wait(), timeout=2.0)
    await store.set_acl("/work/", serialize_acl([]))
    release.set()
    revoked_resp = await asyncio.wait_for(slow_invalid, timeout=2.0)
    assert revoked_resp.status == 403
    root = ET.fromstring(await revoked_resp.read())
    assert root.find(f".//{qname(DAV, 'need-privileges')}") is not None


async def test_resource_proppatch_slow_body_does_not_block_same_collection(
    store: MemoryStore,
    client: ServerTestClient,
    stalled_body: StalledBodyFactory,
) -> None:
    """Slow chunked resource PROPPATCH does not hold the collection lock."""
    await store.create_collection("/work")
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:pp-slow\r\nDTSTAMP:20260101T000000Z\r\n"
        b"DTSTART:20260104T100000Z\r\nDTEND:20260104T110000Z\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    patch = (
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:Z="http://example.com/ns">'
        b"<D:set><D:prop><Z:tag>ok</Z:tag></D:prop></D:set></D:propertyupdate>"
    )
    chunks, started, release = stalled_body(patch)

    assert (await client.put("/work/ev.ics", data=ics)).status == 201
    slow_task = asyncio.create_task(
        client.request("PROPPATCH", "/work/ev.ics", data=chunks)
    )
    await asyncio.wait_for(started.wait(), timeout=2.0)
    other = await asyncio.wait_for(
        client.put("/work/other.ics", data=ics.replace(b"pp-slow", b"pp-other")),
        timeout=2.0,
    )
    assert other.status == 201
    release.set()
    patch_resp = await asyncio.wait_for(slow_task, timeout=2.0)
    assert patch_resp.status == 207


async def test_put_error_precedence_and_zero_read_on_acl_denial(
    store: MemoryStore,
    make_client: ClientFactory,
) -> None:
    """PUT rejects 403 before reading body bytes even when max_resource_size is None."""
    await store.create_collection("/work")

    loop = asyncio.get_running_loop()
    unbounded_stream = StreamReader(BaseProtocol(loop), limit=1024, loop=loop)
    ctx = ServerContext(
        store=store,
        principal_store=InMemoryPrincipalStore(),
        max_resource_size=None,
    )
    req = make_mocked_request(
        "PUT",
        "/work/e.ics",
        payload=unbounded_stream,
        match_info={"collection_id": "work", "resource_id": "e.ics"},
    )
    with pytest.raises(DavHttpError) as exc_info:
        await asyncio.wait_for(ResourceHandler(ctx).handle_put(req), timeout=1.0)
    assert exc_info.value.status == 403
    assert exc_info.value.body is not None
    assert (
        ET.fromstring(exc_info.value.body).find(f".//{qname(DAV, 'need-privileges')}")
        is not None
    )

    unauth_client = await make_client(default_user=None, max_resource_size=16)
    resp = await unauth_client.put("/work/e.ics", data=b"x" * 128)
    assert resp.status == 403
    root = ET.fromstring(await resp.read())
    assert root.find(f".//{qname(DAV, 'need-privileges')}") is not None


@pytest.mark.parametrize("body", [b"x" * 256, b"invalid"], ids=["oversized", "syntax"])
async def test_put_stale_if_match_beats_size_and_syntax_errors(
    store: MemoryStore,
    make_client: ClientFactory,
    body: bytes,
) -> None:
    """Stale If-Match returns 412 before max-resource-size or valid-calendar-data errors."""
    await store.create_collection("/work")
    client = await make_client(max_resource_size=128, client_max_size=64)
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:prec-1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (await client.put("/work/e.ics", data=ics)).status == 201
    resp = await client.put("/work/e.ics", headers={"If-Match": '"stale"'}, data=body)
    assert resp.status == 412


@pytest.mark.parametrize("body", [b"<bad", b"x" * 128], ids=["malformed", "oversized"])
async def test_resource_proppatch_error_precedence(
    store: MemoryStore,
    make_client: ClientFactory,
    body: bytes,
) -> None:
    """Resource PROPPATCH 404/412/403 beat malformed XML and 413 payload errors."""
    await store.create_collection("/work")
    client = await make_client(client_max_size=64)
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:prec-pp\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await client.request("PROPPATCH", "/work/missing.ics", data=body)
    ).status == 404
    assert (await client.put("/work/e.ics", data=ics)).status == 201
    assert (
        await client.request(
            "PROPPATCH", "/work/e.ics", headers={"If-Match": '"stale"'}, data=body
        )
    ).status == 412

    unauth_client = await make_client(default_user=None, client_max_size=64)
    resp = await unauth_client.request("PROPPATCH", "/work/e.ics", data=body)
    assert resp.status == 403
    root = ET.fromstring(await resp.read())
    assert root.find(f".//{qname(DAV, 'need-privileges')}") is not None


async def test_resource_get_preserves_weak_etag(
    store: MemoryStore,
    make_client: ClientFactory,
) -> None:
    """GET returns a stored weak ETag (W/"...") without double-quoting or corrupting it."""
    await store.create_collection("/work")
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/weak.ics"),
            etag='W/"weak-1"',
            ics_data="BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n",
            uid="weak-1",
        )
    )
    client = await make_client()
    resp = await client.get("/work/weak.ics")
    assert resp.status == 200
    assert resp.headers["ETag"] == 'W/"weak-1"'


async def test_put_mid_upload_acl_revocation_beats_max_resource_size(
    store: MemoryStore,
    make_client: ClientFactory,
    stalled_body: StalledBodyFactory,
) -> None:
    """Mid-upload ACL revocation takes precedence over deferred max-resource-size errors."""
    await store.create_collection("/work")
    client = await make_client(max_resource_size=32, client_max_size=128)
    chunks, started, release = stalled_body(b"x" * 64)

    slow_put = asyncio.create_task(client.put("/work/big.ics", data=chunks))
    await asyncio.wait_for(started.wait(), timeout=2.0)
    await store.set_acl("/work/", serialize_acl([]))
    release.set()
    resp = await asyncio.wait_for(slow_put, timeout=2.0)
    assert resp.status == 403
    assert (
        ET.fromstring(await resp.read()).find(f".//{qname(DAV, 'need-privileges')}")
        is not None
    )
