"""Unit tests for server GET/PUT/DELETE resource handlers."""

import asyncio
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch

import pytest
from aiohttp.base_protocol import BaseProtocol
from aiohttp.streams import StreamReader
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request

from icaldav.server.access import USER_REQUEST_KEY
from icaldav.server.router import CalDavRouter, create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarResource, CollectionKind
from icaldav.webdav.engine.acl import serialize_acl
from icaldav.webdav.server.http import REQUEST_TARGET_KEY, DavHttpError, RequestTarget
from icaldav.webdav.store.types import ResourcePath
from icaldav.webdav.xml.namespaces import DAV, DavProp, qname
from icaldav.xml.namespaces import CALDAV, CalDavProp

from ..conftest import ANON_AUTH, ClientFactory, ServerTestClient, StalledBodyFactory


async def test_resource_get_put_delete_flow() -> None:
    """Test full HTTP GET, PUT, and DELETE flow on calendar resources."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        # GET non-existent returns 404
        assert (await client.get("/work/event1.ics")).status == 404

        # DELETE non-existent returns 404
        assert (await client.delete("/work/event1.ics")).status == 404

        # PUT resource
        ics_payload = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:123\r\nEND:VEVENT\r\nEND:VCALENDAR"
        put_resp = await client.put(
            "/work/event1.ics",
            data=ics_payload,
            headers={"Content-Type": "text/calendar"},
        )
        assert put_resp.status == 201

        # PUT update existing resource returns 204
        put_update = await client.put(
            "/work/event1.ics",
            data=ics_payload,
            headers={"Content-Type": "text/calendar"},
        )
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
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    ics_payload = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:123\r\nEND:VEVENT\r\nEND:VCALENDAR"

    async with TestClient(TestServer(app)) as client:
        # If-Match: * on non-existent resource fails with 412
        resp = await client.put(
            "/work/event1.ics",
            data=ics_payload,
            headers={"If-Match": "*", "Content-Type": "text/calendar"},
        )
        assert resp.status == 412

        # If-None-Match: * on non-existent resource succeeds (201 Created)
        resp = await client.put(
            "/work/event1.ics",
            data=ics_payload,
            headers={"If-None-Match": "*", "Content-Type": "text/calendar"},
        )
        assert resp.status == 201
        etag = resp.headers.get("ETag")
        assert etag is not None

        # If-None-Match: * on existing resource fails with 412
        resp = await client.put(
            "/work/event1.ics",
            data=ics_payload,
            headers={"If-None-Match": "*", "Content-Type": "text/calendar"},
        )
        assert resp.status == 412

        # If-Match with matching ETag succeeds (204 No Content)
        resp = await client.put(
            "/work/event1.ics",
            data=ics_payload,
            headers={"If-Match": etag, "Content-Type": "text/calendar"},
        )
        assert resp.status == 204

        # If-Match with wrong ETag fails with 412
        resp = await client.put(
            "/work/event1.ics",
            data=ics_payload,
            headers={"If-Match": '"wrong-etag"', "Content-Type": "text/calendar"},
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


@pytest.mark.parametrize(
    "headers",
    [
        {"If-Match": '"never-issued"'},
        {"If-Match": "*"},
        {"If-None-Match": "*"},
    ],
    ids=["if-match-etag", "if-match-star", "if-none-match-star"],
)
async def test_delete_missing_resource_ignores_conditional_headers(
    headers: dict[str, str],
) -> None:
    """RFC 9110 §13.2.1: DELETE on a missing resource returns 404 even with If-Match or If-None-Match."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        resp = await client.delete("/work/missing.ics", headers=headers)
        assert resp.status == 404


async def test_resource_copy_and_move() -> None:
    """Test COPY and MOVE HTTP handlers on resources."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    ics_payload = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:123\r\nEND:VEVENT\r\nEND:VCALENDAR"

    async with (
        TestServer(app) as server,
        TestClient(server) as client,
    ):
        await store.create_collection("/work", kind=CollectionKind.CALENDAR)
        await store.create_collection("/archive", kind=CollectionKind.CALENDAR)

        # PUT initial resource in /work
        assert (
            await client.put(
                "/work/event.ics",
                data=ics_payload,
                headers={"Content-Type": "text/calendar"},
            )
        ).status == 201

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
    ics_payload = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:123\r\nEND:VEVENT\r\nEND:VCALENDAR"

    async with (
        TestServer(app) as server,
        TestClient(server) as client,
    ):
        await store.create_collection("/work", kind=CollectionKind.CALENDAR)
        await client.put(
            "/work/event.ics",
            data=ics_payload,
            headers={"Content-Type": "text/calendar"},
        )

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
        await store.create_collection("/work", kind=CollectionKind.CALENDAR)
        await store.create_collection("/archive", kind=CollectionKind.CALENDAR)
        assert (
            await client.put(
                "/work/e.ics",
                data=ics_payload,
                headers={"Content-Type": "text/calendar"},
            )
        ).status == 201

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
        await store.create_collection("/work", kind=CollectionKind.CALENDAR)
        await store.create_collection("/archive", kind=CollectionKind.CALENDAR)
        assert (
            await client.put(
                "/work/e.ics",
                data=ics_payload,
                headers={"Content-Type": "text/calendar"},
            )
        ).status == 201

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
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    slow_ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:slow-put\r\nDTSTAMP:20260101T000000Z\r\n"
        b"DTSTART:20260104T100000Z\r\nDTEND:20260104T110000Z\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    fast_ics = slow_ics.replace(b"slow-put", b"fast-put")
    chunks, started, release = stalled_body(slow_ics)

    slow_task = asyncio.create_task(
        client.put(
            "/work/slow.ics",
            data=chunks,
            headers={"Content-Type": "text/calendar"},
        )
    )
    await asyncio.wait_for(started.wait(), timeout=2.0)
    fast_resp = await asyncio.wait_for(
        client.put(
            "/work/fast.ics",
            data=fast_ics,
            headers={"Content-Type": "text/calendar"},
        ),
        timeout=2.0,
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
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:race-put\r\nDTSTAMP:20260101T000000Z\r\n"
        b"DTSTART:20260104T100000Z\r\nDTEND:20260104T110000Z\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    winner_ics = ics.replace(b"race-put", b"winner-put")
    chunks, started, release = stalled_body(ics)

    slow_task = asyncio.create_task(
        client.put(
            "/work/race.ics",
            headers={"If-None-Match": "*", "Content-Type": "text/calendar"},
            data=chunks,
        )
    )
    await asyncio.wait_for(started.wait(), timeout=2.0)
    winner = await asyncio.wait_for(
        client.put(
            "/work/race.ics",
            data=winner_ics,
            headers={"Content-Type": "text/calendar"},
        ),
        timeout=2.0,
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
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    chunks, started, release = stalled_body(b"not-valid-icalendar-data")

    slow_invalid = asyncio.create_task(
        client.put(
            "/work/revoked.ics",
            data=chunks,
            headers={"Content-Type": "text/calendar"},
        )
    )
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
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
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

    assert (
        await client.put(
            "/work/ev.ics", data=ics, headers={"Content-Type": "text/calendar"}
        )
    ).status == 201
    slow_task = asyncio.create_task(
        client.request("PROPPATCH", "/work/ev.ics", data=chunks)
    )
    await asyncio.wait_for(started.wait(), timeout=2.0)
    other = await asyncio.wait_for(
        client.put(
            "/work/other.ics",
            data=ics.replace(b"pp-slow", b"pp-other"),
            headers={"Content-Type": "text/calendar"},
        ),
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
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)

    loop = asyncio.get_running_loop()
    unbounded_stream = StreamReader(BaseProtocol(loop), limit=1024, loop=loop)
    router = CalDavRouter(
        store,
        principal_store=InMemoryPrincipalStore(),
        auth=ANON_AUTH,
        max_resource_size=None,
    )
    req = make_mocked_request(
        "PUT",
        "/work/e.ics",
        payload=unbounded_stream,
    )
    req[REQUEST_TARGET_KEY] = RequestTarget(
        segments=("work", "e.ics"), is_collection=False
    )
    with pytest.raises(DavHttpError) as exc_info:
        await asyncio.wait_for(
            router.webdav_router.resource_handler.handle_put(req), timeout=1.0
        )
    assert exc_info.value.status == 403
    assert exc_info.value.body is not None
    assert (
        ET.fromstring(exc_info.value.body).find(f".//{qname(DAV, 'need-privileges')}")
        is not None
    )

    unauth_client = await make_client(
        default_user=None, auth=ANON_AUTH, max_resource_size=16
    )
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
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    client = await make_client(max_resource_size=128, client_max_size=64)
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:prec-1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await client.put(
            "/work/e.ics", data=ics, headers={"Content-Type": "text/calendar"}
        )
    ).status == 201
    resp = await client.put("/work/e.ics", headers={"If-Match": '"stale"'}, data=body)
    assert resp.status == 412


@pytest.mark.parametrize("body", [b"<bad", b"x" * 128], ids=["malformed", "oversized"])
async def test_resource_proppatch_error_precedence(
    store: MemoryStore,
    make_client: ClientFactory,
    body: bytes,
) -> None:
    """Resource PROPPATCH 404/412/403 beat malformed XML and 413 payload errors."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    client = await make_client(client_max_size=64)
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:prec-pp\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await client.request("PROPPATCH", "/work/missing.ics", data=body)
    ).status == 404
    assert (
        await client.put(
            "/work/e.ics", data=ics, headers={"Content-Type": "text/calendar"}
        )
    ).status == 201
    assert (
        await client.request(
            "PROPPATCH", "/work/e.ics", headers={"If-Match": '"stale"'}, data=body
        )
    ).status == 412

    unauth_client = await make_client(
        default_user=None, auth=ANON_AUTH, client_max_size=64
    )
    resp = await unauth_client.request("PROPPATCH", "/work/e.ics", data=body)
    assert resp.status == 403
    root = ET.fromstring(await resp.read())
    assert root.find(f".//{qname(DAV, 'need-privileges')}") is not None


async def test_resource_get_preserves_weak_etag(
    store: MemoryStore,
    make_client: ClientFactory,
) -> None:
    """GET returns a stored weak ETag (W/"...") without double-quoting or corrupting it."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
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
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    client = await make_client(max_resource_size=32, client_max_size=128)
    chunks, started, release = stalled_body(b"x" * 64)

    slow_put = asyncio.create_task(
        client.put(
            "/work/big.ics", data=chunks, headers={"Content-Type": "text/calendar"}
        )
    )
    await asyncio.wait_for(started.wait(), timeout=2.0)
    await store.set_acl("/work/", serialize_acl([]))
    release.set()
    resp = await asyncio.wait_for(slow_put, timeout=2.0)
    assert resp.status == 403
    assert (
        ET.fromstring(await resp.read()).find(f".//{qname(DAV, 'need-privileges')}")
        is not None
    )


async def test_resource_get_and_head_caching_headers_and_propfind_parity(
    store: MemoryStore,
    client: ServerTestClient,
) -> None:
    """GET/HEAD return ETag, Cache-Control, and Last-Modified matching DAV:getlastmodified."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:cache-1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    put_resp = await client.put(
        "/work/cache.ics", data=ics, headers={"Content-Type": "text/calendar"}
    )
    assert put_resp.status == 201
    etag = put_resp.headers["ETag"]

    get_resp = await client.get("/work/cache.ics")
    assert get_resp.status == 200
    assert await get_resp.text() == ics
    assert get_resp.headers["ETag"] == etag
    assert get_resp.headers["Cache-Control"] == "private, no-cache"
    last_modified = get_resp.headers["Last-Modified"]
    assert last_modified.endswith(" GMT")

    head_resp = await client.head("/work/cache.ics")
    assert head_resp.status == 200
    assert await head_resp.read() == b""
    assert head_resp.headers["ETag"] == etag
    assert head_resp.headers["Cache-Control"] == "private, no-cache"
    assert head_resp.headers["Last-Modified"] == last_modified

    pf_body = (
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:getlastmodified/></D:prop></D:propfind>'
    )
    pf_resp = await client.request("PROPFIND", "/work/cache.ics", data=pf_body)
    assert pf_resp.status == 207
    pf_root = ET.fromstring(await pf_resp.read())
    assert (
        pf_root.findtext(f".//{qname(DAV, DavProp.GETLASTMODIFIED)}") == last_modified
    )

    # Depth: 1 expand-property also exposes DAV:getlastmodified on collection members.
    exp_body = (
        b'<D:expand-property xmlns:D="DAV:">'
        b'<D:property name="getlastmodified"/></D:expand-property>'
    )
    exp_resp = await client.request(
        "REPORT", "/work/", headers={"Depth": "1"}, data=exp_body
    )
    assert exp_resp.status == 207
    exp_root = ET.fromstring(await exp_resp.read())
    member_responses = [
        r
        for r in exp_root.findall(qname(DAV, "response"))
        if r.findtext(qname(DAV, "href")) == "/work/cache.ics"
    ]
    assert len(member_responses) == 1
    assert (
        member_responses[0].findtext(f".//{qname(DAV, DavProp.GETLASTMODIFIED)}")
        == last_modified
    )


@pytest.mark.parametrize("method", ["GET", "HEAD"])
@pytest.mark.parametrize(
    "header_template",
    ["{etag}", "W/{etag}", '"stale", {etag}', "*"],
    ids=["strong", "weak", "multi", "star"],
)
async def test_resource_if_none_match_returns_304_with_cache_headers(
    store: MemoryStore,
    client: ServerTestClient,
    method: str,
    header_template: str,
) -> None:
    """Matching If-None-Match on GET/HEAD returns 304 with validator headers and no body."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:inm-1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    put_resp = await client.put(
        "/work/inm.ics", data=ics, headers={"Content-Type": "text/calendar"}
    )
    assert put_resp.status == 201
    etag = put_resp.headers["ETag"]
    first_get = await client.get("/work/inm.ics")
    last_modified = first_get.headers["Last-Modified"]

    resp = await client.request(
        method,
        "/work/inm.ics",
        headers={"If-None-Match": header_template.format(etag=etag)},
    )
    assert resp.status == 304
    assert await resp.read() == b""
    assert resp.headers["ETag"] == etag
    assert resp.headers["Cache-Control"] == "private, no-cache"
    assert resp.headers["Last-Modified"] == last_modified
    assert "Content-Type" not in resp.headers
    assert "Content-Length" not in resp.headers


async def test_resource_get_if_none_match_weak_stored_etag(
    store: MemoryStore,
    client: ServerTestClient,
) -> None:
    """GET with strong If-None-Match matches a stored weak ETag under weak comparison."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/weak304.ics"),
            etag='W/"weak-304"',
            ics_data="BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n",
            uid="weak-304",
        )
    )
    resp = await client.get(
        "/work/weak304.ics", headers={"If-None-Match": '"weak-304"'}
    )
    assert resp.status == 304
    assert await resp.read() == b""
    assert resp.headers["ETag"] == 'W/"weak-304"'
    assert resp.headers["Cache-Control"] == "private, no-cache"


@pytest.mark.parametrize(
    "header",
    ['"stale"', '*, "stale"', "unquoted"],
    ids=["stale", "mixed-star", "unquoted"],
)
async def test_resource_get_if_none_match_miss_returns_200(
    store: MemoryStore,
    client: ServerTestClient,
    header: str,
) -> None:
    """Non-matching or malformed If-None-Match returns 200 with full representation."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:miss-1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await client.put(
            "/work/miss.ics", data=ics, headers={"Content-Type": "text/calendar"}
        )
    ).status == 201
    resp = await client.get("/work/miss.ics", headers={"If-None-Match": header})
    assert resp.status == 200
    assert await resp.text() == ics
    assert resp.headers["Cache-Control"] == "private, no-cache"


@pytest.mark.parametrize("header_name", ["If-None-Match", "If-Match"])
async def test_resource_get_missing_with_conditional_header_returns_404(
    client: ServerTestClient,
    header_name: str,
) -> None:
    """GET on a missing resource returns 404 even when If-None-Match or If-Match is '*'."""
    resp = await client.get("/work/missing.ics", headers={header_name: "*"})
    assert resp.status == 404


async def test_resource_get_if_match_precedence_over_if_none_match(
    store: MemoryStore,
    client: ServerTestClient,
) -> None:
    """RFC 9110 §13.2.2: If-Match is evaluated before If-None-Match on GET."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:prec-get\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    put_resp = await client.put(
        "/work/prec.ics", data=ics, headers={"Content-Type": "text/calendar"}
    )
    assert put_resp.status == 201
    etag = put_resp.headers["ETag"]

    fail_resp = await client.get(
        "/work/prec.ics",
        headers={"If-Match": '"stale"', "If-None-Match": etag},
    )
    assert fail_resp.status == 412

    ok_resp = await client.get(
        "/work/prec.ics",
        headers={"If-Match": etag, "If-None-Match": etag},
    )
    assert ok_resp.status == 304


async def test_resource_getlastmodified_protected_and_stable_on_proppatch(
    store: MemoryStore,
    client: ServerTestClient,
) -> None:
    """DAV:getlastmodified is protected (403) and unchanged by dead-property PROPPATCH."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:glm-1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await client.put(
            "/work/glm.ics", data=ics, headers={"Content-Type": "text/calendar"}
        )
    ).status == 201
    async with store._acquire(write=True) as conn:
        await conn.execute(
            "UPDATE resources SET updated_at = '2020-01-02 03:04:05' "
            "WHERE path = '/work/glm.ics'"
        )
    expected_date = "Thu, 02 Jan 2020 03:04:05 GMT"

    patch_protected = (
        b'<D:propertyupdate xmlns:D="DAV:">'
        b"<D:set><D:prop><D:getlastmodified>Fri, 03 Jan 2020 00:00:00 GMT"
        b"</D:getlastmodified></D:prop></D:set></D:propertyupdate>"
    )
    prot_resp = await client.request("PROPPATCH", "/work/glm.ics", data=patch_protected)
    assert prot_resp.status == 207
    prot_root = ET.fromstring(await prot_resp.read())
    prot_stat = prot_root.find(f".//{qname(DAV, 'propstat')}")
    assert prot_stat is not None
    assert prot_stat.findtext(qname(DAV, "status")) == "HTTP/1.1 403 Forbidden"

    patch_dead = (
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:Z="http://example.com/ns">'
        b"<D:set><D:prop><Z:note>hello</Z:note></D:prop></D:set></D:propertyupdate>"
    )
    assert (
        await client.request("PROPPATCH", "/work/glm.ics", data=patch_dead)
    ).status == 207
    assert (await client.get("/work/glm.ics")).headers["Last-Modified"] == expected_date


async def test_resource_get_and_propfind_omit_last_modified_when_null(
    store: MemoryStore,
    client: ServerTestClient,
) -> None:
    """When updated_at is NULL, GET omits Last-Modified and PROPFIND returns 404 for getlastmodified."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:null-lm\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await client.put(
            "/work/null.ics", data=ics, headers={"Content-Type": "text/calendar"}
        )
    ).status == 201
    async with store._acquire(write=True) as conn:
        await conn.execute(
            "UPDATE resources SET updated_at = NULL WHERE path = '/work/null.ics'"
        )

    get_resp = await client.get("/work/null.ics")
    assert get_resp.status == 200
    assert "Last-Modified" not in get_resp.headers

    pf_body = (
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:getlastmodified/></D:prop></D:propfind>'
    )
    pf_resp = await client.request("PROPFIND", "/work/null.ics", data=pf_body)
    assert pf_resp.status == 207
    root = ET.fromstring(await pf_resp.read())
    propstat = root.find(f".//{qname(DAV, 'propstat')}")
    assert propstat is not None
    assert propstat.findtext(qname(DAV, "status")) == "HTTP/1.1 404 Not Found"


async def test_resource_live_metadata_headers_propfind_parity_and_multibyte_length(
    store: MemoryStore,
    client: ServerTestClient,
) -> None:
    """PROPFIND exposes creationdate/getcontentlength/getcontenttype/getlastmodified matching GET."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:live-meta-1\r\nSUMMARY:Café 📅\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    raw = ics.encode("utf-8")
    assert len(raw) > len(ics)
    assert (
        await client.put(
            "/work/meta.ics",
            data=raw,
            headers={"Content-Type": "text/calendar; charset=utf-8"},
        )
    ).status == 201

    get_resp = await client.get("/work/meta.ics")
    assert get_resp.status == 200
    assert await get_resp.read() == raw
    expected_ct = get_resp.headers["Content-Type"]
    expected_cl = get_resp.headers["Content-Length"]
    expected_lm = get_resp.headers["Last-Modified"]
    assert expected_ct == "text/calendar; charset=utf-8"
    assert expected_cl == str(len(raw))

    pf_body = (
        b'<D:propfind xmlns:D="DAV:"><D:prop>'
        b"<D:creationdate/><D:getcontentlength/><D:getcontenttype/><D:getlastmodified/>"
        b"</D:prop></D:propfind>"
    )
    pf_resp = await client.request("PROPFIND", "/work/meta.ics", data=pf_body)
    assert pf_resp.status == 207
    root = ET.fromstring(await pf_resp.read())
    assert root.findtext(f".//{qname(DAV, DavProp.GETCONTENTTYPE)}") == expected_ct
    assert root.findtext(f".//{qname(DAV, DavProp.GETCONTENTLENGTH)}") == expected_cl
    assert root.findtext(f".//{qname(DAV, DavProp.GETLASTMODIFIED)}") == expected_lm
    created_text = root.findtext(f".//{qname(DAV, DavProp.CREATIONDATE)}")
    assert created_text is not None and created_text.endswith("Z")

    # Depth: 1 expand-property also exposes the metadata properties on collection members.
    exp_body = (
        b'<D:expand-property xmlns:D="DAV:">'
        b'<D:property name="getcontentlength"/>'
        b'<D:property name="getcontenttype"/>'
        b'<D:property name="creationdate"/>'
        b"</D:expand-property>"
    )
    exp_resp = await client.request(
        "REPORT", "/work/", headers={"Depth": "1"}, data=exp_body
    )
    assert exp_resp.status == 207
    exp_root = ET.fromstring(await exp_resp.read())
    member_responses = [
        r
        for r in exp_root.findall(qname(DAV, "response"))
        if r.findtext(qname(DAV, "href")) == "/work/meta.ics"
    ]
    assert len(member_responses) == 1
    assert (
        member_responses[0].findtext(f".//{qname(DAV, DavProp.GETCONTENTLENGTH)}")
        == expected_cl
    )
    assert (
        member_responses[0].findtext(f".//{qname(DAV, DavProp.GETCONTENTTYPE)}")
        == expected_ct
    )
    assert (
        member_responses[0].findtext(f".//{qname(DAV, DavProp.CREATIONDATE)}")
        == created_text
    )

    # NULL created_at is omitted as 404 while other metadata properties remain 200.
    async with store._acquire(write=True) as conn:
        await conn.execute(
            "UPDATE resources SET created_at = NULL WHERE path = '/work/meta.ics'"
        )
    null_pf = await client.request("PROPFIND", "/work/meta.ics", data=pf_body)
    assert null_pf.status == 207
    null_root = ET.fromstring(await null_pf.read())
    propstats: dict[str | None, set[str]] = {}
    for ps in null_root.findall(f".//{qname(DAV, 'propstat')}"):
        prop_el = ps.find(qname(DAV, "prop"))
        assert prop_el is not None
        propstats[ps.findtext(qname(DAV, "status"))] = {el.tag for el in prop_el}
    assert propstats["HTTP/1.1 404 Not Found"] == {qname(DAV, DavProp.CREATIONDATE)}
    assert qname(DAV, DavProp.GETCONTENTLENGTH) in propstats["HTTP/1.1 200 OK"]
    assert qname(DAV, DavProp.GETCONTENTTYPE) in propstats["HTTP/1.1 200 OK"]


@pytest.mark.parametrize(
    ("prop_name", "value"),
    [
        ("creationdate", "2020-01-01T00:00:00Z"),
        ("getcontentlength", "1"),
        ("getcontenttype", "text/plain"),
        ("getlastmodified", "Fri, 03 Jan 2020 00:00:00 GMT"),
    ],
)
async def test_resource_live_metadata_properties_protected_on_proppatch(
    store: MemoryStore,
    client: ServerTestClient,
    prop_name: str,
    value: str,
) -> None:
    """All four standard live metadata properties reject PROPPATCH with 403 and roll back siblings."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:prot-meta-1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await client.put(
            "/work/prot.ics", data=ics, headers={"Content-Type": "text/calendar"}
        )
    ).status == 201

    body = (
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example:ns">'
        f"<D:set><D:prop><D:{prop_name}>{value}</D:{prop_name}>"
        f"<X:note>rollback</X:note></D:prop></D:set></D:propertyupdate>"
    ).encode()
    resp = await client.request("PROPPATCH", "/work/prot.ics", data=body)
    assert resp.status == 207
    root = ET.fromstring(await resp.read())
    by_prop: dict[str, str | None] = {}
    for ps in root.findall(f".//{qname(DAV, 'propstat')}"):
        prop_el = ps.find(qname(DAV, "prop"))
        assert prop_el is not None
        status_text = ps.findtext(qname(DAV, "status"))
        for el in prop_el:
            by_prop[el.tag] = status_text
    assert by_prop[qname(DAV, prop_name)] == "HTTP/1.1 403 Forbidden"
    assert by_prop[qname("urn:example:ns", "note")] == "HTTP/1.1 424 Failed Dependency"
    assert await store.get_properties(ResourcePath.parse("/work/prot.ics")) == {}


@pytest.mark.parametrize(
    ("headers", "body"),
    [
        (
            {},
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:m1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        ),
        ({}, b"not-valid-icalendar"),
        ({}, b"x" * 128),
        ({"If-Match": "*"}, b"not-valid-icalendar"),
        ({"If-None-Match": "*"}, b"not-valid-icalendar"),
        ({"If": '(["wrong"])'}, b"not-valid-icalendar"),
    ],
    ids=[
        "valid-ics",
        "invalid-ics",
        "oversized",
        "if-match-star",
        "if-none-match-star",
        "failing-if-header",
    ],
)
async def test_put_nonexistent_collection_returns_409_without_creating(
    store: MemoryStore,
    make_client: ClientFactory,
    headers: dict[str, str],
    body: bytes,
) -> None:
    """PUT into an unmapped collection returns 409 before validation, size, and conditionals."""
    client = await make_client(max_resource_size=32, client_max_size=64)
    resp = await client.put("/missing/ev.ics", headers=headers, data=body)
    assert resp.status == 409
    assert await store.collection_exists("/missing") is False
    assert (await client.get("/missing/ev.ics")).status == 404


async def test_put_nonexistent_collection_beats_root_lock(
    store: MemoryStore,
    make_client: ClientFactory,
) -> None:
    """PUT 409 beats an active root Depth:infinity write lock."""
    client = await make_client()
    lock_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:lockinfo xmlns:D="DAV:">'
        b"<D:lockscope><D:exclusive/></D:lockscope>"
        b"<D:locktype><D:write/></D:locktype>"
        b"</D:lockinfo>"
    )
    assert (
        await client.request("LOCK", "/", data=lock_body, headers={"Depth": "infinity"})
    ).status == 200
    assert (await client.put("/missing/ev.ics", data=b"x")).status == 409
    assert await store.collection_exists("/missing") is False


async def test_put_nonexistent_collection_reads_zero_bytes(
    store: MemoryStore,
) -> None:
    """PUT into an unmapped collection raises 409 before reading request body bytes."""
    loop = asyncio.get_running_loop()
    unbounded_stream = StreamReader(BaseProtocol(loop), limit=1024, loop=loop)
    router = CalDavRouter(
        store,
        principal_store=InMemoryPrincipalStore(),
        default_user="user",
        max_resource_size=None,
    )
    req = make_mocked_request(
        "PUT",
        "/missing/ev.ics",
        payload=unbounded_stream,
    )
    req[REQUEST_TARGET_KEY] = RequestTarget(
        segments=("missing", "ev.ics"), is_collection=False
    )
    req[USER_REQUEST_KEY] = "user"
    with pytest.raises(DavHttpError) as exc_info:
        await asyncio.wait_for(
            router.webdav_router.resource_handler.handle_put(req), timeout=1.0
        )
    assert exc_info.value.status == 409
    assert await store.collection_exists("/missing") is False


async def test_put_nonexistent_collection_respects_acl_precedence(
    make_client: ClientFactory,
) -> None:
    """Unauthenticated PUT into an unmapped collection returns 403 <D:need-privileges/>."""
    unauth_client = await make_client(default_user=None, auth=ANON_AUTH)
    denied = await unauth_client.put("/missing/ev.ics", data=b"x")
    assert denied.status == 403
    assert (
        ET.fromstring(await denied.read()).find(f".//{qname(DAV, 'need-privileges')}")
        is not None
    )


@pytest.mark.parametrize(
    "content_type",
    [
        "text/calendar",
        'TEXT/CALENDAR; CHARSET="UTF-8"',
        "text/calendar; charset=us-ascii",
        "text/calendar; charset=ascii; component=vevent",
        'text/calendar; note="a;b"',
    ],
    ids=[
        "bare",
        "uppercase-quoted-utf8",
        "us-ascii",
        "ascii-with-param",
        "quoted-semicolon-param",
    ],
)
async def test_put_accepts_supported_calendar_content_types(
    store: MemoryStore,
    client: ServerTestClient,
    content_type: str,
) -> None:
    """RFC 4791 §5.2.4: PUT accepts valid text/calendar media types with UTF-8/ASCII charset."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:ct-ok\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    resp = await client.put(
        "/work/ok.ics", data=ics, headers={"Content-Type": content_type}
    )
    assert resp.status == 201


@pytest.mark.parametrize(
    ("headers", "skip_auto_headers"),
    [
        ([("Content-Type", "text/plain")], None),
        ([("Content-Type", "application/json")], None),
        ([("Content-Type", "text/calendar; charset=iso-8859-1")], None),
        ([("Content-Type", "text/calendar; charset=bogus")], None),
        ([("Content-Type", "text/calendar; charset=")], None),
        ([("Content-Type", "text/calendar; charset=utf-8; charset=latin-1")], None),
        ([("Content-Type", 'text/calendar; charset="utf-8')], None),
        ([("Content-Type", 'text/calendar; charset=utf-8"')], None),
        ([("Content-Type", "text/calendar; charset=---utf8---")], None),
        ([("Content-Type", "text/calendar; charset=utf 8")], None),
        ([("Content-Type", "text/calendar; charset=cp65001")], None),
        ([("Content-Type", "text/calendar; charset=utf_8")], None),
        ([("Content-Type", "text/calendar; charset*=utf-8''utf-8")], None),
        ([("Content-Type", "text/calendar; charset*0=utf; charset*1=-8")], None),
        ([("Content-Type", "text/calendar; =foo")], None),
        ([("Content-Type", "text/calendar;")], None),
        ([], ["Content-Type"]),
    ],
    ids=[
        "text-plain",
        "application-json",
        "iso-8859-1",
        "unknown-charset",
        "empty-charset",
        "duplicate-charset",
        "unclosed-quote",
        "trailing-quote",
        "punctuated-charset",
        "space-in-charset",
        "cp65001-alias",
        "utf_8-alias",
        "rfc2231-charset",
        "rfc2231-continuation",
        "empty-param-name",
        "trailing-semicolon",
        "missing-header",
    ],
)
async def test_put_rejects_unsupported_content_type_with_403_precondition(
    store: MemoryStore,
    client: ServerTestClient,
    headers: list[tuple[str, str]],
    skip_auto_headers: list[str] | None,
) -> None:
    """RFC 4791 §5.2.4/§5.3.2.1: unsupported Content-Type returns 403 <C:supported-calendar-data/>."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:ct-bad\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    resp = await client.put(
        "/work/bad.ics",
        data=ics,
        headers=headers or None,
        skip_auto_headers=skip_auto_headers,
    )
    assert resp.status == 403
    root = ET.fromstring(await resp.read())
    assert root.tag == qname(DAV, "error")
    assert root.find(qname(CALDAV, CalDavProp.SUPPORTED_CALENDAR_DATA)) is not None


async def test_put_rejects_duplicate_content_type_header(
    store: MemoryStore,
    client: ServerTestClient,
) -> None:
    """Duplicate Content-Type headers are rejected with 400 by the HTTP parser."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:ct-dup\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    resp = await client.put(
        "/work/dup.ics",
        data=ics,
        headers=[("Content-Type", "text/calendar"), ("Content-Type", "text/calendar")],
    )
    assert resp.status == 400


async def test_put_ascii_charset_rejects_non_ascii_body(
    store: MemoryStore,
    client: ServerTestClient,
) -> None:
    """PUT with charset=ascii rejects non-ASCII UTF-8 bytes with valid-calendar-data."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:ascii-bad\r\nSUMMARY:\u00e9\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    ).encode()
    resp = await client.put(
        "/work/cafe.ics",
        data=ics,
        headers={"Content-Type": "text/calendar; charset=ascii"},
    )
    assert resp.status == 403
    root = ET.fromstring(await resp.read())
    assert root.find(qname(CALDAV, "valid-calendar-data")) is not None


@pytest.mark.parametrize(
    "content_type",
    ["text/calendar", "text/calendar; charset=utf-8"],
    ids=["default-charset", "utf8-charset"],
)
async def test_put_invalid_utf8_body_returns_valid_calendar_data(
    store: MemoryStore,
    client: ServerTestClient,
    content_type: str,
) -> None:
    """PUT with invalid UTF-8 bytes returns 403 <C:valid-calendar-data/> rather than 500."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    resp = await client.put(
        "/work/bad-utf8.ics",
        data=b"\xff\xfe",
        headers={"Content-Type": content_type},
    )
    assert resp.status == 403
    root = ET.fromstring(await resp.read())
    assert root.find(qname(CALDAV, "valid-calendar-data")) is not None


async def test_put_unsupported_content_type_reads_zero_bytes_and_preserves_precedence(
    store: MemoryStore,
    make_client: ClientFactory,
) -> None:
    """Unsupported Content-Type reads zero body bytes, beats max-resource-size, and loses to ACL/409/412."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    loop = asyncio.get_running_loop()
    unbounded_stream = StreamReader(BaseProtocol(loop), limit=1024, loop=loop)
    router = CalDavRouter(
        store,
        principal_store=InMemoryPrincipalStore(),
        default_user="user",
        max_resource_size=None,
    )
    req = make_mocked_request(
        "PUT",
        "/work/img.ics",
        headers={"Content-Type": "image/jpeg"},
        payload=unbounded_stream,
    )
    req[REQUEST_TARGET_KEY] = RequestTarget(
        segments=("work", "img.ics"), is_collection=False
    )
    req[USER_REQUEST_KEY] = "user"
    with pytest.raises(DavHttpError) as exc_info:
        await asyncio.wait_for(
            router.webdav_router.resource_handler.handle_put(req), timeout=1.0
        )
    assert exc_info.value.status == 403
    assert exc_info.value.body is not None
    assert (
        ET.fromstring(exc_info.value.body).find(
            qname(CALDAV, CalDavProp.SUPPORTED_CALENDAR_DATA)
        )
        is not None
    )

    client = await make_client(max_resource_size=32)
    oversized_plain = await client.put(
        "/work/big-plain.ics",
        data=b"x" * 128,
        headers={"Content-Type": "text/plain"},
    )
    assert oversized_plain.status == 403
    assert (
        ET.fromstring(await oversized_plain.read()).find(
            qname(CALDAV, CalDavProp.SUPPORTED_CALENDAR_DATA)
        )
        is not None
    )
    assert (
        await client.put(
            "/missing/img.ics",
            data=b"x",
            headers={"Content-Type": "image/jpeg"},
        )
    ).status == 409
    assert (
        await client.put(
            "/work/img.ics",
            data=b"x",
            headers={"Content-Type": "image/jpeg", "If-Match": '"stale"'},
        )
    ).status == 412

    unauth_client = await make_client(default_user=None, auth=ANON_AUTH)
    denied = await unauth_client.put(
        "/work/img.ics",
        data=b"x",
        headers={"Content-Type": "image/jpeg"},
    )
    assert denied.status == 403
    assert (
        ET.fromstring(await denied.read()).find(f".//{qname(DAV, 'need-privileges')}")
        is not None
    )


@pytest.mark.parametrize("method", ["COPY", "MOVE"])
@pytest.mark.parametrize(
    ("ics_data", "expected_condition"),
    [
        (
            "BEGIN:VCALENDAR\r\nVERSION:1.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VEVENT\r\nUID:cm-v1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            CalDavProp.SUPPORTED_CALENDAR_DATA,
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VEVENT\r\nUID:cm-notz\r\n"
            "DTSTART;TZID=America/New_York:20260715T100000\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n",
            "valid-calendar-object-resource",
        ),
    ],
    ids=["version-1-0", "missing-vtimezone"],
)
async def test_copymove_rejects_invalid_seeded_calendar_object(
    store: MemoryStore,
    client: ServerTestClient,
    method: str,
    ics_data: str,
    expected_condition: str,
) -> None:
    """RFC 4791 §5.3.2.1: COPY and MOVE reject non-2.0 and missing-VTIMEZONE resources."""
    await store.create_collection("/src", kind=CollectionKind.CALENDAR)
    await store.create_collection("/dst", kind=CollectionKind.CALENDAR)
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/src/bad.ics"),
            etag="seed-bad",
            ics_data=ics_data,
            uid="seed-bad",
        )
    )
    resp = await client.request(
        method, "/src/bad.ics", headers={"Destination": "/dst/bad.ics"}
    )
    assert resp.status == 403
    root = ET.fromstring(await resp.read())
    assert root.tag == qname(DAV, "error")
    assert root.find(qname(CALDAV, expected_condition)) is not None
    assert await store.get_resource(ResourcePath.parse("/dst/bad.ics")) is None
    assert await store.get_resource(ResourcePath.parse("/src/bad.ics")) is not None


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
        (
            "PUT",
            "/work/tx.ics",
            {"Content-Type": "text/calendar"},
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:tx-put\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            "write_resource",
            204,
            False,
        ),
        ("DELETE", "/work/tx.ics", {}, None, "delete_resource", 204, True),
        (
            "PROPPATCH",
            "/work/tx.ics",
            {"Content-Type": "application/xml"},
            b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><D:displayname>X</D:displayname></D:prop></D:set></D:propertyupdate>',
            "set_properties",
            207,
            False,
        ),
        (
            "COPY",
            "/work/tx.ics",
            {"Destination": "/work-dst/tx-copy.ics"},
            None,
            "copy_resource",
            201,
            True,
        ),
        (
            "MOVE",
            "/work/tx.ics",
            {"Destination": "/work-dst/tx-move.ics"},
            None,
            "move_resource",
            201,
            True,
        ),
    ],
    ids=["put", "delete", "proppatch", "copy", "move"],
)
async def test_resource_mutations_hold_write_transaction(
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
    """Resource mutating handlers wrap both metadata checks and writes in a write transaction."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    await store.create_collection("/work-dst", kind=CollectionKind.CALENDAR)
    seed_ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        b"BEGIN:VEVENT\r\nUID:tx-put\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await client.put(
            "/work/tx.ics",
            data=seed_ics,
            headers={"Content-Type": "text/calendar"},
        )
    ).status == 201

    meta_in_write_tx: list[bool] = []
    write_in_write_tx: list[bool] = []
    orig_get_meta = store.get_resource_meta
    orig_write = getattr(store, write_method)

    async def _wrapped_get_meta(path: ResourcePath | str) -> object:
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
        patch.object(store, "get_resource_meta", side_effect=_wrapped_get_meta),
        patch.object(store, write_method, side_effect=_wrapped_write),
    ):
        resp = await client.request(method, target, headers=headers, data=body)

    assert resp.status == expected_status
    assert meta_in_write_tx
    assert all(meta_in_write_tx) is expect_all_meta
    assert meta_in_write_tx[-1] is True
    assert write_in_write_tx == [True]


async def test_cross_router_delete_if_match_vs_put_is_linearizable(
    tmp_path: Path,
) -> None:
    """Two routers sharing one SQLite file serialize DELETE If-Match against PUT If-Match."""
    db_path = tmp_path / "shared.db"
    store_a = SQLiteStore(db_path)
    store_b = SQLiteStore(db_path)
    app_a = create_app(store_a, default_user="user")
    app_b = create_app(store_b, default_user="user")
    async with (
        TestClient(TestServer(app_a)) as client_a,
        TestClient(TestServer(app_b)) as client_b,
    ):
        assert (await client_a.request("MKCALENDAR", "/work/")).status == 201
        for round_idx in range(5):
            href = f"/work/cas-{round_idx}.ics"
            ics_v1 = (
                f"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
                f"BEGIN:VEVENT\r\nUID:cross-{round_idx}\r\nSUMMARY:v1\r\n"
                f"END:VEVENT\r\nEND:VCALENDAR\r\n"
            ).encode()
            ics_v2 = ics_v1.replace(b"SUMMARY:v1", b"SUMMARY:v2")
            seed = await client_a.put(
                href, data=ics_v1, headers={"Content-Type": "text/calendar"}
            )
            assert seed.status == 201
            etag_v1 = seed.headers["ETag"]

            del_resp, put_resp = await asyncio.gather(
                client_a.delete(href, headers={"If-Match": etag_v1}),
                client_b.put(
                    href,
                    data=ics_v2,
                    headers={"If-Match": etag_v1, "Content-Type": "text/calendar"},
                ),
            )
            statuses = (del_resp.status, put_resp.status)
            expected_by_statuses = {
                (204, 412): (404, b"Resource Not Found"),
                (412, 204): (200, ics_v2),
            }
            assert statuses in expected_by_statuses
            final_get = await client_a.get(href)
            assert (final_get.status, await final_get.read()) == expected_by_statuses[
                statuses
            ]
