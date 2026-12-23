"""Integration and unit tests for CalDavSyncManager following real-object test principles (Abseil SWE Book Ch. 13).

Exercises real CalDavClient transport, real CalDavRouter HTTP routing/dispatch,
real WebDAV XML decoders/encoders, and fake in-memory storage (MemoryStore).

RFC References:
    - RFC 6578: WebDAV Collection Synchronization.
    - RFC 4791: CalDAV Extensions.
"""

import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator, Sequence
from dataclasses import dataclass

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from aiohttp.typedefs import Handler

from icaldav.client.client import CalDavClient
from icaldav.client.sync import (
    CalDavSyncManager,
    SyncPath,
)
from icaldav.engine.models import ReportResource
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.types import ResourcePath
from icaldav.xml.namespaces import DAV

SAMPLE_ICS_1 = """BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Test//EN
BEGIN:VEVENT
UID:event-12345@example.com
SUMMARY:Work Meeting
DTSTART:20260810T090000Z
DTEND:20260810T100000Z
END:VEVENT
END:VCALENDAR"""

SAMPLE_ICS_2 = """BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Test//EN
BEGIN:VEVENT
UID:event-67890@example.com
SUMMARY:Standup Sync
DTSTART:20260811T100000Z
DTEND:20260811T103000Z
END:VEVENT
END:VCALENDAR"""

SAMPLE_RECURRENCE_ICS = """BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Test//EN
BEGIN:VEVENT
UID:recurring-1@example.com
SUMMARY:Weekly Meeting
DTSTART:20260801T120000Z
RRULE:FREQ=WEEKLY
END:VEVENT
BEGIN:VEVENT
UID:recurring-1@example.com
RECURRENCE-ID:20260808T120000Z
SUMMARY:Weekly Meeting (Rescheduled)
DTSTART:20260808T140000Z
END:VEVENT
END:VCALENDAR"""


@dataclass
class LoopbackHarness:
    client: CalDavClient
    server_store: MemoryStore
    local_store: MemoryStore
    base_url: str
    sync_manager: CalDavSyncManager


@pytest.fixture
async def harness() -> AsyncGenerator[LoopbackHarness]:
    """Pytest fixture setting up real server, client, and memory stores for in-process loopback testing."""
    server_store = MemoryStore()
    await server_store.create_collection("/work")

    app = create_app(server_store, default_user="user")
    server = TestServer(app)

    async with (
        TestClient(server) as test_http_client,
        CalDavClient(session=test_http_client.session) as client,
    ):
        base_url = str(server.make_url("/work/"))
        local_store = MemoryStore()
        sync_manager = CalDavSyncManager(
            client=client,
            collection_url=base_url,
            store=local_store,
        )

        yield LoopbackHarness(
            client=client,
            server_store=server_store,
            local_store=local_store,
            base_url=base_url,
            sync_manager=sync_manager,
        )


def test_extract_uid_and_normalize_href() -> None:
    res1 = ReportResource(href="/test.ics", etag="1", ics_data=SAMPLE_ICS_1)
    assert res1.extracted_uid == "event-12345@example.com"

    res_no_uid = ReportResource(href="/test.ics", etag="1", ics_data="NO UID HERE")
    assert res_no_uid.extracted_uid is None

    assert ResourcePath.parse("work/meeting.ics").canonical == "/work/meeting.ics"
    assert ResourcePath.parse("/work/meeting.ics/").canonical == "/work/meeting.ics"
    assert ResourcePath.parse("/").canonical == "/"


@pytest.mark.asyncio
async def test_path1_initial_sync(harness: LoopbackHarness) -> None:
    """Real Path 1 (RFC 6578 sync-collection) initial synchronization."""
    await harness.client.put_resource(f"{harness.base_url}event1.ics", SAMPLE_ICS_1)
    await harness.client.put_resource(f"{harness.base_url}event2.ics", SAMPLE_ICS_2)

    result = await harness.sync_manager.sync()

    assert result.path_used == SyncPath.RFC_6578
    assert result.added == 2
    assert result.updated == 0
    assert result.deleted == 0

    resources = await harness.local_store.get_resources("/work")
    assert len(resources) == 2


@pytest.mark.asyncio
async def test_path1_incremental_sync(harness: LoopbackHarness) -> None:
    """Real Path 1 incremental synchronization with updated resources."""
    await harness.client.put_resource(f"{harness.base_url}event1.ics", SAMPLE_ICS_1)
    res1 = await harness.sync_manager.sync()
    assert res1.added == 1

    updated_ics = SAMPLE_ICS_1.replace("Work Meeting", "Updated Work Meeting")
    await harness.client.put_resource(f"{harness.base_url}event1.ics", updated_ics)

    res2 = await harness.sync_manager.sync()
    assert res2.path_used == SyncPath.RFC_6578
    assert res2.updated == 1

    local_res = await harness.local_store.get_resource("/work/event1.ics")
    assert local_res is not None
    assert "Updated Work Meeting" in local_res.ics_data


@pytest.mark.asyncio
async def test_path2_etag_diff_fallback(harness: LoopbackHarness) -> None:
    """Real Path 2 (ETag diffing via PROPFIND Depth 1 + calendar-multiget) synchronization."""
    await harness.client.put_resource(f"{harness.base_url}event1.ics", SAMPLE_ICS_1)
    await harness.client.put_resource(f"{harness.base_url}event2.ics", SAMPLE_ICS_2)

    # Force Path 2 execution
    result = await harness.sync_manager.sync(force_full_sync=True)

    assert result.path_used == SyncPath.ETAG_DIFF
    assert result.added == 2
    assert result.updated == 0
    assert result.deleted == 0

    cal = await harness.sync_manager.get_calendar()
    assert len(cal.events) == 2


@pytest.mark.asyncio
async def test_path2_etag_diff_deletion(harness: LoopbackHarness) -> None:
    """Real Path 2 ETag diff detection of remote deletions."""
    await harness.client.put_resource(f"{harness.base_url}event1.ics", SAMPLE_ICS_1)
    await harness.client.put_resource(f"{harness.base_url}event2.ics", SAMPLE_ICS_2)

    await harness.sync_manager.sync(force_full_sync=True)
    assert len(await harness.local_store.get_resources("/work")) == 2

    # Delete event1 on server
    await harness.client.delete_resource(f"{harness.base_url}event1.ics")

    result = await harness.sync_manager.sync(force_full_sync=True)
    assert result.path_used == SyncPath.ETAG_DIFF
    assert result.deleted == 1
    assert len(await harness.local_store.get_resources("/work")) == 1


@pytest.mark.asyncio
async def test_raw_ics_immutability(harness: LoopbackHarness) -> None:
    """Verify raw .ics payloads are saved verbatim through client-server loopback."""
    raw_ics = (
        "BEGIN:VCALENDAR\n"
        "VERSION:2.0\n"
        "PRODID:-//Test//EN\n"
        "BEGIN:VEVENT\n"
        "UID:crlf-event-123\n"
        "SUMMARY:CRLF Event\n"
        "END:VEVENT\n"
        "END:VCALENDAR"
    )
    await harness.client.put_resource(f"{harness.base_url}raw.ics", raw_ics)
    await harness.sync_manager.sync()

    local_res = await harness.local_store.get_resource("/work/raw.ics")
    assert local_res is not None
    assert local_res.ics_data == raw_ics


@pytest.mark.asyncio
async def test_sync_convergence(harness: LoopbackHarness) -> None:
    """Verify consecutive sync calls with no remote changes yield 0 updates/additions."""
    await harness.client.put_resource(f"{harness.base_url}event1.ics", SAMPLE_ICS_1)

    res1 = await harness.sync_manager.sync()
    assert res1.added == 1

    res2 = await harness.sync_manager.sync()
    assert res2.added == 0
    assert res2.updated == 0
    assert res2.deleted == 0
    assert res2.unmodified == 1


@pytest.mark.asyncio
async def test_empty_collection_sync(harness: LoopbackHarness) -> None:
    """Synchronize an empty calendar collection cleanly on both paths."""
    res1 = await harness.sync_manager.sync()
    assert res1.added == 0
    assert res1.updated == 0
    assert res1.deleted == 0

    res2 = await harness.sync_manager.sync(force_full_sync=True)
    assert res2.added == 0
    assert res2.updated == 0
    assert res2.deleted == 0


@pytest.mark.asyncio
async def test_uri_trailing_slash_normalization(harness: LoopbackHarness) -> None:
    """Verify collection URLs and resource paths normalize correctly."""
    await harness.client.put_resource(f"{harness.base_url}event1.ics", SAMPLE_ICS_1)
    result = await harness.sync_manager.sync()

    assert result.added == 1
    res = await harness.local_store.get_resource("/work/event1.ics")
    assert res is not None


@pytest.mark.asyncio
async def test_recurrence_exceptions_and_multi_vevent_parse(
    harness: LoopbackHarness,
) -> None:
    """Verify multi-VEVENT files (recurrence rules and RECURRENCE-ID exceptions) aggregate properly."""
    await harness.client.put_resource(
        f"{harness.base_url}recurring.ics", SAMPLE_RECURRENCE_ICS
    )

    await harness.sync_manager.sync()
    cal = await harness.sync_manager.get_calendar()

    assert len(cal.events) == 2
    summaries = [e.summary for e in cal.events]
    assert "Weekly Meeting" in summaries
    assert "Weekly Meeting (Rescheduled)" in summaries


def _sync_report_xml(
    *,
    items: Sequence[tuple[str, str, str]] = (),
    sync_token: str | None = None,
    truncated_href: str | None = None,
) -> bytes:
    parts = [
        '<?xml version="1.0" encoding="utf-8"?>'
        '<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
    ]
    for href, etag, ics_data in items:
        parts.append(
            f"<d:response><d:href>{href}</d:href>"
            f"<d:propstat><d:prop><d:getetag>{etag}</d:getetag>"
            f"<c:calendar-data>{ics_data}</c:calendar-data></d:prop>"
            f"<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
        )
    if truncated_href is not None:
        parts.append(
            f"<d:response><d:href>{truncated_href}</d:href>"
            "<d:status>HTTP/1.1 507 Insufficient Storage</d:status></d:response>"
        )
    if sync_token is not None:
        parts.append(f"<d:sync-token>{sync_token}</d:sync-token>")
    parts.append("</d:multistatus>")
    return "".join(parts).encode("utf-8")


@pytest.mark.asyncio
async def test_path2_etag_diff_does_not_persist_fabricated_token(
    harness: LoopbackHarness,
) -> None:
    """ETag diff fallback never persists fabricated tokens (fresh empty, fresh non-empty, or after RFC 6578)."""
    empty_res = await harness.sync_manager.sync(force_full_sync=True)
    assert empty_res.path_used == SyncPath.ETAG_DIFF
    assert empty_res.sync_token is None
    assert await harness.local_store.get_sync_token("/work") is None

    await harness.client.put_resource(f"{harness.base_url}event1.ics", SAMPLE_ICS_1)
    full_res = await harness.sync_manager.sync(force_full_sync=True)
    assert full_res.path_used == SyncPath.ETAG_DIFF
    assert full_res.sync_token is None
    assert await harness.local_store.get_sync_token("/work") is None

    rfc_res = await harness.sync_manager.sync()
    assert rfc_res.path_used == SyncPath.RFC_6578
    assert rfc_res.sync_token is not None
    assert await harness.local_store.get_sync_token("/work") == rfc_res.sync_token

    cleared_res = await harness.sync_manager.sync(force_full_sync=True)
    assert cleared_res.path_used == SyncPath.ETAG_DIFF
    assert cleared_res.sync_token is None
    assert await harness.local_store.get_sync_token("/work") is None


@pytest.mark.asyncio
async def test_path1_missing_server_token_does_not_fabricate_token() -> None:
    """Missing server sync-token leaves store token None even after saving resources."""
    observed_tokens: list[str] = []

    async def handle_report(request: web.Request) -> web.Response:
        body = await request.read()
        root = ET.fromstring(body)
        observed_tokens.append((root.findtext(f"{{{DAV}}}sync-token") or "").strip())
        if len(observed_tokens) == 1:
            return web.Response(
                status=207,
                body=_sync_report_xml(
                    items=[("/work/e1.ics", '"e1"', SAMPLE_ICS_1)],
                    sync_token=None,
                ),
                content_type="application/xml",
            )
        if len(observed_tokens) == 2:
            return web.Response(
                status=207,
                body=_sync_report_xml(sync_token="https://example.com/sync/2"),
                content_type="application/xml",
            )
        return web.Response(
            status=207,
            body=_sync_report_xml(sync_token=None),
            content_type="application/xml",
        )

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    local_store = MemoryStore()

    async with (
        TestServer(app) as server,
        TestClient(server) as test_http_client,
        CalDavClient(session=test_http_client.session) as client,
    ):
        sync_mgr = CalDavSyncManager(
            client, str(server.make_url("/work/")), local_store
        )

        res1 = await sync_mgr.sync()
        assert res1.sync_token is None
        assert res1.added == 1
        assert await local_store.get_sync_token("/work") is None

        res2 = await sync_mgr.sync()
        assert res2.sync_token == "https://example.com/sync/2"
        assert await local_store.get_sync_token("/work") == "https://example.com/sync/2"

        res3 = await sync_mgr.sync()
        assert res3.sync_token is None
        assert await local_store.get_sync_token("/work") is None

    assert observed_tokens == ["", "", "https://example.com/sync/2"]


@pytest.mark.asyncio
@pytest.mark.parametrize("collection_path", ["/work/", "/"])
async def test_collection_url_preserves_trailing_slash(collection_path: str) -> None:
    """CalDavSyncManager preserves trailing slashes on collection URLs during sync requests."""
    server_store = MemoryStore()
    await server_store.create_collection(collection_path)
    recorded_requests: list[tuple[str, str]] = []

    @web.middleware
    async def _record_requests(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        if request.method in ("REPORT", "PROPFIND"):
            recorded_requests.append((request.method, request.path))
        return await handler(request)

    app = create_app(server_store, default_user="user")
    app.middlewares.append(_record_requests)
    local_store = MemoryStore()

    async with (
        TestServer(app) as server,
        TestClient(server) as test_http_client,
        CalDavClient(session=test_http_client.session) as client,
    ):
        col_url = str(server.make_url(collection_path))
        if collection_path != "/":
            await client.put_resource(f"{col_url}event1.ics", SAMPLE_ICS_1)
        sync_mgr = CalDavSyncManager(client, col_url, local_store)
        assert sync_mgr.collection_url == col_url

        # Run ETag diff first so PROPFIND and calendar-multiget both hit the server
        res1 = await sync_mgr.sync(force_full_sync=True)
        assert res1.path_used == SyncPath.ETAG_DIFF
        res2 = await sync_mgr.sync()
        assert res2.path_used == SyncPath.RFC_6578
        if collection_path != "/":
            assert res1.added == 1
            assert ("REPORT", collection_path) in recorded_requests
            assert recorded_requests.count(("REPORT", collection_path)) >= 2

    assert ("PROPFIND", collection_path) in recorded_requests
    assert ("REPORT", collection_path) in recorded_requests
    assert all(path == collection_path for _method, path in recorded_requests)


@pytest.mark.asyncio
async def test_sync_manager_handles_507_pagination() -> None:
    """CalDavSyncManager syncs all pages of a 507-truncated sync-collection response."""
    seen_tokens: list[str] = []

    async def handle_report(request: web.Request) -> web.Response:
        root = ET.fromstring(await request.read())
        tok = (root.findtext(f"{{{DAV}}}sync-token") or "").strip()
        seen_tokens.append(tok)
        if tok == "":
            body = _sync_report_xml(
                items=[("/work/e1.ics", '"e1"', SAMPLE_ICS_1)],
                sync_token="https://example.com/sync/1",
                truncated_href="/work/",
            )
        elif tok == "https://example.com/sync/1":
            body = _sync_report_xml(
                items=[("/work/e2.ics", '"e2"', SAMPLE_ICS_2)],
                sync_token="https://example.com/sync/2",
            )
        else:
            return web.Response(status=400, text=f"unexpected sync token: {tok!r}")
        return web.Response(status=207, body=body, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    local_store = MemoryStore()

    async with (
        TestServer(app) as server,
        TestClient(server) as test_http_client,
        CalDavClient(session=test_http_client.session) as client,
    ):
        sync_mgr = CalDavSyncManager(
            client, str(server.make_url("/work/")), local_store
        )
        result = await sync_mgr.sync()

    assert seen_tokens == ["", "https://example.com/sync/1"]
    assert result.path_used == SyncPath.RFC_6578
    assert result.added == 2
    assert result.sync_token == "https://example.com/sync/2"
    assert await local_store.get_sync_token("/work") == "https://example.com/sync/2"
    assert len(await local_store.get_resources("/work")) == 2


class _FailingSaveStore(MemoryStore):
    """MemoryStore subclass that raises on the second save_resource call."""

    def __init__(self) -> None:
        super().__init__()
        self._saves = 0

    async def save_resource(self, resource) -> None:
        self._saves += 1
        if self._saves == 2:
            raise RuntimeError("simulated disk failure")
        await super().save_resource(resource)


@pytest.mark.asyncio
async def test_partial_save_failure_does_not_leak_local_sync_token() -> None:
    """Mid-sync save failure clears locally synthesized SQLite token on both sync paths."""
    server_store = MemoryStore()
    await server_store.create_collection("/work")
    app = create_app(server_store, default_user="user")

    async with (
        TestServer(app) as server,
        TestClient(server) as test_http_client,
        CalDavClient(session=test_http_client.session) as client,
    ):
        col_url = str(server.make_url("/work/"))
        await client.put_resource(f"{col_url}e1.ics", SAMPLE_ICS_1)
        await client.put_resource(f"{col_url}e2.ics", SAMPLE_ICS_2)

        rfc_store = _FailingSaveStore()
        with pytest.raises(RuntimeError, match="simulated disk failure"):
            await CalDavSyncManager(client, col_url, rfc_store).sync()
        assert await rfc_store.get_sync_token("/work") is None

        etag_store = _FailingSaveStore()
        with pytest.raises(RuntimeError, match="simulated disk failure"):
            await CalDavSyncManager(client, col_url, etag_store).sync(
                force_full_sync=True
            )
        assert await etag_store.get_sync_token("/work") is None
