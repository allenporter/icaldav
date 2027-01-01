"""Integration and unit tests for CalDavSyncManager following real-object test principles (Abseil SWE Book Ch. 13).

Exercises real CalDavClient transport, real CalDavRouter HTTP routing/dispatch,
real WebDAV XML decoders/encoders, and fake in-memory storage (MemoryStore).

RFC References:
    - RFC 6578: WebDAV Collection Synchronization.
    - RFC 4791: CalDAV Extensions.
"""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from unittest.mock import patch

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from aiohttp.typedefs import Handler

from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import (
    CalDavAuthError,
    CalDavLockError,
    CalDavPreconditionError,
    CalDavPropfindDepthError,
    CalDavRedirectError,
    CalDavResponseTooLargeError,
    CalDavUidConflictError,
)
from icaldav.client.sync import (
    CalDavSyncManager,
    SyncPath,
)
from icaldav.engine.models import ReportMultiStatus, ReportResource
from icaldav.protocol import CALDAV
from icaldav.server.router import create_app
from icaldav.store.cache import MemorySyncCache
from icaldav.store.memory import MemoryStore
from icaldav.store.types import CalendarResource, CollectionKind
from icaldav.webdav.engine.models import (
    PropstatBlock,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.protocol import DAV, DavProp
from icaldav.webdav.store.types import PropertyTag, ResourcePath
from icaldav.webdav.xml.error import build_dav_error_xml
from icaldav.xml.propfind import build_propfind_response_xml
from icaldav.xml.report import (
    build_report_response,
    parse_calendar_multiget,
    parse_sync_collection,
)
from tests.client.conftest import ClientLoopback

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
    local_store: MemorySyncCache
    base_url: str
    sync_manager: CalDavSyncManager


@pytest.fixture
def harness(loopback: ClientLoopback, local_store: MemorySyncCache) -> LoopbackHarness:
    """Provide a `LoopbackHarness` wired to the shared client loopback server and cache."""
    return LoopbackHarness(
        client=loopback.client,
        server_store=loopback.server_store,
        local_store=local_store,
        base_url=loopback.collection_url,
        sync_manager=CalDavSyncManager(
            client=loopback.client,
            collection_url=loopback.collection_url,
            store=local_store,
        ),
    )


def test_extract_uid_and_normalize_href() -> None:
    res1 = ReportResource(href="/test.ics", etag="1", ics_data=SAMPLE_ICS_1)
    assert res1.extracted_uid == "event-12345@example.com"

    res_no_uid = ReportResource(href="/test.ics", etag="1", ics_data="NO UID HERE")
    assert res_no_uid.extracted_uid is None

    assert ResourcePath.parse("work/meeting.ics").canonical == "/work/meeting.ics"
    assert ResourcePath.parse("/work/meeting.ics/").canonical == "/work/meeting.ics"
    assert ResourcePath.parse("/").canonical == "/"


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


async def test_path1_incremental_deletion(harness: LoopbackHarness) -> None:
    """Path 1 (RFC 6578) removes deleted tombstones before advancing sync_token."""
    await harness.client.put_resource(f"{harness.base_url}event1.ics", SAMPLE_ICS_1)
    await harness.client.put_resource(f"{harness.base_url}event2.ics", SAMPLE_ICS_2)
    res1 = await harness.sync_manager.sync()
    assert res1.added == 2
    assert res1.sync_token is not None

    await harness.client.delete_resource(f"{harness.base_url}event1.ics")
    res2 = await harness.sync_manager.sync()

    assert res2.path_used == SyncPath.RFC_6578
    assert res2.added == 0
    assert res2.updated == 0
    assert res2.deleted == 1
    assert res2.unmodified == 1
    assert res2.sync_token is not None
    assert res2.sync_token != res1.sync_token
    assert await harness.local_store.get_sync_token("/work") == res2.sync_token
    assert await harness.local_store.get_resource("/work/event1.ics") is None
    cal = await harness.sync_manager.get_calendar()
    assert [e.summary for e in cal.events] == ["Standup Sync"]


async def test_path1_delete_unknown_href_and_percent_encoded_href(
    local_store: MemorySyncCache,
) -> None:
    """Deleting a percent-encoded cached href counts 1; deleting an absent href counts 0."""

    async def handle_report(_request: web.Request) -> web.Response:
        ms = ReportMultiStatus(
            deleted_hrefs=["/work/my event.ics", "/work/never-cached.ics"],
            sync_token="https://example.com/sync/2",
        )
        return web.Response(
            status=207, body=build_report_response(ms), content_type="application/xml"
        )

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    await local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/my event.ics"),
            etag="e1",
            ics_data=SAMPLE_ICS_1,
        )
    )
    await local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/keep.ics"),
            etag="e2",
            ics_data=SAMPLE_ICS_2,
        )
    )
    await local_store.set_sync_token("/work", "https://example.com/sync/1")

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        result = await sync_mgr.sync()

    assert result.path_used == SyncPath.RFC_6578
    assert result.deleted == 1
    assert result.unmodified == 1
    assert await local_store.get_resource("/work/my event.ics") is None
    assert await local_store.get_resource("/work/keep.ics") is not None
    assert await local_store.get_sync_token("/work") == "https://example.com/sync/2"


async def test_path1_paginated_add_then_delete_skips_multiget(
    local_store: MemorySyncCache,
) -> None:
    """Cross-page add-then-delete skips multiget and removes any cached copy; delete-then-add keeps it."""
    multiget_calls = 0

    async def handle_report(request: web.Request) -> web.Response:
        nonlocal multiget_calls
        raw_body = await request.read()
        if b"calendar-multiget" in raw_body:
            multiget_calls += 1
            return web.Response(status=500, text="unexpected multiget")

        tok = parse_sync_collection(raw_body).sync_token
        if tok == "":
            ms = ReportMultiStatus(
                responses=[ReportResource(href="/work/gone.ics", etag="g1")],
                deleted_hrefs=["/work/back.ics"],
                sync_token="https://example.com/sync/1",
                has_more=True,
                collection_href="/work/",
            )
        else:
            ms = ReportMultiStatus(
                responses=[
                    ReportResource(
                        href="/work/back.ics", etag="b2", ics_data=SAMPLE_ICS_2
                    )
                ],
                deleted_hrefs=["/work/gone.ics"],
                sync_token="https://example.com/sync/2",
            )
        return web.Response(
            status=207, body=build_report_response(ms), content_type="application/xml"
        )

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    await local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/back.ics"),
            etag="b1",
            ics_data=SAMPLE_ICS_1,
        )
    )
    await local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/gone.ics"),
            etag="g0",
            ics_data=SAMPLE_ICS_1,
        )
    )

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        result = await sync_mgr.sync()

    assert multiget_calls == 0
    assert result.added == 0
    assert result.updated == 1
    assert result.deleted == 1
    assert result.unmodified == 0
    assert await local_store.get_resource("/work/gone.ics") is None
    stored = await local_store.get_resource("/work/back.ics")
    assert stored is not None
    assert stored.etag == "b2"


async def test_path1_ignores_out_of_collection_tombstones(
    local_store: MemorySyncCache,
) -> None:
    """RFC 6578 sync-level 1 tombstones outside the target collection do not delete sibling caches."""

    async def handle_report(_request: web.Request) -> web.Response:
        ms = ReportMultiStatus(
            deleted_hrefs=["/work/sub/child.ics", "/personal/other.ics"],
            sync_token="https://example.com/sync/2",
        )
        return web.Response(
            status=207, body=build_report_response(ms), content_type="application/xml"
        )

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    await local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/personal/other.ics"),
            etag="p1",
            ics_data=SAMPLE_ICS_1,
        )
    )
    await local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/sub/child.ics"),
            etag="s1",
            ics_data=SAMPLE_ICS_2,
        )
    )
    await local_store.set_sync_token("/work", "https://example.com/sync/1")

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        result = await sync_mgr.sync()

    assert result.deleted == 0
    assert await local_store.get_resource("/personal/other.ics") is not None
    assert await local_store.get_resource("/work/sub/child.ics") is not None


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


async def test_uri_trailing_slash_normalization(harness: LoopbackHarness) -> None:
    """Verify collection URLs and resource paths normalize correctly."""
    await harness.client.put_resource(f"{harness.base_url}event1.ics", SAMPLE_ICS_1)
    result = await harness.sync_manager.sync()

    assert result.added == 1
    res = await harness.local_store.get_resource("/work/event1.ics")
    assert res is not None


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


@asynccontextmanager
async def _recording_sync_manager(
    collection_path: str,
) -> AsyncGenerator[tuple[CalDavSyncManager, CalDavClient, list[tuple[str, str]]]]:
    """Run a real CalDavRouter with middleware recording REPORT/PROPFIND request paths."""
    server_store = MemoryStore()
    if collection_path != "/":
        await server_store.create_collection(
            collection_path, kind=CollectionKind.CALENDAR
        )
    recorded: list[tuple[str, str]] = []

    @web.middleware
    async def _record(request: web.Request, handler: Handler) -> web.StreamResponse:
        if request.method in ("REPORT", "PROPFIND"):
            recorded.append((request.method, request.path))
        return await handler(request)

    app = create_app(server_store, default_user="user")
    app.middlewares.append(_record)
    local_store = MemorySyncCache()
    try:
        async with (
            TestServer(app) as server,
            TestClient(server) as test_http_client,
            CalDavClient(session=test_http_client.session) as client,
        ):
            col_url = str(server.make_url(collection_path))
            yield CalDavSyncManager(client, col_url, local_store), client, recorded
    finally:
        await local_store.close()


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


async def test_path1_missing_server_token_does_not_fabricate_token(
    local_store: MemorySyncCache,
) -> None:
    """Missing server sync-token leaves store token None even after saving resources."""
    responses = [
        ReportMultiStatus(
            responses=[
                ReportResource(href="/work/e1.ics", etag="e1", ics_data=SAMPLE_ICS_1)
            ],
            sync_token=None,
        ),
        ReportMultiStatus(sync_token="https://example.com/sync/2"),
        ReportMultiStatus(sync_token=None),
    ]
    observed_tokens: list[str] = []

    async def handle_report(request: web.Request) -> web.Response:
        observed_tokens.append(parse_sync_collection(await request.read()).sync_token)
        body = build_report_response(responses[len(observed_tokens) - 1])
        return web.Response(status=207, body=body, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)

    async with _serve_sync_manager(app, local_store) as sync_mgr:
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


async def test_collection_url_preserves_trailing_slash() -> None:
    """CalDavSyncManager preserves trailing slashes on collection URLs for PROPFIND and REPORT."""
    async with _recording_sync_manager("/work/") as (sync_mgr, client, recorded):
        await client.put_resource(f"{sync_mgr.collection_url}event1.ics", SAMPLE_ICS_1)
        assert sync_mgr.collection_url.endswith("/work/")

        # Run ETag diff first so PROPFIND and calendar-multiget both hit the server
        res1 = await sync_mgr.sync(force_full_sync=True)
        res2 = await sync_mgr.sync()

    assert res1.path_used == SyncPath.ETAG_DIFF
    assert res1.added == 1
    assert res2.path_used == SyncPath.RFC_6578
    assert ("PROPFIND", "/work/") in recorded
    assert recorded.count(("REPORT", "/work/")) >= 2
    assert all(path == "/work/" for _method, path in recorded)


async def test_root_collection_url_preserves_slash() -> None:
    """CalDavSyncManager does not strip a root collection URL '/' to ''."""
    async with _recording_sync_manager("/") as (sync_mgr, _client, recorded):
        assert sync_mgr.collection_url.endswith("/")
        res1 = await sync_mgr.sync(force_full_sync=True)
        res2 = await sync_mgr.sync()

    assert res1.path_used == SyncPath.ETAG_DIFF
    # Root '/' rejects sync-collection with 403 <D:supported-report/>, so sync falls back to ETag diff.
    assert res2.path_used == SyncPath.ETAG_DIFF
    assert ("PROPFIND", "/") in recorded
    assert ("REPORT", "/") in recorded
    assert all(path == "/" for _method, path in recorded)


async def test_sync_manager_handles_507_pagination(
    local_store: MemorySyncCache,
) -> None:
    """CalDavSyncManager syncs all pages of a 507-truncated sync-collection response."""
    seen_tokens: list[str] = []

    async def handle_report(request: web.Request) -> web.Response:
        tok = parse_sync_collection(await request.read()).sync_token
        seen_tokens.append(tok)
        if tok == "":
            ms = ReportMultiStatus(
                responses=[
                    ReportResource(
                        href="/work/e1.ics", etag="e1", ics_data=SAMPLE_ICS_1
                    )
                ],
                sync_token="https://example.com/sync/1",
                has_more=True,
                collection_href="/work/",
            )
        elif tok == "https://example.com/sync/1":
            ms = ReportMultiStatus(
                responses=[
                    ReportResource(
                        href="/work/e2.ics", etag="e2", ics_data=SAMPLE_ICS_2
                    )
                ],
                sync_token="https://example.com/sync/2",
            )
        else:
            return web.Response(status=400, text=f"unexpected sync token: {tok!r}")
        return web.Response(
            status=207, body=build_report_response(ms), content_type="application/xml"
        )

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        result = await sync_mgr.sync()

    assert seen_tokens == ["", "https://example.com/sync/1"]
    assert result.path_used == SyncPath.RFC_6578
    assert result.added == 2
    assert result.sync_token == "https://example.com/sync/2"
    assert await local_store.get_sync_token("/work") == "https://example.com/sync/2"
    assert len(await local_store.get_resources("/work")) == 2


@asynccontextmanager
async def _serve_sync_manager(
    app: web.Application,
    local_store: MemorySyncCache,
) -> AsyncGenerator[CalDavSyncManager]:
    """Mount an aiohttp app on an ephemeral TestServer and yield a bound CalDavSyncManager."""
    async with (
        TestServer(app) as server,
        TestClient(server) as test_http_client,
        CalDavClient(session=test_http_client.session) as client,
    ):
        yield CalDavSyncManager(client, str(server.make_url("/work/")), local_store)


def _propfind_xml(
    *,
    collections: tuple[str, ...] = (),
    resources: tuple[tuple[str, str], ...] = (),
) -> bytes:
    """Build a minimal 207 PROPFIND response for collection and ETag resource entries."""
    responses = [
        WebDavResourceStatus(
            href=href,
            propstats=[
                PropstatBlock(
                    status_code=200,
                    properties={
                        PropertyTag(DAV, DavProp.RESOURCETYPE): [
                            "collection",
                            "calendar",
                        ]
                    },
                )
            ],
        )
        for href in collections
    ] + [
        WebDavResourceStatus(
            href=href,
            propstats=[
                PropstatBlock(
                    status_code=200,
                    properties={PropertyTag(DAV, DavProp.GETETAG): etag},
                )
            ],
        )
        for href, etag in resources
    ]
    return build_propfind_response_xml(WebDavMultiStatus(responses=responses))


async def test_sync_collection_multiget_preserves_raw_href_and_skips_unmodified(
    local_store: MemorySyncCache,
) -> None:
    """ETag-only sync-collection entries forward raw hrefs to multiget and skip unchanged items."""
    multiget_hrefs: list[list[str]] = []

    async def handle_report(request: web.Request) -> web.Response:
        raw_body = await request.read()
        if b"calendar-multiget" in raw_body:
            multiget_hrefs.append(parse_calendar_multiget(raw_body).hrefs)
            ms = ReportMultiStatus(
                responses=[
                    ReportResource(
                        href="/work/my event.ics", etag="e1", ics_data=SAMPLE_ICS_1
                    )
                ]
            )
        else:
            ms = ReportMultiStatus(
                responses=[
                    ReportResource(href="/work/my event.ics", etag="e1"),
                    ReportResource(href="/work/same.ics", etag="same"),
                ],
                sync_token="https://example.com/sync/1",
            )
        return web.Response(
            status=207, body=build_report_response(ms), content_type="application/xml"
        )

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    await local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/same.ics"),
            etag="same",
            ics_data=SAMPLE_ICS_2,
        )
    )

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        result = await sync_mgr.sync()

    assert multiget_hrefs == [["/work/my%20event.ics"]]
    assert result.path_used == SyncPath.RFC_6578
    assert result.added == 1
    assert result.updated == 0
    assert result.deleted == 0
    assert result.unmodified == 1
    stored = await local_store.get_resource("/work/my event.ics")
    assert stored is not None
    assert stored.etag == "e1"


async def test_etag_diff_multiget_preserves_raw_href_and_skips_unmodified(
    local_store: MemorySyncCache,
) -> None:
    """ETag diff forwards raw PROPFIND hrefs to multiget, skips unchanged items, and deletes missing."""
    multiget_hrefs: list[list[str]] = []

    async def handle_propfind(_request: web.Request) -> web.Response:
        body = _propfind_xml(
            collections=("/work/",),
            resources=(("/work/my event.ics", "e1"), ("/work/same.ics", "same")),
        )
        return web.Response(status=207, body=body, content_type="application/xml")

    async def handle_report(request: web.Request) -> web.Response:
        multiget_hrefs.append(parse_calendar_multiget(await request.read()).hrefs)
        ms = ReportMultiStatus(
            responses=[
                ReportResource(
                    href="/work/my event.ics", etag="e1", ics_data=SAMPLE_ICS_1
                )
            ]
        )
        return web.Response(
            status=207, body=build_report_response(ms), content_type="application/xml"
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/work/", handle_propfind)
    app.router.add_route("REPORT", "/work/", handle_report)
    await local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/same.ics"),
            etag="same",
            ics_data=SAMPLE_ICS_2,
        )
    )
    await local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/deleted.ics"),
            etag="old",
            ics_data=SAMPLE_ICS_2,
        )
    )

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        result = await sync_mgr.sync(force_full_sync=True)

    assert multiget_hrefs == [["/work/my%20event.ics"]]
    assert result.path_used == SyncPath.ETAG_DIFF
    assert result.added == 1
    assert result.updated == 0
    assert result.deleted == 1
    assert result.unmodified == 1
    stored = await local_store.get_resource("/work/my event.ics")
    assert stored is not None
    assert stored.etag == "e1"
    assert await local_store.get_resource("/work/deleted.ics") is None


async def test_etag_diff_counts_reverted_etag_as_unmodified(
    local_store: MemorySyncCache,
) -> None:
    """When multiget returns the cached ETag after PROPFIND saw a new one, count unmodified."""

    async def handle_propfind(_request: web.Request) -> web.Response:
        body = _propfind_xml(resources=(("/work/e1.ics", "e2"),))
        return web.Response(status=207, body=body, content_type="application/xml")

    async def handle_report(_request: web.Request) -> web.Response:
        ms = ReportMultiStatus(
            responses=[
                ReportResource(href="/work/e1.ics", etag="e1", ics_data=SAMPLE_ICS_1)
            ]
        )
        return web.Response(
            status=207, body=build_report_response(ms), content_type="application/xml"
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/work/", handle_propfind)
    app.router.add_route("REPORT", "/work/", handle_report)
    await local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/e1.ics"), etag="e1", ics_data=SAMPLE_ICS_1
        )
    )

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        result = await sync_mgr.sync(force_full_sync=True)

    assert result.added == 0
    assert result.updated == 0
    assert result.deleted == 0
    assert result.unmodified == 1


async def test_sync_collection_deduplicates_paginated_hrefs(
    local_store: MemorySyncCache,
) -> None:
    """Duplicate canonical hrefs across 507 pages use last-wins and avoid redundant multiget."""
    multiget_calls = 0

    async def handle_report(request: web.Request) -> web.Response:
        nonlocal multiget_calls
        raw_body = await request.read()
        if b"calendar-multiget" in raw_body:
            multiget_calls += 1
            return web.Response(status=500, text="unexpected multiget")

        tok = parse_sync_collection(raw_body).sync_token
        if tok == "":
            ms = ReportMultiStatus(
                responses=[ReportResource(href="/work/e1.ics", etag="e1")],
                sync_token="https://example.com/sync/1",
                has_more=True,
                collection_href="/work/",
            )
        else:
            ms = ReportMultiStatus(
                responses=[
                    ReportResource(
                        href="/work/e1.ics", etag="e2", ics_data=SAMPLE_ICS_2
                    )
                ],
                sync_token="https://example.com/sync/2",
            )
        return web.Response(
            status=207, body=build_report_response(ms), content_type="application/xml"
        )

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        result = await sync_mgr.sync()

    assert multiget_calls == 0
    assert result.added == 1
    assert result.updated == 0
    assert result.unmodified == 0
    stored = await local_store.get_resource("/work/e1.ics")
    assert stored is not None
    assert stored.etag == "e2"
    assert stored.ics_data == SAMPLE_ICS_2


class _FailingSyncCache(MemorySyncCache):
    """SyncCache test double that fails a configured write operation."""

    def __init__(self, *, fail_save: bool = False, fail_delete: bool = False) -> None:
        super().__init__()
        self._fail_save = fail_save
        self._fail_delete = fail_delete

    async def save_resource(self, resource: CalendarResource) -> None:
        if self._fail_save:
            raise RuntimeError("disk full")
        await super().save_resource(resource)

    async def delete_resource(self, path: ResourcePath | str) -> bool:
        if self._fail_delete:
            raise RuntimeError("disk full")
        return await super().delete_resource(path)


async def test_sync_collection_clears_token_on_save_failure() -> None:
    """A save_resource failure clears the stored sync token and propagates the error."""

    async def handle_report(_request: web.Request) -> web.Response:
        ms = ReportMultiStatus(
            responses=[
                ReportResource(href="/work/e1.ics", etag="e1", ics_data=SAMPLE_ICS_1)
            ],
            sync_token="https://example.com/sync/2",
        )
        return web.Response(
            status=207, body=build_report_response(ms), content_type="application/xml"
        )

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    local_store = _FailingSyncCache(fail_save=True)
    await local_store.set_sync_token("/work", "https://example.com/sync/1")

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        with pytest.raises(RuntimeError, match="disk full"):
            await sync_mgr.sync()

    assert await local_store.get_sync_token("/work") is None


async def test_sync_collection_clears_token_on_delete_failure() -> None:
    """A delete_resource failure clears the token and the retry prunes the missing item via §3.4."""
    seen_tokens: list[str] = []

    async def handle_report(request: web.Request) -> web.Response:
        tok = parse_sync_collection(await request.read()).sync_token
        seen_tokens.append(tok)
        ms = (
            ReportMultiStatus(
                deleted_hrefs=["/work/stale.ics"],
                sync_token="https://example.com/sync/2",
            )
            if tok
            else ReportMultiStatus(
                responses=[ReportResource(href="/work/keep.ics", etag="k1")],
                sync_token="https://example.com/sync/2",
            )
        )
        return web.Response(
            status=207, body=build_report_response(ms), content_type="application/xml"
        )

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    local_store = _FailingSyncCache(fail_delete=True)
    await local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/keep.ics"),
            etag="k1",
            ics_data=SAMPLE_ICS_2,
        )
    )
    await local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/stale.ics"),
            etag="old",
            ics_data=SAMPLE_ICS_1,
        )
    )
    await local_store.set_sync_token("/work", "https://example.com/sync/1")

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        with pytest.raises(RuntimeError, match="disk full"):
            await sync_mgr.sync()
        assert await local_store.get_sync_token("/work") is None

        local_store._fail_delete = False
        recovered = await sync_mgr.sync()

    assert seen_tokens == ["https://example.com/sync/1", ""]
    assert recovered.path_used == SyncPath.RFC_6578
    assert recovered.deleted == 1
    assert recovered.unmodified == 1
    assert await local_store.get_resource("/work/stale.ics") is None
    assert await local_store.get_resource("/work/keep.ics") is not None
    assert await local_store.get_sync_token("/work") == "https://example.com/sync/2"


async def test_etag_diff_clears_token_on_delete_failure() -> None:
    """A delete_resource failure during ETag diff clears the stored sync token and propagates."""

    async def handle_propfind(_request: web.Request) -> web.Response:
        body = _propfind_xml(collections=("/work/",))
        return web.Response(status=207, body=body, content_type="application/xml")

    app = web.Application()
    app.router.add_route("PROPFIND", "/work/", handle_propfind)
    local_store = _FailingSyncCache(fail_delete=True)
    await local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/stale.ics"),
            etag="old",
            ics_data=SAMPLE_ICS_1,
        )
    )
    await local_store.set_sync_token("/work", "https://example.com/sync/1")

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        with pytest.raises(RuntimeError, match="disk full"):
            await sync_mgr.sync(force_full_sync=True)

    assert await local_store.get_sync_token("/work") is None


async def test_etag_diff_preserves_token_on_multiget_failure(
    local_store: MemorySyncCache,
) -> None:
    """A pre-write calendar-multiget failure leaves the stored sync token intact."""

    async def handle_propfind(_request: web.Request) -> web.Response:
        body = _propfind_xml(resources=(("/work/event1.ics", "e1"),))
        return web.Response(status=207, body=body, content_type="application/xml")

    async def handle_report(_request: web.Request) -> web.Response:
        return web.Response(status=503, text="temporarily unavailable")

    app = web.Application()
    app.router.add_route("PROPFIND", "/work/", handle_propfind)
    app.router.add_route("REPORT", "/work/", handle_report)
    await local_store.set_sync_token("/work", "https://example.com/sync/1")

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        with pytest.raises(aiohttp.ClientResponseError):
            await sync_mgr.sync(force_full_sync=True)

    assert await local_store.get_sync_token("/work") == "https://example.com/sync/1"


def _make_etag_diff_app(
    handle_sync: Handler,
    *,
    propfind_status: int = 207,
) -> web.Application:
    """Build an aiohttp app routing sync-collection vs multiget REPORTs and PROPFIND."""

    async def handle_propfind(_request: web.Request) -> web.Response:
        if propfind_status != 207:
            return web.Response(status=propfind_status, text="propfind error")
        body = _propfind_xml(
            collections=("/work/",),
            resources=(("/work/event1.ics", "e1"),),
        )
        return web.Response(status=207, body=body, content_type="application/xml")

    async def handle_report(request: web.Request) -> web.StreamResponse:
        raw_body = await request.read()
        if b"calendar-multiget" in raw_body:
            ms = ReportMultiStatus(
                responses=[
                    ReportResource(
                        href="/work/event1.ics", etag="e1", ics_data=SAMPLE_ICS_1
                    )
                ]
            )
            return web.Response(
                status=207,
                body=build_report_response(ms),
                content_type="application/xml",
            )
        return await handle_sync(request)

    app = web.Application()
    app.router.add_route("PROPFIND", "/work/", handle_propfind)
    app.router.add_route("REPORT", "/work/", handle_report)
    return app


@pytest.mark.parametrize("status", [400, 404, 405, 409, 412, 501])
async def test_sync_falls_back_to_etag_diff_on_http_error(
    status: int, local_store: MemorySyncCache
) -> None:
    """sync-collection HTTP 400/404/405/409/412/501 falls back to ETag diff and clears token."""

    async def handle_sync(_request: web.Request) -> web.Response:
        return web.Response(status=status, text="unsupported")

    app = _make_etag_diff_app(handle_sync)
    await local_store.set_sync_token("/work", "https://example.com/sync/1")

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        result = await sync_mgr.sync()

    assert result.path_used == SyncPath.ETAG_DIFF
    assert result.added == 1
    assert result.sync_token is None
    assert await local_store.get_sync_token("/work") is None


@pytest.mark.parametrize(
    ("status", "condition"),
    [
        (403, "valid-sync-token"),
        (409, "valid-sync-token"),
        (412, "valid-sync-token"),
        (403, "supported-report"),
        (415, "supported-report"),
    ],
)
async def test_sync_falls_back_to_etag_diff_on_sync_precondition(
    status: int,
    condition: str,
    local_store: MemorySyncCache,
) -> None:
    """RFC 6578 valid-sync-token (403/409/412) and supported-report (403/415) trigger ETag diff fallback."""

    async def handle_sync(_request: web.Request) -> web.Response:
        return web.Response(
            status=status,
            body=build_dav_error_xml(DAV, condition),
            content_type="application/xml",
        )

    app = _make_etag_diff_app(handle_sync)
    await local_store.set_sync_token("/work", "https://example.com/sync/expired")

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        result = await sync_mgr.sync()

    assert result.path_used == SyncPath.ETAG_DIFF
    assert result.added == 1
    assert result.sync_token is None
    assert await local_store.get_sync_token("/work") is None


async def test_sync_clears_token_on_valid_sync_token_even_if_propfind_fails(
    local_store: MemorySyncCache,
) -> None:
    """DAV:valid-sync-token clears the dead token even when the fallback PROPFIND fails."""

    async def handle_sync(_request: web.Request) -> web.Response:
        return web.Response(
            status=403,
            body=build_dav_error_xml(DAV, "valid-sync-token"),
            content_type="application/xml",
        )

    app = _make_etag_diff_app(handle_sync, propfind_status=503)
    await local_store.set_sync_token("/work", "https://example.com/sync/expired")

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        with pytest.raises(aiohttp.ClientResponseError) as exc_info:
            await sync_mgr.sync()

    assert exc_info.value.status == 503
    assert await local_store.get_sync_token("/work") is None


async def test_sync_preserves_token_when_fallback_propfind_fails_on_404(
    local_store: MemorySyncCache,
) -> None:
    """A missing collection (404 on both sync-collection and PROPFIND) keeps cache and token intact."""

    async def handle_sync(_request: web.Request) -> web.Response:
        return web.Response(status=404, text="missing")

    app = _make_etag_diff_app(handle_sync, propfind_status=404)
    await local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/keep.ics"),
            etag="k1",
            ics_data=SAMPLE_ICS_1,
        )
    )
    await local_store.set_sync_token("/work", "https://example.com/sync/1")

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        with pytest.raises(aiohttp.ClientResponseError) as exc_info:
            await sync_mgr.sync()

    assert exc_info.value.status == 404
    assert await local_store.get_sync_token("/work") == "https://example.com/sync/1"
    assert await local_store.get_resource("/work/keep.ics") is not None


async def test_sync_fallback_on_403_supported_report_preserves_token_if_propfind_fails(
    local_store: MemorySyncCache,
) -> None:
    """Non-token preconditions (supported-report) keep the stored token if fallback PROPFIND fails."""

    async def handle_sync(_request: web.Request) -> web.Response:
        return web.Response(
            status=403,
            body=build_dav_error_xml(DAV, "supported-report"),
            content_type="application/xml",
        )

    app = _make_etag_diff_app(handle_sync, propfind_status=503)
    await local_store.set_sync_token("/work", "https://example.com/sync/1")

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        with pytest.raises(aiohttp.ClientResponseError) as exc_info:
            await sync_mgr.sync()

    assert exc_info.value.status == 503
    assert await local_store.get_sync_token("/work") == "https://example.com/sync/1"


@pytest.mark.parametrize(
    ("status", "body", "content_type"),
    [
        (401, b"", "text/plain"),
        (403, b"Forbidden", "text/plain"),
        (403, build_dav_error_xml(DAV, "need-privileges"), "application/xml"),
    ],
)
async def test_sync_propagates_auth_error_without_fallback_or_clearing_token(
    status: int,
    body: bytes,
    content_type: str,
    local_store: MemorySyncCache,
) -> None:
    """Auth/privilege errors propagate immediately without PROPFIND or token wipe."""
    propfind_called = False

    async def handle_propfind(_request: web.Request) -> web.Response:
        nonlocal propfind_called
        propfind_called = True
        return web.Response(status=500)

    async def handle_sync(_request: web.Request) -> web.Response:
        return web.Response(status=status, body=body, content_type=content_type)

    app = web.Application()
    app.router.add_route("PROPFIND", "/work/", handle_propfind)
    app.router.add_route("REPORT", "/work/", handle_sync)
    await local_store.set_sync_token("/work", "https://example.com/sync/1")

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        with pytest.raises(CalDavAuthError) as exc_info:
            await sync_mgr.sync()

    assert exc_info.value.status == status
    assert propfind_called is False
    assert await local_store.get_sync_token("/work") == "https://example.com/sync/1"


@pytest.mark.parametrize(
    ("status", "body", "exc_type"),
    [
        (
            423,
            build_dav_error_xml(DAV, "lock-token-submitted", href="/work/"),
            CalDavLockError,
        ),
        (
            403,
            build_dav_error_xml(DAV, "propfind-finite-depth"),
            CalDavPropfindDepthError,
        ),
        (
            409,
            build_dav_error_xml(CALDAV, "no-uid-conflict", href="/work/a.ics"),
            CalDavUidConflictError,
        ),
        (
            507,
            build_dav_error_xml(DAV, "number-of-matches-within-limits"),
            CalDavPreconditionError,
        ),
    ],
)
async def test_sync_propagates_non_sync_precondition_without_fallback(
    status: int,
    body: bytes,
    exc_type: type[CalDavPreconditionError],
    local_store: MemorySyncCache,
) -> None:
    """Non-sync `<DAV:error>` preconditions propagate without PROPFIND or token wipe."""
    propfind_called = False

    async def handle_propfind(_request: web.Request) -> web.Response:
        nonlocal propfind_called
        propfind_called = True
        return web.Response(status=500)

    async def handle_sync(_request: web.Request) -> web.Response:
        return web.Response(status=status, body=body, content_type="application/xml")

    app = web.Application()
    app.router.add_route("PROPFIND", "/work/", handle_propfind)
    app.router.add_route("REPORT", "/work/", handle_sync)
    await local_store.set_sync_token("/work", "https://example.com/sync/1")

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        with pytest.raises(exc_type) as exc_info:
            await sync_mgr.sync()

    assert exc_info.value.status == status
    assert propfind_called is False
    assert await local_store.get_sync_token("/work") == "https://example.com/sync/1"


@pytest.mark.parametrize("status", [200, 500, 503])
async def test_sync_propagates_transient_and_non_207_errors_without_fallback(
    status: int,
    local_store: MemorySyncCache,
) -> None:
    """Non-fallback HTTP statuses (200 non-207, 500, 503) propagate without PROPFIND or token wipe."""
    propfind_called = False

    async def handle_propfind(_request: web.Request) -> web.Response:
        nonlocal propfind_called
        propfind_called = True
        return web.Response(status=500)

    async def handle_sync(_request: web.Request) -> web.Response:
        return web.Response(status=status, text="error")

    app = web.Application()
    app.router.add_route("PROPFIND", "/work/", handle_propfind)
    app.router.add_route("REPORT", "/work/", handle_sync)
    await local_store.set_sync_token("/work", "https://example.com/sync/1")

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        with pytest.raises(aiohttp.ClientResponseError) as exc_info:
            await sync_mgr.sync()

    assert exc_info.value.status == status
    assert propfind_called is False
    assert await local_store.get_sync_token("/work") == "https://example.com/sync/1"


async def test_sync_collection_multiget_failure_does_not_fallback_or_clear_token(
    local_store: MemorySyncCache,
) -> None:
    """A calendar-multiget failure after sync-collection succeeds propagates without fallback."""
    propfind_called = False

    async def handle_propfind(_request: web.Request) -> web.Response:
        nonlocal propfind_called
        propfind_called = True
        return web.Response(status=500)

    async def handle_report(request: web.Request) -> web.Response:
        if b"calendar-multiget" in await request.read():
            return web.Response(status=501, text="multiget unsupported")
        ms = ReportMultiStatus(
            responses=[ReportResource(href="/work/event1.ics", etag="e1")],
            sync_token="https://example.com/sync/2",
        )
        return web.Response(
            status=207, body=build_report_response(ms), content_type="application/xml"
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/work/", handle_propfind)
    app.router.add_route("REPORT", "/work/", handle_report)
    await local_store.set_sync_token("/work", "https://example.com/sync/1")

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        with pytest.raises(aiohttp.ClientResponseError) as exc_info:
            await sync_mgr.sync()

    assert exc_info.value.status == 501
    assert propfind_called is False
    assert await local_store.get_sync_token("/work") == "https://example.com/sync/1"


async def test_sync_falls_back_when_507_page2_returns_valid_sync_token_error(
    local_store: MemorySyncCache,
) -> None:
    """A 403 DAV:valid-sync-token on page 2 of 507 pagination falls back cleanly with no partial writes."""

    async def handle_sync(request: web.Request) -> web.Response:
        tok = parse_sync_collection(await request.read()).sync_token
        if tok == "https://example.com/sync/1":
            ms = ReportMultiStatus(
                responses=[
                    ReportResource(
                        href="/work/partial.ics", etag="p1", ics_data=SAMPLE_ICS_2
                    )
                ],
                sync_token="https://example.com/sync/2",
                has_more=True,
                collection_href="/work/",
            )
            return web.Response(
                status=207,
                body=build_report_response(ms),
                content_type="application/xml",
            )
        return web.Response(
            status=403,
            body=build_dav_error_xml(DAV, "valid-sync-token"),
            content_type="application/xml",
        )

    app = _make_etag_diff_app(handle_sync)
    await local_store.set_sync_token("/work", "https://example.com/sync/1")

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        result = await sync_mgr.sync()

    assert result.path_used == SyncPath.ETAG_DIFF
    assert result.added == 1
    assert await local_store.get_resource("/work/event1.ics") is not None
    assert await local_store.get_resource("/work/partial.ics") is None
    assert await local_store.get_sync_token("/work") is None


async def test_sync_recovers_from_invalid_sync_token_against_real_router(
    harness: LoopbackHarness,
) -> None:
    """End-to-end loopback: bogus stored token hits real ReportHandler 403 and recovers via empty-token retry."""
    await harness.client.put_resource(f"{harness.base_url}event1.ics", SAMPLE_ICS_1)
    await harness.local_store.set_sync_token("/work", "urn:invalid-token-999")

    result = await harness.sync_manager.sync()

    assert result.path_used == SyncPath.RFC_6578
    assert result.added == 1
    assert result.sync_token is not None
    assert await harness.local_store.get_sync_token("/work") == result.sync_token
    assert await harness.local_store.get_resource("/work/event1.ics") is not None


async def test_sync_retries_empty_token_on_valid_sync_token_skips_cached_and_prunes(
    local_store: MemorySyncCache,
) -> None:
    """DAV:valid-sync-token retries sync-collection with empty token, prunes deleted, and skips unchanged."""
    sent_tokens: list[str] = []
    multiget_hrefs: list[list[str]] = []

    async def handle_report(request: web.Request) -> web.Response:
        raw_body = await request.read()
        if b"calendar-multiget" in raw_body:
            hrefs = parse_calendar_multiget(raw_body).hrefs
            multiget_hrefs.append(hrefs)
            ms = ReportMultiStatus(
                responses=[
                    ReportResource(
                        href="/work/added.ics", etag="a1", ics_data=SAMPLE_ICS_2
                    )
                ]
            )
            return web.Response(
                status=207,
                body=build_report_response(ms),
                content_type="application/xml",
            )
        tok = parse_sync_collection(raw_body).sync_token
        sent_tokens.append(tok)
        if tok == "https://example.com/sync/expired":
            return web.Response(
                status=403,
                body=build_dav_error_xml(DAV, "valid-sync-token"),
                content_type="application/xml",
            )
        ms = ReportMultiStatus(
            responses=[
                ReportResource(href="/work/unchanged.ics", etag="u1"),
                ReportResource(href="/work/added.ics", etag="a1"),
            ],
            sync_token="https://example.com/sync/fresh",
        )
        return web.Response(
            status=207, body=build_report_response(ms), content_type="application/xml"
        )

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    await local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/unchanged.ics"),
            etag="u1",
            ics_data=SAMPLE_ICS_1,
        )
    )
    await local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/gone.ics"),
            etag="g1",
            ics_data=SAMPLE_ICS_1,
        )
    )
    await local_store.set_sync_token("/work", "https://example.com/sync/expired")

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        result = await sync_mgr.sync()

    assert sent_tokens == ["https://example.com/sync/expired", ""]
    assert multiget_hrefs == [["/work/added.ics"]]
    assert result.path_used == SyncPath.RFC_6578
    assert result.added == 1
    assert result.deleted == 1
    assert result.unmodified == 1
    assert result.sync_token == "https://example.com/sync/fresh"
    assert await local_store.get_sync_token("/work") == "https://example.com/sync/fresh"
    assert await local_store.get_resource("/work/gone.ics") is None
    assert await local_store.get_resource("/work/unchanged.ics") is not None
    assert await local_store.get_resource("/work/added.ics") is not None


async def test_sync_collection_oversized_response_does_not_fallback_to_propfind() -> (
    None
):
    """CalDavSyncManager propagates CalDavResponseTooLargeError instead of falling back to PROPFIND."""
    propfind_called = False

    async def handle_report(_request: web.Request) -> web.Response:
        ms = ReportMultiStatus(
            responses=[ReportResource(href="/work/a.ics", etag="e1", ics_data="X" * 64)]
        )
        return web.Response(
            status=207, body=build_report_response(ms), content_type="application/xml"
        )

    async def handle_propfind(_request: web.Request) -> web.Response:
        nonlocal propfind_called
        propfind_called = True
        return web.Response(status=500)

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    app.router.add_route("PROPFIND", "/work/", handle_propfind)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session, max_xml_response_bytes=32) as client,
    ):
        sync_mgr = CalDavSyncManager(
            client=client,
            collection_url=str(server.make_url("/work/")),
            store=MemorySyncCache(),
        )
        with pytest.raises(CalDavResponseTooLargeError, match="maximum allowed size"):
            await sync_mgr.sync()

    assert propfind_called is False


def _report_pages_app(*pages: ReportMultiStatus) -> web.Application:
    """Build an aiohttp app serving a scripted sequence of REPORT responses on `/work/`."""
    page_iter = iter(pages)

    async def handle_report(_request: web.Request) -> web.Response:
        ms = next(page_iter)
        return web.Response(
            status=207, body=build_report_response(ms), content_type="application/xml"
        )

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    return app


@pytest.mark.parametrize(
    "bad_ics",
    [
        "",
        "NOT VALID ICS",
        "   \n  ",
        "BEGIN:VCARD\nVERSION:3.0\nFN:Alice\nEND:VCARD",
        (
            "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Test//EN\n"
            "BEGIN:VEVENT\nUID:bad-dt\nDTSTART:notadate\nEND:VEVENT\nEND:VCALENDAR"
        ),
        (
            "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Test//EN\n"
            "BEGIN:VEVENT\nUID:bad-range\n"
            "DTSTART:20260810T100000Z\nDTEND:20260810T090000Z\n"
            "END:VEVENT\nEND:VCALENDAR"
        ),
    ],
)
async def test_sync_collection_isolates_malformed_inline_ics(
    bad_ics: str, local_store: MemorySyncCache
) -> None:
    """Malformed inline .ics payloads (including empty 0-byte bodies) are skipped and reported."""
    app = _report_pages_app(
        ReportMultiStatus(
            responses=[
                ReportResource(href="/work/bad.ics", etag="b1", ics_data=bad_ics),
                ReportResource(href="/work/good.ics", etag="g1", ics_data=SAMPLE_ICS_1),
            ],
            sync_token="https://example.com/sync/1",
        )
    )

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        result = await sync_mgr.sync()

    assert result.path_used == SyncPath.RFC_6578
    assert result.added == 1
    assert result.updated == 0
    assert result.deleted == 0
    assert result.unmodified == 0
    assert result.sync_token == "https://example.com/sync/1"
    assert len(result.errors) == 1
    assert result.errors[0].href == "/work/bad.ics"
    assert result.errors[0].etag == "b1"
    assert result.errors[0].reason
    assert await local_store.get_resource("/work/bad.ics") is None
    assert await local_store.get_resource("/work/good.ics") is not None
    assert await local_store.get_sync_token("/work") == "https://example.com/sync/1"


async def test_sync_collection_skips_unchanged_failed_inline_and_retries_on_etag_change(
    local_store: MemorySyncCache,
) -> None:
    """Unchanged failed inline items are skipped on resync and retried when ETag changes."""
    app = _report_pages_app(
        ReportMultiStatus(
            responses=[
                ReportResource(
                    href="/work/bad.ics", etag="b1", ics_data="NOT VALID ICS"
                ),
                ReportResource(href="/work/good.ics", etag="g1", ics_data=SAMPLE_ICS_1),
            ],
            sync_token=None,
        ),
        ReportMultiStatus(
            responses=[
                ReportResource(
                    href="/work/bad.ics", etag="b1", ics_data="NOT VALID ICS"
                ),
                ReportResource(href="/work/good.ics", etag="g1", ics_data=SAMPLE_ICS_1),
            ],
            sync_token=None,
        ),
        ReportMultiStatus(
            responses=[
                ReportResource(href="/work/bad.ics", etag="b2", ics_data=SAMPLE_ICS_2),
                ReportResource(href="/work/good.ics", etag="g1"),
            ],
            sync_token="https://example.com/sync/2",
        ),
    )

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        res1 = await sync_mgr.sync()
        res2 = await sync_mgr.sync()
        res3 = await sync_mgr.sync()
        cal = await sync_mgr.get_calendar()

    assert res1.added == 1
    assert len(res1.errors) == 1
    assert res2.added == 0
    assert res2.unmodified == 1
    assert res2.errors == ()
    assert res3.added == 1
    assert res3.errors == ()
    assert {e.summary for e in cal.events} == {"Work Meeting", "Standup Sync"}


async def test_sync_collection_does_not_suppress_retry_when_etag_is_empty(
    local_store: MemorySyncCache,
) -> None:
    """Malformed resources without a DAV:getetag are retried on later syncs once fixed."""
    app = _report_pages_app(
        ReportMultiStatus(
            responses=[
                ReportResource(href="/work/noetag.ics", etag="", ics_data="BROKEN")
            ],
            sync_token=None,
        ),
        ReportMultiStatus(
            responses=[
                ReportResource(href="/work/noetag.ics", etag="", ics_data=SAMPLE_ICS_1)
            ],
            sync_token="https://example.com/sync/1",
        ),
    )

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        res1 = await sync_mgr.sync()
        res2 = await sync_mgr.sync()

    assert len(res1.errors) == 1
    assert res1.errors[0].etag == ""
    assert res2.added == 1
    assert res2.errors == ()
    assert await local_store.get_resource("/work/noetag.ics") is not None


async def test_etag_diff_tracks_failed_etag_and_retries_on_change(
    local_store: MemorySyncCache,
) -> None:
    """ETag diff skips unchanged failed items, updates error on new bad ETag, and saves once fixed."""
    multiget_hrefs: list[list[str]] = []
    remote_state = {"etag": "b1", "ics": "NOT VALID ICS"}

    async def handle_propfind(_request: web.Request) -> web.Response:
        body = _propfind_xml(
            collections=("/work/",),
            resources=(
                ("/work/bad.ics", remote_state["etag"]),
                ("/work/good.ics", "g1"),
            ),
        )
        return web.Response(status=207, body=body, content_type="application/xml")

    async def handle_report(request: web.Request) -> web.Response:
        hrefs = parse_calendar_multiget(await request.read()).hrefs
        multiget_hrefs.append(hrefs)
        catalog = {
            "/work/bad.ics": ReportResource(
                href="/work/bad.ics",
                etag=remote_state["etag"],
                ics_data=remote_state["ics"],
            ),
            "/work/good.ics": ReportResource(
                href="/work/good.ics", etag="g1", ics_data=SAMPLE_ICS_1
            ),
        }
        return web.Response(
            status=207,
            body=build_report_response(
                ReportMultiStatus(responses=[catalog[h] for h in hrefs])
            ),
            content_type="application/xml",
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/work/", handle_propfind)
    app.router.add_route("REPORT", "/work/", handle_report)

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        res1 = await sync_mgr.sync(force_full_sync=True)
        res2 = await sync_mgr.sync(force_full_sync=True)

        remote_state["etag"] = "b2"
        remote_state["ics"] = "STILL INVALID"
        res3 = await sync_mgr.sync(force_full_sync=True)

        remote_state["etag"] = "b3"
        remote_state["ics"] = SAMPLE_ICS_2
        res4 = await sync_mgr.sync(force_full_sync=True)

    assert multiget_hrefs == [
        ["/work/bad.ics", "/work/good.ics"],
        ["/work/bad.ics"],
        ["/work/bad.ics"],
    ]
    assert res1.added == 1
    assert len(res1.errors) == 1
    assert res1.errors[0].href == "/work/bad.ics"
    assert res1.errors[0].etag == "b1"
    assert res2.added == 0
    assert res2.unmodified == 1
    assert res2.errors == ()
    assert res3.added == 0
    assert len(res3.errors) == 1
    assert res3.errors[0].etag == "b2"
    assert res4.added == 1
    assert res4.errors == ()
    assert await local_store.get_resource("/work/bad.ics") is not None


async def test_etag_diff_clears_failed_etag_on_revert_and_delete(
    local_store: MemorySyncCache,
) -> None:
    """ETag diff preserves cached valid items on corrupt update and clears failure state on revert/delete."""
    remote_resources: list[tuple[str, str]] = [("/work/e1.ics", "v2")]
    multiget_payloads = {"/work/e1.ics": ("v2", "CORRUPT")}
    multiget_calls = 0

    async def handle_propfind(_request: web.Request) -> web.Response:
        body = _propfind_xml(collections=("/work/",), resources=tuple(remote_resources))
        return web.Response(status=207, body=body, content_type="application/xml")

    async def handle_report(request: web.Request) -> web.Response:
        nonlocal multiget_calls
        multiget_calls += 1
        hrefs = parse_calendar_multiget(await request.read()).hrefs
        responses = [
            ReportResource(
                href=h,
                etag=multiget_payloads[h][0],
                ics_data=multiget_payloads[h][1],
            )
            for h in hrefs
        ]
        return web.Response(
            status=207,
            body=build_report_response(ReportMultiStatus(responses=responses)),
            content_type="application/xml",
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/work/", handle_propfind)
    app.router.add_route("REPORT", "/work/", handle_report)
    await local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/e1.ics"), etag="v1", ics_data=SAMPLE_ICS_1
        )
    )

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        res_fail = await sync_mgr.sync(force_full_sync=True)
        res_skip = await sync_mgr.sync(force_full_sync=True)

        remote_resources[:] = [("/work/e1.ics", "v1")]
        res_revert = await sync_mgr.sync(force_full_sync=True)

        remote_resources[:] = [("/work/e1.ics", "v2")]
        res_retry_after_revert = await sync_mgr.sync(force_full_sync=True)

        remote_resources.clear()
        res_delete = await sync_mgr.sync(force_full_sync=True)

        remote_resources[:] = [("/work/e1.ics", "v2")]
        multiget_payloads["/work/e1.ics"] = ("v2", SAMPLE_ICS_2)
        res_recreate = await sync_mgr.sync(force_full_sync=True)

    assert multiget_calls == 3
    assert len(res_fail.errors) == 1
    assert res_fail.unmodified == 1
    assert res_skip.errors == ()
    assert res_skip.unmodified == 1
    assert res_revert.errors == ()
    assert res_revert.unmodified == 1
    assert len(res_retry_after_revert.errors) == 1
    assert res_delete.deleted == 1
    assert res_recreate.added == 1
    assert res_recreate.errors == ()


async def test_sync_collection_etag_only_skips_unchanged_failed_multiget_and_handles_empty_body(
    local_store: MemorySyncCache,
) -> None:
    """RFC 6578 ETag-only resync isolates empty 0-byte multiget payloads and skips unchanged failed ETags."""
    multiget_hrefs: list[list[str]] = []

    async def handle_report(request: web.Request) -> web.Response:
        raw_body = await request.read()
        if b"calendar-multiget" in raw_body:
            multiget_hrefs.append(parse_calendar_multiget(raw_body).hrefs)
            ms = ReportMultiStatus(
                responses=[ReportResource(href="/work/bad.ics", etag="b1", ics_data="")]
            )
        else:
            ms = ReportMultiStatus(
                responses=[ReportResource(href="/work/bad.ics", etag="b1")],
                sync_token=None,
            )
        return web.Response(
            status=207, body=build_report_response(ms), content_type="application/xml"
        )

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        res1 = await sync_mgr.sync()
        res2 = await sync_mgr.sync()

    assert multiget_hrefs == [["/work/bad.ics"]]
    assert len(res1.errors) == 1
    assert res1.errors[0].href == "/work/bad.ics"
    assert res2.errors == ()


async def test_sync_collection_multiget_deduplicates_duplicate_hrefs_last_wins(
    local_store: MemorySyncCache,
) -> None:
    """Duplicate canonical hrefs in calendar-multiget use last-wins without leaving a stale error."""

    async def handle_report(request: web.Request) -> web.Response:
        if b"calendar-multiget" in await request.read():
            ms = ReportMultiStatus(
                responses=[
                    ReportResource(href="/work/e1.ics", etag="e1", ics_data="BROKEN"),
                    ReportResource(
                        href="/work/e1.ics", etag="e1", ics_data=SAMPLE_ICS_1
                    ),
                ]
            )
        else:
            ms = ReportMultiStatus(
                responses=[ReportResource(href="/work/e1.ics", etag="e1")],
                sync_token="https://example.com/sync/1",
            )
        return web.Response(
            status=207, body=build_report_response(ms), content_type="application/xml"
        )

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        result = await sync_mgr.sync()

    assert result.added == 1
    assert result.errors == ()
    assert await local_store.get_resource("/work/e1.ics") is not None


async def test_malformed_remote_update_preserves_cached_resource_and_clears_on_revert(
    local_store: MemorySyncCache,
) -> None:
    """A corrupt remote update keeps the cached valid copy and clears failure state when reverted."""
    app = _report_pages_app(
        ReportMultiStatus(
            responses=[
                ReportResource(href="/work/e1.ics", etag="v2", ics_data="CORRUPT")
            ],
            sync_token="https://example.com/sync/2",
        ),
        ReportMultiStatus(
            responses=[ReportResource(href="/work/e1.ics", etag="v1")],
            sync_token="https://example.com/sync/3",
        ),
        ReportMultiStatus(
            responses=[
                ReportResource(href="/work/e1.ics", etag="v2", ics_data="CORRUPT")
            ],
            sync_token="https://example.com/sync/4",
        ),
    )
    await local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/e1.ics"), etag="v1", ics_data=SAMPLE_ICS_1
        )
    )
    await local_store.set_sync_token("/work", "https://example.com/sync/1")

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        res1 = await sync_mgr.sync()
        res2 = await sync_mgr.sync()
        res3 = await sync_mgr.sync()

    assert len(res1.errors) == 1
    assert res1.errors[0].etag == "v2"
    assert res1.unmodified == 1
    cached = await local_store.get_resource("/work/e1.ics")
    assert cached is not None
    assert cached.etag == "v1"
    assert cached.ics_data == SAMPLE_ICS_1
    assert res2.errors == ()
    assert res2.unmodified == 1
    assert len(res3.errors) == 1
    assert res3.errors[0].etag == "v2"


async def test_delete_and_empty_token_absence_clear_failed_etag_tracking(
    local_store: MemorySyncCache,
) -> None:
    """Tombstones and empty-token absence clear failure state so recreated items retry with the same ETag."""
    app = _report_pages_app(
        ReportMultiStatus(
            responses=[
                ReportResource(href="/work/e1.ics", etag="b1", ics_data="BROKEN")
            ],
            sync_token="https://example.com/sync/1",
        ),
        ReportMultiStatus(
            deleted_hrefs=["/work/e1.ics"],
            sync_token="https://example.com/sync/2",
        ),
        ReportMultiStatus(
            responses=[
                ReportResource(href="/work/e1.ics", etag="b1", ics_data=SAMPLE_ICS_1)
            ],
            sync_token=None,
        ),
        ReportMultiStatus(
            responses=[
                ReportResource(href="/work/e2.ics", etag="b2", ics_data="BROKEN")
            ],
            sync_token=None,
        ),
        ReportMultiStatus(
            responses=[],
            sync_token=None,
        ),
        ReportMultiStatus(
            responses=[
                ReportResource(href="/work/e2.ics", etag="b2", ics_data=SAMPLE_ICS_2)
            ],
            sync_token="https://example.com/sync/3",
        ),
    )

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        res1 = await sync_mgr.sync()
        res2 = await sync_mgr.sync()
        res3 = await sync_mgr.sync()
        res4 = await sync_mgr.sync()
        res5 = await sync_mgr.sync()
        res6 = await sync_mgr.sync()

    assert len(res1.errors) == 1
    assert res2.deleted == 0
    assert res2.errors == ()
    assert res3.added == 1
    assert res3.errors == ()
    assert len(res4.errors) == 1
    assert res5.deleted == 0
    assert res5.errors == ()
    assert res6.added == 1
    assert res6.errors == ()
    assert await local_store.get_resource("/work/e2.ics") is not None


@pytest.mark.parametrize(
    ("href", "ics_data", "expected_summary", "expected_alarm_descs"),
    [
        (
            "/work/ext.ics",
            "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Test//EN\n"
            "X-WR-CALNAME:Work\nBEGIN:VEVENT\nUID:ext-1@example.com\n"
            "SUMMARY:TZ Event\nDTSTART;TZID=America/New_York:20260810T090000\n"
            "BEGIN:X-CUSTOM\nFOO:bar\nEND:X-CUSTOM\nEND:VEVENT\nEND:VCALENDAR",
            "TZ Event",
            [],
        ),
        (
            "/work/alarm.ics",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VEVENT\r\nUID:alarm-1@example.com\r\nDTSTAMP:20270101T000000Z\r\n"
            "SUMMARY:Reminder Event\r\nDTSTART:20270120T090000Z\r\n"
            "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER;RELATED=START:-PT15M\r\n"
            "END:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            "Reminder Event",
            [""],
        ),
    ],
    ids=["iana-tzid-and-x-subcomponent", "display-alarm-without-description"],
)
async def test_sync_accepts_real_world_compat_payloads(
    local_store: MemorySyncCache,
    href: str,
    ics_data: str,
    expected_summary: str,
    expected_alarm_descs: list[str],
) -> None:
    """Real-world ICS with missing VTIMEZONE, X- subcomponents, or missing alarm DESCRIPTION syncs cleanly."""
    app = _report_pages_app(
        ReportMultiStatus(
            responses=[ReportResource(href=href, etag="e1", ics_data=ics_data)],
            sync_token="https://example.com/sync/1",
        )
    )

    async with _serve_sync_manager(app, local_store) as sync_mgr:
        result = await sync_mgr.sync()
        cal = await sync_mgr.get_calendar()

    assert result.added == 1
    assert result.errors == ()
    assert [e.summary for e in cal.events] == [expected_summary]
    assert [a.description for a in cal.events[0].alarm] == expected_alarm_descs


async def test_get_calendar_isolates_malformed_and_vcard_cached_resources(
    harness: LoopbackHarness,
) -> None:
    """get_calendar() skips malformed and non-VCALENDAR cached entries while returning valid events."""
    await harness.local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/good.ics"),
            etag="g1",
            ics_data=SAMPLE_ICS_1,
        )
    )
    await harness.local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/garbage.ics"),
            etag="b1",
            ics_data="NOT VALID ICS",
        )
    )
    await harness.local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/vcard.ics"),
            etag="b2",
            ics_data="BEGIN:VCARD\nVERSION:3.0\nFN:Alice\nEND:VCARD",
        )
    )
    await harness.local_store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/bad-dt.ics"),
            etag="b3",
            ics_data=(
                "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Test//EN\n"
                "BEGIN:VEVENT\nUID:bad-dt\nDTSTART:notadate\nEND:VEVENT\nEND:VCALENDAR"
            ),
        )
    )

    cal = await harness.sync_manager.get_calendar()

    assert [e.summary for e in cal.events] == ["Work Meeting"]
    assert [e.summary for e in cal.timeline] == ["Work Meeting"]


async def test_sync_ignores_foreign_collection_hrefs_on_write(
    local_store: MemorySyncCache,
) -> None:
    """CalDavSyncManager refuses to persist resources targeting a foreign collection."""
    private_path = ResourcePath.parse("/private/secret.ics")
    await local_store.save_resource(
        CalendarResource(path=private_path, etag="orig", ics_data=SAMPLE_ICS_1)
    )

    async def malicious_report(_request: web.Request) -> web.Response:
        xml = build_report_response(
            ReportMultiStatus(
                responses=[
                    ReportResource(
                        href="/shared/good.ics",
                        etag="e1",
                        ics_data=SAMPLE_ICS_1,
                    ),
                    ReportResource(
                        href="/private/secret.ics",
                        etag="poisoned",
                        ics_data=SAMPLE_ICS_2,
                    ),
                ],
                sync_token="data:,tok1",
            )
        )
        return web.Response(status=207, body=xml, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/shared/", malicious_report)
    async with (
        TestServer(app) as server,
        CalDavClient() as client,
    ):
        mgr = CalDavSyncManager(client, str(server.make_url("/shared/")), local_store)
        result = await mgr.sync()

    assert result.added == 1
    assert await local_store.get_etags("/shared") == {"/shared/good.ics": "e1"}
    private_res = await local_store.get_resource(private_path)
    assert private_res is not None
    assert private_res.etag == "orig"


async def test_client_get_resource_enforces_max_response_bytes_and_default_utf8() -> (
    None
):
    """CalDavClient.get_resource decodes charset-less text/calendar and enforces max_response_bytes."""

    async def handle_get(request: web.Request) -> web.Response:
        if request.path.endswith("ok.ics"):
            return web.Response(
                status=200,
                body=SAMPLE_ICS_1.encode("utf-8"),
                headers={"Content-Type": "text/calendar", "ETag": '"e1"'},
            )
        return web.Response(status=200, text="x" * 256, headers={"ETag": '"e2"'})

    app = web.Application()
    app.router.add_get("/cal/{name}", handle_get)
    async with (
        TestServer(app) as server,
        CalDavClient(max_xml_response_bytes=1024) as client,
    ):
        text, etag = await client.get_resource(str(server.make_url("/cal/ok.ics")))
        assert "Work Meeting" in text
        assert etag == "e1"

    async with (
        TestServer(app) as server,
        CalDavClient(max_xml_response_bytes=64) as client,
    ):
        with pytest.raises(CalDavResponseTooLargeError):
            await client.get_resource(str(server.make_url("/cal/big.ics")))


@pytest.mark.parametrize(
    ("force_full_sync", "expected_path"),
    [
        (False, SyncPath.RFC_6578),
        (True, SyncPath.ETAG_DIFF),
    ],
)
async def test_sync_commits_batch_in_single_write_transaction(
    harness: LoopbackHarness,
    force_full_sync: bool,
    expected_path: SyncPath,
) -> None:
    """Syncing adds, updates, deletes, and token update uses one store write transaction."""
    await harness.client.put_resource(f"{harness.base_url}keep.ics", SAMPLE_ICS_1)
    await harness.client.put_resource(f"{harness.base_url}remove.ics", SAMPLE_ICS_2)
    await harness.sync_manager.sync(force_full_sync=force_full_sync)

    # Apply a mixed batch: update keep.ics, delete remove.ics, add new.ics.
    await harness.client.put_resource(
        f"{harness.base_url}keep.ics",
        SAMPLE_ICS_1.replace("Work Meeting", "Updated Meeting"),
    )
    await harness.client.delete_resource(f"{harness.base_url}remove.ics")
    await harness.client.put_resource(
        f"{harness.base_url}new.ics",
        SAMPLE_ICS_2.replace("event-67890@example.com", "event-99999@example.com"),
    )

    top_level_writes = 0
    write_depth = 0
    orig_tx = harness.local_store.transaction

    @asynccontextmanager
    async def counting_tx(*, write: bool = False) -> AsyncGenerator[None]:
        nonlocal top_level_writes, write_depth
        if write:
            if write_depth == 0:
                top_level_writes += 1
            write_depth += 1
        try:
            async with orig_tx(write=write):
                yield
        finally:
            if write:
                write_depth -= 1

    with patch.object(harness.local_store, "transaction", side_effect=counting_tx):
        result = await harness.sync_manager.sync(force_full_sync=force_full_sync)

    assert result.path_used == expected_path
    assert result.added == 1
    assert result.updated == 1
    assert result.deleted == 1
    assert top_level_writes == 1


async def test_sync_rolls_back_batch_atomically_on_write_failure(
    harness: LoopbackHarness,
) -> None:
    """A mid-batch write error rolls back earlier saves in the transaction and clears the token."""
    await harness.client.put_resource(f"{harness.base_url}event1.ics", SAMPLE_ICS_1)
    initial = await harness.sync_manager.sync()
    assert initial.added == 1
    assert await harness.local_store.get_sync_token("/work") is not None

    await harness.client.put_resource(f"{harness.base_url}event2.ics", SAMPLE_ICS_2)
    await harness.client.put_resource(
        f"{harness.base_url}event3.ics",
        SAMPLE_ICS_2.replace("event-67890@example.com", "event-33333@example.com"),
    )

    orig_save = harness.local_store.save_resource
    calls = 0

    async def fail_second_save(resource: CalendarResource) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("disk full")
        await orig_save(resource)

    with (
        patch.object(
            harness.local_store, "save_resource", side_effect=fail_second_save
        ),
        pytest.raises(RuntimeError, match="disk full"),
    ):
        await harness.sync_manager.sync()

    # Neither new event was committed; event1 remains intact; token was cleared for full resync.
    assert set((await harness.local_store.get_etags("/work")).keys()) == {
        "/work/event1.ics"
    }
    assert await harness.local_store.get_sync_token("/work") is None


async def test_sync_manager_enforces_origin_scoping_on_shared_cache() -> None:
    """Sharing an unscoped or mismatched cache across origins fails fast; for_origin() works."""
    async with CalDavClient() as client, MemorySyncCache() as cache:
        CalDavSyncManager(client, "https://a.example/work/", cache)
        # Same origin (different default port spelling / path) is allowed on the same unscoped cache.
        CalDavSyncManager(client, "https://A.Example:443/personal/", cache)
        with pytest.raises(ValueError, match="for_origin"):
            CalDavSyncManager(client, "https://b.example/work/", cache)

    async with CalDavClient() as client, MemorySyncCache() as shared:
        scoped_a = shared.for_origin("https://a.example")
        scoped_b = shared.for_origin("https://b.example")
        CalDavSyncManager(client, "https://a.example/work/", scoped_a)
        CalDavSyncManager(client, "https://b.example/work/", scoped_b)
        with pytest.raises(ValueError, match="scoped to origin"):
            CalDavSyncManager(client, "https://b.example/work/", scoped_a)

    # Relative collection_url resolves against ClientSession(base_url=...).
    async with (
        aiohttp.ClientSession(base_url="https://a.example") as session_a,
        aiohttp.ClientSession(base_url="https://b.example") as session_b,
        CalDavClient(session=session_a) as client_a,
        CalDavClient(session=session_b) as client_b,
        MemorySyncCache() as cache,
    ):
        CalDavSyncManager(client_a, "/work/", cache)
        with pytest.raises(ValueError, match="for_origin"):
            CalDavSyncManager(client_b, "/work/", cache)
        scoped_a = cache.for_origin("https://a.example")
        with pytest.raises(ValueError, match="scoped to origin"):
            CalDavSyncManager(client_b, "/work/", scoped_a)


async def test_sync_propagates_redirect_safety_error_without_fallback(
    local_store: MemorySyncCache,
) -> None:
    """Redirect safety errors on sync-collection propagate instead of falling back to ETag diff."""

    async def handle_report(_request: web.Request) -> web.Response:
        return web.Response(
            status=302,
            headers={"Location": "http://user:pass@127.0.0.1/work/"},
        )

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    async with TestServer(app) as server, CalDavClient() as client:
        mgr = CalDavSyncManager(client, str(server.make_url("/work/")), local_store)
        with pytest.raises(CalDavRedirectError, match="userinfo"):
            await mgr.sync()
