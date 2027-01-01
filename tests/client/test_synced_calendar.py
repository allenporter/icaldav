"""Loopback and unit tests for local-first write-through `SyncedCalDavCalendar`."""

import asyncio
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, tzinfo
from pathlib import Path
from unittest.mock import patch
from zoneinfo import ZoneInfo

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from ical.event import Event
from ical.journal import Journal
from ical.todo import Todo, TodoStatus
from ical.types import Range, Recur
from multidict import CIMultiDict, CIMultiDictProxy
from yarl import URL

from icaldav.client.calendar import CalDavCalendar, CalendarItem
from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import (
    CalDavError,
    CalDavNotFoundError,
    CalDavPreconditionError,
    CalDavUidConflictError,
)
from icaldav.client.sync import CalDavSyncManager, SyncPath
from icaldav.client.synced_calendar import SyncedCalDavCalendar
from icaldav.store.cache import MemorySyncCache, SQLiteSyncCache
from icaldav.store.memory import MemoryStore
from icaldav.store.types import CalendarResource
from icaldav.webdav.client.transport import RetryPolicy
from icaldav.webdav.protocol import unquote_etag
from icaldav.webdav.store.types import CollectionPath, ResourcePath
from tests.client.conftest import ClientLoopback


@dataclass
class SyncedHarness:
    client: CalDavClient
    cal: SyncedCalDavCalendar
    sync_mgr: CalDavSyncManager
    local_store: MemorySyncCache
    server_store: MemoryStore
    collection_url: str


@pytest.fixture
def harness(loopback: ClientLoopback, local_store: MemorySyncCache) -> SyncedHarness:
    return SyncedHarness(
        client=loopback.client,
        cal=SyncedCalDavCalendar(loopback.client, loopback.collection_url, local_store),
        sync_mgr=CalDavSyncManager(
            loopback.client, loopback.collection_url, local_store
        ),
        local_store=local_store,
        server_store=loopback.server_store,
        collection_url=loopback.collection_url,
    )


@asynccontextmanager
async def _custom_calendar_server(
    handler: Callable[[web.Request], Awaitable[web.Response]],
    *,
    retry_policy: RetryPolicy | None = None,
) -> AsyncGenerator[tuple[SyncedCalDavCalendar, MemorySyncCache, str]]:
    app = web.Application()
    app.router.add_route("*", "/work/{name}", handler)
    local_store = MemorySyncCache()
    try:
        async with (
            TestServer(app) as server,
            TestClient(server) as test_client,
            CalDavClient(
                session=test_client.session, retry_policy=retry_policy
            ) as client,
        ):
            url = str(server.make_url("/work/"))
            yield SyncedCalDavCalendar(client, url, local_store), local_store, url
    finally:
        await local_store.close()


def _make_event(uid: str, summary: str, hour: int = 10) -> Event:
    start = datetime(2026, 6, 1, hour, 0, tzinfo=UTC)
    return Event(uid=uid, summary=summary, start=start, end=start + timedelta(hours=1))


def _make_recurring_event(uid: str, summary: str, count: int = 5) -> Event:
    start = datetime(2026, 6, 1, 9, 0, tzinfo=UTC)
    return Event(
        uid=uid,
        summary=summary,
        start=start,
        end=start + timedelta(minutes=30),
        rrule=Recur.from_rrule(f"FREQ=WEEKLY;COUNT={count}"),
    )


def _make_raw_ics(uid: str, summary: str, *, rrule: str | None = None) -> str:
    extra = f"RRULE:{rrule}\r\n" if rrule is not None else ""
    return (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        f"BEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20260601T080000Z\r\n"
        f"DTSTART:20260601T090000Z\r\nDTEND:20260601T100000Z\r\n{extra}"
        f"SUMMARY:{summary}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )


async def test_event_crud_keeps_cache_consistent_without_resync(
    harness: SyncedHarness,
) -> None:
    """Event create, edit, and delete update SyncCache ETags and local calendar immediately."""
    initial = await harness.sync_mgr.sync()
    assert initial.path_used == SyncPath.RFC_6578
    assert initial.sync_token is not None

    created = await harness.cal.add_event(_make_event("ev-1", "Standup"))
    assert isinstance(created, CalendarItem)
    assert created.href.startswith(harness.collection_url)
    assert created.etag != ""

    res_path = ResourcePath.parse(created.href)
    server_res = await harness.server_store.get_resource(res_path)
    cached_res = await harness.local_store.get_resource(res_path)
    assert server_res is not None
    assert cached_res is not None
    assert cached_res.etag == created.etag == unquote_etag(server_res.etag)
    assert cached_res.uid == "ev-1"
    assert [ev.summary for ev in (await harness.sync_mgr.get_calendar()).events] == [
        "Standup"
    ]
    assert (
        await harness.local_store.get_sync_token(harness.cal.collection_path)
        == initial.sync_token
    )

    with patch.object(
        harness.client, "get_resource", wraps=harness.client.get_resource
    ) as get_spy:
        updated = await harness.cal.edit_event("ev-1", Event(summary="Daily Standup"))
    get_spy.assert_not_called()
    assert updated.item.summary == "Daily Standup"
    assert updated.etag != created.etag

    cached_after_edit = await harness.local_store.get_resource(res_path)
    server_after_edit = await harness.server_store.get_resource(res_path)
    assert cached_after_edit is not None
    assert server_after_edit is not None
    assert (
        cached_after_edit.etag == updated.etag == unquote_etag(server_after_edit.etag)
    )
    assert [ev.summary for ev in (await harness.sync_mgr.get_calendar()).events] == [
        "Daily Standup"
    ]

    # Incremental sync sees matching local ETag and skips calendar-multiget.
    with patch.object(
        harness.client, "calendar_multiget", wraps=harness.client.calendar_multiget
    ) as multiget_spy:
        follow_up = await harness.sync_mgr.sync()
    multiget_spy.assert_not_called()
    assert follow_up.added == 0
    assert follow_up.updated == 0
    assert follow_up.deleted == 0

    await harness.cal.delete_event("ev-1")
    assert await harness.local_store.get_resource(res_path) is None
    assert await harness.server_store.get_resource(res_path) is None
    assert (await harness.sync_mgr.get_calendar()).events == []


async def test_todo_crud_without_dtstart(harness: SyncedHarness) -> None:
    """Undated VTODO create, edit, and delete update SyncCache without inventing dtstart."""
    created = await harness.cal.add_todo(Todo(uid="todo-1", summary="Buy milk"))
    assert created.item.dtstart is None

    res_path = ResourcePath.parse(created.href)
    assert [td.summary for td in (await harness.sync_mgr.get_calendar()).todos] == [
        "Buy milk"
    ]

    updated = await harness.cal.edit_todo(
        "todo-1", Todo(summary="Buy oat milk", status=TodoStatus.COMPLETED)
    )
    assert updated.item.summary == "Buy oat milk"
    assert updated.item.status == TodoStatus.COMPLETED
    cached = await harness.local_store.get_resource(res_path)
    assert cached is not None
    assert cached.etag == updated.etag

    await harness.cal.delete_todo("todo-1")
    assert await harness.local_store.get_resource(res_path) is None
    assert await harness.server_store.get_resource(res_path) is None


async def test_edit_event_stale_etag_raises_precondition_and_keeps_cache(
    harness: SyncedHarness,
) -> None:
    """Remote ETag change before edit raises CalDavPreconditionError and preserves cache."""
    created = await harness.cal.add_event(_make_event("ev-1", "Original"))
    res_path = ResourcePath.parse(created.href)
    raw_ics, _ = await harness.client.get_resource(created.href)
    remote_etag = await harness.client.put_resource(
        created.href, raw_ics.replace("Original", "Remote Edit"), etag=created.etag
    )

    with pytest.raises(CalDavPreconditionError) as exc_info:
        await harness.cal.edit_event("ev-1", Event(summary="Local Edit"))
    assert exc_info.value.status == 412
    assert exc_info.value.url == created.href
    assert not str(exc_info.value).endswith(": ")

    cached = await harness.local_store.get_resource(res_path)
    assert cached is not None
    assert cached.etag == created.etag
    assert [ev.summary for ev in (await harness.sync_mgr.get_calendar()).events] == [
        "Original"
    ]

    await harness.sync_mgr.sync()
    synced_cached = await harness.local_store.get_resource(res_path)
    assert synced_cached is not None
    assert synced_cached.etag == remote_etag
    retried = await harness.cal.edit_event("ev-1", Event(summary="Merged Edit"))
    assert retried.item.summary == "Merged Edit"


async def test_delete_event_stale_etag_raises_precondition_and_keeps_cache(
    harness: SyncedHarness,
) -> None:
    """Remote ETag change before delete raises CalDavPreconditionError and leaves cache intact."""
    created = await harness.cal.add_event(_make_event("ev-1", "Original"))
    raw_ics, _ = await harness.client.get_resource(created.href)
    await harness.client.put_resource(
        created.href, raw_ics.replace("Original", "Remote Edit"), etag=created.etag
    )

    with pytest.raises(CalDavPreconditionError) as exc_info:
        await harness.cal.delete_event("ev-1")
    assert exc_info.value.status == 412
    assert exc_info.value.url == created.href
    assert (
        await harness.local_store.get_resource(ResourcePath.parse(created.href))
        is not None
    )
    assert (
        await harness.server_store.get_resource(ResourcePath.parse(created.href))
        is not None
    )


async def test_add_event_duplicate_uid_raises_uid_conflict_and_keeps_cache(
    harness: SyncedHarness,
) -> None:
    """Creating a second resource with an existing UID raises CalDavUidConflictError."""
    first = await harness.cal.add_event(_make_event("dup-1", "First"))
    with pytest.raises(CalDavUidConflictError):
        await harness.cal.add_event(_make_event("dup-1", "Second"))

    etags = await harness.local_store.get_etags(harness.cal.collection_path)
    assert etags == {ResourcePath.parse(first.href).canonical: first.etag}


async def test_add_event_url_collision_raises_precondition_412(
    harness: SyncedHarness,
) -> None:
    """If-None-Match: * URL collision raises CalDavPreconditionError without caching."""
    fixed_id = uuid.UUID("11111111-1111-1111-1111-111111111111")
    colliding_url = f"{harness.collection_url}{fixed_id}.ics"
    await harness.client.put_resource(
        colliding_url, _make_raw_ics("existing-1", "Taken")
    )

    with (
        patch("icaldav.client.synced_calendar.uuid.uuid4", return_value=fixed_id),
        pytest.raises(CalDavPreconditionError) as exc_info,
    ):
        await harness.cal.add_event(_make_event("new-1", "Collision"))
    assert exc_info.value.status == 412
    assert exc_info.value.url == colliding_url
    assert await harness.local_store.get_etags(harness.cal.collection_path) == {}


async def test_edit_event_deleted_remotely_raises_precondition_412(
    harness: SyncedHarness,
) -> None:
    """Editing a remotely deleted event fails with CalDavPreconditionError(412)."""
    created = await harness.cal.add_event(_make_event("ev-gone", "Gone"))
    await harness.client.delete_resource(created.href)

    with pytest.raises(CalDavPreconditionError) as exc_info:
        await harness.cal.edit_event("ev-gone", Event(summary="Ghost"))
    assert exc_info.value.status == 412
    assert (
        await harness.local_store.get_resource(ResourcePath.parse(created.href))
        is not None
    )


async def test_todo_conflict_on_edit_and_delete(harness: SyncedHarness) -> None:
    """Todo edit and delete surface CalDavPreconditionError on stale ETags."""
    created = await harness.cal.add_todo(Todo(uid="td-1", summary="Task"))
    raw_ics, _ = await harness.client.get_resource(created.href)
    await harness.client.put_resource(
        created.href, raw_ics.replace("Task", "Remote Task"), etag=created.etag
    )

    with pytest.raises(CalDavPreconditionError) as edit_exc:
        await harness.cal.edit_todo("td-1", Todo(summary="Local Task"))
    assert edit_exc.value.status == 412

    with pytest.raises(CalDavPreconditionError) as del_exc:
        await harness.cal.delete_todo("td-1")
    assert del_exc.value.status == 412
    assert (
        await harness.local_store.get_resource(ResourcePath.parse(created.href))
        is not None
    )


async def test_direct_delete_cached_uncached_and_stale(
    harness: SyncedHarness,
) -> None:
    """Direct delete(href, etag) works for cached/uncached resources and maps 412."""
    created = await harness.cal.add_event(_make_event("ev-dir", "Direct"))
    with pytest.raises(CalDavPreconditionError) as exc_info:
        await harness.cal.delete_event("ev-dir", href=created.href, etag="stale")
    assert exc_info.value.status == 412
    assert (
        await harness.local_store.get_resource(ResourcePath.parse(created.href))
        is not None
    )

    await harness.cal.delete_event("ev-dir", href=created.href, etag=created.etag)
    assert (
        await harness.local_store.get_resource(ResourcePath.parse(created.href)) is None
    )

    uncached_url = f"{harness.collection_url}uncached.ics"
    uncached_etag = await harness.client.put_resource(
        uncached_url, _make_raw_ics("uncached-1", "Uncached")
    )
    await harness.cal.delete_event("uncached-1", href=uncached_url, etag=uncached_etag)
    assert (
        await harness.server_store.get_resource(ResourcePath.parse(uncached_url))
        is None
    )


async def test_delete_with_recurrence_id_and_href_uses_cache(
    harness: SyncedHarness,
) -> None:
    """delete_event with recurrence_id, href, and etag never bypasses the cache via direct DELETE."""
    created = await harness.cal.add_event(_make_recurring_event("rec-href", "Weekly"))
    with pytest.raises(CalDavError, match="not found in local sync cache"):
        await harness.cal.delete_event(
            "rec-href",
            recurrence_id="20260608T090000Z",
            href=f"{harness.collection_url}missing.ics",
            etag=created.etag,
        )

    await harness.cal.delete_event(
        "rec-href",
        recurrence_id="20260608T090000Z",
        href=created.href,
        etag=created.etag,
    )
    cached = await harness.local_store.get_resource(ResourcePath.parse(created.href))
    assert cached is not None
    assert "EXDATE" in cached.ics_data
    assert (
        await harness.server_store.get_resource(ResourcePath.parse(created.href))
        is not None
    )


async def test_recurring_override_edit_and_delete_preserves_siblings(
    harness: SyncedHarness,
) -> None:
    """Editing and deleting a single recurrence instance keeps cache in sync."""
    created = await harness.cal.add_event(_make_recurring_event("rec-1", "Weekly", 4))
    edited = await harness.cal.edit_event(
        "rec-1",
        Event(summary="Moved Week 2"),
        recurrence_id="20260608T090000Z",
        recurrence_range=Range.NONE,
    )
    assert edited.item.summary == "Moved Week 2"
    cached = await harness.local_store.get_resource(ResourcePath.parse(created.href))
    assert cached is not None
    assert cached.etag == edited.etag
    assert "Moved Week 2" in cached.ics_data
    assert "SUMMARY:Weekly" in cached.ics_data

    await harness.cal.delete_event("rec-1", recurrence_id="20260615T090000Z")
    cached_after = await harness.local_store.get_resource(
        ResourcePath.parse(created.href)
    )
    server_after = await harness.server_store.get_resource(
        ResourcePath.parse(created.href)
    )
    assert cached_after is not None
    assert server_after is not None
    assert cached_after.etag == unquote_etag(server_after.etag)
    assert "EXDATE" in cached_after.ics_data
    assert "Moved Week 2" in cached_after.ics_data


async def test_this_and_future_split_persists_atomically_on_file_sqlite(
    loopback: ClientLoopback, tmp_path: Path
) -> None:
    """THIS_AND_FUTURE split persists both resources atomically in file-backed SQLiteSyncCache."""
    local_store = SQLiteSyncCache(str(tmp_path / "cache.db"))
    try:
        cal = SyncedCalDavCalendar(
            loopback.client, loopback.collection_url, local_store
        )
        created = await cal.add_event(_make_recurring_event("series-1", "Standup"))
        future = await cal.edit_event(
            "series-1",
            Event(uid="series-2", summary="Standup New"),
            recurrence_id="20260615T090000Z",
            recurrence_range=Range.THIS_AND_FUTURE,
        )
        orig_path = ResourcePath.parse(created.href)
        split_path = ResourcePath.parse(future.href)
        assert split_path != orig_path

        cached_orig = await local_store.get_resource(orig_path)
        cached_split = await local_store.get_resource(split_path)
        server_orig = await loopback.server_store.get_resource(orig_path)
        server_split = await loopback.server_store.get_resource(split_path)
        assert cached_orig is not None and server_orig is not None
        assert cached_split is not None and server_split is not None
        assert cached_orig.etag == unquote_etag(server_orig.etag)
        assert cached_split.etag == unquote_etag(server_split.etag)
        assert cached_orig.uid == "series-1"
        assert cached_split.uid == "series-2"
        assert "UNTIL=" in cached_orig.ics_data
    finally:
        await local_store.close()


async def test_this_and_future_split_rolls_back_cache_if_second_save_fails(
    harness: SyncedHarness,
) -> None:
    """If saving the split resource fails locally, the transaction rolls back the original update."""
    created = await harness.cal.add_event(_make_recurring_event("tx-1", "Standup"))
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
        await harness.cal.edit_event(
            "tx-1",
            Event(uid="tx-2", summary="Split"),
            recurrence_id="20260615T090000Z",
            recurrence_range=Range.THIS_AND_FUTURE,
        )

    etags = await harness.local_store.get_etags(harness.cal.collection_path)
    assert etags == {ResourcePath.parse(created.href).canonical: created.etag}


async def test_this_and_future_definite_412_rolls_back_server_and_keeps_cache(
    harness: SyncedHarness,
) -> None:
    """Definite 412 on original PUT rolls back the split resource and leaves cache intact."""
    created = await harness.cal.add_event(_make_recurring_event("rb-1", "Standup"))
    with pytest.raises(CalDavPreconditionError) as exc_info:
        await harness.cal.edit_event(
            "rb-1",
            Event(uid="rb-2", summary="Should Roll Back"),
            recurrence_id="20260615T090000Z",
            recurrence_range=Range.THIS_AND_FUTURE,
            href=created.href,
            etag="stale-etag",
        )
    assert exc_info.value.status == 412
    assert (
        await harness.server_store.find_resource_by_uid(
            harness.cal.collection_path, "rb-2"
        )
        is None
    )
    assert await harness.local_store.get_etags(harness.cal.collection_path) == {
        ResourcePath.parse(created.href).canonical: created.etag
    }


async def test_this_and_future_ambiguous_502_keeps_split_and_leaves_cache(
    harness: SyncedHarness,
) -> None:
    """Ambiguous 502 on original PUT keeps split resource on server and leaves cache untouched."""
    created = await harness.cal.add_event(_make_recurring_event("amb-1", "Standup"))
    orig_put = harness.client.put_resource
    put_calls = 0

    async def fail_orig_put(
        url: str,
        ics_content: str,
        etag: str | None = None,
        *,
        if_none_match: str | None = None,
        if_header: str | None = None,
    ) -> str:
        nonlocal put_calls
        put_calls += 1
        if put_calls == 2:
            raise aiohttp.ClientResponseError(
                request_info=aiohttp.RequestInfo(
                    url=URL(url),
                    method="PUT",
                    headers=CIMultiDictProxy(CIMultiDict()),
                ),
                history=(),
                status=502,
                message="Bad Gateway",
            )
        return await orig_put(
            url,
            ics_content,
            etag=etag,
            if_none_match=if_none_match,
            if_header=if_header,
        )

    with (
        patch.object(harness.client, "put_resource", side_effect=fail_orig_put),
        pytest.raises(aiohttp.ClientResponseError) as exc_info,
    ):
        await harness.cal.edit_event(
            "amb-1",
            Event(uid="amb-2", summary="Split"),
            recurrence_id="20260615T090000Z",
            recurrence_range=Range.THIS_AND_FUTURE,
        )
    assert exc_info.value.status == 502
    assert (
        await harness.server_store.find_resource_by_uid(
            harness.cal.collection_path, "amb-2"
        )
        is not None
    )
    assert await harness.local_store.get_etags(harness.cal.collection_path) == {
        ResourcePath.parse(created.href).canonical: created.etag
    }


async def test_this_and_future_weak_split_etag_refreshes_before_rollback() -> None:
    """Weak split PUT ETag triggers follow-up GET so definite 412 rollback can DELETE."""
    created_ics: dict[str, str] = {}
    deleted: list[str | None] = []

    async def handler(request: web.Request) -> web.Response:
        if request.method == "PUT" and request.path.endswith("orig.ics"):
            return web.Response(status=412, text="Precondition Failed")
        if request.method == "PUT":
            created_ics[request.path] = await request.text()
            return web.Response(status=201, headers={"ETag": 'W/"weak-split"'})
        if request.method == "GET":
            return web.Response(
                status=200,
                text=created_ics[request.path],
                content_type="text/calendar",
                headers={"ETag": '"strong-split"'},
            )
        if request.method == "DELETE":
            deleted.append(request.headers.get("If-Match"))
            return web.Response(status=204)
        return web.Response(status=405)

    async with _custom_calendar_server(handler) as (cal, local_store, _):
        await local_store.save_resource(
            CalendarResource(
                path=ResourcePath("/work/orig.ics"),
                etag="e1",
                ics_data=_make_raw_ics("ws-1", "Weekly", rrule="FREQ=WEEKLY;COUNT=4"),
                uid="ws-1",
            )
        )
        with pytest.raises(CalDavPreconditionError) as exc_info:
            await cal.edit_event(
                "ws-1",
                Event(uid="ws-2", summary="Split"),
                recurrence_id="20260615T090000Z",
                recurrence_range=Range.THIS_AND_FUTURE,
            )
        assert exc_info.value.status == 412
        assert deleted == ['"strong-split"']
        assert await local_store.get_etags(CollectionPath("/work")) == {
            "/work/orig.ics": "e1"
        }


@pytest.mark.parametrize("put_etag", ["", 'W/"weak"'])
async def test_put_non_strong_etag_triggers_followup_get(put_etag: str) -> None:
    """Empty or weak PUT ETag fetches authoritative payload on add, override edit, and partial delete."""
    stored: dict[str, tuple[str, str]] = {}
    get_count = 0

    async def handler(request: web.Request) -> web.Response:
        nonlocal get_count
        if request.method == "PUT":
            body = await request.text()
            normalized = body.replace("Weekly", "Weekly Normalized")
            stored[request.path] = (normalized, f'"auth-{len(stored) + get_count}"')
            return web.Response(status=201, headers={"ETag": put_etag})
        if request.method == "GET":
            get_count += 1
            body, etag = stored[request.path]
            return web.Response(
                status=200,
                text=body,
                content_type="text/calendar",
                headers={"ETag": etag},
            )
        return web.Response(status=405)

    async with _custom_calendar_server(handler) as (cal, local_store, _):
        created = await cal.add_event(_make_recurring_event("norm-1", "Weekly", 3))
        assert get_count == 1
        assert created.item.summary == "Weekly Normalized"
        cached = await local_store.get_resource(ResourcePath.parse(created.href))
        assert cached is not None
        assert "Weekly Normalized" in cached.ics_data

        edited = await cal.edit_event(
            "norm-1",
            Event(summary="Override Week 2"),
            recurrence_id="20260608T090000Z",
            recurrence_range=Range.NONE,
        )
        assert get_count == 2
        assert edited.item.summary == "Override Week 2"

        await cal.delete_event("norm-1", recurrence_id="20260615T090000Z")
        assert get_count == 3
        cached_after = await local_store.get_resource(ResourcePath.parse(created.href))
        assert cached_after is not None
        assert "EXDATE" in cached_after.ics_data


@pytest.mark.parametrize(
    ("get_etag", "match"),
    [
        ("", "did not return an ETag"),
        ('W/"weak-get"', "requires a strong ETag"),
    ],
)
async def test_followup_get_invalid_etag_raises_and_keeps_cache(
    get_etag: str, match: str
) -> None:
    """Empty or weak ETag on RFC 4791 §5.3.4 follow-up GET raises CalDavError without caching."""

    async def handler(request: web.Request) -> web.Response:
        if request.method == "PUT":
            return web.Response(status=201)
        if request.method == "GET":
            return web.Response(
                status=200,
                text=_make_raw_ics("bad-etag", "Bad ETag"),
                content_type="text/calendar",
                headers={"ETag": get_etag} if get_etag else {},
            )
        return web.Response(status=405)

    async with _custom_calendar_server(handler) as (cal, local_store, _):
        with pytest.raises(CalDavError, match=match):
            await cal.add_event(_make_event("bad-etag", "Bad ETag"))
        assert await local_store.get_etags(CollectionPath("/work")) == {}


async def test_percent_encoded_filename_roundtrips(harness: SyncedHarness) -> None:
    """Cached resource with spaces in filename encodes cleanly on edit and delete."""
    raw_url = f"{harness.collection_url}team%20meeting.ics"
    await harness.client.put_resource(raw_url, _make_raw_ics("space-1", "Team Meeting"))
    await harness.sync_mgr.sync()

    updated = await harness.cal.edit_event("space-1", Event(summary="Updated Meeting"))
    assert updated.href == raw_url
    assert updated.item.summary == "Updated Meeting"
    await harness.cal.delete_event("space-1")
    assert await harness.local_store.get_etags(harness.cal.collection_path) == {}


async def test_uid_lookup_ignores_stale_cached_uid_and_malformed_sibling(
    harness: SyncedHarness,
) -> None:
    """UID lookup inspects raw ICS payload so stale uid and malformed siblings do not break edits."""
    created = await harness.cal.add_event(_make_event("real-uid", "Before"))
    res_path = ResourcePath.parse(created.href)
    cached = await harness.local_store.get_resource(res_path)
    assert cached is not None
    await harness.local_store.save_resource(
        CalendarResource(
            path=res_path, etag=cached.etag, ics_data=cached.ics_data, uid="stale-uid"
        )
    )
    await harness.local_store.save_resource(
        CalendarResource(
            path=ResourcePath("/work/bad.ics"),
            etag="bad-1",
            ics_data="NOT VALID ICS",
            uid=None,
        )
    )

    updated = await harness.cal.edit_event("real-uid", Event(summary="After"))
    assert updated.item.summary == "After"


async def test_error_paths_missing_duplicate_empty_etag_and_foreign_path(
    harness: SyncedHarness,
) -> None:
    """Missing/duplicate UIDs, empty ETags, href cache misses, and foreign paths fail loudly."""
    with pytest.raises(CalDavError, match="not found in local sync cache"):
        await harness.cal.edit_event("missing-uid", Event(summary="Nope"))

    with pytest.raises(CalDavError, match="not found in local sync cache"):
        await harness.cal.edit_event(
            "missing-uid",
            Event(summary="Nope"),
            href=f"{harness.collection_url}missing.ics",
            etag="e1",
        )

    dup_ics = _make_raw_ics("dup-cache", "Dup")
    await harness.local_store.save_resource(
        CalendarResource(
            path=ResourcePath("/work/dup-a.ics"), etag="e1", ics_data=dup_ics, uid=None
        )
    )
    await harness.local_store.save_resource(
        CalendarResource(
            path=ResourcePath("/work/dup-b.ics"), etag="e2", ics_data=dup_ics, uid=None
        )
    )
    with pytest.raises(CalDavError, match="Multiple VEVENT resources matched UID"):
        await harness.cal.edit_event("dup-cache", Event(summary="Fail"))

    await harness.local_store.save_resource(
        CalendarResource(
            path=ResourcePath("/work/empty-etag.ics"),
            etag="",
            ics_data=_make_raw_ics("empty-etag", "No ETag"),
            uid="empty-etag",
        )
    )
    with pytest.raises(CalDavError, match="refusing unconditional write"):
        await harness.cal.edit_event("empty-etag", Event(summary="Fail"))

    class ForeignCache(MemorySyncCache):
        async def get_resources(
            self, collection: CollectionPath | str
        ) -> list[CalendarResource]:
            return [
                CalendarResource(
                    path=ResourcePath("/other/ev.ics"),
                    etag="e1",
                    ics_data=_make_raw_ics("foreign-1", "Foreign"),
                    uid="foreign-1",
                )
            ]

    foreign_cal = SyncedCalDavCalendar(
        harness.client, harness.collection_url, ForeignCache()
    )
    with pytest.raises(CalDavError, match="not found in local sync cache"):
        await foreign_cal.edit_event("foreign-1", Event(summary="Blocked"))


async def test_concurrent_edit_event_allows_one_winner(
    harness: SyncedHarness,
) -> None:
    """Two concurrent edits against the same cached ETag yield one success and one 412."""
    created = await harness.cal.add_event(_make_event("race-1", "Initial"))
    results = await asyncio.gather(
        harness.cal.edit_event("race-1", Event(summary="Writer A")),
        harness.cal.edit_event("race-1", Event(summary="Writer B")),
        return_exceptions=True,
    )
    successes = [r for r in results if isinstance(r, CalendarItem)]
    failures = [r for r in results if isinstance(r, CalDavPreconditionError)]
    assert len(successes) == 1
    assert len(failures) == 1
    assert failures[0].status == 412
    cached = await harness.local_store.get_resource(ResourcePath.parse(created.href))
    assert cached is not None
    assert cached.etag == successes[0].etag


async def test_retry_policy_412_does_not_rollback_split_or_update_cache() -> None:
    """With PUT retries enabled, 412 on original PUT skips rollback and raises CalDavPreconditionError."""
    deleted: list[str] = []

    async def handler(request: web.Request) -> web.Response:
        if request.method == "PUT" and request.path.endswith("orig.ics"):
            return web.Response(status=412, text="Precondition Failed")
        if request.method == "PUT":
            return web.Response(status=201, headers={"ETag": '"split-e1"'})
        if request.method == "DELETE":
            deleted.append(request.path)
            return web.Response(status=204)
        return web.Response(status=405)

    policy = RetryPolicy(max_retries=1, backoff_factor=0.0)
    async with _custom_calendar_server(handler, retry_policy=policy) as (
        cal,
        local_store,
        _,
    ):
        await local_store.save_resource(
            CalendarResource(
                path=ResourcePath("/work/orig.ics"),
                etag="e1",
                ics_data=_make_raw_ics("rp-1", "Weekly", rrule="FREQ=WEEKLY;COUNT=4"),
                uid="rp-1",
            )
        )
        with pytest.raises(CalDavPreconditionError) as exc_info:
            await cal.edit_event(
                "rp-1",
                Event(uid="rp-2", summary="Split"),
                recurrence_id="20260615T090000Z",
                recurrence_range=Range.THIS_AND_FUTURE,
            )
        assert exc_info.value.status == 412
        assert deleted == []
        assert await local_store.get_etags(CollectionPath("/work")) == {
            "/work/orig.ics": "e1"
        }


async def test_journal_write_through_and_412_translation(
    harness: SyncedHarness,
) -> None:
    """add_journal, edit_journal, and delete_journal update SyncCache and translate 412."""
    created = await harness.cal.add_journal(Journal(uid="j-1", summary="Notes v1"))
    cached = await harness.local_store.get_resource(ResourcePath.parse(created.href))
    assert cached is not None
    assert cached.etag == created.etag

    edited = await harness.cal.edit_journal("j-1", Journal(summary="Notes v2"))
    assert edited.etag != created.etag
    cached_after = await harness.local_store.get_resource(
        ResourcePath.parse(created.href)
    )
    assert cached_after is not None
    assert cached_after.etag == edited.etag
    assert "Notes v2" in cached_after.ics_data

    with pytest.raises(CalDavPreconditionError) as exc_info:
        await harness.cal.edit_journal(
            "j-1", Journal(summary="Stale"), etag=created.etag
        )
    assert exc_info.value.status == 412

    await harness.cal.delete_journal("j-1")
    assert (
        await harness.local_store.get_resource(ResourcePath.parse(created.href)) is None
    )


async def test_calendar_sync_and_get_calendar_unified(harness: SyncedHarness) -> None:
    """SyncedCalDavCalendar.sync() and get_calendar() manage the attached SyncCache directly."""
    await harness.client.put_resource(
        f"{harness.collection_url}remote-1.ics",
        _make_raw_ics("remote-1", "Remote Event"),
    )
    result = await harness.cal.sync()
    assert result.added == 1
    assert result.path_used == SyncPath.RFC_6578

    calendar = await harness.cal.get_calendar()
    assert [e.summary for e in calendar.events] == ["Remote Event"]


async def test_synced_calendar_list_and_get_read_locally_without_http(
    harness: SyncedHarness,
) -> None:
    """SyncedCalDavCalendar.list_* and get_* read from local SyncCache with zero HTTP calls."""
    await harness.cal.add_event(_make_event("ev-june", "June Meeting", hour=10))
    await harness.cal.add_event(
        Event(
            uid="ev-july",
            summary="July Meeting",
            start=datetime(2026, 7, 15, 10, 0, tzinfo=UTC),
            end=datetime(2026, 7, 15, 11, 0, tzinfo=UTC),
        )
    )

    with patch.object(
        harness.client,
        "calendar_query",
        side_effect=AssertionError("SyncedCalDavCalendar reads must not hit server"),
    ):
        all_events = await harness.cal.list_events()
        assert {item.item.uid for item in all_events} == {"ev-june", "ev-july"}

        june_only = await harness.cal.list_events(
            start=datetime(2026, 6, 1, 0, 0, tzinfo=UTC),
            end=datetime(2026, 6, 2, 0, 0, tzinfo=UTC),
        )
        assert [item.item.uid for item in june_only] == ["ev-june"]

        fetched = await harness.cal.get_event("ev-june")
        assert fetched is not None
        assert fetched.item.summary == "June Meeting"
        assert await harness.cal.get_event("missing-uid") is None


async def test_synced_calendar_mixed_components_and_malformed_cache_entries(
    harness: SyncedHarness, caplog: pytest.LogCaptureFixture
) -> None:
    """Local get_* filters by component type and list_* warns on malformed .ics only."""
    await harness.cal.add_event(_make_event("ev-1", "Event One"))
    await harness.cal.add_todo(Todo(uid="todo-1", summary="Task One"))
    await harness.local_store.save_resource(
        CalendarResource(
            path=ResourcePath("/work/corrupt.ics"),
            etag="bad-etag",
            ics_data="NOT VALID ICAL",
            uid=None,
        )
    )

    assert await harness.cal.get_event("todo-1") is None
    assert await harness.cal.get_todo("ev-1") is None
    with caplog.at_level("WARNING", logger="icaldav.client.synced_calendar"):
        events = await harness.cal.list_events()
        todos = await harness.cal.list_todos()
    assert [item.item.uid for item in events] == ["ev-1"]
    assert [item.item.uid for item in todos] == ["todo-1"]
    warnings = [r.message for r in caplog.records if r.levelname == "WARNING"]
    assert len(warnings) == 2
    assert all("corrupt.ics" in msg for msg in warnings)


async def test_synced_calendar_list_events_warns_on_invalid_outside_time_range(
    harness: SyncedHarness, caplog: pytest.LogCaptureFixture
) -> None:
    """Validation warnings fire even when a time-range filter would exclude the resource."""
    mixed_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:m1\r\nDTSTAMP:20270101T000000Z\r\n"
        "DTSTART:20200101T090000Z\r\nEND:VEVENT\r\n"
        "BEGIN:VTODO\r\nUID:m1\r\nDTSTAMP:20270101T000000Z\r\nEND:VTODO\r\n"
        "END:VCALENDAR\r\n"
    )
    await harness.local_store.save_resource(
        CalendarResource(
            path=ResourcePath("/work/mixed.ics"), etag="m1", ics_data=mixed_ics
        )
    )
    with caplog.at_level("WARNING", logger="icaldav.client.synced_calendar"):
        events = await harness.cal.list_events(
            start=datetime(2027, 1, 1, 0, 0, tzinfo=UTC),
            end=datetime(2027, 1, 2, 0, 0, tzinfo=UTC),
        )
    assert events == []
    assert any(
        "mixed.ics" in r.message for r in caplog.records if r.levelname == "WARNING"
    )


@pytest.mark.parametrize(
    ("uid", "body", "expected_tz", "expected_alarm_descs"),
    [
        (
            "no-vtz",
            "DTSTART;TZID=Europe/Berlin:20270120T090000\r\n"
            "DTEND;TZID=Europe/Berlin:20270120T100000\r\n",
            ZoneInfo("Europe/Berlin"),
            [],
        ),
        (
            "no-alarm-desc",
            "DTSTART:20270120T090000Z\r\n"
            "DTEND:20270120T100000Z\r\n"
            "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER;RELATED=START:-PT15M\r\nEND:VALARM\r\n",
            UTC,
            [""],
        ),
    ],
    ids=["missing-vtimezone", "missing-alarm-description"],
)
async def test_synced_calendar_handles_missing_vtimezone_and_alarm_desc(
    harness: SyncedHarness,
    uid: str,
    body: str,
    expected_tz: tzinfo,
    expected_alarm_descs: list[str],
) -> None:
    """SyncedCalDavCalendar lists (with/without time range), gets, edits, and deletes legacy events."""
    ics_data = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        f"BEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20270101T000000Z\r\n"
        f"SUMMARY:Legacy\r\n{body}END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    await harness.local_store.save_resource(
        CalendarResource(
            path=ResourcePath(f"/work/{uid}.ics"),
            etag="e1",
            ics_data=ics_data,
            uid=uid,
        )
    )
    await harness.server_store.save_resource(
        CalendarResource(
            path=ResourcePath(f"/work/{uid}.ics"),
            etag='"e1"',
            ics_data=ics_data,
            uid=uid,
        )
    )

    assert [item.item.uid for item in await harness.cal.list_events()] == [uid]
    ranged = await harness.cal.list_events(
        start=datetime(2027, 1, 20, 0, 0, tzinfo=UTC),
        end=datetime(2027, 1, 21, 0, 0, tzinfo=UTC),
    )
    assert [item.item.uid for item in ranged] == [uid]
    assert [ev.uid for ev in (await harness.cal.get_calendar()).events] == [uid]

    fetched = await harness.cal.get_event(uid)
    assert fetched is not None
    assert fetched.item.summary == "Legacy"
    assert isinstance(fetched.item.start, datetime)
    assert fetched.item.start.tzinfo == expected_tz
    assert [alarm.description for alarm in fetched.item.alarm] == expected_alarm_descs

    edited = await harness.cal.edit_event(uid, Event(summary="Updated Legacy"))
    assert edited.item.summary == "Updated Legacy"

    await harness.cal.delete_event(uid)
    assert await harness.cal.get_event(uid) is None


async def test_synced_calendar_get_event_recurrence_override(
    harness: SyncedHarness,
) -> None:
    """Local get_event resolves a specific RECURRENCE-ID override from SyncCache."""
    await harness.cal.add_event(_make_recurring_event("series-rec", "Standup"))
    await harness.cal.edit_event(
        "series-rec",
        Event(summary="Moved Standup"),
        recurrence_id="20260608T090000Z",
    )
    override = await harness.cal.get_event(
        "series-rec", recurrence_id="20260608T090000Z"
    )
    assert override is not None
    assert override.item.summary == "Moved Standup"


@pytest.mark.parametrize(
    ("start", "end"),
    [
        (
            datetime(2026, 6, 1, 10, 0, tzinfo=UTC).replace(tzinfo=None),
            datetime(2026, 6, 2, 10, 0, tzinfo=UTC),
        ),
        (
            datetime(2026, 6, 2, 10, 0, tzinfo=UTC),
            datetime(2026, 6, 1, 10, 0, tzinfo=UTC),
        ),
    ],
    ids=["naive-start", "inverted-range"],
)
async def test_synced_calendar_list_events_rejects_invalid_time_range(
    harness: SyncedHarness, start: datetime, end: datetime
) -> None:
    """list_events rejects naive or inverted start/end bounds with ValueError."""
    with pytest.raises(ValueError):
        await harness.cal.list_events(start=start, end=end)


def test_stateless_calendar_omits_sync_methods(harness: SyncedHarness) -> None:
    """Stateless CalDavCalendar does not expose sync() or get_calendar()."""
    stateless = CalDavCalendar(harness.client, harness.collection_url)
    assert not hasattr(stateless, "sync")
    assert not hasattr(stateless, "get_calendar")


async def test_sqlite_sync_cache_async_context_manager(tmp_path: Path) -> None:
    """SQLiteSyncCache supports `async with` and closes cleanly on exit."""
    db_path = tmp_path / "cache.db"
    async with SQLiteSyncCache(db_path) as cache:
        await cache.set_sync_token(CollectionPath("/work"), "tok-1")
        assert await cache.get_sync_token(CollectionPath("/work")) == "tok-1"
    async with SQLiteSyncCache(db_path) as reopened:
        assert await reopened.get_sync_token(CollectionPath("/work")) == "tok-1"


async def test_synced_edit_and_delete_missing_targets_raise_not_found(
    harness: SyncedHarness,
) -> None:
    """Synced edit_event/delete_event raise CalDavNotFoundError on cache miss or 404 DELETE."""
    missing_href = f"{harness.collection_url}missing.ics"
    with pytest.raises(CalDavNotFoundError, match="not found in local sync cache"):
        await harness.cal.edit_event(
            "missing-uid", Event(uid="missing-uid", summary="Updated")
        )
    with pytest.raises(CalDavNotFoundError, match="not found in local sync cache"):
        await harness.cal.edit_event(
            "missing-uid",
            Event(uid="missing-uid", summary="Updated"),
            href=missing_href,
        )
    with pytest.raises(CalDavNotFoundError, match="not found in local sync cache"):
        await harness.cal.delete_event("missing-uid")
    with pytest.raises(CalDavNotFoundError, match="missing.ics"):
        await harness.cal.delete_event("missing-uid", href=missing_href, etag='"e1"')
