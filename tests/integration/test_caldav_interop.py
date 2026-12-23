"""Client-to-server CalDAV interoperability tests across swappable backends.

By default, runs against in-process `icaldav` (`memory` and `sqlite` backends).
When `ICALDAV_LIVE_URL` is set (e.g. a Radicale container from
`tests/integration/README.md`), the exact same suite also runs against the live
CalDAV server.
"""

from __future__ import annotations

from urllib.parse import urlparse

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer
from aiohttp.typedefs import Handler
from ical.calendar_stream import CalendarStream

from icaldav.client.sync import CalDavSyncManager, SyncPath
from icaldav.server.router import create_app
from icaldav.store.cache import MemorySyncCache
from icaldav.store.memory import MemoryStore

from .target import (
    CalDavTarget,
    ExternalCalDavTarget,
    LiveServerConfig,
    load_live_server_config,
)

VEVENT_JULY = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//icaldav//InteropTest//EN\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:interop-july@example.com\r\n"
    "DTSTAMP:20260701T000000Z\r\n"
    "DTSTART:20260715T100000Z\r\n"
    "DTEND:20260715T110000Z\r\n"
    "SUMMARY:July Meeting\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR\r\n"
)

VEVENT_JULY_UPDATED = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//icaldav//InteropTest//EN\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:interop-july@example.com\r\n"
    "DTSTAMP:20260702T000000Z\r\n"
    "DTSTART:20260715T100000Z\r\n"
    "DTEND:20260715T120000Z\r\n"
    "SUMMARY:July Meeting (Extended)\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR\r\n"
)

VEVENT_AUGUST = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//icaldav//InteropTest//EN\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:interop-august@example.com\r\n"
    "DTSTAMP:20260701T000000Z\r\n"
    "DTSTART:20260805T140000Z\r\n"
    "DTEND:20260805T150000Z\r\n"
    "SUMMARY:August Meeting\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR\r\n"
)

VTODO_TASK = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//icaldav//InteropTest//EN\r\n"
    "BEGIN:VTODO\r\n"
    "UID:interop-todo@example.com\r\n"
    "DTSTAMP:20260701T000000Z\r\n"
    "DTSTART:20260715T100000Z\r\n"
    "DUE:20260716T100000Z\r\n"
    "SUMMARY:Buy groceries\r\n"
    "END:VTODO\r\n"
    "END:VCALENDAR\r\n"
)


def _norm_path(href: str) -> str:
    """Extract normalized path component from a relative or absolute href."""
    return urlparse(href).path


async def test_propfind_empty_collection(caldav_target: CalDavTarget) -> None:
    """PROPFIND Depth 1 on a newly created collection lists only the collection."""
    items = await caldav_target.client.propfind(caldav_target.collection_url, depth=1)
    assert len(items) == 1
    assert items[0].is_collection is True
    if caldav_target.name.startswith("icaldav-"):
        assert _norm_path(items[0].href) == caldav_target.collection_path
    else:
        assert _norm_path(items[0].href).rstrip("/") == (
            caldav_target.collection_path.rstrip("/")
        )


async def test_put_get_propfind_delete_roundtrip(caldav_target: CalDavTarget) -> None:
    """PUT, GET, PROPFIND, and DELETE round-trip cleanly with valid iCalendar data."""
    event_url = caldav_target.resource_url("meeting.ics")
    event_path = caldav_target.resource_path("meeting.ics")

    put_etag = await caldav_target.client.put_resource(event_url, VEVENT_JULY)
    assert put_etag != ""

    fetched_ics, get_etag = await caldav_target.client.get_resource(event_url)
    assert get_etag == put_etag
    parsed = CalendarStream.from_ics(fetched_ics).calendars[0]
    assert len(parsed.events) == 1
    assert parsed.events[0].uid == "interop-july@example.com"
    assert parsed.events[0].summary == "July Meeting"

    items = await caldav_target.client.propfind(caldav_target.collection_url, depth=1)
    resource_paths = {_norm_path(item.href) for item in items if not item.is_collection}
    assert resource_paths == {event_path}

    await caldav_target.client.delete_resource(event_url)

    items_after = await caldav_target.client.propfind(
        caldav_target.collection_url, depth=1
    )
    assert [item for item in items_after if not item.is_collection] == []


async def test_calendar_query_and_multiget(caldav_target: CalDavTarget) -> None:
    """calendar-query (component + time-range) and calendar-multiget work end-to-end."""
    client = caldav_target.client
    await client.put_resource(caldav_target.resource_url("july.ics"), VEVENT_JULY)
    await client.put_resource(caldav_target.resource_url("august.ics"), VEVENT_AUGUST)
    await client.put_resource(caldav_target.resource_url("todo.ics"), VTODO_TASK)

    july_path = caldav_target.resource_path("july.ics")
    august_path = caldav_target.resource_path("august.ics")
    todo_path = caldav_target.resource_path("todo.ics")

    vevents = await client.calendar_query(
        caldav_target.collection_url, component="VEVENT"
    )
    assert {_norm_path(r.href) for r in vevents} == {july_path, august_path}

    july_only = await client.calendar_query(
        caldav_target.collection_url,
        component="VEVENT",
        time_start="20260701T000000Z",
        time_end="20260801T000000Z",
    )
    assert {_norm_path(r.href) for r in july_only} == {july_path}

    vtodos = await client.calendar_query(
        caldav_target.collection_url, component="VTODO"
    )
    assert {_norm_path(r.href) for r in vtodos} == {todo_path}

    fetched = await client.calendar_multiget(
        caldav_target.collection_url,
        hrefs=[july_path, caldav_target.resource_path("missing.ics")],
    )
    assert {_norm_path(r.href) for r in fetched} == {july_path}
    assert fetched[0].ics_data is not None
    assert "July Meeting" in fetched[0].ics_data


async def test_sync_manager_add_and_update(caldav_target: CalDavTarget) -> None:
    """CalDavSyncManager syncs initial, updated, and newly added resources.

    Works transparently on both RFC 6578 servers (icaldav) and ETag-diff fallback
    servers (e.g. Radicale).
    """
    client = caldav_target.client
    july_url = caldav_target.resource_url("july.ics")
    august_url = caldav_target.resource_url("august.ics")
    await client.put_resource(july_url, VEVENT_JULY)

    local_store = MemorySyncCache()
    try:
        sync_mgr = CalDavSyncManager(client, caldav_target.collection_url, local_store)

        res1 = await sync_mgr.sync()
        assert res1.added == 1
        assert res1.updated == 0
        assert res1.deleted == 0
        if caldav_target.name.startswith("icaldav-"):
            assert res1.path_used == SyncPath.RFC_6578

        # Mutate remote: update july, add august
        await client.put_resource(july_url, VEVENT_JULY_UPDATED)
        await client.put_resource(august_url, VEVENT_AUGUST)

        res2 = await sync_mgr.sync()
        assert res2.added == 1
        assert res2.updated == 1
        assert res2.deleted == 0

        cal = await sync_mgr.get_calendar()
        summaries = {e.summary for e in cal.events}
        assert summaries == {"July Meeting (Extended)", "August Meeting"}
    finally:
        await local_store.close()


async def test_sync_manager_etag_diff_handles_deletes(
    caldav_target: CalDavTarget,
) -> None:
    """CalDavSyncManager ETag-diff fallback detects additions, updates, and deletions."""
    client = caldav_target.client
    july_url = caldav_target.resource_url("july.ics")
    august_url = caldav_target.resource_url("august.ics")
    await client.put_resource(july_url, VEVENT_JULY)
    await client.put_resource(august_url, VEVENT_AUGUST)

    local_store = MemorySyncCache()
    try:
        sync_mgr = CalDavSyncManager(client, caldav_target.collection_url, local_store)

        res1 = await sync_mgr.sync(force_full_sync=True)
        assert res1.path_used == SyncPath.ETAG_DIFF
        assert res1.added == 2
        assert res1.deleted == 0

        await client.delete_resource(august_url)

        res2 = await sync_mgr.sync(force_full_sync=True)
        assert res2.path_used == SyncPath.ETAG_DIFF
        assert res2.deleted == 1

        cal = await sync_mgr.get_calendar()
        assert [e.summary for e in cal.events] == ["July Meeting"]
    finally:
        await local_store.close()


async def test_sync_manager_incremental_delete(
    caldav_target: CalDavTarget,
    request: pytest.FixtureRequest,
) -> None:
    """CalDavSyncManager incremental sync removes remotely deleted resources."""
    if caldav_target.name.startswith("icaldav-"):
        request.applymarker(
            pytest.mark.xfail(
                strict=True,
                reason=(
                    "Known defect: CalDavSyncManager._sync_via_sync_collection does not "
                    "yet process RFC 6578 404 tombstones to delete removed resources."
                ),
            )
        )
    client = caldav_target.client
    july_url = caldav_target.resource_url("july.ics")
    august_url = caldav_target.resource_url("august.ics")
    await client.put_resource(july_url, VEVENT_JULY)
    await client.put_resource(august_url, VEVENT_AUGUST)

    local_store = MemorySyncCache()
    try:
        sync_mgr = CalDavSyncManager(client, caldav_target.collection_url, local_store)
        res1 = await sync_mgr.sync()
        assert res1.added == 2

        await client.delete_resource(august_url)

        res2 = await sync_mgr.sync()
        assert res2.deleted == 1
    finally:
        await local_store.close()


async def test_external_target_over_real_http() -> None:
    """Self-test `ExternalCalDavTarget` over real loopback TCP HTTP + teardown DELETE."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    observed_deletes: list[str] = []

    @web.middleware
    async def _record_delete(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        if request.method == "DELETE":
            observed_deletes.append(request.path)
        return await handler(request)

    app.middlewares.append(_record_delete)
    server = TestServer(app)
    await server.start_server()
    try:
        base_url = str(server.make_url("")).rstrip("/")
        config = LiveServerConfig(base_url=base_url, home_path="/")
        created_path: str
        async with ExternalCalDavTarget(config) as target:
            created_path = target.collection_path
            event_url = target.resource_url("smoke.ics")
            etag = await target.client.put_resource(event_url, VEVENT_JULY)
            assert etag != ""
            ics_text, fetched_etag = await target.client.get_resource(event_url)
            assert fetched_etag == etag
            assert "July Meeting" in ics_text

        # Teardown must issue DELETE for the temporary collection path
        assert created_path in observed_deletes
    finally:
        await server.close()
        await store.close()


@pytest.mark.parametrize(
    ("env", "expected_home"),
    [
        ({"ICALDAV_LIVE_URL": "http://localhost:5232/"}, "/"),
        (
            {
                "ICALDAV_LIVE_URL": "http://localhost:5232",
                "ICALDAV_LIVE_USERNAME": "alice",
            },
            "/alice/",
        ),
        (
            {
                "ICALDAV_LIVE_URL": "http://localhost:5232",
                "ICALDAV_LIVE_USERNAME": "alice",
                "ICALDAV_LIVE_HOME_PATH": "/",
            },
            "/",
        ),
        (
            {
                "ICALDAV_LIVE_URL": "http://localhost:5232",
                "ICALDAV_LIVE_HOME_PATH": "///",
            },
            "/",
        ),
        (
            {
                "ICALDAV_LIVE_URL": "http://localhost:5232",
                "ICALDAV_LIVE_HOME_PATH": "calendars/alice",
            },
            "/calendars/alice/",
        ),
    ],
)
def test_load_live_server_config_home_path_normalization(
    monkeypatch: pytest.MonkeyPatch,
    env: dict[str, str],
    expected_home: str,
) -> None:
    """`load_live_server_config` normalizes root and nested home paths cleanly."""
    for key in (
        "ICALDAV_LIVE_URL",
        "ICALDAV_LIVE_USERNAME",
        "ICALDAV_LIVE_PASSWORD",
        "ICALDAV_LIVE_HOME_PATH",
    ):
        monkeypatch.delenv(key, raising=False)
    for key, val in env.items():
        monkeypatch.setenv(key, val)

    cfg = load_live_server_config()
    assert cfg is not None
    assert cfg.base_url == "http://localhost:5232"
    assert cfg.home_path == expected_home
