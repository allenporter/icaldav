"""Client-to-server CalDAV interoperability tests across swappable backends.

By default, runs against in-process `icaldav` (`memory` and `sqlite` backends).
When `ICALDAV_LIVE_URL` is set (e.g. a Radicale container from
`tests/integration/README.md`), the exact same suite also runs against the live
CalDAV server.
"""

from __future__ import annotations

import os
from datetime import UTC, date, datetime
from unittest.mock import patch
from urllib.parse import unquote, urlparse

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer
from aiohttp.typedefs import Handler
from ical.calendar_stream import CalendarStream
from ical.event import Event
from ical.recurrence import Recur
from ical.todo import Todo

from icaldav.client.exceptions import CalDavPreconditionError
from icaldav.client.sync import CalDavSyncManager, SyncPath
from icaldav.client.synced_calendar import SyncedCalDavCalendar
from icaldav.server.router import create_app
from icaldav.store.cache import MemorySyncCache
from icaldav.store.memory import MemoryStore
from icaldav.webdav.protocol import DAV, DavProp
from icaldav.webdav.store.types import PropertyTag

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

VEVENT_RECURRING_TZ = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//icaldav//InteropTest//EN\r\n"
    "BEGIN:VTIMEZONE\r\n"
    "TZID:America/New_York\r\n"
    "BEGIN:DAYLIGHT\r\n"
    "TZOFFSETFROM:-0500\r\n"
    "TZOFFSETTO:-0400\r\n"
    "TZNAME:EDT\r\n"
    "DTSTART:19700308T020000\r\n"
    "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n"
    "END:DAYLIGHT\r\n"
    "BEGIN:STANDARD\r\n"
    "TZOFFSETFROM:-0400\r\n"
    "TZOFFSETTO:-0500\r\n"
    "TZNAME:EST\r\n"
    "DTSTART:19701101T020000\r\n"
    "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n"
    "END:STANDARD\r\n"
    "END:VTIMEZONE\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:interop-recur@example.com\r\n"
    "DTSTAMP:20260701T000000Z\r\n"
    "DTSTART;TZID=America/New_York:20260706T090000\r\n"
    "DTEND;TZID=America/New_York:20260706T100000\r\n"
    "RRULE:FREQ=WEEKLY;COUNT=4\r\n"
    "SUMMARY:Weekly NY Standup\r\n"
    "END:VEVENT\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:interop-recur@example.com\r\n"
    "RECURRENCE-ID;TZID=America/New_York:20260720T090000\r\n"
    "DTSTAMP:20260702T000000Z\r\n"
    "DTSTART;TZID=America/New_York:20260720T110000\r\n"
    "DTEND;TZID=America/New_York:20260720T120000\r\n"
    "SUMMARY:Weekly NY Standup (Rescheduled)\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR\r\n"
)

VEVENT_ALLDAY_UNICODE = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//icaldav//InteropTest//EN\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:interop-allday@example.com\r\n"
    "DTSTAMP:20260701T000000Z\r\n"
    "DTSTART;VALUE=DATE:20260725\r\n"
    "DTEND;VALUE=DATE:20260726\r\n"
    "SUMMARY:Café Launch 🚀\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR\r\n"
)


def _norm_path(href: str) -> str:
    """Extract normalized path component from a relative or absolute href."""
    return urlparse(href).path


def _decoded_path(href: str) -> str:
    """Extract percent-decoded path without trailing slash for cross-server comparisons."""
    return unquote(urlparse(href).path).rstrip("/")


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
) -> None:
    """CalDavSyncManager incremental sync removes remotely deleted resources."""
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


async def test_discover_calendars_finds_collection(
    caldav_target: CalDavTarget,
) -> None:
    """Full autodiscovery locates the authenticated user's calendar collection."""
    calendars = await caldav_target.client.discover_calendars(
        f"{caldav_target.base_url}/"
    )
    discovered_paths = {_decoded_path(cal.url) for cal in calendars}
    assert _decoded_path(caldav_target.collection_path) in discovered_paths


async def test_conditional_put_and_delete_etags(
    caldav_target: CalDavTarget,
) -> None:
    """If-None-Match: * and If-Match enforce optimistic concurrency on PUT and DELETE."""
    client = caldav_target.client
    event_url = caldav_target.resource_url("conditional.ics")

    etag1 = await client.put_resource(event_url, VEVENT_JULY, if_none_match="*")
    assert etag1 != ""

    with pytest.raises((aiohttp.ClientResponseError, CalDavPreconditionError)) as exc1:
        await client.put_resource(event_url, VEVENT_JULY_UPDATED, if_none_match="*")
    assert exc1.value.status == 412

    etag2 = await client.put_resource(event_url, VEVENT_JULY_UPDATED, etag=etag1)
    assert etag2 != ""
    assert etag2 != etag1

    with pytest.raises((aiohttp.ClientResponseError, CalDavPreconditionError)) as exc2:
        await client.put_resource(event_url, VEVENT_JULY, etag=etag1)
    assert exc2.value.status == 412

    with pytest.raises((aiohttp.ClientResponseError, CalDavPreconditionError)) as exc3:
        await client.delete_resource(event_url, etag=etag1)
    assert exc3.value.status == 412

    await client.delete_resource(event_url, etag=etag2)


async def test_proppatch_calendar_displayname(
    caldav_target: CalDavTarget,
) -> None:
    """PROPPATCH updates DAV:displayname on a calendar collection."""
    client = caldav_target.client
    await client.proppatch(
        caldav_target.collection_url,
        set_props={PropertyTag(DAV, DavProp.DISPLAYNAME): "Team Interop Calendar"},
    )
    items = await client.propfind(
        caldav_target.collection_url,
        depth=0,
        props=[f"{{{DAV}}}{DavProp.DISPLAYNAME}"],
    )
    assert len(items) == 1
    assert items[0].displayname == "Team Interop Calendar"


async def test_recurring_timezone_allday_and_unicode_queries(
    caldav_target: CalDavTarget,
) -> None:
    """Recurring TZID events with overrides and Unicode all-day events round-trip and query."""
    client = caldav_target.client
    recur_url = caldav_target.resource_url("recur.ics")
    allday_url = caldav_target.resource_url("allday.ics")
    await client.put_resource(recur_url, VEVENT_RECURRING_TZ)
    await client.put_resource(allday_url, VEVENT_ALLDAY_UNICODE)

    # Query specifically for the 4th weekly occurrence (July 27) — after DTSTART (July 6).
    late_july = await client.calendar_query(
        caldav_target.collection_url,
        component="VEVENT",
        time_start="20260727T000000Z",
        time_end="20260728T000000Z",
    )
    assert {_decoded_path(r.href) for r in late_july} == {_decoded_path(recur_url)}

    # Query specifically for the all-day event on July 25.
    allday_hits = await client.calendar_query(
        caldav_target.collection_url,
        component="VEVENT",
        time_start="20260725T000000Z",
        time_end="20260726T000000Z",
    )
    assert {_decoded_path(r.href) for r in allday_hits} == {_decoded_path(allday_url)}

    fetched = await client.calendar_multiget(
        caldav_target.collection_url,
        hrefs=[
            caldav_target.resource_path("recur.ics"),
            caldav_target.resource_path("allday.ics"),
        ],
    )
    by_path = {_decoded_path(r.href): r.ics_data for r in fetched}
    assert by_path[_decoded_path(allday_url)] is not None
    allday_cal = CalendarStream.from_ics(
        by_path[_decoded_path(allday_url)] or ""
    ).calendars[0]
    assert allday_cal.events[0].summary == "Café Launch 🚀"
    assert allday_cal.events[0].start == date(2026, 7, 25)

    recur_cal = CalendarStream.from_ics(
        by_path[_decoded_path(recur_url)] or ""
    ).calendars[0]
    assert len(recur_cal.events) == 2
    assert {e.summary for e in recur_cal.events} == {
        "Weekly NY Standup",
        "Weekly NY Standup (Rescheduled)",
    }


async def test_caldav_calendar_sync_edit_delete_resync(
    caldav_target: CalDavTarget,
) -> None:
    """CalDavCalendar handles local-first sync, CRUD, recurrence override, and remote convergence."""
    client = caldav_target.client
    local_store = MemorySyncCache()
    try:
        cal = SyncedCalDavCalendar(client, caldav_target.collection_url, local_store)

        # 1. Seed initial items through CalDavCalendar (write-through to local cache).
        added_event = await cal.add_event(
            Event(
                uid="cal-single@example.com",
                summary="Initial Sync Event",
                start=datetime(2026, 7, 10, 14, 0, tzinfo=UTC),
                end=datetime(2026, 7, 10, 15, 0, tzinfo=UTC),
            )
        )
        added_recur = await cal.add_event(
            Event(
                uid="cal-recur@example.com",
                summary="Weekly Sync",
                start=datetime(2026, 7, 6, 9, 0, tzinfo=UTC),
                end=datetime(2026, 7, 6, 10, 0, tzinfo=UTC),
                rrule=Recur.from_rrule("FREQ=WEEKLY;COUNT=3"),
            )
        )
        added_todo = await cal.add_todo(
            Todo(
                uid="cal-todo@example.com",
                summary="Review PR",
                dtstart=datetime(2026, 7, 10, 10, 0, tzinfo=UTC),
                due=datetime(2026, 7, 11, 10, 0, tzinfo=UTC),
            )
        )
        assert added_event.etag != ""
        assert added_recur.etag != ""
        assert added_todo.etag != ""

        # 2. Sync into a fresh client cache (simulating initial sync on a second device).
        device2_store = MemorySyncCache()
        try:
            cal2 = SyncedCalDavCalendar(
                client, caldav_target.collection_url, device2_store
            )
            sync1 = await cal2.sync()
            assert sync1.added == 3
            local_cal = await cal2.get_calendar()
            assert {e.summary for e in local_cal.events} == {
                "Initial Sync Event",
                "Weekly Sync",
            }
            assert [t.summary for t in local_cal.todos] == ["Review PR"]

            # 3. Edit single event + edit one recurrence instance + edit todo via cal.
            await cal.edit_event(
                "cal-single@example.com",
                Event(summary="Updated Sync Event"),
            )
            await cal.edit_event(
                "cal-recur@example.com",
                Event(
                    summary="Weekly Sync (Moved)",
                    start=datetime(2026, 7, 13, 11, 0, tzinfo=UTC),
                    end=datetime(2026, 7, 13, 12, 0, tzinfo=UTC),
                ),
                recurrence_id="20260713T090000Z",
            )
            await cal.edit_todo(
                "cal-todo@example.com",
                Todo(summary="Review PR (Done)"),
            )

            # 4. Re-sync on device2 and verify edits converged cleanly.
            sync2 = await cal2.sync()
            assert sync2.updated == 3
            assert sync2.deleted == 0
            local_cal2 = await cal2.get_calendar()
            assert {e.summary for e in local_cal2.events} == {
                "Updated Sync Event",
                "Weekly Sync",
                "Weekly Sync (Moved)",
            }
            assert [t.summary for t in local_cal2.todos] == ["Review PR (Done)"]

            # 5. Delete event + todo via cal, then re-sync device2 and verify deletions.
            await cal.delete_event("cal-single@example.com")
            await cal.delete_todo("cal-todo@example.com")

            sync3 = await cal2.sync()
            assert sync3.deleted == 2
            local_cal3 = await cal2.get_calendar()
            assert {e.uid for e in local_cal3.events} == {"cal-recur@example.com"}
            assert local_cal3.todos == []
        finally:
            await device2_store.close()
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
    env: dict[str, str],
    expected_home: str,
) -> None:
    """`load_live_server_config` normalizes root and nested home paths cleanly."""
    with patch.dict(os.environ):
        for key in (
            "ICALDAV_LIVE_URL",
            "ICALDAV_LIVE_USERNAME",
            "ICALDAV_LIVE_PASSWORD",
            "ICALDAV_LIVE_HOME_PATH",
        ):
            os.environ.pop(key, None)
        os.environ.update(env)
        cfg = load_live_server_config()
    assert cfg is not None
    assert cfg.base_url == "http://localhost:5232"
    assert cfg.home_path == expected_home
