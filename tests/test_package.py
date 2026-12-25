"""Tests for icaldav package and README Quickstart imports."""

from datetime import UTC, datetime, timedelta

import icaldav
from icaldav.client.auth import BasicAuth
from icaldav.client.client import CalDavClient
from icaldav.client.sync import CalDavSyncManager
from icaldav.server.router import create_app
from icaldav.store.cache import SQLiteSyncCache
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarResource
from icaldav.webdav.store.types import CollectionPath, ResourcePath


def test_import() -> None:
    """Test package import."""
    assert icaldav is not None


async def test_readme_quickstart_smoke() -> None:
    """Verify the canonical imports and runtime APIs shown in README.md."""
    now = datetime.now(tz=UTC)
    start_str = now.strftime("%Y%m%dT%H%M%SZ")
    end_str = (now + timedelta(hours=1)).strftime("%Y%m%dT%H%M%SZ")
    ics_data = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:readme-smoke@example.com\r\n"
        f"DTSTART:{start_str}\r\nDTEND:{end_str}\r\n"
        "SUMMARY:Smoke Test Event\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )

    cache = SQLiteSyncCache(":memory:")
    server_store = SQLiteStore(":memory:")
    try:
        async with CalDavClient(auth=BasicAuth("user", "password")) as client:
            sync_manager = CalDavSyncManager(
                client=client,
                collection_url="https://caldav.example.com/calendars/user/work/",
                store=cache,
            )
            assert sync_manager.collection_path == CollectionPath(
                "/calendars/user/work"
            )
            await cache.save_resource(
                CalendarResource(
                    path=ResourcePath.parse("/calendars/user/work/ev.ics"),
                    etag='"e1"',
                    ics_data=ics_data,
                )
            )
            local_calendar = await sync_manager.get_calendar()
            today_events = list(local_calendar.timeline.today())
            assert len(today_events) == 1
            assert today_events[0].summary == "Smoke Test Event"
            assert today_events[0].start is not None

        app = create_app(server_store, default_user="user")
        assert app is not None
    finally:
        await cache.close()
        await server_store.close()
