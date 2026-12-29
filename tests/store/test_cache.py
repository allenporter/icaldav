"""Unit and contract tests for client SyncCache implementations."""

import contextlib
import gc
import sqlite3
import warnings
from collections.abc import AsyncGenerator
from pathlib import Path

import pytest

from icaldav.store.cache import MemorySyncCache, SQLiteSyncCache, SyncCache
from icaldav.store.types import CalendarResource
from icaldav.webdav.store.types import CollectionPath, ResourcePath

SAMPLE_ICS_1 = """BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Example Corp.//EN
BEGIN:VEVENT
UID:uid-1
SUMMARY:Meeting 1
END:VEVENT
END:VCALENDAR"""

SAMPLE_ICS_2 = """BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Example Corp.//EN
BEGIN:VEVENT
UID:uid-2
SUMMARY:Meeting 2
END:VEVENT
END:VCALENDAR"""


@pytest.fixture(params=["memory", "sqlite-file"])
async def cache(
    request: pytest.FixtureRequest, tmp_path: Path
) -> AsyncGenerator[SyncCache]:
    """Yield freshly initialized SyncCache instances for in-memory and file-backed SQLite."""
    backend: SyncCache = (
        MemorySyncCache()
        if request.param == "memory"
        else SQLiteSyncCache(tmp_path / "cache.db")
    )
    try:
        yield backend
    finally:
        await backend.close()


async def test_sync_token_lifecycle(cache: SyncCache) -> None:
    """Sync token stores opaque remote URIs and clears cleanly on None or blank input."""
    coll = CollectionPath.parse("/work/")
    assert await cache.get_sync_token(coll) is None

    await cache.set_sync_token(coll, "https://remote.example/sync/42")
    assert await cache.get_sync_token(coll) == "https://remote.example/sync/42"

    # Clearing with None, empty string, or whitespace removes the token
    for blank in (None, "", "   "):
        await cache.set_sync_token(coll, "https://remote.example/sync/43")
        await cache.set_sync_token(coll, blank)
        assert await cache.get_sync_token(coll) is None

    # Clearing a collection that was never stored is a safe no-op
    await cache.set_sync_token(CollectionPath.parse("/missing/"), None)
    assert await cache.get_sync_token(CollectionPath.parse("/missing/")) is None


async def test_resource_crud_and_token_isolation(cache: SyncCache) -> None:
    """Saving, updating, and deleting cached resources never synthesizes or clears sync tokens."""
    coll = CollectionPath.parse("/work/")
    path1 = ResourcePath.parse("/work/event1.ics")
    path2 = ResourcePath.parse("/work/event2.ics")

    assert await cache.get_resource(path1) is None
    assert await cache.get_etags(coll) == {}
    assert await cache.get_resources(coll) == []

    res1 = CalendarResource(
        path=path1, etag="etag-1", ics_data=SAMPLE_ICS_1, uid="uid-1"
    )
    await cache.save_resource(res1)

    # Saving resources never synthesizes a local sync token
    assert await cache.get_sync_token(coll) is None
    assert await cache.get_resource(path1) == res1
    assert await cache.get_etags(coll) == {"/work/event1.ics": "etag-1"}

    # Updating an existing resource overwrites ETag and content
    res1_v2 = CalendarResource(
        path=path1, etag="etag-2", ics_data=SAMPLE_ICS_2, uid="uid-1"
    )
    await cache.save_resource(res1_v2)
    assert await cache.get_resource(path1) == res1_v2
    assert await cache.get_etags(coll) == {"/work/event1.ics": "etag-2"}

    # Clearing the sync token must not delete cached resources
    await cache.set_sync_token(coll, "https://remote.example/sync/1")
    await cache.set_sync_token(coll, None)
    assert await cache.get_resource(path1) == res1_v2

    # Saving a second resource and deleting the first
    res2 = CalendarResource(
        path=path2, etag="etag-3", ics_data=SAMPLE_ICS_2, uid="uid-2"
    )
    await cache.save_resource(res2)
    assert len(await cache.get_resources(coll)) == 2

    assert await cache.delete_resource(path1) is True
    assert await cache.delete_resource(path1) is False
    assert await cache.get_resource(path1) is None
    assert await cache.get_etags(coll) == {"/work/event2.ics": "etag-3"}


async def test_cache_allows_duplicate_uids_across_paths(cache: SyncCache) -> None:
    """Client cache tolerates remote collections containing duplicate UIDs at distinct hrefs."""
    coll = CollectionPath.parse("/work")
    res_a = CalendarResource(
        path=ResourcePath.parse("/work/a.ics"),
        etag="e1",
        ics_data=SAMPLE_ICS_1,
        uid="shared-uid",
    )
    res_b = CalendarResource(
        path=ResourcePath.parse("/work/b.ics"),
        etag="e2",
        ics_data=SAMPLE_ICS_1,
        uid="shared-uid",
    )
    await cache.save_resource(res_a)
    await cache.save_resource(res_b)

    assert await cache.get_etags(coll) == {"/work/a.ics": "e1", "/work/b.ics": "e2"}


async def test_sqlite_sync_cache_persistence_and_schema(tmp_path: Path) -> None:
    """SQLiteSyncCache persists across close/reopen and creates no server tombstone tables."""
    db_file = tmp_path / "sync_cache.db"
    cache1 = SQLiteSyncCache(db_file)
    await cache1.set_sync_token("/work/", "https://remote.example/sync/9")
    await cache1.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/e1.ics"),
            etag="etag-1",
            ics_data=SAMPLE_ICS_1,
            uid="uid-1",
        )
    )
    await cache1.close()

    cache2 = SQLiteSyncCache(db_file)
    assert await cache2.get_sync_token("/work") == "https://remote.example/sync/9"
    fetched = await cache2.get_resource("/work/e1.ics")
    assert fetched is not None
    assert fetched.etag == "etag-1"
    await cache2.close()

    with contextlib.closing(sqlite3.connect(db_file)) as conn:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        user_version = conn.execute("PRAGMA user_version").fetchone()[0]
    assert tables == {"sync_tokens", "cached_resources"}
    assert user_version == 0


async def test_sqlite_sync_cache_gc_closes_connection_without_warning(
    tmp_path: Path,
) -> None:
    """Unclosed SQLiteSyncCache closes its connection on GC without emitting ResourceWarning."""
    cache = SQLiteSyncCache(tmp_path / "gc_cache.db")
    await cache.set_sync_token("/work", "https://remote.example/sync/1")

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        del cache
        gc.collect()

    resource_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
    assert resource_warnings == []


async def test_sync_cache_transaction_commit_and_rollback(cache: SyncCache) -> None:
    """SyncCache.transaction(write=True) commits resource+token together and rolls back on error."""
    coll = CollectionPath.parse("/work")
    res_ok = CalendarResource(
        path=ResourcePath.parse("/work/ok.ics"),
        etag="e1",
        ics_data=SAMPLE_ICS_1,
        uid="uid-1",
    )
    res_bad = CalendarResource(
        path=ResourcePath.parse("/work/bad.ics"),
        etag="e2",
        ics_data=SAMPLE_ICS_2,
        uid="uid-2",
    )

    async with cache.transaction(write=True):
        await cache.save_resource(res_ok)
        await cache.set_sync_token(coll, "https://remote.example/sync/1")
    assert await cache.get_resource(res_ok.path) == res_ok
    assert await cache.get_sync_token(coll) == "https://remote.example/sync/1"

    with pytest.raises(RuntimeError, match="sync-abort"):
        async with cache.transaction(write=True):
            await cache.save_resource(res_bad)
            await cache.set_sync_token(coll, "https://remote.example/sync/2")
            raise RuntimeError("sync-abort")

    assert await cache.get_resource(res_bad.path) is None
    assert await cache.get_sync_token(coll) == "https://remote.example/sync/1"


async def test_sqlite_sync_cache_for_origin_isolates_identical_paths(
    tmp_path: Path,
) -> None:
    """Origin-scoped views isolate identical collection/resource paths within one DB."""
    db_file = tmp_path / "shared.db"
    coll = CollectionPath.parse("/calendars/personal")
    res_path = ResourcePath.parse("/calendars/personal/ev.ics")

    async with SQLiteSyncCache(db_file) as parent:
        cache_a = parent.for_origin("https://Server-A.Example:443/calendars/personal/")
        cache_b = parent.for_origin("https://server-b.example/calendars/personal/")

        await cache_a.set_sync_token(coll, "tok-a")
        await cache_b.set_sync_token(coll, "tok-b")
        await cache_a.save_resource(
            CalendarResource(
                path=res_path, etag="ea", ics_data=SAMPLE_ICS_1, uid="uid-1"
            )
        )
        await cache_b.save_resource(
            CalendarResource(
                path=res_path, etag="eb", ics_data=SAMPLE_ICS_2, uid="uid-2"
            )
        )

        # Closing a scoped view must not close the parent connection.
        await cache_a.close()
        assert await cache_a.get_sync_token(coll) == "tok-a"
        assert await cache_b.get_sync_token(coll) == "tok-b"
        assert await cache_a.get_etags(coll) == {"/calendars/personal/ev.ics": "ea"}
        assert await cache_b.get_etags(coll) == {"/calendars/personal/ev.ics": "eb"}
        assert await cache_a.delete_resource(res_path) is True
        assert await cache_a.get_resource(res_path) is None
        fetched_b = await cache_b.get_resource(res_path)
        assert fetched_b is not None
        assert fetched_b.etag == "eb"

    async with SQLiteSyncCache(db_file, origin="https://server-b.example") as reopened:
        assert await reopened.get_sync_token(coll) == "tok-b"
        fetched = await reopened.get_resource(res_path)
        assert fetched is not None
        assert fetched.etag == "eb"


async def test_sqlite_sync_cache_migrates_legacy_schema(tmp_path: Path) -> None:
    """Opening a pre-origin sync cache DB preserves existing rows under origin=''."""
    db_file = tmp_path / "legacy.db"
    with contextlib.closing(sqlite3.connect(db_file)) as conn:
        conn.executescript(
            """
            CREATE TABLE sync_tokens (
                collection_path TEXT PRIMARY KEY,
                sync_token TEXT NOT NULL
            );
            CREATE TABLE cached_resources (
                path TEXT PRIMARY KEY,
                collection_path TEXT NOT NULL,
                etag TEXT NOT NULL,
                ics_data TEXT NOT NULL,
                uid TEXT
            );
            INSERT INTO sync_tokens VALUES ('/work', 'legacy-tok');
            INSERT INTO cached_resources VALUES ('/work/e1.ics', '/work', 'e1', 'ICS', 'uid-1');
            """
        )
        conn.commit()

    async with SQLiteSyncCache(db_file) as cache:
        assert await cache.get_sync_token("/work") == "legacy-tok"
        legacy_res = await cache.get_resource("/work/e1.ics")
        assert legacy_res is not None
        assert legacy_res.etag == "e1"

        scoped = cache.for_origin("https://server-a.example")
        work = CollectionPath("/work")
        assert await scoped.get_sync_token(work) is None
        await scoped.set_sync_token(work, "scoped-tok")
        assert await cache.get_sync_token("/work") == "legacy-tok"
        assert await scoped.get_sync_token(work) == "scoped-tok"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://CalDAV.Example:443/work/", "https://caldav.example"),
        ("http://caldav.example:80/work/", "http://caldav.example"),
        ("https://caldav.example:8443/work/", "https://caldav.example:8443"),
        ("http://caldav.example:8080/work/", "http://caldav.example:8080"),
        ("http://[::1]:80/work/", "http://[::1]"),
        ("https://[2001:db8::1]:8443/work/", "https://[2001:db8::1]:8443"),
    ],
)
def test_sqlite_sync_cache_normalizes_origins(raw: str, expected: str) -> None:
    """Origins normalize scheme/host case, IPv6 brackets, and default vs custom ports."""
    cache = MemorySyncCache(origin=raw)
    assert cache.origin == expected


@pytest.mark.parametrize(
    "bad_origin",
    [
        "",
        "server-a.example",
        "ftp://server-a.example",
        "https://user:pass@server-a.example",
        "https://a.example /cal/",
        "https://[::1/",
        "https://a.example:abc",
        "https://a.example:99999",
    ],
)
def test_sqlite_sync_cache_rejects_invalid_origin(bad_origin: str) -> None:
    """Invalid origins fail fast on construction and for_origin()."""
    with pytest.raises(ValueError, match="SyncCache origin"):
        SQLiteSyncCache(":memory:", origin=bad_origin)
    with pytest.raises(ValueError, match="SyncCache origin"):
        MemorySyncCache().for_origin(bad_origin)
