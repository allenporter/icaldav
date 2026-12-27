"""Unit and integration tests for SQLiteStore persistence and delta sync."""

import asyncio
import contextlib
import gc
import sqlite3
import sys
import time
import warnings
from collections.abc import AsyncIterator
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import aiosqlite
import pytest

import icaldav.store.sqlite as sqlite_mod
from icaldav.store import sqlite_principal as sp_mod
from icaldav.store import sqlite_webdav as sqlite_webdav_mod
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.sqlite_principal import SQLitePrincipalStore
from icaldav.store.types import (
    CalendarResource,
    CollectionKind,
    PrincipalInfo,
)
from icaldav.webdav.store import sqlite_base as sqlite_base_mod
from icaldav.webdav.store.sqlite_base import migrate_schema
from icaldav.webdav.store.types import (
    CollectionPath,
    InvalidSyncTokenError,
    PropertyTag,
    ResourcePath,
    SyncLimitError,
    SyncToken,
)

SAMPLE_ICS_1 = """BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Example Corp.//EN
BEGIN:VEVENT
UID:123
SUMMARY:Test Meeting 1
END:VEVENT
END:VCALENDAR"""

SAMPLE_ICS_2 = """BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Example Corp.//EN
BEGIN:VEVENT
UID:456
SUMMARY:Test Meeting 2
END:VEVENT
END:VCALENDAR"""


async def test_sqlite_store_sync_token() -> None:
    """Test monotonic server-issued sync tokens in SQLiteStore."""
    store = SQLiteStore(":memory:")

    assert await store.get_sync_token("/work") is None

    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    assert (
        await store.get_sync_token("/work") == SyncToken.for_collection("/work", 0).uri
    )

    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/event1.ics"),
            etag="etag-1",
            ics_data=SAMPLE_ICS_1,
            uid="123",
        )
    )
    assert (
        await store.get_sync_token("/work") == SyncToken.for_collection("/work", 1).uri
    )
    await store.close()


async def test_sqlite_store_resource_crud() -> None:
    """Test saving, retrieving, listing, and deleting resources in SQLiteStore."""
    store = SQLiteStore(":memory:")

    assert await store.get_resource("/work/event1.ics") is None
    assert await store.collection_exists("/work") is False

    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    assert await store.collection_exists("/work") is True

    res1 = CalendarResource(
        path=ResourcePath.parse("/work/event1.ics"),
        etag="etag-1",
        ics_data=SAMPLE_ICS_1,
        uid="123",
    )
    await store.save_resource(res1)

    fetched = await store.get_resource("/work/event1.ics")
    assert fetched is not None
    assert fetched.path.canonical == "/work/event1.ics"
    assert fetched.etag == "etag-1"
    assert fetched.ics_data == SAMPLE_ICS_1
    assert fetched.uid == "123"

    etags = await store.get_etags("/work")
    assert etags == {"/work/event1.ics": "etag-1"}

    all_res = await store.get_resources("/work")
    assert len(all_res) == 1
    assert all_res[0].path.canonical == "/work/event1.ics"

    deleted = await store.delete_resource("/work/event1.ics")
    assert deleted is True
    assert await store.get_resource("/work/event1.ics") is None
    assert await store.delete_resource("/work/event1.ics") is False
    await store.close()


async def test_sqlite_store_get_changes_since_and_tombstones() -> None:
    """Test delta sync changes and tombstone tracking."""
    store = SQLiteStore(":memory:")
    coll = CollectionPath.parse("/work")

    # Initial sync on empty collection
    init_changes = await store.get_changes_since(coll, sync_token=None)
    assert init_changes.changed == []
    assert init_changes.deleted_hrefs == []
    token_0 = init_changes.sync_token

    # Add event1
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/event1.ics"),
            etag="etag-1",
            ics_data=SAMPLE_ICS_1,
            uid="123",
        )
    )

    # Add event2
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/event2.ics"),
            etag="etag-2",
            ics_data=SAMPLE_ICS_2,
            uid="456",
        )
    )

    # Sync since token_0 should return both events
    changes_1 = await store.get_changes_since(coll, sync_token=token_0)
    assert len(changes_1.changed) == 2
    assert changes_1.deleted_hrefs == []
    token_1 = changes_1.sync_token

    # Delete event1
    await store.delete_resource("/work/event1.ics")

    # Sync since token_1 should return event1 in deleted_hrefs
    changes_2 = await store.get_changes_since(coll, sync_token=token_1)
    assert len(changes_2.changed) == 0
    assert changes_2.deleted_hrefs == ["/work/event1.ics"]
    token_2 = changes_2.sync_token

    # Sync since token_2 should return nothing
    changes_3 = await store.get_changes_since(coll, sync_token=token_2)
    assert len(changes_3.changed) == 0
    assert len(changes_3.deleted_hrefs) == 0
    await store.close()


async def test_sqlite_store_persistence(tmp_path: Path) -> None:
    """Test data persistence across SQLiteStore instances with disk database."""
    db_file = tmp_path / "test_calendar.db"

    # Store 1: write resource
    store1 = SQLiteStore(db_file)
    await store1.create_collection("/work", kind=CollectionKind.CALENDAR)
    await store1.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/persisted.ics"),
            etag="etag-persisted",
            ics_data=SAMPLE_ICS_1,
            uid="123",
        )
    )
    await store1.close()

    # Store 2: reopen and verify content
    store2 = SQLiteStore(db_file)
    res = await store2.get_resource("/work/persisted.ics")
    assert res is not None
    assert res.etag == "etag-persisted"
    assert res.ics_data == SAMPLE_ICS_1
    await store2.close()


async def test_sqlite_store_transaction_rollback_on_failure() -> None:
    """Test that mid-operation failures roll back sync_token_counter."""
    store = SQLiteStore(":memory:")
    coll = CollectionPath.parse("/work")
    await store.create_collection(coll, kind=CollectionKind.CALENDAR)
    res_path = ResourcePath.parse("/work/event1.ics")

    async with store._acquire(write=True) as conn:
        await conn.execute(
            """
            CREATE TRIGGER fail_resource_insert
            BEFORE INSERT ON resources
            BEGIN
                SELECT RAISE(ABORT, 'simulated save failure');
            END;
            """
        )

    valid_res = CalendarResource(
        path=res_path,
        etag="etag-1",
        ics_data=SAMPLE_ICS_1,
        uid="123",
    )
    with pytest.raises(sqlite3.IntegrityError, match="simulated save failure"):
        await store.save_resource(valid_res)

    assert await store.get_sync_token(coll) == SyncToken.for_collection(coll, 0).uri
    assert await store.get_resource(res_path) is None
    await store.close()


async def test_sqlite_store_reconnect_preserves_foreign_keys(tmp_path: Path) -> None:
    """Reconnecting SQLiteStore after close() re-enables PRAGMA foreign_keys."""
    db_file = tmp_path / "fk_reconnect.db"
    store = SQLiteStore(db_file)
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    await store.close()

    assert await store.collection_exists("/work") is True
    async with store._acquire(write=False) as conn:
        async with conn.execute("PRAGMA foreign_keys") as cursor:
            row = await cursor.fetchone()
        assert row is not None
        assert row[0] == 1
    await store.close()


async def test_sqlite_store_tombstone_upsert_single_row() -> None:
    """Repeated save/delete cycles upsert a single tombstone row per (collection, path)."""
    store = SQLiteStore(":memory:")
    coll = CollectionPath.parse("/work")
    res_path = ResourcePath.parse("/work/e1.ics")
    await store.create_collection(coll, kind=CollectionKind.CALENDAR)

    for i in range(3):
        await store.save_resource(
            CalendarResource(
                path=res_path,
                etag=f"etag-{i}",
                ics_data=SAMPLE_ICS_1,
                uid="123",
            )
        )
        assert await store.delete_resource(res_path) is True

    async with store._acquire(write=False) as conn:
        async with conn.execute(
            "SELECT COUNT(*) FROM tombstones WHERE path = ?", (res_path.canonical,)
        ) as cursor:
            row = await cursor.fetchone()
        assert row is not None
        assert row[0] == 1
    await store.close()


async def test_sqlite_store_properties_trailing_slash_normalization() -> None:
    """get_properties and set_properties normalize trailing slashes consistently."""
    store = SQLiteStore(":memory:")
    tag = PropertyTag("urn:example:ns", "color")
    await store.set_properties(CollectionPath.parse("/work"), {tag: "green"})
    assert await store.get_properties("/work/") == {tag: "green"}
    assert await store.get_properties("/work") == {tag: "green"}
    await store.set_properties("/work/", {tag: "blue"})
    assert await store.get_properties(CollectionPath.parse("/work")) == {tag: "blue"}
    await store.close()


async def test_sqlite_store_self_move_semantics() -> None:
    """move_resource(p, p) raises FileNotFoundError if missing, and is a no-op if present."""
    store = SQLiteStore(":memory:")
    coll = CollectionPath.parse("/work")
    res_path = ResourcePath.parse("/work/e1.ics")
    await store.create_collection(coll, kind=CollectionKind.CALENDAR)

    with pytest.raises(FileNotFoundError):
        await store.move_resource(res_path, res_path)

    await store.save_resource(
        CalendarResource(path=res_path, etag="etag-1", ics_data=SAMPLE_ICS_1, uid="123")
    )
    tok_before = await store.get_sync_token(coll)
    with pytest.raises(FileExistsError):
        await store.move_resource(res_path, res_path, overwrite=False)
    assert await store.move_resource(res_path, res_path) is True
    assert await store.get_sync_token(coll) == tok_before
    assert store._mem_conn is not None
    assert store._mem_conn.in_transaction is False
    async with store._acquire(write=False) as conn:
        async with conn.execute("SELECT COUNT(*) FROM tombstones") as cursor:
            row = await cursor.fetchone()
        assert row is not None
        assert row[0] == 0
    await store.close()


async def test_sqlite_store_gc_closes_connection_without_resource_warning(
    tmp_path: Path,
) -> None:
    """Unclosed SQLiteStore closes its connection on GC without emitting ResourceWarning."""
    store = SQLiteStore(tmp_path / "gc_test.db")
    await store.create_collection("/cal", kind=CollectionKind.CALENDAR)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        del store
        gc.collect()
    resource_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
    assert resource_warnings == []


async def test_sqlite_store_opens_legacy_db_with_custom_sync_token_column(
    tmp_path: Path,
) -> None:
    """SQLiteStore operates cleanly on pre-existing DBs that still have custom_sync_token."""
    db_file = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_file)
    try:
        conn.execute(
            "CREATE TABLE collections ("
            "path TEXT PRIMARY KEY, "
            "sync_token_counter INTEGER NOT NULL DEFAULT 0, "
            "custom_sync_token TEXT)"
        )
        conn.execute(
            "INSERT INTO collections (path, sync_token_counter, custom_sync_token) "
            "VALUES ('/work', 3, 'https://legacy.example/sync/3')"
        )
        conn.commit()
    finally:
        conn.close()

    store = SQLiteStore(db_file)
    try:
        assert (
            await store.get_sync_token("/work")
            == SyncToken.for_collection("/work", 3).uri
        )
        await store.save_resource(
            CalendarResource(
                path=ResourcePath.parse("/work/e1.ics"),
                etag="etag-1",
                ics_data=SAMPLE_ICS_1,
                uid="123",
            )
        )
        assert (
            await store.get_sync_token("/work")
            == SyncToken.for_collection("/work", 4).uri
        )
    finally:
        await store.close()
    with contextlib.closing(sqlite3.connect(db_file)) as check:
        assert check.execute("PRAGMA user_version").fetchone()[0] == 5


def _res(path: str, uid: str, etag: str = "etag-1") -> CalendarResource:
    ics = (
        "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Example//EN\n"
        f"BEGIN:VEVENT\nUID:{uid}\nSUMMARY:{uid}\nEND:VEVENT\nEND:VCALENDAR"
    )
    return CalendarResource(
        path=ResourcePath.parse(path),
        etag=etag,
        ics_data=ics,
        uid=uid,
    )


@pytest.mark.parametrize(
    ("max_age", "max_per_collection"),
    [
        (timedelta(0), None),
        (timedelta(seconds=-1), None),
        (None, 0),
        (None, -5),
    ],
)
def test_sqlite_store_invalid_tombstone_retention_raises(
    max_age: timedelta | None,
    max_per_collection: int | None,
) -> None:
    """Invalid tombstone retention limits fail fast at construction."""
    with pytest.raises(ValueError):
        SQLiteStore(
            ":memory:",
            tombstone_max_age=max_age,
            tombstone_max_per_collection=max_per_collection,
        )


async def test_sqlite_store_count_pruning_advances_min_sync_token() -> None:
    """Count-based auto-pruning keeps newest tombstones and invalidates older tokens."""
    store = SQLiteStore(
        ":memory:",
        tombstone_max_age=None,
        tombstone_max_per_collection=2,
    )
    coll = CollectionPath.parse("/work")
    await store.create_collection(coll, kind=CollectionKind.CALENDAR)

    for i in range(1, 5):
        p = ResourcePath.parse(f"/work/e{i}.ics")
        await store.save_resource(_res(p.canonical, f"uid-{i}", f"e-{i}"))
        await store.delete_resource(p)
    await store.save_resource(_res("/work/live.ics", "uid-live", "e-live"))

    # Deletions occurred at token_ids 2, 4, 6, 8; keeping newest 2 prunes 2 and 4 -> min_sync_token=4.
    async with store._acquire(write=False) as conn:
        async with conn.execute(
            "SELECT path, token_id FROM tombstones ORDER BY token_id"
        ) as cursor:
            remaining = await cursor.fetchall()
    assert [(r["path"], r["token_id"]) for r in remaining] == [
        ("/work/e3.ics", 6),
        ("/work/e4.ics", 8),
    ]

    for stale_seq in (0, 1, 2, 3):
        with pytest.raises(InvalidSyncTokenError):
            await store.get_changes_since(
                coll, sync_token=SyncToken.for_collection(coll, stale_seq).uri
            )

    boundary = await store.get_changes_since(
        coll, sync_token=SyncToken.for_collection(coll, 4).uri
    )
    assert boundary.deleted_hrefs == ["/work/e3.ics", "/work/e4.ics"]
    assert [r.path.canonical for r in boundary.changed] == ["/work/live.ics"]

    initial = await store.get_changes_since(coll, sync_token=None)
    assert [r.path.canonical for r in initial.changed] == ["/work/live.ics"]
    assert initial.deleted_hrefs == []
    await store.close()


async def test_sqlite_store_age_pruning_and_collection_scoping() -> None:
    """Explicit prune_tombstones removes aged rows and respects collection scope."""
    store = SQLiteStore(
        ":memory:",
        tombstone_max_age=timedelta(days=30),
        tombstone_max_per_collection=None,
    )
    work = CollectionPath.parse("/work")
    home = CollectionPath.parse("/home")
    await store.create_collection(work, kind=CollectionKind.CALENDAR)
    await store.create_collection(home, kind=CollectionKind.CALENDAR)

    for coll_path, name in (
        (work, "old1"),
        (work, "fresh"),
        (home, "old2"),
    ):
        p = f"{coll_path.canonical}/{name}.ics"
        await store.save_resource(_res(p, f"uid-{coll_path.canonical}-{name}"))
        await store.delete_resource(p)

    async with store._acquire(write=True) as conn:
        await conn.execute(
            "UPDATE tombstones SET deleted_at = '2020-01-01 00:00:00' "
            "WHERE path IN ('/work/old1.ics', '/home/old2.ics')"
        )

    assert await store.prune_tombstones("/work/") == 1
    assert await store.prune_tombstones() == 1
    assert await store.prune_tombstones("/nonexistent") == 0

    async with store._acquire(write=False) as conn:
        async with conn.execute("SELECT path FROM tombstones ORDER BY path") as cursor:
            remaining = await cursor.fetchall()
    assert [r["path"] for r in remaining] == ["/work/fresh.ics"]

    with pytest.raises(InvalidSyncTokenError):
        await store.get_changes_since(
            work, sync_token=SyncToken.for_collection(work, 1).uri
        )
    delta = await store.get_changes_since(
        work, sync_token=SyncToken.for_collection(work, 2).uri
    )
    assert delta.deleted_hrefs == ["/work/fresh.ics"]
    with pytest.raises(InvalidSyncTokenError):
        await store.get_changes_since(
            home, sync_token=SyncToken.for_collection(home, 1).uri
        )
    home_delta = await store.get_changes_since(
        home, sync_token=SyncToken.for_collection(home, 2).uri
    )
    assert home_delta.deleted_hrefs == []
    await store.close()


@pytest.mark.parametrize(
    ("max_per_collection", "tombstones"),
    [
        (
            1,
            [
                ("/work/e1.ics", 2, "2020-01-01 00:00:00"),
                ("/work/e2.ics", 4, "2099-01-01 00:00:00"),
                ("/work/e3.ics", 6, "2099-01-01 00:00:00"),
            ],
        ),
        (
            2,
            [
                ("/work/e1.ics", 2, "2020-01-01 00:00:00"),
                ("/work/e2.ics", 4, "2020-01-01 00:00:00"),
                ("/work/e3.ics", 6, "2099-01-01 00:00:00"),
            ],
        ),
        (
            None,
            [
                ("/work/e1.ics", 2, "2099-01-01 00:00:00"),
                ("/work/e2.ics", 4, "2020-01-01 00:00:00"),
                ("/work/e3.ics", 6, "2099-01-01 00:00:00"),
            ],
        ),
    ],
    ids=["count-stricter", "age-stricter", "clock-skew"],
)
async def test_sqlite_store_combined_age_and_count_limits_use_max_cutoff(
    max_per_collection: int | None,
    tombstones: list[tuple[str, int, str]],
) -> None:
    """Pruning advances to the strictest cutoff across count, age, and clock skew."""
    store = SQLiteStore(
        ":memory:",
        tombstone_max_age=timedelta(days=30),
        tombstone_max_per_collection=max_per_collection,
    )
    coll = CollectionPath.parse("/work")
    await store.create_collection(coll, kind=CollectionKind.CALENDAR)
    async with store._acquire(write=True) as conn:
        await conn.execute(
            "UPDATE collections SET sync_token_counter = 6 WHERE path = '/work'"
        )
        await conn.executemany(
            "INSERT INTO tombstones (collection_path, path, token_id, deleted_at) "
            "VALUES ('/work', ?, ?, ?)",
            tombstones,
        )
    assert await store.prune_tombstones(coll) == 2
    with pytest.raises(InvalidSyncTokenError):
        await store.get_changes_since(
            coll, sync_token=SyncToken.for_collection(coll, 3).uri
        )
    assert (
        await store.get_changes_since(
            coll, sync_token=SyncToken.for_collection(coll, 4).uri
        )
    ).deleted_hrefs == ["/work/e3.ics"]
    await store.close()


async def test_sqlite_store_disabled_tombstone_retention_keeps_all() -> None:
    """Passing None for both limits disables automatic and explicit pruning."""
    store = SQLiteStore(
        ":memory:",
        tombstone_max_age=None,
        tombstone_max_per_collection=None,
    )
    coll = CollectionPath.parse("/work")
    await store.create_collection(coll, kind=CollectionKind.CALENDAR)
    await store.save_resource(_res("/work/old.ics", "uid-old"))
    await store.delete_resource("/work/old.ics")

    async with store._acquire(write=True) as conn:
        await conn.execute("UPDATE tombstones SET deleted_at = '2000-01-01 00:00:00'")

    assert await store.prune_tombstones() == 0
    delta = await store.get_changes_since(
        coll, sync_token=SyncToken.for_collection(coll, 0).uri
    )
    assert delta.deleted_hrefs == ["/work/old.ics"]
    await store.close()


async def test_sqlite_store_paginated_initial_sync_after_pruning() -> None:
    """Initial sync with limit paginates when safe and raises SyncLimitError when blocked by pruning."""
    store = SQLiteStore(
        ":memory:",
        tombstone_max_age=None,
        tombstone_max_per_collection=1,
    )
    coll = CollectionPath.parse("/work")
    await store.create_collection(coll, kind=CollectionKind.CALENDAR)
    await store.save_resource(_res("/work/old1.ics", "uid-old1"))  # token_id = 1
    await store.save_resource(_res("/work/tmp1.ics", "uid-tmp1"))  # token_id = 2
    await store.delete_resource("/work/tmp1.ics")  # token_id = 3
    await store.save_resource(_res("/work/tmp2.ics", "uid-tmp2"))  # token_id = 4
    await store.delete_resource("/work/tmp2.ics")  # token_id = 5 -> prunes 3, min=3
    await store.save_resource(_res("/work/new1.ics", "uid-new1"))  # token_id = 6

    # next_tid (6) > min_sync_token (3): paginates cleanly using floor token 3.
    page1 = await store.get_changes_since(coll, sync_token=None, limit=1)
    assert page1.has_more is True
    assert [r.path.canonical for r in page1.changed] == ["/work/old1.ics"]
    assert page1.deleted_hrefs == []
    assert page1.sync_token == SyncToken.for_collection(coll, 3).uri

    page2 = await store.get_changes_since(coll, sync_token=page1.sync_token, limit=1)
    assert page2.has_more is True
    assert page2.deleted_hrefs == ["/work/tmp2.ics"]
    assert page2.changed == []

    page3 = await store.get_changes_since(coll, sync_token=page2.sync_token, limit=1)
    assert page3.has_more is False
    assert [r.path.canonical for r in page3.changed] == ["/work/new1.ics"]
    assert page3.deleted_hrefs == []

    # When >= 2 surviving resources predate min_sync_token, limit=1 cannot truncate safely (RFC 6578 §3.7).
    await store.save_resource(_res("/work/tmp3.ics", "uid-tmp3"))  # token_id = 7
    await store.delete_resource("/work/tmp3.ics")  # token_id = 8 -> prunes 5, min=5
    await store.save_resource(_res("/work/tmp4.ics", "uid-tmp4"))  # token_id = 9
    await store.delete_resource("/work/tmp4.ics")  # token_id = 10 -> prunes 8, min=8
    with pytest.raises(SyncLimitError):
        await store.get_changes_since(coll, sync_token=None, limit=1)
    await store.close()


async def test_sqlite_store_shadowed_tombstones_cleared_on_write_and_move() -> None:
    """Recreate, copy, and same-collection move clear shadowed tombstones without advancing min_sync_token."""
    store = SQLiteStore(
        ":memory:",
        tombstone_max_age=None,
        tombstone_max_per_collection=1,
    )
    coll = CollectionPath.parse("/work")
    await store.create_collection(coll, kind=CollectionKind.CALENDAR)
    await store.save_resource(_res("/work/a.ics", "uid-a"))
    await store.delete_resource("/work/a.ics")
    await store.save_resource(_res("/work/b.ics", "uid-b"))

    # Moving b.ics onto previously deleted a.ics clears a.ics's tombstone before deleting b.ics.
    await store.move_resource("/work/b.ics", "/work/a.ics")
    delta = await store.get_changes_since(
        coll, sync_token=SyncToken.for_collection(coll, 0).uri
    )
    assert [r.path.canonical for r in delta.changed] == ["/work/a.ics"]
    assert delta.deleted_hrefs == ["/work/b.ics"]

    # Recreating b.ics and copying to c.ics clear b.ics's tombstone.
    await store.save_resource(_res("/work/b.ics", "uid-b-new"))
    async with store._acquire(write=False) as conn:
        async with conn.execute("SELECT COUNT(*) FROM tombstones") as cursor:
            row = await cursor.fetchone()
        assert row is not None
        assert row[0] == 0

    other = CollectionPath.parse("/other")
    await store.create_collection(other, kind=CollectionKind.CALENDAR)
    await store.save_resource(_res("/other/c.ics", "uid-c"))
    await store.delete_resource("/other/c.ics")
    await store.copy_resource("/work/b.ics", "/other/c.ics")
    async with store._acquire(write=False) as conn:
        async with conn.execute("SELECT COUNT(*) FROM tombstones") as cursor:
            row = await cursor.fetchone()
        assert row is not None
        assert row[0] == 0
    await store.close()


async def test_sqlite_store_upgrades_legacy_db_missing_min_sync_token(
    tmp_path: Path,
) -> None:
    """Opening a pre-existing DB without collections.min_sync_token upgrades it in place."""
    db_file = tmp_path / "legacy.db"
    raw = sqlite3.connect(db_file)
    raw.executescript(
        """
        CREATE TABLE collections (
            path TEXT PRIMARY KEY,
            sync_token_counter INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE tombstones (
            collection_path TEXT NOT NULL,
            path TEXT NOT NULL,
            token_id INTEGER NOT NULL,
            deleted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (collection_path, path)
        );
        INSERT INTO collections (path, sync_token_counter) VALUES ('/work', 2);
        INSERT INTO tombstones (collection_path, path, token_id, deleted_at)
        VALUES ('/work', '/work/old.ics', 2, '2020-01-01 00:00:00');
        """
    )
    raw.commit()
    raw.close()

    store = SQLiteStore(
        db_file,
        tombstone_max_age=timedelta(days=30),
        tombstone_max_per_collection=None,
    )
    assert await store.prune_tombstones() == 1
    with pytest.raises(InvalidSyncTokenError):
        await store.get_changes_since(
            "/work", sync_token=SyncToken.for_collection("/work", 1).uri
        )
    assert (
        await store.get_changes_since(
            "/work", sync_token=SyncToken.for_collection("/work", 2).uri
        )
    ).deleted_hrefs == []
    assert await store.get_collection_kind("/work") == CollectionKind.CALENDAR
    assert store._tx_var.get() is None
    await store.close()
    with contextlib.closing(sqlite3.connect(db_file)) as check:
        assert check.execute("PRAGMA user_version").fetchone()[0] == 5


async def test_sqlite_store_delete_collection_persists_across_reconnect(
    tmp_path: Path,
) -> None:
    """delete_collection commits collection and metadata removal durably across reopen."""
    db_file = tmp_path / "delete_collection.db"
    tag = PropertyTag("http://example.com/ns", "color")

    store = SQLiteStore(db_file)
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    await store.create_collection("/keep", kind=CollectionKind.CALENDAR)
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/ev.ics"),
            etag="e1",
            ics_data=SAMPLE_ICS_1,
            uid="ev-1",
        )
    )
    await store.set_properties("/work", {tag: "red"})
    await store.set_acl("/work/ev.ics", '[{"acl":1}]')
    assert await store.delete_collection("/work/") is True
    assert store._tx_var.get() is None
    await store.close()

    reopened = SQLiteStore(db_file)
    try:
        assert await reopened.list_collections() == [CollectionPath.parse("/keep")]
        assert await reopened.collection_exists("/work") is False
        assert await reopened.get_resource("/work/ev.ics") is None
        assert await reopened.get_properties("/work") == {}
        assert await reopened.get_acl("/work/ev.ics") is None
    finally:
        await reopened.close()


async def test_sqlite_store_memory_gc_closes_without_resource_warning() -> None:
    """Unclosed :memory: SQLiteStore closes its sqlite3 connection on GC without ResourceWarning."""
    store = SQLiteStore(":memory:")
    await store.create_collection("/cal", kind=CollectionKind.CALENDAR)
    assert store._mem_conn is not None
    raw_conn = store._mem_conn._connection
    assert raw_conn is not None
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        del store
        gc.collect()
    with pytest.raises(sqlite3.ProgrammingError):
        raw_conn.execute("SELECT 1")
    resource_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
    assert resource_warnings == []


async def test_inline_memory_connection_contract_and_cross_thread_stop() -> None:
    """In-thread :memory: connection honors await, cursor, close, and cross-thread stop()."""
    store = SQLiteStore(":memory:")
    try:
        async with store.acquire_connection(write=False) as conn:
            awaited = await conn
            assert awaited is conn
            async with conn.execute("SELECT 1") as cur:
                row = await cur.fetchone()
            assert row is not None and row[0] == 1
        mem_conn = store._mem_conn
        assert mem_conn is not None
        await asyncio.to_thread(mem_conn.stop)
        with pytest.raises(ValueError, match="no active connection"):
            await mem_conn.execute("SELECT 1")
    finally:
        store._mem_conn = None
        await store.close()


async def test_sqlite_store_transaction_guards() -> None:
    """Reject write-in-read nesting, cross-task sharing, and close() inside a transaction."""
    store = SQLiteStore(":memory:")
    try:
        await store.create_collection("/work", kind=CollectionKind.CALENDAR)

        async with store.transaction(write=False):
            with pytest.raises(RuntimeError, match="read-only"):
                async with store.transaction(write=True):
                    pass

            with pytest.raises(RuntimeError, match="active transaction"):
                await store.close()

            async def child() -> None:
                await store.collection_exists("/work")

            with pytest.raises(RuntimeError, match="concurrent tasks"):
                await asyncio.create_task(child())
    finally:
        await store.close()


async def test_sqlite_store_concurrent_wal_read_during_active_write(
    tmp_path: Path,
) -> None:
    """File-backed WAL store allows concurrent reads while a write transaction is open."""
    store = SQLiteStore(tmp_path / "wal_concurrent.db")
    write_started = asyncio.Event()
    release_write = asyncio.Event()

    async def hold_write() -> None:
        async with store.transaction(write=True):
            await store.create_collection("/uncommitted", kind=CollectionKind.CALENDAR)
            write_started.set()
            await release_write.wait()

    try:
        await store.create_collection("/committed", kind=CollectionKind.CALENDAR)
        write_task = asyncio.create_task(hold_write())
        await write_started.wait()

        # Reader runs concurrently on its own WAL connection and sees only committed state.
        assert await asyncio.wait_for(
            store.collection_exists("/committed"), timeout=2.0
        )
        assert (
            await asyncio.wait_for(store.collection_exists("/uncommitted"), timeout=2.0)
            is False
        )

        release_write.set()
        await write_task
        assert await store.collection_exists("/uncommitted") is True
    finally:
        release_write.set()
        await store.close()


async def test_sqlite_store_get_changes_since_snapshot_isolation(
    tmp_path: Path,
) -> None:
    """get_changes_since reads collections and resources from one WAL snapshot."""
    db_file = tmp_path / "wal_snapshot.db"
    orig_fetch_sync_page = sqlite_webdav_mod.fetch_sync_page

    async def _concurrent_fetch_sync_page(
        conn: aiosqlite.Connection,
        base_query: str,
        params: tuple[str | int, ...],
        coll_str: str,
        curr_token_str: str,
        limit: int | None,
        min_sync_token: int,
    ) -> tuple[list[sqlite3.Row], str, bool]:
        with contextlib.closing(sqlite3.connect(db_file, autocommit=True)) as writer:
            writer.execute(
                "UPDATE collections SET sync_token_counter = 2 WHERE path = '/work'"
            )
            writer.execute(
                "INSERT INTO resources (path, collection_path, etag, ics_data, uid, token_id) "
                "VALUES ('/work/e2.ics', '/work', 'e2', ?, 'uid-2', 2)",
                (SAMPLE_ICS_2,),
            )
        return await orig_fetch_sync_page(
            conn,
            base_query,
            params,
            coll_str,
            curr_token_str,
            limit,
            min_sync_token,
        )

    store = SQLiteStore(db_file)
    try:
        await store.create_collection("/work", kind=CollectionKind.CALENDAR)
        await store.save_resource(_res("/work/e1.ics", "uid-1", "e1"))

        with patch.object(
            sqlite_webdav_mod, "fetch_sync_page", _concurrent_fetch_sync_page
        ):
            changes = await store.get_changes_since("/work", sync_token=None)
        assert changes.sync_token == SyncToken.for_collection("/work", 1).uri
        assert [r.path.canonical for r in changes.changed] == ["/work/e1.ics"]
    finally:
        await store.close()

    plain = SQLiteStore(db_file)
    try:
        latest = await plain.get_changes_since("/work", sync_token=None)
        assert latest.sync_token == SyncToken.for_collection("/work", 2).uri
        assert [r.path.canonical for r in latest.changed] == [
            "/work/e1.ics",
            "/work/e2.ics",
        ]
    finally:
        await plain.close()


async def test_sqlite_store_write_transaction_acquires_begin_immediate(
    tmp_path: Path,
) -> None:
    """transaction(write=True) acquires the SQLite write lock before running queries."""
    db_file = tmp_path / "begin_immediate.db"
    store = SQLiteStore(db_file)
    try:
        await store.create_collection("/work", kind=CollectionKind.CALENDAR)
        async with store.transaction(write=True):
            with (
                contextlib.closing(
                    sqlite3.connect(db_file, timeout=0, autocommit=True)
                ) as other,
                pytest.raises(sqlite3.OperationalError, match="locked"),
            ):
                other.execute("BEGIN IMMEDIATE")
    finally:
        await store.close()


@pytest.mark.parametrize("use_file", [False, True], ids=["memory", "file"])
async def test_sqlite_store_failed_commit_rolls_back_cleanly(
    tmp_path: Path, use_file: bool
) -> None:
    """A failure during COMMIT rolls back so subsequent operations remain usable."""
    store = SQLiteStore(tmp_path / "deferred_fk.db" if use_file else ":memory:")
    try:
        async with store._acquire(write=True) as conn:
            await conn.execute("CREATE TABLE parent (id INTEGER PRIMARY KEY)")
            await conn.execute(
                "CREATE TABLE child ("
                "parent_id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED"
                ")"
            )

        with pytest.raises(sqlite3.IntegrityError):
            async with store._acquire(write=True) as conn:
                await conn.execute("INSERT INTO child (parent_id) VALUES (999)")

        await store.create_collection("/after", kind=CollectionKind.CALENDAR)
        assert await store.collection_exists("/after") is True
    finally:
        await store.close()


async def test_sqlite_store_cancel_during_blocked_begin_immediate(
    tmp_path: Path,
) -> None:
    """Cancelling while BEGIN IMMEDIATE waits on busy_timeout leaves the store clean."""
    db_file = tmp_path / "blocked_begin.db"
    store = SQLiteStore(db_file)
    try:
        await store.create_collection("/init", kind=CollectionKind.CALENDAR)
        assert len(store._idle_conns) == 1
        pooled_conn = store._idle_conns[0]
        loop = asyncio.get_running_loop()
        begin_started = asyncio.Event()

        def _on_sql(stmt: str) -> None:
            if stmt.strip().upper().startswith("BEGIN IMMEDIATE"):
                loop.call_soon_threadsafe(begin_started.set)

        await pooled_conn.set_trace_callback(_on_sql)
        blocker = sqlite3.connect(db_file, autocommit=True)
        try:
            blocker.execute("BEGIN IMMEDIATE")
            blocked_task = asyncio.create_task(
                store.create_collection("/blocked", kind=CollectionKind.CALENDAR)
            )
            await asyncio.wait_for(begin_started.wait(), timeout=2.0)
            blocked_task.cancel()
            blocker.execute("ROLLBACK")
            with pytest.raises(asyncio.CancelledError):
                await blocked_task
        finally:
            blocker.close()

        await store.create_collection("/after", kind=CollectionKind.CALENDAR)
        assert await store.collection_exists("/after") is True
    finally:
        await store.close()


@pytest.mark.parametrize("use_file", [False, True], ids=["memory", "file"])
async def test_sqlite_store_nested_write_savepoint_rollback(
    tmp_path: Path, use_file: bool
) -> None:
    """Caught failures in nested write transactions or multi-step writes roll back via SAVEPOINT."""
    store = SQLiteStore(tmp_path / "savepoint.db" if use_file else ":memory:")
    try:
        await store.create_collection("/work", kind=CollectionKind.CALENDAR)
        await store.save_resource(_res("/work/src.ics", "uid-src", "e1"))
        async with store._acquire(write=True) as conn:
            await conn.execute(
                """
                CREATE TRIGGER fail_dst_insert
                BEFORE INSERT ON resources
                WHEN NEW.path = '/work/dst.ics'
                BEGIN
                    SELECT RAISE(ABORT, 'simulated move failure');
                END;
                """
            )

        async with store.transaction(write=True):
            await store.create_collection("/outer-kept", kind=CollectionKind.CALENDAR)
            with pytest.raises(RuntimeError, match="inner-boom"):
                async with store.transaction(write=True):
                    await store.create_collection(
                        "/inner-rolled-back", kind=CollectionKind.CALENDAR
                    )
                    raise RuntimeError("inner-boom")

            # Caught multi-statement move failure must not lose /work/src.ics.
            with pytest.raises(sqlite3.IntegrityError, match="simulated move failure"):
                await store.move_resource("/work/src.ics", "/work/dst.ics")

        assert await store.collection_exists("/outer-kept") is True
        assert await store.collection_exists("/inner-rolled-back") is False
        assert await store.get_resource("/work/src.ics") is not None
        assert await store.get_resource("/work/dst.ics") is None
    finally:
        await store.close()


async def test_sqlite_store_file_pool_reuse_and_concurrent_close(
    tmp_path: Path,
) -> None:
    """File-backed store reuses idle connections and closes in-flight connections after close()."""
    store = SQLiteStore(tmp_path / "pool.db")
    tx_entered = asyncio.Event()
    release_tx = asyncio.Event()

    try:
        await store.create_collection("/a", kind=CollectionKind.CALENDAR)
        assert len(store._idle_conns) == 1
        first_conn = store._idle_conns[0]

        assert await store.collection_exists("/a") is True
        assert len(store._idle_conns) == 1
        assert store._idle_conns[0] is first_conn

        async def hold_tx() -> None:
            async with store.transaction(write=True):
                await store.create_collection(
                    "/in-flight", kind=CollectionKind.CALENDAR
                )
                tx_entered.set()
                await release_tx.wait()

        task = asyncio.create_task(hold_tx())
        await tx_entered.wait()
        await store.close()
        release_tx.set()
        await task

        # Stale connection from before close() must be closed rather than re-pooled.
        assert len(store._idle_conns) == 0
        assert await store.collection_exists("/in-flight") is True
    finally:
        release_tx.set()
        await store.close()


async def test_sqlite_store_child_task_after_parent_exits_transaction() -> None:
    """A child task spawned inside transaction() runs cleanly once the parent exits."""
    store = SQLiteStore(":memory:")
    parent_done = asyncio.Event()

    async def child() -> bool:
        await parent_done.wait()
        return await store.collection_exists("/parent")

    try:
        async with store.transaction(write=True):
            await store.create_collection("/parent", kind=CollectionKind.CALENDAR)
            child_task = asyncio.create_task(child())

        parent_done.set()
        assert await child_task is True
    finally:
        parent_done.set()
        await store.close()


async def test_sqlite_store_disabled_prune_skips_opening_connection() -> None:
    """prune_tombstones returns 0 without opening a connection when both limits are None."""
    store = SQLiteStore(
        ":memory:",
        tombstone_max_age=None,
        tombstone_max_per_collection=None,
    )
    assert await store.prune_tombstones() == 0
    assert store._mem_conn is None


async def test_sqlite_store_upgrades_db_with_min_sync_token_missing_kind(
    tmp_path: Path,
) -> None:
    """Opening a DB that has min_sync_token but lacks kind adds kind='calendar'."""
    db_file = tmp_path / "no_kind.db"
    raw = sqlite3.connect(db_file)
    raw.execute(
        """
        CREATE TABLE collections (
            path TEXT PRIMARY KEY,
            sync_token_counter INTEGER NOT NULL DEFAULT 0,
            min_sync_token INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    raw.execute("INSERT INTO collections (path, sync_token_counter) VALUES ('/cal', 0)")
    raw.commit()
    raw.close()

    store = SQLiteStore(db_file)
    assert await store.get_collection_kind("/cal") == CollectionKind.CALENDAR
    await store.create_collection("/plain", kind=CollectionKind.COLLECTION)
    assert await store.get_collection_kind("/plain") == CollectionKind.COLLECTION
    await store.close()
    with contextlib.closing(sqlite3.connect(db_file)) as check:
        assert check.execute("PRAGMA user_version").fetchone()[0] == 5


@pytest.mark.parametrize("use_file", [False, True], ids=["memory", "file"])
async def test_sqlite_store_initializes_schema_user_version(
    tmp_path: Path, use_file: bool
) -> None:
    """Fresh SQLiteStore databases initialize PRAGMA user_version to 5."""
    store = SQLiteStore(tmp_path / "fresh.db" if use_file else ":memory:")
    try:
        async with store._acquire(write=False) as conn:
            async with conn.execute("PRAGMA user_version") as cursor:
                row = await cursor.fetchone()
            assert row is not None
            assert row[0] == 5
    finally:
        await store.close()


async def test_sqlite_store_reopen_at_current_version_skips_write_lock(
    tmp_path: Path,
) -> None:
    """Reopening a DB already at the current user_version does not acquire a write lock."""
    db_file = tmp_path / "current_version.db"
    store = SQLiteStore(db_file)
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    await store.close()

    reopened = SQLiteStore(db_file)
    with contextlib.closing(sqlite3.connect(db_file, autocommit=True)) as writer:
        writer.execute("BEGIN IMMEDIATE")
        try:
            assert await asyncio.wait_for(
                reopened.collection_exists("/work"), timeout=1.0
            )
        finally:
            writer.execute("ROLLBACK")
    await reopened.close()


@pytest.mark.parametrize("version", [-1, 6, 99])
async def test_sqlite_store_rejects_invalid_or_future_user_version(
    tmp_path: Path, version: int
) -> None:
    """SQLiteStore refuses negative or newer schema versions without mutating the DB."""
    db_file = tmp_path / f"bad_version_{version}.db"
    with contextlib.closing(sqlite3.connect(db_file)) as raw, raw:
        raw.execute(f"PRAGMA user_version = {version}")
        raw.execute("CREATE TABLE sentinel (id INTEGER PRIMARY KEY)")

    store = SQLiteStore(db_file)
    try:
        with pytest.raises(RuntimeError, match=str(version)):
            await store.list_collections()
        with pytest.raises(RuntimeError, match=str(version)):
            await store.list_collections()
    finally:
        await store.close()

    with contextlib.closing(sqlite3.connect(db_file)) as check:
        assert check.execute("PRAGMA user_version").fetchone()[0] == version
        assert check.execute("PRAGMA journal_mode").fetchone()[0] == "delete"


async def test_migrate_schema_runs_multistep_upgrades_in_order() -> None:
    """Schema migration executes pending steps sequentially and stamps target user_version."""
    steps: list[str] = []

    async def migrate_v1(conn: aiosqlite.Connection) -> None:
        steps.append("v1")
        await conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY)")

    async def migrate_v2(conn: aiosqlite.Connection) -> None:
        steps.append("v2")
        await conn.execute(
            "ALTER TABLE items ADD COLUMN label TEXT NOT NULL DEFAULT ''"
        )
        await conn.execute("INSERT INTO items (id, label) VALUES (1, 'ok')")

    async with aiosqlite.connect(":memory:", autocommit=True) as conn:
        await migrate_schema(conn, 2, {2: migrate_v2, 1: migrate_v1})
        async with conn.execute("PRAGMA user_version") as cursor:
            assert (await cursor.fetchone()) == (2,)
        async with conn.execute("SELECT id, label FROM items") as cursor:
            assert await cursor.fetchall() == [(1, "ok")]
    assert steps == ["v1", "v2"]


async def test_migrate_schema_missing_step_rolls_back() -> None:
    """Missing intermediate migration raises RuntimeError and rolls back earlier steps."""

    async def migrate_v1(conn: aiosqlite.Connection) -> None:
        await conn.execute("CREATE TABLE step1 (id INTEGER PRIMARY KEY)")

    async def migrate_v3(conn: aiosqlite.Connection) -> None:
        await conn.execute("CREATE TABLE step3 (id INTEGER PRIMARY KEY)")

    async with aiosqlite.connect(":memory:", autocommit=True) as conn:
        with pytest.raises(RuntimeError, match="version 2"):
            await migrate_schema(conn, 3, {1: migrate_v1, 3: migrate_v3})
        async with conn.execute("PRAGMA user_version") as cursor:
            assert (await cursor.fetchone()) == (0,)
        async with conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ) as cursor:
            assert await cursor.fetchall() == []


async def test_migrate_schema_failure_rolls_back_executescript_and_version(
    tmp_path: Path,
) -> None:
    """A failure in a later step rolls back executescript DDL and user_version atomically."""
    db_file = tmp_path / "rollback.db"

    async def migrate_v1(conn: aiosqlite.Connection) -> None:
        await conn.executescript(
            "CREATE TABLE step1 (id INTEGER PRIMARY KEY);"
            "INSERT INTO step1 (id) VALUES (1);"
        )

    async def migrate_v2(conn: aiosqlite.Connection) -> None:
        raise RuntimeError("step 2 boom")

    async with aiosqlite.connect(db_file, autocommit=True) as conn:
        await conn.execute("PRAGMA journal_mode = WAL")
        with pytest.raises(RuntimeError, match="step 2 boom"):
            await migrate_schema(conn, 2, {1: migrate_v1, 2: migrate_v2})

    with contextlib.closing(sqlite3.connect(db_file)) as check:
        assert check.execute("PRAGMA user_version").fetchone()[0] == 0
        assert (
            check.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
            == []
        )


async def test_sqlite_store_and_principal_store_concurrent_shared_upgrade(
    tmp_path: Path,
) -> None:
    """SQLiteStore and SQLitePrincipalStore concurrently upgrade one shared WAL DB cleanly."""
    db_file = tmp_path / "shared_legacy.db"
    with contextlib.closing(sqlite3.connect(db_file)) as raw, raw:
        raw.execute("PRAGMA journal_mode = WAL")
        raw.execute(
            "CREATE TABLE collections ("
            "path TEXT PRIMARY KEY, sync_token_counter INTEGER NOT NULL DEFAULT 0)"
        )
        raw.execute(
            "INSERT INTO collections (path, sync_token_counter) VALUES ('/work', 2)"
        )

    cal_store = SQLiteStore(db_file)
    principal_store = SQLitePrincipalStore(db_file)
    try:
        alice = PrincipalInfo(
            user_id="alice",
            principal_path="/principals/alice/",
            calendar_home_path="/alice/",
            email="mailto:alice@example.com",
        )
        await asyncio.gather(
            cal_store.get_collection_kind("/work"),
            principal_store.add_principal(alice),
        )
        assert await cal_store.get_collection_kind("/work") == CollectionKind.CALENDAR
        assert await principal_store.get_principal("alice") == alice
    finally:
        await cal_store.close()
        await principal_store.close()

    with contextlib.closing(sqlite3.connect(db_file)) as check:
        assert check.execute("PRAGMA user_version").fetchone()[0] == 5


async def test_sqlite_wal_survives_initial_read_rollback(tmp_path: Path) -> None:
    """WAL mode persists even when the very first operation on a fresh DB rolls back."""
    db_file = tmp_path / "wal_rollback.db"
    principal_store = SQLitePrincipalStore(db_file)
    cal_store = SQLiteStore(db_file)
    try:
        with pytest.raises(KeyError):
            await principal_store.get_principal("alice")
        alice = PrincipalInfo(
            user_id="alice",
            principal_path="/principals/alice/",
            calendar_home_path="/",
            email="mailto:alice@example.com",
        )
        await principal_store.add_principal(alice)
        async with cal_store.transaction(write=False):
            assert await principal_store.get_principal("alice") == alice
    finally:
        await cal_store.close()
        await principal_store.close()

    with contextlib.closing(sqlite3.connect(db_file)) as check:
        assert check.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


async def test_sqlite_store_concurrent_open_enables_wal_without_busy_error(
    tmp_path: Path,
) -> None:
    """Multiple uninitialized SQLiteStores opening one fresh DB concurrently enable WAL cleanly."""
    db_file = tmp_path / "concurrent_init.db"
    stores = [SQLiteStore(db_file) for _ in range(6)]
    try:
        await asyncio.gather(
            *(
                store.create_collection(f"/c{idx}", kind=CollectionKind.COLLECTION)
                for idx, store in enumerate(stores)
            )
        )
        assert await stores[0].list_collections() == [
            CollectionPath(path=f"/c{idx}") for idx in range(6)
        ]
    finally:
        await asyncio.gather(*(store.close() for store in stores))

    with contextlib.closing(sqlite3.connect(db_file)) as check:
        assert check.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


async def _seed_delete_mode_db(db_file: Path) -> None:
    """Create a populated SQLiteStore database and downgrade it to DELETE journal mode."""
    seed = SQLiteStore(db_file)
    await seed.create_collection("/work", kind=CollectionKind.CALENDAR)
    await seed.close()
    with contextlib.closing(sqlite3.connect(db_file, autocommit=True)) as raw:
        assert raw.execute("PRAGMA journal_mode = DELETE").fetchone() == ("delete",)


async def test_sqlite_store_init_retries_wal_until_writer_releases(
    tmp_path: Path,
) -> None:
    """Initializing a delete-mode DB retries immediate SQLITE_BUSY until the writer finishes."""
    db_file = tmp_path / "wal_wait.db"
    await _seed_delete_mode_db(db_file)

    store = SQLiteStore(db_file)
    init_task: asyncio.Task[bool] | None = None
    try:
        with contextlib.closing(sqlite3.connect(db_file, autocommit=True)) as blocker:
            blocker.execute("BEGIN IMMEDIATE")
            init_task = asyncio.create_task(store.collection_exists("/work"))
            # Exceed SQLite's immediate 0ms SQLITE_BUSY return before releasing the writer.
            await asyncio.sleep(0.05)
            assert not init_task.done()
            blocker.execute("ROLLBACK")
            assert await asyncio.wait_for(init_task, timeout=2.0) is True
    finally:
        if init_task is not None and not init_task.done():
            init_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await init_task
        await store.close()

    with contextlib.closing(sqlite3.connect(db_file)) as check:
        assert check.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


async def test_sqlite_store_init_wal_retry_raises_after_busy_timeout(
    tmp_path: Path,
) -> None:
    """Initializing a delete-mode DB raises OperationalError once the WAL retry budget expires."""
    db_file = tmp_path / "wal_timeout.db"
    await _seed_delete_mode_db(db_file)

    store = SQLiteStore(db_file)
    try:
        with contextlib.closing(sqlite3.connect(db_file, autocommit=True)) as blocker:
            blocker.execute("BEGIN IMMEDIATE")
            start = time.monotonic()
            with (
                patch.object(sqlite_base_mod, "_BUSY_TIMEOUT_MS", 50),
                pytest.raises(sqlite3.OperationalError, match="locked") as exc_info,
            ):
                await store.collection_exists("/work")
            assert time.monotonic() - start >= 0.05
            assert exc_info.value.sqlite_errorcode == sqlite3.SQLITE_BUSY
    finally:
        await store.close()


async def test_principal_store_first_upgrades_legacy_collections_db(
    tmp_path: Path,
) -> None:
    """Opening SQLitePrincipalStore first upgrades legacy collections columns before SQLiteStore opens."""
    db_file = tmp_path / "principal_first_legacy.db"
    with contextlib.closing(sqlite3.connect(db_file)) as raw, raw:
        raw.execute(
            "CREATE TABLE collections ("
            "path TEXT PRIMARY KEY, sync_token_counter INTEGER NOT NULL DEFAULT 0)"
        )
        raw.execute(
            "INSERT INTO collections (path, sync_token_counter) VALUES ('/work', 2)"
        )

    principal_store = SQLitePrincipalStore(db_file)
    try:
        with pytest.raises(KeyError):
            await principal_store.get_principal("missing")
    finally:
        await principal_store.close()

    with contextlib.closing(sqlite3.connect(db_file)) as check:
        assert check.execute("PRAGMA user_version").fetchone()[0] == 5

    cal_store = SQLiteStore(db_file)
    try:
        assert await cal_store.get_collection_kind("/work") == CollectionKind.CALENDAR
    finally:
        await cal_store.close()


async def test_sqlite_last_modified_populated_and_preserved_semantics() -> None:
    """updated_at populates last_modified across reads, stays put on identical upsert, and refreshes on change."""
    store = SQLiteStore(":memory:")
    try:
        coll = CollectionPath.parse("/work")
        archive = CollectionPath.parse("/archive")
        src = ResourcePath.parse("/work/ev.ics")
        dst = ResourcePath.parse("/archive/dst.ics")
        await store.create_collection(coll, kind=CollectionKind.CALENDAR)
        await store.create_collection(archive, kind=CollectionKind.CALENDAR)
        old_ts = "2020-01-02 03:04:05"
        ics_v1 = "BEGIN:VCALENDAR\r\nUID:lm-1\r\nSUMMARY:V1\r\nEND:VCALENDAR\r\n"
        ics_v2 = "BEGIN:VCALENDAR\r\nUID:lm-1\r\nSUMMARY:V2\r\nEND:VCALENDAR\r\n"

        await store.save_resource(
            CalendarResource(path=src, etag="e1", ics_data=ics_v1, uid="lm-1")
        )
        initial_sync = await store.get_changes_since(coll, sync_token=None)
        assert initial_sync.changed[0].last_modified is not None

        async with store._acquire(write=True) as conn:
            await conn.execute(
                "UPDATE resources SET updated_at = ? WHERE path = ?",
                (old_ts, src.canonical),
            )
        old_res = await store.get_resource(src)
        assert old_res is not None
        old_dt = old_res.last_modified
        assert old_dt is not None
        assert old_dt.year == 2020

        # Identical body/etag preserves updated_at (RFC 4918 §8.6).
        await store.save_resource(
            CalendarResource(path=src, etag="e1", ics_data=ics_v1, uid="lm-1")
        )
        same_res = await store.get_resource(src)
        assert same_res is not None
        assert same_res.last_modified == old_dt
        assert (await store.get_resources(coll))[0].last_modified == old_dt

        # Modified body refreshes updated_at (RFC 4918 §8.8).
        await store.save_resource(
            CalendarResource(path=src, etag="e2", ics_data=ics_v2, uid="lm-1")
        )
        updated_res = await store.get_resource(src)
        assert updated_res is not None
        assert updated_res.last_modified is not None
        assert updated_res.last_modified > old_dt
        delta_sync = await store.get_changes_since(
            coll, sync_token=initial_sync.sync_token
        )
        assert delta_sync.changed[0].last_modified == updated_res.last_modified

        # COPY overwrite with identical body preserves destination timestamp; different body refreshes it.
        await store.save_resource(
            CalendarResource(path=dst, etag="e2", ics_data=ics_v2, uid="lm-2")
        )
        async with store._acquire(write=True) as conn:
            await conn.execute(
                "UPDATE resources SET updated_at = ? WHERE path = ?",
                (old_ts, dst.canonical),
            )
        await store.copy_resource(src, dst, overwrite=True)
        copied_same = await store.get_resource(dst)
        assert copied_same is not None
        assert copied_same.last_modified == old_dt

        await store.save_resource(
            CalendarResource(path=src, etag="e3", ics_data=ics_v1, uid="lm-1")
        )
        await store.copy_resource(src, dst, overwrite=True)
        copied_changed = await store.get_resource(dst)
        assert copied_changed is not None
        assert copied_changed.last_modified is not None
        assert copied_changed.last_modified > old_dt

        # NULL updated_at is hydrated as None and healed on identical upsert.
        async with store._acquire(write=True) as conn:
            await conn.execute(
                "UPDATE resources SET updated_at = NULL WHERE path = ?",
                (src.canonical,),
            )
        null_res = await store.get_resource(src)
        assert null_res is not None
        assert null_res.last_modified is None
        await store.save_resource(
            CalendarResource(path=src, etag="e3", ics_data=ics_v1, uid="lm-1")
        )
        healed = await store.get_resource(src)
        assert healed is not None
        assert healed.last_modified is not None

        # MOVE to a new destination and DELETE+recreate both assign a fresh timestamp.
        async with store._acquire(write=True) as conn:
            await conn.execute(
                "UPDATE resources SET updated_at = ? WHERE path = ?",
                (old_ts, src.canonical),
            )
        moved_path = ResourcePath.parse("/work/moved.ics")
        await store.move_resource(src, moved_path, overwrite=False)
        moved = await store.get_resource(moved_path)
        assert moved is not None
        assert moved.last_modified is not None
        assert moved.last_modified > old_dt

        async with store._acquire(write=True) as conn:
            await conn.execute(
                "UPDATE resources SET updated_at = ? WHERE path = ?",
                (old_ts, moved_path.canonical),
            )
        assert await store.delete_resource(moved_path) is True
        await store.save_resource(
            CalendarResource(path=moved_path, etag="e3", ics_data=ics_v1, uid="lm-1")
        )
        recreated = await store.get_resource(moved_path)
        assert recreated is not None
        assert recreated.last_modified is not None
        assert recreated.last_modified > old_dt
    finally:
        await store.close()


async def test_sqlite_store_migrates_v2_to_v3_backfills_resource_metadata(
    tmp_path: Path,
) -> None:
    """Upgrading a v2 DB backfills content_type and UTF-8 content_length, leaving created_at NULL."""
    db_file = tmp_path / "v2_upgrade.db"
    multibyte_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:v2-1\r\nSUMMARY:Café 📅\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    old_ts = "2022-05-01 08:30:00"
    with contextlib.closing(sqlite3.connect(db_file)) as raw, raw:
        raw.execute(
            """
            CREATE TABLE collections (
                path TEXT PRIMARY KEY,
                sync_token_counter INTEGER NOT NULL DEFAULT 0,
                min_sync_token INTEGER NOT NULL DEFAULT 0,
                kind TEXT NOT NULL DEFAULT 'calendar' CHECK (kind IN ('calendar', 'collection'))
            )
            """
        )
        raw.execute(
            """
            CREATE TABLE resources (
                path TEXT PRIMARY KEY,
                collection_path TEXT NOT NULL,
                etag TEXT NOT NULL,
                ics_data TEXT NOT NULL,
                uid TEXT,
                token_id INTEGER NOT NULL DEFAULT 1,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(collection_path) REFERENCES collections(path) ON DELETE CASCADE
            )
            """
        )
        raw.execute(
            "INSERT INTO collections (path, sync_token_counter, kind) VALUES ('/work', 1, 'calendar')"
        )
        raw.execute(
            "INSERT INTO resources (path, collection_path, etag, ics_data, uid, token_id, updated_at) "
            "VALUES ('/work/ev.ics', '/work', 'e1', ?, 'v2-1', 1, ?)",
            (multibyte_ics, old_ts),
        )
        raw.execute("PRAGMA user_version = 2")

    store = SQLiteStore(db_file)
    try:
        res = await store.get_resource("/work/ev.ics")
        assert res is not None
        assert res.content_type == "text/calendar; charset=utf-8"
        assert res.content_length == len(multibyte_ics.encode("utf-8"))
        assert res.created_at is None
        assert res.last_modified is not None
        assert res.last_modified.strftime("%Y-%m-%d %H:%M:%S") == old_ts
    finally:
        await store.close()

    with contextlib.closing(sqlite3.connect(db_file)) as check:
        assert check.execute("PRAGMA user_version").fetchone()[0] == 5


async def test_sqlite_resource_metadata_overwrite_retype_sync_and_recreate() -> None:
    """Metadata strips LWS, preserves created_at on overwrite, refreshes updated_at on retype, and resets on recreate."""
    store = SQLiteStore(":memory:")
    try:
        coll = CollectionPath.parse("/work")
        src = ResourcePath.parse("/work/ev.ics")
        await store.create_collection(coll, kind=CollectionKind.CALENDAR)
        ics_v1 = "BEGIN:VCALENDAR\r\nUID:meta-1\r\nSUMMARY:Café\r\nEND:VCALENDAR\r\n"
        ics_v2 = (
            "BEGIN:VCALENDAR\r\nUID:meta-1\r\nSUMMARY:Café updated\r\nEND:VCALENDAR\r\n"
        )
        old_created = "2020-01-02 03:04:05"

        await store.save_resource(
            CalendarResource(
                path=src,
                etag="e1",
                ics_data=ics_v1,
                uid="meta-1",
                content_type=" \ttext/calendar; charset=utf-8\t ",
                content_length=999999,
            )
        )
        initial = await store.get_resource(src)
        assert initial is not None
        assert initial.content_type == "text/calendar; charset=utf-8"
        assert initial.content_length == len(ics_v1.encode("utf-8"))
        assert initial.created_at is not None

        async with store._acquire(write=True) as conn:
            await conn.execute(
                "UPDATE resources SET created_at = ?, updated_at = ? WHERE path = ?",
                (old_created, old_created, src.canonical),
            )
        src_res = await store.get_resource(src)
        assert src_res is not None
        old_dt = src_res.created_at
        assert old_dt is not None

        await store.save_resource(
            CalendarResource(
                path=src,
                etag="e2",
                ics_data=ics_v2,
                uid="meta-1",
                content_type="text/calendar; charset=utf-8",
            )
        )
        overwritten = await store.get_resource(src)
        assert overwritten is not None
        assert overwritten.created_at == old_dt
        assert overwritten.content_length == len(ics_v2.encode("utf-8"))
        assert overwritten.last_modified is not None
        assert overwritten.last_modified > old_dt

        async with store._acquire(write=True) as conn:
            await conn.execute(
                "UPDATE resources SET updated_at = ? WHERE path = ?",
                (old_created, src.canonical),
            )
        await store.save_resource(
            CalendarResource(
                path=src,
                etag="e2",
                ics_data=ics_v2,
                uid="meta-1",
                content_type="text/calendar",
            )
        )
        retyped = await store.get_resource(src)
        assert retyped is not None
        assert retyped.content_type == "text/calendar"
        assert retyped.created_at == old_dt
        assert retyped.last_modified is not None
        assert retyped.last_modified > old_dt

        sync = await store.get_changes_since(coll, sync_token=None)
        assert sync.changed[0].content_type == "text/calendar"
        assert sync.changed[0].content_length == len(ics_v2.encode("utf-8"))
        assert sync.changed[0].created_at == old_dt

        assert await store.delete_resource(src) is True
        await store.save_resource(
            CalendarResource(
                path=src,
                etag="e2",
                ics_data=ics_v2,
                uid="meta-1",
                content_type="text/calendar",
            )
        )
        recreated = await store.get_resource(src)
        assert recreated is not None
        assert recreated.created_at is not None
        assert recreated.created_at > old_dt
    finally:
        await store.close()


async def test_sqlite_resource_metadata_copy_and_move() -> None:
    """COPY re-initializes created_at (except single-resource Overwrite:T); MOVE preserves source created_at."""
    store = SQLiteStore(":memory:")
    try:
        coll = CollectionPath.parse("/work")
        archive = CollectionPath.parse("/archive")
        src = ResourcePath.parse("/work/ev.ics")
        dst = ResourcePath.parse("/archive/ev.ics")
        moved = ResourcePath.parse("/work/moved.ics")
        await store.create_collection(coll, kind=CollectionKind.CALENDAR)
        await store.create_collection(archive, kind=CollectionKind.CALENDAR)
        ics = "BEGIN:VCALENDAR\r\nUID:meta-cm\r\nSUMMARY:Café updated\r\nEND:VCALENDAR\r\n"
        old_created = "2020-01-02 03:04:05"
        dst_created = "2021-06-07 08:09:10"

        await store.save_resource(
            CalendarResource(
                path=src,
                etag="e1",
                ics_data=ics,
                uid="meta-cm",
                content_type="text/calendar",
            )
        )
        async with store._acquire(write=True) as conn:
            await conn.execute(
                "UPDATE resources SET created_at = ? WHERE path = ?",
                (old_created, src.canonical),
            )
        src_res = await store.get_resource(src)
        assert src_res is not None
        old_dt = src_res.created_at
        assert old_dt is not None

        await store.copy_resource(src, dst, overwrite=False)
        copied = await store.get_resource(dst)
        assert copied is not None
        assert copied.content_type == "text/calendar"
        assert copied.content_length == len(ics.encode("utf-8"))
        assert copied.created_at is not None
        assert copied.created_at > old_dt

        async with store._acquire(write=True) as conn:
            await conn.execute(
                "UPDATE resources SET created_at = ? WHERE path = ?",
                (dst_created, dst.canonical),
            )
        await store.copy_resource(src, dst, overwrite=True)
        copied_over = await store.get_resource(dst)
        assert copied_over is not None
        assert copied_over.created_at is not None
        assert copied_over.created_at.strftime("%Y-%m-%d %H:%M:%S") == dst_created

        await store.move_resource(src, dst, overwrite=True)
        moved_over = await store.get_resource(dst)
        assert moved_over is not None
        assert moved_over.content_type == "text/calendar"
        assert moved_over.created_at == old_dt

        copy_coll = CollectionPath.parse("/copy-cal")
        move_coll = CollectionPath.parse("/move-cal")
        await store.copy_collection(
            archive, copy_coll, depth="infinity", overwrite=False
        )
        copied_member = await store.get_resource("/copy-cal/ev.ics")
        assert copied_member is not None
        assert copied_member.created_at is not None
        assert copied_member.created_at > old_dt
        assert copied_member.content_type == "text/calendar"

        await store.move_collection(archive, move_coll, overwrite=False)
        moved_member = await store.get_resource("/move-cal/ev.ics")
        assert moved_member is not None
        assert moved_member.created_at == old_dt
        assert moved_member.content_type == "text/calendar"

        async with store._acquire(write=True) as conn:
            await conn.execute(
                "UPDATE resources SET created_at = NULL WHERE path = ?",
                (moved_member.path.canonical,),
            )
        await store.move_resource(moved_member.path, moved, overwrite=False)
        moved_null = await store.get_resource(moved)
        assert moved_null is not None
        assert moved_null.created_at is None
    finally:
        await store.close()


async def test_sqlite_store_paginated_sync_orders_by_token_id_with_exact_tokens() -> (
    None
):
    """SQLiteStore paginates in token_id order and emits exact SyncToken.for_collection URIs."""
    store = SQLiteStore(":memory:")
    try:
        coll = CollectionPath.parse("/work")
        await store.create_collection(coll, kind=CollectionKind.CALENDAR)

        for name, uid in (("z.ics", "uid-z"), ("m.ics", "uid-m"), ("a.ics", "uid-a")):
            await store.save_resource(
                CalendarResource(
                    path=ResourcePath.parse(f"/work/{name}"),
                    etag=f"etag-{name}",
                    ics_data=f"BEGIN:VCALENDAR\nUID:{uid}\nEND:VCALENDAR",
                    uid=uid,
                )
            )

        init_p1 = await store.get_changes_since(coll, sync_token=None, limit=1)
        assert [r.href for r in init_p1.changed] == ["/work/z.ics"]
        assert init_p1.deleted_hrefs == []
        assert init_p1.has_more is True
        assert init_p1.sync_token == SyncToken.for_collection(coll, 1).uri

        init_p2 = await store.get_changes_since(
            coll, sync_token=init_p1.sync_token, limit=1
        )
        assert [r.href for r in init_p2.changed] == ["/work/m.ics"]
        assert init_p2.deleted_hrefs == []
        assert init_p2.has_more is True
        assert init_p2.sync_token == SyncToken.for_collection(coll, 2).uri

        init_p3 = await store.get_changes_since(
            coll, sync_token=init_p2.sync_token, limit=1
        )
        assert [r.href for r in init_p3.changed] == ["/work/a.ics"]
        assert init_p3.deleted_hrefs == []
        assert init_p3.has_more is False
        assert init_p3.sync_token == SyncToken.for_collection(coll, 3).uri

        # Non-alphabetical delta mutations: modify z (4), delete m (5), add b (6)
        await store.save_resource(
            CalendarResource(
                path=ResourcePath.parse("/work/z.ics"),
                etag="etag-z-v2",
                ics_data="BEGIN:VCALENDAR\nUID:uid-z\nSUMMARY:Updated\nEND:VCALENDAR",
                uid="uid-z",
            )
        )
        assert await store.delete_resource(ResourcePath.parse("/work/m.ics")) is True
        await store.save_resource(
            CalendarResource(
                path=ResourcePath.parse("/work/b.ics"),
                etag="etag-b",
                ics_data="BEGIN:VCALENDAR\nUID:uid-b\nEND:VCALENDAR",
                uid="uid-b",
            )
        )

        delta_p1 = await store.get_changes_since(
            coll, sync_token=init_p3.sync_token, limit=2
        )
        assert [r.href for r in delta_p1.changed] == ["/work/z.ics"]
        assert delta_p1.deleted_hrefs == ["/work/m.ics"]
        assert delta_p1.has_more is True
        assert delta_p1.sync_token == SyncToken.for_collection(coll, 5).uri

        delta_p2 = await store.get_changes_since(
            coll, sync_token=delta_p1.sync_token, limit=2
        )
        assert [r.href for r in delta_p2.changed] == ["/work/b.ics"]
        assert delta_p2.deleted_hrefs == []
        assert delta_p2.has_more is False
        assert delta_p2.sync_token == SyncToken.for_collection(coll, 6).uri

        delta_done = await store.get_changes_since(
            coll, sync_token=delta_p2.sync_token, limit=2
        )
        assert delta_done.changed == []
        assert delta_done.deleted_hrefs == []
        assert delta_done.has_more is False
        assert delta_done.sync_token == SyncToken.for_collection(coll, 6).uri
    finally:
        await store.close()


async def test_sqlite_store_rejects_unissued_future_and_missing_seq0_tokens() -> None:
    """SQLiteStore rejects future sequence tokens and seq=0 tokens for non-existent collections."""
    store = SQLiteStore(":memory:")
    try:
        coll_work = CollectionPath.parse("/work/")
        missing_coll = CollectionPath.parse("/nonexistent/")
        await store.create_collection(coll_work, kind=CollectionKind.CALENDAR)

        with pytest.raises(InvalidSyncTokenError):
            await store.get_changes_since(
                coll_work, sync_token=SyncToken.for_collection(coll_work, 999).uri
            )
        with pytest.raises(InvalidSyncTokenError):
            await store.get_changes_since(
                missing_coll, sync_token=SyncToken.for_collection(missing_coll, 0).uri
            )
    finally:
        await store.close()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode semantics")
async def test_sqlite_store_creates_db_with_owner_only_0o600_mode(
    tmp_path: Path,
) -> None:
    """New file-backed SQLite databases are created with 0o600 owner-only permissions."""
    db_path = tmp_path / "private.db"
    store = SQLiteStore(db_path)
    try:
        await store.create_collection(
            CollectionPath("/work"), kind=CollectionKind.CALENDAR
        )
        assert db_path.stat().st_mode & 0o777 == 0o600
    finally:
        await store.close()


async def test_sqlite_principal_store_hydrates_across_in_chunks(tmp_path: Path) -> None:
    """_hydrate_principals batches IN (...) queries when principals exceed SQLITE_IN_CHUNK_SIZE."""
    p_store = SQLitePrincipalStore(tmp_path / "principals.db")
    try:
        for i in range(5):
            await p_store.add_principal(
                PrincipalInfo(
                    user_id=f"u{i}",
                    principal_path=f"/principals/u{i}/",
                    calendar_home_path=f"/u{i}/",
                    email=f"mailto:u{i}@example.com",
                    alternate_uris=(f"urn:uuid:u{i}",),
                    group_members=("/principals/u0/",) if i == 4 else (),
                )
            )
        with patch.object(sp_mod, "SQLITE_IN_CHUNK_SIZE", 2):
            principals = await p_store.list_principals()
        assert len(principals) == 5
        by_id = {p.user_id: p for p in principals}
        assert by_id["u3"].alternate_uris == ("urn:uuid:u3",)
        assert by_id["u4"].group_members == ("/principals/u0/",)
    finally:
        await p_store.close()


async def test_sqlite_store_migrates_v3_to_v4_and_persists_binary_body(
    tmp_path: Path,
) -> None:
    """Opening a v3 DB upgrades user_version to 4 and supports raw binary resources in ordinary collections."""
    db_file = tmp_path / "v3_to_v4.db"
    with contextlib.closing(sqlite3.connect(db_file)) as raw, raw:
        raw.executescript(
            (Path(sqlite_mod.__file__).parent / "schema.sql").read_text("utf-8")
        )
        raw.execute(
            "ALTER TABLE resources "
            "ADD COLUMN content_type TEXT NOT NULL DEFAULT 'text/calendar; charset=utf-8'"
        )
        raw.execute("ALTER TABLE resources ADD COLUMN content_length INTEGER")
        raw.execute("ALTER TABLE resources ADD COLUMN created_at TIMESTAMP")
        raw.execute(
            "INSERT INTO collections (path, sync_token_counter, kind) "
            "VALUES ('/legacy', 1, 'calendar')"
        )
        raw.execute(
            "INSERT INTO resources "
            "(path, collection_path, etag, ics_data, uid, token_id, content_type, content_length) "
            "VALUES ('/legacy/ev.ics', '/legacy', 'leg-1', 'BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n', 'leg-uid', 1, 'text/calendar', 32)"
        )
        raw.execute("PRAGMA user_version = 3")

    store = SQLiteStore(db_file)
    try:
        plain = CollectionPath.parse("/plain")
        cal = CollectionPath.parse("/cal")
        await store.create_collection(plain, kind=CollectionKind.COLLECTION)
        await store.create_collection(cal, kind=CollectionKind.CALENDAR)
        raw_png = b"\x89PNG\r\n\x1a\n\x00\xff\xfe"

        # Pre-existing v3 row (body IS NULL) remains readable and copyable to an ordinary collection.
        legacy_out = bytearray()
        async for chunk in store.open_read(ResourcePath.parse("/legacy/ev.ics")):
            legacy_out.extend(chunk)
        assert bytes(legacy_out) == b"BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n"
        await store.copy_resource(
            ResourcePath.parse("/legacy/ev.ics"),
            ResourcePath.parse("/plain/from-legacy.ics"),
        )

        async def _chunks(data: bytes) -> AsyncIterator[bytes]:
            yield data

        png_path = ResourcePath.parse("/plain/img.png")
        meta = await store.write_resource(
            png_path, _chunks(raw_png), content_type="image/png"
        )
        assert meta.content_type == "image/png"
        assert meta.content_length == len(raw_png)

        # Identical overwrite preserves updated_at; changed body refreshes it.
        old_ts = "2020-01-02 03:04:05"
        async with store._acquire(write=True) as conn:
            await conn.execute(
                "UPDATE resources SET updated_at = ? WHERE path = ?",
                (old_ts, png_path.canonical),
            )
        same_meta = await store.write_resource(
            png_path, _chunks(raw_png), content_type="image/png"
        )
        assert same_meta.last_modified is not None
        assert same_meta.last_modified.strftime("%Y-%m-%d %H:%M:%S") == old_ts

        # Copying/moving an ordinary collection preserves binary member bytes verbatim.
        await store.copy_collection(
            plain, CollectionPath.parse("/plain-copy"), depth="infinity"
        )
        copied_data = bytearray()
        async for chunk in store.open_read(
            ResourcePath.parse("/plain-copy/img.png"), start=4, end=11
        ):
            copied_data.extend(chunk)
        assert bytes(copied_data) == raw_png[4:11]

        # Moving invalid UTF-8 bytes into a calendar fails without deleting source.
        with pytest.raises(ValueError, match="UTF-8"):
            await store.move_resource(png_path, ResourcePath.parse("/cal/img.ics"))
        assert await store.get_resource_meta(png_path) is not None

        # Duplicate UID move into a calendar raises ValueError matching FilesystemStore.
        leg_ics = (
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            b"BEGIN:VEVENT\r\nUID:leg-uid\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
        dup_src = ResourcePath.parse("/plain/dup.ics")
        await store.write_resource(
            dup_src, _chunks(leg_ics), content_type="text/calendar"
        )
        with pytest.raises(ValueError, match="Duplicate UID"):
            await store.move_resource(dup_src, ResourcePath.parse("/legacy/dup.ics"))
        assert await store.get_resource_meta(dup_src) is not None
    finally:
        await store.close()

    with contextlib.closing(sqlite3.connect(db_file)) as check:
        assert check.execute("PRAGMA user_version").fetchone()[0] == 5


async def test_sqlite_ordinary_collection_copy_from_calendar_normalizes_for_put() -> (
    None
):
    """COPY from calendar to ordinary collection uses canonical body storage so identical PUT keeps updated_at."""
    store = SQLiteStore(":memory:")
    try:
        cal = CollectionPath.parse("/cal")
        plain = CollectionPath.parse("/plain")
        await store.create_collection(cal, kind=CollectionKind.CALENDAR)
        await store.create_collection(plain, kind=CollectionKind.COLLECTION)
        ics = (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VEVENT\r\nUID:norm-1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
        raw = ics.encode("utf-8")

        async def _chunks(data: bytes) -> AsyncIterator[bytes]:
            yield data

        src = ResourcePath.parse("/cal/ev.ics")
        dst = ResourcePath.parse("/plain/ev.ics")
        await store.write_resource(src, _chunks(raw), content_type="text/calendar")
        await store.copy_resource(src, dst)

        old_ts = "2020-01-02 03:04:05"
        async with store._acquire(write=True) as conn:
            await conn.execute(
                "UPDATE resources SET updated_at = ? WHERE path = ?",
                (old_ts, dst.canonical),
            )
        after_put = await store.write_resource(
            dst, _chunks(raw), content_type="text/calendar; charset=utf-8"
        )
        assert after_put.last_modified is not None
        assert after_put.last_modified.strftime("%Y-%m-%d %H:%M:%S") == old_ts

        # Round-trip back into a calendar decodes body and restores UID indexing.
        cal2 = CollectionPath.parse("/cal2")
        await store.create_collection(cal2, kind=CollectionKind.CALENDAR)
        back = ResourcePath.parse("/cal2/ev.ics")
        await store.copy_resource(dst, back)
        assert await store.find_resource_by_uid(cal2, "norm-1") == back
        loaded = await store.get_resource(back)
        assert loaded is not None and loaded.ics_data == ics
    finally:
        await store.close()
