"""Unit and integration tests for SQLiteStore persistence and delta sync."""

import gc
import sqlite3
import warnings
from pathlib import Path

import pytest

from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import (
    CalendarResource,
    CollectionPath,
    PropertyTag,
    ResourcePath,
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


@pytest.mark.asyncio
async def test_sqlite_store_sync_token() -> None:
    """Test monotonic server-issued sync tokens in SQLiteStore."""
    store = SQLiteStore(":memory:")

    assert await store.get_sync_token("/work") is None

    await store.create_collection("/work")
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


@pytest.mark.asyncio
async def test_sqlite_store_resource_crud() -> None:
    """Test saving, retrieving, listing, and deleting resources in SQLiteStore."""
    store = SQLiteStore(":memory:")

    assert await store.get_resource("/work/event1.ics") is None
    assert await store.collection_exists("/work") is False

    await store.create_collection("/work")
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


@pytest.mark.asyncio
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


@pytest.mark.asyncio
async def test_sqlite_store_persistence(tmp_path: Path) -> None:
    """Test data persistence across SQLiteStore instances with disk database."""
    db_file = tmp_path / "test_calendar.db"

    # Store 1: write resource
    store1 = SQLiteStore(db_file)
    await store1.create_collection("/work")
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


@pytest.mark.asyncio
async def test_sqlite_store_transaction_rollback_on_failure() -> None:
    """Test that mid-operation failures roll back sync_token_counter."""
    store = SQLiteStore(":memory:")
    coll = CollectionPath.parse("/work")
    await store.create_collection(coll)
    res_path = ResourcePath.parse("/work/event1.ics")

    conn = store._get_connection()
    conn.execute(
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


@pytest.mark.asyncio
async def test_sqlite_store_reconnect_preserves_foreign_keys(tmp_path: Path) -> None:
    """Reconnecting SQLiteStore after close() re-enables PRAGMA foreign_keys."""
    db_file = tmp_path / "fk_reconnect.db"
    store = SQLiteStore(db_file)
    await store.create_collection("/work")
    await store.close()

    assert await store.collection_exists("/work") is True
    conn = store._get_connection()
    fk_val = conn.execute("PRAGMA foreign_keys").fetchone()[0]
    assert fk_val == 1
    await store.close()


@pytest.mark.asyncio
async def test_sqlite_store_tombstone_upsert_single_row() -> None:
    """Repeated save/delete cycles upsert a single tombstone row per (collection, path)."""
    store = SQLiteStore(":memory:")
    coll = CollectionPath.parse("/work")
    res_path = ResourcePath.parse("/work/e1.ics")
    await store.create_collection(coll)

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

    count = (
        store._get_connection()
        .execute(
            "SELECT COUNT(*) FROM tombstones WHERE path = ?", (res_path.canonical,)
        )
        .fetchone()[0]
    )
    assert count == 1
    await store.close()


@pytest.mark.asyncio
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


@pytest.mark.asyncio
async def test_sqlite_store_self_move_semantics() -> None:
    """move_resource(p, p) raises FileNotFoundError if missing, and is a no-op if present."""
    store = SQLiteStore(":memory:")
    coll = CollectionPath.parse("/work")
    res_path = ResourcePath.parse("/work/e1.ics")
    await store.create_collection(coll)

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
    assert store._get_connection().in_transaction is False
    tomb_count = (
        store._get_connection().execute("SELECT COUNT(*) FROM tombstones").fetchone()[0]
    )
    assert tomb_count == 0
    await store.close()


async def test_sqlite_store_gc_closes_connection_without_resource_warning(
    tmp_path: Path,
) -> None:
    """Unclosed SQLiteStore closes its connection on GC without emitting ResourceWarning."""
    store = SQLiteStore(tmp_path / "gc_test.db")
    await store.create_collection("/cal")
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
