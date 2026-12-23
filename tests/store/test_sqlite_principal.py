"""Unit tests for SQLitePrincipalStore persistence and transaction safety."""

import sqlite3
from pathlib import Path

import pytest

from icaldav.store.principal import PrincipalInfo
from icaldav.store.sqlite_principal import SQLitePrincipalStore


async def test_sqlite_principal_store_in_memory() -> None:
    """Test SQLitePrincipalStore with an in-memory database."""
    store = SQLitePrincipalStore.create_single_user(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/alice/",
        email="mailto:alice@example.com",
        display_name="Alice Smith",
    )
    try:
        p = await store.get_principal()
        assert p.user_id == "alice"
        assert p.principal_path == "/principals/alice/"
        assert p.calendar_home_path == "/alice/"
        assert p.email == "mailto:alice@example.com"
        assert p.display_name == "Alice Smith"

        # Add bob
        bob = PrincipalInfo(
            user_id="bob",
            principal_path="/principals/bob/",
            calendar_home_path="/bob/",
            email="mailto:bob@example.com",
            display_name="Bob Jones",
        )
        await store.add_principal(bob)

        p_bob = await store.get_principal("bob")
        assert p_bob.user_id == "bob"
        assert p_bob.display_name == "Bob Jones"

        with pytest.raises(KeyError, match="Principal for user 'unknown' not found"):
            await store.get_principal("unknown")
    finally:
        await store.close()


async def test_sqlite_principal_store_disk_persistence(tmp_path: Path) -> None:
    """Test SQLitePrincipalStore persistence across connection re-opens."""
    db_file = tmp_path / "principals.db"

    # 1. Initialize store on disk and write initial principals
    store1 = SQLitePrincipalStore(db_path=db_file)
    p1 = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/calendars/alice/",
        email="mailto:alice@example.org",
        display_name="Alice Wonderland",
    )
    p2 = PrincipalInfo(
        user_id="bob",
        principal_path="/principals/bob/",
        calendar_home_path="/calendars/bob/",
        email="mailto:bob@example.org",
        display_name="Bob Builder",
    )
    await store1.add_principal(p1, is_default=True)
    await store1.add_principal(p2, is_default=False)

    # Verify lookups and searches in session 1
    alice1 = await store1.get_principal("alice")
    assert alice1.display_name == "Alice Wonderland"
    default1 = await store1.get_principal()
    assert default1.user_id == "alice"

    results_wonder = await store1.search_principals("wonder")
    assert len(results_wonder) == 1
    assert results_wonder[0].user_id == "alice"

    # Close session 1
    await store1.close()

    # 2. Re-open store with new instance on the same file
    store2 = SQLitePrincipalStore(db_path=db_file)

    # Verify principals persist
    alice2 = await store2.get_principal("alice")
    assert alice2.user_id == "alice"
    assert alice2.principal_path == "/principals/alice/"
    assert alice2.calendar_home_path == "/calendars/alice/"
    assert alice2.email == "mailto:alice@example.org"
    assert alice2.display_name == "Alice Wonderland"

    bob2 = await store2.get_principal("bob")
    assert bob2.user_id == "bob"
    assert bob2.email == "mailto:bob@example.org"
    assert bob2.display_name == "Bob Builder"

    default2 = await store2.get_principal()
    assert default2.user_id == "alice"

    # Search queries persist
    search_all = await store2.search_principals("example.org")
    assert len(search_all) == 2
    user_ids = {p.user_id for p in search_all}
    assert user_ids == {"alice", "bob"}

    search_bob = await store2.search_principals("builder")
    assert len(search_bob) == 1
    assert search_bob[0].user_id == "bob"

    # Add a 3rd user in session 2
    p3 = PrincipalInfo(
        user_id="charlie",
        principal_path="/principals/charlie/",
        calendar_home_path="/calendars/charlie/",
        email="mailto:charlie@example.org",
        display_name="Charlie Chocolate",
    )
    await store2.add_principal(p3)
    await store2.close()

    # 3. Open session 3 and verify charlie persisted
    store3 = SQLitePrincipalStore(db_path=db_file)
    charlie3 = await store3.get_principal("charlie")
    assert charlie3.user_id == "charlie"
    assert charlie3.display_name == "Charlie Chocolate"

    all_org = await store3.search_principals("example.org")
    assert len(all_org) == 3

    await store3.close()


async def test_sqlite_principal_store_atomic_add_default_rollback() -> None:
    """Failed add_principal(is_default=True) rolls back prior is_default=0 update."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/alice/",
        email="mailto:alice@example.com",
    )
    store = SQLitePrincipalStore(
        ":memory:", default_user_id="alice", initial_principals=[alice]
    )
    try:
        assert (await store.get_principal()).user_id == "alice"
        # Trigger unique constraint violation on principal_path while setting is_default=True
        dup_path = PrincipalInfo(
            user_id="bob",
            principal_path="/principals/alice",
            calendar_home_path="/bob/",
            email="mailto:bob@example.com",
        )
        with pytest.raises(sqlite3.IntegrityError):
            await store.add_principal(dup_path, is_default=True)

        # Alice must still be is_default = 1 in SQLite and default in store
        conn = store._get_connection()
        row = conn.execute(
            "SELECT user_id FROM principals WHERE is_default = 1"
        ).fetchone()
        assert row is not None
        assert row["user_id"] == "alice"
        assert (await store.get_principal()).user_id == "alice"
    finally:
        await store.close()


async def test_sqlite_principal_store_reconnect_preserves_foreign_keys(
    tmp_path: Path,
) -> None:
    """Reconnecting SQLitePrincipalStore after close() re-enables PRAGMA foreign_keys."""
    db_file = tmp_path / "principals_fk.db"
    store = SQLitePrincipalStore(db_path=db_file)
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/alice/",
        email="mailto:alice@example.com",
    )
    await store.add_principal(alice, is_default=True)
    await store.close()

    # Reconnect and verify foreign_keys pragma is ON
    assert (await store.get_principal("alice")).user_id == "alice"
    fk_val = store._get_connection().execute("PRAGMA foreign_keys").fetchone()[0]
    assert fk_val == 1
    await store.close()
