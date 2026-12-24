"""Unit and contract tests for PrincipalInfo models, InMemoryPrincipalStore, and SQLitePrincipalStore."""

import contextlib
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from icaldav.store.principal import (
    InMemoryPrincipalStore,
    PrincipalInfo,
    PrincipalStore,
)
from icaldav.store.sqlite_principal import SQLitePrincipalStore


async def test_in_memory_principal_store_default_and_empty() -> None:
    """InMemoryPrincipalStore seeds the default dev principal when None is passed, and stays empty for []."""
    store = InMemoryPrincipalStore()
    try:
        principal = await store.get_principal("user")
        assert isinstance(principal, PrincipalInfo)
        assert principal.user_id == "user"
        assert principal.principal_path == "/principals/user/"
        assert principal.calendar_home_path == "/"
        assert principal.email == "mailto:user@localhost"
        assert principal.display_name is None
    finally:
        await store.close()

    empty_store = InMemoryPrincipalStore([])
    try:
        with pytest.raises(KeyError, match="Principal for user 'user' not found"):
            await empty_store.get_principal("user")
    finally:
        await empty_store.close()


async def test_in_memory_principal_store_add_and_lookup() -> None:
    """Test adding multiple principals and looking up by user_id."""
    store = InMemoryPrincipalStore()
    try:
        p2 = PrincipalInfo(
            user_id="bernard",
            principal_path="/principals/bernard/",
            calendar_home_path="/calendars/bernard/",
            email="mailto:bernard@example.com",
            display_name="Bernard Marx",
        )
        await store.add_principal(p2)

        assert (await store.get_principal("user")).user_id == "user"
        bernard_p = await store.get_principal("bernard")
        assert bernard_p.user_id == "bernard"
        assert bernard_p.email == "mailto:bernard@example.com"
        assert bernard_p.display_name == "Bernard Marx"

        with pytest.raises(KeyError, match="Principal for user 'unknown' not found"):
            await store.get_principal("unknown")
    finally:
        await store.close()


async def test_sqlite_principal_store_in_memory() -> None:
    """SQLitePrincipalStore starts empty and provisions principals explicitly via add_principal."""
    store = SQLitePrincipalStore(":memory:")
    try:
        with pytest.raises(KeyError, match="Principal for user 'alice' not found"):
            await store.get_principal("alice")

        alice = PrincipalInfo(
            user_id="alice",
            principal_path="/principals/alice/",
            calendar_home_path="/alice/",
            email="mailto:alice@example.com",
            display_name="Alice Smith",
        )
        bob = PrincipalInfo(
            user_id="bob",
            principal_path="/principals/bob/",
            calendar_home_path="/bob/",
            email="mailto:bob@example.com",
            display_name="Bob Jones",
        )
        await store.add_principal(alice)
        await store.add_principal(bob)

        assert await store.get_principal("alice") == alice
        assert await store.get_principal("bob") == bob
        with pytest.raises(KeyError, match="Principal for user '' not found"):
            await store.get_principal("")
    finally:
        await store.close()


async def test_sqlite_principal_store_disk_persistence(tmp_path: Path) -> None:
    """SQLitePrincipalStore persists provisioned principals and edits across restarts."""
    db_file = tmp_path / "principals.db"

    store1 = SQLitePrincipalStore(db_path=db_file)
    try:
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
        await store1.add_principal(p1)
        await store1.add_principal(p2)

        assert (await store1.get_principal("alice")).display_name == "Alice Wonderland"
        results_wonder = await store1.search_principals("wonder")
        assert [p.user_id for p in results_wonder] == ["alice"]
    finally:
        await store1.close()

    store2 = SQLitePrincipalStore(db_path=db_file)
    try:
        assert await store2.get_principal("alice") == p1
        assert await store2.get_principal("bob") == p2
        assert {p.user_id for p in await store2.search_principals("example.org")} == {
            "alice",
            "bob",
        }
        assert [p.user_id for p in await store2.search_principals("builder")] == ["bob"]

        p3 = PrincipalInfo(
            user_id="charlie",
            principal_path="/principals/charlie/",
            calendar_home_path="/calendars/charlie/",
            email="mailto:charlie@example.org",
            display_name="Charlie Chocolate",
        )
        await store2.add_principal(p3)
    finally:
        await store2.close()

    store3 = SQLitePrincipalStore(db_path=db_file)
    try:
        assert await store3.get_principal("charlie") == p3
        assert len(await store3.search_principals("example.org")) == 3
    finally:
        await store3.close()


@pytest.fixture(params=["memory", "sqlite-file"])
async def principal_store(request: Any, tmp_path: Path) -> Any:
    """Fixture providing in-memory and file-backed PrincipalStore implementations."""
    principals = [
        PrincipalInfo(
            user_id="alice",
            principal_path="/principals/alice/",
            calendar_home_path="/alice/",
            email="mailto:alice@example.com",
            display_name="Alice Adams",
        ),
        PrincipalInfo(
            user_id="bob",
            principal_path="/principals/bob/",
            calendar_home_path="/bob/",
            email="mailto:bob@test.com",
            display_name="Bob Barker",
        ),
        PrincipalInfo(
            user_id="carol",
            principal_path="/principals/carol/",
            calendar_home_path="/carol/",
            email="mailto:carol@domain.org",
            display_name="Carol Clark",
        ),
    ]
    if request.param == "memory":
        store: SQLitePrincipalStore = InMemoryPrincipalStore(principals=principals)
    else:
        store = SQLitePrincipalStore(db_path=tmp_path / "principals.db")
        for p in principals:
            await store.add_principal(p)
    try:
        yield store
    finally:
        await store.close()


async def test_principal_store_contract_get_principal(
    principal_store: PrincipalStore,
) -> None:
    """Contract test: get_principal resolves specific users and raises KeyError when absent."""
    alice = await principal_store.get_principal("alice")
    assert alice.user_id == "alice"
    assert alice.principal_path == "/principals/alice/"

    bob = await principal_store.get_principal("bob")
    assert bob.user_id == "bob"
    assert bob.email == "mailto:bob@test.com"
    assert bob.display_name == "Bob Barker"

    with pytest.raises(KeyError):
        await principal_store.get_principal("nonexistent")


async def test_principal_store_contract_search_principals(
    principal_store: PrincipalStore,
) -> None:
    """Contract test: search_principals supports case-insensitive search by user_id, email, display_name."""
    assert [p.user_id for p in await principal_store.search_principals("ali")] == [
        "alice"
    ]
    assert [
        p.user_id for p in await principal_store.search_principals("domain.org")
    ] == ["carol"]
    assert [p.user_id for p in await principal_store.search_principals("barker")] == [
        "bob"
    ]
    assert [p.user_id for p in await principal_store.search_principals("ALICE")] == [
        "alice"
    ]
    assert await principal_store.search_principals("xyz123notfound") == []


async def test_principal_store_search_escapes_like_wildcards() -> None:
    """search_principals treats %, _, and backslash as literal characters."""
    p_plain = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/alice/",
        email="mailto:alice@example.com",
        display_name="Alice Normal",
    )
    p_special = PrincipalInfo(
        user_id="user_100%\\ops",
        principal_path="/principals/special/",
        calendar_home_path="/special/",
        email="mailto:special@example.com",
        display_name="Ops 50%_\\team",
    )
    store = InMemoryPrincipalStore(principals=[p_plain, p_special])
    try:
        assert [p.user_id for p in await store.search_principals("%")] == [
            "user_100%\\ops"
        ]
        assert [p.user_id for p in await store.search_principals("_")] == [
            "user_100%\\ops"
        ]
        assert [p.user_id for p in await store.search_principals("\\")] == [
            "user_100%\\ops"
        ]
        assert await store.search_principals("a_ice") == []
    finally:
        await store.close()


async def test_sqlite_principal_store_reconnect_preserves_foreign_keys(
    tmp_path: Path,
) -> None:
    """Reconnecting SQLitePrincipalStore after close() re-enables PRAGMA foreign_keys."""
    db_file = tmp_path / "principals_fk.db"
    store = SQLitePrincipalStore(db_path=db_file)
    try:
        alice = PrincipalInfo(
            user_id="alice",
            principal_path="/principals/alice/",
            calendar_home_path="/alice/",
            email="mailto:alice@example.com",
        )
        await store.add_principal(alice)
        await store.close()

        assert (await store.get_principal("alice")).user_id == "alice"
        async with store._acquire(write=False) as conn:
            async with conn.execute("PRAGMA foreign_keys") as cursor:
                row = await cursor.fetchone()
            assert row is not None
            assert row[0] == 1
    finally:
        await store.close()


async def test_sqlite_principal_store_nested_savepoint_rollback() -> None:
    """Caught add_principal IntegrityError inside transaction() preserves earlier writes."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/alice/",
        email="mailto:alice@example.com",
    )
    bob = PrincipalInfo(
        user_id="bob",
        principal_path="/principals/bob/",
        calendar_home_path="/bob/",
        email="mailto:bob@example.com",
    )
    dup_path = PrincipalInfo(
        user_id="charlie",
        principal_path="/principals/alice/",
        calendar_home_path="/charlie/",
        email="mailto:charlie@example.com",
    )
    store = SQLitePrincipalStore(":memory:")
    try:
        await store.add_principal(alice)
        async with store.transaction(write=True):
            await store.add_principal(bob)
            with pytest.raises(sqlite3.IntegrityError):
                await store.add_principal(dup_path)

        assert (await store.get_principal("bob")).user_id == "bob"
        assert (await store.get_principal("alice")).user_id == "alice"
    finally:
        await store.close()


async def test_sqlite_principal_store_reads_and_writes_legacy_is_default_schema(
    tmp_path: Path,
) -> None:
    """SQLitePrincipalStore works against existing DBs whose principals table still has is_default."""
    db_file = tmp_path / "legacy_principals.db"
    with contextlib.closing(sqlite3.connect(db_file)) as raw, raw:
        raw.execute(
            """
            CREATE TABLE principals (
                user_id TEXT PRIMARY KEY,
                principal_path TEXT NOT NULL,
                calendar_home_path TEXT NOT NULL,
                email TEXT NOT NULL,
                display_name TEXT,
                is_default INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        raw.execute(
            "INSERT INTO principals VALUES (?, ?, ?, ?, ?, ?)",
            (
                "alice",
                "/principals/alice/",
                "/alice/",
                "mailto:alice@example.com",
                "Alice",
                1,
            ),
        )

    store = SQLitePrincipalStore(db_path=db_file)
    try:
        assert (await store.get_principal("alice")).display_name == "Alice"
        bob = PrincipalInfo(
            user_id="bob",
            principal_path="/principals/bob/",
            calendar_home_path="/bob/",
            email="mailto:bob@example.com",
        )
        await store.add_principal(bob)
        assert await store.get_principal("bob") == bob
    finally:
        await store.close()
    with contextlib.closing(sqlite3.connect(db_file)) as check:
        assert check.execute("PRAGMA user_version").fetchone()[0] == 1


async def test_sqlite_principal_store_initializes_schema_user_version(
    tmp_path: Path,
) -> None:
    """Fresh SQLitePrincipalStore databases initialize PRAGMA user_version to 1."""
    db_file = tmp_path / "principals_version.db"
    store = SQLitePrincipalStore(db_path=db_file)
    try:
        with pytest.raises(KeyError):
            await store.get_principal("missing")
    finally:
        await store.close()
    with contextlib.closing(sqlite3.connect(db_file)) as check:
        assert check.execute("PRAGMA user_version").fetchone()[0] == 1


async def test_sqlite_principal_store_rejects_future_user_version(
    tmp_path: Path,
) -> None:
    """SQLitePrincipalStore refuses databases whose PRAGMA user_version exceeds supported version."""
    db_file = tmp_path / "principals_future.db"
    with contextlib.closing(sqlite3.connect(db_file)) as raw, raw:
        raw.execute("PRAGMA user_version = 99")

    store = SQLitePrincipalStore(db_path=db_file)
    try:
        with pytest.raises(RuntimeError, match="99"):
            await store.get_principal("alice")
    finally:
        await store.close()
