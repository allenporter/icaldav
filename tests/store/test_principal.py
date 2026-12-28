"""Unit and contract tests for PrincipalInfo models, MemoryPrincipalStore, and SQLitePrincipalStore."""

import contextlib
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from icaldav.store import (
    MemoryPrincipalStore,
    PrincipalInfo,
    PrincipalStore,
    SQLitePrincipalStore,
    default_principal,
)


async def test_in_memory_principal_store_default_and_empty() -> None:
    """MemoryPrincipalStore seeds the default dev principal when None is passed, and stays empty for []."""
    store = MemoryPrincipalStore()
    try:
        principal = await store.get_principal("user")
        assert isinstance(principal, PrincipalInfo)
        assert principal.user_id == "user"
        assert principal.principal_path == "/principals/user/"
        assert principal.calendar_home_path == "/"
        assert principal.email == "mailto:user@localhost"
        assert principal.display_name == "user"
    finally:
        await store.close()

    empty_store = MemoryPrincipalStore([])
    try:
        with pytest.raises(KeyError, match="Principal for user 'user' not found"):
            await empty_store.get_principal("user")
    finally:
        await empty_store.close()


@pytest.mark.parametrize(
    ("user_id", "expected_email"),
    [
        ("alice", "mailto:alice@localhost"),
        ("alice@example.com", "mailto:alice@example.com"),
    ],
)
def test_default_principal_builds_canonical_record(
    user_id: str, expected_email: str
) -> None:
    """default_principal builds a canonical PrincipalInfo with root calendar home."""
    principal = default_principal(user_id)
    assert principal == PrincipalInfo(
        user_id=user_id,
        principal_path=f"/principals/{user_id}/",
        calendar_home_path="/",
        email=expected_email,
        display_name=user_id,
    )


@pytest.mark.parametrize(
    "bad_user_id",
    ["", " ", " alice", "alice ", "/", "..", ".", "alice/bob", "alice\\bob"],
)
def test_default_principal_rejects_invalid_user_id(bad_user_id: str) -> None:
    """default_principal rejects empty, whitespace-padded, or path-unsafe user IDs."""
    with pytest.raises(ValueError, match="single path segment"):
        default_principal(bad_user_id)


async def test_sqlite_principal_store_ensure_principal_idempotent() -> None:
    """ensure_principal inserts when absent and preserves an existing customized record."""
    store = SQLitePrincipalStore(":memory:")
    try:
        seed = PrincipalInfo(
            user_id="alice",
            principal_path="principals/alice",
            calendar_home_path="/calendars/alice/",
            email="mailto:alice@example.com",
            display_name="Alice",
        )
        created = await store.ensure_principal(seed)
        assert created.principal_path == "/principals/alice/"
        assert created.calendar_home_path == "/calendars/alice/"

        existing = await store.ensure_principal(default_principal("alice"))
        assert existing == created
    finally:
        await store.close()


async def test_sqlite_principal_store_seed_principals_idempotent(
    tmp_path: Path,
) -> None:
    """Constructor seed principals insert on first connect without overwriting persisted rows."""
    db_path = tmp_path / "principals.db"
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/calendars/alice/",
        email="mailto:alice@example.com",
        display_name="Alice",
    )
    store = SQLitePrincipalStore(db_path, principals=[alice])
    try:
        loaded = await store.get_principal("alice")
        assert loaded.calendar_home_path == "/calendars/alice/"
        await store.add_principal(
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/calendars/custom/",
                email="mailto:alice@example.com",
                display_name="Alice Updated",
            )
        )
    finally:
        await store.close()

    reopened = SQLitePrincipalStore(db_path, principals=[alice])
    try:
        persisted = await reopened.get_principal("alice")
        assert persisted.calendar_home_path == "/calendars/custom/"
        assert persisted.display_name == "Alice Updated"
    finally:
        await reopened.close()


async def test_in_memory_principal_store_add_and_lookup() -> None:
    """Test adding multiple principals and looking up by user_id."""
    store = MemoryPrincipalStore()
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
        store: SQLitePrincipalStore = MemoryPrincipalStore(principals=principals)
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


async def test_principal_store_contract_get_principal_by_path_trailing_slash(
    principal_store: PrincipalStore,
) -> None:
    """Contract test: get_principal_by_path matches paths with or without trailing slash."""
    alice = await principal_store.get_principal("alice")
    assert await principal_store.get_principal_by_path("/principals/alice/") == alice
    assert await principal_store.get_principal_by_path("/principals/alice") == alice
    assert await principal_store.get_principal_by_path("/principals/nobody/") is None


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
    store = MemoryPrincipalStore(principals=[p_plain, p_special])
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
        assert check.execute("PRAGMA user_version").fetchone()[0] == 5


async def test_sqlite_principal_store_initializes_schema_user_version(
    tmp_path: Path,
) -> None:
    """Fresh SQLitePrincipalStore databases initialize PRAGMA user_version to 5."""
    db_file = tmp_path / "principals_version.db"
    store = SQLitePrincipalStore(db_path=db_file)
    try:
        with pytest.raises(KeyError):
            await store.get_principal("missing")
    finally:
        await store.close()
    with contextlib.closing(sqlite3.connect(db_file)) as check:
        assert check.execute("PRAGMA user_version").fetchone()[0] == 5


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


async def test_principal_store_alternate_uris_and_group_memberships(
    tmp_path: Path,
) -> None:
    """Alternate URIs preserve order/dedup and group queries return direct, transitive, and cycle-safe results."""
    team = PrincipalInfo(
        user_id="team",
        principal_path="/principals/team/",
        calendar_home_path="/",
        email="mailto:team@example.com",
        display_name="Team",
        alternate_uris=(
            "ldap://dir.example.com/cn=team",
            " ",
            "mailto:team@example.com",
            "ldap://dir.example.com/cn=team",
        ),
        group_members=(
            " /principals/subteam ",
            "/principals/ghost/",
            "/principals/subteam/",
        ),
    )
    subteam = PrincipalInfo(
        user_id="subteam",
        principal_path="/principals/subteam/",
        calendar_home_path="/",
        email="mailto:subteam@example.com",
        group_members=("/principals/alice/",),
    )
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/",
        email="mailto:alice@example.com",
    )
    cycle_a = PrincipalInfo(
        user_id="cycle_a",
        principal_path="/principals/cycle-a/",
        calendar_home_path="/",
        email="mailto:a@example.com",
        group_members=("/principals/cycle-b/", "/principals/cycle-a/"),
    )
    cycle_b = PrincipalInfo(
        user_id="cycle_b",
        principal_path="/principals/cycle-b/",
        calendar_home_path="/",
        email="mailto:b@example.com",
        group_members=("/principals/cycle-a/",),
    )
    db_file = tmp_path / "groups.db"
    store = SQLitePrincipalStore(db_path=db_file)
    try:
        # Insert group before its referenced members (forward references).
        for p in (team, subteam, alice, cycle_a, cycle_b):
            await store.add_principal(p)

        loaded_team = await store.get_principal("team")
        assert loaded_team.alternate_uris == (
            "ldap://dir.example.com/cn=team",
            "mailto:team@example.com",
        )
        assert loaded_team.group_members == (
            "/principals/ghost/",
            "/principals/subteam/",
        )
        assert await store.get_group_members("/principals/team/") == [
            "/principals/subteam/"
        ]
        assert await store.get_group_membership("/principals/alice/") == [
            "/principals/subteam/"
        ]
        assert await store.get_recursive_group_membership("/principals/alice/") == (
            frozenset({"/principals/subteam/", "/principals/team/"})
        )
        assert await store.get_recursive_group_membership("/principals/cycle-a/") == (
            frozenset({"/principals/cycle-a/", "/principals/cycle-b/"})
        )
        assert await store.get_group_membership("/principals/ghost/") == []
        searched = {p.user_id: p for p in await store.search_principals("team")}
        assert searched["team"].alternate_uris == (
            "ldap://dir.example.com/cn=team",
            "mailto:team@example.com",
        )
        assert searched["subteam"].group_members == ("/principals/alice/",)

        # Updating a principal replaces stale alternate URIs and members atomically.
        await store.add_principal(
            PrincipalInfo(
                user_id="team",
                principal_path="/principals/team/",
                calendar_home_path="/",
                email="mailto:team@example.com",
                display_name="Team",
            )
        )
    finally:
        await store.close()

    reopened = SQLitePrincipalStore(db_path=db_file)
    try:
        assert (await reopened.get_principal("team")).alternate_uris == ()
        assert await reopened.get_group_members("/principals/team/") == []
        assert await reopened.get_group_membership("/principals/subteam/") == []
    finally:
        await reopened.close()


async def test_sqlite_principal_store_migrates_v1_to_v4(tmp_path: Path) -> None:
    """Opening a v1 database upgrades user_version to 5 and adds group/alternate-URI tables."""
    db_file = tmp_path / "v1_upgrade.db"
    with contextlib.closing(sqlite3.connect(db_file)) as raw, raw:
        raw.execute(
            """
            CREATE TABLE principals (
                user_id TEXT PRIMARY KEY,
                principal_path TEXT NOT NULL,
                calendar_home_path TEXT NOT NULL,
                email TEXT NOT NULL,
                display_name TEXT
            )
            """
        )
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
            "INSERT INTO principals VALUES ('alice', '/principals/alice/', '/', 'mailto:alice@example.com', 'Alice')"
        )
        raw.execute("PRAGMA user_version = 1")

    store = SQLitePrincipalStore(db_path=db_file)
    try:
        alice = await store.get_principal("alice")
        assert alice.alternate_uris == ()
        assert alice.group_members == ()
        await store.add_principal(
            PrincipalInfo(
                user_id="team",
                principal_path="/principals/team/",
                calendar_home_path="/",
                email="mailto:team@example.com",
                alternate_uris=("ldap://dir.example.com/cn=team",),
                group_members=("/principals/alice/",),
            )
        )
        assert await store.get_group_membership("/principals/alice/") == [
            "/principals/team/"
        ]
    finally:
        await store.close()

    with contextlib.closing(sqlite3.connect(db_file)) as check:
        assert check.execute("PRAGMA user_version").fetchone()[0] == 5


async def test_sqlite_principal_store_rename_clears_stale_group_membership() -> None:
    """Changing a user's principal_path clears old group edges so path reuse cannot inherit privileges."""
    store = SQLitePrincipalStore(":memory:")
    try:
        alice = PrincipalInfo(
            user_id="alice",
            principal_path="/principals/alice/",
            calendar_home_path="/",
            email="mailto:alice@example.com",
        )
        team = PrincipalInfo(
            user_id="team",
            principal_path="/principals/team/",
            calendar_home_path="/",
            email="mailto:team@example.com",
            group_members=("/principals/alice/",),
        )
        await store.add_principal(alice)
        await store.add_principal(team)
        assert await store.get_recursive_group_membership("/principals/alice/") == (
            frozenset({"/principals/team/"})
        )

        # Rename alice to a new principal_path, then assign the old path to a newcomer.
        await store.add_principal(
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice-new/",
                calendar_home_path="/",
                email="mailto:alice@example.com",
            )
        )
        await store.add_principal(
            PrincipalInfo(
                user_id="eve",
                principal_path="/principals/alice/",
                calendar_home_path="/",
                email="mailto:eve@example.com",
            )
        )
        assert await store.get_group_members("/principals/team/") == []
        assert (
            await store.get_recursive_group_membership("/principals/alice/")
            == frozenset()
        )
    finally:
        await store.close()


async def test_sqlite_principal_store_list_principals_ordered_and_hydrated() -> None:
    """list_principals returns all principals ordered by canonical principal_path with full hydration."""
    store = SQLitePrincipalStore(":memory:")
    try:
        bob = PrincipalInfo(
            user_id="bob",
            principal_path="/principals/bob/",
            calendar_home_path="/",
            email="mailto:bob@example.com",
            display_name="Bob",
            alternate_uris=("ldap://dir.example.com/bob",),
        )
        alice = PrincipalInfo(
            user_id="alice",
            principal_path="/principals/alice/",
            calendar_home_path="/",
            email="mailto:alice@example.com",
            display_name="Alice",
        )
        team = PrincipalInfo(
            user_id="team",
            principal_path="/principals/team/",
            calendar_home_path="/",
            email="mailto:team@example.com",
            group_members=("/principals/alice/",),
        )
        await store.add_principal(team)
        await store.add_principal(bob)
        await store.add_principal(alice)

        listed = await store.list_principals()
        assert [p.principal_path for p in listed] == [
            "/principals/alice/",
            "/principals/bob/",
            "/principals/team/",
        ]
        assert listed[1].alternate_uris == ("ldap://dir.example.com/bob",)
        assert listed[2].group_members == ("/principals/alice/",)
    finally:
        await store.close()
