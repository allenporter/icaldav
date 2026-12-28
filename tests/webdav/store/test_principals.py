"""Tests for WebDAV-native `SQLitePrincipalStore` and `MemoryPrincipalStore`."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from icaldav.store import SQLiteStore
from icaldav.webdav.server import WebDavRouter
from icaldav.webdav.store import (
    CollectionPath,
    MemoryPrincipalStore,
    SQLitePrincipalStore,
    WebDavPrincipal,
    WebDavPrincipalStore,
    default_webdav_principal,
)


async def test_sqlite_principal_store_crud_and_search(tmp_path: Path) -> None:
    """`SQLitePrincipalStore` persists principals, normalizes paths/URIs, and escapes LIKE wildcards."""
    db_path = tmp_path / "principals.db"
    store = SQLitePrincipalStore(db_path)
    try:
        assert isinstance(store, WebDavPrincipalStore)
        alice = await store.ensure_principal(
            WebDavPrincipal(
                user_id="alice",
                principal_path="principals/alice",
                email="mailto:alice@example.com",
                display_name="Alice_100%",
                alternate_uris=(" mailto:a@example.com ", "", "mailto:a@example.com"),
            )
        )
        assert alice.principal_path == "/principals/alice/"
        assert alice.alternate_uris == ("mailto:a@example.com",)

        # ensure_principal is idempotent and returns the stored record.
        again = await store.ensure_principal(
            WebDavPrincipal(user_id="alice", principal_path="/principals/other/")
        )
        assert again.principal_path == "/principals/alice/"

        assert (await store.get_principal("alice")) == alice
        assert (await store.get_principal_by_path("principals/alice")) == alice
        assert (await store.get_principal_by_path("/principals/missing/")) is None
        assert [p.user_id for p in await store.list_principals()] == ["alice"]

        # Substring search treats '%' and '_' literally.
        assert [p.user_id for p in await store.search_principals("100%")] == ["alice"]
        assert await store.search_principals("AliceX100") == []

        with pytest.raises(KeyError):
            await store.get_principal("unknown")
    finally:
        await store.close()

    # Reopen from disk to confirm persistence.
    reopened = SQLitePrincipalStore(db_path)
    try:
        loaded = await reopened.get_principal("alice")
        assert loaded.principal_path == "/principals/alice/"
        assert loaded.display_name == "Alice_100%"
    finally:
        await reopened.close()


async def test_recursive_group_membership_cycles_and_rename_cleanup() -> None:
    """Recursive group queries handle cycles, ignore unregistered members, and clear renamed edges."""
    alice = WebDavPrincipal(user_id="alice", principal_path="/principals/alice/")
    team = WebDavPrincipal(
        user_id="team",
        principal_path="/principals/team/",
        group_members=(
            "/principals/alice/",
            "/principals/ghost/",
            "/principals/org/",
        ),
    )
    org = WebDavPrincipal(
        user_id="org",
        principal_path="/principals/org/",
        group_members=("/principals/team/",),
    )
    store = MemoryPrincipalStore([alice, team, org])
    try:
        assert await store.get_group_members("/principals/team/") == [
            "/principals/alice/",
            "/principals/org/",
        ]
        assert await store.get_group_membership("/principals/alice/") == [
            "/principals/team/"
        ]
        assert await store.get_recursive_group_membership("/principals/alice/") == {
            "/principals/team/",
            "/principals/org/",
        }

        # Renaming alice's principal_path clears old membership edges so a new
        # principal reusing /principals/alice/ does not inherit team membership.
        await store.add_principal(
            WebDavPrincipal(user_id="alice", principal_path="/principals/alice2/")
        )
        await store.add_principal(
            WebDavPrincipal(user_id="impostor", principal_path="/principals/alice/")
        )
        assert await store.get_group_membership("/principals/alice/") == []
    finally:
        await store.close()


async def test_memory_principal_store_default_seed() -> None:
    """`MemoryPrincipalStore()` seeds default user, `[]` starts empty, and `default_webdav_principal` validates."""
    store = MemoryPrincipalStore()
    try:
        user = await store.get_principal("user")
        assert user == default_webdav_principal("user")
    finally:
        await store.close()

    empty = MemoryPrincipalStore([])
    try:
        assert await empty.list_principals() == []
    finally:
        await empty.close()

    at_user = default_webdav_principal("alice@example.com")
    assert at_user.email == "mailto:alice@example.com"


async def test_sqlite_principal_store_seed_is_idempotent(tmp_path: Path) -> None:
    """`SQLitePrincipalStore(principals=...)` seeds missing rows without overwriting persisted edits."""
    db_path = tmp_path / "seeded.db"
    alice = WebDavPrincipal(
        user_id="alice",
        principal_path="/principals/alice/",
        display_name="Initial Alice",
    )
    store = SQLitePrincipalStore(db_path, principals=[alice])
    try:
        loaded = await store.get_principal("alice")
        assert loaded.display_name == "Initial Alice"
        await store.add_principal(
            WebDavPrincipal(
                user_id="alice",
                principal_path="/principals/alice/",
                display_name="Edited Alice",
            )
        )
    finally:
        await store.close()

    bob = WebDavPrincipal(user_id="bob", principal_path="/principals/bob/")
    reopened = SQLitePrincipalStore(db_path, principals=[alice, bob])
    try:
        loaded = await reopened.get_principal("alice")
        assert loaded.display_name == "Edited Alice"
        loaded_bob = await reopened.get_principal("bob")
        assert loaded_bob.principal_path == "/principals/bob/"
    finally:
        await reopened.close()


@pytest.mark.parametrize("bad_user", ["", " ", " user", "bad/user", ".."])
def test_default_webdav_principal_rejects_invalid_user_id(bad_user: str) -> None:
    with pytest.raises(ValueError):
        default_webdav_principal(bad_user)


async def test_webdav_principal_store_preserves_user_version_on_shared_db(
    tmp_path: Path, aiohttp_client
) -> None:
    """`SQLitePrincipalStore` leaves `PRAGMA user_version` untouched in either init order."""
    standalone_db = tmp_path / "standalone.db"
    standalone = SQLitePrincipalStore(standalone_db)
    try:
        await standalone.ensure_principal(default_webdav_principal("alice"))
    finally:
        await standalone.close()
    with sqlite3.connect(standalone_db) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 0

    db_path = tmp_path / "shared.db"
    store = SQLiteStore(db_path)
    await store.list_children(CollectionPath(path="/"))
    with sqlite3.connect(db_path) as conn:
        version_before = conn.execute("PRAGMA user_version").fetchone()[0]
    assert version_before > 0

    principals = SQLitePrincipalStore(db_path)
    alice = await principals.ensure_principal(
        WebDavPrincipal(user_id="alice", principal_path="/principals/alice/")
    )
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == version_before

    router = WebDavRouter(
        store,
        principal_store=principals,
        default_user="alice",
        owner_href=alice.principal_path,
    )
    client = await aiohttp_client(router.create_app())
    assert (await client.request("MKCOL", "/docs/")).status == 201
    assert (await client.put("/docs/hello.txt", data=b"hi")).status == 201
    assert (await client.get("/docs/hello.txt")).status == 200
