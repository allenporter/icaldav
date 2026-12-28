"""SQLite-backed metadata-free RFC 6578 `SyncStore` sidecar."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import aiosqlite

from icaldav.webdav.store.sqlite_base import DESCENDANT_OR_SELF_SQL, SQLiteBase
from icaldav.webdav.store.sqlite_sidecars import SQLiteSidecar
from icaldav.webdav.store.types import (
    DEFAULT_TOMBSTONE_MAX_AGE,
    DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    CollectionPath,
    InvalidSyncTokenError,
    ResourcePath,
    SyncDelta,
    SyncLimitError,
    SyncToken,
    resolve_sync_sequence,
    validate_tombstone_retention,
)

_SYNC_COLLECTIONS_DDL = """
CREATE TABLE IF NOT EXISTS webdav_sync_collections (
    collection_path TEXT PRIMARY KEY,
    sync_token_counter INTEGER NOT NULL DEFAULT 0,
    min_sync_token INTEGER NOT NULL DEFAULT 0
)
"""

_SYNC_ENTRIES_DDL = """
CREATE TABLE IF NOT EXISTS webdav_sync_entries (
    collection_path TEXT NOT NULL,
    path TEXT NOT NULL,
    token_id INTEGER NOT NULL,
    deleted INTEGER NOT NULL CHECK (deleted IN (0, 1)),
    changed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (collection_path, path),
    FOREIGN KEY(collection_path) REFERENCES webdav_sync_collections(collection_path) ON DELETE CASCADE
)
"""


async def fetch_sync_page(
    conn: aiosqlite.Connection,
    base_query: str,
    params: tuple[str | int, ...],
    coll_str: str,
    curr_token_str: str,
    limit: int | None,
    min_sync_token: int,
) -> tuple[list[sqlite3.Row], str, bool]:
    """Execute a paginated RFC 6578 sync query enforcing the `min_sync_token` floor."""
    if limit is None or limit <= 0:
        async with conn.execute(base_query, params) as cursor:
            return list(await cursor.fetchall()), curr_token_str, False
    async with conn.execute(f"{base_query} LIMIT ?", (*params, limit + 1)) as cursor:
        rows = list(await cursor.fetchall())
    if len(rows) <= limit:
        return rows, curr_token_str, False
    selected = rows[:limit]
    if rows[limit]["token_id"] <= min_sync_token:
        raise SyncLimitError(
            f"Cannot truncate sync for {coll_str!r} to {limit} "
            "results below pruned sync history"
        )
    page_token = SyncToken.for_collection(
        coll_str, max(selected[-1]["token_id"], min_sync_token)
    ).uri
    return selected, page_token, True


async def ensure_sync_schema(conn: aiosqlite.Connection) -> None:
    """Create the sidecar RFC 6578 sync tables and indexes if missing."""
    await conn.execute(_SYNC_COLLECTIONS_DDL)
    await conn.execute(_SYNC_ENTRIES_DDL)
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_webdav_sync_entries_coll_token "
        "ON webdav_sync_entries(collection_path, token_id)"
    )


async def _prune_tombstones_in_tx(
    conn: aiosqlite.Connection,
    coll_str: str,
    *,
    max_age: timedelta | None,
    max_per_collection: int | None,
) -> None:
    cutoffs: list[int] = []
    if max_age is not None:
        cutoff_ts = (datetime.now(UTC) - max_age).strftime("%Y-%m-%d %H:%M:%S")
        async with conn.execute(
            "SELECT MAX(token_id) FROM webdav_sync_entries "
            "WHERE collection_path = ? AND deleted = 1 AND changed_at < ?",
            (coll_str, cutoff_ts),
        ) as cursor:
            row = await cursor.fetchone()
        if row is not None and row[0] is not None:
            cutoffs.append(int(row[0]))
    if max_per_collection is not None:
        async with conn.execute(
            "SELECT token_id FROM webdav_sync_entries "
            "WHERE collection_path = ? AND deleted = 1 "
            "ORDER BY token_id DESC LIMIT 1 OFFSET ?",
            (coll_str, max_per_collection),
        ) as cursor:
            row = await cursor.fetchone()
        if row is not None:
            cutoffs.append(int(row["token_id"]))
    if not cutoffs:
        return
    prune_up_to = max(cutoffs)
    await conn.execute(
        "DELETE FROM webdav_sync_entries "
        "WHERE collection_path = ? AND deleted = 1 AND token_id <= ?",
        (coll_str, prune_up_to),
    )
    await conn.execute(
        "UPDATE webdav_sync_collections "
        "SET min_sync_token = MAX(min_sync_token, ?) WHERE collection_path = ?",
        (prune_up_to, coll_str),
    )


async def _fetch_sync_delta_in_tx(
    conn: aiosqlite.Connection,
    query: str,
    params: tuple[str | int, ...],
    coll_str: str,
    curr_token_str: str,
    limit: int | None,
    min_sync_token: int,
) -> SyncDelta:
    rows, page_token, has_more = await fetch_sync_page(
        conn, query, params, coll_str, curr_token_str, limit, min_sync_token
    )
    changed = [ResourcePath(path=r["path"]) for r in rows if not r["deleted"]]
    deleted = [ResourcePath(path=r["path"]) for r in rows if r["deleted"]]
    return SyncDelta(
        sync_token=page_token,
        changed_paths=changed,
        deleted_paths=deleted,
        has_more=has_more,
    )


async def init_collection_sync_in_tx(
    conn: aiosqlite.Connection, collection: CollectionPath
) -> str:
    """Idempotently initialize sync state for `collection` inside an active transaction."""
    coll_str = collection.canonical
    await conn.execute(
        "INSERT INTO webdav_sync_collections (collection_path, sync_token_counter) "
        "VALUES (?, 0) ON CONFLICT(collection_path) DO NOTHING",
        (coll_str,),
    )
    async with conn.execute(
        "SELECT sync_token_counter FROM webdav_sync_collections WHERE collection_path = ?",
        (coll_str,),
    ) as cursor:
        row = await cursor.fetchone()
    assert row is not None
    return SyncToken.for_collection(coll_str, int(row["sync_token_counter"])).uri


async def get_sync_token_in_tx(
    conn: aiosqlite.Connection, collection: CollectionPath
) -> str | None:
    """Return the latest sync token URI for `collection`, or `None` if uninitialized."""
    coll_str = collection.canonical
    async with conn.execute(
        "SELECT sync_token_counter FROM webdav_sync_collections WHERE collection_path = ?",
        (coll_str,),
    ) as cursor:
        row = await cursor.fetchone()
    if row is None:
        return None
    return SyncToken.for_collection(coll_str, int(row["sync_token_counter"])).uri


async def get_sync_changes_in_tx(
    conn: aiosqlite.Connection,
    collection: CollectionPath,
    sync_token: str | None = None,
    limit: int | None = None,
) -> SyncDelta:
    """Return changed and deleted paths since `sync_token` inside an active transaction."""
    coll_str = collection.canonical
    async with conn.execute(
        "SELECT sync_token_counter, min_sync_token "
        "FROM webdav_sync_collections WHERE collection_path = ?",
        (coll_str,),
    ) as cursor:
        coll_row = await cursor.fetchone()
    curr_counter = int(coll_row["sync_token_counter"]) if coll_row else 0
    min_token = int(coll_row["min_sync_token"]) if coll_row else 0
    curr_token_str = SyncToken.for_collection(coll_str, curr_counter).uri
    if sync_token is None or not sync_token.strip():
        query = (
            "SELECT path, token_id, deleted FROM webdav_sync_entries "
            "WHERE collection_path = ? AND deleted = 0 "
            "ORDER BY token_id ASC, path ASC"
        )
        return await _fetch_sync_delta_in_tx(
            conn, query, (coll_str,), coll_str, curr_token_str, limit, min_token
        )
    if coll_row is None:
        raise InvalidSyncTokenError(
            f"Invalid sync token {sync_token!r} for non-existent collection {coll_str!r}"
        )
    seq = resolve_sync_sequence(coll_str, sync_token, curr_counter, min_token)
    query = (
        "SELECT path, token_id, deleted FROM webdav_sync_entries "
        "WHERE collection_path = ? AND token_id > ? "
        "ORDER BY token_id ASC, path ASC"
    )
    return await _fetch_sync_delta_in_tx(
        conn, query, (coll_str, seq), coll_str, curr_token_str, limit, 0
    )


async def record_sync_change_in_tx(
    conn: aiosqlite.Connection,
    collection: CollectionPath,
    path: ResourcePath,
    *,
    deleted: bool,
    max_age: timedelta | None,
    max_per_collection: int | None,
) -> str:
    """Record an upsert (`deleted=False`) or tombstone (`deleted=True`) in an active transaction."""
    coll_str = collection.canonical
    async with conn.execute(
        "INSERT INTO webdav_sync_collections (collection_path, sync_token_counter) "
        "VALUES (?, 1) ON CONFLICT(collection_path) DO UPDATE SET "
        "sync_token_counter = sync_token_counter + 1 "
        "RETURNING sync_token_counter",
        (coll_str,),
    ) as cursor:
        row = await cursor.fetchone()
    assert row is not None
    new_counter = int(row["sync_token_counter"])
    await conn.execute(
        "INSERT INTO webdav_sync_entries (collection_path, path, token_id, deleted, changed_at) "
        "VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP) "
        "ON CONFLICT(collection_path, path) DO UPDATE SET "
        "token_id = excluded.token_id, deleted = excluded.deleted, changed_at = CURRENT_TIMESTAMP",
        (coll_str, path.canonical, new_counter, 1 if deleted else 0),
    )
    if deleted:
        await _prune_tombstones_in_tx(
            conn, coll_str, max_age=max_age, max_per_collection=max_per_collection
        )
    return SyncToken.for_collection(coll_str, new_counter).uri


async def delete_collection_sync_in_tx(
    conn: aiosqlite.Connection, collection: CollectionPath
) -> None:
    """Remove sync state and tombstones for `collection` and all descendants."""
    coll_str = collection.canonical
    await conn.execute(
        "DELETE FROM webdav_sync_collections "
        f"WHERE {DESCENDANT_OR_SELF_SQL.format(col='collection_path')}",
        (coll_str, coll_str, coll_str, coll_str, coll_str),
    )


class SQLiteSyncStore(SQLiteSidecar):
    """SQLite-backed metadata-free RFC 6578 `SyncStore` sidecar."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        base: SQLiteBase | None = None,
        tombstone_max_age: timedelta | None = DEFAULT_TOMBSTONE_MAX_AGE,
        tombstone_max_per_collection: int | None = DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    ) -> None:
        validate_tombstone_retention(tombstone_max_age, tombstone_max_per_collection)
        super().__init__(db_path, base, ensure_sync_schema)
        self._max_age = tombstone_max_age
        self._max_per_collection = tombstone_max_per_collection

    async def init_collection(self, collection: CollectionPath) -> str:
        """Idempotently initialize sync state for `collection` and return its token URI."""
        async with self.acquire_connection(write=True) as conn:
            return await init_collection_sync_in_tx(conn, collection)

    async def get_sync_token(self, collection: CollectionPath) -> str | None:
        """Return the latest sync token URI for `collection`, or `None` if uninitialized."""
        async with self.acquire_connection(write=False) as conn:
            return await get_sync_token_in_tx(conn, collection)

    async def get_sync_changes(
        self,
        collection: CollectionPath,
        sync_token: str | None = None,
        limit: int | None = None,
    ) -> SyncDelta:
        """Return changed and deleted paths since `sync_token` (`None` for initial sync)."""
        async with self.acquire_connection(write=False) as conn:
            return await get_sync_changes_in_tx(conn, collection, sync_token, limit)

    async def record_change(
        self,
        collection: CollectionPath,
        path: ResourcePath,
        *,
        deleted: bool,
    ) -> str:
        """Record an upsert (`deleted=False`) or tombstone (`deleted=True`)."""
        async with self.acquire_connection(write=True) as conn:
            return await record_sync_change_in_tx(
                conn,
                collection,
                path,
                deleted=deleted,
                max_age=self._max_age,
                max_per_collection=self._max_per_collection,
            )

    async def delete_collection_sync(self, collection: CollectionPath) -> None:
        """Remove sync state and tombstones for `collection` and all descendants."""
        async with self.acquire_connection(write=True) as conn:
            await delete_collection_sync_in_tx(conn, collection)
