"""WebDAV-native all-in-one SQLite and in-memory stores (RFC 4918, RFC 3744, RFC 6578).

Tables (`webdav_collections`, `webdav_resources`, `properties`, `acls`, `locks`,
`webdav_sync_collections`, `webdav_sync_entries`) are created with
`CREATE TABLE IF NOT EXISTS` without modifying `PRAGMA user_version`, so
`SQLiteStore` can safely share a database file with `SQLitePrincipalStore`.
"""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import AsyncGenerator, AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import aiosqlite

from icaldav.webdav.store.protocols import WebDavStorage
from icaldav.webdav.store.sqlite_base import (
    DESCENDANT_OR_SELF_SQL,
    SQLiteBase,
    parse_sqlite_timestamp,
)
from icaldav.webdav.store.sqlite_locks import (
    delete_locks_in_subtree_in_tx,
    ensure_lock_schema,
)
from icaldav.webdav.store.sqlite_sidecars import (
    SQLiteAclMixin,
    SQLiteLockMixin,
    SQLitePropertyMixin,
    delete_acl_in_tx,
    delete_properties_in_tx,
    ensure_acl_schema,
    ensure_property_schema,
)
from icaldav.webdav.store.sqlite_sync_sidecar import (
    delete_collection_sync_in_tx,
    ensure_sync_schema,
    get_sync_changes_in_tx,
    get_sync_token_in_tx,
    init_collection_sync_in_tx,
    record_sync_change_in_tx,
)
from icaldav.webdav.store.types import (
    DEFAULT_TOMBSTONE_MAX_AGE,
    DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    CollectionMeta,
    CollectionPath,
    ResourceMeta,
    ResourcePath,
    SyncDelta,
    normalize_content_type,
    parent_collection,
    validate_byte_range,
    validate_tombstone_retention,
)

_READ_CHUNK_SIZE = 64 * 1024

_COLLECTIONS_DDL = """
CREATE TABLE IF NOT EXISTS webdav_collections (
    path TEXT PRIMARY KEY,
    parent_path TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
)
"""

_COLLECTIONS_PARENT_INDEX = (
    "CREATE INDEX IF NOT EXISTS idx_webdav_collections_parent "
    "ON webdav_collections(parent_path)"
)

_RESOURCES_DDL = """
CREATE TABLE IF NOT EXISTS webdav_resources (
    path TEXT PRIMARY KEY,
    collection_path TEXT NOT NULL,
    etag TEXT NOT NULL,
    content_type TEXT NOT NULL,
    content_length INTEGER NOT NULL,
    body BLOB NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
)
"""

_RESOURCES_COLL_INDEX = (
    "CREATE INDEX IF NOT EXISTS idx_webdav_resources_collection "
    "ON webdav_resources(collection_path)"
)

_RESOURCE_META_COLS = "path, etag, content_type, content_length, created_at, updated_at"


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _row_to_resource_meta(row: sqlite3.Row) -> ResourceMeta:
    return ResourceMeta(
        path=ResourcePath(path=row["path"]),
        etag=row["etag"],
        content_type=row["content_type"],
        content_length=row["content_length"],
        created_at=parse_sqlite_timestamp(row["created_at"]),
        last_modified=parse_sqlite_timestamp(row["updated_at"]),
    )


def _row_to_collection_meta(row: sqlite3.Row) -> CollectionMeta:
    return CollectionMeta(
        path=CollectionPath(path=row["path"]),
        created_at=parse_sqlite_timestamp(row["created_at"]),
        last_modified=parse_sqlite_timestamp(row["updated_at"]),
    )


async def _stage_bytes(
    stream: AsyncIterator[bytes], *, expected_length: int | None
) -> tuple[bytes, str]:
    if expected_length is not None and expected_length < 0:
        raise ValueError(
            f"expected_length must be non-negative or None, got {expected_length}"
        )
    hasher = hashlib.sha256()
    buf = bytearray()
    total = 0
    async for chunk in stream:
        if not chunk:
            continue
        total += len(chunk)
        if expected_length is not None and total > expected_length:
            raise ValueError(f"Upload exceeded expected_length={expected_length} bytes")
        hasher.update(chunk)
        buf.extend(chunk)
    if expected_length is not None and total != expected_length:
        raise ValueError(
            f"Upload length mismatch: received {total} bytes, expected {expected_length}"
        )
    return bytes(buf), f'"{hasher.hexdigest()[:32]}"'


async def _collection_exists_in_tx(conn: aiosqlite.Connection, path_str: str) -> bool:
    if path_str == "/":
        return True
    async with conn.execute(
        "SELECT 1 FROM webdav_collections WHERE path = ?", (path_str,)
    ) as cursor:
        return await cursor.fetchone() is not None


async def _resource_exists_in_tx(conn: aiosqlite.Connection, path_str: str) -> bool:
    if path_str == "/":
        return False
    async with conn.execute(
        "SELECT 1 FROM webdav_resources WHERE path = ?", (path_str,)
    ) as cursor:
        return await cursor.fetchone() is not None


class SQLiteStore(SQLiteBase, SQLitePropertyMixin, SQLiteAclMixin, SQLiteLockMixin):
    """All-in-one persistent WebDAV store backed by a single SQLite database.

    Implements `WebDavStore`, `PropertyStore`, `LockStore`, `AclStore`,
    `SyncStore`, `TransactionalStore`, `OverwriteDeleteStore`, and
    `WebDavStorageProvider` in one atomic transaction coordinator.
    """

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        tombstone_max_age: timedelta | None = DEFAULT_TOMBSTONE_MAX_AGE,
        tombstone_max_per_collection: int | None = DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    ) -> None:
        validate_tombstone_retention(tombstone_max_age, tombstone_max_per_collection)
        super().__init__(db_path)
        self._max_age = tombstone_max_age
        self._max_per_collection = tombstone_max_per_collection

    async def _initialize_schema(self, conn: aiosqlite.Connection) -> None:
        await conn.execute(_COLLECTIONS_DDL)
        await conn.execute(_COLLECTIONS_PARENT_INDEX)
        await conn.execute(_RESOURCES_DDL)
        await conn.execute(_RESOURCES_COLL_INDEX)
        await ensure_property_schema(conn)
        await ensure_acl_schema(conn)
        await ensure_lock_schema(conn)
        await ensure_sync_schema(conn)

    def as_storage(
        self,
        *,
        properties: bool = True,
        locks: bool = True,
        acls: bool = False,
        sync: bool = True,
    ) -> WebDavStorage:
        """Return a unified `WebDavStorage` bundle sharing this store's transaction."""
        return WebDavStorage(
            files=self,
            properties=self if properties else None,
            locks=self if locks else None,
            acls=self if acls else None,
            sync=self if sync else None,
            transaction=self,
        )

    async def get_resource_meta(self, path: ResourcePath) -> ResourceMeta | None:
        """Return lightweight metadata for `path`, or `None` if absent or a collection."""
        res_str = path.canonical
        if res_str == "/":
            return None
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                f"SELECT {_RESOURCE_META_COLS} FROM webdav_resources WHERE path = ?",
                (res_str,),
            ) as cursor:
                row = await cursor.fetchone()
        return _row_to_resource_meta(row) if row is not None else None

    async def get_collection_meta(self, path: CollectionPath) -> CollectionMeta | None:
        """Return lightweight metadata for `path`, or `None` if absent or a resource."""
        coll_str = path.canonical
        if coll_str == "/":
            return CollectionMeta(path=CollectionPath(path="/"))
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT path, created_at, updated_at FROM webdav_collections WHERE path = ?",
                (coll_str,),
            ) as cursor:
                row = await cursor.fetchone()
        return _row_to_collection_meta(row) if row is not None else None

    async def list_children(
        self, collection: CollectionPath
    ) -> list[CollectionMeta | ResourceMeta]:
        """Return direct child collections and resources sorted by canonical path."""
        coll_str = collection.canonical
        async with self._acquire(write=False) as conn:
            if coll_str != "/":
                if not await _collection_exists_in_tx(conn, coll_str):
                    if await _resource_exists_in_tx(conn, coll_str):
                        raise NotADirectoryError(
                            f"Path is a resource, not a collection: {coll_str}"
                        )
                    raise FileNotFoundError(f"Collection does not exist: {coll_str}")
            async with conn.execute(
                f"SELECT {_RESOURCE_META_COLS} FROM webdav_resources "
                "WHERE collection_path = ?",
                (coll_str,),
            ) as cursor:
                res_rows = await cursor.fetchall()
            async with conn.execute(
                "SELECT path, created_at, updated_at FROM webdav_collections "
                "WHERE parent_path = ?",
                (coll_str,),
            ) as cursor:
                coll_rows = await cursor.fetchall()
        children: list[CollectionMeta | ResourceMeta] = [
            _row_to_resource_meta(r) for r in res_rows
        ]
        children.extend(_row_to_collection_meta(row) for row in coll_rows)
        children.sort(key=lambda item: item.path.canonical)
        return children

    async def create_collection(self, path: CollectionPath) -> CollectionMeta:
        """Create a new empty collection at `path`."""
        coll_str = path.canonical
        if coll_str == "/":
            raise FileExistsError("Root collection '/' already exists")
        parent = parent_collection(path)
        assert parent is not None
        now = _now_iso()
        async with self._acquire(write=True) as conn:
            if await _collection_exists_in_tx(
                conn, coll_str
            ) or await _resource_exists_in_tx(conn, coll_str):
                raise FileExistsError(f"Path already exists: {coll_str}")
            if not await _collection_exists_in_tx(conn, parent.canonical):
                raise FileNotFoundError(
                    f"Parent collection does not exist: {parent.canonical}"
                )
            await conn.execute(
                "INSERT INTO webdav_collections (path, parent_path, created_at, updated_at) "
                "VALUES (?, ?, ?, ?)",
                (coll_str, parent.canonical, now, now),
            )
            await init_collection_sync_in_tx(conn, path)
        ts = parse_sqlite_timestamp(now)
        return CollectionMeta(path=path, created_at=ts, last_modified=ts)

    async def open_read(
        self,
        path: ResourcePath,
        *,
        start: int = 0,
        end: int | None = None,
    ) -> AsyncGenerator[bytes]:
        """Stream bytes in `[start, end)` from `path`."""
        validate_byte_range(start, end)
        res_str = path.canonical
        if res_str == "/":
            raise IsADirectoryError("Cannot read root collection '/' as a resource")
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT body FROM webdav_resources WHERE path = ?", (res_str,)
            ) as cursor:
                row = await cursor.fetchone()
            if row is None:
                if await _collection_exists_in_tx(conn, res_str):
                    raise IsADirectoryError(
                        f"Cannot read collection as a resource: {res_str}"
                    )
                raise FileNotFoundError(f"Resource does not exist: {res_str}")
            body: bytes = bytes(row["body"])
        sliced = body[start:end]
        for offset in range(0, len(sliced), _READ_CHUNK_SIZE):
            yield sliced[offset : offset + _READ_CHUNK_SIZE]

    async def write_resource(
        self,
        path: ResourcePath,
        stream: AsyncIterator[bytes],
        *,
        content_type: str,
        expected_length: int | None = None,
    ) -> ResourceMeta:
        """Atomically stage and commit `stream` at `path`, returning `ResourceMeta`."""
        normalized_ct = normalize_content_type(content_type)
        res_str = path.canonical
        coll = path.collection_path
        if res_str == "/":
            raise IsADirectoryError("Cannot write resource over collection: /")
        async with self._acquire(write=False) as conn:
            if await _collection_exists_in_tx(conn, res_str):
                raise IsADirectoryError(
                    f"Cannot write resource over collection: {res_str}"
                )
            if not await _collection_exists_in_tx(conn, coll.canonical):
                raise FileNotFoundError(
                    f"Parent collection does not exist: {coll.canonical}"
                )
        body, etag = await _stage_bytes(stream, expected_length=expected_length)
        now = _now_iso()
        async with self._acquire(write=True) as conn:
            if await _collection_exists_in_tx(conn, res_str):
                raise IsADirectoryError(
                    f"Cannot write resource over collection: {res_str}"
                )
            if not await _collection_exists_in_tx(conn, coll.canonical):
                raise FileNotFoundError(
                    f"Parent collection does not exist: {coll.canonical}"
                )
            async with conn.execute(
                f"SELECT {_RESOURCE_META_COLS} FROM webdav_resources WHERE path = ?",
                (res_str,),
            ) as cursor:
                existing = await cursor.fetchone()
            if existing is not None:
                created_at = existing["created_at"]
                unchanged = (
                    existing["etag"] == etag
                    and existing["content_type"] == normalized_ct
                    and existing["content_length"] == len(body)
                )
                updated_at = existing["updated_at"] if unchanged else now
            else:
                created_at = now
                updated_at = now
            await conn.execute(
                """
                INSERT INTO webdav_resources (
                    path, collection_path, etag, content_type,
                    content_length, body, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(path) DO UPDATE SET
                    etag = excluded.etag,
                    content_type = excluded.content_type,
                    content_length = excluded.content_length,
                    body = excluded.body,
                    updated_at = excluded.updated_at
                """,
                (
                    res_str,
                    coll.canonical,
                    etag,
                    normalized_ct,
                    len(body),
                    body,
                    created_at,
                    updated_at,
                ),
            )
            await record_sync_change_in_tx(
                conn,
                coll,
                path,
                deleted=False,
                max_age=self._max_age,
                max_per_collection=self._max_per_collection,
            )
        return ResourceMeta(
            path=path,
            etag=etag,
            content_type=normalized_ct,
            content_length=len(body),
            created_at=parse_sqlite_timestamp(created_at),
            last_modified=parse_sqlite_timestamp(updated_at),
        )

    async def _delete_resource_impl(
        self, path: ResourcePath, *, preserve_root_lock: bool
    ) -> bool:
        res_str = path.canonical
        if res_str == "/":
            raise IsADirectoryError("Cannot delete root collection '/' as a resource")
        async with self._acquire(write=True) as conn:
            if await _collection_exists_in_tx(conn, res_str):
                raise IsADirectoryError(
                    f"Cannot delete collection as a resource: {res_str}"
                )
            cursor = await conn.execute(
                "DELETE FROM webdav_resources WHERE path = ?", (res_str,)
            )
            if cursor.rowcount == 0:
                return False
            await delete_properties_in_tx(conn, res_str, recursive=False)
            await delete_acl_in_tx(conn, res_str, recursive=False)
            await delete_locks_in_subtree_in_tx(
                conn, res_str, preserve_root=preserve_root_lock
            )
            await record_sync_change_in_tx(
                conn,
                path.collection_path,
                path,
                deleted=True,
                max_age=self._max_age,
                max_per_collection=self._max_per_collection,
            )
            return True

    async def delete_resource(self, path: ResourcePath) -> bool:
        """Delete a resource and its dead properties, ACLs, locks, and sync state."""
        return await self._delete_resource_impl(path, preserve_root_lock=False)

    async def delete_resource_for_overwrite(self, path: ResourcePath) -> bool:
        """Delete a resource while preserving its direct root lock (RFC 4918 §7.6)."""
        return await self._delete_resource_impl(path, preserve_root_lock=True)

    async def _delete_collection_impl(
        self, path: CollectionPath, *, preserve_root_lock: bool
    ) -> bool:
        coll_str = path.canonical
        if coll_str == "/":
            raise ValueError("Cannot delete root collection '/'")
        async with self._acquire(write=True) as conn:
            if await _resource_exists_in_tx(conn, coll_str):
                raise NotADirectoryError(
                    f"Cannot delete resource as a collection: {coll_str}"
                )
            if not await _collection_exists_in_tx(conn, coll_str):
                return False
            params = (coll_str, coll_str, coll_str, coll_str, coll_str)
            await conn.execute(
                f"DELETE FROM webdav_resources WHERE {DESCENDANT_OR_SELF_SQL.format(col='path')}",
                params,
            )
            await conn.execute(
                f"DELETE FROM webdav_collections WHERE {DESCENDANT_OR_SELF_SQL.format(col='path')}",
                params,
            )
            await delete_properties_in_tx(conn, coll_str, recursive=True)
            await delete_acl_in_tx(conn, coll_str, recursive=True)
            await delete_locks_in_subtree_in_tx(
                conn, coll_str, preserve_root=preserve_root_lock
            )
            await delete_collection_sync_in_tx(conn, path)
            return True

    async def delete_collection(self, path: CollectionPath) -> bool:
        """Delete a collection, all descendants, and associated sidecar state."""
        return await self._delete_collection_impl(path, preserve_root_lock=False)

    async def delete_collection_for_overwrite(self, path: CollectionPath) -> bool:
        """Delete a collection while preserving its direct root lock (RFC 4918 §7.6)."""
        return await self._delete_collection_impl(path, preserve_root_lock=True)

    async def init_collection(self, collection: CollectionPath) -> str:
        """Idempotently initialize sync tracking for `collection`."""
        async with self._acquire(write=True) as conn:
            return await init_collection_sync_in_tx(conn, collection)

    async def get_sync_token(self, collection: CollectionPath) -> str | None:
        """Return the latest sync token URI for `collection`, or `None` if absent."""
        async with self._acquire(write=False) as conn:
            return await get_sync_token_in_tx(conn, collection)

    async def get_sync_changes(
        self,
        collection: CollectionPath,
        sync_token: str | None = None,
        limit: int | None = None,
    ) -> SyncDelta:
        """Return changed and deleted paths since `sync_token`."""
        async with self._acquire(write=False) as conn:
            return await get_sync_changes_in_tx(conn, collection, sync_token, limit)

    async def record_change(
        self,
        collection: CollectionPath,
        path: ResourcePath,
        *,
        deleted: bool,
    ) -> str:
        """Record an upsert (`deleted=False`) or tombstone (`deleted=True`)."""
        async with self._acquire(write=True) as conn:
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
        async with self._acquire(write=True) as conn:
            await delete_collection_sync_in_tx(conn, collection)


class MemoryStore(SQLiteStore):
    """All-in-one in-memory WebDAV store backed by an inline SQLite `:memory:` database."""

    def __init__(
        self,
        *,
        tombstone_max_age: timedelta | None = DEFAULT_TOMBSTONE_MAX_AGE,
        tombstone_max_per_collection: int | None = DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    ) -> None:
        super().__init__(
            ":memory:",
            tombstone_max_age=tombstone_max_age,
            tombstone_max_per_collection=tombstone_max_per_collection,
        )
