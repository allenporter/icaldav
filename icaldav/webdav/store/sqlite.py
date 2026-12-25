"""SQLite-backed streaming `WebDavStore` with `blob_id` chunk storage.

Supports multi-megabyte streaming uploads via spooled temporary staging,
immutable `blob_id`-keyed chunks for tear-free `Range` reads and O(1)
native COPY/MOVE, and optional shared-DB composition with SQLite sidecars
(`SQLitePropertyStore(base=store)`, etc.).

Ownership invariants:
    - Each database file should be owned by a single `SQLiteWebDavStore`
      instance (single process); on first open, unreferenced blob chunks are
      swept assuming no other live instance holds reader pins.
    - Use a dedicated database file separate from `SQLiteStore`.
    - `chunk_size` is immutable per database and checked on open.
"""

from __future__ import annotations

import asyncio
import sqlite3
from collections.abc import AsyncGenerator, AsyncIterator
from pathlib import Path

import aiosqlite

from icaldav.webdav.store.sqlite_base import (
    DESCENDANT_OR_SELF_SQL,
    SQLiteBase,
    migrate_schema,
    parse_sqlite_timestamp,
)
from icaldav.webdav.store.sqlite_chunks import (
    BLOB_CHUNKS_DDL,
    DEFAULT_CHUNK_SIZE,
    DEFAULT_SPOOL_MAX_BYTES,
    BlobPinRegistry,
    stage_stream_to_spool,
    stream_blob_range,
    sweep_orphan_blobs,
    write_spool_chunks,
)
from icaldav.webdav.store.sqlite_transfers import (
    collection_exists,
    resource_exists,
    transfer_collection_in_tx,
    transfer_resource_in_tx,
)
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    ResourceMeta,
    ResourcePath,
    normalize_content_type,
    parent_collection,
    validate_byte_range,
)

_WEBDAV_SCHEMA_VERSION = 1

_META_DDL = """
CREATE TABLE IF NOT EXISTS webdav_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
)
"""

_COLLECTIONS_DDL = """
CREATE TABLE IF NOT EXISTS webdav_collections (
    path TEXT PRIMARY KEY,
    parent_path TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
"""

_RESOURCES_DDL = """
CREATE TABLE IF NOT EXISTS webdav_resources (
    path TEXT PRIMARY KEY,
    collection_path TEXT NOT NULL,
    blob_id TEXT NOT NULL,
    etag TEXT NOT NULL,
    content_type TEXT NOT NULL,
    content_length INTEGER NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(collection_path) REFERENCES webdav_collections(path) ON DELETE CASCADE
)
"""


def _row_to_resource_meta(row: sqlite3.Row) -> ResourceMeta:
    return ResourceMeta(
        path=ResourcePath(path=row["path"]),
        etag=row["etag"],
        content_type=row["content_type"],
        content_length=int(row["content_length"]),
        created_at=parse_sqlite_timestamp(row["created_at"]),
        last_modified=parse_sqlite_timestamp(row["updated_at"]),
    )


def _row_to_collection_meta(row: sqlite3.Row) -> CollectionMeta:
    return CollectionMeta(
        path=CollectionPath(path=row["path"]),
        created_at=parse_sqlite_timestamp(row["created_at"]),
        last_modified=parse_sqlite_timestamp(row["updated_at"]),
    )


async def _migrate_v1(conn: aiosqlite.Connection) -> None:
    await conn.execute(_META_DDL)
    await conn.execute(_COLLECTIONS_DDL)
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_webdav_collections_parent "
        "ON webdav_collections(parent_path)"
    )
    await conn.execute(_RESOURCES_DDL)
    await conn.execute(BLOB_CHUNKS_DDL)
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_webdav_resources_collection "
        "ON webdav_resources(collection_path)"
    )
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_webdav_resources_blob_id "
        "ON webdav_resources(blob_id)"
    )
    await conn.execute(
        "INSERT INTO webdav_collections (path, parent_path) VALUES ('/', NULL) "
        "ON CONFLICT(path) DO NOTHING"
    )


class SQLiteWebDavStore(SQLiteBase):
    """Persistent streaming `WebDavStore` with native resource and collection COPY/MOVE."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        spool_max_bytes: int = DEFAULT_SPOOL_MAX_BYTES,
    ) -> None:
        if chunk_size <= 0:
            raise ValueError(f"chunk_size must be positive, got {chunk_size}")
        if spool_max_bytes <= 0:
            raise ValueError(f"spool_max_bytes must be positive, got {spool_max_bytes}")
        super().__init__(db_path)
        self._chunk_size = chunk_size
        self._spool_max_bytes = spool_max_bytes
        self._pins = BlobPinRegistry()

    async def _initialize_schema(self, conn: aiosqlite.Connection) -> None:
        await migrate_schema(conn, _WEBDAV_SCHEMA_VERSION, {1: _migrate_v1})

    async def _on_connect(self, conn: aiosqlite.Connection) -> None:
        await conn.execute(
            "INSERT INTO webdav_meta (key, value) VALUES ('chunk_size', ?) "
            "ON CONFLICT(key) DO NOTHING",
            (str(self._chunk_size),),
        )
        async with conn.execute(
            "SELECT value FROM webdav_meta WHERE key = 'chunk_size'"
        ) as cursor:
            row = await cursor.fetchone()
        assert row is not None
        stored_chunk_size = int(row["value"])
        if stored_chunk_size != self._chunk_size:
            raise ValueError(
                f"Database chunk_size mismatch: stored {stored_chunk_size}, "
                f"requested {self._chunk_size}"
            )
        await sweep_orphan_blobs(conn)

    async def _validate_write_target(
        self, conn: aiosqlite.Connection, path: ResourcePath
    ) -> None:
        if await collection_exists(conn, path.canonical):
            raise IsADirectoryError(
                f"Cannot write resource over collection: {path.canonical}"
            )
        if not await collection_exists(conn, path.collection_path.canonical):
            raise FileNotFoundError(
                f"Parent collection does not exist: {path.collection_path.canonical}"
            )

    async def get_resource_meta(self, path: ResourcePath) -> ResourceMeta | None:
        """Return lightweight metadata for `path`, or `None` if absent or a collection."""
        async with self.acquire_connection(write=False) as conn:
            async with conn.execute(
                "SELECT path, etag, content_type, content_length, created_at, updated_at "
                "FROM webdav_resources WHERE path = ?",
                (path.canonical,),
            ) as cursor:
                row = await cursor.fetchone()
            return _row_to_resource_meta(row) if row is not None else None

    async def get_collection_meta(self, path: CollectionPath) -> CollectionMeta | None:
        """Return lightweight metadata for `path`, or `None` if absent or a resource."""
        async with self.acquire_connection(write=False) as conn:
            async with conn.execute(
                "SELECT path, created_at, updated_at FROM webdav_collections WHERE path = ?",
                (path.canonical,),
            ) as cursor:
                row = await cursor.fetchone()
            return _row_to_collection_meta(row) if row is not None else None

    async def list_children(
        self, collection: CollectionPath
    ) -> list[CollectionMeta | ResourceMeta]:
        """Return direct child collections and resources sorted by canonical path."""
        coll_str = collection.canonical
        async with self.acquire_connection(write=False) as conn:
            if not await collection_exists(conn, coll_str):
                if await resource_exists(conn, coll_str):
                    raise NotADirectoryError(
                        f"Path is a resource, not a collection: {coll_str}"
                    )
                raise FileNotFoundError(f"Collection not found: {coll_str}")
            async with conn.execute(
                "SELECT path, created_at, updated_at FROM webdav_collections "
                "WHERE parent_path = ?",
                (coll_str,),
            ) as cursor:
                children: list[CollectionMeta | ResourceMeta] = [
                    _row_to_collection_meta(row) for row in await cursor.fetchall()
                ]
            async with conn.execute(
                "SELECT path, etag, content_type, content_length, created_at, updated_at "
                "FROM webdav_resources WHERE collection_path = ?",
                (coll_str,),
            ) as cursor:
                children.extend(
                    _row_to_resource_meta(row) for row in await cursor.fetchall()
                )
        children.sort(key=lambda item: item.path.canonical)
        return children

    async def create_collection(self, path: CollectionPath) -> CollectionMeta:
        """Create a new empty collection at `path`."""
        coll_str = path.canonical
        async with self.acquire_connection(write=True) as conn:
            if await collection_exists(conn, coll_str) or await resource_exists(
                conn, coll_str
            ):
                raise FileExistsError(f"Path already exists: {coll_str}")
            parent = parent_collection(path)
            if not await collection_exists(conn, parent.canonical):
                raise FileNotFoundError(
                    f"Parent collection does not exist: {parent.canonical}"
                )
            async with conn.execute(
                "INSERT INTO webdav_collections (path, parent_path) VALUES (?, ?) "
                "RETURNING path, created_at, updated_at",
                (coll_str, parent.canonical),
            ) as cursor:
                row = await cursor.fetchone()
            assert row is not None
            return _row_to_collection_meta(row)

    async def open_read(
        self,
        path: ResourcePath,
        *,
        start: int = 0,
        end: int | None = None,
    ) -> AsyncGenerator[bytes]:
        """Stream bytes in half-open `[start, end)` from a pinned immutable blob snapshot."""
        validate_byte_range(start, end)
        async with self._pins.lock:
            async with self.acquire_connection(write=False) as conn:
                if await collection_exists(conn, path.canonical):
                    raise IsADirectoryError(
                        f"Path is a collection, not a resource: {path.canonical}"
                    )
                async with conn.execute(
                    "SELECT blob_id, content_length FROM webdav_resources WHERE path = ?",
                    (path.canonical,),
                ) as cursor:
                    row = await cursor.fetchone()
                if row is None:
                    raise FileNotFoundError(f"Resource not found: {path.canonical}")
                blob_id = str(row["blob_id"])
                total = int(row["content_length"])
                self._pins.pin_locked(blob_id)
        try:
            async for chunk in stream_blob_range(
                self,
                blob_id,
                total,
                start=start,
                end=end,
                chunk_size=self._chunk_size,
            ):
                yield chunk
        finally:
            await self._pins.unpin(self, blob_id)

    async def write_resource(
        self,
        path: ResourcePath,
        stream: AsyncIterator[bytes],
        *,
        content_type: str,
        expected_length: int | None = None,
    ) -> ResourceMeta:
        """Atomically stage `stream` to a spool and commit chunks under a fresh `blob_id`."""
        normalized_type = normalize_content_type(content_type)
        async with self.acquire_connection(write=False) as conn:
            await self._validate_write_target(conn, path)

        staged = await stage_stream_to_spool(
            stream,
            expected_length=expected_length,
            chunk_size=self._chunk_size,
            spool_max_bytes=self._spool_max_bytes,
        )
        old_blob_id: str | None = None
        try:
            async with self.acquire_connection(write=True) as conn:
                await self._validate_write_target(conn, path)
                async with conn.execute(
                    "SELECT blob_id FROM webdav_resources WHERE path = ?",
                    (path.canonical,),
                ) as cursor:
                    prev = await cursor.fetchone()
                old_blob_id = str(prev["blob_id"]) if prev is not None else None
                await write_spool_chunks(conn, staged, chunk_size=self._chunk_size)
                async with conn.execute(
                    """
                    INSERT INTO webdav_resources (
                        path, collection_path, blob_id, etag, content_type, content_length
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(path) DO UPDATE SET
                        blob_id = excluded.blob_id,
                        etag = excluded.etag,
                        content_type = excluded.content_type,
                        content_length = excluded.content_length,
                        updated_at = CASE
                            WHEN etag = excluded.etag
                             AND content_type = excluded.content_type
                             AND content_length = excluded.content_length
                            THEN updated_at
                            ELSE CURRENT_TIMESTAMP
                        END
                    RETURNING path, etag, content_type, content_length, created_at, updated_at
                    """,
                    (
                        path.canonical,
                        path.collection_path.canonical,
                        staged.blob_id,
                        staged.etag,
                        normalized_type,
                        staged.content_length,
                    ),
                ) as cursor:
                    row = await cursor.fetchone()
                assert row is not None
                meta = _row_to_resource_meta(row)
        finally:
            await asyncio.to_thread(staged.close)
        if old_blob_id is not None:
            await self._pins.schedule_cleanup(self, [old_blob_id])
        return meta

    async def delete_resource(self, path: ResourcePath) -> bool:
        """Delete a resource at `path`, returning `True` if removed."""
        async with self.acquire_connection(write=True) as conn:
            if await collection_exists(conn, path.canonical):
                raise IsADirectoryError(
                    f"Cannot delete collection as resource: {path.canonical}"
                )
            async with conn.execute(
                "DELETE FROM webdav_resources WHERE path = ? RETURNING blob_id",
                (path.canonical,),
            ) as cursor:
                row = await cursor.fetchone()
        if row is None:
            return False
        await self._pins.schedule_cleanup(self, [str(row["blob_id"])])
        return True

    async def delete_collection(self, path: CollectionPath) -> bool:
        """Delete a collection and all descendants, returning `True` if removed."""
        coll_str = path.canonical
        if coll_str == "/":
            raise ValueError("Cannot delete root collection '/'")
        async with self.acquire_connection(write=True) as conn:
            if await resource_exists(conn, coll_str):
                raise NotADirectoryError(
                    f"Cannot delete resource as collection: {coll_str}"
                )
            if not await collection_exists(conn, coll_str):
                return False
            async with conn.execute(
                "SELECT DISTINCT blob_id FROM webdav_resources "
                f"WHERE {DESCENDANT_OR_SELF_SQL.format(col='collection_path')}",
                (coll_str, coll_str, coll_str, coll_str, coll_str),
            ) as cursor:
                blob_ids = [str(row["blob_id"]) for row in await cursor.fetchall()]
            await conn.execute(
                "DELETE FROM webdav_collections "
                f"WHERE {DESCENDANT_OR_SELF_SQL.format(col='path')}",
                (coll_str, coll_str, coll_str, coll_str, coll_str),
            )
        if blob_ids:
            await self._pins.schedule_cleanup(self, blob_ids)
        return True

    async def copy_resource(
        self,
        source: ResourcePath,
        destination: ResourcePath,
        overwrite: bool = True,
    ) -> bool:
        """Copy a resource by sharing its immutable `blob_id` without duplicating bytes."""
        async with self.acquire_connection(write=True) as conn:
            overwritten, old_blob = await transfer_resource_in_tx(
                conn, source, destination, overwrite=overwrite, is_move=False
            )
        if old_blob is not None:
            await self._pins.schedule_cleanup(self, [old_blob])
        return overwritten

    async def move_resource(
        self,
        source: ResourcePath,
        destination: ResourcePath,
        overwrite: bool = True,
    ) -> bool:
        """Move a resource by updating metadata while keeping its immutable `blob_id`."""
        async with self.acquire_connection(write=True) as conn:
            overwritten, old_blob = await transfer_resource_in_tx(
                conn, source, destination, overwrite=overwrite, is_move=True
            )
        if old_blob is not None:
            await self._pins.schedule_cleanup(self, [old_blob])
        return overwritten

    async def copy_collection(
        self,
        source: CollectionPath,
        destination: CollectionPath,
        *,
        depth: str = "infinity",
        overwrite: bool = True,
    ) -> bool:
        """Copy a collection (`depth` in `{'0', 'infinity'}`) without duplicating blob bytes."""
        if depth not in ("0", "infinity"):
            raise ValueError(f"Invalid collection COPY depth: {depth!r}")
        async with self.acquire_connection(write=True) as conn:
            overwritten, old_blobs = await transfer_collection_in_tx(
                conn,
                source,
                destination,
                copy_members=(depth == "infinity"),
                overwrite=overwrite,
                is_move=False,
            )
        if old_blobs:
            await self._pins.schedule_cleanup(self, old_blobs)
        return overwritten

    async def move_collection(
        self,
        source: CollectionPath,
        destination: CollectionPath,
        *,
        overwrite: bool = True,
    ) -> bool:
        """Move a collection and all descendants while preserving immutable `blob_id`s."""
        async with self.acquire_connection(write=True) as conn:
            overwritten, old_blobs = await transfer_collection_in_tx(
                conn,
                source,
                destination,
                copy_members=True,
                overwrite=overwrite,
                is_move=True,
            )
        if old_blobs:
            await self._pins.schedule_cleanup(self, old_blobs)
        return overwritten
