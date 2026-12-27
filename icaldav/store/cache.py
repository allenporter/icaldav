"""Client-side sync cache protocol and lightweight SQLite/in-memory implementations.

Stores cached calendar resources, ETags, and opaque remote RFC 6578 sync tokens
for `CalDavSyncManager` without server-only state such as tombstones, counters,
dead properties, or ACLs.
"""

from __future__ import annotations

from contextlib import AbstractAsyncContextManager
from typing import Protocol

import aiosqlite

from icaldav.store.sqlite_base import row_to_resource
from icaldav.store.types import CalendarResource
from icaldav.webdav.store.sqlite_base import SQLiteBase
from icaldav.webdav.store.types import CollectionPath, ResourcePath

_CACHE_SCHEMA = """
CREATE TABLE IF NOT EXISTS sync_tokens (
    collection_path TEXT PRIMARY KEY,
    sync_token TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cached_resources (
    path TEXT PRIMARY KEY,
    collection_path TEXT NOT NULL,
    etag TEXT NOT NULL,
    ics_data TEXT NOT NULL,
    uid TEXT
);

CREATE INDEX IF NOT EXISTS idx_cached_resources_collection
    ON cached_resources(collection_path);
"""


class SyncCache(Protocol):
    """Protocol for client-side calendar resource and remote sync-token caching."""

    async def get_sync_token(self, collection: CollectionPath) -> str | None:
        """Retrieve the stored opaque remote sync token for `collection`, or None."""
        ...

    async def set_sync_token(
        self, collection: CollectionPath, token: str | None
    ) -> None:
        """Store an opaque remote sync token for `collection`, or clear it when None/blank."""
        ...

    async def get_etags(self, collection: CollectionPath) -> dict[str, str]:
        """Retrieve a mapping of canonical resource href to ETag for `collection`."""
        ...

    async def get_resource(self, path: ResourcePath) -> CalendarResource | None:
        """Retrieve a single cached calendar resource by its ResourcePath, or None."""
        ...

    async def get_resources(self, collection: CollectionPath) -> list[CalendarResource]:
        """Retrieve all cached calendar resources in `collection`."""
        ...

    async def save_resource(self, resource: CalendarResource) -> None:
        """Save or overwrite a cached calendar resource."""
        ...

    async def delete_resource(self, path: ResourcePath) -> bool:
        """Delete a cached calendar resource, returning True if it existed."""
        ...

    def transaction(self, *, write: bool = False) -> AbstractAsyncContextManager[None]:
        """Run one or more cache operations inside an atomic transaction."""
        ...

    async def close(self) -> None:
        """Close underlying storage resources."""
        ...


class SQLiteSyncCache(SQLiteBase):
    """Persistent client sync cache backed by an SQLite database."""

    async def _initialize_schema(self, conn: aiosqlite.Connection) -> None:
        await conn.executescript(_CACHE_SCHEMA)

    async def get_sync_token(self, collection: CollectionPath | str) -> str | None:
        """Retrieve the stored opaque remote sync token for `collection`, or None."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT sync_token FROM sync_tokens WHERE collection_path = ?",
                (coll_str,),
            ) as cursor:
                row = await cursor.fetchone()
            return str(row["sync_token"]) if row is not None else None

    async def set_sync_token(
        self, collection: CollectionPath | str, token: str | None
    ) -> None:
        """Store an opaque remote sync token for `collection`, or clear it when None/blank."""
        coll_str = CollectionPath.parse(collection).canonical
        token_clean = token.strip() if token is not None else ""
        async with self._acquire(write=True) as conn:
            if not token_clean:
                await conn.execute(
                    "DELETE FROM sync_tokens WHERE collection_path = ?",
                    (coll_str,),
                )
                return
            await conn.execute(
                """
                INSERT INTO sync_tokens (collection_path, sync_token)
                VALUES (?, ?)
                ON CONFLICT(collection_path) DO UPDATE SET
                    sync_token = excluded.sync_token
                """,
                (coll_str, token_clean),
            )

    async def get_etags(self, collection: CollectionPath | str) -> dict[str, str]:
        """Retrieve a mapping of canonical resource href to ETag for `collection`."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT path, etag FROM cached_resources WHERE collection_path = ?",
                (coll_str,),
            ) as cursor:
                rows = await cursor.fetchall()
            return {row["path"]: row["etag"] for row in rows}

    async def get_resource(self, path: ResourcePath | str) -> CalendarResource | None:
        """Retrieve a single cached calendar resource by its ResourcePath, or None."""
        res_str = ResourcePath.parse(path).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT path, etag, ics_data, uid FROM cached_resources WHERE path = ?",
                (res_str,),
            ) as cursor:
                row = await cursor.fetchone()
            return row_to_resource(row) if row is not None else None

    async def get_resources(
        self, collection: CollectionPath | str
    ) -> list[CalendarResource]:
        """Retrieve all cached calendar resources in `collection`."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT path, etag, ics_data, uid FROM cached_resources WHERE collection_path = ?",
                (coll_str,),
            ) as cursor:
                rows = await cursor.fetchall()
            return [row_to_resource(row) for row in rows]

    async def save_resource(self, resource: CalendarResource) -> None:
        """Save or overwrite a cached calendar resource."""
        async with self._acquire(write=True) as conn:
            await conn.execute(
                """
                INSERT INTO cached_resources (path, collection_path, etag, ics_data, uid)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(path) DO UPDATE SET
                    collection_path = excluded.collection_path,
                    etag = excluded.etag,
                    ics_data = excluded.ics_data,
                    uid = excluded.uid
                """,
                (
                    resource.path.canonical,
                    resource.path.collection_path.canonical,
                    resource.etag,
                    resource.ics_data,
                    resource.uid,
                ),
            )

    async def delete_resource(self, path: ResourcePath | str) -> bool:
        """Delete a cached calendar resource, returning True if it existed."""
        res_str = ResourcePath.parse(path).canonical
        async with self._acquire(write=True) as conn:
            async with conn.execute(
                "DELETE FROM cached_resources WHERE path = ?",
                (res_str,),
            ) as cursor:
                return cursor.rowcount > 0


class MemorySyncCache(SQLiteSyncCache):
    """In-memory client sync cache backed by SQLite `:memory:`."""

    def __init__(self) -> None:
        """Initialize an empty in-memory sync cache."""
        super().__init__(":memory:")
