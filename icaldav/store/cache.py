"""Client-side sync cache protocol and lightweight SQLite/in-memory implementations.

Stores cached calendar resources, ETags, and opaque remote RFC 6578 sync tokens
for `CalDavSyncManager` without server-only state such as tombstones, counters,
dead properties, or ACLs.
"""

from __future__ import annotations

from contextlib import AbstractAsyncContextManager
from pathlib import Path
from typing import Protocol
from urllib.parse import urlsplit

import aiosqlite

from icaldav.store.sqlite_base import row_to_resource
from icaldav.store.types import CalendarResource
from icaldav.webdav.store.sqlite_base import SQLiteBase, transaction_scope
from icaldav.webdav.store.types import CollectionPath, ResourcePath

__all__ = ["MemorySyncCache", "SQLiteSyncCache", "SyncCache"]

_DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}

_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS sync_tokens (
        origin TEXT NOT NULL DEFAULT '',
        collection_path TEXT NOT NULL,
        sync_token TEXT NOT NULL,
        PRIMARY KEY (origin, collection_path)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS cached_resources (
        origin TEXT NOT NULL DEFAULT '',
        path TEXT NOT NULL,
        collection_path TEXT NOT NULL,
        etag TEXT NOT NULL,
        ics_data TEXT NOT NULL,
        uid TEXT,
        PRIMARY KEY (origin, path)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_cached_resources_origin_collection
        ON cached_resources(origin, collection_path)
    """,
)

_MIGRATE_LEGACY_STATEMENTS: tuple[str, ...] = (
    "ALTER TABLE sync_tokens RENAME TO _legacy_sync_tokens",
    "ALTER TABLE cached_resources RENAME TO _legacy_cached_resources",
    "DROP INDEX IF EXISTS idx_cached_resources_collection",
    *_SCHEMA_STATEMENTS,
    """
    INSERT INTO sync_tokens (origin, collection_path, sync_token)
    SELECT '', collection_path, sync_token FROM _legacy_sync_tokens
    """,
    """
    INSERT INTO cached_resources (origin, path, collection_path, etag, ics_data, uid)
    SELECT '', path, collection_path, etag, ics_data, uid FROM _legacy_cached_resources
    """,
    "DROP TABLE _legacy_sync_tokens",
    "DROP TABLE _legacy_cached_resources",
)


def normalize_cache_origin(url_or_origin: str) -> str:
    """Normalize an HTTP(S) URL or origin into canonical `scheme://host[:port]`."""
    try:
        parsed = urlsplit(url_or_origin)
        port = parsed.port
    except ValueError as err:
        raise ValueError(
            f"SyncCache origin must be an http:// or https:// URL with a host, got {url_or_origin!r}"
        ) from err
    scheme = parsed.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not parsed.hostname:
        raise ValueError(
            f"SyncCache origin must be an http:// or https:// URL with a host, got {url_or_origin!r}"
        )
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        raise ValueError("SyncCache origin must not include userinfo credentials")
    host = parsed.hostname.lower()
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in host):
        raise ValueError(
            f"SyncCache origin host contains disallowed whitespace or control characters: {url_or_origin!r}"
        )
    formatted_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    if port is None or port == _DEFAULT_PORTS[scheme]:
        return f"{scheme}://{formatted_host}"
    return f"{scheme}://{formatted_host}:{port}"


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
    """Persistent client sync cache backed by an SQLite database.

    Pass `origin="https://server.example"` (or call `cache.for_origin(url)`) to
    isolate sync tokens and cached resources when sharing one SQLite database
    across multiple CalDAV servers.
    """

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        origin: str | None = None,
    ) -> None:
        """Initialize an SQLite sync cache optionally scoped to a server origin."""
        super().__init__(db_path)
        self._origin = normalize_cache_origin(origin) if origin is not None else ""
        self._bound_origin: str | None = None

    @property
    def origin(self) -> str:
        """Normalized server origin scoping this cache, or `''` when unscoped."""
        return self._origin

    def for_origin(self, url_or_origin: str) -> SyncCache:
        """Return a `SyncCache` view sharing this database scoped to `url_or_origin`."""
        return _ScopedSyncCache(self, normalize_cache_origin(url_or_origin))

    async def _initialize_schema(self, conn: aiosqlite.Connection) -> None:
        # Run DDL/migration inside a single IMMEDIATE transaction so concurrent
        # openers cannot race and partial migrations roll back atomically.
        async with transaction_scope(conn, immediate=True):
            async with conn.execute("PRAGMA table_info(sync_tokens)") as cursor:
                columns = {str(row["name"]) for row in await cursor.fetchall()}
            statements = (
                _MIGRATE_LEGACY_STATEMENTS
                if columns and "origin" not in columns
                else _SCHEMA_STATEMENTS
            )
            for stmt in statements:
                await conn.execute(stmt)

    async def _get_sync_token_for(
        self, origin: str, collection: CollectionPath | str
    ) -> str | None:
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT sync_token FROM sync_tokens WHERE origin = ? AND collection_path = ?",
                (origin, coll_str),
            ) as cursor:
                row = await cursor.fetchone()
            return str(row["sync_token"]) if row is not None else None

    async def _set_sync_token_for(
        self, origin: str, collection: CollectionPath | str, token: str | None
    ) -> None:
        coll_str = CollectionPath.parse(collection).canonical
        token_clean = token.strip() if token is not None else ""
        async with self._acquire(write=True) as conn:
            if not token_clean:
                await conn.execute(
                    "DELETE FROM sync_tokens WHERE origin = ? AND collection_path = ?",
                    (origin, coll_str),
                )
                return
            await conn.execute(
                """
                INSERT INTO sync_tokens (origin, collection_path, sync_token)
                VALUES (?, ?, ?)
                ON CONFLICT(origin, collection_path) DO UPDATE SET
                    sync_token = excluded.sync_token
                """,
                (origin, coll_str, token_clean),
            )

    async def _get_etags_for(
        self, origin: str, collection: CollectionPath | str
    ) -> dict[str, str]:
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT path, etag FROM cached_resources WHERE origin = ? AND collection_path = ?",
                (origin, coll_str),
            ) as cursor:
                rows = await cursor.fetchall()
            return {row["path"]: row["etag"] for row in rows}

    async def _get_resource_for(
        self, origin: str, path: ResourcePath | str
    ) -> CalendarResource | None:
        res_str = ResourcePath.parse(path).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT path, etag, ics_data, uid FROM cached_resources WHERE origin = ? AND path = ?",
                (origin, res_str),
            ) as cursor:
                row = await cursor.fetchone()
            return row_to_resource(row) if row is not None else None

    async def _get_resources_for(
        self, origin: str, collection: CollectionPath | str
    ) -> list[CalendarResource]:
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT path, etag, ics_data, uid FROM cached_resources WHERE origin = ? AND collection_path = ?",
                (origin, coll_str),
            ) as cursor:
                rows = await cursor.fetchall()
            return [row_to_resource(row) for row in rows]

    async def _save_resource_for(self, origin: str, resource: CalendarResource) -> None:
        async with self._acquire(write=True) as conn:
            await conn.execute(
                """
                INSERT INTO cached_resources (origin, path, collection_path, etag, ics_data, uid)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(origin, path) DO UPDATE SET
                    collection_path = excluded.collection_path,
                    etag = excluded.etag,
                    ics_data = excluded.ics_data,
                    uid = excluded.uid
                """,
                (
                    origin,
                    resource.path.canonical,
                    resource.path.collection_path.canonical,
                    resource.etag,
                    resource.ics_data,
                    resource.uid,
                ),
            )

    async def _delete_resource_for(self, origin: str, path: ResourcePath | str) -> bool:
        res_str = ResourcePath.parse(path).canonical
        async with self._acquire(write=True) as conn:
            async with conn.execute(
                "DELETE FROM cached_resources WHERE origin = ? AND path = ?",
                (origin, res_str),
            ) as cursor:
                return cursor.rowcount > 0

    async def get_sync_token(self, collection: CollectionPath | str) -> str | None:
        """Retrieve the stored opaque remote sync token for `collection`, or None."""
        return await self._get_sync_token_for(self._origin, collection)

    async def set_sync_token(
        self, collection: CollectionPath | str, token: str | None
    ) -> None:
        """Store an opaque remote sync token for `collection`, or clear it when None/blank."""
        await self._set_sync_token_for(self._origin, collection, token)

    async def get_etags(self, collection: CollectionPath | str) -> dict[str, str]:
        """Retrieve a mapping of canonical resource href to ETag for `collection`."""
        return await self._get_etags_for(self._origin, collection)

    async def get_resource(self, path: ResourcePath | str) -> CalendarResource | None:
        """Retrieve a single cached calendar resource by its ResourcePath, or None."""
        return await self._get_resource_for(self._origin, path)

    async def get_resources(
        self, collection: CollectionPath | str
    ) -> list[CalendarResource]:
        """Retrieve all cached calendar resources in `collection`."""
        return await self._get_resources_for(self._origin, collection)

    async def save_resource(self, resource: CalendarResource) -> None:
        """Save or overwrite a cached calendar resource."""
        await self._save_resource_for(self._origin, resource)

    async def delete_resource(self, path: ResourcePath | str) -> bool:
        """Delete a cached calendar resource, returning True if it existed."""
        return await self._delete_resource_for(self._origin, path)


class _ScopedSyncCache:
    """Lightweight origin-scoped `SyncCache` view delegating to a parent `SQLiteSyncCache`."""

    def __init__(self, parent: SQLiteSyncCache, origin: str) -> None:
        self._parent = parent
        self._origin = origin

    @property
    def origin(self) -> str:
        """Normalized server origin scoping this cache view."""
        return self._origin

    async def get_sync_token(self, collection: CollectionPath | str) -> str | None:
        return await self._parent._get_sync_token_for(self._origin, collection)

    async def set_sync_token(
        self, collection: CollectionPath | str, token: str | None
    ) -> None:
        await self._parent._set_sync_token_for(self._origin, collection, token)

    async def get_etags(self, collection: CollectionPath | str) -> dict[str, str]:
        return await self._parent._get_etags_for(self._origin, collection)

    async def get_resource(self, path: ResourcePath | str) -> CalendarResource | None:
        return await self._parent._get_resource_for(self._origin, path)

    async def get_resources(
        self, collection: CollectionPath | str
    ) -> list[CalendarResource]:
        return await self._parent._get_resources_for(self._origin, collection)

    async def save_resource(self, resource: CalendarResource) -> None:
        await self._parent._save_resource_for(self._origin, resource)

    async def delete_resource(self, path: ResourcePath | str) -> bool:
        return await self._parent._delete_resource_for(self._origin, path)

    def transaction(self, *, write: bool = False) -> AbstractAsyncContextManager[None]:
        return self._parent.transaction(write=write)

    async def close(self) -> None:
        """No-op; the parent `SQLiteSyncCache` owns the database connection."""


def bind_sync_cache_origin(store: SyncCache, collection_url: str) -> None:
    """Guard against sharing an unscoped or mismatched `SQLiteSyncCache` across origins."""
    if not urlsplit(collection_url).scheme:
        return
    if not isinstance(store, (SQLiteSyncCache, _ScopedSyncCache)):
        return
    target_origin = normalize_cache_origin(collection_url)
    if store.origin:
        if store.origin != target_origin:
            raise ValueError(
                f"SyncCache is scoped to origin {store.origin!r}, "
                f"cannot use with {target_origin!r}."
            )
        return
    assert isinstance(store, SQLiteSyncCache)
    if store._bound_origin is not None and store._bound_origin != target_origin:
        raise ValueError(
            f"SyncCache is already bound to origin {store._bound_origin!r}; "
            f"call cache.for_origin(url) or use a separate cache DB for {target_origin!r}."
        )
    store._bound_origin = target_origin


class MemorySyncCache(SQLiteSyncCache):
    """In-memory client sync cache backed by SQLite `:memory:`."""

    def __init__(self, *, origin: str | None = None) -> None:
        """Initialize an empty in-memory sync cache optionally scoped to a server origin."""
        super().__init__(":memory:", origin=origin)
