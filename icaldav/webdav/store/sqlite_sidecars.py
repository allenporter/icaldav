"""SQLite implementations and transaction helpers for optional WebDAV sidecars.

Tables are created with `CREATE TABLE IF NOT EXISTS` without modifying
`PRAGMA user_version`, so sidecars can safely share a database file or a
`SQLiteBase` instance with other stores (e.g. `SQLiteStore`).

RFC References:
    - RFC 3744 §8.1: WebDAV Access Control storage.
    - RFC 4918 §6, §9.2: Level 2 write locks and dead properties.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from itertools import batched
from pathlib import Path

import aiosqlite

from icaldav.webdav.store.sqlite_base import (
    DESCENDANT_OR_SELF_SQL,
    SQLITE_IN_CHUNK_SIZE,
    SQLiteBase,
)
from icaldav.webdav.store.sqlite_locks import (
    create_lock_in_tx,
    delete_lock_in_tx,
    delete_locks_in_subtree_in_tx,
    ensure_lock_schema,
    get_lock_in_tx,
    get_locks_in_scope_batch_in_tx,
    get_locks_in_scope_in_tx,
    get_locks_in_subtree_in_tx,
    refresh_lock_in_tx,
)
from icaldav.webdav.store.types import (
    CollectionPath,
    LockRecord,
    NewLock,
    PropertyTag,
    ResourcePath,
    normalize_path,
)

UPSERT_PROPERTY_SQL = """
INSERT INTO properties (path, namespace, name, value)
VALUES (?, ?, ?, ?)
ON CONFLICT(path, namespace, name) DO UPDATE SET value = excluded.value
"""

_PROPERTIES_DDL = """
CREATE TABLE IF NOT EXISTS properties (
    path TEXT NOT NULL,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (path, namespace, name)
)
"""

_ACLS_DDL = """
CREATE TABLE IF NOT EXISTS acls (
    path TEXT PRIMARY KEY,
    acl_json TEXT NOT NULL
)
"""


async def ensure_property_schema(conn: aiosqlite.Connection) -> None:
    """Create the `properties` table if missing."""
    await conn.execute(_PROPERTIES_DDL)


async def ensure_acl_schema(conn: aiosqlite.Connection) -> None:
    """Create the `acls` table if missing."""
    await conn.execute(_ACLS_DDL)


async def get_properties_in_tx(
    conn: aiosqlite.Connection, path_str: str
) -> dict[PropertyTag, str]:
    """Retrieve custom dead properties for a canonical path inside an active transaction."""
    async with conn.execute(
        "SELECT namespace, name, value FROM properties WHERE path = ?",
        (path_str,),
    ) as cursor:
        rows = await cursor.fetchall()
    return {PropertyTag(r["namespace"], r["name"]): r["value"] for r in rows}


async def get_properties_batch_in_tx(
    conn: aiosqlite.Connection, path_strs: Sequence[str]
) -> dict[str, dict[PropertyTag, str]]:
    """Retrieve custom dead properties for multiple canonical paths in batched queries."""
    unique = list(dict.fromkeys(path_strs))
    result: dict[str, dict[PropertyTag, str]] = {}
    for chunk in batched(unique, SQLITE_IN_CHUNK_SIZE):
        placeholders = ",".join("?" for _ in chunk)
        async with conn.execute(
            f"SELECT path, namespace, name, value FROM properties "
            f"WHERE path IN ({placeholders})",
            chunk,
        ) as cursor:
            for row in await cursor.fetchall():
                result.setdefault(row["path"], {})[
                    PropertyTag(row["namespace"], row["name"])
                ] = row["value"]
    return result


async def set_properties_in_tx(
    conn: aiosqlite.Connection,
    path_str: str,
    set_props: dict[PropertyTag, str],
    remove_props: list[PropertyTag] | None,
) -> None:
    """Set or remove custom dead properties for a canonical path inside a write transaction."""
    if set_props:
        await conn.executemany(
            UPSERT_PROPERTY_SQL,
            [
                (path_str, tag.namespace, tag.name, val)
                for tag, val in set_props.items()
            ],
        )
    if remove_props:
        await conn.executemany(
            "DELETE FROM properties WHERE path = ? AND namespace = ? AND name = ?",
            [(path_str, tag.namespace, tag.name) for tag in remove_props],
        )


async def delete_properties_in_tx(
    conn: aiosqlite.Connection, path_str: str, *, recursive: bool
) -> None:
    """Delete properties on `path_str` (and descendants when `recursive` is `True`)."""
    if not recursive:
        await conn.execute("DELETE FROM properties WHERE path = ?", (path_str,))
        return
    await conn.execute(
        f"DELETE FROM properties WHERE {DESCENDANT_OR_SELF_SQL.format(col='path')}",
        (path_str, path_str, path_str, path_str, path_str),
    )


async def get_acl_in_tx(conn: aiosqlite.Connection, path_key: str) -> str | None:
    """Retrieve serialized ACL JSON for a canonical path, or `None` if using default ACL."""
    async with conn.execute(
        "SELECT acl_json FROM acls WHERE path = ?",
        (path_key,),
    ) as cursor:
        row = await cursor.fetchone()
    return str(row["acl_json"]) if row is not None else None


async def get_acls_batch_in_tx(
    conn: aiosqlite.Connection, path_strs: Sequence[str]
) -> dict[str, str]:
    """Retrieve serialized ACL JSON for multiple canonical paths in batched queries."""
    unique = list(dict.fromkeys(path_strs))
    result: dict[str, str] = {}
    for chunk in batched(unique, SQLITE_IN_CHUNK_SIZE):
        placeholders = ",".join("?" for _ in chunk)
        async with conn.execute(
            f"SELECT path, acl_json FROM acls WHERE path IN ({placeholders})",
            chunk,
        ) as cursor:
            for row in await cursor.fetchall():
                result[row["path"]] = str(row["acl_json"])
    return result


async def set_acl_in_tx(
    conn: aiosqlite.Connection, path_key: str, acl_json: str
) -> None:
    """Persist serialized ACL JSON for a canonical path."""
    await conn.execute(
        "INSERT INTO acls (path, acl_json) VALUES (?, ?) "
        "ON CONFLICT(path) DO UPDATE SET acl_json = excluded.acl_json",
        (path_key, acl_json),
    )


async def delete_acl_in_tx(
    conn: aiosqlite.Connection, path_key: str, *, recursive: bool
) -> None:
    """Delete ACL on `path_key` (and descendants when `recursive` is `True`)."""
    if not recursive:
        await conn.execute("DELETE FROM acls WHERE path = ?", (path_key,))
        return
    await conn.execute(
        f"DELETE FROM acls WHERE {DESCENDANT_OR_SELF_SQL.format(col='path')}",
        (path_key, path_key, path_key, path_key, path_key),
    )


class _SidecarDB(SQLiteBase):
    """Standalone `SQLiteBase` running idempotent table DDL without touching `user_version`."""

    def __init__(
        self,
        db_path: str | Path,
        init_fn: Callable[[aiosqlite.Connection], Awaitable[None]],
    ) -> None:
        super().__init__(db_path)
        self._init_fn = init_fn

    async def _initialize_schema(self, conn: aiosqlite.Connection) -> None:
        await self._init_fn(conn)


class SQLiteSidecar:
    """Manages either an owned standalone DB or a borrowed shared `SQLiteBase`."""

    def __init__(
        self,
        db_path: str | Path,
        base: SQLiteBase | None,
        init_fn: Callable[[aiosqlite.Connection], Awaitable[None]],
    ) -> None:
        self._owns_base = base is None
        self._base: SQLiteBase = _SidecarDB(db_path, init_fn) if base is None else base
        self._init_fn = init_fn
        self._schema_ready_epoch: int | None = (
            self._base.open_epoch if base is None else None
        )
        self._schema_lock = asyncio.Lock()

    async def initialize(self) -> None:
        """Ensure sidecar tables exist (call before entering a read-only shared tx)."""
        epoch = self._base.open_epoch
        if self._schema_ready_epoch == epoch:
            return
        async with self._schema_lock:
            epoch = self._base.open_epoch
            if self._schema_ready_epoch == epoch:
                return
            if self._base.in_read_only_transaction():
                raise RuntimeError(
                    "Call sidecar.initialize() before entering a read-only transaction"
                )
            nested_write = self._base.in_transaction()
            async with self._base.acquire_connection(write=True) as conn:
                await self._init_fn(conn)
            # Only cache readiness after a standalone commit; an outer write tx may roll back.
            if not nested_write:
                self._schema_ready_epoch = epoch

    @asynccontextmanager
    async def acquire_connection(
        self, *, write: bool = False
    ) -> AsyncGenerator[aiosqlite.Connection]:
        """Ensure sidecar schema is initialized, then yield a managed SQLite connection."""
        await self.initialize()
        async with self._base.acquire_connection(write=write) as conn:
            yield conn

    async def close(self) -> None:
        """Close the underlying DB only if owned by this sidecar."""
        if self._owns_base:
            await self._base.close()


class _SQLiteConnMixin:
    def acquire_connection(
        self, *, write: bool = False
    ) -> AbstractAsyncContextManager[aiosqlite.Connection]:
        raise NotImplementedError


class SQLitePropertyMixin(_SQLiteConnMixin):
    """Shared `PropertyStore` methods for any owner providing `acquire_connection`."""

    async def get_properties(
        self, path: CollectionPath | ResourcePath | str
    ) -> dict[PropertyTag, str]:
        """Return custom dead properties stored on `path`."""
        async with self.acquire_connection(write=False) as conn:
            return await get_properties_in_tx(conn, normalize_path(path))

    async def get_properties_batch(
        self, paths: Sequence[CollectionPath | ResourcePath | str]
    ) -> dict[str, dict[PropertyTag, str]]:
        """Return custom dead properties keyed by normalized canonical path."""
        if not paths:
            return {}
        async with self.acquire_connection(write=False) as conn:
            return await get_properties_batch_in_tx(
                conn, [normalize_path(p) for p in paths]
            )

    async def set_properties(
        self,
        path: CollectionPath | ResourcePath | str,
        set_props: dict[PropertyTag, str],
        remove_props: list[PropertyTag] | None = None,
    ) -> None:
        """Upsert `set_props` and remove `remove_props` on `path`."""
        async with self.acquire_connection(write=True) as conn:
            await set_properties_in_tx(
                conn, normalize_path(path), set_props, remove_props
            )

    async def delete_properties(
        self,
        path: CollectionPath | ResourcePath | str,
        *,
        recursive: bool = False,
    ) -> None:
        """Delete properties on `path` (and all descendants when `recursive` is `True`)."""
        async with self.acquire_connection(write=True) as conn:
            await delete_properties_in_tx(
                conn, normalize_path(path), recursive=recursive
            )


class SQLiteAclMixin(_SQLiteConnMixin):
    """Shared `AclStore` methods for any owner providing `acquire_connection`."""

    async def get_acl(self, path: CollectionPath | ResourcePath | str) -> str | None:
        """Return serialized ACL JSON for `path`, or `None` if using default ACL."""
        async with self.acquire_connection(write=False) as conn:
            return await get_acl_in_tx(conn, normalize_path(path))

    async def get_acls_batch(
        self, paths: Sequence[CollectionPath | ResourcePath | str]
    ) -> dict[str, str]:
        """Return serialized ACL JSON keyed by normalized canonical path."""
        if not paths:
            return {}
        async with self.acquire_connection(write=False) as conn:
            return await get_acls_batch_in_tx(conn, [normalize_path(p) for p in paths])

    async def set_acl(
        self, path: CollectionPath | ResourcePath | str, acl_json: str
    ) -> None:
        """Persist serialized ACL JSON for `path`."""
        async with self.acquire_connection(write=True) as conn:
            await set_acl_in_tx(conn, normalize_path(path), acl_json)

    async def delete_acl(
        self,
        path: CollectionPath | ResourcePath | str,
        *,
        recursive: bool = False,
    ) -> None:
        """Delete stored ACL on `path` (and all descendants when `recursive` is `True`)."""
        async with self.acquire_connection(write=True) as conn:
            await delete_acl_in_tx(conn, normalize_path(path), recursive=recursive)


class SQLiteLockMixin(_SQLiteConnMixin):
    """Shared `LockStore` methods for any owner providing `acquire_connection`."""

    async def create_lock(self, lock: NewLock) -> LockRecord:
        """Persist a new lock after expiring stale entries and checking conflicts."""
        async with self.acquire_connection(write=True) as conn:
            return await create_lock_in_tx(conn, lock)

    async def get_lock(self, token: str) -> LockRecord | None:
        """Return the active lock matching `token`, or `None`."""
        async with self.acquire_connection(write=False) as conn:
            return await get_lock_in_tx(conn, token)

    async def get_locks_in_scope(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return active direct and ancestor `Depth: infinity` locks covering `path`."""
        async with self.acquire_connection(write=False) as conn:
            return await get_locks_in_scope_in_tx(conn, normalize_path(path))

    async def get_locks_in_scope_batch(
        self, paths: Sequence[CollectionPath | ResourcePath | str]
    ) -> dict[str, list[LockRecord]]:
        """Return active covering locks keyed by normalized canonical path."""
        if not paths:
            return {}
        async with self.acquire_connection(write=False) as conn:
            return await get_locks_in_scope_batch_in_tx(
                conn, [normalize_path(p) for p in paths]
            )

    async def get_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return active locks rooted at or strictly beneath `path`."""
        async with self.acquire_connection(write=False) as conn:
            return await get_locks_in_subtree_in_tx(conn, normalize_path(path))

    async def refresh_lock(
        self,
        token: str,
        target: CollectionPath | ResourcePath | str,
        timeout_seconds: int | None,
    ) -> LockRecord | None:
        """Restart the timeout for `token` if active and covering `target`, else `None`."""
        async with self.acquire_connection(write=True) as conn:
            return await refresh_lock_in_tx(
                conn, token, normalize_path(target), timeout_seconds
            )

    async def delete_lock(
        self, token: str, target: CollectionPath | ResourcePath | str
    ) -> bool:
        """Delete `token` if active and covering `target`, returning `True` if removed."""
        async with self.acquire_connection(write=True) as conn:
            return await delete_lock_in_tx(conn, token, normalize_path(target))

    async def delete_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> int:
        """Atomically delete all locks rooted at or beneath `path`, returning count removed."""
        async with self.acquire_connection(write=True) as conn:
            return await delete_locks_in_subtree_in_tx(conn, normalize_path(path))


class SQLitePropertyStore(SQLiteSidecar, SQLitePropertyMixin):
    """SQLite-backed `PropertyStore` sidecar."""

    def __init__(
        self, db_path: str | Path = ":memory:", *, base: SQLiteBase | None = None
    ) -> None:
        super().__init__(db_path, base, ensure_property_schema)


class SQLiteAclStore(SQLiteSidecar, SQLiteAclMixin):
    """SQLite-backed `AclStore` sidecar."""

    def __init__(
        self, db_path: str | Path = ":memory:", *, base: SQLiteBase | None = None
    ) -> None:
        super().__init__(db_path, base, ensure_acl_schema)


class SQLiteLockStore(SQLiteSidecar, SQLiteLockMixin):
    """SQLite-backed WebDAV Level 2 `LockStore` sidecar."""

    def __init__(
        self, db_path: str | Path = ":memory:", *, base: SQLiteBase | None = None
    ) -> None:
        super().__init__(db_path, base, ensure_lock_schema)
