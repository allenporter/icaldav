"""SQLite implementations and transaction helpers for optional WebDAV sidecars.

Tables are created with `CREATE TABLE IF NOT EXISTS` without modifying
`PRAGMA user_version`, so sidecars can safely share a database file or a
`SQLiteBase` instance with other stores (e.g. `SQLiteWebDavStore`).

RFC References:
    - RFC 3744 §8.1: WebDAV Access Control storage.
    - RFC 4918 §6, §9.2: Level 2 write locks and dead properties.
"""

from __future__ import annotations

import asyncio
import sqlite3
import time
from collections.abc import Awaitable, Callable
from pathlib import Path

import aiosqlite

from icaldav.webdav.store.sqlite_base import DESCENDANT_OR_SELF_SQL, SQLiteBase
from icaldav.webdav.store.types import (
    CollectionPath,
    LockConflictError,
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

_LOCKS_DDL = """
CREATE TABLE IF NOT EXISTS locks (
    token TEXT PRIMARY KEY,
    lock_root TEXT NOT NULL,
    lock_root_href TEXT NOT NULL,
    scope TEXT NOT NULL CHECK (scope IN ('exclusive', 'shared')),
    lock_type TEXT NOT NULL CHECK (lock_type = 'write'),
    depth TEXT NOT NULL CHECK (depth IN ('0', 'infinity')),
    owner_xml TEXT,
    creator_user_id TEXT,
    timeout_seconds INTEGER,
    expires_at REAL,
    created_at REAL NOT NULL
)
"""

_LOCK_COLUMNS = (
    "token, lock_root, lock_root_href, scope, lock_type, depth, "
    "owner_xml, creator_user_id, timeout_seconds, expires_at, created_at"
)

_LOCKS_COVERING_PATH_SQL = (
    "lock_root = ? "
    "OR (depth = 'infinity' AND ("
    "lock_root = '/' OR (? != '/' AND substr(?, 1, length(lock_root) + 1) = lock_root || '/')"
    "))"
)

_LOCK_CONFLICTS_SQL = (
    f"SELECT {_LOCK_COLUMNS} "
    f"FROM locks "
    f"WHERE ("
    f"{_LOCKS_COVERING_PATH_SQL} "
    f"OR (? = 'infinity' AND ("
    f"(? = '/' AND lock_root != '/') "
    f"OR (? != '/' AND substr(lock_root, 1, length(?) + 1) = ? || '/')"
    f"))"
    f") AND (scope = 'exclusive' OR ? = 'exclusive')"
)


async def ensure_property_schema(conn: aiosqlite.Connection) -> None:
    """Create the `properties` table if missing."""
    await conn.execute(_PROPERTIES_DDL)


async def ensure_acl_schema(conn: aiosqlite.Connection) -> None:
    """Create the `acls` table if missing."""
    await conn.execute(_ACLS_DDL)


async def ensure_lock_schema(conn: aiosqlite.Connection) -> None:
    """Create the `locks` table and indexes if missing."""
    await conn.execute(_LOCKS_DDL)
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_locks_lock_root ON locks(lock_root)"
    )
    await conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_locks_expires_at ON locks(expires_at)"
    )


def _row_to_lock(row: sqlite3.Row) -> LockRecord:
    return LockRecord(
        token=row["token"],
        lock_root=row["lock_root"],
        lock_root_href=row["lock_root_href"],
        scope=row["scope"],
        lock_type=row["lock_type"],
        depth=row["depth"],
        owner_xml=row["owner_xml"],
        creator_user_id=row["creator_user_id"],
        timeout_seconds=row["timeout_seconds"],
        expires_at=row["expires_at"],
        created_at=row["created_at"],
    )


async def _prune_expired_locks(conn: aiosqlite.Connection, now: float) -> None:
    await conn.execute(
        "DELETE FROM locks WHERE expires_at IS NOT NULL AND expires_at <= ?",
        (now,),
    )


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


async def create_lock_in_tx(conn: aiosqlite.Connection, lock: NewLock) -> LockRecord:
    """Persist a new lock after expiring stale rows and checking scope conflicts."""
    norm_root = normalize_path(lock.lock_root)
    href = lock.lock_root_href or norm_root
    now = time.time()
    expires_at = None if lock.timeout_seconds is None else now + lock.timeout_seconds
    await _prune_expired_locks(conn, now)
    async with conn.execute(
        "SELECT 1 FROM locks WHERE token = ?",
        (lock.token,),
    ) as cursor:
        if await cursor.fetchone() is not None:
            raise ValueError(f"Lock token already exists: {lock.token!r}")
    async with conn.execute(
        _LOCK_CONFLICTS_SQL,
        (
            norm_root,
            norm_root,
            norm_root,
            lock.depth,
            norm_root,
            norm_root,
            norm_root,
            norm_root,
            lock.scope,
        ),
    ) as cursor:
        conflicts = list(await cursor.fetchall())
    if conflicts:
        raise LockConflictError(
            f"Lock conflicts with existing lock(s) covering {norm_root}",
            conflicting_locks=tuple(_row_to_lock(r) for r in conflicts),
        )
    stored = LockRecord(
        token=lock.token,
        lock_root=norm_root,
        lock_root_href=href,
        scope=lock.scope,
        lock_type=lock.lock_type,
        depth=lock.depth,
        owner_xml=lock.owner_xml,
        creator_user_id=lock.creator_user_id,
        timeout_seconds=lock.timeout_seconds,
        expires_at=expires_at,
        created_at=now,
    )
    await conn.execute(
        f"INSERT INTO locks ({_LOCK_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            stored.token,
            stored.lock_root,
            stored.lock_root_href,
            stored.scope,
            stored.lock_type,
            stored.depth,
            stored.owner_xml,
            stored.creator_user_id,
            stored.timeout_seconds,
            stored.expires_at,
            stored.created_at,
        ),
    )
    return stored


async def get_lock_in_tx(conn: aiosqlite.Connection, token: str) -> LockRecord | None:
    """Return the active (unexpired) lock matching `token`, or `None`."""
    now = time.time()
    async with conn.execute(
        f"SELECT {_LOCK_COLUMNS} "
        "FROM locks WHERE token = ? AND (expires_at IS NULL OR expires_at > ?)",
        (token, now),
    ) as cursor:
        row = await cursor.fetchone()
    return _row_to_lock(row) if row is not None else None


async def get_locks_in_scope_in_tx(
    conn: aiosqlite.Connection, target_str: str
) -> list[LockRecord]:
    """Return active direct and ancestor `Depth: infinity` locks covering `target_str`."""
    now = time.time()
    async with conn.execute(
        f"SELECT {_LOCK_COLUMNS} "
        f"FROM locks "
        f"WHERE (expires_at IS NULL OR expires_at > ?) "
        f"AND ({_LOCKS_COVERING_PATH_SQL}) "
        f"ORDER BY created_at ASC, token ASC",
        (now, target_str, target_str, target_str),
    ) as cursor:
        rows = await cursor.fetchall()
    return [_row_to_lock(r) for r in rows]


async def get_locks_in_subtree_in_tx(
    conn: aiosqlite.Connection, target_str: str
) -> list[LockRecord]:
    """Return active locks rooted at or strictly beneath `target_str`."""
    now = time.time()
    async with conn.execute(
        f"SELECT {_LOCK_COLUMNS} "
        "FROM locks "
        "WHERE (expires_at IS NULL OR expires_at > ?) "
        f"AND ({DESCENDANT_OR_SELF_SQL.format(col='lock_root')}) "
        "ORDER BY created_at ASC, token ASC",
        (now, target_str, target_str, target_str, target_str, target_str),
    ) as cursor:
        rows = await cursor.fetchall()
    return [_row_to_lock(r) for r in rows]


async def refresh_lock_in_tx(
    conn: aiosqlite.Connection,
    token: str,
    target_str: str,
    timeout_seconds: int | None,
) -> LockRecord | None:
    """Restart the timeout for `token` if active and covering `target_str`, else `None`."""
    now = time.time()
    await _prune_expired_locks(conn, now)
    async with conn.execute(
        f"SELECT {_LOCK_COLUMNS} "
        f"FROM locks WHERE token = ? AND ({_LOCKS_COVERING_PATH_SQL})",
        (token, target_str, target_str, target_str),
    ) as cursor:
        row = await cursor.fetchone()
    if row is None:
        return None
    new_timeout = row["timeout_seconds"] if timeout_seconds is None else timeout_seconds
    new_expires_at = None if new_timeout is None else now + new_timeout
    await conn.execute(
        "UPDATE locks SET timeout_seconds = ?, expires_at = ? WHERE token = ?",
        (new_timeout, new_expires_at, token),
    )
    return LockRecord(
        token=row["token"],
        lock_root=row["lock_root"],
        lock_root_href=row["lock_root_href"],
        scope=row["scope"],
        lock_type=row["lock_type"],
        depth=row["depth"],
        owner_xml=row["owner_xml"],
        creator_user_id=row["creator_user_id"],
        timeout_seconds=new_timeout,
        expires_at=new_expires_at,
        created_at=row["created_at"],
    )


async def delete_lock_in_tx(
    conn: aiosqlite.Connection, token: str, target_str: str
) -> bool:
    """Delete `token` if active and covering `target_str`, returning `True` if removed."""
    now = time.time()
    await _prune_expired_locks(conn, now)
    async with conn.execute(
        f"DELETE FROM locks WHERE token = ? AND ({_LOCKS_COVERING_PATH_SQL})",
        (token, target_str, target_str, target_str),
    ) as cursor:
        return cursor.rowcount > 0


async def delete_locks_in_subtree_in_tx(
    conn: aiosqlite.Connection, target_str: str
) -> int:
    """Atomically delete all locks rooted at or beneath `target_str`, returning count removed."""
    async with conn.execute(
        f"DELETE FROM locks WHERE {DESCENDANT_OR_SELF_SQL.format(col='lock_root')}",
        (target_str, target_str, target_str, target_str, target_str),
    ) as cursor:
        return int(cursor.rowcount)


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

    async def close(self) -> None:
        """Close the underlying DB only if owned by this sidecar."""
        if self._owns_base:
            await self._base.close()


class SQLitePropertyStore(SQLiteSidecar):
    """SQLite-backed `PropertyStore` sidecar."""

    def __init__(
        self, db_path: str | Path = ":memory:", *, base: SQLiteBase | None = None
    ) -> None:
        super().__init__(db_path, base, ensure_property_schema)

    async def get_properties(
        self, path: CollectionPath | ResourcePath | str
    ) -> dict[PropertyTag, str]:
        """Return custom dead properties stored on `path`."""
        await self.initialize()
        async with self._base.acquire_connection(write=False) as conn:
            return await get_properties_in_tx(conn, normalize_path(path))

    async def set_properties(
        self,
        path: CollectionPath | ResourcePath | str,
        set_props: dict[PropertyTag, str],
        remove_props: list[PropertyTag] | None = None,
    ) -> None:
        """Upsert `set_props` and remove `remove_props` on `path`."""
        await self.initialize()
        async with self._base.acquire_connection(write=True) as conn:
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
        await self.initialize()
        async with self._base.acquire_connection(write=True) as conn:
            await delete_properties_in_tx(
                conn, normalize_path(path), recursive=recursive
            )


class SQLiteAclStore(SQLiteSidecar):
    """SQLite-backed `AclStore` sidecar."""

    def __init__(
        self, db_path: str | Path = ":memory:", *, base: SQLiteBase | None = None
    ) -> None:
        super().__init__(db_path, base, ensure_acl_schema)

    async def get_acl(self, path: CollectionPath | ResourcePath | str) -> str | None:
        """Return serialized ACL JSON for `path`, or `None` if using default ACL."""
        await self.initialize()
        async with self._base.acquire_connection(write=False) as conn:
            return await get_acl_in_tx(conn, normalize_path(path))

    async def set_acl(
        self, path: CollectionPath | ResourcePath | str, acl_json: str
    ) -> None:
        """Persist serialized ACL JSON for `path`."""
        await self.initialize()
        async with self._base.acquire_connection(write=True) as conn:
            await set_acl_in_tx(conn, normalize_path(path), acl_json)

    async def delete_acl(
        self,
        path: CollectionPath | ResourcePath | str,
        *,
        recursive: bool = False,
    ) -> None:
        """Delete stored ACL on `path` (and all descendants when `recursive` is `True`)."""
        await self.initialize()
        async with self._base.acquire_connection(write=True) as conn:
            await delete_acl_in_tx(conn, normalize_path(path), recursive=recursive)


class SQLiteLockStore(SQLiteSidecar):
    """SQLite-backed WebDAV Level 2 `LockStore` sidecar."""

    def __init__(
        self, db_path: str | Path = ":memory:", *, base: SQLiteBase | None = None
    ) -> None:
        super().__init__(db_path, base, ensure_lock_schema)

    async def create_lock(self, lock: NewLock) -> LockRecord:
        """Persist a new lock after expiring stale entries and checking conflicts."""
        await self.initialize()
        async with self._base.acquire_connection(write=True) as conn:
            return await create_lock_in_tx(conn, lock)

    async def get_lock(self, token: str) -> LockRecord | None:
        """Return the active lock matching `token`, or `None`."""
        await self.initialize()
        async with self._base.acquire_connection(write=False) as conn:
            return await get_lock_in_tx(conn, token)

    async def get_locks_in_scope(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return active direct and ancestor `Depth: infinity` locks covering `path`."""
        await self.initialize()
        async with self._base.acquire_connection(write=False) as conn:
            return await get_locks_in_scope_in_tx(conn, normalize_path(path))

    async def get_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return active locks rooted at or strictly beneath `path`."""
        await self.initialize()
        async with self._base.acquire_connection(write=False) as conn:
            return await get_locks_in_subtree_in_tx(conn, normalize_path(path))

    async def refresh_lock(
        self,
        token: str,
        target: CollectionPath | ResourcePath | str,
        timeout_seconds: int | None,
    ) -> LockRecord | None:
        """Restart the timeout for `token` if active and covering `target`, else `None`."""
        await self.initialize()
        async with self._base.acquire_connection(write=True) as conn:
            return await refresh_lock_in_tx(
                conn, token, normalize_path(target), timeout_seconds
            )

    async def delete_lock(
        self, token: str, target: CollectionPath | ResourcePath | str
    ) -> bool:
        """Delete `token` if active and covering `target`, returning `True` if removed."""
        await self.initialize()
        async with self._base.acquire_connection(write=True) as conn:
            return await delete_lock_in_tx(conn, token, normalize_path(target))

    async def delete_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> int:
        """Atomically delete all locks rooted at or beneath `path`, returning count removed."""
        await self.initialize()
        async with self._base.acquire_connection(write=True) as conn:
            return await delete_locks_in_subtree_in_tx(conn, normalize_path(path))
