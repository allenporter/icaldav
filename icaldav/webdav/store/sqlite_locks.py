"""SQLite schema and transactional helpers for WebDAV Level 2 write locks (RFC 4918 §6)."""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Sequence
from itertools import batched

import aiosqlite

from icaldav.webdav.store.sqlite_base import (
    DESCENDANT_OR_SELF_SQL,
    SQLITE_IN_CHUNK_SIZE,
)
from icaldav.webdav.store.types import (
    LockConflictError,
    LockRecord,
    NewLock,
    match_locks_to_paths,
    normalize_path,
    strict_ancestors,
)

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


async def get_locks_in_scope_batch_in_tx(
    conn: aiosqlite.Connection, path_strs: Sequence[str]
) -> dict[str, list[LockRecord]]:
    """Return active covering locks for multiple normalized paths in batched queries."""
    keys = list(dict.fromkeys(path_strs))
    if not keys:
        return {}
    all_key_set: dict[str, None] = dict.fromkeys(keys)
    for key in keys:
        for ancestor in strict_ancestors(key):
            all_key_set[ancestor] = None
    now = time.time()
    records: list[LockRecord] = []
    for chunk in batched(all_key_set, SQLITE_IN_CHUNK_SIZE):
        placeholders = ",".join("?" for _ in chunk)
        async with conn.execute(
            f"SELECT {_LOCK_COLUMNS} FROM locks "
            f"WHERE (expires_at IS NULL OR expires_at > ?) "
            f"AND lock_root IN ({placeholders})",
            (now, *chunk),
        ) as cursor:
            records.extend(_row_to_lock(r) for r in await cursor.fetchall())
    return match_locks_to_paths(records, keys)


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
    conn: aiosqlite.Connection, target_str: str, *, preserve_root: bool = False
) -> int:
    """Atomically delete locks rooted at or beneath `target_str`, optionally keeping direct root locks."""
    if preserve_root:
        async with conn.execute(
            f"DELETE FROM locks WHERE lock_root != ? AND "
            f"({DESCENDANT_OR_SELF_SQL.format(col='lock_root')})",
            (target_str, target_str, target_str, target_str, target_str, target_str),
        ) as cursor:
            return int(cursor.rowcount)
    async with conn.execute(
        f"DELETE FROM locks WHERE {DESCENDANT_OR_SELF_SQL.format(col='lock_root')}",
        (target_str, target_str, target_str, target_str, target_str),
    ) as cursor:
        return int(cursor.rowcount)
