"""Internal SQLite helpers for WebDAV dead properties, ACLs, and locks.

RFC References:
    - RFC 3744: WebDAV Access Control Protocol (ACL storage).
    - RFC 4918: WebDAV Core Specification (Dead properties and lock persistence).
"""

from __future__ import annotations

import sqlite3
import time

import aiosqlite

from icaldav.store.sqlite_base import normalize_path
from icaldav.store.types import (
    LockConflictError,
    LockRecord,
    NewLock,
    PropertyTag,
)

UPSERT_PROPERTY_SQL = """
INSERT INTO properties (path, namespace, name, value)
VALUES (?, ?, ?, ?)
ON CONFLICT(path, namespace, name) DO UPDATE SET value = excluded.value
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


def _row_to_lock(row: sqlite3.Row) -> LockRecord:
    """Hydrate a LockRecord directly from a trusted SQLite row."""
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
    """Delete locks whose expiration timestamp has elapsed (caller owns write tx)."""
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


async def get_acl_in_tx(conn: aiosqlite.Connection, path_key: str) -> str | None:
    """Retrieve serialized ACL JSON for a canonical path, or None if using default ACL."""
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


async def create_lock_in_tx(conn: aiosqlite.Connection, lock: NewLock) -> LockRecord:
    """Persist a new lock after expiring stale rows and checking scope conflicts."""
    norm_root = normalize_path(lock.lock_root)
    href = lock.lock_root_href or norm_root
    now = time.time()
    expires_at = None if lock.timeout_seconds is None else now + lock.timeout_seconds
    await _prune_expired_locks(conn, now)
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
    """Return the active (unexpired) lock matching `token`, or None."""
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
    """Return all active direct and ancestor Depth:infinity locks covering `target_str`."""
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
    """Return all active locks rooted at or strictly beneath `target_str`."""
    now = time.time()
    async with conn.execute(
        f"SELECT {_LOCK_COLUMNS} "
        "FROM locks "
        "WHERE (expires_at IS NULL OR expires_at > ?) "
        "AND ("
        "lock_root = ? "
        "OR (? = '/' AND lock_root != '/') "
        "OR (? != '/' AND substr(lock_root, 1, length(?) + 1) = ? || '/')"
        ") "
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
    """Restart the timeout for `token` if active and covering `target_str`, else None."""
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
    """Delete `token` if active and covering `target_str`, returning True if removed."""
    now = time.time()
    await _prune_expired_locks(conn, now)
    async with conn.execute(
        f"DELETE FROM locks WHERE token = ? AND ({_LOCKS_COVERING_PATH_SQL})",
        (token, target_str, target_str, target_str),
    ) as cursor:
        return cursor.rowcount > 0
