"""Internal SQLite helpers for RFC 6578 sync tokens, tombstones, and resource mutations.

RFC References:
    - RFC 4918 §6.1: Unmapping a lock-root deletes its lock.
    - RFC 6578: WebDAV Collection Synchronization (Sync tokens, tombstones, pagination).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import aiosqlite

from icaldav.webdav.store.sqlite_sidecars import (
    delete_acl_in_tx,
    delete_properties_in_tx,
)
from icaldav.webdav.store.sqlite_sync_sidecar import (
    fetch_sync_page as fetch_sync_page,
)
from icaldav.webdav.store.types import (
    ResourcePath,
    normalize_content_type,
)
from icaldav.webdav.store.types import (
    resolve_sync_sequence as resolve_sync_sequence,
)

_UPSERT_RESOURCE_SQL = """
INSERT INTO resources (
    path, collection_path, etag, ics_data, body, body_sha256, uid,
    content_type, content_length, token_id, created_at, updated_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(path) DO UPDATE SET
    etag = excluded.etag,
    ics_data = excluded.ics_data,
    body = excluded.body,
    body_sha256 = excluded.body_sha256,
    uid = excluded.uid,
    content_type = excluded.content_type,
    content_length = excluded.content_length,
    token_id = excluded.token_id,
    updated_at = CASE
        WHEN etag = excluded.etag
         AND ics_data = excluded.ics_data
         AND body IS excluded.body
         AND body_sha256 IS excluded.body_sha256
         AND content_type = excluded.content_type
         AND content_length = excluded.content_length
         AND updated_at IS NOT NULL
        THEN updated_at
        ELSE excluded.updated_at
    END
"""


async def advance_counter(conn: aiosqlite.Connection, coll_str: str) -> int:
    """Atomically increment and return the collection sync_token_counter."""
    kind = "collection" if coll_str == "/" else "calendar"
    async with conn.execute(
        """
        INSERT INTO collections (path, sync_token_counter, kind)
        VALUES (?, 1, ?)
        ON CONFLICT(path) DO UPDATE SET
            sync_token_counter = sync_token_counter + 1
        RETURNING sync_token_counter
        """,
        (coll_str, kind),
    ) as cursor:
        row = await cursor.fetchone()
    assert row is not None
    return int(row["sync_token_counter"])


async def upsert_resource(
    conn: aiosqlite.Connection,
    res_str: str,
    coll_str: str,
    etag: str,
    ics_data: str,
    uid: str | None,
    content_type: str,
    *,
    body: bytes | None = None,
    content_length: int | None = None,
    body_sha256: str | None = None,
) -> None:
    """Advance collection counter, upsert resource row, and clear its tombstone."""
    normalized_type = normalize_content_type(content_type)
    resolved_length = (
        content_length
        if content_length is not None
        else (len(body) if body is not None else len(ics_data.encode("utf-8")))
    )
    now_iso = datetime.now(UTC).isoformat()
    new_counter = await advance_counter(conn, coll_str)
    await conn.execute(
        _UPSERT_RESOURCE_SQL,
        (
            res_str,
            coll_str,
            etag,
            ics_data,
            body,
            body_sha256,
            uid,
            normalized_type,
            resolved_length,
            new_counter,
            now_iso,
            now_iso,
        ),
    )
    await conn.execute(
        "DELETE FROM tombstones WHERE collection_path = ? AND path = ?",
        (coll_str, res_str),
    )


async def prune_collection_tombstones(
    conn: aiosqlite.Connection,
    coll_str: str,
    *,
    max_age: timedelta | None,
    max_per_collection: int | None,
) -> int:
    """Prune expired or excess tombstones for a single collection inside a write tx."""
    cutoffs: list[int] = []
    if max_age is not None:
        cutoff_ts = (datetime.now(UTC) - max_age).strftime("%Y-%m-%d %H:%M:%S")
        async with conn.execute(
            "SELECT MAX(token_id) FROM tombstones "
            "WHERE collection_path = ? AND deleted_at < ?",
            (coll_str, cutoff_ts),
        ) as cursor:
            row = await cursor.fetchone()
        if row is not None and row[0] is not None:
            cutoffs.append(int(row[0]))
    if max_per_collection is not None:
        async with conn.execute(
            "SELECT token_id FROM tombstones "
            "WHERE collection_path = ? "
            "ORDER BY token_id DESC LIMIT 1 OFFSET ?",
            (coll_str, max_per_collection),
        ) as cursor:
            row = await cursor.fetchone()
        if row is not None:
            cutoffs.append(int(row["token_id"]))
    if not cutoffs:
        return 0
    # Remove every tombstone <= prune_up_to and advance min_sync_token atomically
    # so clients with older tokens get InvalidSyncTokenError instead of missing deletions.
    prune_up_to = max(cutoffs)
    async with conn.execute(
        "DELETE FROM tombstones WHERE collection_path = ? AND token_id <= ?",
        (coll_str, prune_up_to),
    ) as cursor:
        deleted_count = int(cursor.rowcount)
    await conn.execute(
        "UPDATE collections SET min_sync_token = MAX(min_sync_token, ?) WHERE path = ?",
        (prune_up_to, coll_str),
    )
    return deleted_count


async def record_tombstone_in_tx(
    conn: aiosqlite.Connection,
    coll_str: str,
    res_str: str,
    token_id: int,
) -> None:
    """Upsert a deletion tombstone for `res_str` in `coll_str` at `token_id`."""
    await conn.execute(
        """
        INSERT INTO tombstones (collection_path, path, token_id)
        VALUES (?, ?, ?)
        ON CONFLICT(collection_path, path) DO UPDATE SET
            token_id = excluded.token_id,
            deleted_at = CURRENT_TIMESTAMP
        """,
        (coll_str, res_str, token_id),
    )


async def record_removed_tombstones(
    conn: aiosqlite.Connection,
    dst_str: str,
    removed_paths: list[str],
) -> None:
    """Record tombstones for removed calendar members before replacing the collection."""
    for old_path in removed_paths:
        new_counter = await advance_counter(conn, dst_str)
        await record_tombstone_in_tx(conn, dst_str, old_path, new_counter)


async def delete_resource_in_tx(
    conn: aiosqlite.Connection,
    res_str: str,
    *,
    max_age: timedelta | None,
    max_per_collection: int | None,
    preserve_root_lock: bool = False,
) -> bool:
    """Delete a calendar resource, clear its metadata/lock, and record a tombstone."""
    coll_str = ResourcePath(path=res_str).collection_path.canonical
    async with conn.execute(
        "SELECT path FROM resources WHERE path = ?",
        (res_str,),
    ) as cursor:
        existing = await cursor.fetchone()
    if existing is None:
        return False

    new_counter = await advance_counter(conn, coll_str)
    await conn.execute("DELETE FROM resources WHERE path = ?", (res_str,))
    await delete_properties_in_tx(conn, res_str, recursive=False)
    await delete_acl_in_tx(conn, res_str, recursive=False)
    # RFC 4918 §6.1 #8: unmapping a lock-root deletes its lock (except cross-kind overwrite, §7.6).
    if not preserve_root_lock:
        await conn.execute("DELETE FROM locks WHERE lock_root = ?", (res_str,))
    await record_tombstone_in_tx(conn, coll_str, res_str, new_counter)
    await prune_collection_tombstones(
        conn,
        coll_str,
        max_age=max_age,
        max_per_collection=max_per_collection,
    )
    return True
