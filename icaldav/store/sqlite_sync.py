"""Internal SQLite helpers for RFC 6578 sync tokens, tombstones, and resource mutations.

RFC References:
    - RFC 4918 §6.1: Unmapping a lock-root deletes its lock.
    - RFC 6578: WebDAV Collection Synchronization (Sync tokens, tombstones, pagination).
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta

import aiosqlite

from icaldav.store.sqlite_base import row_to_stored_resource
from icaldav.store.types import (
    CalendarResource,
    InvalidSyncTokenError,
    ResourcePath,
    SyncChanges,
    SyncLimitError,
    SyncToken,
)

DEFAULT_TOMBSTONE_MAX_AGE = timedelta(days=90)
DEFAULT_TOMBSTONE_MAX_PER_COLLECTION = 10_000

_UPSERT_RESOURCE_SQL = """
INSERT INTO resources (
    path, collection_path, etag, ics_data, uid, content_type, content_length, token_id, created_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
ON CONFLICT(path) DO UPDATE SET
    etag = excluded.etag,
    ics_data = excluded.ics_data,
    uid = excluded.uid,
    content_type = excluded.content_type,
    content_length = excluded.content_length,
    token_id = excluded.token_id,
    updated_at = CASE
        WHEN etag = excluded.etag
         AND ics_data = excluded.ics_data
         AND content_type = excluded.content_type
         AND content_length = excluded.content_length
         AND updated_at IS NOT NULL
        THEN updated_at
        ELSE CURRENT_TIMESTAMP
    END
"""


def validate_tombstone_retention(
    max_age: timedelta | None,
    max_per_collection: int | None,
) -> None:
    """Validate optional tombstone retention limits."""
    if max_age is not None and max_age <= timedelta(0):
        raise ValueError(
            f"tombstone_max_age must be a positive timedelta or None, got {max_age!r}"
        )
    if max_per_collection is not None and max_per_collection <= 0:
        raise ValueError(
            "tombstone_max_per_collection must be a positive integer or None, "
            f"got {max_per_collection!r}"
        )


async def advance_counter(conn: aiosqlite.Connection, coll_str: str) -> int:
    """Atomically increment and return the collection sync_token_counter."""
    async with conn.execute(
        """
        INSERT INTO collections (path, sync_token_counter)
        VALUES (?, 1)
        ON CONFLICT(path) DO UPDATE SET
            sync_token_counter = sync_token_counter + 1
        RETURNING sync_token_counter
        """,
        (coll_str,),
    ) as cursor:
        row = await cursor.fetchone()
    assert row is not None
    return int(row["sync_token_counter"])


def _normalize_content_type(content_type: str) -> str:
    """Reject CR/LF/NUL bytes and strip HTTP LWS (spaces/tabs) per RFC 4918 §15."""
    if "\r" in content_type or "\n" in content_type or "\x00" in content_type:
        raise ValueError(f"Invalid Content-Type value: {content_type!r}")
    normalized = content_type.strip(" \t")
    if not normalized:
        raise ValueError(f"Invalid Content-Type value: {content_type!r}")
    return normalized


async def upsert_resource(
    conn: aiosqlite.Connection,
    res_str: str,
    coll_str: str,
    etag: str,
    ics_data: str,
    uid: str | None,
    content_type: str,
) -> None:
    """Advance collection counter, upsert resource row, and clear its tombstone."""
    normalized_type = _normalize_content_type(content_type)
    content_length = len(ics_data.encode("utf-8"))
    new_counter = await advance_counter(conn, coll_str)
    await conn.execute(
        _UPSERT_RESOURCE_SQL,
        (
            res_str,
            coll_str,
            etag,
            ics_data,
            uid,
            normalized_type,
            content_length,
            new_counter,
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
        "UPDATE collections SET min_sync_token = MAX(min_sync_token, ?) "
        "WHERE path = ?",
        (prune_up_to, coll_str),
    )
    return deleted_count


async def record_removed_tombstones(
    conn: aiosqlite.Connection,
    dst_str: str,
    removed_paths: list[str],
) -> None:
    """Record tombstones for removed calendar members before replacing the collection."""
    for old_path in removed_paths:
        new_counter = await advance_counter(conn, dst_str)
        await conn.execute(
            """
            INSERT INTO tombstones (collection_path, path, token_id)
            VALUES (?, ?, ?)
            ON CONFLICT(collection_path, path) DO UPDATE SET
                token_id = excluded.token_id,
                deleted_at = CURRENT_TIMESTAMP
            """,
            (dst_str, old_path, new_counter),
        )


async def delete_resource_in_tx(
    conn: aiosqlite.Connection,
    res_str: str,
    *,
    max_age: timedelta | None,
    max_per_collection: int | None,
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
    await conn.execute("DELETE FROM properties WHERE path = ?", (res_str,))
    await conn.execute("DELETE FROM acls WHERE path = ?", (res_str,))
    # RFC 4918 §6.1 #8: unmapping a lock-root deletes its lock.
    await conn.execute("DELETE FROM locks WHERE lock_root = ?", (res_str,))
    await conn.execute(
        """
        INSERT INTO tombstones (collection_path, path, token_id)
        VALUES (?, ?, ?)
        ON CONFLICT(collection_path, path) DO UPDATE SET
            token_id = excluded.token_id,
            deleted_at = CURRENT_TIMESTAMP
        """,
        (coll_str, res_str, new_counter),
    )
    await prune_collection_tombstones(
        conn,
        coll_str,
        max_age=max_age,
        max_per_collection=max_per_collection,
    )
    return True


def resolve_sync_sequence(
    coll_str: str,
    token_str: str,
    curr_counter: int,
    min_sync_token: int = 0,
) -> int:
    """Validate a client sync token and return its integer sequence."""
    seq = SyncToken.parse_for_collection(token_str.strip(), coll_str)
    if seq is None or seq < min_sync_token or seq > curr_counter:
        raise InvalidSyncTokenError(
            f"Invalid sync token {token_str!r} for collection {coll_str!r}"
        )
    return seq


async def _fetch_sync_page(
    conn: aiosqlite.Connection,
    base_query: str,
    params: tuple[str | int, ...],
    coll_str: str,
    curr_token_str: str,
    limit: int | None,
    min_sync_token: int,
) -> tuple[list[sqlite3.Row], str, bool]:
    if limit is None or limit <= 0:
        async with conn.execute(base_query, params) as cursor:
            return list(await cursor.fetchall()), curr_token_str, False
    async with conn.execute(f"{base_query} LIMIT ?", (*params, limit + 1)) as cursor:
        rows = list(await cursor.fetchall())
    if len(rows) <= limit:
        return rows, curr_token_str, False
    selected = rows[:limit]
    next_tid = rows[limit]["token_id"]
    if next_tid <= min_sync_token:
        # RFC 6578 §3.7: cannot emit a valid page token below min_sync_token
        # without skipping rows <= min_sync_token.
        raise SyncLimitError(
            f"Cannot truncate sync for {coll_str!r} to {limit} "
            "results below pruned sync history"
        )
    page_token = SyncToken.for_collection(
        coll_str, max(selected[-1]["token_id"], min_sync_token)
    ).uri
    return selected, page_token, True


async def initial_sync_changes(
    conn: aiosqlite.Connection,
    coll_str: str,
    curr_token_str: str,
    limit: int | None,
    min_sync_token: int,
) -> SyncChanges:
    base_query = (
        "SELECT path, etag, ics_data, uid, content_type, content_length, "
        "token_id, created_at, updated_at FROM resources "
        "WHERE collection_path = ? ORDER BY token_id ASC, path ASC"
    )
    selected, page_token, has_more = await _fetch_sync_page(
        conn,
        base_query,
        (coll_str,),
        coll_str,
        curr_token_str,
        limit,
        min_sync_token,
    )
    return SyncChanges(
        sync_token=page_token,
        changed=[row_to_stored_resource(r) for r in selected],
        deleted_hrefs=[],
        has_more=has_more,
    )


async def delta_sync_changes(
    conn: aiosqlite.Connection,
    coll_str: str,
    token_num: int,
    curr_token_str: str,
    limit: int | None,
) -> SyncChanges:
    base_query = """
        SELECT 'changed' AS kind, path, etag, ics_data, uid, content_type, content_length, token_id, created_at, updated_at
        FROM resources
        WHERE collection_path = ? AND token_id > ?
        UNION ALL
        SELECT 'deleted' AS kind, t.path, NULL AS etag, NULL AS ics_data, NULL AS uid, NULL AS content_type, NULL AS content_length, t.token_id, NULL AS created_at, NULL AS updated_at
        FROM tombstones t
        WHERE t.collection_path = ? AND t.token_id > ?
          AND NOT EXISTS (
              SELECT 1 FROM resources r WHERE r.path = t.path
          )
        ORDER BY token_id ASC, path ASC
    """
    selected, page_token, has_more = await _fetch_sync_page(
        conn,
        base_query,
        (coll_str, token_num, coll_str, token_num),
        coll_str,
        curr_token_str,
        limit,
        0,
    )

    changed_res: list[CalendarResource] = []
    deleted_hrefs: list[str] = []
    for row in selected:
        if row["kind"] == "changed":
            changed_res.append(row_to_stored_resource(row))
        else:
            deleted_hrefs.append(row["path"])

    return SyncChanges(
        sync_token=page_token,
        changed=changed_res,
        deleted_hrefs=deleted_hrefs,
        has_more=has_more,
    )
