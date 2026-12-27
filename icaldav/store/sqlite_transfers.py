"""Internal SQLite helpers for collection deletion and COPY/MOVE transfers.

RFC References:
    - RFC 3744 §7.4: COPY destination gets fresh default ACL; MOVE preserves ACL.
    - RFC 4918 §7.6 / §9.8 / §9.9: Resource and collection COPY/MOVE semantics.
"""

from __future__ import annotations

import sqlite3
from datetime import timedelta

import aiosqlite

from icaldav.store.common import (
    extract_calendar_uid_raw,
    normalize_calendar_content_type,
)
from icaldav.store.sqlite_base import get_collection_kind_in_tx
from icaldav.store.sqlite_sync import (
    advance_counter,
    delete_resource_in_tx,
    prune_collection_tombstones,
    record_removed_tombstones,
    upsert_resource,
)
from icaldav.store.types import CollectionKind
from icaldav.webdav.store.sqlite_locks import delete_locks_in_subtree_in_tx
from icaldav.webdav.store.sqlite_sidecars import (
    UPSERT_PROPERTY_SQL,
    delete_acl_in_tx,
    delete_properties_in_tx,
    set_acl_in_tx,
)
from icaldav.webdav.store.types import ResourcePath


async def ensure_non_collection_pair_in_tx(
    conn: aiosqlite.Connection, src_str: str, dst_str: str
) -> None:
    """Raise `IsADirectoryError` if either path refers to `'/'` or a collection."""
    for candidate in (src_str, dst_str):
        if (
            candidate == "/"
            or await get_collection_kind_in_tx(conn, candidate) is not None
        ):
            raise IsADirectoryError(f"Path is a collection: {candidate}")


async def ensure_non_resource_pair_in_tx(
    conn: aiosqlite.Connection, src_str: str, dst_str: str
) -> None:
    """Raise `NotADirectoryError` if either path refers to an existing resource."""
    for candidate in (src_str, dst_str):
        async with conn.execute(
            "SELECT 1 FROM resources WHERE path = ?",
            (candidate,),
        ) as cursor:
            if await cursor.fetchone() is not None:
                raise NotADirectoryError(f"Path is a resource: {candidate}")


async def delete_collection_in_tx(
    conn: aiosqlite.Connection,
    coll_str: str,
    *,
    preserve_root_lock: bool = False,
) -> bool:
    """Delete a collection subtree and its properties, ACLs, locks, resources, and tombstones."""
    # Clear properties and ACLs before deleting collections because neither table
    # has a foreign key and ON DELETE CASCADE removes descendant resources/tombstones.
    await delete_properties_in_tx(conn, coll_str, recursive=True)
    await delete_acl_in_tx(conn, coll_str, recursive=True)
    if preserve_root_lock:
        await conn.execute(
            "DELETE FROM locks WHERE substr(lock_root, 1, length(?) + 1) = ? || '/'",
            (coll_str, coll_str),
        )
    else:
        await delete_locks_in_subtree_in_tx(conn, coll_str)
    async with conn.execute(
        "DELETE FROM collections "
        "WHERE path = ? OR substr(path, 1, length(?) + 1) = ? || '/'",
        (coll_str, coll_str, coll_str),
    ) as cursor:
        return cursor.rowcount > 0


async def _restore_resource_metadata(
    conn: aiosqlite.Connection,
    dst_str: str,
    src_props: list[sqlite3.Row],
    src_acl_row: sqlite3.Row | None,
) -> None:
    """Copy captured dead properties and ACL row onto a moved destination resource."""
    if src_props:
        await conn.executemany(
            UPSERT_PROPERTY_SQL,
            [(dst_str, p["namespace"], p["name"], p["value"]) for p in src_props],
        )
    if src_acl_row is not None:
        await set_acl_in_tx(conn, dst_str, str(src_acl_row["acl_json"]))


async def _snapshot_collection_header(
    conn: aiosqlite.Connection,
    src_str: str,
    *,
    include_acl: bool,
) -> tuple[list[sqlite3.Row], sqlite3.Row | None]:
    """Snapshot collection-level dead properties and optional ACL row."""
    async with conn.execute(
        "SELECT namespace, name, value FROM properties WHERE path = ?",
        (src_str,),
    ) as cursor:
        src_coll_props = list(await cursor.fetchall())
    if not include_acl:
        return src_coll_props, None
    async with conn.execute(
        "SELECT acl_json FROM acls WHERE path = ?", (src_str,)
    ) as cursor:
        return src_coll_props, await cursor.fetchone()


async def _snapshot_collection_members(
    conn: aiosqlite.Connection,
    coll_str: str,
    *,
    include_acl: bool,
) -> list[tuple[sqlite3.Row, list[sqlite3.Row], sqlite3.Row | None]]:
    """Snapshot member rows, dead properties, and optional ACL rows in set-based queries."""
    async with conn.execute(
        "SELECT path, etag, ics_data, body, body_sha256, uid, content_type, "
        "content_length, created_at FROM resources "
        "WHERE collection_path = ? ORDER BY path ASC",
        (coll_str,),
    ) as cursor:
        rows = list(await cursor.fetchall())
    if not rows:
        return []
    props_by_path: dict[str, list[sqlite3.Row]] = {}
    async with conn.execute(
        "SELECT path, namespace, name, value FROM properties "
        "WHERE path IN (SELECT path FROM resources WHERE collection_path = ?)",
        (coll_str,),
    ) as cursor:
        for prop_row in await cursor.fetchall():
            props_by_path.setdefault(prop_row["path"], []).append(prop_row)
    acls_by_path: dict[str, sqlite3.Row] = {}
    if include_acl:
        async with conn.execute(
            "SELECT path, acl_json FROM acls "
            "WHERE path IN (SELECT path FROM resources WHERE collection_path = ?)",
            (coll_str,),
        ) as cursor:
            acls_by_path = {
                acl_row["path"]: acl_row for acl_row in await cursor.fetchall()
            }
    return [
        (row, props_by_path.get(row["path"], []), acls_by_path.get(row["path"]))
        for row in rows
    ]


async def _has_child_collections(conn: aiosqlite.Connection, coll_str: str) -> bool:
    """Return True iff `coll_str` has any descendant collections."""
    async with conn.execute(
        "SELECT 1 FROM collections "
        "WHERE substr(path, 1, length(?) + 1) = ? || '/' LIMIT 1",
        (coll_str, coll_str),
    ) as cursor:
        return await cursor.fetchone() is not None


async def _ensure_non_calendar_ancestors(
    conn: aiosqlite.Connection, dst_str: str
) -> None:
    """Verify every existing non-root ancestor of `dst_str` exists and is not a calendar."""
    parts = dst_str.lstrip("/").split("/")[:-1]
    prefix = ""
    for part in parts:
        prefix = f"{prefix}/{part}"
        kind = await get_collection_kind_in_tx(conn, prefix)
        if kind is None:
            raise FileNotFoundError(
                f"Destination parent collection does not exist: {prefix}"
            )
        if kind == CollectionKind.CALENDAR:
            raise PermissionError(
                f"Destination ancestor is a calendar collection: {prefix}"
            )


async def _validate_transfer_collections(
    conn: aiosqlite.Connection,
    src_str: str,
    dst_str: str,
    *,
    overwrite: bool,
) -> tuple[CollectionKind, CollectionKind | None] | None:
    """Validate source/destination collections; return None on self-overwrite no-op."""
    src_kind = await get_collection_kind_in_tx(conn, src_str)
    if src_kind is None:
        raise FileNotFoundError(f"Source collection not found: {src_str}")
    if src_str == dst_str:
        if not overwrite:
            raise FileExistsError(f"Destination collection already exists: {dst_str}")
        return None
    if await _has_child_collections(conn, src_str):
        raise ValueError(
            f"Cannot copy or move collection with child collections: {src_str!r}"
        )
    await _ensure_non_calendar_ancestors(conn, dst_str)
    dst_kind = await get_collection_kind_in_tx(conn, dst_str)
    if dst_kind is not None:
        if not overwrite:
            raise FileExistsError(f"Destination collection already exists: {dst_str}")
        if await _has_child_collections(conn, dst_str):
            raise ValueError(
                f"Cannot overwrite collection with child collections: {dst_str!r}"
            )
    return src_kind, dst_kind


async def _require_destination_collection_kind(
    conn: aiosqlite.Connection, dst_coll_str: str
) -> CollectionKind:
    """Return `dst_coll_str`'s `CollectionKind`, raising `FileNotFoundError` if absent."""
    dst_kind = await get_collection_kind_in_tx(conn, dst_coll_str)
    if dst_kind is None:
        raise FileNotFoundError(
            f"Destination collection does not exist: {dst_coll_str}"
        )
    return dst_kind


def _prepare_resource_transfer_payload(
    s_row: sqlite3.Row,
    dst_kind: CollectionKind,
) -> tuple[str, bytes | None, str | None, str]:
    """Normalize `(ics_data, body, uid, content_type)` for the destination collection kind."""
    if s_row["body_sha256"] is not None:
        uid = None if dst_kind == CollectionKind.COLLECTION else s_row["uid"]
        content_type = (
            s_row["content_type"]
            if dst_kind == CollectionKind.COLLECTION
            else normalize_calendar_content_type(s_row["content_type"], dst_kind)
        )
        return "", None, uid, content_type
    raw_body = s_row["body"]
    if dst_kind == CollectionKind.COLLECTION:
        payload = (
            bytes(raw_body)
            if raw_body is not None
            else str(s_row["ics_data"]).encode("utf-8")
        )
        return "", payload, None, s_row["content_type"]
    if raw_body is not None:
        try:
            ics_data = bytes(raw_body).decode("utf-8")
        except UnicodeDecodeError as err:
            raise ValueError("Resource body must be valid UTF-8") from err
    else:
        ics_data = s_row["ics_data"]
    uid = (
        s_row["uid"] if s_row["uid"] is not None else extract_calendar_uid_raw(ics_data)
    )
    content_type = (
        normalize_calendar_content_type(s_row["content_type"], dst_kind)
        if raw_body is not None
        else s_row["content_type"]
    )
    return ics_data, None, uid, content_type


async def _ensure_uid_unique_in_tx(
    conn: aiosqlite.Connection,
    coll_str: str,
    uid: str | None,
    *,
    exclude_path: str,
) -> None:
    if uid is None:
        return
    async with conn.execute(
        "SELECT path FROM resources "
        "WHERE collection_path = ? AND uid = ? AND path != ? LIMIT 1",
        (coll_str, uid, exclude_path),
    ) as cursor:
        row = await cursor.fetchone()
    if row is not None:
        raise ValueError(
            f"Duplicate UID {uid!r} in collection {coll_str!r} (conflicts with {row['path']})"
        )


async def _validate_resource_transfer(
    conn: aiosqlite.Connection,
    src_str: str,
    dst_str: str,
    dst_coll_str: str,
    overwrite: bool,
) -> tuple[sqlite3.Row, CollectionKind | None, bool]:
    async with conn.execute(
        "SELECT etag, ics_data, body, body_sha256, uid, content_type, content_length, "
        "created_at FROM resources WHERE path = ?",
        (src_str,),
    ) as cursor:
        s_row = await cursor.fetchone()
    if s_row is None:
        raise FileNotFoundError(f"Source resource not found: {src_str}")

    if src_str == dst_str:
        if not overwrite:
            raise FileExistsError(f"Destination resource already exists: {dst_str}")
        return s_row, None, True

    dst_kind = await _require_destination_collection_kind(conn, dst_coll_str)

    async with conn.execute(
        "SELECT 1 FROM resources WHERE path = ?", (dst_str,)
    ) as cursor:
        overwritten = await cursor.fetchone() is not None
    if overwritten and not overwrite:
        raise FileExistsError(f"Destination resource already exists: {dst_str}")
    return s_row, dst_kind, overwritten


async def copy_resource_in_tx(
    conn: aiosqlite.Connection,
    src_str: str,
    dst_str: str,
    dst_coll_str: str,
    overwrite: bool,
) -> bool:
    """Copy a resource from `src_str` to `dst_str` inside a write transaction."""
    s_row, dst_kind, overwritten = await _validate_resource_transfer(
        conn, src_str, dst_str, dst_coll_str, overwrite
    )
    if src_str == dst_str or dst_kind is None:
        return True

    ics_data, body, uid, content_type = _prepare_resource_transfer_payload(
        s_row, dst_kind
    )
    await _ensure_uid_unique_in_tx(conn, dst_coll_str, uid, exclude_path=dst_str)
    await upsert_resource(
        conn,
        dst_str,
        dst_coll_str,
        s_row["etag"],
        ics_data,
        uid,
        content_type,
        body=body,
        content_length=s_row["content_length"],
        body_sha256=s_row["body_sha256"],
    )
    await conn.execute("DELETE FROM properties WHERE path = ?", (dst_str,))
    await conn.execute(
        """
        INSERT INTO properties (path, namespace, name, value)
        SELECT ?, namespace, name, value FROM properties WHERE path = ?
        """,
        (dst_str, src_str),
    )
    # RFC 3744 §7.4: COPY destination gets fresh default ACL
    await conn.execute("DELETE FROM acls WHERE path = ?", (dst_str,))
    return overwritten


async def move_resource_in_tx(
    conn: aiosqlite.Connection,
    src_str: str,
    dst_str: str,
    dst_coll_str: str,
    overwrite: bool,
    *,
    max_age: timedelta | None,
    max_per_collection: int | None,
) -> bool:
    """Move a resource from `src_str` to `dst_str` inside a write transaction."""
    s_row, dst_kind, overwritten = await _validate_resource_transfer(
        conn, src_str, dst_str, dst_coll_str, overwrite
    )
    if src_str == dst_str or dst_kind is None:
        return True

    # Decode/validate before deleting source so failures leave source untouched.
    ics_data, body, uid, content_type = _prepare_resource_transfer_payload(
        s_row, dst_kind
    )
    src_coll_str = ResourcePath(path=src_str).collection_path.canonical
    await _ensure_uid_unique_in_tx(
        conn,
        dst_coll_str,
        uid,
        exclude_path=src_str if src_coll_str == dst_coll_str else dst_str,
    )

    async with conn.execute(
        "SELECT namespace, name, value FROM properties WHERE path = ?",
        (src_str,),
    ) as cursor:
        src_props = list(await cursor.fetchall())
    async with conn.execute(
        "SELECT acl_json FROM acls WHERE path = ?",
        (src_str,),
    ) as cursor:
        src_acl_row = await cursor.fetchone()

    # Clear any shadowed destination tombstone before deleting source so
    # same-collection moves at max_per_collection avoid advancing min_sync_token.
    await conn.execute(
        "DELETE FROM tombstones WHERE collection_path = ? AND path = ?",
        (dst_coll_str, dst_str),
    )
    # Delete source first so UNIQUE(collection_path, uid) is never violated
    # mid-move during same-collection renames; destination locks stay intact
    # per RFC 4918 §7.6.
    await delete_resource_in_tx(
        conn,
        src_str,
        max_age=max_age,
        max_per_collection=max_per_collection,
    )
    await conn.execute("DELETE FROM acls WHERE path = ?", (dst_str,))
    await conn.execute("DELETE FROM properties WHERE path = ?", (dst_str,))

    # Always allocate a distinct monotonic token_id for destination so
    # paginated delta sync (limit=1) never drops the source tombstone.
    await upsert_resource(
        conn,
        dst_str,
        dst_coll_str,
        s_row["etag"],
        ics_data,
        uid,
        content_type,
        body=body,
        content_length=s_row["content_length"],
        body_sha256=s_row["body_sha256"],
    )
    # RFC 4918 §15.1: MOVE preserves source creationdate (including NULL on legacy rows).
    await conn.execute(
        "UPDATE resources SET created_at = ? WHERE path = ?",
        (s_row["created_at"], dst_str),
    )
    await _restore_resource_metadata(conn, dst_str, src_props, src_acl_row)
    return overwritten


async def _clear_overwritten_collection_dest(
    conn: aiosqlite.Connection,
    dst_str: str,
    src_kind: CollectionKind,
    dst_kind: CollectionKind,
    incoming_dst_paths: set[str],
    *,
    max_age: timedelta | None,
    max_per_collection: int | None,
) -> None:
    """Reset an overwritten destination collection while preserving locks rooted on it."""
    await conn.execute(
        "DELETE FROM properties "
        "WHERE path = ? OR path IN (SELECT path FROM resources WHERE collection_path = ?)",
        (dst_str, dst_str),
    )
    await conn.execute(
        "DELETE FROM acls "
        "WHERE path = ? OR path IN (SELECT path FROM resources WHERE collection_path = ?)",
        (dst_str, dst_str),
    )
    await conn.execute(
        "DELETE FROM locks WHERE substr(lock_root, 1, length(?) + 1) = ? || '/'",
        (dst_str, dst_str),
    )
    async with conn.execute(
        "SELECT path FROM resources WHERE collection_path = ? ORDER BY path ASC",
        (dst_str,),
    ) as cursor:
        old_paths = [row["path"] for row in await cursor.fetchall()]
    await conn.execute("DELETE FROM resources WHERE collection_path = ?", (dst_str,))
    await conn.execute(
        "UPDATE collections SET kind = ? WHERE path = ?", (src_kind.value, dst_str)
    )
    if src_kind == CollectionKind.COLLECTION:
        await conn.execute(
            "DELETE FROM tombstones WHERE collection_path = ?", (dst_str,)
        )
        if dst_kind == CollectionKind.CALENDAR:
            # Advance counter past all prior calendar tokens so saved tokens fail
            # with InvalidSyncTokenError instead of silently missing deletions.
            new_counter = await advance_counter(conn, dst_str)
            await conn.execute(
                "UPDATE collections SET min_sync_token = ? WHERE path = ?",
                (new_counter, dst_str),
            )
        return
    if dst_kind == CollectionKind.CALENDAR:
        removed = [p for p in old_paths if p not in incoming_dst_paths]
        await record_removed_tombstones(conn, dst_str, removed)
        if removed:
            await prune_collection_tombstones(
                conn,
                dst_str,
                max_age=max_age,
                max_per_collection=max_per_collection,
            )


async def transfer_collection_in_tx(
    conn: aiosqlite.Connection,
    src_str: str,
    dst_str: str,
    *,
    copy_members: bool,
    overwrite: bool,
    is_move: bool,
    max_age: timedelta | None,
    max_per_collection: int | None,
) -> bool:
    """Copy or move a validated leaf collection inside a write transaction."""
    validated = await _validate_transfer_collections(
        conn, src_str, dst_str, overwrite=overwrite
    )
    if validated is None:
        return True
    src_kind, dst_kind = validated
    overwritten = dst_kind is not None

    src_coll_props, src_coll_acl = await _snapshot_collection_header(
        conn, src_str, include_acl=is_move
    )
    members = (
        await _snapshot_collection_members(conn, src_str, include_acl=is_move)
        if copy_members
        else []
    )
    incoming_dst_paths = {
        f"{dst_str}/{ResourcePath(path=row['path']).filename}" for row, _, _ in members
    }

    if dst_kind is None:
        await conn.execute(
            "INSERT INTO collections (path, sync_token_counter, kind) VALUES (?, 0, ?)",
            (dst_str, src_kind.value),
        )
    else:
        await _clear_overwritten_collection_dest(
            conn,
            dst_str,
            src_kind,
            dst_kind,
            incoming_dst_paths,
            max_age=max_age,
            max_per_collection=max_per_collection,
        )

    await _restore_resource_metadata(conn, dst_str, src_coll_props, src_coll_acl)
    for row, props, acl_row in members:
        dst_res_path = f"{dst_str}/{ResourcePath(path=row['path']).filename}"
        await upsert_resource(
            conn,
            dst_res_path,
            dst_str,
            row["etag"],
            row["ics_data"],
            row["uid"],
            row["content_type"],
            body=row["body"],
            content_length=row["content_length"],
            body_sha256=row["body_sha256"],
        )
        if is_move:
            await conn.execute(
                "UPDATE resources SET created_at = ? WHERE path = ?",
                (row["created_at"], dst_res_path),
            )
        await _restore_resource_metadata(conn, dst_res_path, props, acl_row)
    if is_move:
        await delete_collection_in_tx(conn, src_str)
    return overwritten
