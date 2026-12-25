"""Internal SQLite COPY/MOVE helpers for `SQLiteWebDavStore`."""

from __future__ import annotations

import sqlite3

import aiosqlite

from icaldav.webdav.store.sqlite_base import DESCENDANT_OR_SELF_SQL
from icaldav.webdav.store.types import CollectionPath, ResourcePath, parent_collection


async def collection_exists(conn: aiosqlite.Connection, path_str: str) -> bool:
    """Return True if `path_str` exists in `webdav_collections`."""
    async with conn.execute(
        "SELECT 1 FROM webdav_collections WHERE path = ?",
        (path_str,),
    ) as cursor:
        return await cursor.fetchone() is not None


async def resource_exists(conn: aiosqlite.Connection, path_str: str) -> bool:
    """Return True if `path_str` exists in `webdav_resources`."""
    async with conn.execute(
        "SELECT 1 FROM webdav_resources WHERE path = ?",
        (path_str,),
    ) as cursor:
        return await cursor.fetchone() is not None


async def _prepare_resource_transfer(
    conn: aiosqlite.Connection,
    source: ResourcePath,
    destination: ResourcePath,
    *,
    overwrite: bool,
) -> tuple[sqlite3.Row, bool, str | None] | None:
    if await collection_exists(conn, source.canonical) or await collection_exists(
        conn, destination.canonical
    ):
        raise IsADirectoryError("Source or destination is a collection")
    async with conn.execute(
        "SELECT blob_id, etag, content_type, content_length, created_at "
        "FROM webdav_resources WHERE path = ?",
        (source.canonical,),
    ) as cursor:
        src = await cursor.fetchone()
    if src is None:
        raise FileNotFoundError(f"Source resource not found: {source.canonical}")
    if source == destination:
        if not overwrite:
            raise FileExistsError(
                f"Destination resource already exists: {destination.canonical}"
            )
        return None
    if not await collection_exists(conn, destination.collection_path.canonical):
        raise FileNotFoundError(
            f"Destination parent missing: {destination.collection_path.canonical}"
        )
    async with conn.execute(
        "SELECT blob_id FROM webdav_resources WHERE path = ?",
        (destination.canonical,),
    ) as cursor:
        dst = await cursor.fetchone()
    if dst is not None and not overwrite:
        raise FileExistsError(
            f"Destination resource already exists: {destination.canonical}"
        )
    return src, dst is not None, (str(dst["blob_id"]) if dst is not None else None)


async def transfer_resource_in_tx(
    conn: aiosqlite.Connection,
    source: ResourcePath,
    destination: ResourcePath,
    *,
    overwrite: bool,
    is_move: bool,
) -> tuple[bool, str | None]:
    """Copy or move a resource row sharing its immutable `blob_id`."""
    prepared = await _prepare_resource_transfer(
        conn, source, destination, overwrite=overwrite
    )
    if prepared is None:
        return True, None
    src, overwritten, old_dst_blob = prepared
    await conn.execute(
        """
        INSERT INTO webdav_resources (
            path, collection_path, blob_id, etag, content_type, content_length, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, CASE WHEN ? THEN ? ELSE CURRENT_TIMESTAMP END)
        ON CONFLICT(path) DO UPDATE SET
            blob_id = excluded.blob_id,
            etag = excluded.etag,
            content_type = excluded.content_type,
            content_length = excluded.content_length,
            created_at = CASE WHEN ? THEN ? ELSE webdav_resources.created_at END,
            updated_at = CURRENT_TIMESTAMP
        """,
        (
            destination.canonical,
            destination.collection_path.canonical,
            src["blob_id"],
            src["etag"],
            src["content_type"],
            src["content_length"],
            1 if is_move else 0,
            src["created_at"],
            1 if is_move else 0,
            src["created_at"],
        ),
    )
    if is_move:
        await conn.execute(
            "DELETE FROM webdav_resources WHERE path = ?", (source.canonical,)
        )
    return overwritten, old_dst_blob


def validate_collection_pair(
    source: CollectionPath, destination: CollectionPath
) -> tuple[str, str]:
    """Reject root and overlapping ancestor/descendant collection transfers."""
    src_str, dst_str = source.canonical, destination.canonical
    if src_str == "/" or dst_str == "/":
        raise ValueError("Cannot copy or move root collection '/'")
    if src_str != dst_str and (
        dst_str.startswith(f"{src_str}/") or src_str.startswith(f"{dst_str}/")
    ):
        raise ValueError(
            f"Cannot copy or move overlapping collections: {src_str!r} -> {dst_str!r}"
        )
    return src_str, dst_str


async def _prepare_collection_transfer(
    conn: aiosqlite.Connection,
    source: CollectionPath,
    destination: CollectionPath,
    *,
    overwrite: bool,
) -> bool | None:
    src_str, dst_str = source.canonical, destination.canonical
    if await resource_exists(conn, src_str) or await resource_exists(conn, dst_str):
        raise NotADirectoryError("Source or destination is a resource")
    if not await collection_exists(conn, src_str):
        raise FileNotFoundError(f"Source collection not found: {src_str}")
    if src_str == dst_str:
        if not overwrite:
            raise FileExistsError(f"Destination collection already exists: {dst_str}")
        return None
    dst_parent = parent_collection(destination)
    if not await collection_exists(conn, dst_parent.canonical):
        raise FileNotFoundError(f"Destination parent missing: {dst_parent.canonical}")
    overwritten = await collection_exists(conn, dst_str)
    if overwritten and not overwrite:
        raise FileExistsError(f"Destination collection already exists: {dst_str}")
    return overwritten


async def _clone_subtree(
    conn: aiosqlite.Connection,
    src_str: str,
    dst_str: str,
    *,
    copy_members: bool,
    is_move: bool,
) -> None:
    async with conn.execute(
        "SELECT path, created_at FROM webdav_collections "
        f"WHERE {DESCENDANT_OR_SELF_SQL.format(col='path')} ORDER BY path ASC",
        (src_str, src_str, src_str, src_str, src_str),
    ) as cursor:
        src_colls = list(await cursor.fetchall())
    for row in src_colls:
        if not copy_members and row["path"] != src_str:
            continue
        new_coll = f"{dst_str}{row['path'][len(src_str) :]}"
        new_parent = parent_collection(CollectionPath(path=new_coll)).canonical
        await conn.execute(
            "INSERT INTO webdav_collections (path, parent_path, created_at) "
            "VALUES (?, ?, CASE WHEN ? THEN ? ELSE CURRENT_TIMESTAMP END)",
            (new_coll, new_parent, 1 if is_move else 0, row["created_at"]),
        )
    if not copy_members:
        return
    async with conn.execute(
        "SELECT path, collection_path, blob_id, etag, content_type, content_length, created_at "
        "FROM webdav_resources "
        f"WHERE {DESCENDANT_OR_SELF_SQL.format(col='collection_path')} "
        "ORDER BY path ASC",
        (src_str, src_str, src_str, src_str, src_str),
    ) as cursor:
        src_resources = list(await cursor.fetchall())
    for row in src_resources:
        new_path = f"{dst_str}{row['path'][len(src_str) :]}"
        new_coll = f"{dst_str}{row['collection_path'][len(src_str) :]}"
        await conn.execute(
            "INSERT INTO webdav_resources (path, collection_path, blob_id, etag, content_type, content_length, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, CASE WHEN ? THEN ? ELSE CURRENT_TIMESTAMP END)",
            (
                new_path,
                new_coll,
                row["blob_id"],
                row["etag"],
                row["content_type"],
                row["content_length"],
                1 if is_move else 0,
                row["created_at"],
            ),
        )


async def transfer_collection_in_tx(
    conn: aiosqlite.Connection,
    source: CollectionPath,
    destination: CollectionPath,
    *,
    copy_members: bool,
    overwrite: bool,
    is_move: bool,
) -> tuple[bool, list[str]]:
    """Copy or move a collection subtree while sharing immutable `blob_id`s."""
    src_str, dst_str = validate_collection_pair(source, destination)
    overwritten = await _prepare_collection_transfer(
        conn, source, destination, overwrite=overwrite
    )
    if overwritten is None:
        return True, []
    old_blobs: list[str] = []
    if overwritten:
        async with conn.execute(
            "SELECT DISTINCT blob_id FROM webdav_resources "
            f"WHERE {DESCENDANT_OR_SELF_SQL.format(col='collection_path')}",
            (dst_str, dst_str, dst_str, dst_str, dst_str),
        ) as cursor:
            old_blobs = [str(row["blob_id"]) for row in await cursor.fetchall()]
        await conn.execute(
            "DELETE FROM webdav_collections "
            f"WHERE {DESCENDANT_OR_SELF_SQL.format(col='path')}",
            (dst_str, dst_str, dst_str, dst_str, dst_str),
        )
    await _clone_subtree(
        conn, src_str, dst_str, copy_members=copy_members, is_move=is_move
    )
    if is_move:
        await conn.execute(
            "DELETE FROM webdav_collections "
            f"WHERE {DESCENDANT_OR_SELF_SQL.format(col='path')}",
            (src_str, src_str, src_str, src_str, src_str),
        )
    return overwritten, old_blobs
