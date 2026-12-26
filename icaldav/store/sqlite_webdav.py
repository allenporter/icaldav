"""Internal SQLite helpers implementing `WebDavStore` and `SyncStore` on `SQLiteStore`."""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import AsyncIterator
from datetime import timedelta

import aiosqlite
from ical.exceptions import CalendarError
from ical.parsing.component import parse_content

from icaldav.protocol import (
    CALENDAR_CONTENT_TYPE,
    DEFAULT_CALENDAR_CONTENT_TYPE,
    ICalComponent,
    ICalProp,
)
from icaldav.store.sqlite_base import (
    get_collection_kind_in_tx,
    parse_sqlite_timestamp,
)
from icaldav.store.sqlite_sync import (
    advance_counter,
    fetch_sync_page,
    prune_collection_tombstones,
    resolve_sync_sequence,
)
from icaldav.store.types import CalDavCollectionMeta, CollectionKind
from icaldav.webdav.store.sqlite_base import DESCENDANT_OR_SELF_SQL
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    InvalidSyncTokenError,
    ResourceMeta,
    ResourcePath,
    SyncDelta,
    SyncToken,
    parent_collection,
)

_RESOURCE_META_COLUMNS = (
    "path, etag, content_type, content_length, created_at, updated_at"
)


def row_to_resource_meta(row: sqlite3.Row) -> ResourceMeta:
    """Hydrate lightweight `ResourceMeta` from a `resources` metadata row."""
    return ResourceMeta(
        path=ResourcePath(path=row["path"]),
        etag=row["etag"],
        content_type=row["content_type"],
        content_length=row["content_length"],
        created_at=parse_sqlite_timestamp(row["created_at"]),
        last_modified=parse_sqlite_timestamp(row["updated_at"]),
    )


def extract_calendar_uid_raw(ics_data: str) -> str | None:
    """Extract a shared non-empty UID from raw iCalendar text without synthesizing defaults."""
    if not ics_data or not ics_data.strip():
        return None
    try:
        parsed = parse_content(ics_data)
    except (CalendarError, ValueError):
        return None
    if len(parsed) != 1 or parsed[0].name.upper() != ICalComponent.VCALENDAR:
        return None
    uids: list[str | None] = []
    for comp in parsed[0].components:
        if comp.name.upper() == ICalComponent.VTIMEZONE:
            continue
        vals = [
            p.value.strip()
            for p in comp.properties
            if p.name.upper() == ICalProp.UID and p.value and p.value.strip()
        ]
        uids.append(vals[0] if len(vals) == 1 else None)
    if not uids or any(u is None for u in uids) or len(set(uids)) != 1:
        return None
    return uids[0]


def normalize_calendar_content_type(
    normalized_type: str, coll_kind: CollectionKind | None
) -> str:
    """Normalize `text/calendar` uploads in calendar collections to UTF-8."""
    if coll_kind == CollectionKind.CALENDAR and (
        normalized_type.split(";", 1)[0].strip().lower() == CALENDAR_CONTENT_TYPE
    ):
        return DEFAULT_CALENDAR_CONTENT_TYPE
    return normalized_type


async def resource_exists_in_tx(conn: aiosqlite.Connection, path_str: str) -> bool:
    async with conn.execute(
        "SELECT 1 FROM resources WHERE path = ?",
        (path_str,),
    ) as cursor:
        return await cursor.fetchone() is not None


async def get_resource_meta_in_tx(
    conn: aiosqlite.Connection, path_str: str
) -> ResourceMeta | None:
    """Fetch lightweight `ResourceMeta` without reading `ics_data`."""
    if path_str == "/":
        return None
    async with conn.execute(
        f"SELECT {_RESOURCE_META_COLUMNS} FROM resources WHERE path = ?",
        (path_str,),
    ) as cursor:
        row = await cursor.fetchone()
    return row_to_resource_meta(row) if row is not None else None


async def get_collection_meta_in_tx(
    conn: aiosqlite.Connection, coll_str: str
) -> CalDavCollectionMeta | None:
    """Fetch collection metadata, synthesizing root `'/'` without a DB row."""
    if coll_str == "/":
        return CalDavCollectionMeta(
            path=CollectionPath(path="/"), kind=CollectionKind.COLLECTION
        )
    kind = await get_collection_kind_in_tx(conn, coll_str)
    if kind is None:
        return None
    return CalDavCollectionMeta(path=CollectionPath(path=coll_str), kind=kind)


async def list_children_in_tx(
    conn: aiosqlite.Connection, coll_str: str
) -> list[CollectionMeta | ResourceMeta]:
    """Return sorted direct child collections and resources for `coll_str`."""
    if coll_str != "/":
        if await resource_exists_in_tx(conn, coll_str):
            raise NotADirectoryError(
                f"Path is a resource, not a collection: {coll_str}"
            )
        if await get_collection_kind_in_tx(conn, coll_str) is None:
            raise FileNotFoundError(f"Collection not found: {coll_str}")

    if coll_str == "/":
        coll_query = (
            "SELECT path, kind FROM collections "
            "WHERE path != '/' AND instr(substr(path, 2), '/') = 0 "
            "ORDER BY path ASC"
        )
        coll_params: tuple[str, ...] = ()
    else:
        coll_query = (
            "SELECT path, kind FROM collections "
            "WHERE substr(path, 1, length(?) + 1) = ? || '/' "
            "AND instr(substr(path, length(?) + 2), '/') = 0 "
            "ORDER BY path ASC"
        )
        coll_params = (coll_str, coll_str, coll_str)

    children: list[CollectionMeta | ResourceMeta] = []
    async with conn.execute(coll_query, coll_params) as cursor:
        for row in await cursor.fetchall():
            children.append(
                CalDavCollectionMeta(
                    path=CollectionPath(path=row["path"]),
                    kind=CollectionKind(row["kind"]),
                )
            )
    async with conn.execute(
        f"SELECT {_RESOURCE_META_COLUMNS} FROM resources "
        "WHERE collection_path = ? ORDER BY path ASC",
        (coll_str,),
    ) as cursor:
        for row in await cursor.fetchall():
            children.append(row_to_resource_meta(row))
    children.sort(key=lambda item: item.path.canonical)
    return children


async def create_collection_in_tx(
    conn: aiosqlite.Connection,
    coll: CollectionPath,
    kind: CollectionKind,
) -> CalDavCollectionMeta:
    """Create a collection validating root, duplicates, and parent existence."""
    coll_str = coll.canonical
    if coll_str == "/":
        raise FileExistsError("Root collection '/' already exists")
    if await get_collection_kind_in_tx(conn, coll_str) is not None or (
        await resource_exists_in_tx(conn, coll_str)
    ):
        raise FileExistsError(f"Path already exists: {coll_str}")
    parent = parent_collection(coll)
    if (
        parent.canonical != "/"
        and await get_collection_kind_in_tx(conn, parent.canonical) is None
    ):
        raise FileNotFoundError(f"Parent collection does not exist: {parent.canonical}")
    await conn.execute(
        "INSERT INTO collections (path, sync_token_counter, kind) VALUES (?, 0, ?)",
        (coll_str, kind.value),
    )
    return CalDavCollectionMeta(path=coll, kind=kind)


async def validate_write_target_in_tx(
    conn: aiosqlite.Connection, path: ResourcePath
) -> CollectionKind | None:
    """Validate `path` is not root/collection and its parent exists; return parent kind."""
    res_str = path.canonical
    if res_str == "/" or await get_collection_kind_in_tx(conn, res_str) is not None:
        raise IsADirectoryError(f"Cannot write resource over collection: {res_str}")
    coll_str = path.collection_path.canonical
    if coll_str == "/":
        return CollectionKind.COLLECTION
    coll_kind = await get_collection_kind_in_tx(conn, coll_str)
    if coll_kind is None:
        raise FileNotFoundError(f"Parent collection does not exist: {coll_str}")
    return coll_kind


async def stage_stream(
    stream: AsyncIterator[bytes],
    *,
    expected_length: int | None,
    validate_utf8: bool,
) -> tuple[bytes, str | None, str]:
    """Read `stream` checking length (and optional UTF-8), returning `(body, decoded_text, quoted_etag)`."""
    if expected_length is not None and expected_length < 0:
        raise ValueError(
            f"expected_length must be non-negative or None, got {expected_length}"
        )
    hasher = hashlib.sha256()
    buf = bytearray()
    total = 0
    async for chunk in stream:
        if not chunk:
            continue
        total += len(chunk)
        if expected_length is not None and total > expected_length:
            raise ValueError(f"Upload exceeded expected_length={expected_length} bytes")
        hasher.update(chunk)
        buf.extend(chunk)
    if expected_length is not None and total != expected_length:
        raise ValueError(
            f"Upload length mismatch: received {total} bytes, expected {expected_length}"
        )
    raw = bytes(buf)
    decoded_text: str | None = None
    if validate_utf8:
        try:
            decoded_text = raw.decode("utf-8")
        except UnicodeDecodeError as err:
            raise ValueError("Resource body must be valid UTF-8") from err
    return raw, decoded_text, f'"{hasher.hexdigest()[:32]}"'


async def get_sync_changes_in_tx(
    conn: aiosqlite.Connection,
    coll_str: str,
    sync_token: str | None,
    limit: int | None,
) -> SyncDelta:
    """Return metadata-free `SyncDelta` for `coll_str` without loading `ics_data`."""
    async with conn.execute(
        "SELECT sync_token_counter, min_sync_token FROM collections WHERE path = ?",
        (coll_str,),
    ) as cursor:
        coll_row = await cursor.fetchone()
    curr_counter = int(coll_row["sync_token_counter"]) if coll_row else 0
    min_sync_token = int(coll_row["min_sync_token"]) if coll_row else 0
    curr_token_str = SyncToken.for_collection(coll_str, curr_counter).uri

    if sync_token is None or not sync_token.strip():
        query = (
            "SELECT path, token_id FROM resources "
            "WHERE collection_path = ? ORDER BY token_id ASC, path ASC"
        )
        selected, page_token, has_more = await fetch_sync_page(
            conn, query, (coll_str,), coll_str, curr_token_str, limit, min_sync_token
        )
        return SyncDelta(
            sync_token=page_token,
            changed_paths=[ResourcePath(path=r["path"]) for r in selected],
            deleted_paths=[],
            has_more=has_more,
        )
    if coll_row is None:
        raise InvalidSyncTokenError(
            f"Invalid sync token {sync_token!r} for non-existent collection {coll_str!r}"
        )
    seq = resolve_sync_sequence(coll_str, sync_token, curr_counter, min_sync_token)
    query = """
        SELECT 'changed' AS kind, path, token_id
        FROM resources
        WHERE collection_path = ? AND token_id > ?
        UNION ALL
        SELECT 'deleted' AS kind, t.path, t.token_id
        FROM tombstones t
        WHERE t.collection_path = ? AND t.token_id > ?
          AND NOT EXISTS (SELECT 1 FROM resources r WHERE r.path = t.path)
        ORDER BY token_id ASC, path ASC
    """
    selected, page_token, has_more = await fetch_sync_page(
        conn,
        query,
        (coll_str, seq, coll_str, seq),
        coll_str,
        curr_token_str,
        limit,
        0,
    )
    return SyncDelta(
        sync_token=page_token,
        changed_paths=[
            ResourcePath(path=r["path"]) for r in selected if r["kind"] == "changed"
        ],
        deleted_paths=[
            ResourcePath(path=r["path"]) for r in selected if r["kind"] == "deleted"
        ],
        has_more=has_more,
    )


async def record_change_in_tx(
    conn: aiosqlite.Connection,
    coll_str: str,
    res_str: str,
    *,
    deleted: bool,
    max_age: timedelta | None,
    max_per_collection: int | None,
) -> str:
    """Record a sync upsert or tombstone inside `conn` and return the new token URI."""
    if not deleted and not await resource_exists_in_tx(conn, res_str):
        raise FileNotFoundError(f"Resource not found: {res_str}")
    if coll_str != "/" and await get_collection_kind_in_tx(conn, coll_str) is None:
        raise FileNotFoundError(f"Collection not found: {coll_str}")
    new_counter = await advance_counter(conn, coll_str)
    if deleted:
        await conn.execute(
            "INSERT INTO tombstones (collection_path, path, token_id) VALUES (?, ?, ?) "
            "ON CONFLICT(collection_path, path) DO UPDATE SET "
            "token_id = excluded.token_id, deleted_at = CURRENT_TIMESTAMP",
            (coll_str, res_str, new_counter),
        )
        await prune_collection_tombstones(
            conn, coll_str, max_age=max_age, max_per_collection=max_per_collection
        )
    else:
        await conn.execute(
            "UPDATE resources SET token_id = ? WHERE path = ?",
            (new_counter, res_str),
        )
        await conn.execute(
            "DELETE FROM tombstones WHERE collection_path = ? AND path = ?",
            (coll_str, res_str),
        )
    return SyncToken.for_collection(coll_str, new_counter).uri


async def delete_collection_sync_in_tx(
    conn: aiosqlite.Connection, coll_str: str
) -> None:
    """Clear tombstones and advance `min_sync_token` past prior tokens without deleting items."""
    await conn.execute(
        f"DELETE FROM tombstones WHERE {DESCENDANT_OR_SELF_SQL.format(col='collection_path')}",
        (coll_str, coll_str, coll_str, coll_str, coll_str),
    )
    # Increment sync_token_counter first so previously issued tokens (including the latest) fail.
    await conn.execute(
        "UPDATE collections SET sync_token_counter = sync_token_counter + 1, "
        "min_sync_token = sync_token_counter + 1 "
        f"WHERE {DESCENDANT_OR_SELF_SQL.format(col='path')}",
        (coll_str, coll_str, coll_str, coll_str, coll_str),
    )


async def read_byte_slice_in_tx(
    conn: aiosqlite.Connection,
    res_str: str,
    start: int,
    end: int | None,
) -> bytes:
    """Read the byte slice `[start, end)` for `res_str`, validating target kind."""
    if res_str == "/" or await get_collection_kind_in_tx(conn, res_str) is not None:
        raise IsADirectoryError(f"Path is a collection: {res_str}")
    async with conn.execute(
        "SELECT body, ics_data FROM resources WHERE path = ?",
        (res_str,),
    ) as cursor:
        row = await cursor.fetchone()
    if row is None:
        raise FileNotFoundError(f"Resource not found: {res_str}")
    raw_body = row["body"]
    payload = (
        bytes(raw_body)
        if raw_body is not None
        else str(row["ics_data"]).encode("utf-8")
    )
    slice_end = len(payload) if end is None else min(end, len(payload))
    return payload[start:slice_end] if start < slice_end else b""


async def get_calendar_sync_token_in_tx(
    conn: aiosqlite.Connection, coll_str: str
) -> str | None:
    """Return the sync token URI for a calendar collection, or `None` otherwise."""
    if coll_str == "/":
        return None
    async with conn.execute(
        "SELECT sync_token_counter, kind FROM collections WHERE path = ?",
        (coll_str,),
    ) as cursor:
        row = await cursor.fetchone()
    if row is None or CollectionKind(row["kind"]) != CollectionKind.CALENDAR:
        return None
    return SyncToken.for_collection(coll_str, row["sync_token_counter"]).uri


async def init_collection_sync_in_tx(conn: aiosqlite.Connection, coll_str: str) -> str:
    """Return the sync token URI for an existing collection (or synthetic `'/'`)."""
    async with conn.execute(
        "SELECT sync_token_counter FROM collections WHERE path = ?",
        (coll_str,),
    ) as cursor:
        row = await cursor.fetchone()
    if row is None:
        if coll_str == "/":
            return SyncToken.for_collection("/", 0).uri
        raise FileNotFoundError(f"Collection not found: {coll_str}")
    return SyncToken.for_collection(coll_str, row["sync_token_counter"]).uri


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
        if await resource_exists_in_tx(conn, candidate):
            raise NotADirectoryError(f"Path is a resource: {candidate}")


async def prune_tombstones_in_tx(
    conn: aiosqlite.Connection,
    coll_str: str | None,
    *,
    max_age: timedelta | None,
    max_per_collection: int | None,
) -> int:
    """Prune expired/excess tombstones for one or all collections."""
    if coll_str is not None:
        paths = [coll_str]
    else:
        async with conn.execute("SELECT path FROM collections") as cursor:
            paths = [row["path"] for row in await cursor.fetchall()]
    total = 0
    for path in paths:
        total += await prune_collection_tombstones(
            conn, path, max_age=max_age, max_per_collection=max_per_collection
        )
    return total


async def fetch_resource_meta_required_in_tx(
    conn: aiosqlite.Connection, res_str: str
) -> ResourceMeta:
    """Fetch `ResourceMeta` for a row just written inside the current transaction."""
    meta = await get_resource_meta_in_tx(conn, res_str)
    assert meta is not None
    return meta
