"""SQLite-backed persistent implementation of the LocalStore protocol.

RFC References:
    - RFC 4791: CalDAV Core Specification (Resource & Collection Persistence).
    - RFC 4918: WebDAV Core Specification (ETag & Property Storage).
    - RFC 6578: WebDAV Collection Synchronization (Tombstone Tracking).
"""

from __future__ import annotations

import asyncio
import functools
import importlib.resources
import sqlite3
from pathlib import Path
from typing import Any

from icaldav.store.types import (
    CalendarResource,
    CollectionPath,
    CollectionResourceMetadata,
    InvalidSyncTokenError,
    PropertyTag,
    ResourcePath,
    SyncChanges,
    SyncToken,
    _canonicalize_path,
)


@functools.lru_cache(maxsize=1)
def _load_schema() -> str:
    """Load the SQLite schema definition from the package schema.sql file."""
    return (
        importlib.resources.files("icaldav.store")
        .joinpath("schema.sql")
        .read_text("utf-8")
    )


def _normalize_path(path: CollectionPath | ResourcePath | str) -> str:
    """Normalize a collection or resource path to its canonical form."""
    if isinstance(path, (CollectionPath, ResourcePath)):
        return path.canonical
    return _canonicalize_path(path)


def _advance_counter(conn: sqlite3.Connection, coll_str: str) -> int:
    """Atomically increment and return the collection sync_token_counter."""
    row = conn.execute(
        """
        INSERT INTO collections (path, sync_token_counter)
        VALUES (?, 1)
        ON CONFLICT(path) DO UPDATE SET
            sync_token_counter = sync_token_counter + 1,
            custom_sync_token = NULL
        RETURNING sync_token_counter
        """,
        (coll_str,),
    ).fetchone()
    return int(row["sync_token_counter"])


def _restore_resource_metadata(
    conn: sqlite3.Connection,
    dst_str: str,
    src_props: list[sqlite3.Row],
    src_acl_row: sqlite3.Row | None,
) -> None:
    """Copy captured dead properties and ACL row onto a moved destination resource."""
    if src_props:
        conn.executemany(
            "INSERT INTO properties (path, namespace, name, value) VALUES (?, ?, ?, ?)",
            [(dst_str, p["namespace"], p["name"], p["value"]) for p in src_props],
        )
    if src_acl_row is not None:
        conn.execute(
            "INSERT INTO acls (path, acl_json) VALUES (?, ?) "
            "ON CONFLICT(path) DO UPDATE SET acl_json = excluded.acl_json",
            (dst_str, src_acl_row["acl_json"]),
        )


def _row_to_resource(row: sqlite3.Row) -> CalendarResource:
    """Hydrate a CalendarResource directly from a trusted SQLite row."""
    return CalendarResource(
        path=ResourcePath(path=row["path"]),
        etag=row["etag"],
        ics_data=row["ics_data"],
        uid=row["uid"],
    )


def _resolve_sync_sequence(
    coll_str: str,
    token_str: str,
    curr_counter: int,
    custom_tok: str | None,
) -> int:
    """Validate a client sync token and return its integer sequence."""
    token_clean = token_str.strip()
    if custom_tok is not None and token_clean == custom_tok:
        seq: int | None = curr_counter
    else:
        seq = SyncToken.parse_for_collection(token_clean, coll_str)
    if seq is None or seq > curr_counter:
        raise InvalidSyncTokenError(
            f"Invalid sync token {token_str!r} for collection {coll_str!r}"
        )
    return seq


class SQLiteStore:
    """Persistent calendar storage backed by an SQLite database.

    Features:
        - Full persistence across server/client restarts.
        - Incremental sync tokens per collection.
        - Deletion tombstone tracking for delta synchronization (RFC 6578).
    """

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        """Initialize SQLiteStore with database file path."""
        self._db_path = str(db_path)
        self._is_memory = self._db_path == ":memory:"
        self._lock = asyncio.Lock()
        self._conn: sqlite3.Connection | None = None
        self._initialized = False

    def _get_connection(self) -> sqlite3.Connection:
        """Get or initialize SQLite connection and schema."""
        if self._conn is None:
            conn = sqlite3.connect(
                self._db_path,
                check_same_thread=False,
                autocommit=True,
            )
            try:
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA foreign_keys = ON;")
                conn.execute("PRAGMA busy_timeout = 5000;")
                if not self._is_memory:
                    conn.execute("PRAGMA journal_mode = WAL;")
                if not self._initialized:
                    conn.executescript(_load_schema())
                    self._initialized = True
                conn.autocommit = sqlite3.LEGACY_TRANSACTION_CONTROL
            except BaseException:
                conn.close()
                raise
            self._conn = conn
        return self._conn

    async def close(self) -> None:
        """Close the underlying SQLite connection."""
        if self._is_memory:
            if self._conn is not None:
                self._conn.close()
                self._conn = None
            self._initialized = False
            return
        async with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def _run_sync(self, fn: Any, *args: Any) -> Any:
        conn = self._get_connection()
        try:
            result = fn(*args)
            if conn.in_transaction:
                conn.commit()
            return result
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise

    async def _execute_sync(self, fn: Any, *args: Any) -> Any:
        """Run a synchronous database function inline for :memory: or in a thread for disk."""
        if self._is_memory:
            return self._run_sync(fn, *args)
        async with self._lock:
            return await asyncio.to_thread(self._run_sync, fn, *args)

    def _sync_get_sync_token(self, coll_str: str) -> str | None:
        conn = self._get_connection()
        row = conn.execute(
            "SELECT sync_token_counter, custom_sync_token FROM collections WHERE path = ?",
            (coll_str,),
        ).fetchone()
        if row is not None:
            if row["custom_sync_token"] is not None:
                return str(row["custom_sync_token"])
            return SyncToken.for_collection(coll_str, row["sync_token_counter"]).uri
        return None

    async def get_sync_token(self, collection: CollectionPath | str) -> str | None:
        """Retrieve the latest DAV:sync-token for a given CollectionPath."""
        coll = CollectionPath.parse(collection)
        return await self._execute_sync(self._sync_get_sync_token, coll.canonical)

    def _sync_set_sync_token(self, coll_str: str, token: str) -> None:
        conn = self._get_connection()
        st = SyncToken.parse(token)
        conn.execute(
            """
            INSERT INTO collections (path, sync_token_counter, custom_sync_token)
            VALUES (?, ?, ?)
            ON CONFLICT(path) DO UPDATE SET
                sync_token_counter = excluded.sync_token_counter,
                custom_sync_token = excluded.custom_sync_token
            """,
            (coll_str, st.sequence, token),
        )

    async def set_sync_token(
        self, collection: CollectionPath | str, token: str
    ) -> None:
        """Store or update the DAV:sync-token for a given CollectionPath."""
        coll = CollectionPath.parse(collection)
        await self._execute_sync(self._sync_set_sync_token, coll.canonical, token)

    def _sync_get_etags(self, coll_str: str) -> dict[str, str]:
        conn = self._get_connection()
        rows = conn.execute(
            "SELECT path, etag FROM resources WHERE collection_path = ?",
            (coll_str,),
        ).fetchall()
        return {row["path"]: row["etag"] for row in rows}

    async def get_etags(self, collection: CollectionPath | str) -> dict[str, str]:
        """Retrieve a mapping of resource href to etag for all items in a CollectionPath."""
        coll = CollectionPath.parse(collection)
        return await self._execute_sync(self._sync_get_etags, coll.canonical)

    def _sync_get_resource(self, res_str: str) -> CalendarResource | None:
        conn = self._get_connection()
        row = conn.execute(
            "SELECT path, etag, ics_data, uid FROM resources WHERE path = ?",
            (res_str,),
        ).fetchone()
        return _row_to_resource(row) if row is not None else None

    async def get_resource(self, path: ResourcePath | str) -> CalendarResource | None:
        """Retrieve a single calendar resource by its ResourcePath."""
        res_path = ResourcePath.parse(path)
        return await self._execute_sync(self._sync_get_resource, res_path.canonical)

    def _sync_save_resource(self, resource: CalendarResource) -> None:
        conn = self._get_connection()
        coll_str = resource.path.collection_path.canonical
        res_str = resource.path.canonical
        new_counter = _advance_counter(conn, coll_str)
        conn.execute(
            """
            INSERT INTO resources (path, collection_path, etag, ics_data, uid, token_id)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(path) DO UPDATE SET
                etag = excluded.etag,
                ics_data = excluded.ics_data,
                uid = excluded.uid,
                token_id = excluded.token_id,
                updated_at = CURRENT_TIMESTAMP
            """,
            (
                res_str,
                coll_str,
                resource.etag,
                resource.ics_data,
                resource.uid,
                new_counter,
            ),
        )

    async def save_resource(self, resource: CalendarResource) -> None:
        """Save or overwrite a calendar object resource in SQLite storage."""
        await self._execute_sync(self._sync_save_resource, resource)

    def _sync_delete_resource(self, res_str: str) -> bool:
        conn = self._get_connection()
        coll_str = ResourcePath(path=res_str).collection_path.canonical

        existing = conn.execute(
            "SELECT path FROM resources WHERE path = ?",
            (res_str,),
        ).fetchone()
        if existing is None:
            return False

        new_counter = _advance_counter(conn, coll_str)
        conn.execute("DELETE FROM resources WHERE path = ?", (res_str,))
        conn.execute("DELETE FROM properties WHERE path = ?", (res_str,))
        conn.execute("DELETE FROM acls WHERE path = ?", (res_str,))
        conn.execute(
            """
            INSERT INTO tombstones (collection_path, path, token_id)
            VALUES (?, ?, ?)
            ON CONFLICT(collection_path, path) DO UPDATE SET
                token_id = excluded.token_id,
                deleted_at = CURRENT_TIMESTAMP
            """,
            (coll_str, res_str, new_counter),
        )
        return True

    async def delete_resource(self, path: ResourcePath | str) -> bool:
        """Delete a calendar object resource and record a tombstone."""
        res_path = ResourcePath.parse(path)
        return await self._execute_sync(self._sync_delete_resource, res_path.canonical)

    def _sync_get_resources(self, coll_str: str) -> list[CalendarResource]:
        conn = self._get_connection()
        rows = conn.execute(
            "SELECT path, etag, ics_data, uid FROM resources WHERE collection_path = ?",
            (coll_str,),
        ).fetchall()
        return [_row_to_resource(row) for row in rows]

    async def get_resources(
        self, collection: CollectionPath | str
    ) -> list[CalendarResource]:
        """Retrieve all calendar resources in a CollectionPath."""
        coll = CollectionPath.parse(collection)
        return await self._execute_sync(self._sync_get_resources, coll.canonical)

    def _sync_find_resource_by_uid(
        self, coll_str: str, uid: str, exclude_str: str | None
    ) -> ResourcePath | None:
        conn = self._get_connection()
        if exclude_str is not None:
            row = conn.execute(
                "SELECT path FROM resources "
                "WHERE collection_path = ? AND uid = ? AND path != ? LIMIT 1",
                (coll_str, uid, exclude_str),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT path FROM resources "
                "WHERE collection_path = ? AND uid = ? LIMIT 1",
                (coll_str, uid),
            ).fetchone()
        return ResourcePath(path=row["path"]) if row else None

    async def find_resource_by_uid(
        self,
        collection: CollectionPath | str,
        uid: str,
        *,
        exclude_path: ResourcePath | None = None,
    ) -> ResourcePath | None:
        """Return a resource path in `collection` matching `uid` via indexed lookup."""
        coll = CollectionPath.parse(collection)
        exclude_str = exclude_path.canonical if exclude_path is not None else None
        return await self._execute_sync(
            self._sync_find_resource_by_uid, coll.canonical, uid, exclude_str
        )

    def _sync_collection_exists(self, coll_str: str) -> bool:
        conn = self._get_connection()
        row = conn.execute(
            "SELECT 1 FROM collections WHERE path = ?",
            (coll_str,),
        ).fetchone()
        return row is not None

    async def collection_exists(self, collection: CollectionPath | str) -> bool:
        """Check whether a CollectionPath exists in the store."""
        coll = CollectionPath.parse(collection)
        return await self._execute_sync(self._sync_collection_exists, coll.canonical)

    def _sync_create_collection(self, coll_str: str) -> None:
        conn = self._get_connection()
        conn.execute(
            """
            INSERT INTO collections (path, sync_token_counter)
            VALUES (?, 0)
            ON CONFLICT(path) DO NOTHING
            """,
            (coll_str,),
        )

    async def create_collection(self, collection: CollectionPath | str) -> None:
        """Create a new empty calendar collection."""
        coll = CollectionPath.parse(collection)
        await self._execute_sync(self._sync_create_collection, coll.canonical)

    def _sync_initial_sync_changes(
        self,
        conn: sqlite3.Connection,
        coll_str: str,
        curr_token_str: str,
        limit: int | None,
    ) -> SyncChanges:
        base_query = (
            "SELECT path, etag, ics_data, uid, token_id FROM resources "
            "WHERE collection_path = ? ORDER BY token_id ASC, path ASC"
        )
        if limit is not None and limit > 0:
            rows = conn.execute(
                f"{base_query} LIMIT ?", (coll_str, limit + 1)
            ).fetchall()
            if len(rows) > limit:
                selected = rows[:limit]
                page_token = SyncToken.for_collection(
                    coll_str, selected[-1]["token_id"]
                ).uri
                return SyncChanges(
                    sync_token=page_token,
                    changed=[_row_to_resource(r) for r in selected],
                    deleted_hrefs=[],
                    has_more=True,
                )
        else:
            rows = conn.execute(base_query, (coll_str,)).fetchall()

        return SyncChanges(
            sync_token=curr_token_str,
            changed=[_row_to_resource(r) for r in rows],
            deleted_hrefs=[],
            has_more=False,
        )

    def _sync_delta_sync_changes(
        self,
        conn: sqlite3.Connection,
        coll_str: str,
        token_num: int,
        curr_token_str: str,
        limit: int | None,
    ) -> SyncChanges:
        base_query = """
            SELECT 'changed' AS kind, path, etag, ics_data, uid, token_id
            FROM resources
            WHERE collection_path = ? AND token_id > ?
            UNION ALL
            SELECT 'deleted' AS kind, t.path, NULL AS etag, NULL AS ics_data, NULL AS uid, t.token_id
            FROM tombstones t
            WHERE t.collection_path = ? AND t.token_id > ?
              AND NOT EXISTS (
                  SELECT 1 FROM resources r WHERE r.path = t.path
              )
            ORDER BY token_id ASC, path ASC
        """
        params: tuple[Any, ...] = (coll_str, token_num, coll_str, token_num)
        if limit is not None and limit > 0:
            rows = conn.execute(
                f"{base_query} LIMIT ?", (*params, limit + 1)
            ).fetchall()
            if len(rows) > limit:
                selected = rows[:limit]
                has_more = True
                page_token = SyncToken.for_collection(
                    coll_str, selected[-1]["token_id"]
                ).uri
            else:
                selected = rows
                has_more = False
                page_token = curr_token_str
        else:
            selected = conn.execute(base_query, params).fetchall()
            has_more = False
            page_token = curr_token_str

        changed_res: list[CalendarResource] = []
        deleted_hrefs: list[str] = []
        for row in selected:
            if row["kind"] == "changed":
                changed_res.append(_row_to_resource(row))
            else:
                deleted_hrefs.append(row["path"])

        return SyncChanges(
            sync_token=page_token,
            changed=changed_res,
            deleted_hrefs=deleted_hrefs,
            has_more=has_more,
        )

    def _sync_get_changes_since(
        self,
        coll_str: str,
        token_str: str | None,
        limit: int | None,
    ) -> SyncChanges:
        conn = self._get_connection()
        coll_row = conn.execute(
            "SELECT sync_token_counter, custom_sync_token FROM collections WHERE path = ?",
            (coll_str,),
        ).fetchone()
        curr_counter = coll_row["sync_token_counter"] if coll_row else 0
        custom_tok = (
            str(coll_row["custom_sync_token"])
            if coll_row is not None and coll_row["custom_sync_token"]
            else None
        )
        curr_token_str = (
            custom_tok
            if custom_tok is not None
            else SyncToken.for_collection(coll_str, curr_counter).uri
        )

        if token_str is None or not token_str.strip():
            return self._sync_initial_sync_changes(
                conn, coll_str, curr_token_str, limit
            )
        if coll_row is None:
            raise InvalidSyncTokenError(
                f"Invalid sync token {token_str!r} for non-existent collection {coll_str!r}"
            )
        seq = _resolve_sync_sequence(coll_str, token_str, curr_counter, custom_tok)
        return self._sync_delta_sync_changes(conn, coll_str, seq, curr_token_str, limit)

    async def get_changes_since(
        self,
        collection: CollectionPath | str,
        sync_token: str | None = None,
        limit: int | None = None,
    ) -> SyncChanges:
        """Retrieve modified and deleted resources in a CollectionPath since a sync token."""
        coll = CollectionPath.parse(collection)
        return await self._execute_sync(
            self._sync_get_changes_since,
            coll.canonical,
            sync_token,
            limit,
        )

    def _sync_copy_resource(self, src_str: str, dst_str: str, overwrite: bool) -> bool:
        conn = self._get_connection()
        dst_coll_str = ResourcePath(path=dst_str).collection_path.canonical

        s_row = conn.execute(
            "SELECT path, etag, ics_data, uid FROM resources WHERE path = ?",
            (src_str,),
        ).fetchone()
        if s_row is None:
            raise FileNotFoundError(f"Source resource not found: {src_str}")

        if not self._sync_collection_exists(dst_coll_str):
            raise FileNotFoundError(
                f"Destination collection does not exist: {dst_coll_str}"
            )

        d_row = conn.execute(
            "SELECT path FROM resources WHERE path = ?",
            (dst_str,),
        ).fetchone()
        overwritten = d_row is not None
        if overwritten and not overwrite:
            raise FileExistsError(f"Destination resource already exists: {dst_str}")

        new_counter = _advance_counter(conn, dst_coll_str)
        conn.execute(
            """
            INSERT INTO resources (path, collection_path, etag, ics_data, uid, token_id)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(path) DO UPDATE SET
                etag = excluded.etag,
                ics_data = excluded.ics_data,
                uid = excluded.uid,
                token_id = excluded.token_id,
                updated_at = CURRENT_TIMESTAMP
            """,
            (
                dst_str,
                dst_coll_str,
                s_row["etag"],
                s_row["ics_data"],
                s_row["uid"],
                new_counter,
            ),
        )

        # Copy custom properties; clear stale destination properties on overwrite
        if src_str != dst_str:
            conn.execute("DELETE FROM properties WHERE path = ?", (dst_str,))
            conn.execute(
                """
                INSERT INTO properties (path, namespace, name, value)
                SELECT ?, namespace, name, value FROM properties WHERE path = ?
                """,
                (dst_str, src_str),
            )

        # RFC 3744 §7.4: COPY destination gets fresh default ACL
        conn.execute("DELETE FROM acls WHERE path = ?", (dst_str,))

        return overwritten

    async def copy_resource(
        self,
        source: ResourcePath | str,
        destination: ResourcePath | str,
        overwrite: bool = True,
    ) -> bool:
        """Copy a calendar resource from source to destination path."""
        src_path = ResourcePath.parse(source)
        dst_path = ResourcePath.parse(destination)
        return await self._execute_sync(
            self._sync_copy_resource,
            src_path.canonical,
            dst_path.canonical,
            overwrite,
        )

    def _sync_move_resource(self, src_str: str, dst_str: str, overwrite: bool) -> bool:
        conn = self._get_connection()
        dst_coll_str = ResourcePath(path=dst_str).collection_path.canonical

        s_row = conn.execute(
            "SELECT etag, ics_data, uid FROM resources WHERE path = ?",
            (src_str,),
        ).fetchone()
        if s_row is None:
            raise FileNotFoundError(f"Source resource not found: {src_str}")

        if src_str == dst_str:
            if not overwrite:
                raise FileExistsError(f"Destination resource already exists: {dst_str}")
            return True

        if not self._sync_collection_exists(dst_coll_str):
            raise FileNotFoundError(
                f"Destination collection does not exist: {dst_coll_str}"
            )

        overwritten = (
            conn.execute(
                "SELECT 1 FROM resources WHERE path = ?", (dst_str,)
            ).fetchone()
            is not None
        )
        if overwritten and not overwrite:
            raise FileExistsError(f"Destination resource already exists: {dst_str}")

        src_props = conn.execute(
            "SELECT namespace, name, value FROM properties WHERE path = ?",
            (src_str,),
        ).fetchall()
        src_acl_row = conn.execute(
            "SELECT acl_json FROM acls WHERE path = ?",
            (src_str,),
        ).fetchone()

        # Delete source first (and destination if overwriting) so UNIQUE(collection_path, uid)
        # is never violated mid-move during same-collection renames.
        self._sync_delete_resource(src_str)
        conn.execute("DELETE FROM acls WHERE path = ?", (dst_str,))
        if overwritten:
            conn.execute("DELETE FROM resources WHERE path = ?", (dst_str,))
            conn.execute("DELETE FROM properties WHERE path = ?", (dst_str,))

        # Always allocate a distinct monotonic token_id for destination so
        # paginated delta sync (limit=1) never drops the source tombstone.
        dst_token_id = _advance_counter(conn, dst_coll_str)
        conn.execute(
            "INSERT INTO resources (path, collection_path, etag, ics_data, uid, token_id) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                dst_str,
                dst_coll_str,
                s_row["etag"],
                s_row["ics_data"],
                s_row["uid"],
                dst_token_id,
            ),
        )
        _restore_resource_metadata(conn, dst_str, src_props, src_acl_row)
        return overwritten

    async def move_resource(
        self,
        source: ResourcePath | str,
        destination: ResourcePath | str,
        overwrite: bool = True,
    ) -> bool:
        """Move a calendar resource from source to destination path."""
        src_path = ResourcePath.parse(source)
        dst_path = ResourcePath.parse(destination)
        return await self._execute_sync(
            self._sync_move_resource,
            src_path.canonical,
            dst_path.canonical,
            overwrite,
        )

    def _sync_get_properties(self, path_str: str) -> dict[PropertyTag, str]:
        conn = self._get_connection()
        rows = conn.execute(
            "SELECT namespace, name, value FROM properties WHERE path = ?",
            (path_str,),
        ).fetchall()
        return {PropertyTag(r["namespace"], r["name"]): r["value"] for r in rows}

    async def get_properties(
        self, path: CollectionPath | ResourcePath | str
    ) -> dict[PropertyTag, str]:
        """Retrieve custom dead properties for a collection or resource path."""
        return await self._execute_sync(
            self._sync_get_properties, _normalize_path(path)
        )

    def _sync_set_properties(
        self,
        path_str: str,
        set_props: dict[PropertyTag, str],
        remove_props: list[PropertyTag] | None,
    ) -> None:
        conn = self._get_connection()
        if set_props:
            conn.executemany(
                """
                INSERT INTO properties (path, namespace, name, value)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(path, namespace, name) DO UPDATE SET value = excluded.value
                """,
                [
                    (path_str, tag.namespace, tag.name, val)
                    for tag, val in set_props.items()
                ],
            )
        if remove_props:
            conn.executemany(
                "DELETE FROM properties WHERE path = ? AND namespace = ? AND name = ?",
                [(path_str, tag.namespace, tag.name) for tag in remove_props],
            )

    async def set_properties(
        self,
        path: CollectionPath | ResourcePath | str,
        set_props: dict[PropertyTag, str],
        remove_props: list[PropertyTag] | None = None,
    ) -> None:
        """Set or remove custom dead properties on a collection or resource path."""
        await self._execute_sync(
            self._sync_set_properties,
            _normalize_path(path),
            set_props,
            remove_props,
        )

    def _sync_get_acl(self, path_key: str) -> str | None:
        conn = self._get_connection()
        row = conn.execute(
            "SELECT acl_json FROM acls WHERE path = ?",
            (path_key,),
        ).fetchone()
        return str(row["acl_json"]) if row is not None else None

    async def get_acl(self, path: CollectionPath | ResourcePath | str) -> str | None:
        """Retrieve serialized ACL JSON for `path`, or None if using default ACL."""
        return await self._execute_sync(self._sync_get_acl, _normalize_path(path))

    def _sync_set_acl(self, path_key: str, acl_json: str) -> None:
        conn = self._get_connection()
        conn.execute(
            "INSERT INTO acls (path, acl_json) VALUES (?, ?) "
            "ON CONFLICT(path) DO UPDATE SET acl_json = excluded.acl_json",
            (path_key, acl_json),
        )

    async def set_acl(
        self, path: CollectionPath | ResourcePath | str, acl_json: str
    ) -> None:
        """Persist serialized ACL JSON for `path`."""
        await self._execute_sync(self._sync_set_acl, _normalize_path(path), acl_json)

    def _sync_get_collection_properties_and_acls(
        self, coll_str: str
    ) -> CollectionResourceMetadata:
        conn = self._get_connection()
        prop_rows = conn.execute(
            """
            SELECT p.path, p.namespace, p.name, p.value
            FROM properties p
            JOIN resources r ON r.path = p.path
            WHERE r.collection_path = ?
            """,
            (coll_str,),
        ).fetchall()
        props_by_path: dict[str, dict[PropertyTag, str]] = {}
        for row in prop_rows:
            props_by_path.setdefault(row["path"], {})[
                PropertyTag(row["namespace"], row["name"])
            ] = row["value"]

        acl_rows = conn.execute(
            """
            SELECT a.path, a.acl_json
            FROM acls a
            JOIN resources r ON r.path = a.path
            WHERE r.collection_path = ?
            """,
            (coll_str,),
        ).fetchall()
        acls_by_path = {row["path"]: str(row["acl_json"]) for row in acl_rows}
        return CollectionResourceMetadata(properties=props_by_path, acls=acls_by_path)

    async def get_collection_properties_and_acls(
        self, collection: CollectionPath | str
    ) -> CollectionResourceMetadata:
        """Fetch dead properties and ACL JSON for all live resources in `collection`."""
        coll = CollectionPath.parse(collection)
        return await self._execute_sync(
            self._sync_get_collection_properties_and_acls, coll.canonical
        )
