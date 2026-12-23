"""SQLite-backed persistent implementation of the LocalStore protocol.

RFC References:
    - RFC 4791: CalDAV Core Specification (Resource & Collection Persistence).
    - RFC 4918: WebDAV Core Specification (ETag & Property Storage).
    - RFC 6578: WebDAV Collection Synchronization (Tombstone Tracking).
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import importlib.resources
import sqlite3
import weakref
from collections.abc import Callable, Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Concatenate

from icaldav.store.types import (
    CalendarResource,
    CollectionPath,
    InvalidSyncTokenError,
    PropertyTag,
    ResourcePath,
    SyncChanges,
    SyncLimitError,
    SyncToken,
    _canonicalize_path,
)

DEFAULT_TOMBSTONE_MAX_AGE = timedelta(days=90)
DEFAULT_TOMBSTONE_MAX_PER_COLLECTION = 10_000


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
            sync_token_counter = sync_token_counter + 1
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


def _validate_tombstone_retention(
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


def _resolve_sync_sequence(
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


def _close_connection(conn: sqlite3.Connection) -> None:
    """Best-effort close for GC finalization (suppresses shutdown SQLite errors)."""
    with contextlib.suppress(sqlite3.Error):
        conn.close()


@contextlib.contextmanager
def _transaction(conn: sqlite3.Connection, *, immediate: bool) -> Generator[None]:
    """Run statements inside an explicit SQLite transaction (autocommit=True)."""
    conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
    try:
        yield
        if conn.in_transaction:
            conn.execute("COMMIT")
    except BaseException:
        # A failed COMMIT (e.g. deferred FK error) leaves the transaction open until rolled back.
        if conn.in_transaction:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK")
        raise


class _SQLiteBase:
    """Shared SQLite connection, schema initialization, lock, and transaction plumbing."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        """Initialize SQLite store with database file path."""
        self._db_path = str(db_path)
        # Serialize all connection access (including close) on one worker thread so
        # task cancellation cannot interleave queries and queued callers never block
        # the shared default executor.
        self._executor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="icaldav-sqlite"
        )
        # wait=False avoids self-join if GC runs on the worker thread after cancellation.
        self._executor_finalizer = weakref.finalize(
            self, self._executor.shutdown, wait=False
        )
        self._conn: sqlite3.Connection | None = None
        self._finalizer: weakref.finalize | None = None

    def _schema_sql(self) -> str:
        """Return the SQL DDL script used to initialize a new connection."""
        return _load_schema()

    def _on_connect(self, conn: sqlite3.Connection) -> None:
        """Hook for subclasses to run post-schema setup on a newly opened connection."""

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
                conn.execute("PRAGMA journal_mode = WAL;")
                conn.executescript(self._schema_sql())
                self._on_connect(conn)
            except BaseException:
                conn.close()
                raise
            self._conn = conn
            self._finalizer = weakref.finalize(self, _close_connection, conn)
        return self._conn

    def _close_sync(self) -> None:
        if self._finalizer is not None:
            self._finalizer.detach()
            self._finalizer = None
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    async def close(self) -> None:
        """Close the underlying SQLite connection."""
        await asyncio.get_running_loop().run_in_executor(
            self._executor, self._close_sync
        )

    def _run_sync[R](
        self,
        immediate: bool,
        fn: Callable[[sqlite3.Connection], R],
    ) -> R:
        conn = self._get_connection()
        with _transaction(conn, immediate=immediate):
            return fn(conn)

    async def _execute_read[**P, R](
        self,
        fn: Callable[Concatenate[sqlite3.Connection, P], R],
        *args: P.args,
        **kwargs: P.kwargs,
    ) -> R:
        """Run a read-only database callback inside a deferred BEGIN snapshot."""

        def _invoke() -> R:
            return self._run_sync(False, lambda conn: fn(conn, *args, **kwargs))

        return await asyncio.get_running_loop().run_in_executor(self._executor, _invoke)

    async def _execute_write[**P, R](
        self,
        fn: Callable[Concatenate[sqlite3.Connection, P], R],
        *args: P.args,
        **kwargs: P.kwargs,
    ) -> R:
        """Run a mutating database callback inside a BEGIN IMMEDIATE transaction."""

        def _invoke() -> R:
            return self._run_sync(True, lambda conn: fn(conn, *args, **kwargs))

        return await asyncio.get_running_loop().run_in_executor(self._executor, _invoke)


class SQLiteStore(_SQLiteBase):
    """Persistent server-side calendar storage backed by an SQLite database.

    Features:
        - Full persistence across server restarts.
        - Monotonic per-collection sync tokens.
        - Deletion tombstone tracking and configurable pruning (RFC 6578).
    """

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        tombstone_max_age: timedelta | None = DEFAULT_TOMBSTONE_MAX_AGE,
        tombstone_max_per_collection: int | None = DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    ) -> None:
        """Initialize SQLiteStore with optional tombstone retention limits.

        Args:
            db_path: Path to the SQLite database file, or ``":memory:"``.
            tombstone_max_age: Maximum age of retained deletion tombstones, or
                None to disable age-based pruning.
            tombstone_max_per_collection: Maximum number of deletion tombstones
                retained per collection, or None to disable count-based pruning.
        """
        _validate_tombstone_retention(tombstone_max_age, tombstone_max_per_collection)
        super().__init__(db_path)
        self._tombstone_max_age = tombstone_max_age
        self._tombstone_max_per_collection = tombstone_max_per_collection

    def _on_connect(self, conn: sqlite3.Connection) -> None:
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(collections)")}
        if "min_sync_token" in cols:
            return
        with _transaction(conn, immediate=True):
            cols = {
                row["name"] for row in conn.execute("PRAGMA table_info(collections)")
            }
            if "min_sync_token" not in cols:
                conn.execute(
                    "ALTER TABLE collections "
                    "ADD COLUMN min_sync_token INTEGER NOT NULL DEFAULT 0"
                )

    def _prune_collection_tombstones(
        self, conn: sqlite3.Connection, coll_str: str
    ) -> int:
        cutoffs: list[int] = []
        if self._tombstone_max_age is not None:
            cutoff_ts = (datetime.now(UTC) - self._tombstone_max_age).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            row = conn.execute(
                "SELECT MAX(token_id) FROM tombstones "
                "WHERE collection_path = ? AND deleted_at < ?",
                (coll_str, cutoff_ts),
            ).fetchone()
            if row is not None and row[0] is not None:
                cutoffs.append(int(row[0]))
        if self._tombstone_max_per_collection is not None:
            row = conn.execute(
                "SELECT token_id FROM tombstones "
                "WHERE collection_path = ? "
                "ORDER BY token_id DESC LIMIT 1 OFFSET ?",
                (coll_str, self._tombstone_max_per_collection),
            ).fetchone()
            if row is not None:
                cutoffs.append(int(row["token_id"]))
        if not cutoffs:
            return 0
        # Remove every tombstone <= prune_up_to and advance min_sync_token atomically
        # so clients with older tokens get InvalidSyncTokenError instead of missing deletions.
        prune_up_to = max(cutoffs)
        cursor = conn.execute(
            "DELETE FROM tombstones WHERE collection_path = ? AND token_id <= ?",
            (coll_str, prune_up_to),
        )
        conn.execute(
            "UPDATE collections SET min_sync_token = MAX(min_sync_token, ?) "
            "WHERE path = ?",
            (prune_up_to, coll_str),
        )
        return int(cursor.rowcount)

    def _sync_prune_tombstones(
        self, conn: sqlite3.Connection, coll_str: str | None
    ) -> int:
        paths = (
            [coll_str]
            if coll_str is not None
            else [row["path"] for row in conn.execute("SELECT path FROM collections")]
        )
        return sum(self._prune_collection_tombstones(conn, path) for path in paths)

    async def prune_tombstones(
        self, collection: CollectionPath | str | None = None
    ) -> int:
        """Prune expired or excess deletion tombstones using configured limits.

        Advances each affected collection's minimum valid sync token so clients
        presenting a token older than pruned history receive InvalidSyncTokenError
        (RFC 6578 §3.2) instead of silently missing deletions.

        Args:
            collection: Target collection to prune, or None to prune all collections.

        Returns:
            Total number of tombstone rows deleted.
        """
        coll_str = (
            CollectionPath.parse(collection).canonical
            if collection is not None
            else None
        )
        if (
            self._tombstone_max_age is None
            and self._tombstone_max_per_collection is None
        ):
            return 0
        return await self._execute_write(self._sync_prune_tombstones, coll_str)

    def _sync_get_sync_token(
        self, conn: sqlite3.Connection, coll_str: str
    ) -> str | None:
        row = conn.execute(
            "SELECT sync_token_counter FROM collections WHERE path = ?",
            (coll_str,),
        ).fetchone()
        if row is not None:
            return SyncToken.for_collection(coll_str, row["sync_token_counter"]).uri
        return None

    async def get_sync_token(self, collection: CollectionPath | str) -> str | None:
        """Retrieve the latest server-issued DAV:sync-token for a given CollectionPath."""
        coll = CollectionPath.parse(collection)
        return await self._execute_read(self._sync_get_sync_token, coll.canonical)

    def _sync_get_etags(
        self, conn: sqlite3.Connection, coll_str: str
    ) -> dict[str, str]:
        rows = conn.execute(
            "SELECT path, etag FROM resources WHERE collection_path = ?",
            (coll_str,),
        ).fetchall()
        return {row["path"]: row["etag"] for row in rows}

    async def get_etags(self, collection: CollectionPath | str) -> dict[str, str]:
        """Retrieve a mapping of resource href to etag for all items in a CollectionPath."""
        coll = CollectionPath.parse(collection)
        return await self._execute_read(self._sync_get_etags, coll.canonical)

    def _sync_get_resource(
        self, conn: sqlite3.Connection, res_str: str
    ) -> CalendarResource | None:
        row = conn.execute(
            "SELECT path, etag, ics_data, uid FROM resources WHERE path = ?",
            (res_str,),
        ).fetchone()
        return _row_to_resource(row) if row is not None else None

    async def get_resource(self, path: ResourcePath | str) -> CalendarResource | None:
        """Retrieve a single calendar resource by its ResourcePath."""
        res_path = ResourcePath.parse(path)
        return await self._execute_read(self._sync_get_resource, res_path.canonical)

    def _sync_save_resource(
        self, conn: sqlite3.Connection, resource: CalendarResource
    ) -> None:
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
        conn.execute(
            "DELETE FROM tombstones WHERE collection_path = ? AND path = ?",
            (coll_str, res_str),
        )

    async def save_resource(self, resource: CalendarResource) -> None:
        """Save or overwrite a calendar object resource in SQLite storage."""
        await self._execute_write(self._sync_save_resource, resource)

    def _sync_delete_resource(self, conn: sqlite3.Connection, res_str: str) -> bool:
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
        self._prune_collection_tombstones(conn, coll_str)
        return True

    async def delete_resource(self, path: ResourcePath | str) -> bool:
        """Delete a calendar object resource and record a tombstone."""
        res_path = ResourcePath.parse(path)
        return await self._execute_write(self._sync_delete_resource, res_path.canonical)

    def _sync_get_resources(
        self, conn: sqlite3.Connection, coll_str: str
    ) -> list[CalendarResource]:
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
        return await self._execute_read(self._sync_get_resources, coll.canonical)

    def _sync_find_resource_by_uid(
        self,
        conn: sqlite3.Connection,
        coll_str: str,
        uid: str,
        exclude_str: str | None,
    ) -> ResourcePath | None:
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
        return await self._execute_read(
            self._sync_find_resource_by_uid, coll.canonical, uid, exclude_str
        )

    def _sync_collection_exists(self, conn: sqlite3.Connection, coll_str: str) -> bool:
        row = conn.execute(
            "SELECT 1 FROM collections WHERE path = ?",
            (coll_str,),
        ).fetchone()
        return row is not None

    async def collection_exists(self, collection: CollectionPath | str) -> bool:
        """Check whether a CollectionPath exists in the store."""
        coll = CollectionPath.parse(collection)
        return await self._execute_read(self._sync_collection_exists, coll.canonical)

    def _sync_create_collection(self, conn: sqlite3.Connection, coll_str: str) -> None:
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
        await self._execute_write(self._sync_create_collection, coll.canonical)

    def _sync_list_collections(self, conn: sqlite3.Connection) -> list[CollectionPath]:
        rows = conn.execute("SELECT path FROM collections ORDER BY path ASC").fetchall()
        return [CollectionPath(path=row["path"]) for row in rows]

    async def list_collections(self) -> list[CollectionPath]:
        """List all calendar collections ordered by canonical path."""
        return await self._execute_read(self._sync_list_collections)

    def _sync_delete_collection(self, conn: sqlite3.Connection, coll_str: str) -> bool:
        existing = conn.execute(
            "SELECT 1 FROM collections WHERE path = ?",
            (coll_str,),
        ).fetchone()
        if existing is None:
            return False
        # Clear properties and ACLs before deleting the collection because neither
        # table has a foreign key and ON DELETE CASCADE removes resource rows.
        conn.execute(
            "DELETE FROM properties "
            "WHERE path = ? OR path IN (SELECT path FROM resources WHERE collection_path = ?)",
            (coll_str, coll_str),
        )
        conn.execute(
            "DELETE FROM acls "
            "WHERE path = ? OR path IN (SELECT path FROM resources WHERE collection_path = ?)",
            (coll_str, coll_str),
        )
        cursor = conn.execute("DELETE FROM collections WHERE path = ?", (coll_str,))
        return cursor.rowcount > 0

    async def delete_collection(self, collection: CollectionPath | str) -> bool:
        """Delete a collection and all of its resources, tombstones, properties, and ACLs."""
        coll = CollectionPath.parse(collection)
        if coll.canonical == "/":
            raise ValueError("Cannot delete root collection '/'")
        return await self._execute_write(self._sync_delete_collection, coll.canonical)

    def _sync_initial_sync_changes(
        self,
        conn: sqlite3.Connection,
        coll_str: str,
        curr_token_str: str,
        limit: int | None,
        min_sync_token: int,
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
                next_tid = rows[limit]["token_id"]
                if next_tid <= min_sync_token:
                    # RFC 6578 §3.7: cannot emit a valid page token below min_sync_token
                    # without skipping rows <= min_sync_token.
                    raise SyncLimitError(
                        f"Cannot truncate initial sync for {coll_str!r} to {limit} "
                        "results below pruned sync history"
                    )
                page_token = SyncToken.for_collection(
                    coll_str, max(selected[-1]["token_id"], min_sync_token)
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
        conn: sqlite3.Connection,
        coll_str: str,
        token_str: str | None,
        limit: int | None,
    ) -> SyncChanges:
        coll_row = conn.execute(
            "SELECT sync_token_counter, min_sync_token FROM collections WHERE path = ?",
            (coll_str,),
        ).fetchone()
        curr_counter = coll_row["sync_token_counter"] if coll_row else 0
        min_sync_token = int(coll_row["min_sync_token"]) if coll_row else 0
        curr_token_str = SyncToken.for_collection(coll_str, curr_counter).uri

        if token_str is None or not token_str.strip():
            return self._sync_initial_sync_changes(
                conn, coll_str, curr_token_str, limit, min_sync_token
            )
        if coll_row is None:
            raise InvalidSyncTokenError(
                f"Invalid sync token {token_str!r} for non-existent collection {coll_str!r}"
            )
        seq = _resolve_sync_sequence(coll_str, token_str, curr_counter, min_sync_token)
        return self._sync_delta_sync_changes(conn, coll_str, seq, curr_token_str, limit)

    async def get_changes_since(
        self,
        collection: CollectionPath | str,
        sync_token: str | None = None,
        limit: int | None = None,
    ) -> SyncChanges:
        """Retrieve modified and deleted resources in a CollectionPath since a sync token."""
        coll = CollectionPath.parse(collection)
        return await self._execute_read(
            self._sync_get_changes_since,
            coll.canonical,
            sync_token,
            limit,
        )

    def _sync_copy_resource(
        self, conn: sqlite3.Connection, src_str: str, dst_str: str, overwrite: bool
    ) -> bool:
        dst_coll_str = ResourcePath(path=dst_str).collection_path.canonical

        s_row = conn.execute(
            "SELECT path, etag, ics_data, uid FROM resources WHERE path = ?",
            (src_str,),
        ).fetchone()
        if s_row is None:
            raise FileNotFoundError(f"Source resource not found: {src_str}")

        if not self._sync_collection_exists(conn, dst_coll_str):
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
        conn.execute(
            "DELETE FROM tombstones WHERE collection_path = ? AND path = ?",
            (dst_coll_str, dst_str),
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
        return await self._execute_write(
            self._sync_copy_resource,
            src_path.canonical,
            dst_path.canonical,
            overwrite,
        )

    def _sync_move_resource(
        self, conn: sqlite3.Connection, src_str: str, dst_str: str, overwrite: bool
    ) -> bool:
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

        if not self._sync_collection_exists(conn, dst_coll_str):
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

        # Clear any shadowed destination tombstone before deleting source so
        # same-collection moves at max_per_collection avoid advancing min_sync_token.
        conn.execute(
            "DELETE FROM tombstones WHERE collection_path = ? AND path = ?",
            (dst_coll_str, dst_str),
        )
        # Delete source first (and destination if overwriting) so UNIQUE(collection_path, uid)
        # is never violated mid-move during same-collection renames.
        self._sync_delete_resource(conn, src_str)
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
        return await self._execute_write(
            self._sync_move_resource,
            src_path.canonical,
            dst_path.canonical,
            overwrite,
        )

    def _sync_get_properties(
        self, conn: sqlite3.Connection, path_str: str
    ) -> dict[PropertyTag, str]:
        rows = conn.execute(
            "SELECT namespace, name, value FROM properties WHERE path = ?",
            (path_str,),
        ).fetchall()
        return {PropertyTag(r["namespace"], r["name"]): r["value"] for r in rows}

    async def get_properties(
        self, path: CollectionPath | ResourcePath | str
    ) -> dict[PropertyTag, str]:
        """Retrieve custom dead properties for a collection or resource path."""
        return await self._execute_read(
            self._sync_get_properties, _normalize_path(path)
        )

    def _sync_set_properties(
        self,
        conn: sqlite3.Connection,
        path_str: str,
        set_props: dict[PropertyTag, str],
        remove_props: list[PropertyTag] | None,
    ) -> None:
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
        await self._execute_write(
            self._sync_set_properties,
            _normalize_path(path),
            set_props,
            remove_props,
        )

    def _sync_get_acl(self, conn: sqlite3.Connection, path_key: str) -> str | None:
        row = conn.execute(
            "SELECT acl_json FROM acls WHERE path = ?",
            (path_key,),
        ).fetchone()
        return str(row["acl_json"]) if row is not None else None

    async def get_acl(self, path: CollectionPath | ResourcePath | str) -> str | None:
        """Retrieve serialized ACL JSON for `path`, or None if using default ACL."""
        return await self._execute_read(self._sync_get_acl, _normalize_path(path))

    def _sync_set_acl(
        self, conn: sqlite3.Connection, path_key: str, acl_json: str
    ) -> None:
        conn.execute(
            "INSERT INTO acls (path, acl_json) VALUES (?, ?) "
            "ON CONFLICT(path) DO UPDATE SET acl_json = excluded.acl_json",
            (path_key, acl_json),
        )

    async def set_acl(
        self, path: CollectionPath | ResourcePath | str, acl_json: str
    ) -> None:
        """Persist serialized ACL JSON for `path`."""
        await self._execute_write(self._sync_set_acl, _normalize_path(path), acl_json)
