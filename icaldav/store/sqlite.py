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
import time
import weakref
from collections import deque
from collections.abc import AsyncGenerator, Awaitable, Callable, Coroutine, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import aiosqlite
import aiosqlite.core

from icaldav.store.types import (
    CalendarResource,
    CollectionKind,
    CollectionPath,
    InvalidSyncTokenError,
    LockConflictError,
    LockRecord,
    NewLock,
    PropertyTag,
    ResourcePath,
    SyncChanges,
    SyncLimitError,
    SyncToken,
    _canonicalize_path,
)

DEFAULT_TOMBSTONE_MAX_AGE = timedelta(days=90)
DEFAULT_TOMBSTONE_MAX_PER_COLLECTION = 10_000
_MAX_IDLE_CONNECTIONS = 8
_SCHEMA_VERSION = 2

type _MigrationFn = Callable[[aiosqlite.Connection], Awaitable[None]]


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
    return _canonicalize_path(path) or "/"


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


async def _advance_counter(conn: aiosqlite.Connection, coll_str: str) -> int:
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


_UPSERT_RESOURCE_SQL = """
INSERT INTO resources (path, collection_path, etag, ics_data, uid, token_id)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(path) DO UPDATE SET
    etag = excluded.etag,
    ics_data = excluded.ics_data,
    uid = excluded.uid,
    token_id = excluded.token_id,
    updated_at = CASE
        WHEN etag = excluded.etag
         AND ics_data = excluded.ics_data
         AND updated_at IS NOT NULL
        THEN updated_at
        ELSE CURRENT_TIMESTAMP
    END
"""

_UPSERT_PROPERTY_SQL = """
INSERT INTO properties (path, namespace, name, value)
VALUES (?, ?, ?, ?)
ON CONFLICT(path, namespace, name) DO UPDATE SET value = excluded.value
"""


async def _upsert_resource(
    conn: aiosqlite.Connection,
    res_str: str,
    coll_str: str,
    etag: str,
    ics_data: str,
    uid: str | None,
) -> None:
    """Advance collection counter, upsert resource row, and clear its tombstone."""
    new_counter = await _advance_counter(conn, coll_str)
    await conn.execute(
        _UPSERT_RESOURCE_SQL,
        (res_str, coll_str, etag, ics_data, uid, new_counter),
    )
    await conn.execute(
        "DELETE FROM tombstones WHERE collection_path = ? AND path = ?",
        (coll_str, res_str),
    )


async def _restore_resource_metadata(
    conn: aiosqlite.Connection,
    dst_str: str,
    src_props: list[sqlite3.Row],
    src_acl_row: sqlite3.Row | None,
) -> None:
    """Copy captured dead properties and ACL row onto a moved destination resource."""
    if src_props:
        await conn.executemany(
            _UPSERT_PROPERTY_SQL,
            [(dst_str, p["namespace"], p["name"], p["value"]) for p in src_props],
        )
    if src_acl_row is not None:
        await conn.execute(
            "INSERT INTO acls (path, acl_json) VALUES (?, ?) "
            "ON CONFLICT(path) DO UPDATE SET acl_json = excluded.acl_json",
            (dst_str, src_acl_row["acl_json"]),
        )


def _parse_sqlite_timestamp(raw: str | None) -> datetime | None:
    """Parse a SQLite timestamp string as a UTC-aware datetime."""
    if not raw or not raw.strip():
        return None
    parsed = datetime.fromisoformat(raw.strip())
    return (
        parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    )


def _row_to_resource(row: sqlite3.Row) -> CalendarResource:
    """Hydrate a CalendarResource directly from a trusted SQLite row."""
    return CalendarResource(
        path=ResourcePath(path=row["path"]),
        etag=row["etag"],
        ics_data=row["ics_data"],
        uid=row["uid"],
    )


def _row_to_stored_resource(row: sqlite3.Row) -> CalendarResource:
    """Hydrate a CalendarResource including `updated_at` from a `resources` table row."""
    return CalendarResource(
        path=ResourcePath(path=row["path"]),
        etag=row["etag"],
        ics_data=row["ics_data"],
        uid=row["uid"],
        last_modified=_parse_sqlite_timestamp(row["updated_at"]),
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


async def _get_collection_kind(
    conn: aiosqlite.Connection, coll_str: str
) -> CollectionKind | None:
    """Read the stored CollectionKind for `coll_str`, or None if absent."""
    async with conn.execute(
        "SELECT kind FROM collections WHERE path = ?",
        (coll_str,),
    ) as cursor:
        row = await cursor.fetchone()
    if row is None:
        return None
    return CollectionKind(row["kind"])


async def _delete_collection_in_tx(conn: aiosqlite.Connection, coll_str: str) -> bool:
    """Delete a collection, its properties, ACLs, locks, resources, and tombstones."""
    # Clear properties and ACLs before deleting the collection because neither
    # table has a foreign key and ON DELETE CASCADE removes resource rows.
    await conn.execute(
        "DELETE FROM properties "
        "WHERE path = ? OR path IN (SELECT path FROM resources WHERE collection_path = ?)",
        (coll_str, coll_str),
    )
    await conn.execute(
        "DELETE FROM acls "
        "WHERE path = ? OR path IN (SELECT path FROM resources WHERE collection_path = ?)",
        (coll_str, coll_str),
    )
    await conn.execute(
        "DELETE FROM locks "
        "WHERE lock_root = ? OR substr(lock_root, 1, length(?) + 1) = ? || '/'",
        (coll_str, coll_str, coll_str),
    )
    async with conn.execute(
        "DELETE FROM collections WHERE path = ?", (coll_str,)
    ) as cursor:
        return cursor.rowcount > 0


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
        "SELECT path, etag, ics_data, uid FROM resources "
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


async def _record_removed_tombstones(
    conn: aiosqlite.Connection,
    dst_str: str,
    removed_paths: list[str],
) -> None:
    """Record tombstones for removed calendar members before replacing the collection."""
    for old_path in removed_paths:
        new_counter = await _advance_counter(conn, dst_str)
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


def _validate_top_level_collection_pair(
    source: CollectionPath | str,
    destination: CollectionPath | str,
    *,
    depth: str,
    is_move: bool,
) -> tuple[str, str]:
    """Validate and return canonical top-level `(src_str, dst_str)` collection paths."""
    src_str = CollectionPath.parse(source).canonical
    dst_str = CollectionPath.parse(destination).canonical
    if src_str == "/" or dst_str == "/":
        raise ValueError("Cannot copy or move root collection '/'")
    if "/" in src_str[1:] or "/" in dst_str[1:]:
        raise ValueError(
            f"Only top-level collections are supported: {src_str!r} -> {dst_str!r}"
        )
    if not is_move and depth not in ("0", "infinity"):
        raise ValueError(f"Invalid collection COPY depth: {depth!r}")
    return src_str, dst_str


async def _ensure_calendar_destination(
    conn: aiosqlite.Connection, dst_coll_str: str
) -> None:
    """Verify `dst_coll_str` exists and is a calendar collection."""
    dst_kind = await _get_collection_kind(conn, dst_coll_str)
    if dst_kind is None:
        raise FileNotFoundError(
            f"Destination collection does not exist: {dst_coll_str}"
        )
    if dst_kind == CollectionKind.COLLECTION:
        raise PermissionError(
            f"Destination is not a calendar collection: {dst_coll_str}"
        )


async def _collection_columns(conn: aiosqlite.Connection) -> set[str]:
    async with conn.execute("PRAGMA table_info(collections)") as cursor:
        return {row["name"] for row in await cursor.fetchall()}


async def _get_user_version(conn: aiosqlite.Connection) -> int:
    """Read SQLite's `PRAGMA user_version` integer."""
    async with conn.execute("PRAGMA user_version") as cursor:
        row = await cursor.fetchone()
    assert row is not None
    return int(row[0])


async def _set_user_version(conn: aiosqlite.Connection, version: int) -> None:
    """Set SQLite's `PRAGMA user_version` integer inside the active transaction."""
    await conn.execute(f"PRAGMA user_version = {version}")


def _is_schema_current(current: int, target_version: int) -> bool:
    """Return True when `current == target_version`; raise if negative or newer."""
    if current == target_version:
        return True
    if current < 0:
        raise RuntimeError(
            f"Invalid SQLite schema version {current} (expected 0..{target_version})"
        )
    if current > target_version:
        raise RuntimeError(
            f"Unsupported SQLite schema version {current} "
            f"(maximum supported is {target_version})"
        )
    return False


async def _migrate_to_v1(conn: aiosqlite.Connection) -> None:
    """Upgrade an empty or pre-versioned (v0) database to the frozen v1 schema."""
    cols = await _collection_columns(conn)
    if cols:
        if "min_sync_token" not in cols:
            await conn.execute(
                "ALTER TABLE collections "
                "ADD COLUMN min_sync_token INTEGER NOT NULL DEFAULT 0"
            )
        if "kind" not in cols:
            await conn.execute(
                "ALTER TABLE collections "
                "ADD COLUMN kind TEXT NOT NULL DEFAULT 'calendar' "
                "CHECK (kind IN ('calendar', 'collection'))"
            )
    await conn.executescript(_load_schema())


async def _migrate_to_v2(conn: aiosqlite.Connection) -> None:
    """Add normalized tables for RFC 3744 §4.1 alternate URIs and §4.3/§4.4 group membership."""
    # Individual statements keep DDL atomic inside _transaction_scope (unlike executescript).
    await conn.execute(
        """
        CREATE TABLE IF NOT EXISTS principal_alternate_uris (
            user_id TEXT NOT NULL,
            uri TEXT NOT NULL,
            position INTEGER NOT NULL,
            PRIMARY KEY (user_id, uri),
            FOREIGN KEY(user_id) REFERENCES principals(user_id) ON DELETE CASCADE
        )
        """
    )
    await conn.execute(
        """
        CREATE TABLE IF NOT EXISTS principal_group_members (
            group_user_id TEXT NOT NULL,
            member_principal_path TEXT NOT NULL,
            PRIMARY KEY (group_user_id, member_principal_path),
            FOREIGN KEY(group_user_id) REFERENCES principals(user_id) ON DELETE CASCADE
        )
        """
    )
    await conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_principal_group_members_member
            ON principal_group_members(member_principal_path)
        """
    )


_MIGRATIONS: dict[int, _MigrationFn] = {
    1: _migrate_to_v1,
    2: _migrate_to_v2,
}


async def _migrate_schema(
    conn: aiosqlite.Connection,
    target_version: int,
    migrations: Mapping[int, _MigrationFn],
) -> None:
    """Upgrade a SQLite database to `target_version` in one atomic transaction.

    Note: `_open_connection` enables `PRAGMA foreign_keys = ON`, which cannot be
    toggled inside a transaction; future migrations rebuilding referenced parent
    tables must disable foreign keys before starting the transaction.
    """
    if _is_schema_current(await _get_user_version(conn), target_version):
        return
    async with _transaction_scope(conn, immediate=True):
        current = await _get_user_version(conn)
        if _is_schema_current(current, target_version):
            return
        for version in range(current + 1, target_version + 1):
            migrate = migrations.get(version)
            if migrate is None:
                raise RuntimeError(
                    f"Missing SQLite schema migration for version {version}"
                )
            await migrate(conn)
        await _set_user_version(conn, target_version)


async def _migrate_server_schema(conn: aiosqlite.Connection) -> None:
    """Apply pending migrations for the shared LocalStore/PrincipalStore schema."""
    await _migrate_schema(conn, _SCHEMA_VERSION, _MIGRATIONS)


async def _uninterruptible(coro: Coroutine[Any, Any, None]) -> None:
    """Run async cleanup to completion even under repeated cancellation."""
    task = asyncio.ensure_future(coro)
    cancelled = False
    while True:
        try:
            await asyncio.shield(task)
            break
        except asyncio.CancelledError:
            cancelled = True
    if cancelled:
        raise asyncio.CancelledError


async def _rollback_quietly(conn: aiosqlite.Connection) -> None:
    """Best-effort SQL ROLLBACK serialized through the aiosqlite worker queue."""
    # Execute unconditionally rather than reading conn.in_transaction on the event loop,
    # so ROLLBACK always runs FIFO after any in-flight BEGIN or statement.
    with contextlib.suppress(sqlite3.Error, ValueError):
        await conn.execute("ROLLBACK")


async def _rollback_savepoint_quietly(conn: aiosqlite.Connection, name: str) -> None:
    """Best-effort ROLLBACK TO + RELEASE SAVEPOINT without masking the active error."""
    with contextlib.suppress(sqlite3.Error, ValueError):
        await conn.execute(f"ROLLBACK TO SAVEPOINT {name}")
    with contextlib.suppress(sqlite3.Error, ValueError):
        await conn.execute(f"RELEASE SAVEPOINT {name}")


async def _close_all_quietly(conns: list[aiosqlite.Connection]) -> None:
    """Best-effort close of every connection in `conns`."""
    for conn in conns:
        await _close_quietly(conn)


async def _close_quietly(conn: aiosqlite.Connection) -> None:
    """Best-effort connection close without masking the active exception."""
    with contextlib.suppress(sqlite3.Error, ValueError):
        await conn.close()


def _is_in_transaction(conn: aiosqlite.Connection) -> bool:
    """Return True if conn is in a transaction or already closed/unusable."""
    try:
        return conn.in_transaction
    except ValueError:
        return True


def _stop_connection_for_gc(conn: aiosqlite.Connection) -> None:
    """Stop an unclosed aiosqlite worker during GC without touching a closing loop."""
    sentinel = getattr(aiosqlite.core, "_STOP_RUNNING_SENTINEL", None)
    tx_queue = getattr(conn, "_tx", None)
    if sentinel is None or tx_queue is None or not hasattr(conn, "_connection"):
        with contextlib.suppress(Exception):
            conn.stop()
        return

    def _close_and_stop() -> object:
        raw = conn._connection
        try:
            if raw is not None:
                raw.close()
        except sqlite3.Error:
            pass
        finally:
            conn._connection = None
        return sentinel

    conn._running = False
    tx_queue.put_nowait((None, _close_and_stop))


def _stop_pooled_connections(idle_conns: deque[aiosqlite.Connection]) -> None:
    """Stop all idle pooled aiosqlite connections when a store is garbage-collected."""
    while idle_conns:
        _stop_connection_for_gc(idle_conns.popleft())


@contextlib.asynccontextmanager
async def _transaction_scope(
    conn: aiosqlite.Connection, *, immediate: bool
) -> AsyncGenerator[None]:
    """Run statements inside an explicit SQLite transaction (autocommit=True)."""
    try:
        await conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
        yield
        if conn.in_transaction:
            await conn.execute("COMMIT")
    except BaseException:
        # A failed COMMIT (e.g. deferred FK error) or cancelled BEGIN leaves
        # in_transaction True until explicitly rolled back.
        await _uninterruptible(_rollback_quietly(conn))
        raise


@contextlib.asynccontextmanager
async def _savepoint_scope(
    conn: aiosqlite.Connection, name: str
) -> AsyncGenerator[None]:
    """Run statements inside a SQLite SAVEPOINT within an outer write transaction."""
    try:
        await conn.execute(f"SAVEPOINT {name}")
        yield
        await conn.execute(f"RELEASE SAVEPOINT {name}")
    except BaseException:
        await _uninterruptible(_rollback_savepoint_quietly(conn, name))
        raise


@dataclass
class _ActiveTx:
    """Per-task ambient transaction state stored in a ContextVar."""

    conn: aiosqlite.Connection
    write: bool
    owner_task: asyncio.Task[Any] | None
    closed: bool = False
    savepoint_seq: int = 0


class _SQLiteBase:
    """Shared aiosqlite connection lifecycle, schema initialization, and transactions."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        """Initialize SQLite store with database file path."""
        self._db_path = str(db_path)
        self._is_memory = self._db_path == ":memory:"
        self._init_lock = asyncio.Lock()
        self._schema_initialized = False
        self._pool_epoch = 0
        self._idle_conns: deque[aiosqlite.Connection] = deque()
        self._pool_finalizer = weakref.finalize(
            self, _stop_pooled_connections, self._idle_conns
        )
        self._mem_lock = asyncio.Lock()
        self._mem_conn: aiosqlite.Connection | None = None
        self._finalizer: weakref.finalize | None = None
        self._tx_var: ContextVar[_ActiveTx | None] = ContextVar(
            f"icaldav_sqlite_tx_{id(self)}", default=None
        )

    async def _initialize_schema(self, conn: aiosqlite.Connection) -> None:
        """Initialize or migrate the database schema on initial open."""
        raise NotImplementedError

    async def _on_connect(self, conn: aiosqlite.Connection) -> None:
        """Hook for subclasses to run post-schema setup on initial database open."""

    def _detach_finalizer(self) -> None:
        if self._finalizer is not None:
            self._finalizer.detach()
            self._finalizer = None

    async def _open_connection(self) -> aiosqlite.Connection:
        conn = aiosqlite.connect(self._db_path, autocommit=True)
        # Unclosed stores held in reference cycles must not hang process exit.
        if (thread := getattr(conn, "_thread", None)) is not None:
            thread.daemon = True
        await conn
        try:
            conn.row_factory = sqlite3.Row
            await conn.execute("PRAGMA busy_timeout = 5000;")
            await conn.execute("PRAGMA foreign_keys = ON;")
        except BaseException:
            await _uninterruptible(_close_quietly(conn))
            raise
        return conn

    async def _ensure_initialized(self) -> None:
        if self._schema_initialized:
            return
        async with self._init_lock:
            if self._schema_initialized:
                return
            conn = await self._open_connection()
            try:
                await self._initialize_schema(conn)
                await conn.execute("PRAGMA journal_mode = WAL;")
                await self._on_connect(conn)
            except BaseException:
                await _uninterruptible(_close_quietly(conn))
                raise
            if len(self._idle_conns) < _MAX_IDLE_CONNECTIONS:
                self._idle_conns.append(conn)
            else:
                await _uninterruptible(_close_quietly(conn))
            self._schema_initialized = True

    async def _checkout_file_connection(self) -> tuple[aiosqlite.Connection, int]:
        await self._ensure_initialized()
        epoch = self._pool_epoch
        if self._idle_conns:
            return self._idle_conns.popleft(), epoch
        return await self._open_connection(), epoch

    async def _release_file_connection(
        self, conn: aiosqlite.Connection, epoch: int
    ) -> None:
        if (
            _is_in_transaction(conn)
            or epoch != self._pool_epoch
            or len(self._idle_conns) >= _MAX_IDLE_CONNECTIONS
        ):
            await _uninterruptible(_close_quietly(conn))
        else:
            self._idle_conns.append(conn)

    async def _get_memory_connection(self) -> aiosqlite.Connection:
        if self._mem_conn is None:
            conn = await self._open_connection()
            try:
                await self._initialize_schema(conn)
                await self._on_connect(conn)
            except BaseException:
                await _uninterruptible(_close_quietly(conn))
                raise
            self._mem_conn = conn
            self._finalizer = weakref.finalize(self, _stop_connection_for_gc, conn)
        return self._mem_conn

    @contextlib.asynccontextmanager
    async def _run_memory_transaction(self, *, write: bool) -> AsyncGenerator[None]:
        async with self._mem_lock:
            conn = await self._get_memory_connection()
            tx = _ActiveTx(conn=conn, write=write, owner_task=asyncio.current_task())
            token = self._tx_var.set(tx)
            try:
                async with _transaction_scope(conn, immediate=write):
                    yield
            finally:
                tx.closed = True
                self._tx_var.reset(token)
                if _is_in_transaction(conn):
                    self._detach_finalizer()
                    self._mem_conn = None
                    await _uninterruptible(_close_quietly(conn))

    @contextlib.asynccontextmanager
    async def _run_file_transaction(self, *, write: bool) -> AsyncGenerator[None]:
        conn, epoch = await self._checkout_file_connection()
        tx = _ActiveTx(conn=conn, write=write, owner_task=asyncio.current_task())
        token = self._tx_var.set(tx)
        try:
            async with _transaction_scope(conn, immediate=write):
                yield
        finally:
            tx.closed = True
            self._tx_var.reset(token)
            await self._release_file_connection(conn, epoch)

    @contextlib.asynccontextmanager
    async def transaction(self, *, write: bool = False) -> AsyncGenerator[None]:
        """Run one or more store operations inside an atomic SQLite transaction."""
        active = self._tx_var.get()
        if active is not None and not active.closed:
            if active.owner_task is not asyncio.current_task():
                raise RuntimeError(
                    "Cannot share an active SQLite transaction across concurrent tasks"
                )
            if write and not active.write:
                raise RuntimeError(
                    "Cannot start a write transaction inside a read-only transaction"
                )
            if write:
                active.savepoint_seq += 1
                sp_name = f"icaldav_sp_{active.savepoint_seq}"
                async with _savepoint_scope(active.conn, sp_name):
                    yield
            else:
                yield
            return

        runner = (
            self._run_memory_transaction
            if self._is_memory
            else self._run_file_transaction
        )
        async with runner(write=write):
            yield

    @contextlib.asynccontextmanager
    async def _acquire(self, *, write: bool) -> AsyncGenerator[aiosqlite.Connection]:
        async with self.transaction(write=write):
            active = self._tx_var.get()
            assert active is not None
            yield active.conn

    async def close(self) -> None:
        """Close the underlying SQLite connection."""
        active = self._tx_var.get()
        if (
            active is not None
            and not active.closed
            and active.owner_task is asyncio.current_task()
        ):
            raise RuntimeError("Cannot close store inside an active transaction")
        if self._is_memory:
            async with self._mem_lock:
                self._detach_finalizer()
                if self._mem_conn is not None:
                    conn = self._mem_conn
                    self._mem_conn = None
                    await _uninterruptible(_close_quietly(conn))
        else:
            async with self._init_lock:
                self._pool_epoch += 1
                self._schema_initialized = False
                idle = list(self._idle_conns)
                self._idle_conns.clear()
            if idle:
                await _uninterruptible(_close_all_quietly(idle))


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
            db_path: Path to the SQLite database file, or `":memory:"`.
            tombstone_max_age: Maximum age of retained deletion tombstones, or
                None to disable age-based pruning.
            tombstone_max_per_collection: Maximum number of deletion tombstones
                retained per collection, or None to disable count-based pruning.
        """
        _validate_tombstone_retention(tombstone_max_age, tombstone_max_per_collection)
        super().__init__(db_path)
        self._tombstone_max_age = tombstone_max_age
        self._tombstone_max_per_collection = tombstone_max_per_collection

    async def _initialize_schema(self, conn: aiosqlite.Connection) -> None:
        await _migrate_server_schema(conn)

    async def _prune_collection_tombstones(
        self, conn: aiosqlite.Connection, coll_str: str
    ) -> int:
        cutoffs: list[int] = []
        if self._tombstone_max_age is not None:
            cutoff_ts = (datetime.now(UTC) - self._tombstone_max_age).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            async with conn.execute(
                "SELECT MAX(token_id) FROM tombstones "
                "WHERE collection_path = ? AND deleted_at < ?",
                (coll_str, cutoff_ts),
            ) as cursor:
                row = await cursor.fetchone()
            if row is not None and row[0] is not None:
                cutoffs.append(int(row[0]))
        if self._tombstone_max_per_collection is not None:
            async with conn.execute(
                "SELECT token_id FROM tombstones "
                "WHERE collection_path = ? "
                "ORDER BY token_id DESC LIMIT 1 OFFSET ?",
                (coll_str, self._tombstone_max_per_collection),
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
        async with self._acquire(write=True) as conn:
            if coll_str is not None:
                paths = [coll_str]
            else:
                async with conn.execute("SELECT path FROM collections") as cursor:
                    paths = [row["path"] for row in await cursor.fetchall()]
            total = 0
            for path in paths:
                total += await self._prune_collection_tombstones(conn, path)
            return total

    async def get_sync_token(self, collection: CollectionPath | str) -> str | None:
        """Retrieve the latest server-issued DAV:sync-token for a given CollectionPath."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT sync_token_counter FROM collections WHERE path = ?",
                (coll_str,),
            ) as cursor:
                row = await cursor.fetchone()
            if row is not None:
                return SyncToken.for_collection(coll_str, row["sync_token_counter"]).uri
            return None

    async def get_etags(self, collection: CollectionPath | str) -> dict[str, str]:
        """Retrieve a mapping of resource href to etag for all items in a CollectionPath."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT path, etag FROM resources WHERE collection_path = ?",
                (coll_str,),
            ) as cursor:
                rows = await cursor.fetchall()
            return {row["path"]: row["etag"] for row in rows}

    async def get_resource(self, path: ResourcePath | str) -> CalendarResource | None:
        """Retrieve a single calendar resource by its ResourcePath."""
        res_str = ResourcePath.parse(path).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT path, etag, ics_data, uid, updated_at FROM resources WHERE path = ?",
                (res_str,),
            ) as cursor:
                row = await cursor.fetchone()
            return _row_to_stored_resource(row) if row is not None else None

    async def save_resource(self, resource: CalendarResource) -> None:
        """Save or overwrite a calendar object resource in SQLite storage."""
        coll_str = resource.path.collection_path.canonical
        res_str = resource.path.canonical
        async with self._acquire(write=True) as conn:
            if await _get_collection_kind(conn, coll_str) == CollectionKind.COLLECTION:
                raise PermissionError(
                    f"Cannot store calendar resource in ordinary collection: {coll_str}"
                )
            await _upsert_resource(
                conn,
                res_str,
                coll_str,
                resource.etag,
                resource.ics_data,
                resource.uid,
            )

    async def _delete_resource_in_tx(
        self, conn: aiosqlite.Connection, res_str: str
    ) -> bool:
        coll_str = ResourcePath(path=res_str).collection_path.canonical
        async with conn.execute(
            "SELECT path FROM resources WHERE path = ?",
            (res_str,),
        ) as cursor:
            existing = await cursor.fetchone()
        if existing is None:
            return False

        new_counter = await _advance_counter(conn, coll_str)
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
        await self._prune_collection_tombstones(conn, coll_str)
        return True

    async def delete_resource(self, path: ResourcePath | str) -> bool:
        """Delete a calendar object resource and record a tombstone."""
        res_str = ResourcePath.parse(path).canonical
        async with self._acquire(write=True) as conn:
            return await self._delete_resource_in_tx(conn, res_str)

    async def get_resources(
        self, collection: CollectionPath | str
    ) -> list[CalendarResource]:
        """Retrieve all calendar resources in a CollectionPath."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT path, etag, ics_data, uid, updated_at FROM resources WHERE collection_path = ?",
                (coll_str,),
            ) as cursor:
                rows = await cursor.fetchall()
            return [_row_to_stored_resource(row) for row in rows]

    async def find_resource_by_uid(
        self,
        collection: CollectionPath | str,
        uid: str,
        *,
        exclude_path: ResourcePath | None = None,
    ) -> ResourcePath | None:
        """Return a resource path in `collection` matching `uid` via indexed lookup."""
        coll_str = CollectionPath.parse(collection).canonical
        exclude_str = exclude_path.canonical if exclude_path is not None else None
        async with self._acquire(write=False) as conn:
            if exclude_str is not None:
                query = (
                    "SELECT path FROM resources "
                    "WHERE collection_path = ? AND uid = ? AND path != ? LIMIT 1"
                )
                params: tuple[str, ...] = (coll_str, uid, exclude_str)
            else:
                query = (
                    "SELECT path FROM resources "
                    "WHERE collection_path = ? AND uid = ? LIMIT 1"
                )
                params = (coll_str, uid)
            async with conn.execute(query, params) as cursor:
                row = await cursor.fetchone()
            return ResourcePath(path=row["path"]) if row else None

    async def _collection_exists_in_tx(
        self, conn: aiosqlite.Connection, coll_str: str
    ) -> bool:
        async with conn.execute(
            "SELECT 1 FROM collections WHERE path = ?",
            (coll_str,),
        ) as cursor:
            return await cursor.fetchone() is not None

    async def collection_exists(self, collection: CollectionPath | str) -> bool:
        """Check whether a CollectionPath exists in the store."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            return await self._collection_exists_in_tx(conn, coll_str)

    async def get_collection_kind(
        self, collection: CollectionPath | str
    ) -> CollectionKind | None:
        """Return the stored CollectionKind for `collection`, or None if absent."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            return await _get_collection_kind(conn, coll_str)

    async def create_collection(
        self,
        collection: CollectionPath | str,
        *,
        kind: CollectionKind = CollectionKind.CALENDAR,
    ) -> None:
        """Create a new empty collection of the specified `kind`."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=True) as conn:
            await conn.execute(
                """
                INSERT INTO collections (path, sync_token_counter, kind)
                VALUES (?, 0, ?)
                ON CONFLICT(path) DO NOTHING
                """,
                (coll_str, kind.value),
            )

    async def list_collections(self) -> list[CollectionPath]:
        """List all calendar collections ordered by canonical path."""
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT path FROM collections ORDER BY path ASC"
            ) as cursor:
                rows = await cursor.fetchall()
            return [CollectionPath(path=row["path"]) for row in rows]

    async def delete_collection(self, collection: CollectionPath | str) -> bool:
        """Delete a collection and all of its resources, tombstones, properties, and ACLs."""
        coll = CollectionPath.parse(collection)
        if coll.canonical == "/":
            raise ValueError("Cannot delete root collection '/'")
        coll_str = coll.canonical
        async with self._acquire(write=True) as conn:
            if not await self._collection_exists_in_tx(conn, coll_str):
                return False
            return await _delete_collection_in_tx(conn, coll_str)

    async def _fetch_sync_page(
        self,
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
        async with conn.execute(
            f"{base_query} LIMIT ?", (*params, limit + 1)
        ) as cursor:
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

    async def _initial_sync_changes(
        self,
        conn: aiosqlite.Connection,
        coll_str: str,
        curr_token_str: str,
        limit: int | None,
        min_sync_token: int,
    ) -> SyncChanges:
        base_query = (
            "SELECT path, etag, ics_data, uid, token_id, updated_at FROM resources "
            "WHERE collection_path = ? ORDER BY token_id ASC, path ASC"
        )
        selected, page_token, has_more = await self._fetch_sync_page(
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
            changed=[_row_to_stored_resource(r) for r in selected],
            deleted_hrefs=[],
            has_more=has_more,
        )

    async def _delta_sync_changes(
        self,
        conn: aiosqlite.Connection,
        coll_str: str,
        token_num: int,
        curr_token_str: str,
        limit: int | None,
    ) -> SyncChanges:
        base_query = """
            SELECT 'changed' AS kind, path, etag, ics_data, uid, token_id, updated_at
            FROM resources
            WHERE collection_path = ? AND token_id > ?
            UNION ALL
            SELECT 'deleted' AS kind, t.path, NULL AS etag, NULL AS ics_data, NULL AS uid, t.token_id, NULL AS updated_at
            FROM tombstones t
            WHERE t.collection_path = ? AND t.token_id > ?
              AND NOT EXISTS (
                  SELECT 1 FROM resources r WHERE r.path = t.path
              )
            ORDER BY token_id ASC, path ASC
        """
        selected, page_token, has_more = await self._fetch_sync_page(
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
                changed_res.append(_row_to_stored_resource(row))
            else:
                deleted_hrefs.append(row["path"])

        return SyncChanges(
            sync_token=page_token,
            changed=changed_res,
            deleted_hrefs=deleted_hrefs,
            has_more=has_more,
        )

    async def get_changes_since(
        self,
        collection: CollectionPath | str,
        sync_token: str | None = None,
        limit: int | None = None,
    ) -> SyncChanges:
        """Retrieve modified and deleted resources in a CollectionPath since a sync token."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT sync_token_counter, min_sync_token FROM collections WHERE path = ?",
                (coll_str,),
            ) as cursor:
                coll_row = await cursor.fetchone()
            curr_counter = coll_row["sync_token_counter"] if coll_row else 0
            min_sync_token = int(coll_row["min_sync_token"]) if coll_row else 0
            curr_token_str = SyncToken.for_collection(coll_str, curr_counter).uri

            if sync_token is None or not sync_token.strip():
                return await self._initial_sync_changes(
                    conn, coll_str, curr_token_str, limit, min_sync_token
                )
            if coll_row is None:
                raise InvalidSyncTokenError(
                    f"Invalid sync token {sync_token!r} for non-existent collection {coll_str!r}"
                )
            seq = _resolve_sync_sequence(
                coll_str, sync_token, curr_counter, min_sync_token
            )
            return await self._delta_sync_changes(
                conn, coll_str, seq, curr_token_str, limit
            )

    async def _validate_transfer(
        self,
        conn: aiosqlite.Connection,
        src_str: str,
        dst_str: str,
        dst_coll_str: str,
        overwrite: bool,
    ) -> tuple[sqlite3.Row, bool]:
        async with conn.execute(
            "SELECT etag, ics_data, uid FROM resources WHERE path = ?",
            (src_str,),
        ) as cursor:
            s_row = await cursor.fetchone()
        if s_row is None:
            raise FileNotFoundError(f"Source resource not found: {src_str}")

        if src_str == dst_str:
            if not overwrite:
                raise FileExistsError(f"Destination resource already exists: {dst_str}")
            return s_row, True

        await _ensure_calendar_destination(conn, dst_coll_str)

        async with conn.execute(
            "SELECT 1 FROM resources WHERE path = ?", (dst_str,)
        ) as cursor:
            overwritten = await cursor.fetchone() is not None
        if overwritten and not overwrite:
            raise FileExistsError(f"Destination resource already exists: {dst_str}")
        return s_row, overwritten

    async def copy_resource(
        self,
        source: ResourcePath | str,
        destination: ResourcePath | str,
        overwrite: bool = True,
    ) -> bool:
        """Copy a calendar resource from source to destination path."""
        src_str = ResourcePath.parse(source).canonical
        dst_path = ResourcePath.parse(destination)
        dst_str = dst_path.canonical
        dst_coll_str = dst_path.collection_path.canonical

        async with self._acquire(write=True) as conn:
            s_row, overwritten = await self._validate_transfer(
                conn, src_str, dst_str, dst_coll_str, overwrite
            )
            if src_str == dst_str:
                return True

            await _upsert_resource(
                conn,
                dst_str,
                dst_coll_str,
                s_row["etag"],
                s_row["ics_data"],
                s_row["uid"],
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

    async def move_resource(
        self,
        source: ResourcePath | str,
        destination: ResourcePath | str,
        overwrite: bool = True,
    ) -> bool:
        """Move a calendar resource from source to destination path."""
        src_str = ResourcePath.parse(source).canonical
        dst_path = ResourcePath.parse(destination)
        dst_str = dst_path.canonical
        dst_coll_str = dst_path.collection_path.canonical

        async with self._acquire(write=True) as conn:
            s_row, overwritten = await self._validate_transfer(
                conn, src_str, dst_str, dst_coll_str, overwrite
            )
            if src_str == dst_str:
                return True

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
            await self._delete_resource_in_tx(conn, src_str)
            await conn.execute("DELETE FROM acls WHERE path = ?", (dst_str,))
            await conn.execute("DELETE FROM properties WHERE path = ?", (dst_str,))

            # Always allocate a distinct monotonic token_id for destination so
            # paginated delta sync (limit=1) never drops the source tombstone.
            await _upsert_resource(
                conn,
                dst_str,
                dst_coll_str,
                s_row["etag"],
                s_row["ics_data"],
                s_row["uid"],
            )
            await _restore_resource_metadata(conn, dst_str, src_props, src_acl_row)
            return overwritten

    async def _clear_overwritten_collection_dest(
        self,
        conn: aiosqlite.Connection,
        dst_str: str,
        src_kind: CollectionKind,
        dst_kind: CollectionKind,
        incoming_dst_paths: set[str],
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
        await conn.execute(
            "DELETE FROM resources WHERE collection_path = ?", (dst_str,)
        )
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
                new_counter = await _advance_counter(conn, dst_str)
                await conn.execute(
                    "UPDATE collections SET min_sync_token = ? WHERE path = ?",
                    (new_counter, dst_str),
                )
            return
        if dst_kind == CollectionKind.CALENDAR:
            removed = [p for p in old_paths if p not in incoming_dst_paths]
            await _record_removed_tombstones(conn, dst_str, removed)
            if removed:
                await self._prune_collection_tombstones(conn, dst_str)

    async def _transfer_collection(
        self,
        source: CollectionPath | str,
        destination: CollectionPath | str,
        *,
        depth: str,
        overwrite: bool,
        is_move: bool,
    ) -> bool:
        src_str, dst_str = _validate_top_level_collection_pair(
            source, destination, depth=depth, is_move=is_move
        )
        copy_members = is_move or depth == "infinity"
        async with self._acquire(write=True) as conn:
            src_kind = await _get_collection_kind(conn, src_str)
            if src_kind is None:
                raise FileNotFoundError(f"Source collection not found: {src_str}")
            if src_str == dst_str:
                if not overwrite:
                    raise FileExistsError(
                        f"Destination collection already exists: {dst_str}"
                    )
                return True
            dst_kind = await _get_collection_kind(conn, dst_str)
            overwritten = dst_kind is not None
            if overwritten and not overwrite:
                raise FileExistsError(
                    f"Destination collection already exists: {dst_str}"
                )

            src_coll_props, src_coll_acl = await _snapshot_collection_header(
                conn, src_str, include_acl=is_move
            )
            members = (
                await _snapshot_collection_members(conn, src_str, include_acl=is_move)
                if copy_members
                else []
            )
            incoming_dst_paths = {
                f"{dst_str}/{ResourcePath(path=row['path']).filename}"
                for row, _, _ in members
            }

            if dst_kind is None:
                await conn.execute(
                    "INSERT INTO collections (path, sync_token_counter, kind) "
                    "VALUES (?, 0, ?)",
                    (dst_str, src_kind.value),
                )
            else:
                await self._clear_overwritten_collection_dest(
                    conn, dst_str, src_kind, dst_kind, incoming_dst_paths
                )

            await _restore_resource_metadata(
                conn, dst_str, src_coll_props, src_coll_acl
            )
            for row, props, acl_row in members:
                dst_res_path = f"{dst_str}/{ResourcePath(path=row['path']).filename}"
                await _upsert_resource(
                    conn,
                    dst_res_path,
                    dst_str,
                    row["etag"],
                    row["ics_data"],
                    row["uid"],
                )
                await _restore_resource_metadata(conn, dst_res_path, props, acl_row)
            if is_move:
                await _delete_collection_in_tx(conn, src_str)
            return overwritten

    async def copy_collection(
        self,
        source: CollectionPath | str,
        destination: CollectionPath | str,
        *,
        depth: str = "infinity",
        overwrite: bool = True,
    ) -> bool:
        """Copy a top-level collection (and members when `depth == 'infinity'`).

        Returns:
            True if an existing destination collection was overwritten, else False.

        Raises:
            ValueError: If either path is root/nested or `depth` is invalid.
            FileNotFoundError: If `source` does not exist.
            FileExistsError: If `destination` exists and `overwrite` is False.
        """
        return await self._transfer_collection(
            source, destination, depth=depth, overwrite=overwrite, is_move=False
        )

    async def move_collection(
        self,
        source: CollectionPath | str,
        destination: CollectionPath | str,
        *,
        overwrite: bool = True,
    ) -> bool:
        """Move or rename a top-level collection and all of its members.

        Returns:
            True if an existing destination collection was overwritten, else False.

        Raises:
            ValueError: If either path is root or nested.
            FileNotFoundError: If `source` does not exist.
            FileExistsError: If `destination` exists and `overwrite` is False.
        """
        return await self._transfer_collection(
            source, destination, depth="infinity", overwrite=overwrite, is_move=True
        )

    async def get_properties(
        self, path: CollectionPath | ResourcePath | str
    ) -> dict[PropertyTag, str]:
        """Retrieve custom dead properties for a collection or resource path."""
        path_str = _normalize_path(path)
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT namespace, name, value FROM properties WHERE path = ?",
                (path_str,),
            ) as cursor:
                rows = await cursor.fetchall()
            return {PropertyTag(r["namespace"], r["name"]): r["value"] for r in rows}

    async def set_properties(
        self,
        path: CollectionPath | ResourcePath | str,
        set_props: dict[PropertyTag, str],
        remove_props: list[PropertyTag] | None = None,
    ) -> None:
        """Set or remove custom dead properties on a collection or resource path."""
        path_str = _normalize_path(path)
        async with self._acquire(write=True) as conn:
            if set_props:
                await conn.executemany(
                    _UPSERT_PROPERTY_SQL,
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

    async def get_acl(self, path: CollectionPath | ResourcePath | str) -> str | None:
        """Retrieve serialized ACL JSON for `path`, or None if using default ACL."""
        path_key = _normalize_path(path)
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT acl_json FROM acls WHERE path = ?",
                (path_key,),
            ) as cursor:
                row = await cursor.fetchone()
            return str(row["acl_json"]) if row is not None else None

    async def set_acl(
        self, path: CollectionPath | ResourcePath | str, acl_json: str
    ) -> None:
        """Persist serialized ACL JSON for `path`."""
        path_key = _normalize_path(path)
        async with self._acquire(write=True) as conn:
            await conn.execute(
                "INSERT INTO acls (path, acl_json) VALUES (?, ?) "
                "ON CONFLICT(path) DO UPDATE SET acl_json = excluded.acl_json",
                (path_key, acl_json),
            )

    async def create_lock(self, lock: NewLock) -> LockRecord:
        """Persist a new lock after expiring stale rows and checking scope conflicts."""
        norm_root = _normalize_path(lock.lock_root)
        href = lock.lock_root_href or norm_root
        now = time.time()
        expires_at = (
            None if lock.timeout_seconds is None else now + lock.timeout_seconds
        )
        async with self._acquire(write=True) as conn:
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

    async def get_lock(self, token: str) -> LockRecord | None:
        """Return the active (unexpired) lock matching `token`, or None."""
        now = time.time()
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                f"SELECT {_LOCK_COLUMNS} "
                "FROM locks WHERE token = ? AND (expires_at IS NULL OR expires_at > ?)",
                (token, now),
            ) as cursor:
                row = await cursor.fetchone()
            return _row_to_lock(row) if row is not None else None

    async def get_locks_in_scope(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return all active direct and ancestor Depth:infinity locks covering `path`."""
        target_str = _normalize_path(path)
        now = time.time()
        async with self._acquire(write=False) as conn:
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

    async def get_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return all active locks rooted at or strictly beneath `path`."""
        target_str = _normalize_path(path)
        now = time.time()
        async with self._acquire(write=False) as conn:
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

    async def refresh_lock(
        self,
        token: str,
        target: CollectionPath | ResourcePath | str,
        timeout_seconds: int | None,
    ) -> LockRecord | None:
        """Restart the timeout for `token` if active and covering `target`, else return None."""
        target_str = _normalize_path(target)
        now = time.time()
        async with self._acquire(write=True) as conn:
            await _prune_expired_locks(conn, now)
            async with conn.execute(
                f"SELECT {_LOCK_COLUMNS} "
                f"FROM locks WHERE token = ? AND ({_LOCKS_COVERING_PATH_SQL})",
                (token, target_str, target_str, target_str),
            ) as cursor:
                row = await cursor.fetchone()
            if row is None:
                return None
            new_timeout = (
                row["timeout_seconds"] if timeout_seconds is None else timeout_seconds
            )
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

    async def delete_lock(
        self, token: str, target: CollectionPath | ResourcePath | str
    ) -> bool:
        """Delete `token` if active and covering `target`, returning True if removed."""
        target_str = _normalize_path(target)
        now = time.time()
        async with self._acquire(write=True) as conn:
            await _prune_expired_locks(conn, now)
            async with conn.execute(
                f"DELETE FROM locks WHERE token = ? AND ({_LOCKS_COVERING_PATH_SQL})",
                (token, target_str, target_str, target_str),
            ) as cursor:
                return cursor.rowcount > 0
