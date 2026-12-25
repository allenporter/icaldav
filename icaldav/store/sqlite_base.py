"""Shared SQLite connection lifecycle, transaction management, and schema migrations.

Internal base layer used by `SQLiteStore`, `SQLitePrincipalStore`, `SQLiteSyncCache`,
and `InMemoryPrincipalStore`.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import importlib.resources
import sqlite3
import weakref
from collections import deque
from collections.abc import AsyncGenerator, Awaitable, Callable, Coroutine, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiosqlite
import aiosqlite.core

from icaldav.protocol import DEFAULT_CALENDAR_CONTENT_TYPE
from icaldav.store.types import (
    CalendarResource,
    CollectionPath,
    ResourcePath,
)

_MAX_IDLE_CONNECTIONS = 8
_SCHEMA_VERSION = 3

type MigrationFn = Callable[[aiosqlite.Connection], Awaitable[None]]


@functools.lru_cache(maxsize=1)
def _load_schema() -> str:
    """Load the SQLite schema definition from the package schema.sql file."""
    return (
        importlib.resources.files("icaldav.store")
        .joinpath("schema.sql")
        .read_text("utf-8")
    )


def normalize_path(path: CollectionPath | ResourcePath | str) -> str:
    """Normalize a decoded collection or resource path to its canonical form."""
    if isinstance(path, (CollectionPath, ResourcePath)):
        return path.canonical
    p = path.strip()
    if not p.startswith("/"):
        p = "/" + p
    return p.rstrip("/") or "/"


def parse_sqlite_timestamp(raw: str | None) -> datetime | None:
    """Parse a SQLite timestamp string as a UTC-aware datetime."""
    if not raw or not raw.strip():
        return None
    parsed = datetime.fromisoformat(raw.strip())
    return (
        parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    )


def row_to_resource(row: sqlite3.Row) -> CalendarResource:
    """Hydrate a CalendarResource directly from a trusted SQLite row."""
    return CalendarResource(
        path=ResourcePath(path=row["path"]),
        etag=row["etag"],
        ics_data=row["ics_data"],
        uid=row["uid"],
    )


def row_to_stored_resource(row: sqlite3.Row) -> CalendarResource:
    """Hydrate a CalendarResource including persisted WebDAV metadata from a `resources` row."""
    return CalendarResource(
        path=ResourcePath(path=row["path"]),
        etag=row["etag"],
        ics_data=row["ics_data"],
        uid=row["uid"],
        content_type=row["content_type"],
        content_length=row["content_length"],
        created_at=parse_sqlite_timestamp(row["created_at"]),
        last_modified=parse_sqlite_timestamp(row["updated_at"]),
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
    # Individual statements keep DDL atomic inside transaction_scope (unlike executescript).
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


async def _migrate_to_v3(conn: aiosqlite.Connection) -> None:
    """Add RFC 4918 §15.1/§15.4/§15.5 metadata columns to `resources`."""
    # SQLite forbids non-constant defaults on ALTER TABLE ADD COLUMN, so leave
    # created_at NULL on pre-v3 rows (reported as 404 per RFC 4918 §15.1).
    await conn.execute(
        "ALTER TABLE resources "
        f"ADD COLUMN content_type TEXT NOT NULL DEFAULT '{DEFAULT_CALENDAR_CONTENT_TYPE}'"
    )
    await conn.execute("ALTER TABLE resources ADD COLUMN content_length INTEGER")
    await conn.execute("ALTER TABLE resources ADD COLUMN created_at TIMESTAMP")
    await conn.execute(
        "UPDATE resources SET content_length = length(CAST(ics_data AS BLOB)) "
        "WHERE content_length IS NULL"
    )


_MIGRATIONS: dict[int, MigrationFn] = {
    1: _migrate_to_v1,
    2: _migrate_to_v2,
    3: _migrate_to_v3,
}


async def migrate_schema(
    conn: aiosqlite.Connection,
    target_version: int,
    migrations: Mapping[int, MigrationFn],
) -> None:
    """Upgrade a SQLite database to `target_version` in one atomic transaction.

    Note: `_open_connection` enables `PRAGMA foreign_keys = ON`, which cannot be
    toggled inside a transaction; future migrations rebuilding referenced parent
    tables must disable foreign keys before starting the transaction.
    """
    if _is_schema_current(await _get_user_version(conn), target_version):
        return
    async with transaction_scope(conn, immediate=True):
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


async def migrate_server_schema(conn: aiosqlite.Connection) -> None:
    """Apply pending migrations for the shared LocalStore/PrincipalStore schema."""
    await migrate_schema(conn, _SCHEMA_VERSION, _MIGRATIONS)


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
async def transaction_scope(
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
                async with transaction_scope(conn, immediate=write):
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
            async with transaction_scope(conn, immediate=write):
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
