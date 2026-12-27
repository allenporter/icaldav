"""Shared SQLite connection lifecycle, transaction management, and schema migrations."""

from __future__ import annotations

import asyncio
import contextlib
import os
import sqlite3
import sys
import time
import weakref
from collections import deque
from collections.abc import (
    AsyncGenerator,
    Awaitable,
    Callable,
    Coroutine,
    Generator,
    Mapping,
)
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

import aiosqlite
import aiosqlite.core

_MAX_IDLE_CONNECTIONS = 8
_BUSY_TIMEOUT_MS = 5000
_WAL_RETRY_INITIAL_DELAY_S = 0.002
_WAL_RETRY_MAX_DELAY_S = 0.05
# Headroom below SQLite's historical 999 bound-parameter limit when combined with extra params.
SQLITE_IN_CHUNK_SIZE = 900

DESCENDANT_OR_SELF_SQL = (
    "{col} = ? OR (? = '/' AND {col} != '/') "
    "OR (? != '/' AND substr({col}, 1, length(?) + 1) = ? || '/')"
)


type MigrationFn = Callable[[aiosqlite.Connection], Awaitable[None]]


def parse_sqlite_timestamp(raw: str | None) -> datetime | None:
    """Parse a SQLite timestamp string as a UTC-aware datetime."""
    if not raw or not raw.strip():
        return None
    parsed = datetime.fromisoformat(raw.strip())
    return (
        parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    )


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


async def _enable_wal_mode(conn: aiosqlite.Connection) -> None:
    """Switch `conn` to WAL mode, retrying immediate `SQLITE_BUSY` failures."""
    # SQLite skips busy_timeout when switching from rollback-journal mode to WAL
    # while another connection holds a write lock or switches concurrently.
    deadline = time.monotonic() + _BUSY_TIMEOUT_MS / 1000
    delay = _WAL_RETRY_INITIAL_DELAY_S
    while True:
        try:
            # Finalize the row-returning pragma so a subsequent ROLLBACK cannot revert WAL mode.
            async with conn.execute("PRAGMA journal_mode = WAL;") as cursor:
                await cursor.fetchone()
            return
        except sqlite3.OperationalError as err:
            remaining = deadline - time.monotonic()
            if (err.sqlite_errorcode & 0xFF) != sqlite3.SQLITE_BUSY or remaining <= 0:
                raise
            await asyncio.sleep(min(delay, remaining))
            delay = min(delay * 2, _WAL_RETRY_MAX_DELAY_S)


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


class _InlineMemoryConnection(aiosqlite.Connection):
    """In-thread `aiosqlite.Connection` for `:memory:` SQLite without a worker thread."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._running = True
        self._connection: sqlite3.Connection | None = conn
        self._iter_chunk_size = 64

    async def _execute(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        if not self._running or self._connection is None:
            raise ValueError("Connection closed")
        return fn(*args, **kwargs)

    async def _connect(self) -> Self:
        return self

    def __await__(self) -> Generator[Any, None, Self]:
        return self._connect().__await__()

    def stop(self) -> asyncio.Future[Any] | None:
        self._running = False
        conn = self._connection
        if conn is not None:
            try:
                conn.close()
            finally:
                self._connection = None
        return None

    async def close(self) -> None:
        self.stop()


class SQLiteBase:
    """Shared aiosqlite connection lifecycle, schema initialization, and transactions."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        """Initialize SQLite store with database file path."""
        self._db_path = str(db_path)
        self._is_memory = self._db_path == ":memory:"
        self._init_lock = asyncio.Lock()
        self._schema_initialized = False
        self._pool_epoch = 0
        self._open_epoch = 0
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
        return None

    async def _on_connect(self, conn: aiosqlite.Connection) -> None:
        """Hook for subclasses to run post-schema setup on initial database open."""

    async def _on_tx_begin(self, conn: aiosqlite.Connection, *, write: bool) -> None:
        """Hook invoked immediately after BEGIN on a top-level transaction."""

    async def _before_commit(self, conn: aiosqlite.Connection) -> None:
        """Hook invoked immediately before COMMIT on a top-level write transaction."""

    async def _commit_connection(self, conn: aiosqlite.Connection) -> None:
        """Commit an open SQLite transaction."""
        await conn.execute("COMMIT")

    def _on_tx_rollback(self, *, write: bool) -> None:
        """Hook invoked after ROLLBACK on a failed top-level transaction."""

    def _on_tx_close(self, *, write: bool) -> None:
        """Hook invoked in finally when a top-level transaction ends."""

    def _on_savepoint_push(self) -> Any:
        """Hook returning an optional snapshot saved before entering a nested SAVEPOINT."""
        return None

    def _on_savepoint_rollback(self, snapshot: Any) -> None:
        """Hook restoring subclass state when a nested SAVEPOINT rolls back."""

    def _detach_finalizer(self) -> None:
        if self._finalizer is not None:
            self._finalizer.detach()
            self._finalizer = None

    @property
    def open_epoch(self) -> int:
        """Monotonic counter incremented each time this store is closed."""
        return self._open_epoch

    @property
    def has_active_connection(self) -> bool:
        """Return True if a database connection is currently initialized and open."""
        return (
            self._mem_conn is not None if self._is_memory else self._schema_initialized
        )

    def in_transaction(self) -> bool:
        """Return True if the current task holds an active ambient transaction."""
        active = self._tx_var.get()
        return active is not None and not active.closed

    def in_read_only_transaction(self) -> bool:
        """Return True if the current task holds an active read-only transaction."""
        active = self._tx_var.get()
        return active is not None and not active.closed and not active.write

    async def _open_connection(self) -> aiosqlite.Connection:
        if self._is_memory:
            # Access is serialized by self._mem_lock; check_same_thread=False allows
            # cross-thread GC finalization to close unclosed :memory: connections cleanly.
            conn: aiosqlite.Connection = _InlineMemoryConnection(
                sqlite3.connect(":memory:", autocommit=True, check_same_thread=False)
            )
        else:
            conn = aiosqlite.connect(self._db_path, autocommit=True)
            # Unclosed stores held in reference cycles must not hang process exit.
            if (thread := getattr(conn, "_thread", None)) is not None:
                thread.daemon = True
            await conn
        try:
            conn.row_factory = sqlite3.Row
            await conn.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS};")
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
            if not self._is_memory and self._db_path and sys.platform != "win32":
                # Pre-create new DB files with 0o600 so SQLite inherits owner-only mode for -wal/-shm.
                flags = (
                    os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
                )
                with contextlib.suppress(FileExistsError):
                    fd = os.open(self._db_path, flags, 0o600)
                    try:
                        os.fchmod(fd, 0o600)
                    finally:
                        os.close(fd)
            conn = await self._open_connection()
            try:
                await self._initialize_schema(conn)
                await _enable_wal_mode(conn)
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
    async def _hooked_transaction_scope(
        self, conn: aiosqlite.Connection, *, write: bool
    ) -> AsyncGenerator[None]:
        committed = False

        async def _commit() -> None:
            nonlocal committed
            await self._commit_connection(conn)
            committed = True

        try:
            await conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            await self._on_tx_begin(conn, write=write)
            yield
            if write:
                await self._before_commit(conn)
            if conn.in_transaction:
                await _uninterruptible(_commit())
            else:
                committed = True
        except BaseException:
            if not committed:
                try:
                    await _uninterruptible(_rollback_quietly(conn))
                finally:
                    self._on_tx_rollback(write=write)
            raise
        finally:
            self._on_tx_close(write=write)

    @contextlib.asynccontextmanager
    async def _run_memory_transaction(self, *, write: bool) -> AsyncGenerator[None]:
        async with self._mem_lock:
            conn = await self._get_memory_connection()
            tx = _ActiveTx(conn=conn, write=write, owner_task=asyncio.current_task())
            token = self._tx_var.set(tx)
            try:
                async with self._hooked_transaction_scope(conn, write=write):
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
            async with self._hooked_transaction_scope(conn, write=write):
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
                snapshot = self._on_savepoint_push()
                try:
                    async with _savepoint_scope(active.conn, sp_name):
                        yield
                except BaseException:
                    self._on_savepoint_rollback(snapshot)
                    raise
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
    async def acquire_connection(
        self, *, write: bool
    ) -> AsyncGenerator[aiosqlite.Connection]:
        """Yield an active transactional SQLite connection for this task."""
        async with self.transaction(write=write):
            active = self._tx_var.get()
            assert active is not None
            yield active.conn

    @contextlib.asynccontextmanager
    async def _acquire(self, *, write: bool) -> AsyncGenerator[aiosqlite.Connection]:
        async with self.acquire_connection(write=write) as conn:
            yield conn

    async def close(self) -> None:
        """Close the in-memory connection or all idle pooled file connections."""
        active = self._tx_var.get()
        if (
            active is not None
            and not active.closed
            and active.owner_task is asyncio.current_task()
        ):
            raise RuntimeError("Cannot close store inside an active transaction")
        self._open_epoch += 1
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

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        await self.close()
