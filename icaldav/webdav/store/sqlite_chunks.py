"""SQLite streaming blob chunk staging, pinning, and range-read helpers."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import sqlite3
import tempfile
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass

import aiosqlite

from icaldav.webdav.store.sqlite_base import SQLiteBase
from icaldav.webdav.store.types import validate_byte_range

DEFAULT_CHUNK_SIZE = 256 * 1024
DEFAULT_SPOOL_MAX_BYTES = 1024 * 1024

BLOB_CHUNKS_DDL = """
CREATE TABLE IF NOT EXISTS webdav_blob_chunks (
    blob_id TEXT NOT NULL,
    chunk_index INTEGER NOT NULL,
    data BLOB NOT NULL,
    PRIMARY KEY (blob_id, chunk_index)
)
"""


@dataclass
class StagedBlob:
    """Uploaded payload staged in a spooled temporary file before DB commit."""

    blob_id: str
    etag: str
    content_length: int
    spool: tempfile.SpooledTemporaryFile[bytes]

    def close(self) -> None:
        """Close and discard the underlying temporary file."""
        self.spool.close()


def _write_spool(spool: tempfile.SpooledTemporaryFile[bytes], data: bytes) -> None:
    spool.write(data)


def _seek_start(spool: tempfile.SpooledTemporaryFile[bytes]) -> None:
    spool.seek(0)


def _read_spool_chunk(spool: tempfile.SpooledTemporaryFile[bytes], size: int) -> bytes:
    return spool.read(size)


def _close_spool(spool: tempfile.SpooledTemporaryFile[bytes]) -> None:
    spool.close()


def _validate_staging_args(
    expected_length: int | None, chunk_size: int, spool_max_bytes: int
) -> None:
    if expected_length is not None and expected_length < 0:
        raise ValueError(
            f"expected_length must be non-negative or None, got {expected_length}"
        )
    if chunk_size <= 0:
        raise ValueError(f"chunk_size must be positive, got {chunk_size}")
    if spool_max_bytes <= 0:
        raise ValueError(f"spool_max_bytes must be positive, got {spool_max_bytes}")


async def stage_stream_to_spool(
    stream: AsyncIterator[bytes],
    *,
    expected_length: int | None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    spool_max_bytes: int = DEFAULT_SPOOL_MAX_BYTES,
) -> StagedBlob:
    """Stream incoming chunks into a spooled temp file, hashing SHA-256 and checking exact length.

    Offloads disk writes to a worker thread once the spool exceeds
    `spool_max_bytes`, and always closes the spool if reading fails or cancels.
    """
    _validate_staging_args(expected_length, chunk_size, spool_max_bytes)
    spool = tempfile.SpooledTemporaryFile(max_size=spool_max_bytes)
    hasher = hashlib.sha256()
    total = 0
    try:
        async for chunk in stream:
            if not chunk:
                continue
            total += len(chunk)
            if expected_length is not None and total > expected_length:
                raise ValueError(
                    f"Upload exceeded expected_length={expected_length} bytes"
                )
            hasher.update(chunk)
            if total > spool_max_bytes:
                await asyncio.to_thread(_write_spool, spool, chunk)
            else:
                spool.write(chunk)
        if expected_length is not None and total != expected_length:
            raise ValueError(
                f"Upload length mismatch: received {total} bytes, expected {expected_length}"
            )
        await asyncio.to_thread(_seek_start, spool)
    except BaseException:
        await asyncio.to_thread(_close_spool, spool)
        raise
    return StagedBlob(
        blob_id=uuid.uuid4().hex,
        etag=f'"{hasher.hexdigest()}"',
        content_length=total,
        spool=spool,
    )


async def write_spool_chunks(
    conn: aiosqlite.Connection,
    staged: StagedBlob,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> None:
    """Persist all chunks of `staged` into `webdav_blob_chunks` inside an active write transaction."""
    if staged.content_length == 0:
        return
    index = 0
    while True:
        chunk = await asyncio.to_thread(_read_spool_chunk, staged.spool, chunk_size)
        if not chunk:
            break
        await conn.execute(
            "INSERT INTO webdav_blob_chunks (blob_id, chunk_index, data) VALUES (?, ?, ?)",
            (staged.blob_id, index, chunk),
        )
        index += 1


async def delete_blob_if_unreferenced(conn: aiosqlite.Connection, blob_id: str) -> None:
    """Delete `webdav_blob_chunks` rows for `blob_id` when no `webdav_resources` row references it."""
    await conn.execute(
        "DELETE FROM webdav_blob_chunks WHERE blob_id = ? "
        "AND NOT EXISTS (SELECT 1 FROM webdav_resources WHERE blob_id = ?)",
        (blob_id, blob_id),
    )


async def sweep_orphan_blobs(conn: aiosqlite.Connection) -> None:
    """Delete any `webdav_blob_chunks` rows not referenced by any `webdav_resources` row."""
    await conn.execute(
        "DELETE FROM webdav_blob_chunks "
        "WHERE NOT EXISTS ("
        "SELECT 1 FROM webdav_resources WHERE webdav_resources.blob_id = webdav_blob_chunks.blob_id"
        ")"
    )


class BlobPinRegistry:
    """Tracks in-process readers pinning immutable `blob_id` values during streaming."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._pins: dict[str, int] = {}
        self._pending_delete: set[str] = set()

    @property
    def lock(self) -> asyncio.Lock:
        """Lock guarding pin acquisition against deferred deletion checks."""
        return self._lock

    def pin_locked(self, blob_id: str) -> None:
        """Increment pin count for `blob_id` while caller holds `self.lock`."""
        self._pins[blob_id] = self._pins.get(blob_id, 0) + 1

    async def schedule_cleanup(self, base: SQLiteBase, blob_ids: list[str]) -> None:
        """Delete unreferenced blobs immediately unless pinned by an active reader."""
        to_delete: list[str] = []
        async with self._lock:
            for blob_id in blob_ids:
                if self._pins.get(blob_id, 0) > 0:
                    self._pending_delete.add(blob_id)
                else:
                    to_delete.append(blob_id)
        if not to_delete:
            return
        async with base.acquire_connection(write=True) as conn:
            for blob_id in to_delete:
                await delete_blob_if_unreferenced(conn, blob_id)

    async def unpin(self, base: SQLiteBase, blob_id: str) -> None:
        """Release a reader pin and reclaim `blob_id` if cleanup was deferred."""
        should_delete = False
        async with self._lock:
            count = self._pins.get(blob_id, 0) - 1
            if count <= 0:
                self._pins.pop(blob_id, None)
                if blob_id in self._pending_delete:
                    self._pending_delete.discard(blob_id)
                    should_delete = True
            else:
                self._pins[blob_id] = count
        if (
            should_delete
            and base.has_active_connection
            and not base.in_read_only_transaction()
        ):
            # Best-effort reclaim so cleanup never masks an active reader error
            # or re-opens a closed store; remaining orphans are swept on next open.
            with contextlib.suppress(sqlite3.Error, ValueError, RuntimeError):
                async with base.acquire_connection(write=True) as conn:
                    await delete_blob_if_unreferenced(conn, blob_id)


async def stream_blob_range(
    base: SQLiteBase,
    blob_id: str,
    total_size: int,
    *,
    start: int,
    end: int | None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> AsyncIterator[bytes]:
    """Yield bytes for half-open `[start, end)` from an immutable pinned `blob_id`."""
    validate_byte_range(start, end)
    slice_end = total_size if end is None else min(end, total_size)
    if start >= slice_end:
        return
    first_idx = start // chunk_size
    last_idx = (slice_end - 1) // chunk_size
    for idx in range(first_idx, last_idx + 1):
        async with base.acquire_connection(write=False) as conn:
            async with conn.execute(
                "SELECT data FROM webdav_blob_chunks WHERE blob_id = ? AND chunk_index = ?",
                (blob_id, idx),
            ) as cursor:
                row = await cursor.fetchone()
        if row is None:
            raise RuntimeError(f"Missing blob chunk {idx} for blob_id={blob_id!r}")
        data = bytes(row["data"])
        chunk_offset = idx * chunk_size
        lo = max(0, start - chunk_offset)
        hi = min(len(data), slice_end - chunk_offset)
        if hi > lo:
            yield data[lo:hi]
