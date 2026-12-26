"""Streaming upload bounding, RAM-first temp-file staging, and async stream cleanup."""

from __future__ import annotations

import asyncio
import inspect
import tempfile
import threading
from collections.abc import AsyncGenerator, AsyncIterator, Callable
from typing import IO

from aiohttp import web

from icaldav.webdav.server.http import DavHttpError

STREAM_CHUNK_SIZE = 65536
_IN_MEMORY_STAGE_LIMIT = 1024 * 1024


async def bounded_upload_stream(
    request: web.Request,
    max_resource_size: int | None,
    *,
    on_exceeded: Callable[[], DavHttpError],
) -> AsyncGenerator[bytes]:
    """Yield request body chunks while enforcing `max_resource_size` mid-stream."""
    total = 0
    async for chunk in request.content.iter_chunked(STREAM_CHUNK_SIZE):
        if not chunk:
            continue
        total += len(chunk)
        if max_resource_size is not None and total > max_resource_size:
            raise on_exceeded()
        yield chunk


async def empty_byte_stream() -> AsyncGenerator[bytes]:
    """Yield zero chunks for empty resource creation (RFC 4918 §7.3)."""
    if False:  # pragma: no cover - async generator sentinel
        yield b""


class StagedUpload:
    """RAM-first bounded upload buffer spilling to a temp file off the event loop."""

    def __init__(self) -> None:
        self._buf = bytearray()
        self._file: IO[bytes] | None = None
        self._lock = threading.Lock()
        self._spilled = False
        self._closed = False

    def _write_file_sync(self, initial: bytes | None, chunk: bytes) -> None:
        with self._lock:
            if self._closed:
                return
            if self._file is None:
                f = tempfile.TemporaryFile()
                try:
                    if initial:
                        f.write(initial)
                    f.write(chunk)
                except BaseException:
                    f.close()
                    raise
                self._file = f
            else:
                self._file.write(chunk)

    def _seek_sync(self) -> bool:
        with self._lock:
            if self._closed or self._file is None:
                return False
            self._file.seek(0)
            return True

    def _read_sync(self) -> bytes:
        with self._lock:
            if self._closed or self._file is None:
                return b""
            return self._file.read(STREAM_CHUNK_SIZE)

    def _close_sync(self) -> None:
        with self._lock:
            self._closed = True
            f = self._file
            self._file = None
            if f is not None:
                f.close()

    async def write(self, chunk: bytes) -> None:
        if not self._spilled and len(self._buf) + len(chunk) <= _IN_MEMORY_STAGE_LIMIT:
            self._buf.extend(chunk)
            return
        initial: bytes | None = None
        if not self._spilled:
            initial = bytes(self._buf)
            self._buf.clear()
            self._spilled = True
        await asyncio.to_thread(self._write_file_sync, initial, chunk)

    async def iter_chunks(self) -> AsyncGenerator[bytes]:
        if not self._spilled:
            if self._buf:
                yield bytes(self._buf)
            return
        if not await asyncio.to_thread(self._seek_sync):
            return
        while chunk := await asyncio.to_thread(self._read_sync):
            yield chunk

    async def aclose(self) -> None:
        if not self._spilled:
            self._closed = True
            return
        task = asyncio.ensure_future(asyncio.to_thread(self._close_sync))
        cancelled = False
        while True:
            try:
                await asyncio.shield(task)
                break
            except asyncio.CancelledError:
                cancelled = True
        if cancelled:
            raise asyncio.CancelledError


async def maybe_aclose(stream: AsyncIterator[bytes]) -> None:
    """Close `stream` asynchronously when it exposes an `aclose` coroutine method."""
    aclose = getattr(stream, "aclose", None)
    if callable(aclose):
        result = aclose()
        if inspect.isawaitable(result):
            await result
