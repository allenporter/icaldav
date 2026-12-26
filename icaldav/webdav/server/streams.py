"""Streaming upload bounding, RAM-first temp-file staging, and async stream cleanup."""

from __future__ import annotations

import asyncio
import inspect
import tempfile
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

    async def write(self, chunk: bytes) -> None:
        if self._file is None and len(self._buf) + len(chunk) <= _IN_MEMORY_STAGE_LIMIT:
            self._buf.extend(chunk)
            return
        if self._file is None:
            initial = bytes(self._buf)
            self._buf.clear()

            def _spill() -> IO[bytes]:
                f = tempfile.TemporaryFile()
                try:
                    f.write(initial)
                    f.write(chunk)
                except BaseException:
                    f.close()
                    raise
                return f

            self._file = await asyncio.to_thread(_spill)
            return
        await asyncio.to_thread(self._file.write, chunk)

    async def iter_chunks(self) -> AsyncGenerator[bytes]:
        if self._file is None:
            if self._buf:
                yield bytes(self._buf)
            return
        f = self._file
        await asyncio.to_thread(f.seek, 0)
        while chunk := await asyncio.to_thread(f.read, STREAM_CHUNK_SIZE):
            yield chunk

    async def aclose(self) -> None:
        if self._file is not None:
            f = self._file
            self._file = None
            await asyncio.to_thread(f.close)


async def maybe_aclose(stream: AsyncIterator[bytes]) -> None:
    """Close `stream` asynchronously when it exposes an `aclose` coroutine method."""
    aclose = getattr(stream, "aclose", None)
    if callable(aclose):
        result = aclose()
        if inspect.isawaitable(result):
            await result
