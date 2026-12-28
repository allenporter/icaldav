"""Streaming upload bounding, RAM-first temp-file staging, and async stream cleanup."""

from __future__ import annotations

import asyncio
import inspect
import tempfile
import threading
from collections.abc import AsyncGenerator, AsyncIterator, Callable

from aiohttp import web

from icaldav.webdav.engine.range import (
    RangeNotSatisfiableError,
    evaluate_if_range,
    format_content_range,
    format_unsatisfiable_content_range,
    parse_byte_range,
)
from icaldav.webdav.protocol import HttpHeader, HttpMethod
from icaldav.webdav.server.http import DavHttpError
from icaldav.webdav.store.types import ResourceMeta

REQUEST_XML_BODY_KEY: web.RequestKey[bytes] = web.RequestKey(
    "webdav_request_xml_body", bytes
)
REQUEST_XML_BODY_ERROR_KEY: web.RequestKey[BaseException] = web.RequestKey(
    "webdav_request_xml_body_error", BaseException
)
STREAM_CHUNK_SIZE = 65536
_IN_MEMORY_STAGE_LIMIT = 1024 * 1024


def _first_non_identity_encoding(request: web.Request) -> str | None:
    for raw in request.headers.getall(HttpHeader.CONTENT_ENCODING, []):
        for coding in raw.split(","):
            token = coding.strip().lower()
            if token and token != "identity":
                return token
    return None


def reject_non_identity_content_encoding(request: web.Request) -> None:
    """Reject any non-identity `Content-Encoding` header with `415 Unsupported Media Type`."""
    token = _first_non_identity_encoding(request)
    if token is not None:
        raise DavHttpError(
            415,
            f"Unsupported Media Type: Content-Encoding {token!r} is not supported",
        )


async def read_xml_request_body(request: web.Request) -> bytes:
    """Read and cache an XML body (or 413/415 error), rejecting compressed encodings."""
    if (cached_err := request.get(REQUEST_XML_BODY_ERROR_KEY)) is not None:
        raise cached_err
    if (cached := request.get(REQUEST_XML_BODY_KEY)) is not None:
        return cached
    try:
        reject_non_identity_content_encoding(request)
        body = await request.read()
    except (DavHttpError, web.HTTPRequestEntityTooLarge) as err:
        request[REQUEST_XML_BODY_ERROR_KEY] = err
        raise
    request[REQUEST_XML_BODY_KEY] = body
    return body


def resolve_byte_range(
    request: web.Request,
    meta: ResourceMeta,
    headers: dict[str, str],
) -> tuple[int, int, int, int]:
    """Return `(status, first, last, content_length)` for a `GET` or `HEAD` request."""
    total = meta.content_length
    if request.method == HttpMethod.HEAD:
        return 200, 0, total - 1, total
    range_hdr = request.headers.get(HttpHeader.RANGE)
    if range_hdr is None or not evaluate_if_range(
        request.headers.get(HttpHeader.IF_RANGE), meta.etag, meta.last_modified
    ):
        return 200, 0, total - 1, total
    try:
        parsed = parse_byte_range(range_hdr, total)
    except RangeNotSatisfiableError as err:
        err_headers = {
            k: v
            for k, v in headers.items()
            if k.lower() != HttpHeader.CONTENT_TYPE.lower()
        }
        err_headers[HttpHeader.CONTENT_RANGE] = format_unsatisfiable_content_range(
            total
        )
        raise DavHttpError(416, "Range Not Satisfiable", headers=err_headers) from err
    if parsed is None:
        return 200, 0, total - 1, total
    first, last = parsed
    headers[HttpHeader.CONTENT_RANGE] = format_content_range(first, last, total)
    return 206, first, last, last - first + 1


async def has_request_body(request: web.Request) -> bool:
    """Return `True` if `request` carries a non-identity `Content-Encoding` or any body byte."""
    return (
        _first_non_identity_encoding(request) is not None
        or (
            HttpHeader.TRANSFER_ENCODING not in request.headers
            and request.content_length is not None
            and request.content_length > 0
        )
        or bool(await request.content.read(1))
    )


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
        self._file: tempfile.SpooledTemporaryFile[bytes] = (
            tempfile.SpooledTemporaryFile(max_size=_IN_MEMORY_STAGE_LIMIT)
        )
        self._lock = threading.Lock()
        self._written = 0
        self._spilled = False
        self._closed = False

    @property
    def size(self) -> int:
        """Total bytes written to the staged upload."""
        return self._written

    def _write_sync(self, chunk: bytes) -> None:
        with self._lock:
            if not self._closed:
                self._file.write(chunk)

    def _seek_sync(self) -> bool:
        with self._lock:
            if self._closed:
                return False
            self._file.seek(0)
            return True

    def _read_sync(self) -> bytes:
        with self._lock:
            return b"" if self._closed else self._file.read(STREAM_CHUNK_SIZE)

    def _close_sync(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._file.close()

    async def write(self, chunk: bytes) -> None:
        self._written += len(chunk)
        if not self._spilled and self._written <= _IN_MEMORY_STAGE_LIMIT:
            if not self._closed:
                self._file.write(chunk)
            return
        self._spilled = True
        await asyncio.to_thread(self._write_sync, chunk)

    async def iter_chunks(self) -> AsyncGenerator[bytes]:
        if not self._spilled:
            if not self._closed and self._written:
                self._file.seek(0)
                yield self._file.read()
            return
        if not await asyncio.to_thread(self._seek_sync):
            return
        while chunk := await asyncio.to_thread(self._read_sync):
            yield chunk

    async def __aenter__(self) -> StagedUpload:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if not self._spilled:
            self._close_sync()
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
