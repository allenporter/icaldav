"""Thin ASGI 3.0 adapter wrapping `WebDavRouter` or `CalDavRouter`'s `aiohttp.web.Application`.

Allows mounting `WebDavRouter` or `CalDavRouter` in Starlette, FastAPI, or any
ASGI 3.0 server without duplicating WebDAV/CalDAV protocol logic or adding
runtime dependencies.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Awaitable, Callable, Mapping, MutableMapping
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from aiohttp import http_parser, streams, web
from aiohttp.abc import AbstractStreamWriter
from aiohttp.base_protocol import BaseProtocol
from aiohttp.web_protocol import RequestHandler
from multidict import CIMultiDict, CIMultiDictProxy, istr
from yarl import URL

from icaldav.webdav.engine.paths import normalize_base_path
from icaldav.webdav.protocol import HttpHeader, HttpMethod, MediaType
from icaldav.webdav.server.http import DEFAULT_MAX_XML_REQUEST_SIZE
from icaldav.webdav.server.streams import STREAM_CHUNK_SIZE

type AsgiScope = Mapping[str, Any]
type AsgiMessage = MutableMapping[str, Any]
type AsgiReceive = Callable[[], Awaitable[AsgiMessage]]
type AsgiSend = Callable[[AsgiMessage], Awaitable[None]]

_LOGGER = logging.getLogger(__name__)
_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")
# RFC 9110 §5.5 forbids CTLs except HTAB (\x09) in field values.
_INVALID_HEADER_VALUE_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_HTTP_VERSIONS: dict[str, http_parser.HttpVersion] = {
    "1.0": http_parser.HttpVersion10,
    "1.1": http_parser.HttpVersion11,
    "2": http_parser.HttpVersion(2, 0),
    "3": http_parser.HttpVersion(3, 0),
}
_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
# Omit framing-owned Date/Server so ASGI servers emit a single authoritative copy.
_STRIPPED_RESPONSE_HEADERS: frozenset[str] = _HOP_BY_HOP_HEADERS | {"date", "server"}
_STREAM_READER_LIMIT = 2 * STREAM_CHUNK_SIZE


class _RequestRejectedError(Exception):
    """Raised when an incoming ASGI HTTP scope violates HTTP framing or expectations."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


class _ClientDisconnectedError(ConnectionResetError):
    """Sentinel distinguishing ASGI `http.disconnect` from backend `ConnectionResetError`."""


class _AsgiRequestProtocol(RequestHandler):
    """Minimal protocol bridge providing StreamReader backpressure without a socket."""

    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        *,
        peername: str | tuple[str, int] | tuple[str, int, int, int] | None = None,
        sockname: str | tuple[str, int] | tuple[str, int, int, int] | None = None,
    ) -> None:
        # Skip RequestHandler.__init__ to avoid allocating an unused HTTP parser and logger.
        BaseProtocol.__init__(self, loop)
        # Pre-populate under_cached_property cache read by Request.__init__.
        self._cache = {"ssl_context": None, "peername": peername, "sockname": sockname}
        self._reading_resumed = asyncio.Event()
        self._reading_resumed.set()

    @property
    def connected(self) -> bool:
        return True

    def pause_reading(self) -> None:
        self._reading_paused = True
        self._reading_resumed.clear()

    def resume_reading(self, resume_parser: bool = True) -> None:
        del resume_parser
        self._reading_paused = False
        self._reading_resumed.set()

    async def wait_reading(self) -> None:
        await self._reading_resumed.wait()


class _LazyAsgiStreamReader(streams.StreamReader):
    """StreamReader that starts pumping ASGI `receive()` only on the first body read."""

    def __init__(
        self,
        protocol: _AsgiRequestProtocol,
        receive: AsgiReceive,
        *,
        limit: int,
        loop: asyncio.AbstractEventLoop,
    ) -> None:
        super().__init__(protocol, limit=limit, loop=loop)
        self._receive = receive
        self._asgi_protocol = protocol
        self._pump_task: asyncio.Task[None] | None = None

    async def _wait(self, func_name: str) -> None:
        if self._pump_task is None:
            self._pump_task = asyncio.create_task(
                _pump_request_body(self._receive, self, self._asgi_protocol)
            )
        await super()._wait(func_name)

    async def stop_pump(self) -> None:
        if self._pump_task is None:
            return
        task = self._pump_task
        self._pump_task = None
        if not task.done():
            task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


class _AsgiStreamWriter(AbstractStreamWriter):
    """Translate aiohttp `StreamResponse` writes directly into ASGI send events."""

    def __init__(self, send: AsgiSend) -> None:
        self._send = send
        self.length: int | None = 0
        self.output_size = 0
        self.buffer_size = 0
        self.started = False
        self.finished = False

    async def write_headers(self, status_line: str, headers: CIMultiDict[str]) -> None:
        if self.started:
            return
        status = int(status_line.split(" ", 2)[1])
        nominated = {
            token.strip().lower()
            for raw_conn in headers.getall(HttpHeader.CONNECTION, ())
            for token in raw_conn.split(",")
            if token.strip()
        }
        excluded = _STRIPPED_RESPONSE_HEADERS | nominated
        asgi_headers = [
            (key.lower().encode("latin-1"), value.encode("latin-1"))
            for key, value in headers.items()
            if key.lower() not in excluded
        ]
        self.started = True
        await self._send(
            {"type": "http.response.start", "status": status, "headers": asgi_headers}
        )

    async def _send_body(self, chunk: bytes, *, more_body: bool) -> None:
        self.output_size += len(chunk)
        await self._send(
            {"type": "http.response.body", "body": chunk, "more_body": more_body}
        )

    async def write(self, chunk: bytes | bytearray | memoryview) -> None:
        if not chunk or not self.started or self.finished:
            return
        await self._send_body(bytes(chunk), more_body=True)

    async def write_eof(self, chunk: bytes = b"") -> None:
        if not self.started or self.finished:
            return
        self.finished = True
        await self._send_body(bytes(chunk), more_body=False)

    async def drain(self) -> None:
        return

    def enable_chunking(self) -> None:
        return

    def enable_compression(
        self, encoding: str = "deflate", strategy: int | None = None
    ) -> None:
        del encoding, strategy


def _strip_wire_base_path(wire_path: str, base_path: str) -> str | None:
    """Strip normalized `base_path` at a decoded segment boundary, preserving tail encoding."""
    if not wire_path.startswith("/"):
        return None
    raw_segments = wire_path[1:].split("/")
    base_segments = base_path[1:].split("/")
    if len(raw_segments) < len(base_segments):
        return None
    decoded_prefix: list[str] = []
    for seg in raw_segments[: len(base_segments)]:
        try:
            decoded_prefix.append(unquote(seg, errors="strict"))
        except UnicodeDecodeError:
            return None
    if decoded_prefix != base_segments:
        return None
    remaining = raw_segments[len(base_segments) :]
    return "/" + "/".join(remaining)


def _extract_wire_path(scope: AsgiScope) -> tuple[str, str]:
    """Return `(wire_path, query)` preserving percent-encoding when `raw_path` is present."""
    raw_path_bytes = scope.get("raw_path")
    embedded_query = ""
    if raw_path_bytes is not None:
        wire_path = raw_path_bytes.decode("latin-1")
        if "?" in wire_path:
            wire_path, embedded_query = wire_path.split("?", 1)
    else:
        wire_path = quote(scope.get("path", ""), safe="/:@!$&'()*+,;=-._~")
    query_bytes = scope.get("query_string", b"")
    query = query_bytes.decode("latin-1") if query_bytes else embedded_query
    return wire_path, query


def _resolve_mount_paths(
    wire_path: str, base_path: str, root_path: str, method: str
) -> tuple[str, str]:
    """Return `(full_wire_path, router_path)` handling `OPTIONS *` and `base_path` mounts."""
    if method == HttpMethod.OPTIONS and wire_path == "*":
        return "*", "/"
    if not base_path:
        return wire_path, wire_path
    # Prefer non-stripping match (Starlette Mount leaves root_path prefixed in path).
    stripped = _strip_wire_base_path(wire_path, base_path)
    if stripped is not None:
        return wire_path, stripped
    if root_path.rstrip("/") == base_path and (
        wire_path == "" or wire_path.startswith("/")
    ):
        return f"{base_path}{wire_path}", wire_path or "/"
    return wire_path, wire_path


def _build_paths(scope: AsgiScope, base_path: str, method: str) -> tuple[str, URL]:
    """Return `(raw_target, rel_url)` preserving wire path bytes and mount routing."""
    wire_path, query = _extract_wire_path(scope)
    full_wire_path, router_path = _resolve_mount_paths(
        wire_path, base_path, scope.get("root_path", ""), method
    )
    full_target = f"{full_wire_path}?{query}" if query else full_wire_path
    # Keep malformed or scheme-relative targets on URL("/") so middleware inspects raw_path.
    if not router_path.startswith("/") or router_path.startswith("//"):
        return full_target, URL("/")
    router_target = f"{router_path}?{query}" if query else router_path
    try:
        rel_url = URL(router_target, encoded=True)
    except ValueError:
        rel_url = URL("/")
    return full_target, rel_url


def _format_fallback_host(scope: AsgiScope, scheme: str) -> str | None:
    server = scope.get("server")
    if not server:
        return None
    srv_host, srv_port = server
    bracketed = (
        f"[{srv_host}]"
        if ":" in srv_host and not srv_host.startswith("[")
        else srv_host
    )
    default_port = 443 if scheme == "https" else 80
    if srv_port is None or srv_port == default_port:
        return bracketed
    return f"{bracketed}:{srv_port}"


def _validate_host_header(value: str) -> None:
    """Reject malformed `Host` headers including userinfo, whitespace, or invalid ports."""
    if (
        not value
        or any(ch.isspace() for ch in value)
        or any(ch in value for ch in "@/\\?#")
        or value.endswith(":")
    ):
        raise _RequestRejectedError(400, "Invalid Host header")
    try:
        parsed = urlsplit(f"http://{value}")
        _ = parsed.port
    except ValueError as err:
        raise _RequestRejectedError(400, "Invalid Host header") from err
    if (
        not parsed.hostname
        or parsed.netloc != value
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
    ):
        raise _RequestRejectedError(400, "Invalid Host header")


def _validate_framing_headers(
    headers: CIMultiDict[str], version: http_parser.HttpVersion
) -> bool:
    """Reject smuggling/invalid framing headers and return whether body is chunked."""
    host_values = headers.getall(HttpHeader.HOST, ())
    if len(host_values) > 1:
        raise _RequestRejectedError(400, "Duplicate Host header")
    if host_values:
        _validate_host_header(host_values[0])
    if len(headers.getall(HttpHeader.CONTENT_TYPE, ())) > 1:
        raise _RequestRejectedError(400, "Duplicate Content-Type header")

    cl_values = headers.getall(HttpHeader.CONTENT_LENGTH, ())
    te_values = headers.getall(HttpHeader.TRANSFER_ENCODING, ())
    if cl_values and te_values:
        raise _RequestRejectedError(
            400, "Cannot combine Transfer-Encoding and Content-Length"
        )
    # Transfer-Encoding is forbidden in HTTP/1.0 (RFC 9112), HTTP/2 (RFC 9113), and HTTP/3 (RFC 9114).
    if te_values and version != http_parser.HttpVersion11:
        raise _RequestRejectedError(
            400, "Transfer-Encoding is only allowed in HTTP/1.1"
        )
    if len(cl_values) > 1:
        raise _RequestRejectedError(400, "Duplicate Content-Length header")
    if cl_values and not _ASCII_DIGITS_RE.fullmatch(cl_values[0].strip()):
        raise _RequestRejectedError(400, "Invalid Content-Length header")

    te_tokens = {
        tok.strip().lower()
        for raw_te in te_values
        for tok in raw_te.split(",")
        if tok.strip()
    }
    return "chunked" in te_tokens


def _build_headers_and_framing(
    scope: AsgiScope,
    version: http_parser.HttpVersion,
    scheme: str,
) -> tuple[CIMultiDictProxy[str], tuple[tuple[bytes, bytes], ...], str | None, bool]:
    """Validate HTTP framing headers and build aiohttp header containers."""
    headers: CIMultiDict[str] = CIMultiDict()
    raw_headers: list[tuple[bytes, bytes]] = []
    for name_bytes, value_bytes in scope.get("headers", ()):
        name = name_bytes.decode("latin-1")
        value = value_bytes.decode("latin-1")
        if not _TOKEN_RE.fullmatch(name) or _INVALID_HEADER_VALUE_RE.search(value):
            raise _RequestRejectedError(400, "Invalid HTTP header")
        headers.add(istr(name), value)
        raw_headers.append((name_bytes, value_bytes))

    chunked = _validate_framing_headers(headers, version)

    expect_values = headers.getall(HttpHeader.EXPECT, ())
    if expect_values:
        if any(val.strip().lower() != "100-continue" for val in expect_values):
            raise _RequestRejectedError(417, "Expectation Failed")
        # ASGI servers handle 100-continue; passing it into aiohttp writes raw bytes before headers.
        del headers[HttpHeader.EXPECT]
        raw_headers = [(k, v) for k, v in raw_headers if k.lower() != b"expect"]

    host = None if HttpHeader.HOST in headers else _format_fallback_host(scope, scheme)
    return CIMultiDictProxy(headers), tuple(raw_headers), host, chunked


async def _send_plain_response(send: AsgiSend, status: int, body: bytes) -> None:
    headers = [
        (b"content-type", f"{MediaType.TEXT_PLAIN}; charset=utf-8".encode("latin-1")),
        (b"content-length", str(len(body)).encode("latin-1")),
    ]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


async def _pump_request_body(
    receive: AsgiReceive,
    reader: streams.StreamReader,
    protocol: _AsgiRequestProtocol,
) -> None:
    try:
        while True:
            await protocol.wait_reading()
            message = await receive()
            msg_type = message.get("type")
            if msg_type == "http.disconnect":
                reader.set_exception(_ClientDisconnectedError("Client disconnected"))
                return
            if msg_type != "http.request":
                continue
            body = message.get("body", b"")
            if body:
                reader.feed_data(body)
            if not message.get("more_body", False):
                # Stop reading immediately so a later disconnect cannot poison a complete body.
                reader.feed_eof()
                return
    except Exception as exc:
        reader.set_exception(exc)


class AsgiApp:
    """ASGI 3.0 callable wrapping an `aiohttp.web.Application`.

    Supports the ASGI `lifespan` and `http` protocols. Because Starlette and
    FastAPI `Mount` do not always forward lifespan events to mounted sub-apps,
    startup runs lazily on the first HTTP request if lifespan startup has not
    already run; host applications that omit forwarded lifespan MUST still call
    `await asgi_app.cleanup()` during shutdown so backing stores are closed.

    When `scope["raw_path"]` is absent, percent-encoded path distinctions
    already decoded into `scope["path"]` by the server cannot be recovered.
    """

    def __init__(
        self,
        app: web.Application,
        *,
        base_path: str = "",
        client_max_size: int = DEFAULT_MAX_XML_REQUEST_SIZE,
    ) -> None:
        if client_max_size <= 0:
            raise ValueError(
                f"client_max_size must be a positive integer, got {client_max_size!r}"
            )
        self._app = app
        self._base_path = normalize_base_path(base_path)
        self._client_max_size = client_max_size
        self._lifecycle_lock = asyncio.Lock()
        self._started = False
        self._failed = False
        self._closed = False

    async def startup(self) -> None:
        """Freeze and start the wrapped `aiohttp.web.Application` (idempotent)."""
        async with self._lifecycle_lock:
            if self._failed:
                raise RuntimeError("AsgiApp failed during startup")
            if self._closed:
                raise RuntimeError("AsgiApp has already been cleaned up")
            if self._started:
                return
            try:
                if not self._app.frozen:
                    self._app.freeze()
                await self._app.startup()
            except BaseException:
                self._failed = True
                self._closed = True
                try:
                    await self._app.cleanup()
                except Exception:
                    _LOGGER.exception("Error cleaning up after failed ASGI startup")
                raise
            self._started = True

    async def cleanup(self) -> None:
        """Shut down and clean up the wrapped `aiohttp.web.Application` (idempotent)."""
        async with self._lifecycle_lock:
            if self._closed:
                return
            self._closed = True
            if self._started:
                try:
                    await self._app.shutdown()
                finally:
                    await self._app.cleanup()

    async def __call__(
        self, scope: AsgiScope, receive: AsgiReceive, send: AsgiSend
    ) -> None:
        scope_type = scope.get("type")
        if scope_type == "lifespan":
            await self._handle_lifespan(receive, send)
            return
        if scope_type == "http":
            await self.startup()
            await self._handle_http(scope, receive, send)
            return
        raise NotImplementedError(f"Unsupported ASGI scope type: {scope_type!r}")

    async def _handle_lifespan(self, receive: AsgiReceive, send: AsgiSend) -> None:
        while True:
            message = await receive()
            msg_type = message.get("type")
            if msg_type == "lifespan.startup":
                try:
                    await self.startup()
                except Exception as exc:
                    await send({"type": "lifespan.startup.failed", "message": str(exc)})
                    return
                await send({"type": "lifespan.startup.complete"})
            elif msg_type == "lifespan.shutdown":
                try:
                    await self.cleanup()
                except Exception as exc:
                    await send(
                        {"type": "lifespan.shutdown.failed", "message": str(exc)}
                    )
                    return
                await send({"type": "lifespan.shutdown.complete"})
                return

    def _build_request(
        self,
        scope: AsgiScope,
        receive: AsgiReceive,
        writer: _AsgiStreamWriter,
    ) -> tuple[web.Request, _LazyAsgiStreamReader]:
        raw_method = scope.get("method")
        if (
            not isinstance(raw_method, str)
            or not raw_method
            or not _TOKEN_RE.fullmatch(raw_method)
        ):
            raise _RequestRejectedError(400, "Invalid HTTP method")
        # Cython RawRequestMessage requires exact str rather than StrEnum subclasses.
        method = str(raw_method)
        scheme = scope.get("scheme", "http")
        if scheme not in ("http", "https"):
            raise _RequestRejectedError(400, "Invalid URL scheme")
        raw_version = scope.get("http_version", "1.1")
        version = _HTTP_VERSIONS.get(raw_version)
        if version is None:
            raise _RequestRejectedError(
                400, f"Unsupported HTTP version: {raw_version!r}"
            )

        headers, raw_headers, host, chunked = _build_headers_and_framing(
            scope, version, scheme
        )
        full_target, rel_url = _build_paths(scope, self._base_path, method)
        message = http_parser.RawRequestMessage(
            method,
            full_target,
            version,
            headers,
            raw_headers,
            False,
            None,
            False,
            chunked,
            rel_url,
        )
        loop = asyncio.get_running_loop()
        task = asyncio.current_task(loop)
        assert task is not None
        client, server = scope.get("client"), scope.get("server")
        protocol = _AsgiRequestProtocol(
            loop,
            peername=tuple(client) if client else None,
            sockname=tuple(server) if server else None,
        )
        reader = _LazyAsgiStreamReader(
            protocol, receive, limit=_STREAM_READER_LIMIT, loop=loop
        )
        request = web.Request(
            message,
            reader,
            protocol,
            writer,
            task,
            loop,
            client_max_size=self._client_max_size,
            scheme=scheme,
            host=host,
            remote=client[0] if client else None,
        )
        return request, reader

    async def _dispatch_request(self, request: web.Request) -> None:
        try:
            resp = await self._app._handle(request)
        except web.HTTPException as exc:
            resp = exc
        if not resp.prepared:
            await resp.prepare(request)
        await resp.write_eof()

    async def _handle_http(
        self, scope: AsgiScope, receive: AsgiReceive, send: AsgiSend
    ) -> None:
        writer = _AsgiStreamWriter(send)
        try:
            request, reader = self._build_request(scope, receive, writer)
        except _RequestRejectedError as exc:
            await _send_plain_response(
                send, exc.status, f"HTTP {exc.status}: {exc.detail}".encode()
            )
            return

        try:
            await self._dispatch_request(request)
        except _ClientDisconnectedError:
            return
        except Exception:
            if writer.started:
                raise
            _LOGGER.exception("Unhandled error in ASGI adapter")
            await _send_plain_response(send, 500, b"Internal Server Error")
        finally:
            await reader.stop_pump()


__all__ = ["AsgiApp", "AsgiMessage", "AsgiReceive", "AsgiScope", "AsgiSend"]
