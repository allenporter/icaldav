"""Unit and loopback tests for `icaldav.webdav.client.WebDavClient`."""

from __future__ import annotations

import asyncio
import math
import ssl
import subprocess
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any
from unittest.mock import AsyncMock, patch

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from aiohttp.typedefs import Handler

from icaldav.client.exceptions import (
    CalDavAuthError,
    CalDavError,
    CalDavLockError,
    CalDavMultiStatusError,
    CalDavNeedPrivilegesError,
    CalDavPreconditionError,
    CalDavPropfindDepthError,
    CalDavProtectedPropertyError,
    CalDavRedirectError,
    CalDavResponseTooLargeError,
    CalDavSyncTokenError,
    CalDavUnsupportedReportError,
)
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.webdav.client import OptionsResult, RetryPolicy, WebDavClient
from icaldav.webdav.client.auth import AuthProvider, BasicAuth, BearerAuth, DigestAuth
from icaldav.webdav.client.exceptions import (
    WebDavAuthError,
    WebDavError,
    WebDavLockError,
    WebDavMkcolError,
    WebDavMultiStatusError,
    WebDavNeedPrivilegesError,
    WebDavPreconditionError,
    WebDavPropfindDepthError,
    WebDavProtectedPropertyError,
    WebDavRedirectError,
    WebDavResponseTooLargeError,
    WebDavSyncTokenError,
    WebDavUnsupportedReportError,
)
from icaldav.webdav.client.lock import LockResult, validate_lock_timeout
from icaldav.webdav.client.redirects import (
    _prepare_redirect_hop,
    _RedirectScope,
    is_same_or_trusted_origin,
    resolve_http_location,
    url_origin,
)
from icaldav.webdav.client.transport import DEFAULT_HTTP_TIMEOUT, parse_retry_after
from icaldav.webdav.protocol import (
    DAV,
    DavError,
    DavProp,
    DavTag,
    Depth,
    LockScope,
    LockType,
    Overwrite,
)
from icaldav.webdav.server.router import WebDavRouter
from icaldav.webdav.server.router import create_app as create_webdav_app
from icaldav.webdav.store import MemoryPropertyStore, WebDavStorage
from icaldav.webdav.store.memory import MemoryWebDavStore
from icaldav.webdav.store.types import CollectionPath, PropertyTag
from icaldav.webdav.xml.error import (
    MultiStatusErrorEntry,
    MultiStatusErrorItem,
    build_dav_error_xml,
    build_error_multistatus_xml,
    build_need_privileges_xml,
)
from icaldav.webdav.xml.lock import (
    LockEntry,
    build_lock_request_xml,
    parse_lock_response_xml,
)
from tests.webdav.conftest import AiohttpClientFactory, WebDavTestClient

type WebDavClientFactory = Callable[
    ..., Awaitable[tuple[WebDavClient, WebDavTestClient]]
]


@pytest.fixture
async def serve_app(
    aiohttp_client: AiohttpClientFactory,
) -> AsyncGenerator[WebDavClientFactory]:
    """Mount an aiohttp app and return `(WebDavClient, TestClient)` closed on teardown."""
    async with AsyncExitStack() as stack:

        async def _factory(
            app: web.Application, **client_kwargs: Any
        ) -> tuple[WebDavClient, WebDavTestClient]:
            http = await aiohttp_client(app)
            client = await stack.enter_async_context(
                WebDavClient(session=http.session, **client_kwargs)
            )
            return client, http

        yield _factory


_SAMPLE_LOCK_PROP_XML = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<d:prop xmlns:d="DAV:">'
    b"  <d:lockdiscovery>"
    b"    <d:activelock>"
    b"      <d:lockscope><d:shared/></d:lockscope>"
    b"      <d:locktype><d:write/></d:locktype>"
    b"      <d:depth>0</d:depth>"
    b"      <d:timeout>Second-120</d:timeout>"
    b"      <d:locktoken><d:href>urn:uuid:11111111-1111-1111-1111-111111111111</d:href></d:locktoken>"
    b"      <d:lockroot><d:href>/doc.txt</d:href></d:lockroot>"
    b"    </d:activelock>"
    b"    <d:activelock>"
    b"      <d:lockscope><d:shared/></d:lockscope>"
    b"      <d:locktype><d:write/></d:locktype>"
    b"      <d:depth>infinity</d:depth>"
    b'      <d:owner xml:lang="en"><d:href>mailto:alice@example.com</d:href></d:owner>'
    b"      <d:timeout>Infinite</d:timeout>"
    b"      <d:locktoken><d:href>urn:uuid:22222222-2222-2222-2222-222222222222</d:href></d:locktoken>"
    b"      <d:lockroot><d:href>/doc.txt</d:href></d:lockroot>"
    b"    </d:activelock>"
    b"  </d:lockdiscovery>"
    b"</d:prop>"
)


async def _chunked_bytes(parts: tuple[bytes, ...]) -> AsyncIterator[bytes]:
    for part in parts:
        yield part


def test_caldav_exception_aliases_match_webdav() -> None:
    """CalDAV client exceptions are direct aliases for WebDAV client exceptions."""
    assert CalDavError is WebDavError
    assert CalDavAuthError is WebDavAuthError
    assert CalDavLockError is WebDavLockError
    assert CalDavMultiStatusError is WebDavMultiStatusError
    assert CalDavNeedPrivilegesError is WebDavNeedPrivilegesError
    assert CalDavPreconditionError is WebDavPreconditionError
    assert CalDavPropfindDepthError is WebDavPropfindDepthError
    assert CalDavProtectedPropertyError is WebDavProtectedPropertyError
    assert CalDavRedirectError is WebDavRedirectError
    assert CalDavResponseTooLargeError is WebDavResponseTooLargeError
    assert CalDavSyncTokenError is WebDavSyncTokenError
    assert CalDavUnsupportedReportError is WebDavUnsupportedReportError


async def test_open_get_streams_full_and_204_empty_response(
    serve_app: WebDavClientFactory,
) -> None:
    """open_get streams multi-chunk 200 bodies and accepts 204 for empty resources."""

    async def handle_get(request: web.Request) -> web.StreamResponse:
        if request.path == "/empty":
            return web.Response(status=204, headers={"ETag": 'W/"e0"'})
        resp = web.StreamResponse(
            status=200,
            headers={"ETag": '"abc"', "Content-Type": "application/octet-stream"},
        )
        await resp.prepare(request)
        await resp.write(b"hello ")
        await resp.write(b"world")
        await resp.write_eof()
        return resp

    app = web.Application()
    app.router.add_get("/file", handle_get)
    app.router.add_get("/empty", handle_get)

    client, http = await serve_app(app)
    async with client.open_get(str(http.make_url("/file"))) as res:
        body = b"".join([chunk async for chunk in res.stream])
        assert res.status == 200
        assert res.etag == "abc"
        assert res.content_type == "application/octet-stream"
        assert body == b"hello world"

    async with client.open_get(str(http.make_url("/empty"))) as empty_res:
        empty_body = b"".join([chunk async for chunk in empty_res.stream])
        assert empty_res.status == 204
        assert empty_res.etag == 'W/"e0"'
        assert empty_body == b""


async def test_open_get_byte_range_behavior(serve_app: WebDavClientFactory) -> None:
    """open_get translates half-open [start, end) to inclusive HTTP Range headers."""
    seen_ranges: list[str | None] = []

    async def handle_get(request: web.Request) -> web.Response:
        seen_ranges.append(request.headers.get("Range"))
        if request.path == "/partial":
            return web.Response(
                status=206,
                body=b"cdef",
                headers={"Content-Range": "bytes 2-5/10", "ETag": '"r1"'},
            )
        return web.Response(status=200, body=b"0123456789")

    app = web.Application()
    app.router.add_get("/partial", handle_get)
    app.router.add_get("/full", handle_get)

    client, http = await serve_app(app)
    async with client.open_get(
        str(http.make_url("/full")), byte_range=(0, None)
    ) as res0:
        assert res0.status == 200
        assert b"".join([c async for c in res0.stream]) == b"0123456789"

    async with client.open_get(
        str(http.make_url("/partial")), byte_range=(2, 6)
    ) as res_part:
        assert res_part.status == 206
        assert res_part.content_range == "bytes 2-5/10"
        assert b"".join([c async for c in res_part.stream]) == b"cdef"

    async with client.open_get(
        str(http.make_url("/full")), byte_range=(1, None)
    ) as res_ignored:
        assert res_ignored.status == 200
        assert res_ignored.content_range is None

    assert seen_ranges == [None, "bytes=2-5", "bytes=1-"]


async def test_open_get_accepts_206_when_range_passed_in_headers(
    serve_app: WebDavClientFactory,
) -> None:
    """open_get accepts 206 Partial Content when Range is passed via headers."""

    async def handle_get(_request: web.Request) -> web.Response:
        return web.Response(
            status=206, body=b"cd", headers={"Content-Range": "bytes 2-3/10"}
        )

    app = web.Application()
    app.router.add_get("/part", handle_get)

    client, http = await serve_app(app)
    url = str(http.make_url("/part"))
    async with client.open_get(url, headers={"range": "bytes=2-3"}) as res:
        assert res.status == 206
        assert res.content_range == "bytes 2-3/10"
        assert b"".join([c async for c in res.stream]) == b"cd"


@pytest.mark.parametrize("bad_range", [(-1, 5), (5, 2), (2, 2), (-1, None)])
async def test_open_get_rejects_invalid_byte_range(
    bad_range: tuple[int, int | None],
) -> None:
    """open_get rejects negative starts or empty/inverted half-open ranges."""
    async with WebDavClient() as client:
        with pytest.raises(ValueError):
            async with client.open_get("http://example.com/file", byte_range=bad_range):
                pass


async def test_put_stream_chunked_and_content_length_and_preconditions(
    serve_app: WebDavClientFactory,
) -> None:
    """put_stream supports async streams with or without Content-Length and sends headers."""
    captured: list[tuple[bytes, str | None, str | None, str | None, str | None]] = []

    async def handle_put(request: web.Request) -> web.Response:
        body = await request.read()
        captured.append(
            (
                body,
                request.headers.get("Content-Length"),
                request.headers.get("Transfer-Encoding"),
                request.headers.get("If-Match"),
                request.headers.get("If"),
            )
        )
        return web.Response(status=201, headers={"ETag": 'W/"put-1"'})

    app = web.Application()
    app.router.add_put("/item", handle_put)

    client, http = await serve_app(app)
    url = str(http.make_url("/item"))
    etag1 = await client.put_stream(
        url,
        _chunked_bytes((b"abc", b"def")),
        content_type="text/plain",
    )
    etag2 = await client.put_stream(
        url,
        _chunked_bytes((b"12", b"345")),
        content_type="text/plain",
        content_length=5,
        etag="prev",
        if_header="(<urn:uuid:abc>)",
    )

    assert etag1 == 'W/"put-1"'
    assert etag2 == 'W/"put-1"'
    assert captured[0] == (b"abcdef", None, "chunked", None, None)
    assert captured[1] == (b"12345", "5", None, '"prev"', "(<urn:uuid:abc>)")


async def test_put_stream_rejects_negative_and_mismatched_content_length() -> None:
    """put_stream rejects negative content_length and mismatched bytes lengths."""
    async with WebDavClient() as client:
        with pytest.raises(ValueError, match="non-negative"):
            await client.put_stream("http://example.com/file", b"x", content_length=-1)
        with pytest.raises(ValueError, match="does not match"):
            await client.put_stream(
                "http://example.com/file", b"hello", content_length=10
            )


async def test_put_stream_preserves_caller_content_type_header(
    serve_app: WebDavClientFactory,
) -> None:
    """put_stream keeps caller headers['Content-Type'] when content_type is omitted."""
    seen_content_types: list[str | None] = []

    async def handle_put(request: web.Request) -> web.Response:
        seen_content_types.append(request.headers.get("Content-Type"))
        return web.Response(status=204)

    app = web.Application()
    app.router.add_put("/item", handle_put)

    client, http = await serve_app(app)
    url = str(http.make_url("/item"))
    await client.put_stream(url, b"hi", headers={"content-type": "text/custom"})
    await client.put_stream(url, b"hi")

    assert seen_content_types == ["text/custom", "application/octet-stream"]


async def test_mkcol_and_namespace_methods_pass_preconditions(
    serve_app: WebDavClientFactory,
) -> None:
    """mkcol, copy, move, delete, and proppatch send expected HTTP methods and If headers."""
    seen: list[tuple[str, str | None, str | None, bytes]] = []

    async def handle(request: web.Request) -> web.Response:
        seen.append(
            (
                request.method,
                request.headers.get("If"),
                request.headers.get("Content-Type"),
                await request.read(),
            )
        )
        if request.method == "MKCOL":
            return web.Response(status=201)
        if request.method == "COPY":
            return web.Response(status=201)
        if request.method == "MOVE":
            return web.Response(status=204)
        if request.method == "DELETE":
            return web.Response(status=204)
        return web.Response(
            status=207,
            body=(
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<d:multistatus xmlns:d="DAV:">'
                b"  <d:response><d:href>/a</d:href>"
                b"    <d:propstat><d:prop><d:displayname/></d:prop>"
                b"      <d:status>HTTP/1.1 200 OK</d:status></d:propstat>"
                b"  </d:response></d:multistatus>"
            ),
            content_type="application/xml",
        )

    app = web.Application()
    app.router.add_route("*", "/a", handle)

    client, http = await serve_app(app)
    url = str(http.make_url("/a"))
    assert (
        await client.mkcol(
            url,
            body=b"<x/>",
            content_type="application/xml",
            if_header="(<urn:uuid:1>)",
        )
        == 201
    )
    assert (
        await client.copy_resource(url, "/b", if_header="</b/> (<urn:uuid:2>)") == 201
    )
    assert (
        await client.move_resource(url, "/c", if_header="</c/> (<urn:uuid:3>)") == 204
    )
    await client.delete_resource(url, if_header="(<urn:uuid:4>)")
    statuses = await client.proppatch(
        url,
        set_props={PropertyTag(DAV, "displayname"): "Name"},
        if_header="(<urn:uuid:5>)",
    )

    assert statuses == {PropertyTag(DAV, "displayname"): 200}
    assert seen[0] == ("MKCOL", "(<urn:uuid:1>)", "application/xml", b"<x/>")
    assert seen[1][0:2] == ("COPY", "</b/> (<urn:uuid:2>)")
    assert seen[2][0:2] == ("MOVE", "</c/> (<urn:uuid:3>)")
    assert seen[3][0:2] == ("DELETE", "(<urn:uuid:4>)")
    assert seen[4][0:2] == ("PROPPATCH", "(<urn:uuid:5>)")


@pytest.mark.parametrize(
    ("method", "invoke", "expected_depth", "expected_overwrite", "expected_status"),
    [
        (
            "COPY",
            lambda c, u: c.copy_collection(
                u,
                "/dst/",
                depth=Depth.INFINITY,
                overwrite=Overwrite.TRUE,
                if_header="</dst/> (<urn:uuid:9>)",
            ),
            "infinity",
            "T",
            201,
        ),
        (
            "COPY",
            lambda c, u: c.copy_collection(
                u,
                "/dst/",
                depth=Depth.ZERO,
                overwrite=Overwrite.FALSE,
                if_header="</dst/> (<urn:uuid:9>)",
            ),
            "0",
            "F",
            204,
        ),
        (
            "MOVE",
            lambda c, u: c.move_collection(
                u,
                "/dst/",
                overwrite=Overwrite.FALSE,
                if_header="</dst/> (<urn:uuid:9>)",
            ),
            "infinity",
            "F",
            204,
        ),
    ],
)
async def test_collection_copymove_sends_depth_overwrite_and_if_headers(
    method: str,
    invoke: Callable[[WebDavClient, str], Awaitable[int]],
    expected_depth: str,
    expected_overwrite: str,
    expected_status: int,
) -> None:
    """copy_collection and move_collection send Destination, Depth, Overwrite, and If headers."""
    seen: dict[str, str | None] = {}

    async def handle(request: web.Request) -> web.Response:
        seen["method"] = request.method
        seen["destination"] = request.headers.get("Destination")
        seen["depth"] = request.headers.get("Depth")
        seen["overwrite"] = request.headers.get("Overwrite")
        seen["if"] = request.headers.get("If")
        return web.Response(status=expected_status)

    async with _webdav_client(handle, method=method, path="/src/") as (
        client,
        url,
        _,
    ):
        status = await invoke(client, url)

    assert status == expected_status
    assert seen == {
        "method": method,
        "destination": "/dst/",
        "depth": expected_depth,
        "overwrite": expected_overwrite,
        "if": "</dst/> (<urn:uuid:9>)",
    }


async def test_copy_collection_rejects_depth_one() -> None:
    """copy_collection rejects Depth.ONE before sending a request."""
    async with WebDavClient() as client:
        with pytest.raises(ValueError, match="Depth"):
            await client.copy_collection(
                "http://example.com/src/", "http://example.com/dst/", depth=Depth.ONE
            )


@pytest.mark.parametrize(
    ("method", "invoke"),
    [
        ("COPY", lambda c, u: c.copy_collection(u, "/dst/")),
        ("MOVE", lambda c, u: c.move_collection(u, "/dst/")),
        ("COPY", lambda c, u: c.copy_resource(u, "/dst/")),
        ("MOVE", lambda c, u: c.move_resource(u, "/dst/")),
    ],
)
async def test_copymove_raises_multistatus_error_on_207(
    method: str, invoke: Callable[[WebDavClient, str], Awaitable[int]]
) -> None:
    """COPY and MOVE raise WebDavMultiStatusError with parsed per-href errors on HTTP 207."""
    body = build_error_multistatus_xml(
        [
            MultiStatusErrorEntry(
                href="/dst/item.ics",
                status_code=423,
                lock_token_hrefs=("/dst/item.ics",),
            )
        ]
    )

    async def handle(_request: web.Request) -> web.Response:
        return web.Response(status=207, body=body, content_type="application/xml")

    async with _webdav_client(handle, method=method, path="/src/") as (
        client,
        url,
        _,
    ):
        with pytest.raises(WebDavMultiStatusError) as exc_info:
            await invoke(client, url)

    err = exc_info.value
    assert err.status == 207
    assert err.url == url
    assert len(err.errors) == 1
    assert isinstance(err.errors[0], MultiStatusErrorItem)
    assert err.errors[0].href == "/dst/item.ics"
    assert err.errors[0].status == 423
    assert err.errors[0].conditions[0].tag == PropertyTag(DAV, "lock-token-submitted")
    assert err.errors[0].conditions[0].hrefs == ("/dst/item.ics",)
    assert "/dst/item.ics (423)" in str(err)


async def test_copy_collection_raises_on_malformed_207_body() -> None:
    """copy_collection still raises WebDavMultiStatusError when the 207 body is non-XML."""

    async def handle_207(_request: web.Request) -> web.Response:
        return web.Response(status=207, body=b"not xml")

    async with _webdav_client(handle_207, method="COPY", path="/src/") as (
        client,
        url,
        _,
    ):
        with pytest.raises(WebDavMultiStatusError, match="no error details") as exc_207:
            await client.copy_collection(url, "/dst/")
    assert exc_207.value.errors == ()


async def test_copy_collection_rejects_unexpected_200_status() -> None:
    """copy_collection rejects non-RFC 4918 HTTP 200 responses."""

    async def handle_200(_request: web.Request) -> web.Response:
        return web.Response(status=200)

    async with _webdav_client(handle_200, method="COPY", path="/src/") as (
        client,
        url,
        _,
    ):
        with pytest.raises(aiohttp.ClientResponseError) as exc_200:
            await client.copy_collection(url, "/dst/")
    assert exc_200.value.status == 200


def test_multistatus_error_truncates_large_summary() -> None:
    """WebDavMultiStatusError caps its message summary while keeping every item on errors."""
    items = [MultiStatusErrorItem(href=f"/d/{i}", status=423) for i in range(7)]
    err = WebDavMultiStatusError("http://example.com/src/", 207, items)
    assert len(err.errors) == 7
    assert "/d/0 (423)" in str(err)
    assert "/d/4 (423)" in str(err)
    assert "/d/5 (423)" not in str(err)
    assert "(+2 more)" in str(err)


async def test_lock_refresh_unlock_loopback_against_server(
    serve_app: WebDavClientFactory,
) -> None:
    """WebDavClient LOCK, refresh_lock, and UNLOCK work end-to-end against create_app."""
    store = MemoryStore()
    await store.create_collection("/work")
    app = create_app(store, default_user="user")

    client, http = await serve_app(app)
    url = str(http.make_url("/work/"))
    created = await client.lock(
        url,
        scope=LockScope.EXCLUSIVE,
        depth=Depth.INFINITY,
        timeout="Second-300",
        owner="user",
    )
    assert isinstance(created, LockResult)
    assert created.status == 200
    assert created.token.startswith("urn:uuid:")
    assert created.active_lock is not None
    assert created.active_lock.scope == "exclusive"

    refreshed = await client.refresh_lock(url, created.token, timeout="Second-600")
    assert refreshed.status == 200
    assert refreshed.token == created.token
    assert refreshed.active_lock is not None

    await client.unlock(url, created.token)


async def test_lock_selects_matching_shared_lock_and_handles_201(
    serve_app: WebDavClientFactory,
) -> None:
    """lock() returns Lock-Token header match among multiple active locks and accepts 201."""
    expected_token = "urn:uuid:22222222-2222-2222-2222-222222222222"

    async def handle_lock(request: web.Request) -> web.Response:
        if request.headers.get("If"):
            assert await request.read() == b""
            assert "Depth" not in request.headers
            assert "Content-Type" not in request.headers
            return web.Response(
                status=200, body=_SAMPLE_LOCK_PROP_XML, content_type="application/xml"
            )
        return web.Response(
            status=201,
            body=_SAMPLE_LOCK_PROP_XML,
            content_type="application/xml",
            headers={"Lock-Token": f"<{expected_token}>"},
        )

    app = web.Application()
    app.router.add_route("LOCK", "/doc.txt", handle_lock)

    client, http = await serve_app(app)
    url = str(http.make_url("/doc.txt"))
    result = await client.lock(url, scope=LockScope.SHARED, depth=Depth.ZERO)
    assert result.status == 201
    assert result.token == expected_token
    assert len(result.locks) == 2
    assert result.active_lock is not None
    assert result.active_lock.depth == "infinity"
    assert result.active_lock.owner_xml == (
        '<d:owner xmlns:d="DAV:" xml:lang="en">'
        "<d:href>mailto:alice@example.com</d:href></d:owner>"
    )
    assert not result.active_lock.owner_xml.startswith("\x00")

    refreshed = await client.refresh_lock(url, expected_token, timeout="Infinite")
    assert refreshed.token == expected_token


async def test_lock_rejects_207_multistatus_and_missing_lock_token(
    serve_app: WebDavClientFactory,
) -> None:
    """lock() raises on 207 partial failure and on missing Lock-Token header."""

    async def handle_207(_request: web.Request) -> web.Response:
        return web.Response(status=207, body=b"<d:multistatus xmlns:d='DAV:'/>")

    async def handle_no_token(_request: web.Request) -> web.Response:
        return web.Response(
            status=200, body=_SAMPLE_LOCK_PROP_XML, content_type="application/xml"
        )

    app = web.Application()
    app.router.add_route("LOCK", "/conflict", handle_207)
    app.router.add_route("LOCK", "/missing-token", handle_no_token)

    client, http = await serve_app(app)
    with pytest.raises(aiohttp.ClientResponseError) as exc_207:
        await client.lock(str(http.make_url("/conflict")))
    assert exc_207.value.status == 207

    with pytest.raises(WebDavError, match="Lock-Token"):
        await client.lock(str(http.make_url("/missing-token")))


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"scope": "bogus"}, "scope"),
        ({"depth": "1"}, "Depth"),
        ({"timeout": "Second-0"}, "Timeout"),
        ({"timeout": "Second-4294967296"}, "Timeout"),
        ({"timeout": "Minutes-5"}, "Timeout"),
    ],
)
async def test_lock_rejects_invalid_arguments(
    kwargs: dict[str, Any], match: str
) -> None:
    """lock() validates scope, Depth, and Timeout before sending requests."""
    async with WebDavClient() as client:
        with pytest.raises(ValueError, match=match):
            await client.lock("http://example.com/item", **kwargs)


def test_lock_request_builder_order_and_response_parser() -> None:
    """build_lock_request_xml emits lockscope, locktype, owner in DTD order."""
    xml = build_lock_request_xml(scope="exclusive", owner="alice")
    assert xml.index(b"lockscope") < xml.index(b"locktype") < xml.index(b"owner")
    parsed = parse_lock_response_xml(_SAMPLE_LOCK_PROP_XML)
    assert [lock.depth for lock in parsed] == ["0", "infinity"]
    assert parsed[0].owner_xml is None
    assert parsed[1].owner_xml is not None
    assert parsed[1].owner_xml.startswith("<")


def test_parse_lock_response_rejects_nested_timeout_and_empty_discovery() -> None:
    """Non-text DAV:timeout fails XML parsing and empty lockdiscovery fails LOCK."""
    bad_timeout = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<d:prop xmlns:d="DAV:"><d:lockdiscovery><d:activelock>'
        b"<d:lockscope><d:exclusive/></d:lockscope>"
        b"<d:locktype><d:write/></d:locktype>"
        b"<d:depth>0</d:depth><d:timeout><bad/></d:timeout>"
        b"</d:activelock></d:lockdiscovery></d:prop>"
    )
    with pytest.raises(ValueError, match="timeout"):
        parse_lock_response_xml(bad_timeout)
    assert validate_lock_timeout(" Second-60 , Infinite \r\n") == "Second-60, Infinite"


async def test_lock_rejects_empty_lockdiscovery_response(
    serve_app: WebDavClientFactory,
) -> None:
    """lock() fails loudly when the server returns an empty DAV:lockdiscovery."""

    async def handle_empty_lock(_request: web.Request) -> web.Response:
        return web.Response(
            status=200,
            content_type="application/xml",
            headers={"Lock-Token": "<urn:uuid:33333333-3333-3333-3333-333333333333>"},
            body=b'<d:prop xmlns:d="DAV:"><d:lockdiscovery/></d:prop>',
        )

    app = web.Application()
    app.router.add_route("LOCK", "/empty-disc", handle_empty_lock)

    client, http = await serve_app(app)
    with pytest.raises(WebDavError, match="empty DAV:lockdiscovery"):
        await client.lock(str(http.make_url("/empty-disc")))


async def test_unlock_rejects_invalid_token_and_non_204(
    serve_app: WebDavClientFactory,
) -> None:
    """unlock() rejects malformed tokens and non-204 responses."""

    async def handle_unlock(_request: web.Request) -> web.Response:
        return web.Response(status=200)

    app = web.Application()
    app.router.add_route("UNLOCK", "/doc", handle_unlock)

    client, http = await serve_app(app)
    with pytest.raises(ValueError, match="Invalid lock token"):
        await client.unlock(str(http.make_url("/doc")), "not a uri")

    with pytest.raises(aiohttp.ClientResponseError) as exc:
        await client.unlock(
            str(http.make_url("/doc")),
            "urn:uuid:11111111-1111-1111-1111-111111111111",
        )
    assert exc.value.status == 200


async def test_sync_collection_auto_paginate_and_verbatim_custom_props(
    serve_app: WebDavClientFactory,
) -> None:
    """sync_collection follows 507 pagination, reconciles deletes, and preserves raw prop text."""
    calls: list[bytes] = []
    custom_tag = PropertyTag("urn:test", "payload")

    async def handle_report(request: web.Request) -> web.Response:
        body = await request.read()
        calls.append(body)
        if len(calls) == 1:
            return web.Response(
                status=207,
                content_type="application/xml",
                body=(
                    b'<?xml version="1.0" encoding="utf-8"?>'
                    b'<d:multistatus xmlns:d="DAV:" xmlns:t="urn:test">'
                    b"  <d:response><d:href>/col/a</d:href>"
                    b'    <d:propstat><d:prop><d:getetag>"e1"</d:getetag>'
                    b"      <t:payload>  keep spaces\r\n</t:payload></d:prop>"
                    b"      <d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
                    b"  <d:response><d:href>/col/b</d:href>"
                    b'    <d:propstat><d:prop><d:getetag>"e2"</d:getetag><t:payload/></d:prop>'
                    b"      <d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
                    b"  <d:response><d:href>/col</d:href>"
                    b"    <d:status>HTTP/1.1 507 Insufficient Storage</d:status></d:response>"
                    b"  <d:sync-token>data:,1</d:sync-token>"
                    b"</d:multistatus>"
                ),
            )
        return web.Response(
            status=207,
            content_type="application/xml",
            body=(
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<d:multistatus xmlns:d="DAV:">'
                b"  <d:response><d:href>/col/b</d:href>"
                b"    <d:status>HTTP/1.1 404 Not Found</d:status></d:response>"
                b"  <d:sync-token>data:,2</d:sync-token>"
                b"</d:multistatus>"
            ),
        )

    app = web.Application()
    app.router.add_route("REPORT", "/col", handle_report)

    client, http = await serve_app(app)
    page = await client.sync_collection(
        str(http.make_url("/col")),
        auto_paginate=True,
        props=[PropertyTag(DAV, "getetag"), custom_tag],
    )

    assert len(calls) == 2
    assert b"payload" in calls[0]
    assert page.has_more is False
    assert page.sync_token == "data:,2"
    assert page.deleted_hrefs == ["/col/b"]
    assert len(page.resources) == 1
    assert page.resources[0].href == "/col/a"
    assert page.resources[0].etag == "e1"
    assert page.resources[0].properties[custom_tag] == "  keep spaces\n"


async def test_sync_collection_single_page_weak_etag_and_whitespace_cycle(
    serve_app: WebDavClientFactory,
) -> None:
    """sync_collection preserves has_more/weak ETags and detects stripped token cycles."""

    async def handle_report(_request: web.Request) -> web.Response:
        return web.Response(
            status=207,
            content_type="application/xml",
            body=(
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<d:multistatus xmlns:d="DAV:">'
                b"  <d:response><d:href>/col/w</d:href>"
                b'    <d:propstat><d:prop><d:getetag>W/"weak-1"</d:getetag></d:prop>'
                b"      <d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
                b"  <d:response><d:href>/col</d:href>"
                b"    <d:status>HTTP/1.1 507 Insufficient Storage</d:status></d:response>"
                b"  <d:sync-token> data:,1 </d:sync-token>"
                b"</d:multistatus>"
            ),
        )

    app = web.Application()
    app.router.add_route("REPORT", "/col", handle_report)

    client, http = await serve_app(app)
    url = str(http.make_url("/col"))
    page = await client.sync_collection(url, sync_token="data:,1")
    assert page.has_more is True
    assert page.resources[0].etag == 'W/"weak-1"'
    assert page.resources[0].properties == {}

    with pytest.raises(WebDavError, match="did not return a new sync token"):
        await client.sync_collection(url, sync_token="data:,1", auto_paginate=True)


async def test_sync_collection_raises_webdav_precondition_error(
    serve_app: WebDavClientFactory,
) -> None:
    """sync_collection classifies DAV:valid-sync-token errors as WebDavPreconditionError."""

    async def handle_report(_request: web.Request) -> web.Response:
        return web.Response(
            status=403,
            content_type="application/xml",
            body=build_dav_error_xml(DAV, "valid-sync-token"),
        )

    app = web.Application()
    app.router.add_route("REPORT", "/col", handle_report)

    client, http = await serve_app(app)
    with pytest.raises(WebDavPreconditionError) as exc:
        await client.sync_collection(str(http.make_url("/col")), sync_token="old")
    assert "WebDAV precondition failed" in str(exc.value)


async def test_principal_property_search_returns_propfind_items(
    serve_app: WebDavClientFactory,
) -> None:
    """principal_property_search sends Depth 0 REPORT and parses PropfindItem results."""
    seen_depth: str | None = None

    async def handle_report(request: web.Request) -> web.Response:
        nonlocal seen_depth
        seen_depth = request.headers.get("Depth")
        return web.Response(
            status=207,
            content_type="application/xml",
            body=(
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<d:multistatus xmlns:d="DAV:">'
                b"  <d:response><d:href>/principals/alice/</d:href>"
                b"    <d:propstat><d:prop><d:displayname>Alice</d:displayname></d:prop>"
                b"      <d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
                b"</d:multistatus>"
            ),
        )

    app = web.Application()
    app.router.add_route("REPORT", "/principals/", handle_report)

    client, http = await serve_app(app)
    items = await client.principal_property_search(
        str(http.make_url("/principals/")), match="ali"
    )

    assert seen_depth == "0"
    assert len(items) == 1
    assert items[0].href == "/principals/alice/"
    assert items[0].displayname == "Alice"


@asynccontextmanager
async def _webdav_client(
    handler: Handler,
    *,
    method: str = "GET",
    path: str = "/item",
    **client_kwargs: Any,
) -> AsyncGenerator[tuple[WebDavClient, str, aiohttp.ClientSession]]:
    """Spin up a lightweight test server and yield `(client, url, session)`."""
    app = web.Application()
    app.router.add_route(method, path, handler)
    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session, **client_kwargs) as client,
    ):
        yield client, str(server.make_url(path)), http.session


def _create_localhost_ssl_contexts(
    tmp_path: Path,
) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """Create ephemeral server and verified client SSLContexts for 127.0.0.1."""
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ssl.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    client_ssl = ssl.create_default_context(cafile=str(cert_path))
    return server_ssl, client_ssl


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (None, None),
        ("", None),
        ("   ", None),
        ("0", 0.0),
        (" 120 ", 120.0),
        ("-5", None),
        ("+5", None),
        ("1_000", None),
        ("1.5", None),
        ("not-a-date", None),
    ],
)
def test_parse_retry_after_delay_seconds_and_invalid(
    header: str | None, expected: float | None
) -> None:
    """parse_retry_after accepts ASCII delay-seconds and rejects invalid values."""
    assert parse_retry_after(header) == expected


@pytest.mark.parametrize("header", ["9" * 400, "9" * 5000])
def test_parse_retry_after_overflow_returns_inf(header: str) -> None:
    """Huge Retry-After delay-seconds return inf instead of raising OverflowError/ValueError."""
    parsed = parse_retry_after(header)
    assert parsed is not None
    assert math.isinf(parsed)


def test_parse_retry_after_http_date_future_and_past() -> None:
    """parse_retry_after computes non-negative deltas for timezone-aware HTTP-dates."""
    now = datetime(2026, 12, 25, 12, 0, 0, tzinfo=UTC)
    future = format_datetime(now + timedelta(seconds=42), usegmt=True)
    past = format_datetime(now - timedelta(seconds=10), usegmt=True)
    assert parse_retry_after(future, now=now) == 42.0
    assert parse_retry_after(past, now=now) == 0.0


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_retries": -1},
        {"max_retries": True},
        {"backoff_factor": -0.1},
        {"backoff_factor": float("nan")},
        {"backoff_factor": float("inf")},
        {"max_backoff": -1.0},
        {"retry_after_max_wait": -1.0},
        {"jitter": -0.1},
        {"jitter": 1.1},
        {"jitter": True},
    ],
)
def test_retry_policy_rejects_invalid_values(kwargs: dict[str, Any]) -> None:
    """RetryPolicy rejects negative, boolean, non-finite, or out-of-range arguments."""
    with pytest.raises(ValueError):
        RetryPolicy(**kwargs)


def test_retry_policy_defaults_to_three_retries() -> None:
    """RetryPolicy() enables retries by default so opt-in is not a silent no-op."""
    assert RetryPolicy().max_retries == 3


def test_retry_policy_freezes_statuses_and_normalizes_methods() -> None:
    """RetryPolicy freezes retry_statuses and uppercases retry_methods."""
    statuses = {429, 503}
    policy = RetryPolicy(
        max_retries=1, retry_statuses=statuses, retry_methods={"get", "Propfind"}
    )
    statuses.add(404)
    assert policy.retry_statuses == frozenset({429, 503})
    assert policy.retry_methods == frozenset({"GET", "PROPFIND"})


@pytest.mark.parametrize(
    "bad_timeout", [0, -5, True, False, float("nan"), float("inf")]
)
def test_transport_rejects_invalid_timeout(bad_timeout: Any) -> None:
    """WebDavClient rejects non-positive, boolean, or non-finite numeric timeouts."""
    with pytest.raises(ValueError, match="timeout"):
        WebDavClient(timeout=bad_timeout)


async def test_owned_session_defaults_to_default_http_timeout() -> None:
    """Owned ClientSession uses DEFAULT_HTTP_TIMEOUT when timeout is omitted."""
    async with WebDavClient() as client:
        session = await client._get_session()
        assert session.timeout == DEFAULT_HTTP_TIMEOUT


async def test_timeout_owned_session_aborts_slow_server() -> None:
    """Explicit numeric timeout aborts slow requests on owned sessions."""

    async def handle_slow(_request: web.Request) -> web.Response:
        await asyncio.sleep(0.2)
        return web.Response(status=200, text="ok")

    app = web.Application()
    app.router.add_get("/slow", handle_slow)

    async with TestServer(app) as server, WebDavClient(timeout=0.04) as client:
        with pytest.raises(TimeoutError):
            async with client.open_get(str(server.make_url("/slow"))):
                pass


@pytest.mark.parametrize(
    ("session_timeout", "client_timeout"),
    [(0.04, None), (5.0, 0.04)],
    ids=["caller-preserved", "caller-overridden"],
)
async def test_timeout_caller_session_preserved_or_overridden(
    session_timeout: float,
    client_timeout: float | None,
) -> None:
    """Caller-owned session timeout applies when omitted and can be overridden explicitly."""

    async def handle_slow(_request: web.Request) -> web.Response:
        await asyncio.sleep(0.2)
        return web.Response(status=200, text="ok")

    app = web.Application()
    app.router.add_get("/slow", handle_slow)

    async with (
        TestServer(app) as server,
        aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=session_timeout)
        ) as session,
        WebDavClient(session=session, timeout=client_timeout) as client,
    ):
        with pytest.raises(TimeoutError):
            async with client.open_get(str(server.make_url("/slow"))):
                pass


@pytest.mark.parametrize(
    "auths",
    [
        [
            BasicAuth("alice", "secret", require_tls=False),
            BasicAuth("bob", "secret", require_tls=False),
        ],
        [DigestAuth("alice", "secret"), DigestAuth("bob", "secret")],
    ],
    ids=["basic", "digest"],
)
async def test_clients_with_auth_keep_separate_cookies(
    auths: list[AuthProvider],
) -> None:
    """Clients sharing a session only send the cookies they received themselves."""
    seen_cookies: list[dict[str, str]] = []

    async def handle(request: web.Request) -> web.Response:
        seen_cookies.append(dict(request.cookies))
        response = web.Response(status=204)
        if not request.cookies:
            response.set_cookie("login", str(len(seen_cookies)))
            response.set_cookie("strict", "true")
        return response

    app = web.Application()
    app.router.add_delete("/a.txt", handle)

    # The default cookie jar ignores cookies of IP address hosts.
    jar = aiohttp.CookieJar(unsafe=True)
    async with (
        TestServer(app) as server,
        aiohttp.ClientSession(cookie_jar=jar) as session,
    ):
        url = str(server.make_url("/a.txt"))
        clients = [WebDavClient(session=session, auth=auth) for auth in auths]
        for client in [*clients, *clients]:
            await client.delete_resource(url)
        assert not list(jar)

    assert seen_cookies == [
        {},
        {},
        {"login": "1", "strict": "true"},
        {"login": "2", "strict": "true"},
    ]


async def test_client_without_auth_sends_session_cookies() -> None:
    """The session's cookies may be the only login of a client without `auth`."""
    seen_cookies: list[dict[str, str]] = []

    async def handle(request: web.Request) -> web.Response:
        seen_cookies.append(dict(request.cookies))
        return web.Response(status=204)

    app = web.Application()
    app.router.add_delete("/a.txt", handle)

    jar = aiohttp.CookieJar(unsafe=True)
    async with (
        TestServer(app) as server,
        aiohttp.ClientSession(cookie_jar=jar) as session,
        WebDavClient(session=session) as client,
    ):
        jar.update_cookies({"login": "alice"}, server.make_url("/"))
        await client.delete_resource(str(server.make_url("/a.txt")))

    assert seen_cookies == [{"login": "alice"}]


async def test_ssl_configuration_for_owned_and_caller_sessions(tmp_path: Path) -> None:
    """ssl configures TLS on owned and caller sessions without retrying certificate failures."""
    server_ssl, client_ssl = _create_localhost_ssl_contexts(tmp_path)

    async def handle_ping(_request: web.Request) -> web.Response:
        return web.Response(status=200, text="pong")

    app = web.Application()
    app.router.add_get("/ping", handle_ping)

    server = TestServer(app)
    await server.start_server(ssl=server_ssl)
    try:
        url = f"https://127.0.0.1:{server.port}/ping"

        async with WebDavClient(ssl=client_ssl) as owned_client:
            async with owned_client.open_get(url) as res:
                assert await res.stream.__anext__() == b"pong"

        async with WebDavClient(ssl=False) as unverified_client:
            async with unverified_client.open_get(url) as res:
                assert res.status == 200

        async with (
            aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False)) as session,
            WebDavClient(session=session, ssl=client_ssl) as caller_client,
        ):
            async with caller_client.open_get(url) as res:
                assert res.status == 200

        # Explicit ssl=True must override a caller-owned connector with ssl=False.
        async with (
            aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False)) as session,
            WebDavClient(
                session=session,
                ssl=True,
                retry_policy=RetryPolicy(max_retries=2, backoff_factor=0.0),
            ) as strict_client,
        ):
            with patch(
                "icaldav.webdav.client.transport.asyncio.sleep", new_callable=AsyncMock
            ) as sleep_mock:
                with pytest.raises(aiohttp.ClientSSLError):
                    async with strict_client.open_get(url):
                        pass
                sleep_mock.assert_not_awaited()
    finally:
        await server.close()


@pytest.mark.parametrize("status", [429, 503])
async def test_retry_disabled_by_default_on_429_and_503(status: int) -> None:
    """Without retry_policy, 429 and 503 fail after a single attempt."""
    hits = 0

    async def handle(_request: web.Request) -> web.Response:
        nonlocal hits
        hits += 1
        return web.Response(status=status, headers={"Retry-After": "0"})

    async with _webdav_client(handle) as (client, url, _session):
        with pytest.raises(aiohttp.ClientResponseError) as exc:
            async with client.open_get(url):
                pass
    assert exc.value.status == status
    assert hits == 1


async def test_retry_429_honors_retry_after_releases_connection_and_refreshes_auth() -> (
    None
):
    """429 Retry-After releases the connection before sleeping and re-fetches auth headers."""
    seen_auth: list[str | None] = []
    auth_calls = 0
    seen_responses: list[aiohttp.ClientResponse] = []
    closed_before_sleep: list[bool] = []

    class _RotatingAuth:
        async def get_auth_header(
            self, session: aiohttp.ClientSession | None = None
        ) -> str | None:
            nonlocal auth_calls
            auth_calls += 1
            return f"Bearer tok-{auth_calls}" if auth_calls == 1 else None

    async def handle(request: web.Request) -> web.Response:
        seen_auth.append(request.headers.get("Authorization"))
        if len(seen_auth) == 1:
            return web.Response(status=429, headers={"Retry-After": "3"})
        return web.Response(status=200, body=b"ok")

    policy = RetryPolicy(max_retries=2, backoff_factor=0.1, jitter=0.0)
    async with _webdav_client(handle, auth=_RotatingAuth(), retry_policy=policy) as (
        client,
        url,
        session,
    ):
        real_request = session.request

        @asynccontextmanager
        async def record_request(*args: Any, **kwargs: Any) -> AsyncGenerator[Any]:
            async with real_request(*args, **kwargs) as resp:
                seen_responses.append(resp)
                yield resp

        async def check_sleep(delay: float) -> None:
            assert delay == 3.0
            closed_before_sleep.append(seen_responses[0].closed)

        with (
            patch.object(session, "request", side_effect=record_request),
            patch(
                "icaldav.webdav.client.transport.asyncio.sleep", side_effect=check_sleep
            ),
        ):
            async with client.open_get(url) as res:
                assert b"".join([c async for c in res.stream]) == b"ok"

    assert closed_before_sleep == [True]
    assert seen_auth == ["Bearer tok-1", None]


@pytest.mark.parametrize("retry_after", ["120", "9" * 400])
async def test_retry_stops_when_retry_after_exceeds_max_wait(retry_after: str) -> None:
    """Retry-After larger than retry_after_max_wait (including overflow) stops retries immediately."""
    hits = 0

    async def handle(_request: web.Request) -> web.Response:
        nonlocal hits
        hits += 1
        return web.Response(status=429, headers={"Retry-After": retry_after})

    policy = RetryPolicy(max_retries=3, retry_after_max_wait=10.0)
    async with _webdav_client(handle, retry_policy=policy) as (client, url, _session):
        with patch(
            "icaldav.webdav.client.transport.asyncio.sleep", new_callable=AsyncMock
        ) as sleep_mock:
            with pytest.raises(aiohttp.ClientResponseError) as exc:
                async with client.open_get(url):
                    pass

    assert exc.value.status == 429
    assert hits == 1
    sleep_mock.assert_not_awaited()


async def test_retry_503_exponential_backoff_capped_at_max_backoff() -> None:
    """503 retries use capped exponential backoff and stop at max_retries."""
    hits = 0

    async def handle(_request: web.Request) -> web.Response:
        nonlocal hits
        hits += 1
        return web.Response(status=503)

    policy = RetryPolicy(max_retries=3, backoff_factor=0.5, max_backoff=1.2, jitter=0.0)
    async with _webdav_client(handle, retry_policy=policy) as (client, url, _session):
        with patch(
            "icaldav.webdav.client.transport.asyncio.sleep", new_callable=AsyncMock
        ) as sleep_mock:
            with pytest.raises(aiohttp.ClientResponseError) as exc:
                async with client.open_get(url):
                    pass

    assert exc.value.status == 503
    assert hits == 4
    assert [call.args[0] for call in sleep_mock.await_args_list] == [0.5, 1.0, 1.2]


async def test_retry_429_retries_mkcol_but_503_does_not(
    serve_app: WebDavClientFactory,
) -> None:
    """429 retries replayable non-idempotent MKCOL, while 503 does not."""
    statuses: dict[str, list[int]] = {"/rl": [429, 201], "/err": [503, 201]}

    async def handle(request: web.Request) -> web.Response:
        return web.Response(status=statuses[request.path].pop(0))

    app = web.Application()
    app.router.add_route("MKCOL", "/rl", handle)
    app.router.add_route("MKCOL", "/err", handle)

    policy = RetryPolicy(max_retries=1, backoff_factor=0.0, jitter=0.0)
    client, http = await serve_app(app, retry_policy=policy)
    with patch("icaldav.webdav.client.transport.asyncio.sleep", new_callable=AsyncMock):
        assert await client.mkcol(str(http.make_url("/rl"))) == 201
        with pytest.raises(aiohttp.ClientResponseError) as exc:
            await client.mkcol(str(http.make_url("/err")))

    assert exc.value.status == 503
    assert statuses["/rl"] == []
    assert statuses["/err"] == [201]


async def test_retry_skips_non_replayable_stream_upload() -> None:
    """put_stream with an async generator body is never retried on 429."""
    hits = 0

    async def handle_put(request: web.Request) -> web.Response:
        nonlocal hits
        hits += 1
        await request.read()
        return web.Response(status=429)

    policy = RetryPolicy(max_retries=2, backoff_factor=0.0, jitter=0.0)
    async with _webdav_client(handle_put, method="PUT", retry_policy=policy) as (
        client,
        url,
        _session,
    ):
        with pytest.raises(aiohttp.ClientResponseError) as exc:
            await client.put_stream(url, _chunked_bytes((b"a", b"b")))

    assert exc.value.status == 429
    assert hits == 1


@pytest.mark.parametrize("status", [401, 403, 404])
async def test_retry_never_retries_client_errors(status: int) -> None:
    """401, 403, and 404 responses fail after a single attempt."""
    hits = 0

    async def handle(_request: web.Request) -> web.Response:
        nonlocal hits
        hits += 1
        return web.Response(status=status)

    policy = RetryPolicy(max_retries=2, backoff_factor=0.0, jitter=0.0)
    async with _webdav_client(handle, retry_policy=policy) as (client, url, _session):
        with pytest.raises((WebDavAuthError, aiohttp.ClientResponseError)):
            async with client.open_get(url):
                pass

    assert hits == 1


@pytest.mark.parametrize(
    "error",
    [aiohttp.ClientConnectionError("reset"), TimeoutError("timed out")],
    ids=["connection-error", "timeout-error"],
)
async def test_retry_transient_transport_error_succeeds_for_get(
    error: Exception,
) -> None:
    """Transient connection errors and TimeoutError on GET are retried up to max_retries."""

    async def handle_ok(_request: web.Request) -> web.Response:
        return web.Response(status=200, body=b"ok")

    policy = RetryPolicy(max_retries=1, backoff_factor=0.25, jitter=0.0)
    async with _webdav_client(handle_ok, retry_policy=policy) as (
        client,
        url,
        session,
    ):
        real_request = session.request
        calls = 0

        def flaky_request(*args: Any, **kwargs: Any) -> Any:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise error
            return real_request(*args, **kwargs)

        with (
            patch.object(session, "request", side_effect=flaky_request),
            patch(
                "icaldav.webdav.client.transport.asyncio.sleep", new_callable=AsyncMock
            ) as sleep_mock,
        ):
            async with client.open_get(url) as res:
                assert b"".join([c async for c in res.stream]) == b"ok"

    assert calls == 2
    sleep_mock.assert_awaited_once_with(0.25)


@pytest.mark.parametrize(
    ("status", "body", "exc_type", "expected_hrefs"),
    [
        (
            423,
            build_dav_error_xml(DAV, "lock-token-submitted", href="/work/"),
            WebDavLockError,
            ("/work/",),
        ),
        (
            403,
            build_dav_error_xml(DAV, "cannot-modify-protected-property"),
            WebDavProtectedPropertyError,
            (),
        ),
        (
            403,
            build_dav_error_xml(DAV, "propfind-finite-depth"),
            WebDavPropfindDepthError,
            (),
        ),
        (
            403,
            build_dav_error_xml(DAV, "valid-sync-token"),
            WebDavSyncTokenError,
            (),
        ),
        (
            403,
            build_dav_error_xml(DAV, "supported-report"),
            WebDavUnsupportedReportError,
            (),
        ),
        (
            415,
            build_dav_error_xml(DAV, "supported-report"),
            WebDavUnsupportedReportError,
            (),
        ),
        (
            403,
            build_need_privileges_xml([("/work/doc.ics", PropertyTag(DAV, "write"))]),
            WebDavNeedPrivilegesError,
            ("/work/doc.ics",),
        ),
        (
            422,
            build_dav_error_xml("urn:example:ns", "custom-failure", href="/x"),
            WebDavPreconditionError,
            ("/x",),
        ),
        (
            507,
            build_dav_error_xml(DAV, "number-of-matches-within-limits"),
            WebDavPreconditionError,
            (),
        ),
    ],
)
async def test_webdav_client_classifies_dav_error_bodies(
    status: int,
    body: bytes,
    exc_type: type[WebDavPreconditionError | WebDavNeedPrivilegesError],
    expected_hrefs: tuple[str, ...],
) -> None:
    """WebDavClient classifies `<DAV:error>` bodies across RFC precondition status codes."""

    async def handle(_request: web.Request) -> web.Response:
        return web.Response(status=status, body=body, content_type="application/xml")

    async with _webdav_client(handle, method="DELETE") as (client, url, _session):
        with pytest.raises(exc_type) as exc:
            await client.delete_resource(url)

    assert exc.value.status == status
    assert exc.value.hrefs == expected_hrefs


async def test_403_www_authenticate_beats_need_privileges() -> None:
    """HTTP 403 with WWW-Authenticate stays plain WebDavAuthError even with need-privileges."""

    async def handle(_request: web.Request) -> web.Response:
        return web.Response(
            status=403,
            body=build_need_privileges_xml([("/item", PropertyTag(DAV, "write"))]),
            headers={"WWW-Authenticate": 'Bearer error="insufficient_scope"'},
            content_type="application/xml",
        )

    async with _webdav_client(handle, method="DELETE") as (client, url, _session):
        with pytest.raises(WebDavAuthError) as exc:
            await client.delete_resource(url)

    assert type(exc.value) is WebDavAuthError


async def test_plain_text_400_keeps_client_response_error() -> None:
    """Non-XML 400 error bodies remain aiohttp.ClientResponseError."""

    async def handle(_request: web.Request) -> web.Response:
        return web.Response(status=400, text="Bad Request")

    async with _webdav_client(handle, method="DELETE") as (client, url, _session):
        with pytest.raises(aiohttp.ClientResponseError) as exc:
            await client.delete_resource(url)

    assert exc.value.status == 400


@pytest.mark.parametrize(
    ("status", "raw_headers", "expected_allow", "expected_dav"),
    [
        (
            200,
            [
                ("Allow", "OPTIONS, GET, , PUT"),
                ("Allow", "PROPFIND, MKCALENDAR, custom"),
                ("DAV", "1, 2, calendar-access"),
                ("DAV", "<http://example.com/a,b>, access-control"),
            ],
            frozenset({"OPTIONS", "GET", "PUT", "PROPFIND", "MKCALENDAR", "custom"}),
            frozenset(
                {
                    "1",
                    "2",
                    "calendar-access",
                    "<http://example.com/a,b>",
                    "access-control",
                }
            ),
        ),
        (204, [], frozenset(), frozenset()),
        (
            200,
            [
                ("Allow", "OPTIONS, <bad, GET"),
                ("DAV", "1, <http://example.com/broken, 2, calendar-access"),
            ],
            frozenset({"OPTIONS", "<bad", "GET"}),
            frozenset({"1", "<http://example.com/broken", "2", "calendar-access"}),
        ),
    ],
    ids=["multi-header-coded-url", "204-empty-headers", "unclosed-angle-bracket"],
)
async def test_webdav_options_parses_allow_and_dav_headers(
    status: int,
    raw_headers: list[tuple[str, str]],
    expected_allow: frozenset[str],
    expected_dav: frozenset[str],
) -> None:
    """options() accepts 200/204, combines repeated headers, and preserves case and URIs."""

    async def handle(_request: web.Request) -> web.Response:
        return web.Response(status=status, headers=raw_headers)

    async with _webdav_client(handle, method="OPTIONS") as (client, url, _session):
        result = await client.options(url)

    assert result == OptionsResult(
        allow=expected_allow, dav=expected_dav, status=status
    )


async def test_put_stream_if_none_match_replaces_case_insensitive_header() -> None:
    """put_stream applies if_none_match without emitting duplicate mixed-case headers."""
    seen: list[tuple[list[str], list[str]]] = []

    async def handle(request: web.Request) -> web.Response:
        seen.append(
            (
                list(request.headers.getall("If-None-Match", ())),
                list(request.headers.getall("If-Match", ())),
            )
        )
        return web.Response(status=201, headers={"ETag": 'W/"v1"'})

    async with _webdav_client(handle, method="PUT") as (client, url, _session):
        etag = await client.put_stream(
            url,
            b"data",
            if_none_match="*",
            headers={"if-none-match": '"stale"'},
        )
        await client.put_stream(
            url,
            b"data",
            etag="e0",
            headers={"if-match": '"old"'},
        )
        await client.put_stream(url, b"data", if_none_match='W/"v1"')

    assert etag == 'W/"v1"'
    assert seen == [(["*"], []), ([], ['"e0"']), (['W/"v1"'], [])]


async def test_delete_resource_custom_headers_and_precondition_precedence() -> None:
    """delete_resource merges custom headers and lets explicit preconditions override duplicates."""
    seen: list[tuple[str | None, list[str], list[str], list[str]]] = []

    async def handle(request: web.Request) -> web.Response:
        seen.append(
            (
                request.headers.get("X-NC-CalDAV-No-Trashbin"),
                list(request.headers.getall("If-Match", ())),
                list(request.headers.getall("If-None-Match", ())),
                list(request.headers.getall("If", ())),
            )
        )
        return web.Response(status=204)

    caller_headers = {
        "X-NC-CalDAV-No-Trashbin": "1",
        "if-match": '"stale"',
        "if-none-match": '"old-inm"',
        "if": "(<urn:uuid:old>)",
    }
    async with _webdav_client(handle, method="DELETE") as (client, url, _session):
        await client.delete_resource(
            url,
            etag="e1",
            if_none_match="*",
            if_header="(<urn:uuid:new>)",
            headers=caller_headers,
        )
        await client.delete_resource(
            url,
            headers={"X-NC-CalDAV-No-Trashbin": "1"},
        )

    assert caller_headers == {
        "X-NC-CalDAV-No-Trashbin": "1",
        "if-match": '"stale"',
        "if-none-match": '"old-inm"',
        "if": "(<urn:uuid:old>)",
    }
    assert seen == [
        ("1", ['"e1"'], ["*"], ["(<urn:uuid:new>)"]),
        ("1", [], [], []),
    ]


async def test_transport_cross_origin_redirect_strips_sensitive_headers_and_blocks_body_replay() -> (
    None
):
    """Cross-origin redirects strip Authorization/Lock-Token/If and refuse 307/308 body replay."""
    seen_headers: dict[str, str] = {}

    async def target_handler(request: web.Request) -> web.Response:
        seen_headers.update({k.lower(): v for k, v in request.headers.items()})
        return web.Response(status=200, body=b"ok")

    target_app = web.Application()
    target_app.router.add_get("/dest", target_handler)
    target_app.router.add_put("/dest", target_handler)

    async with TestServer(target_app) as target_server:
        target_url = str(target_server.make_url("/dest"))

        async def redirect_handler(request: web.Request) -> web.Response:
            status = 307 if request.method == "PUT" else 302
            return web.Response(status=status, headers={"Location": target_url})

        async with _webdav_client(
            redirect_handler,
            method="*",
            auth=BearerAuth("secret-tok", require_tls=False),
        ) as (client, url, _session):
            async with client.open_get(
                url,
                headers={"Lock-Token": "<urn:uuid:abc>", "If": "(<urn:uuid:abc>)"},
            ) as resp:
                assert resp.status == 200
            assert "authorization" not in seen_headers
            assert "lock-token" not in seen_headers
            assert "if" not in seen_headers

            with pytest.raises(WebDavError, match="replay request body"):
                await client.put_stream(url, b"private")


async def test_redirect_helpers_reject_downgrade_userinfo_and_streaming_body() -> None:
    """Redirect validation refuses HTTPS->HTTP downgrade, userinfo, cross-origin 302 body, and streaming body."""
    with pytest.raises(WebDavError, match="downgrade"):
        resolve_http_location(
            "https://example.com/a", "http://example.com/b", require_https=True
        )
    with pytest.raises(WebDavError, match="userinfo") as exc_info:
        resolve_http_location(
            "https://example.com/a",
            "https://user:secret@example.com/b",
            require_https=True,
        )
    assert "secret" not in str(exc_info.value)

    with pytest.raises(WebDavError, match="replay request body"):
        _prepare_redirect_hop(
            302, "PUT", {}, b"payload", scope=_RedirectScope.CROSS_ORIGIN
        )

    async def _gen() -> AsyncIterator[bytes]:
        yield b"chunk"

    for scope in (_RedirectScope.SAME_ORIGIN, _RedirectScope.TRUSTED_PARTITION):
        with pytest.raises(WebDavError, match="non-replayable"):
            _prepare_redirect_hop(307, "PUT", {}, _gen(), scope=scope)


_ICLOUD_ORIGIN = ("https", "caldav.icloud.com", 443)
_ICLOUD_P49 = ("https", "p49-caldav.icloud.com", 443)


@pytest.mark.parametrize(
    ("source", "target", "expected"),
    [
        (_ICLOUD_ORIGIN, _ICLOUD_ORIGIN, True),
        (("http", "example.com", 80), ("http", "example.com", 80), True),
        (_ICLOUD_ORIGIN, _ICLOUD_P49, True),
        (_ICLOUD_P49, _ICLOUD_ORIGIN, True),
        (
            ("https", "p01-caldav.icloud.com", 443),
            ("https", "p123-caldav.icloud.com", 443),
            True,
        ),
        (
            ("HTTPS", "CALDAV.ICLOUD.COM", 443),
            ("https", "P49-CALDAV.ICLOUD.COM", 443),
            True,
        ),
        (
            ("http", "caldav.icloud.com", 80),
            ("http", "p49-caldav.icloud.com", 80),
            False,
        ),
        (("http", "caldav.icloud.com", 80), _ICLOUD_P49, False),
        (_ICLOUD_ORIGIN, ("http", "p49-caldav.icloud.com", 80), False),
        (_ICLOUD_ORIGIN, ("https", "p49-caldav.icloud.com", 8443), False),
        (
            ("https", "caldav.icloud.com", 8443),
            ("https", "p49-caldav.icloud.com", 8443),
            False,
        ),
        (_ICLOUD_ORIGIN, ("https", "p49-caldav.icloud.com.evil.com", 443), False),
        (_ICLOUD_ORIGIN, ("https", "evil-p49-caldav.icloud.com", 443), False),
        (_ICLOUD_ORIGIN, ("https", "sub.p49-caldav.icloud.com", 443), False),
        (_ICLOUD_ORIGIN, ("https", "p-caldav.icloud.com", 443), False),
        (_ICLOUD_ORIGIN, ("https", "p49-contacts.icloud.com", 443), False),
        (_ICLOUD_ORIGIN, ("https", "p49.caldav.icloud.com", 443), False),
        (_ICLOUD_ORIGIN, ("https", "p٤٩-caldav.icloud.com", 443), False),
        (_ICLOUD_ORIGIN, ("https", "p49-caldav.icloud.com.", 443), False),
        (_ICLOUD_ORIGIN, ("https", "evil.example", 443), False),
    ],
)
def test_is_same_or_trusted_origin(
    source: tuple[str, str, int],
    target: tuple[str, str, int],
    expected: bool,
) -> None:
    """Allow exact-origin matches and trusted HTTPS:443 partition groups only."""
    assert is_same_or_trusted_origin(source, target) is expected


def test_prepare_redirect_hop_trusted_partition_headers_and_body() -> None:
    """Trusted partition redirects keep non-Digest auth and replayable bodies, stripping other sensitive headers."""
    headers = {
        "Authorization": "Basic dXNlcjpwYXNz",
        "Cookie": "session=secret",
        "Proxy-Authorization": "Basic proxy",
        "Lock-Token": "<urn:uuid:abc>",
        "If": "(<urn:uuid:abc>)",
        "Destination": "https://caldav.icloud.com/dst",
        "Content-Type": "text/calendar",
    }
    method, next_headers, body = _prepare_redirect_hop(
        301,
        "PUT",
        headers,
        b"BEGIN:VCALENDAR",
        scope=_RedirectScope.TRUSTED_PARTITION,
    )
    assert method == "PUT"
    assert body == b"BEGIN:VCALENDAR"
    assert next_headers == {
        "Authorization": "Basic dXNlcjpwYXNz",
        "Content-Type": "text/calendar",
    }

    get_method, get_headers, get_body = _prepare_redirect_hop(
        303,
        "POST",
        headers,
        b"payload",
        scope=_RedirectScope.TRUSTED_PARTITION,
    )
    assert get_method == "GET"
    assert get_body is None
    assert get_headers == {"Authorization": "Basic dXNlcjpwYXNz"}


@pytest.mark.parametrize(
    "digest_value", ['Digest realm="test"', 'Digest\trealm="test"', "Digest"]
)
def test_prepare_redirect_hop_trusted_partition_strips_digest(
    digest_value: str,
) -> None:
    """Trusted partition redirects drop Digest Authorization headers for clean re-challenge."""
    _, digest_headers, _ = _prepare_redirect_hop(
        307,
        "GET",
        {"Authorization": digest_value},
        None,
        scope=_RedirectScope.TRUSTED_PARTITION,
    )
    assert "Authorization" not in digest_headers


async def test_transport_trusted_partition_redirect_preserves_auth_and_body() -> None:
    """Trusted partition redirect preserves Bearer auth and body replay, stripping Cookie/Lock-Token/If."""
    seen: dict[str, Any] = {}

    async def partition_handler(request: web.Request) -> web.Response:
        seen["headers"] = {k.lower(): v for k, v in request.headers.items()}
        seen["body"] = await request.read()
        return web.Response(status=204)

    partition_app = web.Application()
    partition_app.router.add_put("/cal/evt.ics", partition_handler)

    async with TestServer(partition_app) as partition_server:
        partition_url = str(partition_server.make_url("/cal/evt.ics"))
        partition_origin = ("http", partition_server.host, partition_server.port)

        async def front_door_handler(request: web.Request) -> web.Response:
            return web.Response(status=301, headers={"Location": partition_url})

        async with _webdav_client(
            front_door_handler,
            method="*",
            auth=BearerAuth("secret-tok", require_tls=False),
        ) as (client, url, _session):
            front_origin = url_origin(url)
            with patch(
                "icaldav.webdav.client.redirects.is_same_or_trusted_origin",
                side_effect=lambda src, dst: src == dst
                or {src, dst} == {front_origin, partition_origin},
            ):
                await client.put_stream(
                    url,
                    b"event-body",
                    headers={
                        "Cookie": "sid=1",
                        "Lock-Token": "<urn:uuid:abc>",
                        "If": "(<urn:uuid:abc>)",
                    },
                )
            assert seen["body"] == b"event-body"
            assert seen["headers"]["authorization"] == "Bearer secret-tok"
            assert "cookie" not in seen["headers"]
            assert "lock-token" not in seen["headers"]
            assert "if" not in seen["headers"]


async def test_propfind_parses_supportedlock_and_lockdiscovery() -> None:
    """WebDavClient.propfind parses supportedlock, lockdiscovery, empty, and non-200 states."""
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<d:multistatus xmlns:d="DAV:">'
        b"  <d:response><d:href>/locked.txt</d:href>"
        b"    <d:propstat>"
        b"      <d:prop>"
        b"        <d:supportedlock>"
        b"          <d:lockentry><d:lockscope><d:exclusive/></d:lockscope>"
        b"            <d:locktype><d:write/></d:locktype></d:lockentry>"
        b"          <d:lockentry><d:lockscope><d:shared/></d:lockscope>"
        b"            <d:locktype><d:write/></d:locktype></d:lockentry>"
        b"        </d:supportedlock>"
        b"        <d:lockdiscovery>"
        b"          <d:activelock>"
        b"            <d:lockscope><d:exclusive/></d:lockscope>"
        b"            <d:locktype><d:write/></d:locktype>"
        b"            <d:depth>0</d:depth>"
        b"            <d:owner><d:href>mailto:alice@example.com</d:href></d:owner>"
        b"            <d:timeout>Second-120</d:timeout>"
        b"            <d:locktoken><d:href>urn:uuid:11111111-1111-1111-1111-111111111111</d:href></d:locktoken>"
        b"            <d:lockroot><d:href>/locked.txt</d:href></d:lockroot>"
        b"          </d:activelock>"
        b"        </d:lockdiscovery>"
        b"      </d:prop>"
        b"      <d:status>HTTP/1.1 200 OK</d:status>"
        b"    </d:propstat>"
        b"  </d:response>"
        b"  <d:response><d:href>/unlocked.txt</d:href>"
        b"    <d:propstat>"
        b"      <d:prop><d:lockdiscovery/></d:prop>"
        b"      <d:status>HTTP/1.1 200 OK</d:status>"
        b"    </d:propstat>"
        b"    <d:propstat>"
        b"      <d:prop><d:supportedlock><d:bad/></d:supportedlock></d:prop>"
        b"      <d:status>HTTP/1.1 404 Not Found</d:status>"
        b"    </d:propstat>"
        b"  </d:response>"
        b"</d:multistatus>"
    )

    async def handle_propfind(_request: web.Request) -> web.Response:
        return web.Response(status=207, body=body, content_type="application/xml")

    async with _webdav_client(handle_propfind, method="PROPFIND", path="/") as (
        client,
        url,
        _session,
    ):
        items = await client.propfind(
            url, depth=1, props=[DavProp.SUPPORTEDLOCK, DavProp.LOCKDISCOVERY]
        )

    assert len(items) == 2
    locked, unlocked = items
    expected_supported = [
        LockEntry(scope=LockScope.EXCLUSIVE, lock_type=LockType.WRITE),
        LockEntry(scope=LockScope.SHARED, lock_type=LockType.WRITE),
    ]
    assert locked.supportedlock == expected_supported
    assert (
        locked.propstats[0].properties[PropertyTag(DAV, DavProp.SUPPORTEDLOCK)]
        == expected_supported
    )
    assert locked.lockdiscovery is not None
    assert len(locked.lockdiscovery) == 1
    active = locked.lockdiscovery[0]
    assert active.scope is LockScope.EXCLUSIVE
    assert active.lock_type is LockType.WRITE
    assert active.depth == "0"
    assert active.timeout == "Second-120"
    assert active.token == "urn:uuid:11111111-1111-1111-1111-111111111111"
    assert active.lock_root == "/locked.txt"
    assert active.owner_xml == (
        '<d:owner xmlns:d="DAV:"><d:href>mailto:alice@example.com</d:href></d:owner>'
    )
    assert unlocked.lockdiscovery == []
    assert unlocked.supportedlock is None
    assert (
        unlocked.propstats[1].properties[PropertyTag(DAV, DavProp.SUPPORTEDLOCK)] == []
    )


@pytest.mark.parametrize(
    ("ms_attr", "resp_attr", "ps_attr", "prop_attr", "expected_owner_xml"),
    [
        (
            ' xml:lang="en"',
            "",
            "",
            "",
            '<d:owner xmlns:d="DAV:" xml:lang="en">Alice</d:owner>',
        ),
        (
            ' xml:lang="en"',
            ' xml:lang="fr"',
            "",
            "",
            '<d:owner xmlns:d="DAV:" xml:lang="fr">Alice</d:owner>',
        ),
        (
            ' xml:lang="en"',
            ' xml:lang="fr"',
            ' xml:lang="de"',
            "",
            '<d:owner xmlns:d="DAV:" xml:lang="de">Alice</d:owner>',
        ),
        (
            ' xml:lang="en"',
            "",
            ' xml:lang=""',
            "",
            '<d:owner xmlns:d="DAV:">Alice</d:owner>',
        ),
        (
            ' xml:lang="en"',
            "",
            "",
            ' xml:lang="es"',
            '<d:owner xmlns:d="DAV:" xml:lang="es">Alice</d:owner>',
        ),
    ],
    ids=[
        "multistatus",
        "response-override",
        "propstat-override",
        "propstat-reset",
        "prop-override",
    ],
)
async def test_propfind_lockdiscovery_inherits_xml_lang(
    ms_attr: str,
    resp_attr: str,
    ps_attr: str,
    prop_attr: str,
    expected_owner_xml: str,
) -> None:
    """ActiveLock.owner_xml inherits and resets xml:lang across enclosing Multi-Status elements."""
    body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<d:multistatus xmlns:d="DAV:"{ms_attr}>'
        f"<d:response{resp_attr}><d:href>/doc</d:href>"
        f"<d:propstat{ps_attr}><d:prop{prop_attr}>"
        f"<d:lockdiscovery><d:activelock>"
        f"<d:lockscope><d:exclusive/></d:lockscope>"
        f"<d:locktype><d:write/></d:locktype>"
        f"<d:depth>0</d:depth><d:owner>Alice</d:owner>"
        f"</d:activelock></d:lockdiscovery>"
        f"</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>"
        f"</d:response></d:multistatus>"
    ).encode()

    async def handle_propfind(_request: web.Request) -> web.Response:
        return web.Response(status=207, body=body, content_type="application/xml")

    async with _webdav_client(handle_propfind, method="PROPFIND", path="/doc") as (
        client,
        url,
        _session,
    ):
        items = await client.propfind(url, depth=0, props=[DavProp.LOCKDISCOVERY])

    assert items[0].lockdiscovery is not None
    assert items[0].lockdiscovery[0].owner_xml == expected_owner_xml


@pytest.mark.parametrize(
    "bad_prop_xml",
    [
        (
            b"<d:lockdiscovery><d:activelock>"
            b"<d:lockscope><d:exclusive/></d:lockscope>"
            b"<d:locktype><d:write/></d:locktype>"
            b"</d:activelock></d:lockdiscovery>"
        ),
        (
            b"<d:supportedlock><d:lockentry>"
            b"<d:lockscope><d:exclusive/></d:lockscope>"
            b"</d:lockentry></d:supportedlock>"
        ),
    ],
    ids=["lockdiscovery-missing-depth", "supportedlock-missing-locktype"],
)
async def test_propfind_raises_webdav_error_on_malformed_lock_properties(
    bad_prop_xml: bytes,
) -> None:
    """WebDavClient.propfind and principal_property_search wrap malformed 200 lock XML in WebDavError."""
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<d:multistatus xmlns:d="DAV:"><d:response><d:href>/doc</d:href>'
        b"<d:propstat><d:prop>"
        + bad_prop_xml
        + b"</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>"
        b"</d:response></d:multistatus>"
    )

    async def handle_xml(_request: web.Request) -> web.Response:
        return web.Response(status=207, body=body, content_type="application/xml")

    async with _webdav_client(handle_xml, method="*", path="/doc") as (
        client,
        url,
        _session,
    ):
        with pytest.raises(WebDavError, match="Invalid Multi-Status response XML"):
            await client.propfind(
                url, depth=0, props=[DavProp.SUPPORTEDLOCK, DavProp.LOCKDISCOVERY]
            )
        with pytest.raises(WebDavError, match="Invalid Multi-Status response XML"):
            await client.principal_property_search(url, match="doc")


@pytest.mark.parametrize(
    "bad_body",
    [
        b"",
        b"<d:multistatus",
        b'<e:multistatus xmlns:e="urn:evil"/>',
        b'<!DOCTYPE d><d:multistatus xmlns:d="DAV:"/>',
    ],
    ids=["empty", "malformed", "wrong-root", "doctype"],
)
async def test_webdav_client_raises_webdav_error_on_invalid_multistatus_xml(
    bad_body: bytes,
) -> None:
    """RFC 4918 §8.2: WebDavClient raises WebDavError on invalid Multi-Status 207 bodies."""

    async def handle_xml(_request: web.Request) -> web.Response:
        return web.Response(status=207, body=bad_body, content_type="application/xml")

    async with _webdav_client(handle_xml, method="*", path="/doc") as (
        client,
        url,
        _session,
    ):
        with pytest.raises(WebDavError, match="Invalid Multi-Status response XML"):
            await client.propfind(url, depth=0)
        with pytest.raises(WebDavError, match="Invalid Multi-Status response XML"):
            await client.proppatch(
                url, set_props={PropertyTag(DAV, "displayname"): "x"}
            )
        with pytest.raises(WebDavError, match="Invalid Multi-Status response XML"):
            await client.sync_collection(url)
        with pytest.raises(WebDavError, match="Invalid Multi-Status response XML"):
            await client.principal_property_search(url, match="doc")


async def test_webdav_client_add_member_loopback() -> None:
    """WebDavClient.add_member round-trips against WebDavRouter with base_path."""
    router = WebDavRouter(MemoryWebDavStore(), base_path="/dav")
    sub_app = router.create_app()
    root_app = web.Application()
    root_app.add_subapp("/dav", sub_app)

    async with (
        TestServer(root_app) as server,
        TestClient(server) as test_client,
        WebDavClient(session=test_client.session) as client,
    ):
        coll_url = str(server.make_url("/dav/docs/"))
        assert await client.mkcol(coll_url) == 201

        items = await client.propfind(coll_url, depth=0, props=[DavProp.ADD_MEMBER])
        assert items[0].add_member == "/dav/docs/"

        created = await client.add_member(
            coll_url, b"hello world", content_type="text/plain; charset=utf-8"
        )
        assert created.location.startswith(coll_url)
        assert created.etag
        async with client.open_get(created.location) as resp:
            body = b"".join([chunk async for chunk in resp.stream])
            assert body == b"hello world"
            assert resp.etag == created.etag


@pytest.mark.parametrize(
    ("resp_headers", "match"),
    [
        ([], "single non-empty Location"),
        ([("Location", "/c/a"), ("Location", "/c/b")], "single non-empty Location"),
        ([("Location", "http://user:pw@example.com/item")], "userinfo credentials"),
    ],
    ids=["missing-location", "duplicate-location", "userinfo-location"],
)
async def test_webdav_client_add_member_rejects_invalid_location(
    resp_headers: list[tuple[str, str]],
    match: str,
) -> None:
    """WebDavClient.add_member rejects missing, duplicate, or credential-bearing Location."""

    async def handle_post(_request: web.Request) -> web.Response:
        return web.Response(status=201, headers=resp_headers)

    async with _webdav_client(handle_post, method="POST", path="/c/") as (
        client,
        url,
        _session,
    ):
        with pytest.raises(WebDavError, match=match):
            await client.add_member(url, b"x")


async def test_webdav_client_add_member_accepts_omitted_etag() -> None:
    """WebDavClient.add_member resolves relative Location and returns empty etag when omitted."""

    async def handle_no_etag(_request: web.Request) -> web.Response:
        return web.Response(status=201, headers={"Location": "/c/item-1"})

    async with _webdav_client(handle_no_etag, method="POST", path="/c/") as (
        client,
        url,
        _session,
    ):
        result = await client.add_member(url, b"x")
        assert result.location.endswith("/c/item-1")
        assert result.etag == ""


async def test_webdav_stream_response_read_and_limit() -> None:
    """WebDavStreamResponse.read consumes chunked/empty streams and enforces byte limits."""

    async def handle_get(request: web.Request) -> web.StreamResponse:
        if request.path == "/empty":
            return web.Response(status=204)
        resp = web.StreamResponse(status=200, headers={"Content-Type": "text/plain"})
        await resp.prepare(request)
        await resp.write(b"hello ")
        await resp.write(b"world")
        await resp.write_eof()
        return resp

    app = web.Application()
    app.router.add_get("/f.txt", handle_get)
    app.router.add_get("/empty", handle_get)
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        WebDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/f.txt"))
        empty_url = str(server.make_url("/empty"))
        async with client.open_get(url) as resp:
            assert resp.content_length is None
            assert await resp.read() == b"hello world"
        async with client.open_get(url) as resp:
            assert await resp.read(limit=11) == b"hello world"
        async with client.open_get(url) as resp:
            with pytest.raises(WebDavResponseTooLargeError):
                await resp.read(limit=5)
        async with client.open_get(url) as resp:
            with pytest.raises(WebDavResponseTooLargeError):
                await resp.read(limit=0)
        async with client.open_get(empty_url) as resp:
            assert await resp.read(limit=0) == b""
        async with client.open_get(url) as resp:
            with pytest.raises(ValueError, match="non-negative"):
                await resp.read(limit=-1)


async def test_webdav_client_proppatch_accepts_mapping() -> None:
    """WebDavClient.proppatch accepts any read-only Mapping for set_props."""

    async def handle_proppatch(_request: web.Request) -> web.Response:
        xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:multistatus xmlns:D="DAV:"><D:response><D:href>/f.txt</D:href>'
            "<D:propstat><D:prop><D:displayname/></D:prop>"
            "<D:status>HTTP/1.1 200 OK</D:status></D:propstat>"
            "</D:response></D:multistatus>"
        )
        return web.Response(status=207, text=xml, content_type="application/xml")

    async with _webdav_client(handle_proppatch, method="PROPPATCH", path="/f.txt") as (
        client,
        url,
        _session,
    ):
        statuses = await client.proppatch(
            url, set_props=MappingProxyType({PropertyTag(DAV, "displayname"): "Note"})
        )
        assert statuses == {PropertyTag(DAV, "displayname"): 200}


async def test_mkcol_extended_round_trip_with_webdav_router(
    serve_app: WebDavClientFactory,
) -> None:
    """WebDavClient.mkcol creates typed collections and raises WebDavMkcolError on failure."""
    files = MemoryWebDavStore()
    props = MemoryPropertyStore()
    app = create_webdav_app(WebDavStorage(files=files, properties=props))
    client, http = await serve_app(app)

    ok_url = str(http.make_url("/typed/"))
    status = await client.mkcol(
        ok_url,
        resourcetypes=(PropertyTag(DAV, DavTag.COLLECTION),),
        set_props={
            PropertyTag(DAV, DavProp.DISPLAYNAME): "Typed",
            PropertyTag("urn:example:ns", "tag"): "blue",
        },
    )
    assert status == 201
    items = await client.propfind(
        ok_url,
        depth=0,
        props=[f"{{{DAV}}}displayname", "{urn:example:ns}tag"],
    )
    assert items[0].displayname == "Typed"
    assert (
        items[0].propstats[0].properties[PropertyTag("urn:example:ns", "tag")] == "blue"
    )

    bad_url = str(http.make_url("/bad/"))
    with pytest.raises(WebDavMkcolError) as exc_info:
        await client.mkcol(
            bad_url,
            resourcetypes=(
                PropertyTag(DAV, DavTag.COLLECTION),
                PropertyTag("urn:example:ns", "unsupported"),
            ),
            set_props={PropertyTag(DAV, DavProp.DISPLAYNAME): "Never"},
        )
    err = exc_info.value
    assert isinstance(err, WebDavPreconditionError)
    assert err.status == 403
    assert err.conditions == (PropertyTag(DAV, DavError.VALID_RESOURCETYPE),)
    assert [(ps.status, ps.props) for ps in err.propstats] == [
        (403, (PropertyTag(DAV, DavProp.RESOURCETYPE),)),
        (424, (PropertyTag(DAV, DavProp.DISPLAYNAME),)),
    ]
    assert await files.get_collection_meta(CollectionPath(path="/bad")) is None


@pytest.mark.parametrize("status_code", [409, 422, 424, 507])
async def test_mkcol_raises_mkcol_error_on_non_403_mkcol_response(
    serve_app: WebDavClientFactory, status_code: int
) -> None:
    """Non-403 4xx/5xx MKCOL responses carrying <DAV:mkcol-response> raise WebDavMkcolError."""
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:mkcol-response xmlns:D="DAV:">'
        b"<D:propstat><D:prop><D:displayname/></D:prop>"
        b"<D:status>HTTP/1.1 409 Conflict</D:status>"
        b"<D:responsedescription>Conflict setting name</D:responsedescription>"
        b"</D:propstat></D:mkcol-response>"
    )

    async def handle(_request: web.Request) -> web.Response:
        return web.Response(
            status=status_code, body=body, content_type="application/xml"
        )

    app = web.Application()
    app.router.add_route("MKCOL", "/col/", handle)
    client, http = await serve_app(app)

    with pytest.raises(WebDavMkcolError) as exc_info:
        await client.mkcol(
            str(http.make_url("/col/")),
            set_props={PropertyTag(DAV, DavProp.DISPLAYNAME): "Name"},
        )
    assert exc_info.value.status == status_code
    assert exc_info.value.propstats[0].description == "Conflict setting name"


@pytest.mark.parametrize(
    ("headers", "body", "expected_exc"),
    [
        (
            {"WWW-Authenticate": 'Basic realm="test"'},
            b'<D:mkcol-response xmlns:D="DAV:"><D:propstat><D:prop><D:displayname/></D:prop><D:status>HTTP/1.1 403 Forbidden</D:status></D:propstat></D:mkcol-response>',
            WebDavAuthError,
        ),
        (
            {"Content-Type": "application/xml"},
            build_need_privileges_xml([("/col/", PropertyTag(DAV, "bind"))]),
            WebDavNeedPrivilegesError,
        ),
        (
            {"Content-Type": "application/xml"},
            build_dav_error_xml("urn:example:ns", "custom-error"),
            WebDavAuthError,
        ),
        (
            {"Content-Type": "application/xml"},
            b'<D:mkcol-response xmlns:D="DAV:"/>',
            WebDavAuthError,
        ),
    ],
)
async def test_mkcol_preserves_auth_and_dav_error_precedence_on_403(
    serve_app: WebDavClientFactory,
    headers: dict[str, str],
    body: bytes,
    expected_exc: type[Exception],
) -> None:
    """HTTP 403 auth challenges, <DAV:error>, and malformed <DAV:mkcol-response> are not masked."""

    async def handle(_request: web.Request) -> web.Response:
        return web.Response(status=403, body=body, headers=headers)

    app = web.Application()
    app.router.add_route("MKCOL", "/col/", handle)
    client, http = await serve_app(app)

    with pytest.raises(expected_exc):
        await client.mkcol(
            str(http.make_url("/col/")),
            set_props={PropertyTag(DAV, DavProp.DISPLAYNAME): "Name"},
        )


@pytest.mark.parametrize(
    ("status_code", "body", "content_type"),
    [
        (
            405,
            build_dav_error_xml(DAV, DavError.RESOURCE_MUST_BE_NULL),
            "application/xml",
        ),
        (405, b"Method Not Allowed", "text/plain"),
        (500, b"Internal Server Error", "text/plain"),
        (409, b'<D:mkcol-response xmlns:D="DAV:"/>', "application/xml"),
    ],
)
async def test_mkcol_non_mkcol_response_errors_raise_client_response_error(
    serve_app: WebDavClientFactory,
    status_code: int,
    body: bytes,
    content_type: str,
) -> None:
    """Non-precondition DAV:error, plain-text errors, and malformed mkcol-response stay ClientResponseError."""

    async def handle(_request: web.Request) -> web.Response:
        return web.Response(status=status_code, body=body, content_type=content_type)

    app = web.Application()
    app.router.add_route("MKCOL", "/col/", handle)
    client, http = await serve_app(app)

    with pytest.raises(aiohttp.ClientResponseError) as exc_info:
        await client.mkcol(
            str(http.make_url("/col/")),
            set_props={PropertyTag(DAV, DavProp.DISPLAYNAME): "Name"},
        )
    assert exc_info.value.status == status_code


async def test_mkcol_accepts_201_with_mkcol_response_body_and_forwards_if_header(
    serve_app: WebDavClientFactory,
) -> None:
    """HTTP 201 with an optional <DAV:mkcol-response> body succeeds and sends If header."""
    seen_if: list[str | None] = []
    ok_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:mkcol-response xmlns:D="DAV:">'
        b"<D:propstat><D:prop><D:displayname/></D:prop>"
        b"<D:status>HTTP/1.1 200 OK</D:status></D:propstat>"
        b"</D:mkcol-response>"
    )

    async def handle(request: web.Request) -> web.Response:
        seen_if.append(request.headers.get("If"))
        return web.Response(status=201, body=ok_body, content_type="application/xml")

    app = web.Application()
    app.router.add_route("MKCOL", "/col/", handle)
    client, http = await serve_app(app)

    assert (
        await client.mkcol(
            str(http.make_url("/col/")),
            set_props={PropertyTag(DAV, DavProp.DISPLAYNAME): "Name"},
            if_header="(<urn:uuid:9>)",
        )
        == 201
    )
    assert seen_if == ["(<urn:uuid:9>)"]


@pytest.mark.parametrize(
    ("resourcetypes", "set_props"),
    [
        ((PropertyTag(DAV, DavTag.COLLECTION),), None),
        (None, {PropertyTag(DAV, DavProp.DISPLAYNAME): "Name"}),
    ],
)
async def test_mkcol_rejects_raw_body_with_typed_args(
    resourcetypes: tuple[PropertyTag, ...] | None,
    set_props: dict[PropertyTag, str] | None,
) -> None:
    """WebDavClient.mkcol rejects combining raw body with resourcetypes or set_props."""
    client = WebDavClient()
    with pytest.raises(ValueError, match="Cannot combine raw body"):
        await client.mkcol(
            "http://example.test/col/",
            body=b"<x/>",
            resourcetypes=resourcetypes,
            set_props=set_props,
        )
