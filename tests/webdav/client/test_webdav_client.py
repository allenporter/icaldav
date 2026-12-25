"""Unit and loopback tests for `icaldav.webdav.client.WebDavClient`."""

from __future__ import annotations

from collections.abc import AsyncIterator

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from icaldav.client.exceptions import (
    CalDavAuthError,
    CalDavError,
    CalDavPreconditionError,
    CalDavResponseTooLargeError,
)
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.webdav.client import WebDavClient
from icaldav.webdav.client.exceptions import (
    WebDavAuthError,
    WebDavError,
    WebDavPreconditionError,
    WebDavResponseTooLargeError,
)
from icaldav.webdav.client.lock import LockResult, validate_lock_timeout
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.error import build_dav_error_xml
from icaldav.webdav.xml.lock import build_lock_request_xml, parse_lock_response_xml
from icaldav.webdav.xml.namespaces import DAV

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
    assert CalDavPreconditionError is WebDavPreconditionError
    assert CalDavResponseTooLargeError is WebDavResponseTooLargeError


async def test_open_get_streams_full_and_204_empty_response() -> None:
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

    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session) as client,
    ):
        async with client.open_get(str(server.make_url("/file"))) as res:
            body = b"".join([chunk async for chunk in res.stream])
            assert res.status == 200
            assert res.etag == "abc"
            assert res.content_type == "application/octet-stream"
            assert body == b"hello world"

        async with client.open_get(str(server.make_url("/empty"))) as empty_res:
            empty_body = b"".join([chunk async for chunk in empty_res.stream])
            assert empty_res.status == 204
            assert empty_res.etag == 'W/"e0"'
            assert empty_body == b""


async def test_open_get_byte_range_behavior() -> None:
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

    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session) as client,
    ):
        async with client.open_get(
            str(server.make_url("/full")), byte_range=(0, None)
        ) as res0:
            assert res0.status == 200
            assert b"".join([c async for c in res0.stream]) == b"0123456789"

        async with client.open_get(
            str(server.make_url("/partial")), byte_range=(2, 6)
        ) as res_part:
            assert res_part.status == 206
            assert res_part.content_range == "bytes 2-5/10"
            assert b"".join([c async for c in res_part.stream]) == b"cdef"

        async with client.open_get(
            str(server.make_url("/full")), byte_range=(1, None)
        ) as res_ignored:
            assert res_ignored.status == 200
            assert res_ignored.content_range is None

    assert seen_ranges == [None, "bytes=2-5", "bytes=1-"]


async def test_open_get_accepts_206_when_range_passed_in_headers() -> None:
    """open_get accepts 206 Partial Content when Range is passed via headers."""

    async def handle_get(_request: web.Request) -> web.Response:
        return web.Response(
            status=206, body=b"cd", headers={"Content-Range": "bytes 2-3/10"}
        )

    app = web.Application()
    app.router.add_get("/part", handle_get)

    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session) as client,
    ):
        url = str(server.make_url("/part"))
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


async def test_put_stream_chunked_and_content_length_and_preconditions() -> None:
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

    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session) as client,
    ):
        url = str(server.make_url("/item"))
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


async def test_put_stream_preserves_caller_content_type_header() -> None:
    """put_stream keeps caller headers['Content-Type'] when content_type is omitted."""
    seen_content_types: list[str | None] = []

    async def handle_put(request: web.Request) -> web.Response:
        seen_content_types.append(request.headers.get("Content-Type"))
        return web.Response(status=204)

    app = web.Application()
    app.router.add_put("/item", handle_put)

    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session) as client,
    ):
        url = str(server.make_url("/item"))
        await client.put_stream(url, b"hi", headers={"content-type": "text/custom"})
        await client.put_stream(url, b"hi")

    assert seen_content_types == ["text/custom", "application/octet-stream"]


async def test_mkcol_and_namespace_methods_pass_preconditions() -> None:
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

    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session) as client,
    ):
        url = str(server.make_url("/a"))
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
            await client.copy_resource(url, "/b", if_header="</b/> (<urn:uuid:2>)")
            == 201
        )
        assert (
            await client.move_resource(url, "/c", if_header="</c/> (<urn:uuid:3>)")
            == 204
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


async def test_lock_refresh_unlock_loopback_against_server() -> None:
    """WebDavClient LOCK, refresh_lock, and UNLOCK work end-to-end against create_app."""
    store = MemoryStore()
    await store.create_collection("/work")
    app = create_app(store, default_user="user")

    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session) as client,
    ):
        url = str(server.make_url("/work/"))
        created = await client.lock(
            url,
            scope="exclusive",
            depth="infinity",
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


async def test_lock_selects_matching_shared_lock_and_handles_201() -> None:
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

    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session) as client,
    ):
        url = str(server.make_url("/doc.txt"))
        result = await client.lock(url, scope="shared", depth="0")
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


async def test_lock_rejects_207_multistatus_and_missing_lock_token() -> None:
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

    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session) as client,
    ):
        with pytest.raises(aiohttp.ClientResponseError) as exc_207:
            await client.lock(str(server.make_url("/conflict")))
        assert exc_207.value.status == 207

        with pytest.raises(WebDavError, match="Lock-Token"):
            await client.lock(str(server.make_url("/missing-token")))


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
    kwargs: dict[str, str], match: str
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


async def test_lock_rejects_empty_lockdiscovery_response() -> None:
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

    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session) as client,
    ):
        with pytest.raises(WebDavError, match="empty DAV:lockdiscovery"):
            await client.lock(str(server.make_url("/empty-disc")))


async def test_unlock_rejects_invalid_token_and_non_204() -> None:
    """unlock() rejects malformed tokens and non-204 responses."""

    async def handle_unlock(_request: web.Request) -> web.Response:
        return web.Response(status=200)

    app = web.Application()
    app.router.add_route("UNLOCK", "/doc", handle_unlock)

    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session) as client,
    ):
        with pytest.raises(ValueError, match="Invalid lock token"):
            await client.unlock(str(server.make_url("/doc")), "not a uri")

        with pytest.raises(aiohttp.ClientResponseError) as exc:
            await client.unlock(
                str(server.make_url("/doc")),
                "urn:uuid:11111111-1111-1111-1111-111111111111",
            )
        assert exc.value.status == 200


async def test_sync_collection_auto_paginate_and_verbatim_custom_props() -> None:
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

    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session) as client,
    ):
        page = await client.sync_collection(
            str(server.make_url("/col")),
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


async def test_sync_collection_single_page_weak_etag_and_whitespace_cycle() -> None:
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

    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session) as client,
    ):
        url = str(server.make_url("/col"))
        page = await client.sync_collection(url, sync_token="data:,1")
        assert page.has_more is True
        assert page.resources[0].etag == 'W/"weak-1"'
        assert page.resources[0].properties == {}

        with pytest.raises(WebDavError, match="did not return a new sync token"):
            await client.sync_collection(url, sync_token="data:,1", auto_paginate=True)


async def test_sync_collection_raises_webdav_precondition_error() -> None:
    """sync_collection classifies DAV:valid-sync-token errors as WebDavPreconditionError."""

    async def handle_report(_request: web.Request) -> web.Response:
        return web.Response(
            status=403,
            content_type="application/xml",
            body=build_dav_error_xml(DAV, "valid-sync-token"),
        )

    app = web.Application()
    app.router.add_route("REPORT", "/col", handle_report)

    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session) as client,
    ):
        with pytest.raises(WebDavPreconditionError) as exc:
            await client.sync_collection(str(server.make_url("/col")), sync_token="old")
        assert "WebDAV precondition failed" in str(exc.value)


async def test_principal_property_search_returns_propfind_items() -> None:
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

    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session) as client,
    ):
        items = await client.principal_property_search(
            str(server.make_url("/principals/")), match="ali"
        )

    assert seen_depth == "0"
    assert len(items) == 1
    assert items[0].href == "/principals/alice/"
    assert items[0].displayname == "Alice"
