"""Tests for the thin ASGI 3.0 adapter (`icaldav.webdav.server.asgi`)."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from unittest.mock import patch
from xml.etree import ElementTree as ET

import pytest
from aiohttp import web

from icaldav.protocol import WELL_KNOWN_CALDAV
from icaldav.server import CalDavRouter
from icaldav.server import create_asgi_app as create_caldav_asgi_app
from icaldav.server.auth import HttpAuthConfig
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import MemoryPrincipalStore
from icaldav.store.types import PrincipalInfo
from icaldav.webdav.protocol import DAV, HttpMethod, qname
from icaldav.webdav.server import (
    asgi as asgi_mod,
)
from icaldav.webdav.server import (
    create_asgi_app as create_webdav_asgi_app,
)
from icaldav.webdav.server.asgi import AsgiApp, AsgiMessage, AsgiScope
from icaldav.webdav.server.auth import dict_basic_verifier, dict_bearer_verifier
from icaldav.webdav.store import MemoryStore as WebDavMemoryStore
from icaldav.webdav.store.types import ResourcePath

_ALICE = PrincipalInfo(
    user_id="alice",
    principal_path="/principals/alice/",
    calendar_home_path="/calendars/alice/",
    email="mailto:alice@example.com",
)
_BASIC_HDR = (b"authorization", b"Basic YWxpY2U6c2VjcmV0")
_ICS_HDR = (b"content-type", b"text/calendar")
_XML_HDR = (b"content-type", b"application/xml")
_SAMPLE_ICS = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:asgi-ev@example.com\r\n"
    b"DTSTAMP:20260715T090000Z\r\nDTSTART:20260715T100000Z\r\n"
    b"DTEND:20260715T110000Z\r\nSUMMARY:ASGI\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)


def _make_scope(
    method: object,
    path: str,
    *,
    raw_path: bytes | None = None,
    omit_raw_path: bool = False,
    root_path: str = "",
    query_string: bytes = b"",
    scheme: str = "http",
    http_version: str = "1.1",
    headers: list[tuple[bytes, bytes]] | None = None,
    server: tuple[str, int | None] | None = ("127.0.0.1", 8080),
) -> AsgiScope:
    scope: dict[str, object] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": http_version,
        "method": method,
        "scheme": scheme,
        "path": path,
        "root_path": root_path,
        "query_string": query_string,
        "headers": list(headers) if headers is not None else [],
        "client": ("127.0.0.1", 54321),
    }
    if not omit_raw_path:
        scope["raw_path"] = path.encode("latin-1") if raw_path is None else raw_path
    if server is not None:
        scope["server"] = server
    return scope


async def _send_asgi_messages(
    app: AsgiApp, scope: AsgiScope, messages: list[AsgiMessage]
) -> tuple[list[AsgiMessage], int]:
    msg_iter = iter(messages)
    sent: list[AsgiMessage] = []
    receive_calls = 0

    async def receive() -> AsgiMessage:
        nonlocal receive_calls
        receive_calls += 1
        try:
            return next(msg_iter)
        except StopIteration:
            return {"type": "http.disconnect"}

    async def send(message: AsgiMessage) -> None:
        sent.append(message)

    await app(scope, receive, send)
    return sent, receive_calls


async def _call_asgi(
    app: AsgiApp,
    scope: AsgiScope,
    body_chunks: list[bytes] | None = None,
    *,
    disconnect_after: bool = False,
) -> tuple[int, list[tuple[bytes, bytes]], list[bytes]]:
    chunks = list(body_chunks) if body_chunks is not None else [b""]
    messages: list[AsgiMessage] = [
        {"type": "http.request", "body": chunk, "more_body": idx < len(chunks) - 1}
        for idx, chunk in enumerate(chunks)
    ]
    if disconnect_after:
        messages.append({"type": "http.disconnect"})
    sent, _ = await _send_asgi_messages(app, scope, messages)
    start = sent[0]
    assert start["type"] == "http.response.start"
    body_parts = [
        bytes(msg["body"]) for msg in sent[1:] if msg["type"] == "http.response.body"
    ]
    return int(start["status"]), list(start["headers"]), body_parts


async def _run_lifespan(app: AsgiApp, events: list[str]) -> list[AsgiMessage]:
    queue = iter([{"type": ev} for ev in events])
    sent: list[AsgiMessage] = []

    async def receive() -> AsgiMessage:
        return next(queue)

    async def send(message: AsgiMessage) -> None:
        sent.append(message)

    await app({"type": "lifespan"}, receive, send)
    return sent


@asynccontextmanager
async def _open_asgi(
    *,
    base_path: str = "",
    max_resource_size: int | None = 1024 * 1024,
    client_max_size: int = 1024 * 1024,
    allow_anonymous: bool = False,
    with_calendar: bool = False,
) -> AsyncGenerator[tuple[MemoryStore, AsgiApp]]:
    store = MemoryStore()
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret"}),
        bearer_verifier=dict_bearer_verifier({"tok-alice": "alice"}),
        allow_anonymous=allow_anonymous,
        require_tls_for_basic=False,
    )
    router = CalDavRouter(
        store,
        principal_store=MemoryPrincipalStore([_ALICE]),
        auth=auth,
        owner_href="/principals/alice/",
        base_path=base_path,
        max_resource_size=max_resource_size,
        client_max_size=client_max_size,
    )
    asgi_app = router.create_asgi_app()
    try:
        if with_calendar:
            await _call_asgi(
                asgi_app, _make_scope(HttpMethod.MKCOL, "/cals/", headers=[_BASIC_HDR])
            )
            await _call_asgi(
                asgi_app,
                _make_scope(HttpMethod.MKCALENDAR, "/cals/work/", headers=[_BASIC_HDR]),
            )
        yield store, asgi_app
    finally:
        await asgi_app.cleanup()


async def test_asgi_invalid_client_max_size() -> None:
    with pytest.raises(ValueError, match="client_max_size"):
        AsgiApp(web.Application(), client_max_size=0)


async def test_asgi_lifespan_starts_and_closes_stores() -> None:
    store = MemoryStore()
    router = CalDavRouter(
        store,
        principal_store=MemoryPrincipalStore([_ALICE]),
        auth=HttpAuthConfig(
            basic_verifier=dict_basic_verifier({"alice": "secret"}),
            require_tls_for_basic=False,
        ),
    )
    asgi_app = router.create_asgi_app()
    closed = False
    orig_close = store.close

    async def _track_close() -> None:
        nonlocal closed
        closed = True
        await orig_close()

    with patch.object(store, "close", side_effect=_track_close):
        sent = await _run_lifespan(asgi_app, ["lifespan.startup", "lifespan.shutdown"])
    assert sent == [
        {"type": "lifespan.startup.complete"},
        {"type": "lifespan.shutdown.complete"},
    ]
    assert closed


async def test_asgi_lifespan_partial_startup_failure_runs_cleanup_and_blocks_retry() -> (
    None
):
    web_app = web.Application()
    cleaned_up = False

    async def _ctx(_app: web.Application) -> AsyncGenerator[None]:
        nonlocal cleaned_up
        try:
            yield
        finally:
            cleaned_up = True

    async def _boom(_app: web.Application) -> None:
        raise RuntimeError("startup boom")

    web_app.cleanup_ctx.append(_ctx)
    web_app.on_startup.append(_boom)
    asgi_app = AsgiApp(web_app)
    sent = await _run_lifespan(asgi_app, ["lifespan.startup"])
    assert sent == [{"type": "lifespan.startup.failed", "message": "startup boom"}]
    assert cleaned_up
    with pytest.raises(RuntimeError, match="failed during startup"):
        await _call_asgi(asgi_app, _make_scope(HttpMethod.GET, "/"))


async def test_asgi_lifespan_shutdown_failure() -> None:
    web_app = web.Application()

    async def _boom(_app: web.Application) -> None:
        raise RuntimeError("cleanup boom")

    web_app.on_cleanup.append(_boom)
    asgi_app = AsgiApp(web_app)
    sent = await _run_lifespan(asgi_app, ["lifespan.startup", "lifespan.shutdown"])
    assert sent == [
        {"type": "lifespan.startup.complete"},
        {"type": "lifespan.shutdown.failed", "message": "cleanup boom"},
    ]


async def test_asgi_concurrent_lazy_startup_and_cleanup_idempotency() -> None:
    web_app = web.Application()
    startup_calls = 0

    async def _on_startup(_app: web.Application) -> None:
        nonlocal startup_calls
        await asyncio.sleep(0)
        startup_calls += 1

    async def _ok(_req: web.Request) -> web.Response:
        return web.Response(text="ok")

    web_app.on_startup.append(_on_startup)
    web_app.router.add_get("/", _ok)
    asgi_app = AsgiApp(web_app)
    results = await asyncio.gather(
        _call_asgi(asgi_app, _make_scope(HttpMethod.GET, "/")),
        _call_asgi(asgi_app, _make_scope(HttpMethod.GET, "/")),
    )
    assert [st for st, _h, _b in results] == [200, 200]
    assert startup_calls == 1
    await asgi_app.cleanup()
    await asgi_app.cleanup()
    with pytest.raises(RuntimeError, match="already been cleaned up"):
        await _call_asgi(asgi_app, _make_scope(HttpMethod.GET, "/"))


async def test_asgi_unsupported_scope_raises() -> None:
    async with _open_asgi() as (_store, asgi_app):

        async def receive() -> AsgiMessage:
            return {"type": "websocket.disconnect"}

        async def send(_msg: AsgiMessage) -> None:
            return

        with pytest.raises(NotImplementedError, match="websocket"):
            await asgi_app({"type": "websocket"}, receive, send)


async def test_asgi_caldav_lifecycle_and_auth() -> None:
    async with _open_asgi(allow_anonymous=True) as (_store, asgi_app):
        st_401, hdrs_401, _ = await _call_asgi(
            asgi_app,
            _make_scope(HttpMethod.PROPFIND, "/", headers=[_XML_HDR, (b"depth", b"0")]),
            [
                b'<D:propfind xmlns:D="DAV:"><D:prop>'
                b"<D:current-user-principal/></D:prop></D:propfind>"
            ],
        )
        assert st_401 == 401
        assert len([v for k, v in hdrs_401 if k == b"www-authenticate"]) == 2
        assert {k for k, _v in hdrs_401}.isdisjoint(
            {b"transfer-encoding", b"connection", b"date", b"server"}
        )

        st_opt_anon, _h_anon, b_anon = await _call_asgi(
            asgi_app, _make_scope(HttpMethod.OPTIONS, "*")
        )
        assert st_opt_anon == 403
        assert b"need-privileges" in b"".join(b_anon)

        st_opt, hdrs_opt, _ = await _call_asgi(
            asgi_app, _make_scope(HttpMethod.OPTIONS, "*", headers=[_BASIC_HDR])
        )
        assert st_opt == 200
        assert b"access-control" in dict(hdrs_opt)[b"dav"].lower()

        st_wk, hdrs_wk, _ = await _call_asgi(
            asgi_app, _make_scope(HttpMethod.GET, WELL_KNOWN_CALDAV)
        )
        assert st_wk == 301
        assert dict(hdrs_wk)[b"location"] == b"/"

        for method, path in (
            (HttpMethod.MKCOL, "/calendars/"),
            (HttpMethod.MKCOL, "/calendars/alice/"),
            (HttpMethod.MKCALENDAR, "/calendars/alice/work/"),
        ):
            st, _h, _b = await _call_asgi(
                asgi_app, _make_scope(method, path, headers=[_BASIC_HDR])
            )
            assert st == 201

        st_put, hdrs_put, _ = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.PUT,
                "/calendars/alice/work/ev.ics",
                headers=[
                    _BASIC_HDR,
                    _ICS_HDR,
                    (b"content-length", str(len(_SAMPLE_ICS)).encode("ascii")),
                ],
            ),
            [_SAMPLE_ICS],
        )
        assert st_put == 201
        etag = dict(hdrs_put)[b"etag"]

        st_get, hdrs_get, body_get = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.GET, "/calendars/alice/work/ev.ics", headers=[_BASIC_HDR]
            ),
        )
        assert st_get == 200
        assert b"".join(body_get) == _SAMPLE_ICS
        assert dict(hdrs_get)[b"etag"] == etag

        st_pf, _h, body_pf = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.PROPFIND,
                "/calendars/alice/work/",
                headers=[_BASIC_HDR, _XML_HDR, (b"depth", b"1")],
            ),
            [b'<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>'],
        )
        assert st_pf == 207
        hrefs = [
            el.text
            for el in ET.fromstring(b"".join(body_pf)).findall(
                f".//{qname(DAV, 'href')}"
            )
        ]
        assert "/calendars/alice/work/ev.ics" in hrefs

        st_cq, _h, body_cq = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.REPORT,
                "/calendars/alice/work/",
                headers=[_BASIC_HDR, _XML_HDR, (b"depth", b"1")],
            ),
            [
                b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
                b"<D:prop><D:getetag/></D:prop>"
                b'<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
                b"</C:calendar-query>"
            ],
        )
        assert st_cq == 207
        assert (
            ET.fromstring(b"".join(body_cq)).findtext(
                f".//{qname(DAV, 'response')}/{qname(DAV, 'href')}"
            )
            == "/calendars/alice/work/ev.ics"
        )

        st_del, _h, _b = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.DELETE, "/calendars/alice/work/ev.ics", headers=[_BASIC_HDR]
            ),
        )
        assert st_del == 204


async def test_asgi_base_path_non_stripping_starlette_mount() -> None:
    async with _open_asgi(base_path="/dav", allow_anonymous=True) as (store, asgi_app):
        st_wk, hdrs_wk, _ = await _call_asgi(
            asgi_app,
            _make_scope(HttpMethod.GET, "/dav/.well-known/caldav", root_path="/dav"),
        )
        assert st_wk == 301
        assert dict(hdrs_wk)[b"location"] == b"/dav/"

        st_opt, _h, _b = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.OPTIONS, "*", root_path="/dav", headers=[_BASIC_HDR]
            ),
        )
        assert st_opt == 200

        st_root, _h, body_root = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.PROPFIND,
                "/dav",
                root_path="/dav",
                headers=[_BASIC_HDR, _XML_HDR, (b"depth", b"0")],
            ),
            [
                b'<D:propfind xmlns:D="DAV:"><D:prop>'
                b"<D:current-user-principal/></D:prop></D:propfind>"
            ],
        )
        assert st_root == 207
        assert (
            ET.fromstring(b"".join(body_root)).findtext(
                f".//{qname(DAV, 'current-user-principal')}/{qname(DAV, 'href')}"
            )
            == "/dav/principals/alice/"
        )

        # Prefix matching must respect segment boundaries (/david != /dav).
        assert (
            await _call_asgi(
                asgi_app,
                _make_scope(HttpMethod.GET, "/david", headers=[_BASIC_HDR]),
            )
        )[0] == 404

        # Non-stripping match takes precedence so /dav/dav/... resolves under /dav.
        assert (
            await _call_asgi(
                asgi_app,
                _make_scope(
                    HttpMethod.MKCOL,
                    "/dav/dav/",
                    root_path="/dav",
                    headers=[_BASIC_HDR],
                ),
            )
        )[0] == 201
        assert await store.collection_exists("/dav")


async def test_asgi_base_path_stripping_proxy() -> None:
    async with _open_asgi(base_path="/dav", allow_anonymous=True) as (store, asgi_app):
        st_bare, _h, body_bare = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.PROPFIND,
                "",
                raw_path=b"",
                root_path="/dav",
                query_string=b"x=1",
                headers=[_BASIC_HDR, _XML_HDR, (b"depth", b"0")],
            ),
            [
                b'<D:propfind xmlns:D="DAV:"><D:prop>'
                b"<D:resourcetype/></D:prop></D:propfind>"
            ],
        )
        assert st_bare == 207
        assert (
            ET.fromstring(b"".join(body_bare)).findtext(
                f".//{qname(DAV, 'response')}/{qname(DAV, 'href')}"
            )
            == "/dav/"
        )

        assert (
            await _call_asgi(
                asgi_app,
                _make_scope(
                    HttpMethod.MKCOL, "/cal/", root_path="/dav", headers=[_BASIC_HDR]
                ),
            )
        )[0] == 201
        assert await store.collection_exists("/cal")

        # Non-leading-slash relative path under stripping root_path must fail 400.
        assert (
            await _call_asgi(
                asgi_app,
                _make_scope(
                    HttpMethod.GET,
                    "foo",
                    raw_path=b"foo",
                    root_path="/dav",
                    headers=[_BASIC_HDR],
                ),
            )
        )[0] == 400


async def test_asgi_base_path_with_spaces_percent_encoded() -> None:
    async with _open_asgi(base_path="/my cal") as (store, asgi_app):
        st, _h, _b = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.MKCOL,
                "/my cal/work/",
                raw_path=b"/my%20cal/work/",
                headers=[_BASIC_HDR],
            ),
        )
        assert st == 201
        assert await store.collection_exists("/work")


async def test_asgi_streaming_put_backpressure_range_head_and_304() -> None:
    async with _open_asgi(max_resource_size=None, with_calendar=True) as (
        _store,
        asgi_app,
    ):
        # Exceed 256 KiB StreamReader high-water mark so pause_reading/resume_reading execute.
        padding = b"X-PAD:" + (b"A" * (320 * 1024)) + b"\r\n"
        large_ics = _SAMPLE_ICS.replace(
            b"SUMMARY:ASGI\r\n", b"SUMMARY:ASGI\r\n" + padding
        )
        chunks = [large_ics[i : i + 32768] for i in range(0, len(large_ics), 32768)]
        pauses = 0
        orig_pause = asgi_mod._AsgiRequestProtocol.pause_reading

        def _track_pause(self: asgi_mod._AsgiRequestProtocol) -> None:
            nonlocal pauses
            pauses += 1
            orig_pause(self)

        with patch.object(asgi_mod._AsgiRequestProtocol, "pause_reading", _track_pause):
            st_put, hdrs_put, _ = await _call_asgi(
                asgi_app,
                _make_scope(
                    HttpMethod.PUT,
                    "/cals/work/large.ics",
                    headers=[_BASIC_HDR, _ICS_HDR],
                ),
                chunks,
            )
        assert st_put == 201
        assert pauses >= 1
        etag = dict(hdrs_put)[b"etag"]

        st_ow, _h, body_ow = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.PUT, "/cals/work/large.ics", headers=[_BASIC_HDR, _ICS_HDR]
            ),
            chunks,
        )
        assert st_ow == 204
        assert b"".join(body_ow) == b""

        st_get, _h, body_chunks = await _call_asgi(
            asgi_app,
            _make_scope(HttpMethod.GET, "/cals/work/large.ics", headers=[_BASIC_HDR]),
        )
        assert st_get == 200
        assert b"".join(body_chunks) == large_ics

        st_range, hdrs_range, body_range = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.GET,
                "/cals/work/large.ics",
                headers=[_BASIC_HDR, (b"range", b"bytes=0-14")],
            ),
        )
        assert st_range == 206
        assert dict(hdrs_range)[b"content-range"].startswith(b"bytes 0-14/")
        assert b"".join(body_range) == large_ics[:15]

        st_head, hdrs_head, body_head = await _call_asgi(
            asgi_app,
            _make_scope(HttpMethod.HEAD, "/cals/work/large.ics", headers=[_BASIC_HDR]),
        )
        assert st_head == 200
        assert int(dict(hdrs_head)[b"content-length"]) == len(large_ics)
        assert b"".join(body_head) == b""

        st_304, _h, body_304 = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.GET,
                "/cals/work/large.ics",
                headers=[_BASIC_HDR, (b"if-none-match", etag)],
            ),
        )
        assert st_304 == 304
        assert b"".join(body_304) == b""


async def test_asgi_streaming_get_forwards_chunks_incrementally() -> None:
    async with _open_asgi(with_calendar=True) as (store, asgi_app):
        await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.PUT, "/cals/work/ev.ics", headers=[_BASIC_HDR, _ICS_HDR]
            ),
            [_SAMPLE_ICS],
        )
        part = len(_SAMPLE_ICS) // 3
        expected_parts = [
            _SAMPLE_ICS[:part],
            _SAMPLE_ICS[part : part * 2],
            _SAMPLE_ICS[part * 2 :],
        ]

        async def _chunked_read(
            _path: ResourcePath, *, start: int = 0, end: int | None = None
        ) -> AsyncGenerator[bytes]:
            del start, end
            for piece in expected_parts:
                yield piece

        with patch.object(store, "open_read", side_effect=_chunked_read):
            sent, _ = await _send_asgi_messages(
                asgi_app,
                _make_scope(HttpMethod.GET, "/cals/work/ev.ics", headers=[_BASIC_HDR]),
                [{"type": "http.request", "body": b"", "more_body": False}],
            )
        body_msgs = [m for m in sent if m["type"] == "http.response.body"]
        assert [(m["body"], m["more_body"]) for m in body_msgs] == [
            (expected_parts[0], True),
            (expected_parts[1], True),
            (expected_parts[2], True),
            (b"", False),
        ]


async def test_asgi_streaming_put_exceeds_max_resource_size() -> None:
    async with _open_asgi(max_resource_size=256, with_calendar=True) as (
        _store,
        asgi_app,
    ):
        st, _h, _b = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.PUT, "/cals/work/big.ics", headers=[_BASIC_HDR, _ICS_HDR]
            ),
            [b"A" * 200, b"B" * 200, b"C" * 200],
        )
        assert st == 403


async def test_asgi_expect_100_continue_defers_receive_until_authorized() -> None:
    async with _open_asgi(with_calendar=True) as (_store, asgi_app):
        sent_401, recv_calls = await _send_asgi_messages(
            asgi_app,
            _make_scope(
                HttpMethod.PUT,
                "/cals/work/ev.ics",
                headers=[_ICS_HDR, (b"expect", b"100-continue")],
            ),
            [{"type": "http.request", "body": _SAMPLE_ICS, "more_body": False}],
        )
        assert sent_401[0]["status"] == 401
        assert recv_calls == 0

        st_ok, _h, _b = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.PUT,
                "/cals/work/ev.ics",
                headers=[_BASIC_HDR, _ICS_HDR, (b"expect", b"100-continue")],
            ),
            [_SAMPLE_ICS],
        )
        assert st_ok == 201


@pytest.mark.parametrize(
    ("http_version", "expect_headers"),
    [
        ("1.1", [(b"expect", b"something-else")]),
        ("1.1", [(b"expect", b"100-continue"), (b"expect", b"bogus")]),
        ("2", [(b"expect", b"bogus")]),
    ],
)
async def test_asgi_invalid_expect_returns_417(
    http_version: str, expect_headers: list[tuple[bytes, bytes]]
) -> None:
    async with _open_asgi(with_calendar=True) as (_store, asgi_app):
        st, _h, _b = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.PUT,
                "/cals/work/ev.ics",
                http_version=http_version,
                headers=[_BASIC_HDR, _ICS_HDR, *expect_headers],
            ),
            [_SAMPLE_ICS],
        )
        assert st == 417


async def test_asgi_https_same_origin_copy_and_ipv6_server_fallback() -> None:
    async with _open_asgi(with_calendar=True) as (store, asgi_app):
        await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.PUT, "/cals/work/ev.ics", headers=[_BASIC_HDR, _ICS_HDR]
            ),
            [_SAMPLE_ICS],
        )
        await _call_asgi(
            asgi_app,
            _make_scope(HttpMethod.MKCALENDAR, "/cals/other/", headers=[_BASIC_HDR]),
        )
        st, _h, _b = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.COPY,
                "/cals/work/ev.ics",
                scheme="https",
                server=("::1", 8443),
                headers=[
                    _BASIC_HDR,
                    (b"destination", b"https://[::1]:8443/cals/other/ev2.ics"),
                ],
            ),
        )
        assert st == 201
        assert await store.get_resource("/cals/other/ev2.ics") is not None


@pytest.mark.parametrize("http_version", ["1.0", "1.1", "2", "3"])
async def test_asgi_http_versions(http_version: str) -> None:
    async with _open_asgi(allow_anonymous=True) as (_store, asgi_app):
        st, _h, _b = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.OPTIONS,
                "*",
                http_version=http_version,
                headers=[_BASIC_HDR],
            ),
        )
        assert st == 200


@pytest.mark.parametrize(
    ("method", "scheme", "http_version", "headers"),
    [
        (
            HttpMethod.GET,
            "http",
            "1.1",
            [(b"content-length", b"5"), (b"transfer-encoding", b"chunked")],
        ),
        (HttpMethod.GET, "http", "1.0", [(b"transfer-encoding", b"chunked")]),
        (HttpMethod.GET, "http", "2", [(b"transfer-encoding", b"chunked")]),
        (HttpMethod.GET, "http", "3", [(b"transfer-encoding", b"chunked")]),
        (HttpMethod.GET, "http", "1.1", [(b"host", b"a"), (b"host", b"b")]),
        (HttpMethod.GET, "http", "1.1", [(b"host", b"example.com:abc")]),
        (HttpMethod.GET, "http", "1.1", [(b"host", b"example.com:")]),
        (HttpMethod.GET, "http", "1.1", [(b"host", b"user@evil.com")]),
        (HttpMethod.GET, "http", "1.1", [(b"host", b"example.com:99999")]),
        (HttpMethod.GET, "http", "1.1", [(b"host", b"evil com")]),
        (
            HttpMethod.GET,
            "http",
            "1.1",
            [(b"content-type", b"text/plain"), (b"content-type", b"text/calendar")],
        ),
        (
            HttpMethod.GET,
            "http",
            "1.1",
            [(b"content-length", b"5"), (b"content-length", b"5")],
        ),
        (HttpMethod.GET, "http", "1.1", [(b"content-length", b"+5")]),
        (HttpMethod.GET, "http", "1.1", [(b"content-length", b"1_0")]),
        (HttpMethod.GET, "http", "1.1", [(b"content-length", b"abc")]),
        (HttpMethod.GET, "http", "1.1", [(b"x-bad", b"val\r\ninjected")]),
        (HttpMethod.GET, "http", "1.1", [(b"x-bad", b"val\x0bctl")]),
        (HttpMethod.GET, "http", "1.1", [(b"bad header", b"value")]),
        (HttpMethod.GET, "ftp", "1.1", []),
        (HttpMethod.GET, "http", "0.9", []),
        (None, "http", "1.1", []),
    ],
)
async def test_asgi_framing_validation_errors(
    method: object,
    scheme: str,
    http_version: str,
    headers: list[tuple[bytes, bytes]],
) -> None:
    async with _open_asgi(allow_anonymous=True) as (_store, asgi_app):
        st, _h, _b = await _call_asgi(
            asgi_app,
            _make_scope(
                method,
                "/",
                scheme=scheme,
                http_version=http_version,
                headers=headers,
            ),
        )
        assert st == 400


async def test_asgi_allows_htab_in_header_value_and_strips_connection_nominated() -> (
    None
):
    web_app = web.Application()

    async def _handler(req: web.Request) -> web.Response:
        return web.Response(
            text=req.headers["X-Tab"],
            headers={
                "Connection": "X-Custom-Hop",
                "X-Custom-Hop": "drop-me",
                "X-Keep": "stay",
            },
        )

    web_app.router.add_get("/", _handler)
    custom_asgi = AsgiApp(web_app)
    try:
        st, hdrs, body = await _call_asgi(
            custom_asgi, _make_scope(HttpMethod.GET, "/", headers=[(b"x-tab", b"a\tb")])
        )
        assert st == 200
        assert b"".join(body) == b"a\tb"
        hdr_dict = dict(hdrs)
        assert b"connection" not in hdr_dict
        assert b"x-custom-hop" not in hdr_dict
        assert hdr_dict[b"x-keep"] == b"stay"
    finally:
        await custom_asgi.cleanup()


async def test_asgi_duplicate_depth_returns_400() -> None:
    async with _open_asgi() as (_store, asgi_app):
        st, _h, _b = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.PROPFIND,
                "/",
                headers=[_BASIC_HDR, (b"depth", b"0"), (b"depth", b"1")],
            ),
        )
        assert st == 400


async def test_asgi_content_encoding_gzip_returns_415() -> None:
    async with _open_asgi() as (_store, asgi_app):
        st, _h, _b = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.PUT,
                "/cals/work/ev.ics",
                headers=[_BASIC_HDR, _ICS_HDR, (b"content-encoding", b"gzip")],
            ),
            [_SAMPLE_ICS],
        )
        assert st == 415


@pytest.mark.parametrize(
    ("path", "raw_path", "omit_raw_path", "expected_status"),
    [
        ("/calendars/..%2Fsecret", b"/calendars/..%2Fsecret", False, 400),
        ("//evil.com/a", b"//evil.com/a", False, 400),
        ("", b"", False, 400),
        ("/a%2Fb", b"/a%2Fb", False, 400),
        ("/calendars/100% done", None, True, 404),
    ],
)
async def test_asgi_wire_path_security(
    path: str, raw_path: bytes | None, omit_raw_path: bool, expected_status: int
) -> None:
    async with _open_asgi() as (_store, asgi_app):
        st, _h, _b = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.GET,
                path,
                raw_path=raw_path,
                omit_raw_path=omit_raw_path,
                headers=[_BASIC_HDR],
            ),
        )
        assert st == expected_status


async def test_asgi_preserves_query_string_and_raw_path() -> None:
    web_app = web.Application()

    async def _echo(req: web.Request) -> web.Response:
        return web.Response(text=f"{req.raw_path}|{req.rel_url.query_string}")

    web_app.router.add_get("/items", _echo)
    asgi_app = AsgiApp(web_app)
    try:
        st, _h, body = await _call_asgi(
            asgi_app,
            _make_scope(HttpMethod.GET, "/items", query_string=b"foo=bar&n=1"),
        )
        assert st == 200
        assert b"".join(body) == b"/items?foo=bar&n=1|foo=bar&n=1"
    finally:
        await asgi_app.cleanup()


async def test_asgi_client_max_size_xml_body() -> None:
    async with _open_asgi(client_max_size=64) as (_store, asgi_app):
        st, _h, _b = await _call_asgi(
            asgi_app,
            _make_scope(HttpMethod.PROPFIND, "/", headers=[_BASIC_HDR, _XML_HDR]),
            [b" " * 128],
        )
        assert st == 413


async def test_asgi_disconnect_before_body_complete() -> None:
    async with _open_asgi(with_calendar=True) as (store, asgi_app):
        sent, _ = await _send_asgi_messages(
            asgi_app,
            _make_scope(
                HttpMethod.PUT, "/cals/work/cut.ics", headers=[_BASIC_HDR, _ICS_HDR]
            ),
            [
                {"type": "http.request", "body": b"BEGIN:", "more_body": True},
                {"type": "http.disconnect"},
            ],
        )
        assert sent == []
        assert await store.get_resource("/cals/work/cut.ics") is None


async def test_asgi_disconnect_after_body_complete() -> None:
    async with _open_asgi(with_calendar=True) as (_store, asgi_app):
        st, _h, _b = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.PUT, "/cals/work/ok.ics", headers=[_BASIC_HDR, _ICS_HDR]
            ),
            [_SAMPLE_ICS],
            disconnect_after=True,
        )
        assert st == 201


async def test_asgi_backend_connection_reset_returns_500() -> None:
    async with _open_asgi(with_calendar=True) as (store, asgi_app):
        with patch.object(
            store, "get_resource_meta", side_effect=ConnectionResetError("db reset")
        ):
            st, _h, body = await _call_asgi(
                asgi_app,
                _make_scope(HttpMethod.GET, "/cals/work/ev.ics", headers=[_BASIC_HDR]),
            )
        assert st == 500
        assert b"".join(body) == b"Internal Server Error"


async def test_asgi_backend_connection_reset_after_start_reraises() -> None:
    async with _open_asgi(with_calendar=True) as (store, asgi_app):
        await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.PUT, "/cals/work/ev.ics", headers=[_BASIC_HDR, _ICS_HDR]
            ),
            [_SAMPLE_ICS],
        )

        async def _reset_read(
            _path: ResourcePath, *, start: int = 0, end: int | None = None
        ) -> AsyncGenerator[bytes]:
            del start, end
            yield b"partial"
            raise ConnectionResetError("storage dropped")

        with patch.object(store, "open_read", side_effect=_reset_read):
            with pytest.raises(ConnectionResetError, match="storage dropped"):
                await _send_asgi_messages(
                    asgi_app,
                    _make_scope(
                        HttpMethod.GET, "/cals/work/ev.ics", headers=[_BASIC_HDR]
                    ),
                    [{"type": "http.request", "body": b"", "more_body": False}],
                )


async def test_asgi_mid_stream_response_error_does_not_double_start() -> None:
    async with _open_asgi(with_calendar=True) as (store, asgi_app):
        await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.PUT, "/cals/work/ev.ics", headers=[_BASIC_HDR, _ICS_HDR]
            ),
            [_SAMPLE_ICS],
        )

        async def _broken_read(
            _path: ResourcePath, *, start: int = 0, end: int | None = None
        ) -> AsyncGenerator[bytes]:
            del start, end
            yield b"partial"
            await asyncio.sleep(0)
            raise OSError("disk read failure")

        sent: list[AsgiMessage] = []

        async def receive() -> AsgiMessage:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(msg: AsgiMessage) -> None:
            sent.append(msg)

        with patch.object(store, "open_read", side_effect=_broken_read):
            with pytest.raises(OSError, match="disk read failure"):
                await asgi_app(
                    _make_scope(
                        HttpMethod.GET, "/cals/work/ev.ics", headers=[_BASIC_HDR]
                    ),
                    receive,
                    send,
                )
        starts = [m for m in sent if m["type"] == "http.response.start"]
        assert len(starts) == 1
        assert starts[0]["status"] == 200


async def test_asgi_unhandled_error_before_start_returns_500() -> None:
    web_app = web.Application()

    async def _boom(_req: web.Request) -> web.Response:
        raise RuntimeError("unexpected")

    web_app.router.add_get("/", _boom)
    asgi_app = AsgiApp(web_app)
    try:
        st, hdrs, body = await _call_asgi(asgi_app, _make_scope(HttpMethod.GET, "/"))
        assert st == 500
        assert dict(hdrs)[b"content-type"].startswith(b"text/plain")
        assert b"".join(body) == b"Internal Server Error"
    finally:
        await asgi_app.cleanup()


async def test_webdav_create_asgi_app_put_and_get() -> None:
    """`icaldav.webdav.server.create_asgi_app` serves WebDAV directly over ASGI 3.0."""
    asgi_app = create_webdav_asgi_app(WebDavMemoryStore(), base_path="/dav")
    try:
        st, _, _ = await _call_asgi(
            asgi_app,
            _make_scope(HttpMethod.MKCOL, "/dav/docs/"),
        )
        assert st == 201
        st, _, _ = await _call_asgi(
            asgi_app,
            _make_scope(
                HttpMethod.PUT,
                "/dav/docs/hello.txt",
                headers=[(b"content-type", b"text/plain")],
            ),
            body_chunks=[b"hello webdav"],
        )
        assert st == 201
        st, _, chunks = await _call_asgi(
            asgi_app,
            _make_scope(HttpMethod.GET, "/dav/docs/hello.txt"),
        )
        assert st == 200
        assert b"".join(chunks) == b"hello webdav"
    finally:
        await asgi_app.cleanup()


async def test_caldav_create_asgi_app_factory() -> None:
    """`icaldav.server.create_asgi_app` wraps `CalDavRouter.create_asgi_app()`."""
    asgi_app = create_caldav_asgi_app(MemoryStore(), default_user="user")
    try:
        st, _, _ = await _call_asgi(
            asgi_app,
            _make_scope(HttpMethod.OPTIONS, "/"),
        )
        assert st == 200
    finally:
        await asgi_app.cleanup()
