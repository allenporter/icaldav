"""Unit tests for CalDavClient public interface and authentication."""

import xml.etree.ElementTree as ET
from collections.abc import Sequence

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from icaldav.client.auth import AuthProfile
from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import CalDavAuthError, CalDavError
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.xml.namespaces import DAV


@pytest.mark.asyncio
async def test_client_context_manager() -> None:
    """Test CalDavClient lifecycle and operations using async context manager."""
    store = MemoryStore()
    app = create_app(store, default_user="user")

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/work"))
        items = await client.propfind(url, depth=0)
        assert len(items) == 1
        assert items[0].is_collection is True


@pytest.mark.asyncio
async def test_client_auth_error_challenge_parsing() -> None:
    """Test that 401 response with WWW-Authenticate header raises CalDavAuthError with parsed challenges."""

    async def handle_401(request: web.Request) -> web.Response:
        headers = {
            "WWW-Authenticate": 'Basic realm="TestRealm", Bearer realm="OAuthRealm"'
        }
        return web.Response(status=401, headers=headers)

    app = web.Application()
    app.router.add_route("PROPFIND", "/protected", handle_401)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/protected"))
        with pytest.raises(CalDavAuthError) as exc_info:
            await client.propfind(url)

        err = exc_info.value
        assert err.status == 401
        assert err.url == url
        assert len(err.challenges) > 0
        assert "Basic" in err.parse_schemes(err.challenges)


@pytest.mark.asyncio
async def test_client_with_auth_profile() -> None:
    """Test CalDavClient with basic and bearer AuthProfile instances."""
    # Basic auth profile
    p_basic = AuthProfile(username="alice", password="secretpassword")
    client_basic = CalDavClient(auth_profile=p_basic)
    assert client_basic.auth_profile == p_basic

    # Bearer auth profile
    p_bearer = AuthProfile(token="token123")
    client_bearer = CalDavClient(auth_profile=p_bearer)
    assert client_bearer.auth_profile == p_bearer


def _make_sync_xml(
    *,
    items: Sequence[tuple[str, str]] = (),
    sync_token: str | None = None,
    truncated_href: str | None = None,
) -> bytes:
    """Build a minimal RFC 6578 sync-collection 207 Multi-Status response body."""
    parts = ['<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:">']
    for href, etag in items:
        parts.append(
            f"<d:response><d:href>{href}</d:href>"
            f"<d:propstat><d:prop><d:getetag>{etag}</d:getetag></d:prop>"
            f"<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
        )
    if truncated_href is not None:
        parts.append(
            f"<d:response><d:href>{truncated_href}</d:href>"
            "<d:status>HTTP/1.1 507 Insufficient Storage</d:status>"
            "<d:error><d:number-of-matches-within-limits/></d:error></d:response>"
        )
    if sync_token is not None:
        parts.append(f"<d:sync-token>{sync_token}</d:sync-token>")
    parts.append("</d:multistatus>")
    return "".join(parts).encode("utf-8")


def _extract_request_token(body: bytes) -> str:
    root = ET.fromstring(body)
    return (root.findtext(f"{{{DAV}}}sync-token") or "").strip()


@pytest.mark.asyncio
async def test_sync_collection_stops_immediately_without_507() -> None:
    """auto_paginate=True issues only 1 request when no 507 truncation entry is returned."""
    seen_tokens: list[str] = []

    async def handle_report(request: web.Request) -> web.Response:
        seen_tokens.append(_extract_request_token(await request.read()))
        body = _make_sync_xml(
            items=[("/work/a.ics", '"e1"')],
            sync_token="https://example.com/sync/2",
        )
        return web.Response(status=207, body=body, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/work/"))
        resources, token = await client.sync_collection(
            url, sync_token="https://example.com/sync/1", auto_paginate=True
        )

    assert len(seen_tokens) == 1
    assert [r.href for r in resources] == ["/work/a.ics"]
    assert token == "https://example.com/sync/2"


@pytest.mark.asyncio
async def test_sync_collection_follows_507_with_base_url_and_empty_page() -> None:
    """auto_paginate=True matches 507 against str(resp.url) and continues past empty pages."""
    pages = [
        _make_sync_xml(
            items=[("/caldav/work/a.ics", '"e1"')],
            sync_token="data:,1",
            truncated_href="/caldav/work/",
        ),
        _make_sync_xml(
            items=[],
            sync_token="data:,2",
            truncated_href="/caldav/work/",
        ),
        _make_sync_xml(
            items=[("/caldav/work/b.ics", '"e2"')],
            sync_token="data:,3",
        ),
    ]
    seen_tokens: list[str] = []

    async def handle_report(request: web.Request) -> web.Response:
        seen_tokens.append(_extract_request_token(await request.read()))
        body = pages[len(seen_tokens) - 1]
        return web.Response(status=207, body=body, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/caldav/work/", handle_report)

    async with TestServer(app) as server:
        base_url = str(server.make_url("/caldav/"))
        async with (
            aiohttp.ClientSession(base_url=base_url) as session,
            CalDavClient(session=session) as client,
        ):
            resources, token = await client.sync_collection(
                "work/", sync_token="", limit=None, auto_paginate=True
            )

    assert seen_tokens == ["", "data:,1", "data:,2"]
    assert [r.href for r in resources] == ["/caldav/work/a.ics", "/caldav/work/b.ics"]
    assert token == "data:,3"


@pytest.mark.asyncio
async def test_sync_collection_no_507_missing_token_returns_none() -> None:
    """Non-truncated response omitting sync-token returns None instead of prior token."""

    async def handle_report(_request: web.Request) -> web.Response:
        body = _make_sync_xml(items=[("/work/a.ics", '"e1"')], sync_token=None)
        return web.Response(status=207, body=body, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/work/"))
        resources, token = await client.sync_collection(
            url, sync_token="data:,1", auto_paginate=True
        )

    assert [r.href for r in resources] == ["/work/a.ics"]
    assert token is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("initial_token", "page_tokens"),
    [
        ("", [None]),
        ("", [""]),
        ("  data:,1  ", ["data:,1"]),
        ("", ["data:,1", "data:,1"]),
        ("", ["data:,1", "data:,2", "data:,1"]),
    ],
)
async def test_sync_collection_507_without_advancing_token_raises(
    initial_token: str,
    page_tokens: list[str | None],
) -> None:
    """Truncated 507 responses that omit or repeat sync_token raise CalDavError."""
    calls = 0

    async def handle_report(_request: web.Request) -> web.Response:
        nonlocal calls
        tok = page_tokens[calls]
        calls += 1
        body = _make_sync_xml(sync_token=tok, truncated_href="/work/")
        return web.Response(status=207, body=body, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/work/"))
        with pytest.raises(CalDavError, match="did not return a new sync token"):
            await client.sync_collection(
                url, sync_token=initial_token, auto_paginate=True
            )

    assert calls == len(page_tokens)


@pytest.mark.asyncio
async def test_sync_collection_max_pages_bound() -> None:
    """auto_paginate=True enforces max_pages to prevent unbounded loops on fresh tokens."""
    calls = 0

    async def handle_report(_request: web.Request) -> web.Response:
        nonlocal calls
        calls += 1
        body = _make_sync_xml(sync_token=f"data:,{calls}", truncated_href="/work/")
        return web.Response(status=207, body=body, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/work/"))
        with pytest.raises(ValueError, match="max_pages must be positive"):
            await client.sync_collection(url, auto_paginate=True, max_pages=0)

        with pytest.raises(CalDavError, match="exceeded max_pages"):
            await client.sync_collection(url, auto_paginate=True, max_pages=3)

    assert calls == 3


@pytest.mark.asyncio
async def test_sync_collection_matches_507_after_redirect() -> None:
    """507 truncation href is matched against the final redirected resp.url."""
    seen_tokens: list[str] = []

    async def handle_redirect(_request: web.Request) -> web.Response:
        raise web.HTTPPermanentRedirect("/real/work/")

    async def handle_report(request: web.Request) -> web.Response:
        tok = _extract_request_token(await request.read())
        seen_tokens.append(tok)
        if tok == "":
            body = _make_sync_xml(
                items=[("/real/work/a.ics", '"e1"')],
                sync_token="data:,1",
                truncated_href="/real/work/",
            )
        else:
            body = _make_sync_xml(
                items=[("/real/work/b.ics", '"e2"')],
                sync_token="data:,2",
            )
        return web.Response(status=207, body=body, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/old/", handle_redirect)
    app.router.add_route("REPORT", "/real/work/", handle_report)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/old/"))
        resources, token = await client.sync_collection(url, auto_paginate=True)

    assert seen_tokens == ["", "data:,1"]
    assert [r.href for r in resources] == ["/real/work/a.ics", "/real/work/b.ics"]
    assert token == "data:,2"
