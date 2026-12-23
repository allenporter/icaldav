"""Unit tests for CalDavClient public interface and authentication."""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from aiohttp.typedefs import Handler

from icaldav.client.auth import AuthProfile
from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import CalDavAuthError, CalDavError
from icaldav.engine.models import ReportMultiStatus, ReportResource
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.xml.report import build_report_response, parse_sync_collection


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


@asynccontextmanager
async def _report_client(
    handler: Handler,
    path: str = "/work/",
) -> AsyncGenerator[tuple[CalDavClient, str]]:
    """Spin up a lightweight REPORT test server and yield `(client, url)`."""
    app = web.Application()
    app.router.add_route("REPORT", path, handler)
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        yield client, str(server.make_url(path))


def _sync_response(
    *,
    items: list[ReportResource] | None = None,
    sync_token: str | None = None,
    truncated_href: str | None = None,
) -> web.Response:
    """Build a 207 Multi-Status sync-collection response via `build_report_response`."""
    body = build_report_response(
        ReportMultiStatus(
            responses=items or [],
            sync_token=sync_token,
            has_more=truncated_href is not None,
            collection_href=truncated_href,
        )
    )
    return web.Response(status=207, body=body, content_type="application/xml")


@pytest.mark.asyncio
async def test_sync_collection_stops_immediately_without_507() -> None:
    """auto_paginate=True issues only 1 request when no 507 truncation entry is returned."""
    seen_tokens: list[str] = []

    async def handle_report(request: web.Request) -> web.Response:
        seen_tokens.append(parse_sync_collection(await request.read()).sync_token)
        return _sync_response(
            items=[ReportResource(href="/work/a.ics", etag="e1")],
            sync_token="https://example.com/sync/2",
        )

    async with _report_client(handle_report) as (client, url):
        resources, token = await client.sync_collection(
            url, sync_token="https://example.com/sync/1", auto_paginate=True
        )

    assert seen_tokens == ["https://example.com/sync/1"]
    assert [r.href for r in resources] == ["/work/a.ics"]
    assert token == "https://example.com/sync/2"


@pytest.mark.asyncio
async def test_sync_collection_follows_507_with_base_url_and_empty_page() -> None:
    """auto_paginate=True matches 507 against str(resp.url) and continues past empty pages."""
    pages = [
        _sync_response(
            items=[ReportResource(href="/caldav/work/a.ics", etag="e1")],
            sync_token="data:,1",
            truncated_href="/caldav/work/",
        ),
        _sync_response(sync_token="data:,2", truncated_href="/caldav/work/"),
        _sync_response(
            items=[ReportResource(href="/caldav/work/b.ics", etag="e2")],
            sync_token="data:,3",
        ),
    ]
    seen_tokens: list[str] = []

    async def handle_report(request: web.Request) -> web.Response:
        seen_tokens.append(parse_sync_collection(await request.read()).sync_token)
        return pages[len(seen_tokens) - 1]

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
        return _sync_response(
            items=[ReportResource(href="/work/a.ics", etag="e1")], sync_token=None
        )

    async with _report_client(handle_report) as (client, url):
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
        return _sync_response(sync_token=tok, truncated_href="/work/")

    async with _report_client(handle_report) as (client, url):
        with pytest.raises(CalDavError, match="did not return a new sync token"):
            await client.sync_collection(
                url, sync_token=initial_token, auto_paginate=True
            )

    assert calls == len(page_tokens)


@pytest.mark.asyncio
async def test_sync_collection_matches_507_after_redirect() -> None:
    """507 truncation href is matched against the final redirected resp.url."""
    seen_tokens: list[str] = []

    async def handle_redirect(_request: web.Request) -> web.Response:
        raise web.HTTPPermanentRedirect("/real/work/")

    async def handle_report(request: web.Request) -> web.Response:
        tok = parse_sync_collection(await request.read()).sync_token
        seen_tokens.append(tok)
        if tok == "":
            return _sync_response(
                items=[ReportResource(href="/real/work/a.ics", etag="e1")],
                sync_token="data:,1",
                truncated_href="/real/work/",
            )
        return _sync_response(
            items=[ReportResource(href="/real/work/b.ics", etag="e2")],
            sync_token="data:,2",
        )

    app = web.Application()
    app.router.add_route("REPORT", "/old/", handle_redirect)
    app.router.add_route("REPORT", "/real/work/", handle_report)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        resources, token = await client.sync_collection(
            str(server.make_url("/old/")), auto_paginate=True
        )

    assert seen_tokens == ["", "data:,1"]
    assert [r.href for r in resources] == ["/real/work/a.ics", "/real/work/b.ics"]
    assert token == "data:,2"
