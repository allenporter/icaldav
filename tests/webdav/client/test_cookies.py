"""Tests for per-client cookies on a shared `aiohttp.ClientSession`."""

from __future__ import annotations

from collections.abc import AsyncGenerator

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from icaldav.webdav.client.cookies import isolate_cookies


@pytest.fixture(name="server")
async def server_fixture() -> AsyncGenerator[TestServer]:
    """Serve an endpoint that returns the cookies it receives and sets one."""

    async def handle(request: web.Request) -> web.Response:
        response = web.json_response(dict(request.cookies))
        response.set_cookie("login", "alice")
        return response

    app = web.Application()
    app.router.add_get("/", handle)
    # Cookie jars ignore the cookies of IP address hosts by default.
    server = TestServer(app, host="localhost")
    async with server:
        yield server


async def _add_cookie(
    request: aiohttp.ClientRequest, handler: aiohttp.ClientHandlerType
) -> aiohttp.ClientResponse:
    """Client middleware that adds a cookie to the request."""
    request.update_cookies({"token": "middleware"})
    return await handler(request)


async def test_response_cookies_stay_out_of_session_jar(server: TestServer) -> None:
    """Cookies are sent again and can be read, but aren't added to the session's jar."""
    jar = aiohttp.CookieJar()
    url = server.make_url("/")
    async with aiohttp.ClientSession(cookie_jar=jar) as session:
        jar.update_cookies({"login": "bob"}, url)
        middlewares = isolate_cookies(session)
        async with session.get(url, middlewares=middlewares) as first:
            assert await first.json() == {}
            assert first.cookies["login"].value == "alice"
        async with session.get(url, middlewares=middlewares) as second:
            assert await second.json() == {"login": "alice"}

    assert [(cookie.key, cookie.value) for cookie in jar] == [("login", "bob")]


async def test_dummy_cookie_jar_keeps_cookies_disabled(server: TestServer) -> None:
    """No cookies are stored for a session whose owner disabled them."""
    async with aiohttp.ClientSession(
        cookie_jar=aiohttp.DummyCookieJar(), middlewares=(_add_cookie,)
    ) as session:
        middlewares = isolate_cookies(session)
        for _ in range(2):
            async with session.get(
                server.make_url("/"), middlewares=middlewares
            ) as response:
                assert await response.json() == {"token": "middleware"}


async def test_keeps_cookie_headers_and_middlewares_of_session(
    server: TestServer,
) -> None:
    """Only cookies from the session's jar are left out, even if the names are the same."""
    jar = aiohttp.CookieJar()
    url = server.make_url("/")
    async with aiohttp.ClientSession(
        cookie_jar=jar,
        headers=[("Cookie", "gateway=1"), ("Cookie", "lang=en")],
        middlewares=(_add_cookie,),
    ) as session:
        jar.update_cookies({"visitor": "bob", "gateway": "2", "token": "bob"}, url)
        async with session.get(url, middlewares=isolate_cookies(session)) as response:
            assert await response.json() == {
                "gateway": "1",
                "lang": "en",
                "token": "middleware",
            }
