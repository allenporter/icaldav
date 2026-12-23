"""Shared pytest fixtures for client unit tests."""

from __future__ import annotations

from collections.abc import AsyncGenerator, Awaitable
from contextlib import AsyncExitStack
from typing import Protocol

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer
from aiohttp.typedefs import Handler

RouteSpec = tuple[str, str, Handler]


class MockHttpServerFactory(Protocol):
    """Callable protocol for the ``mock_http_server`` factory fixture."""

    def __call__(self, *routes: RouteSpec) -> Awaitable[TestServer]: ...


@pytest.fixture
async def mock_http_server() -> AsyncGenerator[MockHttpServerFactory]:
    """Factory fixture that starts an aiohttp ``TestServer`` for given ``(method, path, handler)`` routes."""
    async with AsyncExitStack() as stack:

        async def _start(*routes: RouteSpec) -> TestServer:
            app = web.Application()
            for method, path, handler in routes:
                app.router.add_route(method, path, handler)
            server = TestServer(app)
            await stack.enter_async_context(server)
            return server

        yield _start
