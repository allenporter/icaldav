"""Shared pytest fixtures for WebDAV router and observer tests."""

from __future__ import annotations

from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import AsyncExitStack

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

type WebDavTestClient = TestClient[web.Request, web.Application]
type AiohttpClientFactory = Callable[[web.Application], Awaitable[WebDavTestClient]]


@pytest.fixture
async def aiohttp_client() -> AsyncGenerator[AiohttpClientFactory]:
    """Local `TestServer`/`TestClient` factory without requiring `pytest-aiohttp`."""
    async with AsyncExitStack() as stack:

        async def _factory(app: web.Application) -> WebDavTestClient:
            return await stack.enter_async_context(TestClient(TestServer(app)))

        yield _factory
