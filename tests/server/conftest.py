"""Shared pytest fixtures for CalDAV server unit and handler tests."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable, Sequence
from contextlib import AsyncExitStack
from typing import Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from aiohttp.typedefs import Middleware

from icaldav.server.auth import HttpAuthConfig
from icaldav.server.context import DEFAULT_MAX_RESOURCE_SIZE
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import MemoryPrincipalStore
from icaldav.store.types import PrincipalStore
from icaldav.webdav.server.auth import dict_basic_verifier

ANON_AUTH = HttpAuthConfig(
    basic_verifier=dict_basic_verifier({}),
    allow_anonymous=True,
    require_tls_for_basic=False,
)

type ServerTestClient = TestClient[web.Request, web.Application]
type ClientFactory = Callable[..., Awaitable[ServerTestClient]]
type StalledBodyFactory = Callable[
    [bytes], tuple[AsyncIterator[bytes], asyncio.Event, asyncio.Event]
]


@pytest.fixture
def store() -> MemoryStore:
    """Return a fresh in-memory calendar store."""
    return MemoryStore()


@pytest.fixture
async def make_client(store: MemoryStore) -> AsyncGenerator[ClientFactory]:
    """Return a factory creating `TestClient` instances backed by `store`."""
    async with AsyncExitStack() as stack:

        async def _factory(
            *,
            principal_store: PrincipalStore | None = None,
            auth: HttpAuthConfig | None = None,
            default_user: str | None = "user",
            max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE,
            client_max_size: int = DEFAULT_MAX_RESOURCE_SIZE,
            middlewares: Sequence[Middleware] = (),
            **kwargs: Any,
        ) -> ServerTestClient:
            resolved_principals = (
                principal_store
                if principal_store is not None
                else (MemoryPrincipalStore() if auth is not None else None)
            )
            app = create_app(
                store,
                principal_store=resolved_principals,
                auth=auth,
                default_user=default_user,
                max_resource_size=max_resource_size,
                client_max_size=client_max_size,
                **kwargs,
            )
            app.middlewares.extend(middlewares)
            return await stack.enter_async_context(TestClient(TestServer(app)))

        yield _factory


@pytest.fixture
async def client(make_client: ClientFactory) -> ServerTestClient:
    """Return an authenticated `TestClient` backed by `store`."""
    return await make_client()


@pytest.fixture
def stalled_body() -> StalledBodyFactory:
    """Return a helper that yields chunked bytes paused between first and second chunk."""

    def _build(
        payload: bytes,
    ) -> tuple[AsyncIterator[bytes], asyncio.Event, asyncio.Event]:
        started = asyncio.Event()
        release = asyncio.Event()

        async def _chunks() -> AsyncIterator[bytes]:
            yield payload[:16]
            started.set()
            await release.wait()
            yield payload[16:]

        return _chunks(), started, release

    return _build
