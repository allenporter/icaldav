"""Shared pytest fixtures for the icaldav test suite."""

from __future__ import annotations

from collections.abc import AsyncGenerator, Awaitable, Sequence
from contextlib import AsyncExitStack
from dataclasses import dataclass
from typing import Protocol

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from aiohttp.typedefs import Handler, Middleware

from icaldav.client.client import CalDavClient
from icaldav.server.access import USER_REQUEST_KEY
from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import (
    InMemoryPrincipalStore,
    PrincipalInfo,
    PrincipalStore,
)
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import LocalStore
from icaldav.xml.namespaces import DEFAULT_MAX_RESOURCE_SIZE

TestHttpClient = TestClient[web.Request, web.Application]

ALICE_PRINCIPAL = PrincipalInfo(
    user_id="alice",
    principal_path="/principals/alice/",
    calendar_home_path="/",
    email="mailto:alice@example.com",
    display_name="Alice",
)

BOB_PRINCIPAL = PrincipalInfo(
    user_id="bob",
    principal_path="/principals/bob/",
    calendar_home_path="/",
    email="mailto:bob@example.com",
    display_name="Bob",
)


@web.middleware
async def header_user_middleware(
    request: web.Request, handler: Handler
) -> web.StreamResponse:
    """Populate ``request[USER_REQUEST_KEY]`` from ``X-Test-User`` header."""
    user = request.headers.get("X-Test-User")
    if user:
        request[USER_REQUEST_KEY] = user
    return await handler(request)


class ServerClientFactory(Protocol):
    """Callable protocol for the ``make_server_client`` factory fixture."""

    def __call__(
        self,
        *,
        store: LocalStore | None = None,
        principal_store: PrincipalStore | None = None,
        principals: Sequence[PrincipalInfo] | None = None,
        default_user: str | None = None,
        max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE,
        client_max_size: int = DEFAULT_MAX_RESOURCE_SIZE,
        auth: HttpAuthConfig | None = None,
        prepend_middlewares: Sequence[Middleware] = (),
    ) -> Awaitable[TestHttpClient]: ...


@dataclass
class LoopbackHarness:
    """In-process CalDavClient connected to a CalDavRouter TestServer."""

    client: CalDavClient
    test_client: TestHttpClient
    server: TestServer
    store: MemoryStore
    base_url: str


@pytest.fixture
async def memory_store() -> AsyncGenerator[MemoryStore]:
    """Yield a fresh in-memory store and close it on teardown."""
    backend = MemoryStore()
    try:
        yield backend
    finally:
        await backend.close()


@pytest.fixture(params=["memory", "sqlite"])
async def store(request: pytest.FixtureRequest) -> AsyncGenerator[LocalStore]:
    """Yield a freshly initialized ``LocalStore`` for each storage backend."""
    if request.param == "memory":
        backend: LocalStore = MemoryStore()
    elif request.param == "sqlite":
        backend = SQLiteStore(":memory:")
    else:
        raise ValueError(f"Unknown store backend: {request.param}")
    try:
        yield backend
    finally:
        await backend.close()


@pytest.fixture
async def make_server_client() -> AsyncGenerator[ServerClientFactory]:
    """Factory fixture creating aiohttp ``TestClient`` instances with automatic cleanup."""
    async with AsyncExitStack() as stack:

        async def _factory(
            *,
            store: LocalStore | None = None,
            principal_store: PrincipalStore | None = None,
            principals: Sequence[PrincipalInfo] | None = None,
            default_user: str | None = None,
            max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE,
            client_max_size: int = DEFAULT_MAX_RESOURCE_SIZE,
            auth: HttpAuthConfig | None = None,
            prepend_middlewares: Sequence[Middleware] = (),
        ) -> TestHttpClient:
            if principal_store is not None and principals is not None:
                raise ValueError(
                    "Specify either principal_store or principals, not both"
                )
            active_store = store
            if active_store is None:
                active_store = MemoryStore()
                stack.push_async_callback(active_store.close)
            active_ps = principal_store
            if active_ps is None and principals is not None:
                active_ps = InMemoryPrincipalStore(principals=list(principals))
                stack.push_async_callback(active_ps.close)
            app = create_app(
                active_store,
                principal_store=active_ps,
                default_user=default_user,
                max_resource_size=max_resource_size,
                client_max_size=client_max_size,
                auth=auth,
            )
            for mw in reversed(prepend_middlewares):
                app.middlewares.insert(0, mw)
            return await stack.enter_async_context(TestClient(TestServer(app)))

        yield _factory


@pytest.fixture
async def server_client(
    memory_store: MemoryStore,
) -> AsyncGenerator[TestHttpClient]:
    """Yield an aiohttp ``TestClient`` backed by ``memory_store`` with ``default_user='user'``."""
    app = create_app(memory_store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        yield client


@pytest.fixture
async def multi_user_client(
    memory_store: MemoryStore,
) -> AsyncGenerator[TestHttpClient]:
    """Yield an aiohttp ``TestClient`` with ``alice`` and ``bob`` principals and ``X-Test-User`` middleware."""
    principal_store = InMemoryPrincipalStore(
        principals=[ALICE_PRINCIPAL, BOB_PRINCIPAL]
    )
    app = create_app(memory_store, principal_store=principal_store)
    app.middlewares.append(header_user_middleware)
    try:
        async with TestClient(TestServer(app)) as client:
            yield client
    finally:
        await principal_store.close()


@pytest.fixture
async def loopback_harness(
    memory_store: MemoryStore,
) -> AsyncGenerator[LoopbackHarness]:
    """Yield an in-process ``CalDavClient`` connected to a ``CalDavRouter``."""
    app = create_app(memory_store, default_user="user")
    server = TestServer(app)
    async with (
        TestClient(server) as test_http_client,
        CalDavClient(session=test_http_client.session) as client,
    ):
        yield LoopbackHarness(
            client=client,
            test_client=test_http_client,
            server=server,
            store=memory_store,
            base_url=str(server.make_url("/")),
        )
