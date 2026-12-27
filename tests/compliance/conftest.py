"""Pytest configuration and fixtures for RFC compliance test suites."""

from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import AsyncExitStack
from dataclasses import dataclass
from typing import Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from icaldav.client.client import CalDavClient
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.types import CalendarStore, PrincipalInfo, PrincipalStore

type ComplianceTestClient = TestClient[web.Request, web.Application]
type ComplianceClientFactory = Callable[..., Awaitable[ComplianceTestClient]]


@pytest.fixture
def store() -> MemoryStore:
    """Return a fresh in-memory calendar store."""
    return MemoryStore()


@pytest.fixture
async def make_client(store: MemoryStore) -> AsyncGenerator[ComplianceClientFactory]:
    """Return a factory creating `TestClient` instances backed by `store`."""
    async with AsyncExitStack() as stack:

        async def _factory(
            *,
            default_user: str | None = "user",
            **kwargs: Any,
        ) -> ComplianceTestClient:
            app = create_app(store, default_user=default_user, **kwargs)
            return await stack.enter_async_context(TestClient(TestServer(app)))

        yield _factory


@dataclass
class ComplianceHarness:
    """End-to-end test harness for executing RFC compliance test cases."""

    client: CalDavClient
    test_client: TestClient
    server: TestServer
    store: CalendarStore
    principal_store: PrincipalStore
    base_url: str


@pytest.fixture
async def harness() -> AsyncGenerator[ComplianceHarness]:
    """Provide a running CalDavRouter application backed by SQLite :memory: storage."""
    principals = [
        PrincipalInfo(
            user_id="alice",
            principal_path="/principals/alice/",
            calendar_home_path="/",
            email="mailto:alice@example.com",
            display_name="Alice",
        ),
        PrincipalInfo(
            user_id="bob",
            principal_path="/principals/bob/",
            calendar_home_path="/",
            email="mailto:bob@example.com",
            display_name="Bob",
        ),
    ]

    store: CalendarStore = MemoryStore()
    principal_store: PrincipalStore = InMemoryPrincipalStore(principals=principals)

    app = create_app(store=store, principal_store=principal_store, default_user="alice")
    server = TestServer(app)
    async with (
        TestClient(server) as test_http_client,
        CalDavClient(session=test_http_client.session) as client,
    ):
        base_url = str(server.make_url("/"))
        yield ComplianceHarness(
            client=client,
            test_client=test_http_client,
            server=server,
            store=store,
            principal_store=principal_store,
            base_url=base_url,
        )

    await principal_store.close()
    await store.close()
