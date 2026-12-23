"""Pytest configuration and fixtures for RFC compliance test suites."""

from collections.abc import AsyncGenerator
from dataclasses import dataclass

import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.client.client import CalDavClient
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import (
    InMemoryPrincipalStore,
    PrincipalStore,
)
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.sqlite_principal import SQLitePrincipalStore
from icaldav.store.types import LocalStore
from tests.conftest import ALICE_PRINCIPAL, BOB_PRINCIPAL


@dataclass
class ComplianceHarness:
    """End-to-end test harness for executing RFC compliance test cases."""

    client: CalDavClient
    test_client: TestClient
    server: TestServer
    store: LocalStore
    principal_store: PrincipalStore
    base_url: str


@pytest.fixture(params=["memory", "sqlite"])
async def harness(request: pytest.FixtureRequest) -> AsyncGenerator[ComplianceHarness]:
    """Provide a running CalDavRouter application backed by each storage engine."""
    principals = [ALICE_PRINCIPAL, BOB_PRINCIPAL]

    if request.param == "memory":
        store: LocalStore = MemoryStore()
        principal_store: PrincipalStore = InMemoryPrincipalStore(
            principals=principals, default_user_id="alice"
        )
    elif request.param == "sqlite":
        store = SQLiteStore(":memory:")
        principal_store = SQLitePrincipalStore(
            ":memory:", default_user_id="alice", initial_principals=principals
        )
    else:
        raise ValueError(f"Unknown backend: {request.param}")

    app = create_app(store=store, principal_store=principal_store, default_user="alice")
    server = TestServer(app)
    try:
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
    finally:
        await principal_store.close()
        await store.close()
