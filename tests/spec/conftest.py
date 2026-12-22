"""Shared pytest fixtures for `tests/spec/` live wire compliance suites."""

from __future__ import annotations

from collections.abc import AsyncGenerator

import pytest
from aiohttp import web
from aiohttp.typedefs import Handler

from icaldav.server.access import USER_REQUEST_KEY
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalInfo
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import LocalStore

from .caldav_bridge import CalDavWireBridge, StoreBackend
from .wire_helpers import BACKENDS

_ALICE = PrincipalInfo(
    user_id="alice",
    principal_path="/principals/alice/",
    calendar_home_path="/",
    email="mailto:alice@example.com",
    display_name="Alice",
)
_BOB = PrincipalInfo(
    user_id="bob",
    principal_path="/principals/bob/",
    calendar_home_path="/",
    email="mailto:bob@example.com",
    display_name="Bob",
)


@web.middleware
async def _test_user_middleware(
    request: web.Request, handler: Handler
) -> web.StreamResponse:
    """Populate `request['user']` from `X-Test-User` header for multi-principal tests."""
    user = request.headers.get("X-Test-User")
    if user:
        request[USER_REQUEST_KEY] = user
    return await handler(request)


@pytest.fixture(params=BACKENDS)
async def bridge(request: pytest.FixtureRequest) -> AsyncGenerator[CalDavWireBridge]:
    """Yield a zero-fixup `CalDavWireBridge` parametrized over memory and sqlite backends."""
    backend: StoreBackend = request.param
    async with CalDavWireBridge(backend=backend) as wire_bridge:
        yield wire_bridge


@pytest.fixture(params=BACKENDS)
async def multi_user_bridge(
    request: pytest.FixtureRequest,
) -> AsyncGenerator[CalDavWireBridge]:
    """Yield a `CalDavWireBridge` with `alice` and `bob` principals and user middleware."""
    backend: StoreBackend = request.param
    store: LocalStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    principal_store = InMemoryPrincipalStore(principals=[_ALICE, _BOB])
    app = create_app(store, principal_store=principal_store)
    app.middlewares.append(_test_user_middleware)
    try:
        async with CalDavWireBridge(app=app) as wire_bridge:
            yield wire_bridge
    finally:
        await principal_store.close()
        await store.close()
