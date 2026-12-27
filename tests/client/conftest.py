"""Shared in-process loopback server and cache fixtures for `tests/client/`."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from dataclasses import dataclass

import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.client.client import CalDavClient
from icaldav.server.router import create_app
from icaldav.store.cache import MemorySyncCache
from icaldav.store.memory import MemoryStore
from icaldav.store.types import CollectionKind


@dataclass
class ClientLoopback:
    """Running in-process CalDAV server with a pre-created `/work/` calendar."""

    client: CalDavClient
    server_store: MemoryStore
    collection_url: str


@pytest.fixture
async def loopback() -> AsyncGenerator[ClientLoopback]:
    """Yield an in-process `CalDavClient` targeting a `/work/` calendar on `MemoryStore`."""
    server_store = MemoryStore()
    try:
        await server_store.create_collection("/work", kind=CollectionKind.CALENDAR)
        app = create_app(server_store, default_user="user")
        async with (
            TestServer(app) as server,
            TestClient(server) as test_client,
            CalDavClient(session=test_client.session) as client,
        ):
            yield ClientLoopback(
                client=client,
                server_store=server_store,
                collection_url=str(server.make_url("/work/")),
            )
    finally:
        await server_store.close()


@pytest.fixture
async def local_store() -> AsyncGenerator[MemorySyncCache]:
    """Yield a fresh `MemorySyncCache` closed on teardown."""
    cache = MemorySyncCache()
    try:
        yield cache
    finally:
        await cache.close()
