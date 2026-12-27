"""Shared in-process CalDAV loopback fixtures for `tests/loopback/`."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from dataclasses import dataclass

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from icaldav.client.client import CalDavClient
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore

type LoopbackHttpClient = TestClient[web.Request, web.Application]


@dataclass
class LoopbackEnv:
    """Running in-process CalDAV server paired with `CalDavClient` and raw HTTP client."""

    client: CalDavClient
    http_client: LoopbackHttpClient
    store: MemoryStore

    def url(self, path: str) -> str:
        """Return the absolute loopback URL for `path`."""
        return str(self.http_client.make_url(path))


@pytest.fixture
async def loopback() -> AsyncGenerator[LoopbackEnv]:
    """Yield an in-process `CalDavClient` and `TestClient` bound to a fresh `MemoryStore`."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    async with (
        TestClient(TestServer(app)) as http_client,
        CalDavClient(session=http_client.session) as client,
    ):
        yield LoopbackEnv(client=client, http_client=http_client, store=store)
