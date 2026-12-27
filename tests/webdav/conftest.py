"""Shared pytest fixtures for WebDAV router and observer tests."""

from __future__ import annotations

from collections.abc import AsyncGenerator, Awaitable, Callable, Sequence
from contextlib import AsyncExitStack

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from icaldav.webdav.server import HttpAuthConfig, dict_basic_verifier
from icaldav.webdav.store.principals import WebDavPrincipal

type WebDavTestClient = TestClient[web.Request, web.Application]
type AiohttpClientFactory = Callable[[web.Application], Awaitable[WebDavTestClient]]

ANON_AUTH = HttpAuthConfig(
    basic_verifier=dict_basic_verifier({}),
    allow_anonymous=True,
    require_tls_for_basic=False,
)


class DictPrincipalStore:
    """In-memory `WebDavPrincipalStore` test double keyed by user ID and path."""

    def __init__(self, principals: Sequence[WebDavPrincipal]) -> None:
        self._by_id = {p.user_id: p for p in principals}
        self._by_path = {p.principal_path: p for p in principals}

    async def get_principal(self, user_id: str) -> WebDavPrincipal:
        return self._by_id[user_id]

    async def get_principal_by_path(
        self, principal_path: str
    ) -> WebDavPrincipal | None:
        return self._by_path.get(principal_path)

    async def list_principals(self) -> Sequence[WebDavPrincipal]:
        return sorted(self._by_path.values(), key=lambda p: p.principal_path)

    async def get_group_members(self, principal_path: str) -> list[str]:
        p = self._by_path.get(principal_path)
        return sorted(p.group_members) if p is not None else []

    async def get_group_membership(self, principal_path: str) -> list[str]:
        return sorted(
            p.principal_path
            for p in self._by_path.values()
            if principal_path in p.group_members
        )

    async def get_recursive_group_membership(
        self, principal_path: str
    ) -> frozenset[str]:
        return frozenset(await self.get_group_membership(principal_path))


@pytest.fixture
async def aiohttp_client() -> AsyncGenerator[AiohttpClientFactory]:
    """Local `TestServer`/`TestClient` factory without requiring `pytest-aiohttp`."""
    async with AsyncExitStack() as stack:

        async def _factory(app: web.Application) -> WebDavTestClient:
            return await stack.enter_async_context(TestClient(TestServer(app)))

        yield _factory
