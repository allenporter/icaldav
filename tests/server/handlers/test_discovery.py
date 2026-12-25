"""Unit tests for server discovery handlers."""

import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore


@pytest.mark.parametrize("path", ["/.well-known/caldav", "/.well-known/caldav/"])
@pytest.mark.parametrize("method", ["GET", "HEAD", "PROPFIND", "OPTIONS"])
async def test_well_known_caldav_redirect(path: str, method: str) -> None:
    """/.well-known/caldav (with or without trailing slash) returns 301 redirect to /."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    server = TestServer(app)
    async with TestClient(server) as client:
        resp = await client.request(method, path, allow_redirects=False)
        assert resp.status == 301
        assert resp.headers["Location"] == "/"


@pytest.mark.parametrize("path", ["/.well-known/caldav", "/.well-known/caldav/"])
@pytest.mark.parametrize("method", ["PUT", "DELETE"])
async def test_well_known_caldav_rejects_writes(path: str, method: str) -> None:
    """/.well-known/caldav (with or without trailing slash) does not fall through to resource write routes (405)."""
    app = create_app(MemoryStore(), default_user="user")
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(method, path)
        assert resp.status == 405


async def test_options_allow_advertises_mkcol() -> None:
    """OPTIONS Allow header advertises MKCOL."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        resp = await client.options("/")
        assert resp.status == 200
        methods = {m.strip() for m in resp.headers["Allow"].split(",")}
        assert "MKCOL" in methods
