"""Unit tests for server discovery handlers."""

from aiohttp.test_utils import TestClient, TestServer

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore


async def test_well_known_caldav_redirect() -> None:
    """/.well-known/caldav returns 301 redirect to /."""
    store = MemoryStore()
    app = create_app(store)
    server = TestServer(app)
    async with TestClient(server) as client:
        resp = await client.get("/.well-known/caldav", allow_redirects=False)
        assert resp.status == 301
        assert resp.headers["Location"] == "/"


async def test_options_allow_advertises_mkcol() -> None:
    """OPTIONS Allow header advertises MKCOL."""
    store = MemoryStore()
    app = create_app(store)
    async with TestClient(TestServer(app)) as client:
        resp = await client.options("/")
        assert resp.status == 200
        methods = {m.strip() for m in resp.headers["Allow"].split(",")}
        assert "MKCOL" in methods
