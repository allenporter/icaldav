"""Unit tests for CalDavClient public interface and authentication."""

import pytest
from aiohttp import web

from icaldav.client.auth import AuthProfile
from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import CalDavAuthError
from tests.client.conftest import MockHttpServerFactory
from tests.conftest import LoopbackHarness


async def test_client_context_manager(loopback_harness: LoopbackHarness) -> None:
    """Test CalDavClient lifecycle and operations using async context manager."""
    url = str(loopback_harness.server.make_url("/work"))
    items = await loopback_harness.client.propfind(url, depth=0)
    assert len(items) == 1
    assert items[0].is_collection is True


async def test_client_auth_error_challenge_parsing(
    mock_http_server: MockHttpServerFactory,
) -> None:
    """Test that 401 response with WWW-Authenticate header raises CalDavAuthError with parsed challenges."""

    async def handle_401(request: web.Request) -> web.Response:
        headers = {
            "WWW-Authenticate": 'Basic realm="TestRealm", Bearer realm="OAuthRealm"'
        }
        return web.Response(status=401, headers=headers)

    server = await mock_http_server(("PROPFIND", "/protected", handle_401))
    async with CalDavClient() as client:
        url = str(server.make_url("/protected"))
        with pytest.raises(CalDavAuthError) as exc_info:
            await client.propfind(url)

        err = exc_info.value
        assert err.status == 401
        assert err.url == url
        assert len(err.challenges) > 0
        assert "Basic" in err.parse_schemes(err.challenges)


async def test_client_with_auth_profile() -> None:
    """Test CalDavClient with basic and bearer AuthProfile instances."""
    # Basic auth profile
    p_basic = AuthProfile(username="alice", password="secretpassword")
    client_basic = CalDavClient(auth_profile=p_basic)
    assert client_basic.auth_profile == p_basic

    # Bearer auth profile
    p_bearer = AuthProfile(token="token123")
    client_bearer = CalDavClient(auth_profile=p_bearer)
    assert client_bearer.auth_profile == p_bearer
