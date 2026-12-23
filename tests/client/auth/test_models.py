"""Unit tests for client authentication models (AuthProfile)."""

from aiohttp import web

from icaldav.client.auth.models import AuthProfile
from tests.client.conftest import MockHttpServerFactory


def test_auth_profile_oauth_type() -> None:
    """Test AuthProfile returns 'oauth' auth_type when refresh_token is set."""
    profile = AuthProfile(
        server_url="https://apidata.googleusercontent.com/caldav/v2/",
        token="ya29.access_token_here",
        client_id="test-client-id",
        client_secret="test-client-secret",
        refresh_token="1//refresh_token_here",
        token_uri="https://oauth2.googleapis.com/token",
        token_expires_at=9999999999.0,
    )
    assert profile.auth_type == "oauth"
    assert profile.is_token_expired is False


def test_auth_profile_oauth_expired() -> None:
    """Test is_token_expired returns True for expired OAuth tokens."""
    profile = AuthProfile(
        server_url="https://example.com",
        token="expired_token",
        refresh_token="refresh",
        token_expires_at=0.0,  # epoch = long expired
    )
    assert profile.is_token_expired is True


async def test_auth_profile_auto_refresh(
    mock_http_server: MockHttpServerFactory,
) -> None:
    """Test AuthProfile.ensure_fresh_token() auto-refreshes expired OAuth token."""

    async def handle_refresh(request: web.Request) -> web.Response:
        return web.json_response(
            {
                "access_token": "new-access-token",
                "expires_in": 3600,
                "token_type": "Bearer",
            }
        )

    server = await mock_http_server(("POST", "/token", handle_refresh))
    profile = AuthProfile(
        server_url="https://example.com",
        token="old-expired-token",
        refresh_token="my-refresh-token",
        token_uri=str(server.make_url("/token")),
        token_expires_at=0.0,  # expired
    )

    fresh_token = await profile.ensure_fresh_token()

    assert fresh_token == "new-access-token"
    assert profile.token == "new-access-token"
    assert profile.token_expires_at is not None
    assert profile.token_expires_at > 0
