"""Unit tests for OAuth 2.0 configuration and OpenID Connect discovery."""

from aiohttp import web

from icaldav.client.auth.oauth.config import (
    OAuthConfig,
    discover_oauth_config,
)
from tests.client.conftest import MockHttpServerFactory


def test_oauth_config_google() -> None:
    """Test OAuthConfig.google() returns correct endpoints, scopes, and redirect_uri."""
    config = OAuthConfig.google(
        client_id="test-client-id",
        client_secret="test-client-secret",
    )
    assert config.client_id == "test-client-id"
    assert config.client_secret == "test-client-secret"
    assert config.auth_uri == "https://accounts.google.com/o/oauth2/v2/auth"
    assert config.token_uri == "https://oauth2.googleapis.com/token"
    assert config.redirect_uri == "http://localhost:8088"
    assert config.scopes == ["https://www.googleapis.com/auth/calendar"]


async def test_discover_oauth_config(
    mock_http_server: MockHttpServerFactory,
) -> None:
    """Test discover_oauth_config() fetches and parses OpenID discovery document."""

    async def handle_discovery(request: web.Request) -> web.Response:
        return web.json_response(
            {
                "issuer": "https://auth.example.com",
                "authorization_endpoint": "https://auth.example.com/authorize",
                "token_endpoint": "https://auth.example.com/token",
            }
        )

    server = await mock_http_server(
        ("GET", "/.well-known/openid-configuration", handle_discovery)
    )
    issuer_url = str(server.make_url(""))
    config = await discover_oauth_config(
        issuer_url=issuer_url,
        client_id="disc-client-id",
        client_secret="disc-client-secret",
        scopes=["openid", "calendar"],
    )

    assert config.client_id == "disc-client-id"
    assert config.client_secret == "disc-client-secret"
    assert config.auth_uri == "https://auth.example.com/authorize"
    assert config.token_uri == "https://auth.example.com/token"
    assert config.scopes == ["openid", "calendar"]
