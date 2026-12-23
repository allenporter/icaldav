"""Unit tests for OAuth 2.0 tokens, PKCE authorization, token exchange, and refresh."""

import time
import urllib.parse

from aiohttp import web

from icaldav.client.auth.oauth.config import OAuthConfig
from icaldav.client.auth.oauth.session import (
    OAuthToken,
    authorize_url,
    exchange_code,
    refresh_token,
)
from tests.client.conftest import MockHttpServerFactory


def test_oauth_token_not_expired() -> None:
    """Test OAuthToken with expires_at far in the future is not expired."""
    token = OAuthToken(
        access_token="access-token-123",
        expires_at=time.time() + 7200,  # 2 hours from now
    )
    assert token.is_expired is False


def test_oauth_token_expired() -> None:
    """Test OAuthToken with expires_at in the past is expired."""
    token = OAuthToken(
        access_token="access-token-123",
        expires_at=time.time() - 60,  # 1 minute ago
    )
    assert token.is_expired is True


def test_oauth_token_expiring_soon() -> None:
    """Test OAuthToken expiring within 5-minute safety margin is treated as expired."""
    token = OAuthToken(
        access_token="access-token-123",
        expires_at=time.time() + 200,  # ~3 minutes from now, within 300s margin
    )
    assert token.is_expired is True


def test_oauth_token_no_expiry() -> None:
    """Test OAuthToken with no expires_at is not considered expired."""
    token = OAuthToken(
        access_token="access-token-123",
        expires_at=None,
    )
    assert token.is_expired is False


def test_authorize_url_pkce() -> None:
    """Test authorize_url() generates valid PKCE authorization URL."""
    config = OAuthConfig(
        client_id="my-client-id",
        client_secret="my-client-secret",
        auth_uri="https://auth.example.com/authorize",
        token_uri="https://auth.example.com/token",
        redirect_uri="http://localhost:8088",
        scopes=["calendar.read", "calendar.write"],
    )
    url, code_verifier = authorize_url(config, state="test-state")

    parsed = urllib.parse.urlparse(url)
    params = urllib.parse.parse_qs(parsed.query)

    assert parsed.scheme == "https"
    assert parsed.netloc == "auth.example.com"
    assert parsed.path == "/authorize"
    assert params["response_type"] == ["code"]
    assert params["client_id"] == ["my-client-id"]
    assert params["redirect_uri"] == ["http://localhost:8088"]
    assert params["scope"] == ["calendar.read calendar.write"]
    assert params["state"] == ["test-state"]
    assert params["code_challenge_method"] == ["S256"]
    assert "code_challenge" in params
    assert len(params["code_challenge"][0]) > 0

    # code_verifier must be URL-safe (no +, /, = characters)
    assert len(code_verifier) > 0
    assert "+" not in code_verifier
    assert "/" not in code_verifier


async def test_exchange_code(
    mock_http_server: MockHttpServerFactory,
) -> None:
    """Test exchange_code() posts correct data and returns valid OAuthToken."""
    received_data: dict[str, str] = {}

    async def handle_token(request: web.Request) -> web.Response:
        data = await request.post()
        received_data.update({k: str(v) for k, v in data.items()})
        return web.json_response(
            {
                "access_token": "new-access-token",
                "refresh_token": "new-refresh-token",
                "expires_in": 3600,
                "token_type": "Bearer",
            }
        )

    server = await mock_http_server(("POST", "/token", handle_token))
    config = OAuthConfig(
        client_id="test-client",
        client_secret="test-secret",
        auth_uri="https://auth.example.com/authorize",
        token_uri=str(server.make_url("/token")),
        redirect_uri="http://localhost:8088",
    )

    token = await exchange_code(
        config, code="auth-code-123", code_verifier="verifier-456"
    )

    assert token.access_token == "new-access-token"
    assert token.refresh_token == "new-refresh-token"
    assert token.token_type == "Bearer"
    assert token.expires_at is not None
    assert token.expires_at > time.time()

    # Verify the request payload
    assert received_data["grant_type"] == "authorization_code"
    assert received_data["code"] == "auth-code-123"
    assert received_data["code_verifier"] == "verifier-456"
    assert received_data["redirect_uri"] == "http://localhost:8088"
    assert received_data["client_id"] == "test-client"
    assert received_data["client_secret"] == "test-secret"


async def test_refresh_token(
    mock_http_server: MockHttpServerFactory,
) -> None:
    """Test refresh_token() preserves original refresh_token when not returned."""
    received_data: dict[str, str] = {}

    async def handle_refresh(request: web.Request) -> web.Response:
        data = await request.post()
        received_data.update({k: str(v) for k, v in data.items()})
        # Response does NOT include a new refresh_token
        return web.json_response(
            {
                "access_token": "refreshed-access-token",
                "expires_in": 3600,
                "token_type": "Bearer",
            }
        )

    server = await mock_http_server(("POST", "/token", handle_refresh))
    config = OAuthConfig(
        client_id="test-client",
        client_secret="test-secret",
        auth_uri="https://auth.example.com/authorize",
        token_uri=str(server.make_url("/token")),
    )

    token = await refresh_token(config, refresh_token="original-refresh-token")

    assert token.access_token == "refreshed-access-token"
    assert token.refresh_token == "original-refresh-token"  # preserved
    assert token.token_type == "Bearer"
    assert token.expires_at is not None

    # Verify the request payload
    assert received_data["grant_type"] == "refresh_token"
    assert received_data["refresh_token"] == "original-refresh-token"
    assert received_data["client_id"] == "test-client"
    assert received_data["client_secret"] == "test-secret"
