"""Unit tests for OAuth 2.0 authorization support."""

import asyncio
import inspect
import json
import socket
import time
import urllib.parse
from collections.abc import AsyncGenerator
from typing import Self
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer
from multidict import CIMultiDict

from icaldav.client.exceptions import CalDavAuthError
from icaldav.webdav.client import WebDavClient
from icaldav.webdav.client.auth import (
    AuthProfile,
    BasicAuth,
    BearerAuth,
    OAuthAuth,
    OAuthConfig,
    OAuthToken,
    auth_from_profile,
    authorize_url,
    discover_oauth_config,
    exchange_code,
    fetch_code_from_callback,
    refresh_token,
)
from icaldav.webdav.client.auth.oauth.config import validate_oauth_endpoint
from icaldav.webdav.client.exceptions import WebDavAuthError, WebDavError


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
    url, code_verifier, state = authorize_url(config, state="test-state")
    assert state == "test-state"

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


async def test_exchange_code() -> None:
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

    app = web.Application()
    app.router.add_post("/token", handle_token)

    async with TestServer(app) as server:
        token_url = str(server.make_url("/token"))
        config = OAuthConfig(
            client_id="test-client",
            client_secret="test-secret",
            auth_uri="https://auth.example.com/authorize",
            token_uri=token_url,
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


async def test_refresh_token() -> None:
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

    app = web.Application()
    app.router.add_post("/token", handle_refresh)

    async with TestServer(app) as server:
        token_url = str(server.make_url("/token"))
        config = OAuthConfig(
            client_id="test-client",
            client_secret="test-secret",
            auth_uri="https://auth.example.com/authorize",
            token_uri=token_url,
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


async def test_discover_oauth_config() -> None:
    """Test discover_oauth_config() fetches and parses OpenID discovery document."""

    async def handle_discovery(request: web.Request) -> web.Response:
        return web.json_response(
            {
                "issuer": "https://auth.example.com",
                "authorization_endpoint": "https://auth.example.com/authorize",
                "token_endpoint": "https://auth.example.com/token",
            }
        )

    app = web.Application()
    app.router.add_get("/.well-known/openid-configuration", handle_discovery)

    async with TestServer(app) as server:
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


async def test_oauth_auth_auto_refresh() -> None:
    """Test OAuthAuth.get_access_token() auto-refreshes expired OAuth token."""

    async def handle_refresh(request: web.Request) -> web.Response:
        return web.json_response(
            {
                "access_token": "new-access-token",
                "expires_in": 3600,
                "token_type": "Bearer",
            }
        )

    app = web.Application()
    app.router.add_post("/token", handle_refresh)

    async with TestServer(app) as server:
        token_url = str(server.make_url("/token"))
        profile = AuthProfile(
            server_url="https://example.com",
            token="old-expired-token",
            refresh_token="my-refresh-token",
            token_uri=token_url,
            token_expires_at=0.0,  # expired
        )

        fresh_token = await OAuthAuth(profile).get_access_token()

    assert fresh_token == "new-access-token"
    assert profile.token == "new-access-token"
    assert profile.token_expires_at is not None
    assert profile.token_expires_at > 0


def _unused_port() -> int:
    """Allocate and release an ephemeral local TCP port for callback tests."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("localhost", 0))
        return int(sock.getsockname()[1])


async def _wait_for_callback_server(port: int) -> None:
    """Wait until the callback listener accepts TCP connections."""
    for _ in range(50):
        try:
            _reader, writer = await asyncio.open_connection("localhost", port)
        except OSError:
            await asyncio.sleep(0.02)
            continue
        writer.close()
        await writer.wait_closed()
        return
    raise TimeoutError(f"Callback server did not start on localhost:{port}")


@pytest.mark.parametrize(
    "url",
    [
        "https://auth.example.com/authorize",
        "https://auth.example.com:8443/authorize?tenant=abc",
        "http://localhost/token",
        "http://localhost:8080/token",
        "http://127.0.0.1/token",
        "http://127.0.0.1:12345/token",
        "http://[::1]/token",
        "http://[::1]:8080/token",
    ],
)
def test_validate_oauth_endpoint_accepts_valid_urls(url: str) -> None:
    """Test valid HTTPS and exact loopback HTTP URLs pass endpoint validation."""
    assert validate_oauth_endpoint(url, "endpoint") == url


@pytest.mark.parametrize(
    "url",
    [
        "",
        "http://auth.example.com/authorize",
        "http://0.0.0.0/token",
        "http://localhost.evil.com/token",
        "https://user:pass@auth.example.com/token",
        "https://evil.com\\@accounts.google.com/auth",
        "https://auth.example.com/auth#",
        "https://auth.example.com/auth#frag",
        " https://auth.example.com/auth",
        "https://auth.example.com:99999/auth",
        "https:///missing-host",
        "javascript:alert(1)",
    ],
)
def test_validate_oauth_endpoint_rejects_invalid_urls(url: str) -> None:
    """Test insecure schemes, non-loopback HTTP, userinfo, and parser differentials fail."""
    with pytest.raises(ValueError):
        validate_oauth_endpoint(url, "endpoint")


def test_validate_oauth_endpoint_require_https_rejects_loopback() -> None:
    """Test require_https=True rejects loopback http:// URLs."""
    with pytest.raises(ValueError, match="https://"):
        validate_oauth_endpoint("http://localhost/auth", "endpoint", require_https=True)


def test_oauth_config_rejects_insecure_endpoints() -> None:
    """Test OAuthConfig validates auth_uri and token_uri on construction."""
    with pytest.raises(ValueError, match="auth_uri"):
        OAuthConfig(
            client_id="cid",
            client_secret="csecret",
            auth_uri="http://evil.example.com/auth",
            token_uri="https://auth.example.com/token",
        )
    with pytest.raises(ValueError, match="token_uri"):
        OAuthConfig(
            client_id="cid",
            client_secret="csecret",
            auth_uri="https://auth.example.com/auth",
            token_uri="",
        )


def test_authorize_url_edge_cases() -> None:
    """Test authorize_url omits empty scopes, rejects mutated auth_uri, and merges query safely."""
    config = OAuthConfig(
        client_id="cid",
        client_secret="csecret",
        auth_uri="https://auth.example.com/authorize?tenant=abc",
        token_uri="https://auth.example.com/token",
        scopes=[],
    )
    url, _verifier, state = authorize_url(config, state="s1")
    assert state == "s1"
    parsed = urllib.parse.urlsplit(url)
    params = urllib.parse.parse_qs(parsed.query)
    assert "??" not in url
    assert params["tenant"] == ["abc"]
    assert params["state"] == ["s1"]
    assert "scope" not in params

    with pytest.raises(ValueError, match="state"):
        authorize_url(config, state="")

    config.auth_uri = "http://evil.example.com/authorize"
    with pytest.raises(ValueError, match="auth_uri"):
        authorize_url(config, state="s1")


@pytest.mark.parametrize(
    "issuer_url",
    [
        "http://evil.example.com",
        "https://auth.example.com/tenant?foo=bar",
        "https://auth.example.com/tenant?",
        "https://auth.example.com/tenant#",
        "https://auth.example.com/tenant#frag",
    ],
)
async def test_discover_oauth_config_rejects_invalid_issuer(issuer_url: str) -> None:
    """Test discover_oauth_config rejects insecure or query/fragment issuer URLs."""
    with pytest.raises(ValueError, match="issuer_url"):
        await discover_oauth_config(issuer_url)


@pytest.mark.parametrize(
    "payload",
    [
        ["not", "an", "object"],
        {"authorization_endpoint": "https://auth.example.com/auth"},
        {
            "authorization_endpoint": "http://evil.example.com/auth",
            "token_endpoint": "https://auth.example.com/token",
        },
        {
            "authorization_endpoint": "https://auth.example.com/auth",
            "token_endpoint": "http://evil.example.com/token",
        },
    ],
)
async def test_discover_oauth_config_rejects_invalid_document(
    payload: object,
) -> None:
    """Test discover_oauth_config rejects malformed docs and insecure endpoints."""

    async def handle_discovery(_request: web.Request) -> web.Response:
        return web.json_response(payload)

    app = web.Application()
    app.router.add_get("/.well-known/openid-configuration", handle_discovery)
    async with TestServer(app) as server:
        with pytest.raises(ValueError):
            await discover_oauth_config(str(server.make_url("")))


async def test_discover_oauth_config_blocks_redirects() -> None:
    """Test discover_oauth_config refuses 3xx redirects without following them."""
    target_hit = False

    async def handle_target(_request: web.Request) -> web.Response:
        nonlocal target_hit
        target_hit = True
        return web.json_response(
            {
                "authorization_endpoint": "https://auth.example.com/auth",
                "token_endpoint": "https://auth.example.com/token",
            }
        )

    async def handle_redirect(_request: web.Request) -> web.Response:
        raise web.HTTPFound(location="/target")

    app = web.Application()
    app.router.add_get("/.well-known/openid-configuration", handle_redirect)
    app.router.add_get("/target", handle_target)
    async with TestServer(app) as server:
        with pytest.raises(ValueError, match="redirect"):
            await discover_oauth_config(str(server.make_url("")))
    assert target_hit is False


async def test_discover_oauth_config_forbids_https_issuer_loopback_downgrade() -> None:
    """Test an HTTPS issuer cannot return http://localhost endpoints."""
    payload = json.dumps(
        {
            "authorization_endpoint": "http://localhost:9000/auth",
            "token_endpoint": "https://auth.example.com/token",
        }
    ).encode("utf-8")

    async def _chunks(_size: int) -> AsyncGenerator[bytes]:
        yield payload

    resp = MagicMock(status=200)
    resp.__aenter__ = AsyncMock(return_value=resp)
    resp.__aexit__ = AsyncMock(return_value=None)
    resp.content.iter_chunked = _chunks
    session = MagicMock()
    session.__aenter__ = AsyncMock(return_value=session)
    session.__aexit__ = AsyncMock(return_value=None)
    session.get.return_value = resp

    with patch(
        "icaldav.webdav.client.auth.oauth.config.aiohttp.ClientSession",
        return_value=session,
    ):
        with pytest.raises(ValueError, match="https://"):
            await discover_oauth_config("https://issuer.example.com")
    session.get.assert_called_once_with(
        "https://issuer.example.com/.well-known/openid-configuration",
        allow_redirects=False,
    )


async def test_exchange_code_blocks_redirects_and_validates_mutated_uri() -> None:
    """Test token POST refuses redirects without forwarding credentials."""
    target_hit = False

    async def handle_target(_request: web.Request) -> web.Response:
        nonlocal target_hit
        target_hit = True
        return web.json_response({"access_token": "leaked"})

    async def handle_redirect(_request: web.Request) -> web.Response:
        raise web.HTTPTemporaryRedirect(location="/target")

    app = web.Application()
    app.router.add_post("/token", handle_redirect)
    app.router.add_post("/target", handle_target)
    async with TestServer(app) as server:
        config = OAuthConfig(
            client_id="cid",
            client_secret="super-secret",
            auth_uri="https://auth.example.com/auth",
            token_uri=str(server.make_url("/token")),
        )
        with pytest.raises(ValueError, match="redirect"):
            await exchange_code(config, code="abc", code_verifier="ver")
        config.token_uri = "http://evil.example.com/token"
        with pytest.raises(ValueError, match="token_uri"):
            await exchange_code(config, code="abc", code_verifier="ver")
    assert target_hit is False


async def test_refresh_token_handles_null_optional_fields() -> None:
    """Test null refresh_token, expires_in, and token_type fall back safely."""

    async def handle_refresh(_request: web.Request) -> web.Response:
        return web.json_response(
            {
                "access_token": "fresh",
                "refresh_token": None,
                "expires_in": None,
                "token_type": None,
            }
        )

    app = web.Application()
    app.router.add_post("/token", handle_refresh)
    async with TestServer(app) as server:
        config = OAuthConfig(
            client_id="cid",
            client_secret="csecret",
            auth_uri="https://auth.example.com/auth",
            token_uri=str(server.make_url("/token")),
        )
        token = await refresh_token(config, refresh_token="keep-me")
    assert token.access_token == "fresh"
    assert token.refresh_token == "keep-me"
    assert token.expires_at is None
    assert token.token_type == "Bearer"


@pytest.mark.parametrize("bad_token_uri", [None, "", "http://evil.example.com/token"])
async def test_oauth_auth_rejects_invalid_token_uri(
    bad_token_uri: str | None,
) -> None:
    """Test OAuthAuth.get_access_token rejects missing or insecure token_uri."""
    profile = AuthProfile(
        server_url="https://example.com",
        token="expired",
        refresh_token="refresh",
        token_uri=bad_token_uri,
        token_expires_at=0.0,
    )
    with pytest.raises(ValueError, match="token_uri"):
        await OAuthAuth(profile).get_access_token()


@pytest.mark.parametrize("bad_state", ["", "   "])
async def test_fetch_code_from_callback_rejects_empty_expected_state(
    bad_state: str,
) -> None:
    """Test empty expected_state fails with ValueError before binding."""
    with pytest.raises(ValueError, match="expected_state"):
        await fetch_code_from_callback(port=_unused_port(), expected_state=bad_state)


async def test_fetch_code_from_callback_state_and_hpp_guards() -> None:
    """Test invalid state, HPP params, and unverified error return 400 without aborting."""
    port = _unused_port()
    task = asyncio.create_task(
        fetch_code_from_callback(port=port, timeout=5.0, expected_state="good-state")
    )
    await _wait_for_callback_server(port)
    base_url = f"http://localhost:{port}/"

    bad_queries = [
        f"{base_url}?code=evil",
        f"{base_url}?code=evil&state=wrong",
        f"{base_url}?code=evil&state=%C3%A9",
        f"{base_url}?code=evil&state=%FF",
        f"{base_url}?code=evil&state=wrong&state=good-state",
        f"{base_url}?code=evil&state=good-state&state=good-state",
        f"{base_url}?error=access_denied&state=wrong",
        f"{base_url}?code=a&code=b&state=good-state",
        f"{base_url}?error=a&error=b&state=good-state",
        f"{base_url}?error=a&code=b&state=good-state",
        f"{base_url}?error=&state=good-state",
        f"{base_url}?error=%20&state=good-state",
        f"{base_url}?code=&state=good-state",
        f"{base_url}?code=%20&state=good-state",
    ]
    async with aiohttp.ClientSession() as client:
        for query_url in bad_queries:
            async with client.get(query_url) as resp:
                assert resp.status == 400, query_url
        async with client.get(f"{base_url}?code=real-code&state=good-state") as resp:
            assert resp.status == 200

    assert await task == "real-code"


async def test_fetch_code_from_callback_duplicate_request_returns_409() -> None:
    """Test duplicate callback requests after completion return 409 without InvalidStateError."""
    port = _unused_port()
    allow_cleanup = asyncio.Event()
    cleanup_entered = asyncio.Event()
    orig_cleanup = web.AppRunner.cleanup

    async def gated_cleanup(self: web.AppRunner) -> None:
        cleanup_entered.set()
        await allow_cleanup.wait()
        await orig_cleanup(self)

    with patch.object(web.AppRunner, "cleanup", gated_cleanup):
        task = asyncio.create_task(
            fetch_code_from_callback(port=port, timeout=5.0, expected_state="s1")
        )
        await _wait_for_callback_server(port)
        url = f"http://localhost:{port}/?code=first&state=s1"
        async with aiohttp.ClientSession() as client:
            async with client.get(url) as first_resp:
                assert first_resp.status == 200
            await cleanup_entered.wait()
            async with client.get(
                f"http://localhost:{port}/?code=second&state=s1"
            ) as dup_code_resp:
                assert dup_code_resp.status == 409
            async with client.get(
                f"http://localhost:{port}/?error=access_denied&state=s1"
            ) as dup_err_resp:
                assert dup_err_resp.status == 409
        allow_cleanup.set()
        assert await task == "first"


def test_authorize_url_generates_and_returns_state() -> None:
    """Test authorize_url() generates and returns a state matching the URL query."""
    config = OAuthConfig(
        client_id="cid",
        client_secret="csecret",
        auth_uri="https://auth.example.com/authorize",
        token_uri="https://auth.example.com/token",
    )
    url, _verifier, state = authorize_url(config)
    params = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    assert state
    assert params["state"] == [state]


def test_fetch_code_from_callback_requires_expected_state() -> None:
    """Test expected_state is a required keyword-only parameter."""
    param = inspect.signature(fetch_code_from_callback).parameters["expected_state"]
    assert param.kind is inspect.Parameter.KEYWORD_ONLY
    assert param.default is inspect.Parameter.empty


@pytest.mark.parametrize(
    ("error", "expected_status"),
    [
        ("access_denied", 403),
        ("server_error", 401),
    ],
)
async def test_fetch_code_from_callback_error_raises_caldav_auth_error(
    error: str, expected_status: int
) -> None:
    """Test OAuth callback error redirects raise CalDavAuthError without leaking state."""
    port = _unused_port()
    task = asyncio.create_task(
        fetch_code_from_callback(port=port, timeout=5.0, expected_state="s1")
    )
    await _wait_for_callback_server(port)
    async with (
        aiohttp.ClientSession() as client,
        client.get(f"http://localhost:{port}/?error={error}&state=s1") as resp,
    ):
        assert resp.status == 200
    with pytest.raises(CalDavAuthError) as exc_info:
        await task
    err = exc_info.value
    assert err.status == expected_status
    assert err.url == f"http://localhost:{port}/"
    assert str(err) == f"OAuth error: {error}"
    assert err.challenges == []


@pytest.mark.parametrize(
    ("extra_payload", "expected_refresh"),
    [
        ({"refresh_token": "rotated-refresh-token"}, "rotated-refresh-token"),
        ({"refresh_token": ""}, "original-refresh-token"),
    ],
)
async def test_refresh_token_rotation_and_empty_preservation(
    extra_payload: dict[str, object], expected_refresh: str
) -> None:
    """Test refresh_token() rotates when returned and preserves on empty string."""

    async def handle_refresh(_request: web.Request) -> web.Response:
        return web.json_response(
            {
                "access_token": "refreshed-access-token",
                "expires_in": 3600,
                **extra_payload,
            }
        )

    app = web.Application()
    app.router.add_post("/token", handle_refresh)

    async with TestServer(app) as server:
        config = OAuthConfig(
            client_id="test-client",
            client_secret="test-secret",
            auth_uri="https://auth.example.com/authorize",
            token_uri=str(server.make_url("/token")),
        )
        token = await refresh_token(config, refresh_token="original-refresh-token")

    assert token.access_token == "refreshed-access-token"
    assert token.refresh_token == expected_refresh


async def test_oauth_auth_no_expiry_and_isolated_connector_reuse() -> None:
    """Test token_expires_at=None matches OAuthToken.is_expired and isolates session auth."""
    refresh_calls = 0
    token_auth_headers: list[str | None] = []

    async def handle_refresh(request: web.Request) -> web.Response:
        nonlocal refresh_calls
        refresh_calls += 1
        token_auth_headers.append(request.headers.get("Authorization"))
        return web.json_response({"access_token": "fetched-token"})

    app = web.Application()
    app.router.add_post("/token", handle_refresh)

    async with (
        TestServer(app) as server,
        aiohttp.ClientSession(headers={"Authorization": "Bearer caller-secret"}) as s,
    ):
        profile = AuthProfile(
            server_url="https://example.com",
            token=None,
            refresh_token="rt-1",
            token_uri=str(server.make_url("/token")),
            token_expires_at=None,
        )
        auth = OAuthAuth(profile)
        assert profile.is_token_expired is False
        # Missing access token still triggers refresh without leaking caller headers or closing connector.
        assert await auth.get_access_token(session=s) == "fetched-token"
        assert s.closed is False
        assert s.connector is not None
        assert s.connector.closed is False
        # Subsequent call with token set and token_expires_at=None does not re-refresh.
        assert await auth.get_access_token(session=s) == "fetched-token"

    assert refresh_calls == 1
    assert token_auth_headers == [None]


async def test_oauth_auth_token_refresh_inherits_session_timeout() -> None:
    """OAuth token refresh reuses the caller session's timeout."""

    async def handle_slow_refresh(_request: web.Request) -> web.Response:
        await asyncio.sleep(0.3)
        return web.json_response({"access_token": "fetched-token"})

    app = web.Application()
    app.router.add_post("/token", handle_slow_refresh)

    async with (
        TestServer(app) as server,
        aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=0.05)) as s,
    ):
        profile = AuthProfile(
            server_url="https://example.com",
            token=None,
            refresh_token="rt-1",
            token_uri=str(server.make_url("/token")),
        )
        auth = OAuthAuth(profile)
        with pytest.raises(TimeoutError):
            await auth.get_access_token(session=s)


def test_basic_auth_rejects_colon_in_username() -> None:
    """Test RFC 7617 §2 validation rejects ':' in Basic auth usernames."""
    with pytest.raises(ValueError, match=":"):
        BasicAuth("alice:bob", "secret")


@pytest.mark.parametrize(
    ("profile", "expected_type"),
    [
        (AuthProfile(username="alice", password="pw"), BasicAuth),
        (AuthProfile(username="alice", password=""), BasicAuth),
        (AuthProfile(token="tok-1"), BearerAuth),
        (AuthProfile(refresh_token="rt-1", token_uri="https://a/t"), OAuthAuth),
    ],
)
def test_auth_from_profile_dispatch_and_require_tls(
    profile: AuthProfile,
    expected_type: type[BasicAuth] | type[BearerAuth] | type[OAuthAuth],
) -> None:
    """auth_from_profile returns the matching provider and forwards require_tls."""
    default_provider = auth_from_profile(profile)
    assert isinstance(default_provider, expected_type)
    assert default_provider.require_tls is True

    insecure_provider = auth_from_profile(profile, require_tls=False)
    assert isinstance(insecure_provider, expected_type)
    assert insecure_provider.require_tls is False


def test_auth_from_profile_returns_none_without_credentials() -> None:
    """auth_from_profile returns None when no credentials are stored."""
    assert auth_from_profile(AuthProfile(server_url="https://example.com")) is None


@pytest.mark.parametrize(
    "provider",
    [
        BasicAuth("alice", "secret"),
        BearerAuth("tok-123"),
        OAuthAuth(
            AuthProfile(
                token="expired-tok",
                refresh_token="rt-1",
                token_uri="https://accounts.example.com/token",
                token_expires_at=0.0,
            )
        ),
    ],
    ids=["basic", "bearer", "expired-oauth"],
)
async def test_auth_providers_reject_http_by_default(
    provider: BasicAuth | BearerAuth | OAuthAuth,
) -> None:
    """BasicAuth, BearerAuth, and expired OAuthAuth reject http:// before refreshing or sending."""
    with patch(
        "icaldav.webdav.client.auth.providers._refresh_access_token",
        side_effect=AssertionError("refresh must not run on rejected http:// request"),
    ):
        async with WebDavClient(auth=provider) as client:
            with pytest.raises(WebDavAuthError, match="require_tls=False"):
                await client.options("http://caldav.example.com/work/")


@pytest.mark.parametrize(
    "provider",
    [
        BasicAuth("alice", "secret"),
        BearerAuth("tok-123"),
        OAuthAuth(
            AuthProfile(
                token="tok-123",
                refresh_token="rt-1",
                token_uri="https://accounts.example.com/token",
                token_expires_at=time.time() + 3600,
            )
        ),
    ],
    ids=["basic", "bearer", "oauth"],
)
async def test_auth_providers_allow_relative_url_with_https_base_url(
    provider: BasicAuth | BearerAuth | OAuthAuth,
) -> None:
    """Relative URLs resolve against ClientSession(base_url='https://...') before TLS checks."""
    captured: list[tuple[str, str | None]] = []

    class _OptionsResponse:
        status = 200
        url = "https://caldav.example.com/calendars/work/"
        headers = CIMultiDict({"DAV": "1", "Allow": "OPTIONS"})

        def raise_for_status(self) -> None:
            return None

        async def __aenter__(self) -> Self:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

    async with aiohttp.ClientSession(base_url="https://caldav.example.com") as session:

        def _fake_request(
            method: str, url: str, *, headers: dict[str, str], **kwargs: object
        ) -> _OptionsResponse:
            del method, kwargs
            captured.append((url, headers.get("Authorization")))
            return _OptionsResponse()

        with patch.object(session, "request", side_effect=_fake_request):
            async with WebDavClient(session=session, auth=provider) as client:
                result = await client.options("/calendars/work/")

    assert result.dav == frozenset({"1"})
    assert captured[0][0] == "https://caldav.example.com/calendars/work/"
    assert captured[0][1] is not None


async def test_relative_url_on_https_base_url_follows_relative_redirect() -> None:
    """WebDavClient on an https:// base_url session follows relative Location redirects."""
    seen_urls: list[str] = []

    class _FakeResp:
        def __init__(self, status: int, url: str, headers: dict[str, str]) -> None:
            self.status = status
            self.url = url
            self.headers = CIMultiDict(headers)

        def raise_for_status(self) -> None:
            return None

        async def __aenter__(self) -> Self:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

    responses = iter(
        [
            _FakeResp(
                301,
                "https://caldav.example.com/.well-known/caldav",
                {"Location": "/dav/"},
            ),
            _FakeResp(
                200,
                "https://caldav.example.com/dav/",
                {"DAV": "1", "Allow": "OPTIONS"},
            ),
        ]
    )

    async with aiohttp.ClientSession(base_url="https://caldav.example.com") as session:

        def _fake_request(
            method: str, url: str, *, headers: dict[str, str], **kwargs: object
        ) -> _FakeResp:
            del method, headers, kwargs
            seen_urls.append(url)
            return next(responses)

        with patch.object(session, "request", side_effect=_fake_request):
            async with WebDavClient(
                session=session, auth=BearerAuth("tok-123")
            ) as client:
                result = await client.options("/.well-known/caldav")

    assert result.dav == frozenset({"1"})
    assert seen_urls == [
        "https://caldav.example.com/.well-known/caldav",
        "https://caldav.example.com/dav/",
    ]


async def test_relative_url_on_https_base_url_refuses_http_downgrade() -> None:
    """WebDavClient enforces sticky HTTPS when starting from a relative URL on https:// base_url."""

    class _RedirectResponse:
        status = 301
        url = "https://caldav.example.com/.well-known/caldav"
        headers = {"Location": "http://caldav.example.com/dav/"}

        async def __aenter__(self) -> Self:
            return self

        async def __aexit__(self, *args: object) -> None:
            return None

    async with aiohttp.ClientSession(base_url="https://caldav.example.com") as session:
        with patch.object(session, "request", return_value=_RedirectResponse()):
            async with WebDavClient(
                session=session, auth=BearerAuth("tok-123")
            ) as client:
                with pytest.raises(WebDavError, match="downgrade"):
                    await client.options("/.well-known/caldav")
