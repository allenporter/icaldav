"""OAuth 2.0 PKCE session token operations and local callback listener."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import secrets
import time
import urllib.parse
from dataclasses import dataclass, field

import aiohttp
from aiohttp import web

from icaldav.webdav.client.auth.oauth.config import (
    _OAUTH_HTTP_TIMEOUT,
    OAuthConfig,
    read_bounded_oauth_json,
    validate_oauth_endpoint,
)
from icaldav.webdav.client.exceptions import WebDavAuthError


@dataclass
class OAuthToken:
    """OAuth 2.0 access token with optional refresh capability.

    RFC References:
        - RFC 6749 Section 5.1: Successful Response (access token).
        - RFC 6749 Section 6: Refreshing an Access Token.
        - RFC 6750 Section 1: Bearer Token Usage overview.

    Attributes:
        access_token: The access token string.
        refresh_token: Optional refresh token for obtaining new access tokens.
        expires_at: Optional UNIX timestamp when the access token expires.
        token_type: Token type, typically `Bearer`.
    """

    access_token: str = field(repr=False)
    refresh_token: str | None = field(default=None, repr=False)
    expires_at: float | None = None
    token_type: str = "Bearer"

    @property
    def is_expired(self) -> bool:
        """Check whether the access token has expired or will expire soon (5-minute safety margin)."""
        if self.expires_at is None:
            return False
        return time.time() >= self.expires_at - 300


def authorize_url(
    config: OAuthConfig, state: str | None = None
) -> tuple[str, str, str]:
    """Build an OAuth 2.0 authorization URL with PKCE challenge (RFC 7636).

    Generates a random CSRF `state` token when omitted and returns it so
    callers can pass the exact value to `fetch_code_from_callback`.

    Args:
        config: OAuth configuration with endpoint URIs and client info.
        state: Optional opaque state value for CSRF protection.

    Returns:
        Tuple of (authorization_url, code_verifier, state).
    """
    validate_oauth_endpoint(config.auth_uri, "auth_uri")
    if state is not None and not state.strip():
        raise ValueError("state must not be empty")

    code_verifier = secrets.token_urlsafe(96)[:128]
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

    if state is None:
        state = secrets.token_urlsafe(32)

    params = {
        "response_type": "code",
        "client_id": config.client_id,
        "redirect_uri": config.redirect_uri,
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "access_type": "offline",
        "prompt": "consent",
    }
    scope = " ".join(s for s in config.scopes if s.strip())
    if scope:
        params["scope"] = scope
    separator = "&" if "?" in config.auth_uri else "?"
    authorization_url = f"{config.auth_uri}{separator}{urllib.parse.urlencode(params)}"
    return authorization_url, code_verifier, state


async def _request_token(
    token_uri: str,
    payload: dict[str, str],
    default_refresh_token: str | None = None,
    *,
    session: aiohttp.ClientSession | None = None,
) -> OAuthToken:
    """POST to an OAuth token endpoint without following redirects and parse OAuthToken."""
    validate_oauth_endpoint(token_uri, "token_uri")
    # Reuse only the caller's connector (TLS/proxy/pool) in an isolated session
    # so default Authorization headers, BasicAuth, and cookies never leak to token_uri.
    if session is not None and session.connector is not None:
        token_session = aiohttp.ClientSession(
            connector=session.connector,
            connector_owner=False,
            timeout=session.timeout,
        )
    else:
        token_session = aiohttp.ClientSession(timeout=_OAUTH_HTTP_TIMEOUT)

    async with (
        token_session,
        token_session.post(token_uri, data=payload, allow_redirects=False) as resp,
    ):
        if 300 <= resp.status < 400:
            raise ValueError(
                f"Token endpoint returned disallowed redirect ({resp.status})"
            )
        resp.raise_for_status()
        data = await read_bounded_oauth_json(resp)

    if (
        not isinstance(data, dict)
        or not isinstance(data.get("access_token"), str)
        or not data["access_token"]
    ):
        raise ValueError("Token endpoint response missing valid access_token")

    expires_at: float | None = None
    if data.get("expires_in") is not None:
        expires_at = time.time() + float(data["expires_in"])

    return OAuthToken(
        access_token=data["access_token"],
        refresh_token=data.get("refresh_token") or default_refresh_token,
        expires_at=expires_at,
        token_type=data.get("token_type") or "Bearer",
    )


async def exchange_code(
    config: OAuthConfig, code: str, code_verifier: str
) -> OAuthToken:
    """Exchange an authorization code for access and refresh tokens.

    Args:
        config: OAuth configuration.
        code: Authorization code from server redirect.
        code_verifier: PKCE code verifier.

    Returns:
        OAuthToken instance containing tokens and expiration time.
    """
    payload = {
        "grant_type": "authorization_code",
        "code": code,
        "code_verifier": code_verifier,
        "redirect_uri": config.redirect_uri,
        "client_id": config.client_id,
        "client_secret": config.client_secret,
    }
    return await _request_token(config.token_uri, payload)


async def _refresh_access_token(
    token_uri: str,
    refresh_token: str,
    *,
    client_id: str = "",
    client_secret: str = "",
    session: aiohttp.ClientSession | None = None,
) -> OAuthToken:
    """Refresh an expired access token directly against a token endpoint URI."""
    payload = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": client_id,
        "client_secret": client_secret,
    }
    return await _request_token(
        token_uri,
        payload,
        default_refresh_token=refresh_token,
        session=session,
    )


async def refresh_token(
    config: OAuthConfig,
    refresh_token: str,
    *,
    session: aiohttp.ClientSession | None = None,
) -> OAuthToken:
    """Refresh an expired access token using an OAuthConfig.

    Args:
        config: OAuth configuration.
        refresh_token: Stored refresh token string.
        session: Optional aiohttp.ClientSession whose connector is reused in an
            isolated session (headers, auth, and cookies are not shared, and
            neither the session nor its connector is closed).

    Returns:
        OAuthToken with fresh access token.
    """
    return await _refresh_access_token(
        config.token_uri,
        refresh_token,
        client_id=config.client_id,
        client_secret=config.client_secret,
        session=session,
    )


def _validate_expected_state(expected_state: str) -> bytes:
    """Validate and UTF-8 encode expected OAuth callback state before binding."""
    if not expected_state.strip():
        raise ValueError("expected_state must be a non-empty string")
    return expected_state.encode("utf-8")


def _is_valid_callback_state(request: web.Request, expected_state_bytes: bytes) -> bool:
    """Verify a single callback state query parameter in constant time."""
    states = request.query.getall("state", [])
    if len(states) != 1:
        return False
    return secrets.compare_digest(states[0].encode("utf-8"), expected_state_bytes)


def _callback_url(request: web.Request, port: int) -> str:
    """Build the bound loopback callback URL without query parameters."""
    sockname = (
        request.transport.get_extra_info("sockname")
        if request.transport is not None
        else None
    )
    bound_port = (
        sockname[1] if isinstance(sockname, tuple) and len(sockname) >= 2 else port
    )
    return f"http://localhost:{bound_port}/"


def _extract_callback_result(
    request: web.Request,
) -> tuple[str | None, str | None, str | None]:
    """Extract (code, error, failure_message) while rejecting parameter pollution."""
    errors = request.query.getall("error", [])
    codes = request.query.getall("code", [])
    if len(errors) > 1 or len(codes) > 1 or (errors and codes):
        return (None, None, "Invalid callback parameters.")
    if errors:
        if not errors[0].strip():
            return (None, None, "Invalid callback parameters.")
        return (None, errors[0], None)
    if codes and codes[0].strip():
        return (codes[0], None, None)
    return (None, None, "Missing authorization code.")


async def fetch_code_from_callback(
    port: int = 8088,
    timeout: float = 300.0,
    *,
    expected_state: str,
) -> str:
    """Start a temporary local HTTP server to receive the OAuth authorization code redirect.

    Args:
        port: Local TCP port for the callback server (default 8088).
        timeout: Maximum seconds to wait for redirect (default 300s).
        expected_state: Required CSRF state token that callback requests must match.

    Returns:
        Extracted authorization code string.

    Raises:
        ValueError: If `expected_state` is empty or whitespace-only.
        WebDavAuthError: If the authorization server redirects with an `error` parameter.
        TimeoutError: If no valid callback arrives before `timeout`.
    """
    expected_state_bytes = _validate_expected_state(expected_state)
    code_future: asyncio.Future[str] = asyncio.get_running_loop().create_future()

    async def handle_callback(request: web.Request) -> web.Response:
        if code_future.done():
            return web.Response(
                text="Authorization already processed. You can close this tab.",
                status=409,
                content_type="text/plain",
            )
        if not _is_valid_callback_state(request, expected_state_bytes):
            return web.Response(
                text="Invalid or missing state parameter.",
                status=400,
                content_type="text/plain",
            )
        code, error, failure = _extract_callback_result(request)
        if failure is not None:
            return web.Response(text=failure, status=400, content_type="text/plain")
        if error is not None:
            # The redirect itself gets HTTP 200; synthesize 403/401 for WebDavAuthError.
            status = 403 if error == "access_denied" else 401
            code_future.set_exception(
                WebDavAuthError(
                    url=_callback_url(request, port),
                    status=status,
                    message=f"OAuth error: {error}",
                )
            )
            return web.Response(
                text="Authorization failed. You can close this tab.",
                content_type="text/plain",
            )
        assert code is not None
        code_future.set_result(code)
        return web.Response(
            text="Authorization successful! You can close this tab.",
            content_type="text/plain",
        )

    app = web.Application()
    app.router.add_get("/", handle_callback)
    runner = web.AppRunner(app)
    await runner.setup()
    try:
        site = web.TCPSite(runner, "localhost", port)
        await site.start()
        return await asyncio.wait_for(code_future, timeout=timeout)
    finally:
        await runner.cleanup()
