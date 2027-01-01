"""OAuth 2.0 configuration and OpenID Connect discovery models."""

from __future__ import annotations

import json
import ssl as ssl_module
import time
import urllib.parse
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from typing import Any

import aiohttp

from icaldav.webdav.client.cookies import isolate_cookies

_MAX_OAUTH_JSON_BYTES = 1024 * 1024
"""Maximum allowed OAuth/OIDC JSON response body size (1 MiB)."""

_OAUTH_HTTP_TIMEOUT = aiohttp.ClientTimeout(total=30.0)
"""Default HTTP timeout for standalone OAuth discovery and token requests."""


async def read_bounded_oauth_json(resp: aiohttp.ClientResponse) -> Any:
    """Read and parse a JSON response bounded to `_MAX_OAUTH_JSON_BYTES`."""
    chunks: list[bytes] = []
    total = 0
    async for chunk in resp.content.iter_chunked(65536):
        total += len(chunk)
        if total > _MAX_OAUTH_JSON_BYTES:
            raise ValueError(
                f"OAuth response body exceeds limit of {_MAX_OAUTH_JSON_BYTES} bytes"
            )
        chunks.append(chunk)
    return json.loads(b"".join(chunks).decode("utf-8"))


def is_timestamp_expired(
    expires_at: float | None, *, margin_seconds: float = 300.0
) -> bool:
    """Return True if UNIX timestamp `expires_at` is within `margin_seconds` of expiring."""
    return expires_at is not None and time.time() >= expires_at - margin_seconds


_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def _has_unsafe_url_chars(url: str) -> bool:
    return "\\" in url or any(
        ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url
    )


def _parse_endpoint_url(
    url: str, name: str, *, allow_query: bool
) -> urllib.parse.SplitResult:
    """Validate OAuth endpoint syntax and reject unsafe URL components."""
    if not isinstance(url, str) or not url:
        raise ValueError(f"{name} must be a non-empty URL string")
    if _has_unsafe_url_chars(url):
        raise ValueError(f"{name} contains disallowed characters")

    parsed = urllib.parse.urlsplit(url)
    if parsed.fragment or "#" in url:
        raise ValueError(f"{name} must not include a URL fragment")
    if not allow_query and (parsed.query or "?" in url):
        raise ValueError(f"{name} must not include a query string")
    if (
        "@" in parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError(f"{name} must not include userinfo")
    try:
        _ = parsed.port
    except ValueError as err:
        raise ValueError(f"{name} has an invalid port: {err}") from err
    return parsed


def validate_oauth_endpoint(
    url: str,
    name: str,
    *,
    allow_query: bool = True,
    require_https: bool = False,
) -> str:
    """Validate an OAuth/OIDC endpoint URL requires HTTPS (or loopback HTTP).

    Rejects non-HTTPS schemes except `http://` targeting exact loopback hosts
    (`localhost`, `127.0.0.1`, `::1`) when `require_https` is False.

    Raises:
        ValueError: If the URL is malformed or violates transport policy.
    """
    parsed = _parse_endpoint_url(url, name, allow_query=allow_query)
    scheme = parsed.scheme.lower()
    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"{name} must include a hostname")
    if scheme == "https":
        return url
    if not require_https and scheme == "http" and hostname in _LOOPBACK_HOSTS:
        return url
    if require_https:
        raise ValueError(f"{name} must use https://")
    raise ValueError(f"{name} must use https:// (or http:// on a loopback host)")


@dataclass
class OAuthConfig:
    """Configuration for an OAuth 2.0 authorization server.

    Holds the client credentials and endpoint URIs required to perform the
    OAuth 2.0 Authorization Code flow with PKCE.

    RFC References:
        - RFC 6749 Section 2.2: Client Identifier.
        - RFC 6749 Section 3.1: Authorization Endpoint.
        - RFC 6749 Section 3.2: Token Endpoint.

    Attributes:
        client_id: OAuth client identifier issued during registration.
        client_secret: OAuth client secret issued during registration.
        auth_uri: Authorization endpoint URI.
        token_uri: Token endpoint URI.
        redirect_uri: Redirect URI for receiving authorization codes.
        scopes: List of OAuth scopes to request.
    """

    client_id: str
    client_secret: str = field(repr=False)
    auth_uri: str
    token_uri: str
    redirect_uri: str = "http://localhost:8088"
    scopes: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        """Validate authorization and token endpoint transport security."""
        validate_oauth_endpoint(self.auth_uri, "auth_uri")
        validate_oauth_endpoint(self.token_uri, "token_uri")

    @classmethod
    def google(cls, client_id: str, client_secret: str) -> OAuthConfig:
        """Create an OAuthConfig pre-configured for Google Calendar API.

        Args:
            client_id: Google OAuth client ID from Google Cloud Console.
            client_secret: Google OAuth client secret from Google Cloud Console.

        Returns:
            OAuthConfig configured for Google Calendar.
        """
        return cls(
            client_id=client_id,
            client_secret=client_secret,
            auth_uri="https://accounts.google.com/o/oauth2/v2/auth",
            token_uri="https://oauth2.googleapis.com/token",
            redirect_uri="http://localhost:8088",
            scopes=["https://www.googleapis.com/auth/calendar"],
        )


async def discover_oauth_config(
    issuer_url: str,
    client_id: str = "",
    client_secret: str = "",
    scopes: list[str] | None = None,
    *,
    session: aiohttp.ClientSession | None = None,
    ssl: ssl_module.SSLContext | bool | aiohttp.Fingerprint | None = None,
    timeout: aiohttp.ClientTimeout | None = None,
) -> OAuthConfig:
    """Discover OAuth endpoints via OpenID Connect Discovery.

    Fetches the OpenID Connect Discovery document from the issuer's
    well-known configuration endpoint and constructs an OAuthConfig with
    the discovered authorization and token endpoints.

    See: https://openid.net/specs/openid-connect-discovery-1_0.html

    Args:
        issuer_url: Base URL of the OpenID Connect issuer.
        client_id: OAuth client identifier.
        client_secret: OAuth client secret.
        scopes: Optional list of OAuth scopes.
        session: Optional caller-managed `aiohttp.ClientSession` to reuse.
        ssl: Optional SSL context, boolean, or fingerprint forwarded to `aiohttp`.
        timeout: Optional `aiohttp.ClientTimeout` override.

    Returns:
        OAuthConfig populated with discovered endpoints.
    """
    validate_oauth_endpoint(issuer_url, "issuer_url", allow_query=False)
    require_https = urllib.parse.urlsplit(issuer_url).scheme.lower() == "https"
    discovery_url = f"{issuer_url.rstrip('/')}/.well-known/openid-configuration"
    req_kwargs: dict[str, Any] = {"allow_redirects": False}
    if ssl is not None:
        req_kwargs["ssl"] = ssl
    if timeout is not None:
        req_kwargs["timeout"] = timeout
    if session is not None:
        req_kwargs["middlewares"] = isolate_cookies(session)
    async with AsyncExitStack() as stack:
        active_session = (
            session
            if session is not None
            else await stack.enter_async_context(
                aiohttp.ClientSession(timeout=timeout or _OAUTH_HTTP_TIMEOUT)
            )
        )
        async with active_session.get(discovery_url, **req_kwargs) as resp:
            if 300 <= resp.status < 400:
                raise ValueError(
                    f"OIDC discovery endpoint returned disallowed redirect ({resp.status})"
                )
            resp.raise_for_status()
            doc = await read_bounded_oauth_json(resp)

    if not isinstance(doc, dict):
        raise ValueError("OIDC discovery document must be a JSON object")
    auth_uri = doc.get("authorization_endpoint")
    token_uri = doc.get("token_endpoint")
    if not isinstance(auth_uri, str) or not isinstance(token_uri, str):
        raise ValueError(
            "OIDC discovery document must define string authorization_endpoint and token_endpoint"
        )
    validate_oauth_endpoint(
        auth_uri, "authorization_endpoint", require_https=require_https
    )
    validate_oauth_endpoint(token_uri, "token_endpoint", require_https=require_https)

    return OAuthConfig(
        client_id=client_id,
        client_secret=client_secret,
        auth_uri=auth_uri,
        token_uri=token_uri,
        scopes=list(scopes) if scopes is not None else [],
    )
