"""Per-request authentication providers for WebDavClient."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterable, Mapping
from contextlib import AsyncExitStack
from typing import Protocol, runtime_checkable
from urllib.parse import urlsplit

import aiohttp
from yarl import URL

from icaldav.webdav.client.auth.models import AuthProfile, AuthScheme
from icaldav.webdav.client.auth.oauth.session import _refresh_access_token
from icaldav.webdav.client.auth.store import AuthStore
from icaldav.webdav.client.exceptions import WebDavAuthError
from icaldav.webdav.client.redirects import (
    BuildRequestKwargs,
    send_with_safe_redirects,
    set_header,
)
from icaldav.webdav.protocol import HttpHeader

__all__ = [
    "AuthProvider",
    "BasicAuth",
    "BearerAuth",
    "OAuthAuth",
    "RequestAuthHandler",
    "auth_from_profile",
]


class AuthProvider(Protocol):
    """Protocol supplying per-request HTTP Authorization header values."""

    async def get_auth_header(
        self, session: aiohttp.ClientSession | None = None
    ) -> str | None:
        """Return the Authorization header value for a request, or None."""
        ...


@runtime_checkable
class RequestAuthHandler(Protocol):
    """Optional auth hook for providers needing URL checks or challenge-response flows."""

    async def send_request(
        self,
        session: aiohttp.ClientSession,
        method: str,
        url: str | URL,
        *,
        headers: Mapping[str, str] | None,
        data: bytes | str | AsyncIterable[bytes] | None,
        allow_redirects: bool,
        replayable: bool,
        build_kwargs: BuildRequestKwargs,
    ) -> tuple[aiohttp.ClientResponse, AsyncExitStack]:
        """Send an authenticated HTTP request and return `(response, exit_stack)`."""
        ...


class BasicAuth:
    """HTTP Basic Authentication provider (RFC 7617).

    `require_tls` defaults to `True` per RFC 4918 §20.1 so Basic credentials
    are refused on non-HTTPS URLs; set `require_tls=False` explicitly only for
    local loopback development or tests over plaintext HTTP.
    """

    def __init__(
        self, username: str, password: str = "", *, require_tls: bool = True
    ) -> None:
        """Initialize Basic credentials, validating username per RFC 7617 §2."""
        self._header = aiohttp.encode_basic_auth(username, password)
        self.require_tls = require_tls

    async def get_auth_header(
        self, session: aiohttp.ClientSession | None = None
    ) -> str:
        """Return the pre-encoded Basic Authorization header value."""
        return self._header

    async def send_request(
        self,
        session: aiohttp.ClientSession,
        method: str,
        url: str | URL,
        *,
        headers: Mapping[str, str] | None,
        data: bytes | str | AsyncIterable[bytes] | None,
        allow_redirects: bool,
        replayable: bool,
        build_kwargs: BuildRequestKwargs,
    ) -> tuple[aiohttp.ClientResponse, AsyncExitStack]:
        """Enforce `require_tls` and send the request with Basic credentials."""
        del replayable
        if self.require_tls and urlsplit(str(url)).scheme.lower() != "https":
            raise WebDavAuthError(
                url=str(url),
                status=0,
                message="Refusing to send HTTP Basic credentials over non-HTTPS URL",
            )
        req_headers = dict(headers) if headers else {}
        set_header(req_headers, HttpHeader.AUTHORIZATION, self._header)
        return await send_with_safe_redirects(
            session,
            method,
            url,
            headers=req_headers,
            data=data,
            allow_redirects=allow_redirects,
            build_kwargs=build_kwargs,
        )


class BearerAuth:
    """Static OAuth 2.0 Bearer token provider (RFC 6750)."""

    def __init__(self, token: str) -> None:
        """Initialize a static Bearer token provider."""
        self._header = f"Bearer {token}"

    async def get_auth_header(
        self, session: aiohttp.ClientSession | None = None
    ) -> str:
        """Return the Bearer Authorization header value."""
        return self._header


class OAuthAuth:
    """OAuth 2.0 provider with single-flight token refresh and optional AuthStore persistence."""

    def __init__(
        self,
        profile: AuthProfile,
        store: AuthStore | None = None,
    ) -> None:
        """Initialize an OAuth provider backed by `profile` and optional `store`."""
        self.profile = profile
        self._store = store
        self._lock = asyncio.Lock()

    async def get_access_token(
        self, session: aiohttp.ClientSession | None = None
    ) -> str:
        """Return a valid access token, refreshing and persisting rotated tokens if expired.

        Concurrent calls on this provider coalesce into a single refresh request
        (RFC 6749 §6). When `session` is provided, only its connector is reused
        in an isolated session so caller headers and cookies never leak to the
        token endpoint.
        """
        if self.profile.token and not self.profile.is_token_expired:
            return self.profile.token

        async with self._lock:
            if self.profile.token and not self.profile.is_token_expired:
                return self.profile.token

            fresh_token = await _refresh_access_token(
                self.profile.token_uri or "",
                self.profile.refresh_token or "",
                client_id=self.profile.client_id or "",
                client_secret=self.profile.client_secret or "",
                session=session,
            )
            self.profile.token = fresh_token.access_token
            self.profile.token_expires_at = fresh_token.expires_at
            self.profile.refresh_token = (
                fresh_token.refresh_token or self.profile.refresh_token
            )
            if self._store is not None:
                self._store.save_profile(self.profile)
            return self.profile.token

    async def get_auth_header(
        self, session: aiohttp.ClientSession | None = None
    ) -> str:
        """Return the Bearer Authorization header using a fresh access token."""
        token = await self.get_access_token(session=session)
        return f"Bearer {token}"


def auth_from_profile(
    profile: AuthProfile,
    store: AuthStore | None = None,
    *,
    require_tls: bool = True,
) -> AuthProvider | None:
    """Construct an AuthProvider from a stored AuthProfile, or None if no credentials.

    `require_tls` applies to `BasicAuth` profiles and defaults to `True`.
    """
    if profile.auth_type == AuthScheme.OAUTH:
        return OAuthAuth(profile, store=store)
    if profile.auth_type == AuthScheme.BEARER and profile.token:
        return BearerAuth(profile.token)
    if profile.username and profile.password:
        return BasicAuth(profile.username, profile.password, require_tls=require_tls)
    return None
