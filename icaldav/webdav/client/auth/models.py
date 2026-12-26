"""Authentication model dataclasses and enumerations for WebDAV client transport."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import StrEnum

from icaldav.webdav.client.auth.oauth.config import OAuthConfig


class AuthScheme(StrEnum):
    """Enumeration of supported WebDAV authentication schemes."""

    BASIC = "basic"
    BEARER = "bearer"
    OAUTH = "oauth"
    NONE = "none"
    DIGEST = "digest"
    UNKNOWN = "unknown"


@dataclass
class AuthMethod:
    """Authentication method details returned by probe_auth()."""

    scheme: AuthScheme
    realm: str | None = None
    oauth_config: OAuthConfig | None = None


@dataclass
class AuthProfile:
    """Dataclass storing authentication credentials for a WebDAV server host.

    Attributes:
        server_url: Server base URL or hostname string.
        username: Optional HTTP Basic Auth username string.
        password: Optional HTTP Basic Auth password string.
        token: Optional Bearer authentication token string.
        client_id: Optional OAuth 2.0 client identifier string.
        client_secret: Optional OAuth 2.0 client secret string.
        refresh_token: Optional OAuth 2.0 refresh token string.
        token_uri: Optional OAuth 2.0 token endpoint URI string.
        token_expires_at: Optional Unix timestamp when the access token expires.
    """

    server_url: str = ""
    username: str | None = None
    password: str | None = field(default=None, repr=False)
    token: str | None = field(default=None, repr=False)
    client_id: str | None = None
    client_secret: str | None = field(default=None, repr=False)
    refresh_token: str | None = field(default=None, repr=False)
    token_uri: str | None = None
    token_expires_at: float | None = None

    @property
    def auth_type(self) -> AuthScheme:
        """Dynamically computed authentication scheme type ('oauth', 'bearer', or 'basic')."""
        if self.refresh_token:
            return AuthScheme.OAUTH
        if self.token:
            return AuthScheme.BEARER
        return AuthScheme.BASIC

    @property
    def is_token_expired(self) -> bool:
        """Check if the stored OAuth access token has expired (with 5-minute safety margin)."""
        if self.token_expires_at is None:
            return False

        return time.time() >= self.token_expires_at - 300
