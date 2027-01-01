"""WebDAV client authentication, credential persistence, negotiation, and OAuth support."""

from icaldav.webdav.client.auth.digest import DigestAuth
from icaldav.webdav.client.auth.models import AuthMethod, AuthProfile, AuthScheme
from icaldav.webdav.client.auth.negotiator import (
    KNOWN_BASIC_HOSTS,
    KNOWN_OAUTH_ISSUERS,
    probe_auth,
)
from icaldav.webdav.client.auth.oauth import (
    OAuthConfig,
    OAuthToken,
    authorize_url,
    discover_oauth_config,
    exchange_code,
    fetch_code_from_callback,
    refresh_token,
)
from icaldav.webdav.client.auth.providers import (
    AuthProvider,
    BasicAuth,
    BearerAuth,
    OAuthAuth,
    auth_from_profile,
)
from icaldav.webdav.client.auth.store import DEFAULT_AUTH_PATH, AuthStore

__all__ = [
    "DEFAULT_AUTH_PATH",
    "KNOWN_BASIC_HOSTS",
    "KNOWN_OAUTH_ISSUERS",
    "AuthMethod",
    "AuthProfile",
    "AuthProvider",
    "AuthScheme",
    "AuthStore",
    "BasicAuth",
    "BearerAuth",
    "DigestAuth",
    "OAuthAuth",
    "OAuthConfig",
    "OAuthToken",
    "auth_from_profile",
    "authorize_url",
    "discover_oauth_config",
    "exchange_code",
    "fetch_code_from_callback",
    "probe_auth",
    "refresh_token",
]
