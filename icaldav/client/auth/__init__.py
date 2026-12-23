"""CalDAV client authentication, credential persistence, negotiation, and OAuth support."""

from icaldav.client.auth.models import AuthMethod, AuthProfile, AuthScheme
from icaldav.client.auth.negotiator import KNOWN_OAUTH_ISSUERS, probe_auth
from icaldav.client.auth.oauth import (
    OAuthConfig,
    OAuthToken,
    authorize_url,
    discover_oauth_config,
    exchange_code,
    fetch_code_from_callback,
    refresh_token,
)
from icaldav.client.auth.providers import (
    AuthProvider,
    BasicAuth,
    BearerAuth,
    OAuthAuth,
    auth_from_profile,
)
from icaldav.client.auth.store import DEFAULT_AUTH_PATH, AuthStore

__all__ = [
    "DEFAULT_AUTH_PATH",
    "KNOWN_OAUTH_ISSUERS",
    "AuthMethod",
    "AuthProfile",
    "AuthProvider",
    "AuthScheme",
    "AuthStore",
    "BasicAuth",
    "BearerAuth",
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
