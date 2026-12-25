"""Client authentication re-exports from `icaldav.webdav.client.auth`."""

from icaldav.webdav.client.auth import (
    DEFAULT_AUTH_PATH as DEFAULT_AUTH_PATH,
)
from icaldav.webdav.client.auth import (
    KNOWN_OAUTH_ISSUERS as KNOWN_OAUTH_ISSUERS,
)
from icaldav.webdav.client.auth import (
    AuthMethod as AuthMethod,
)
from icaldav.webdav.client.auth import (
    AuthProfile as AuthProfile,
)
from icaldav.webdav.client.auth import (
    AuthProvider as AuthProvider,
)
from icaldav.webdav.client.auth import (
    AuthScheme as AuthScheme,
)
from icaldav.webdav.client.auth import (
    AuthStore as AuthStore,
)
from icaldav.webdav.client.auth import (
    BasicAuth as BasicAuth,
)
from icaldav.webdav.client.auth import (
    BearerAuth as BearerAuth,
)
from icaldav.webdav.client.auth import (
    OAuthAuth as OAuthAuth,
)
from icaldav.webdav.client.auth import (
    OAuthConfig as OAuthConfig,
)
from icaldav.webdav.client.auth import (
    OAuthToken as OAuthToken,
)
from icaldav.webdav.client.auth import (
    auth_from_profile as auth_from_profile,
)
from icaldav.webdav.client.auth import (
    authorize_url as authorize_url,
)
from icaldav.webdav.client.auth import (
    discover_oauth_config as discover_oauth_config,
)
from icaldav.webdav.client.auth import (
    exchange_code as exchange_code,
)
from icaldav.webdav.client.auth import (
    fetch_code_from_callback as fetch_code_from_callback,
)
from icaldav.webdav.client.auth import (
    probe_auth as probe_auth,
)
from icaldav.webdav.client.auth import (
    refresh_token as refresh_token,
)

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
