"""OAuth helper re-exports from `icaldav.webdav.client.auth.oauth`."""

from icaldav.webdav.client.auth.oauth import (
    OAuthConfig as OAuthConfig,
)
from icaldav.webdav.client.auth.oauth import (
    OAuthToken as OAuthToken,
)
from icaldav.webdav.client.auth.oauth import (
    authorize_url as authorize_url,
)
from icaldav.webdav.client.auth.oauth import (
    discover_oauth_config as discover_oauth_config,
)
from icaldav.webdav.client.auth.oauth import (
    exchange_code as exchange_code,
)
from icaldav.webdav.client.auth.oauth import (
    fetch_code_from_callback as fetch_code_from_callback,
)
from icaldav.webdav.client.auth.oauth import (
    refresh_token as refresh_token,
)

__all__ = [
    "OAuthConfig",
    "OAuthToken",
    "authorize_url",
    "discover_oauth_config",
    "exchange_code",
    "fetch_code_from_callback",
    "refresh_token",
]
