"""Opt-in HTTP Basic and Bearer authentication middleware for `CalDavRouter`.

Re-exports the generic WebDAV auth primitives from `icaldav.webdav.server.auth`
with CalDAV-specific `realm` and `/.well-known/caldav` exemption defaults.
"""

from __future__ import annotations

from dataclasses import dataclass

from icaldav.protocol import WELL_KNOWN_CALDAV
from icaldav.webdav.server.auth import (
    BasicVerifier as BasicVerifier,
)
from icaldav.webdav.server.auth import (
    BearerVerifier as BearerVerifier,
)
from icaldav.webdav.server.auth import (
    HttpAuthConfig as WebDavHttpAuthConfig,
)
from icaldav.webdav.server.auth import (
    create_auth_middleware as create_auth_middleware,
)
from icaldav.webdav.server.auth import (
    create_default_user_middleware as create_default_user_middleware,
)
from icaldav.webdav.server.auth import (
    dict_basic_verifier as dict_basic_verifier,
)
from icaldav.webdav.server.auth import (
    dict_bearer_verifier as dict_bearer_verifier,
)


@dataclass(frozen=True)
class HttpAuthConfig(WebDavHttpAuthConfig):
    """CalDAV `HttpAuthConfig` defaulting to `realm='CalDAV'` and exempting `/.well-known/caldav`."""

    realm: str = "CalDAV"
    exempt_paths: frozenset[str] = frozenset(
        {WELL_KNOWN_CALDAV, f"{WELL_KNOWN_CALDAV}/"}
    )
