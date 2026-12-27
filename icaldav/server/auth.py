"""CalDAV HTTP authentication configuration defaults for `CalDavRouter`."""

from dataclasses import dataclass

from icaldav.protocol import WELL_KNOWN_CALDAV
from icaldav.webdav.server.auth import (
    HttpAuthConfig as WebDavHttpAuthConfig,
)

__all__ = ["HttpAuthConfig"]


@dataclass(frozen=True)
class HttpAuthConfig(WebDavHttpAuthConfig):
    """CalDAV `HttpAuthConfig` defaulting to `realm='CalDAV'` and exempting `/.well-known/caldav`."""

    realm: str = "CalDAV"
    exempt_paths: frozenset[str] = frozenset(
        {WELL_KNOWN_CALDAV, f"{WELL_KNOWN_CALDAV}/"}
    )
