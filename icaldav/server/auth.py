"""CalDAV HTTP authentication configuration and verifier helpers for `CalDavRouter`."""

from dataclasses import dataclass

from icaldav.protocol import WELL_KNOWN_CALDAV
from icaldav.webdav.server.auth import (
    BasicVerifier,
    BearerVerifier,
    DigestAlgorithm,
    DigestAuthProvider,
    DigestHa1Lookup,
    dict_basic_verifier,
    dict_bearer_verifier,
    dict_digest_verifier,
)
from icaldav.webdav.server.auth import (
    HttpAuthConfig as WebDavHttpAuthConfig,
)

__all__ = [
    "BasicVerifier",
    "BearerVerifier",
    "DigestAlgorithm",
    "DigestAuthProvider",
    "DigestHa1Lookup",
    "HttpAuthConfig",
    "dict_basic_verifier",
    "dict_bearer_verifier",
    "dict_digest_verifier",
]


@dataclass(frozen=True)
class HttpAuthConfig(WebDavHttpAuthConfig):
    """CalDAV `HttpAuthConfig` defaulting to `realm='CalDAV'` and exempting `/.well-known/caldav`."""

    realm: str = "CalDAV"
    exempt_paths: frozenset[str] = frozenset(
        {WELL_KNOWN_CALDAV, f"{WELL_KNOWN_CALDAV}/"}
    )
