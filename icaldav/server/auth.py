"""Opt-in HTTP Digest, Basic, and Bearer authentication middleware for `CalDavRouter`.

Re-exports the generic WebDAV auth primitives from `icaldav.webdav.server.auth`
with CalDAV-specific `realm` and `/.well-known/caldav` exemption defaults.
"""

from __future__ import annotations

from dataclasses import dataclass

from icaldav.protocol import WELL_KNOWN_CALDAV
from icaldav.webdav.server.auth import (
    BasicVerifier,
    BearerVerifier,
    DigestAlgorithm,
    DigestAuthProvider,
    DigestHa1Lookup,
    create_auth_middleware,
    create_default_user_middleware,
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
    "create_auth_middleware",
    "create_default_user_middleware",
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
