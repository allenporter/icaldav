"""Zero-dependency shared HTTP Digest/auth wire tokens and helpers.

Holds shared RFC 7616 / RFC 9110 auth primitives imported by both
`icaldav.webdav.server` and `icaldav.webdav.client` (kept separate from
`icaldav.webdav.protocol` to stay within the 650-line module limit).
"""

from __future__ import annotations

import hashlib
from enum import StrEnum

__all__ = [
    "DigestAlgorithm",
    "escape_quoted_string",
    "hash_digest_hex",
    "validate_realm",
]


class DigestAlgorithm(StrEnum):
    """Supported HTTP Digest hash algorithms (RFC 7616 §3.3)."""

    SHA256 = "SHA-256"
    MD5 = "MD5"


def validate_realm(realm: str) -> None:
    """Reject control characters and non-ASCII in a WWW-Authenticate realm."""
    if any(ord(ch) < 0x20 or ord(ch) >= 0x7F for ch in realm):
        raise ValueError("realm must contain only printable ASCII characters")


def escape_quoted_string(value: str) -> str:
    """Escape backslashes and double quotes for an RFC 9110 §5.6.4 quoted-string."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def hash_digest_hex(algorithm: DigestAlgorithm, data: str) -> str:
    """Compute lowercase hex digest of UTF-8 `data` using `algorithm`."""
    encoded = data.encode("utf-8")
    if algorithm is DigestAlgorithm.SHA256:
        return hashlib.sha256(encoded).hexdigest()
    return hashlib.md5(encoded).hexdigest()
