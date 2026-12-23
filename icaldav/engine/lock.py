"""WebDAV Level 2 lock domain helpers (RFC 4918 §6, §9.10, §10.5, §10.7)."""

from __future__ import annotations

import math
import re
import uuid
from collections.abc import Iterable, Sequence

DEFAULT_LOCK_TIMEOUT_SECONDS = 3600
MAX_LOCK_TIMEOUT_SECONDS = 604800
MAX_RFC4918_TIMEOUT_SECONDS = (1 << 32) - 1
SUPPORTED_LOCKS: tuple[tuple[str, str], ...] = (
    ("exclusive", "write"),
    ("shared", "write"),
)

# RFC 3986 §4.3 absolute-URI (required for RFC 4918 §10.5 Coded-URL `<absolute-URI>`).
_ABSOLUTE_URI_RE = re.compile(
    r"^[A-Za-z][A-Za-z0-9+.\-]*:(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9\-._~:/?\[\]@!$&'()*+,;=])+\Z"
)
_SECOND_TIMEOUT_RE = re.compile(r"^Second-([0-9]{1,10})\Z")
_REFRESH_IF_RE = re.compile(
    r"^(?:<(?P<tag>[^\s<>]+)>\s*)?\(\s*<(?P<token>[^\s<>]+)>\s*\)\Z"
)


def is_valid_absolute_uri(value: str) -> bool:
    """Return True iff `value` is a valid RFC 3986 §4.3 absolute-URI."""
    return bool(_ABSOLUTE_URI_RE.fullmatch(value))


def new_lock_token() -> str:
    """Generate a globally unique `urn:uuid:` lock token URI (RFC 4918 §6.5)."""
    return f"urn:uuid:{uuid.uuid4()}"


def check_lock_compatibility(
    existing_scopes: Iterable[str], requested_scope: str
) -> bool:
    """Return True iff `requested_scope` is compatible with `existing_scopes` (RFC 4918 §9.10.5)."""
    scopes = set(existing_scopes)
    if not scopes:
        return True
    return requested_scope == "shared" and scopes == {"shared"}


def parse_timeout_header(raw_headers: Sequence[str]) -> int | None:
    """Parse RFC 4918 §10.7 `Timeout` header values into server-bounded seconds.

    Returns `None` if no header or no valid `TimeType` entry was supplied (callers
    apply `DEFAULT_LOCK_TIMEOUT_SECONDS` on create and keep the existing duration
    on refresh). Values exceeding server policy are clamped to `MAX_LOCK_TIMEOUT_SECONDS`;
    `Second-N` values above `2^32 - 1` are skipped.
    """
    if not raw_headers:
        return None
    for header in raw_headers:
        for part in header.split(","):
            candidate = part.strip()
            if candidate == "Infinite":
                return MAX_LOCK_TIMEOUT_SECONDS
            match = _SECOND_TIMEOUT_RE.fullmatch(candidate)
            if match is None:
                continue
            seconds = int(match.group(1))
            if seconds > MAX_RFC4918_TIMEOUT_SECONDS:
                continue
            return max(1, min(seconds, MAX_LOCK_TIMEOUT_SECONDS))
    return None


def format_lock_timeout(expires_at: float | None, now: float) -> str:
    """Format remaining lock lifetime as an RFC 4918 §10.7 `TimeType` string."""
    if expires_at is None:
        return "Infinite"
    remaining = max(1, math.ceil(expires_at - now))
    return f"Second-{min(MAX_LOCK_TIMEOUT_SECONDS, remaining)}"


def parse_lock_token_header(raw_headers: Sequence[str]) -> str:
    """Parse a single RFC 4918 §10.5 `Lock-Token: <absolute-URI>` request header.

    Raises:
        ValueError: If missing, duplicated, or not a valid Coded-URL.
    """
    if len(raw_headers) != 1:
        raise ValueError("Expected exactly one Lock-Token header")
    value = raw_headers[0].strip()
    if len(value) < 3 or not (value.startswith("<") and value.endswith(">")):
        raise ValueError("Lock-Token header must be a Coded-URL (<absolute-URI>)")
    token = value[1:-1]
    if not is_valid_absolute_uri(token):
        raise ValueError(f"Invalid lock token URI: {token!r}")
    return token


def parse_refresh_if_token(raw_headers: Sequence[str]) -> tuple[str | None, str]:
    """Parse a single RFC 4918 §9.10.2 `If` header for LOCK refresh.

    Accepts a single positive untagged `(<token>)` or single-tagged `<tag> (<token>)`
    list. Full `If` header evaluation is handled separately.

    Raises:
        ValueError: If missing, duplicated, or not a single positive lock-token list.
    """
    if len(raw_headers) != 1:
        raise ValueError("LOCK refresh requires exactly one If header")
    match = _REFRESH_IF_RE.fullmatch(raw_headers[0].strip())
    if match is None:
        raise ValueError(
            "LOCK refresh If header must contain a single positive lock token"
        )
    token = match.group("token")
    if not is_valid_absolute_uri(token):
        raise ValueError(f"Invalid lock token URI in If header: {token!r}")
    return match.group("tag"), token
