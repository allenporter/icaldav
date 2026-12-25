"""WebDAV Level 2 lock domain helpers (RFC 4918 §6, §9.10, §10.5, §10.7)."""

from __future__ import annotations

import math
import re
import uuid
from collections.abc import Iterable, Sequence
from collections.abc import Set as AbstractSet

from icaldav.webdav.protocol import (
    LOCK_TIMEOUT_INFINITE,
    LOCK_TIMEOUT_SECOND_PREFIX,
    Depth,
    LockScope,
    LockType,
)
from icaldav.webdav.store.types import LockRecord

DEFAULT_LOCK_TIMEOUT_SECONDS = 3600
MAX_LOCK_TIMEOUT_SECONDS = 604800
MAX_RFC4918_TIMEOUT_SECONDS = (1 << 32) - 1
SUPPORTED_LOCKS: tuple[tuple[LockScope, LockType], ...] = (
    (LockScope.EXCLUSIVE, LockType.WRITE),
    (LockScope.SHARED, LockType.WRITE),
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
    return requested_scope == LockScope.SHARED and scopes == {LockScope.SHARED}


def lock_covers_path(lock: LockRecord, path: str) -> bool:
    """Return True iff `path` is within `lock`'s direct or Depth:infinity scope."""
    if path == lock.lock_root:
        return True
    if lock.depth != Depth.INFINITY:
        return False
    return lock.lock_root == "/" or path.startswith(f"{lock.lock_root}/")


def _add_missing_href(missing: list[str], seen: set[str], href: str) -> None:
    if href not in seen:
        seen.add(href)
        missing.append(href)


def _matching_shared_locks(
    locks: Sequence[LockRecord],
    required: LockRecord,
    submitted_tokens: AbstractSet[str],
) -> list[LockRecord]:
    return [
        candidate
        for candidate in locks
        if candidate.scope == LockScope.SHARED
        and candidate.token in submitted_tokens
        and lock_covers_path(candidate, required.lock_root)
        and (candidate.depth == Depth.INFINITY or required.depth == Depth.ZERO)
    ]


def _is_creator(
    lock: LockRecord,
    caller_user_id: str | None,
    *,
    allow_anonymous_creator: bool,
) -> bool:
    if lock.creator_user_id is None:
        return allow_anonymous_creator
    return caller_user_id == lock.creator_user_id


def check_write_locks(
    locks: Sequence[LockRecord],
    submitted_tokens: AbstractSet[str],
    caller_user_id: str | None,
    *,
    allow_anonymous_creator: bool = False,
) -> tuple[list[str], bool]:
    """Validate write-lock token submission and lock-creator identity (RFC 4918 §6.4, §7.5).

    Returns `(missing_lock_root_hrefs, has_non_creator_violation)`. Each exclusive
    lock must have its own token submitted by its creator. Each shared lock is
    satisfied by any submitted shared lock whose scope covers the required lock's
    root and depth, provided at least one such submitted lock belongs to `caller_user_id`.
    When `allow_anonymous_creator` is `True`, locks created without a user identity
    (`creator_user_id is None`) may be exercised by any caller holding the token.
    """
    missing: list[str] = []
    seen_missing: set[str] = set()
    non_creator = False
    for required in locks:
        if required.scope == LockScope.EXCLUSIVE:
            if required.token not in submitted_tokens:
                _add_missing_href(missing, seen_missing, required.lock_root_href)
            elif not _is_creator(
                required,
                caller_user_id,
                allow_anonymous_creator=allow_anonymous_creator,
            ):
                non_creator = True
            continue
        matching = _matching_shared_locks(locks, required, submitted_tokens)
        if not matching:
            _add_missing_href(missing, seen_missing, required.lock_root_href)
        elif not any(
            _is_creator(
                candidate,
                caller_user_id,
                allow_anonymous_creator=allow_anonymous_creator,
            )
            for candidate in matching
        ):
            non_creator = True
    return missing, non_creator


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
            if candidate == LOCK_TIMEOUT_INFINITE:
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
        return LOCK_TIMEOUT_INFINITE
    remaining = max(1, math.ceil(expires_at - now))
    return f"{LOCK_TIMEOUT_SECOND_PREFIX}{min(MAX_LOCK_TIMEOUT_SECONDS, remaining)}"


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
