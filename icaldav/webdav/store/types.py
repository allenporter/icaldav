"""WebDAV storage value objects, lock records, sync tokens, and error types.

RFC References:
    - RFC 4918 Section 6: Locking.
    - RFC 6578 Section 3: DAV:sync-token definitions.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import unquote, urlsplit

from icaldav.webdav.protocol import Depth, LockScope, LockType

DEFAULT_TOMBSTONE_MAX_AGE = timedelta(days=90)
DEFAULT_TOMBSTONE_MAX_PER_COLLECTION = 10_000
_URL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


def canonicalize_path(raw: str) -> str:
    """Normalize a raw URI path or full URL string to a canonical leading-slash path.

    Full URLs (with `scheme://`) extract their path component before percent-decoding;
    plain paths are percent-decoded directly without stripping `#` or `?` so
    filenames containing those characters are not truncated.
    """
    text = str(raw).strip()
    if _URL_SCHEME_RE.match(text):
        text = urlsplit(text).path
    text = unquote(text).strip()
    if not text.startswith("/"):
        text = "/" + text
    return text.rstrip("/") or "/"


def normalize_path(path: CollectionPath | ResourcePath | str) -> str:
    """Normalize a decoded collection or resource path without URL re-parsing."""
    if isinstance(path, (CollectionPath, ResourcePath)):
        return path.canonical
    p = path
    if not p.startswith("/"):
        p = "/" + p
    return p.rstrip("/") or "/"


def normalize_content_type(content_type: str) -> str:
    """Validate and trim HTTP LWS from a media type value (RFC 4918 §15.5)."""
    if "\r" in content_type or "\n" in content_type or "\x00" in content_type:
        raise ValueError(f"Invalid Content-Type value: {content_type!r}")
    normalized = content_type.strip(" \t")
    if not normalized:
        raise ValueError(f"Invalid Content-Type value: {content_type!r}")
    return normalized


def validate_tombstone_retention(
    max_age: timedelta | None,
    max_per_collection: int | None,
) -> None:
    """Validate optional RFC 6578 tombstone retention limits."""
    if max_age is not None and max_age <= timedelta(0):
        raise ValueError(
            f"tombstone_max_age must be a positive timedelta or None, got {max_age!r}"
        )
    if max_per_collection is not None and max_per_collection <= 0:
        raise ValueError(
            "tombstone_max_per_collection must be a positive integer or None, "
            f"got {max_per_collection!r}"
        )


def validate_byte_range(start: int, end: int | None) -> None:
    """Validate a half-open `[start, end)` byte range."""
    if start < 0:
        raise ValueError(f"Range start must be non-negative, got {start}")
    if end is not None and end < start:
        raise ValueError(f"Range end ({end}) must be >= start ({start})")


def parent_collection(path: CollectionPath) -> CollectionPath:
    """Return the parent collection of a non-root canonical `CollectionPath`."""
    parent = path.canonical.rsplit("/", 1)[0]
    return CollectionPath(path=parent or "/")


def is_descendant_or_self(candidate: str, root: str) -> bool:
    """Return `True` if canonical path `candidate` equals or lies beneath `root`."""
    if root == "/":
        return True
    return candidate == root or candidate.startswith(f"{root}/")


def strict_ancestors(path: str) -> list[str]:
    """Return strict ancestor paths for a canonical normalized path (no duplicate slashes)."""
    if path == "/":
        return []
    ancestors = ["/"]
    idx = path.find("/", 1)
    while idx != -1:
        ancestors.append(path[:idx])
        idx = path.find("/", idx + 1)
    return ancestors


def match_locks_to_paths(
    records: Sequence[LockRecord],
    paths: Sequence[CollectionPath | ResourcePath | str],
) -> dict[str, list[LockRecord]]:
    """Index active `records` against `paths`, applying ancestor `depth='infinity'` locks.

    Keys in the returned mapping are normalized canonical paths, values are sorted
    by `(created_at, token)`, and paths with no covering locks are omitted.
    """
    keys = list(dict.fromkeys(normalize_path(p) for p in paths))
    if not keys or not records:
        return {}
    direct: dict[str, list[LockRecord]] = {}
    inf_by_root: dict[str, list[LockRecord]] = {}
    for rec in records:
        direct.setdefault(rec.lock_root, []).append(rec)
        if rec.depth == Depth.INFINITY:
            inf_by_root.setdefault(rec.lock_root, []).append(rec)
    result: dict[str, list[LockRecord]] = {}
    for key in keys:
        matched = list(direct.get(key, ()))
        for ancestor in strict_ancestors(key):
            if ancestor in inf_by_root:
                matched.extend(inf_by_root[ancestor])
        if matched:
            matched.sort(key=lambda r: (r.created_at, r.token))
            result[key] = matched
    return result


class InvalidSyncTokenError(ValueError):
    """Raised when a client supplies an invalid, foreign, or unissued RFC 6578 sync token."""


class SyncLimitError(ValueError):
    """Raised when a sync-collection result cannot be truncated within the requested limit (RFC 6578 §3.7)."""


@dataclass(frozen=True)
class NewLock:
    """Caller-supplied parameters for creating a WebDAV Level 2 write lock."""

    token: str
    lock_root: CollectionPath | ResourcePath | str
    scope: LockScope
    depth: Depth
    timeout_seconds: int | None
    lock_root_href: str = ""
    lock_type: LockType = LockType.WRITE
    owner_xml: str | None = None
    creator_user_id: str | None = None


@dataclass(frozen=True)
class LockRecord:
    """Persistent WebDAV Level 2 write lock record (RFC 4918 §6, §14.1)."""

    token: str
    lock_root: str
    lock_root_href: str
    scope: str
    lock_type: str
    depth: str
    owner_xml: str | None
    creator_user_id: str | None
    timeout_seconds: int | None
    expires_at: float | None
    created_at: float


class LockConflictError(Exception):
    """Raised when a LOCK request conflicts with one or more existing locks (RFC 4918 §6.1)."""

    def __init__(
        self,
        message: str = "Resource is locked with a conflicting lock",
        *,
        conflicting_locks: tuple[LockRecord, ...] = (),
    ) -> None:
        super().__init__(message)
        self.conflicting_locks = conflicting_locks


_SCOPED_SYNC_TOKEN_RE = re.compile(r"^data:,([0-9a-f]{16}):(0|[1-9][0-9]*)\Z")


def _collection_scope_id(collection: CollectionPath | str) -> str:
    """Return a deterministic 16-hex-char URI-safe scope identifier for a collection."""
    canonical = normalize_path(collection)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class PropertyTag:
    """Represents a namespace-qualified WebDAV property tag name.

    Attributes:
        namespace: The XML namespace URI (e.g. "DAV:").
        name: The local element tag name (e.g. "getetag", "displayname").
    """

    namespace: str
    name: str

    @property
    def clark_name(self) -> str:
        """Return the Clark notation representation '{namespace}name'."""
        return f"{{{self.namespace}}}{self.name}"

    def __str__(self) -> str:
        return self.clark_name


@dataclass(frozen=True)
class CollectionPath:
    """Strongly-typed, immutable value object for a normalized WebDAV collection URI path."""

    path: str

    @classmethod
    def parse(cls, raw: str | CollectionPath) -> CollectionPath:
        """Factory creating a CollectionPath from a string or existing CollectionPath."""
        if isinstance(raw, CollectionPath):
            return raw
        return cls(path=canonicalize_path(str(raw)))

    @property
    def canonical(self) -> str:
        """Return the canonical string path."""
        return self.path

    def __str__(self) -> str:
        return self.path

    def __repr__(self) -> str:
        return f"CollectionPath('{self.path}')"


@dataclass(frozen=True)
class ResourcePath:
    """Strongly-typed, immutable value object for a normalized WebDAV resource URI path."""

    path: str

    @classmethod
    def parse(cls, raw: str | ResourcePath) -> ResourcePath:
        """Factory creating a ResourcePath from a string or existing ResourcePath."""
        if isinstance(raw, ResourcePath):
            return raw
        return cls(path=canonicalize_path(str(raw)))

    @property
    def collection_path(self) -> CollectionPath:
        """Derive the parent CollectionPath."""
        parent_str = self.path.rsplit("/", 1)[0]
        return CollectionPath(path=parent_str or "/")

    @property
    def filename(self) -> str:
        """Extract the filename component (e.g. 'item.txt')."""
        return self.path.rsplit("/", 1)[-1]

    @property
    def canonical(self) -> str:
        """Return the canonical string path."""
        return self.path

    def __str__(self) -> str:
        return self.path

    def __repr__(self) -> str:
        return f"ResourcePath('{self.path}')"


@dataclass(frozen=True)
class SyncToken:
    """Strongly-typed value object representing an RFC 6578 sync token.

    RFC 6578 Section 3 requires sync tokens to be format-valid URIs.
    A standard lightweight representation is the 'data:,<seq>' URI scheme
    (e.g., 'data:,1', 'data:,42') or an opaque URI.

    Attributes:
        sequence: The integer revision/sequence counter (0 represents the initial un-synced state).
        raw_uri: The full URI representation if constructed from an opaque token string.
    """

    sequence: int = 0
    raw_uri: str | None = None

    @classmethod
    def for_collection(cls, collection: CollectionPath | str, seq: int) -> SyncToken:
        """Create a collection-scoped RFC 6578 sync token URI (`data:,<scope>:<seq>`)."""
        bounded = max(0, seq)
        scope = _collection_scope_id(collection)
        return cls(sequence=bounded, raw_uri=f"data:,{scope}:{bounded}")

    @classmethod
    def parse_for_collection(
        cls, raw: str, collection: CollectionPath | str
    ) -> int | None:
        """Strictly validate a server-issued sync token for `collection`, returning its sequence or None."""
        match = _SCOPED_SYNC_TOKEN_RE.match(raw.strip())
        if match is None:
            return None
        scope, seq_str = match.group(1), match.group(2)
        if scope != _collection_scope_id(collection):
            return None
        return int(seq_str)

    @classmethod
    def parse(cls, raw: str | SyncToken | None) -> SyncToken:
        """Parse a sync token string or URI into a SyncToken object.

        Extracts the numeric sequence suffix if present (e.g. 'data:,5' -> 5,
        'http://example.com/sync/12' -> 12). If no numeric sequence is found,
        stores the raw URI with sequence 0.
        """
        if raw is None:
            return cls(sequence=0)
        if isinstance(raw, SyncToken):
            return raw

        token_str = str(raw).strip()
        if not token_str:
            return cls(sequence=0)

        match = re.search(r"(\d+)$", token_str)
        if match:
            try:
                seq = int(match.group(1))
                return cls(sequence=seq, raw_uri=token_str)
            except ValueError:
                pass
        return cls(sequence=0, raw_uri=token_str)

    @property
    def uri(self) -> str:
        """Return the RFC 6578 format-compliant sync token URI string."""
        if self.raw_uri is not None:
            return self.raw_uri
        return f"data:,{self.sequence}"

    def __str__(self) -> str:
        return self.uri

    def __repr__(self) -> str:
        return f"SyncToken('{self.uri}', seq={self.sequence})"


@dataclass(frozen=True)
class ResourceMeta:
    """Lightweight WebDAV resource metadata separated from payload bytes.

    Used by `PROPFIND`, `HEAD`, and conditional request evaluation without
    reading resource bodies.
    """

    path: ResourcePath
    etag: str
    content_type: str
    content_length: int
    created_at: datetime | None = None
    last_modified: datetime | None = None

    @property
    def href(self) -> str:
        """Return canonical no-trailing-slash path string."""
        return self.path.canonical


@dataclass(frozen=True)
class CollectionMeta:
    """Lightweight WebDAV collection metadata."""

    path: CollectionPath
    created_at: datetime | None = None
    last_modified: datetime | None = None
    etag: str | None = None

    @property
    def href(self) -> str:
        """Return canonical no-trailing-slash path string."""
        return self.path.canonical


@dataclass(frozen=True)
class SyncDelta:
    """Metadata-free RFC 6578 delta synchronization result."""

    sync_token: str
    changed_paths: list[ResourcePath]
    deleted_paths: list[ResourcePath]
    has_more: bool = False


def resolve_sync_sequence(
    coll_str: str,
    token_str: str,
    curr_counter: int,
    min_sync_token: int = 0,
) -> int:
    """Validate a client RFC 6578 sync token and return its integer sequence."""
    seq = SyncToken.parse_for_collection(token_str.strip(), coll_str)
    if seq is None or seq < min_sync_token or seq > curr_counter:
        raise InvalidSyncTokenError(
            f"Invalid sync token {token_str!r} for collection {coll_str!r}"
        )
    return seq
