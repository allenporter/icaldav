"""WebDAV storage value objects, lock records, sync tokens, and error types.

RFC References:
    - RFC 4918 Section 6: Locking.
    - RFC 6578 Section 3: DAV:sync-token definitions.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from yarl import URL


def canonicalize_path(raw: str) -> str:
    """Normalize a raw path or URL string to a canonical leading-slash path."""
    p = URL(str(raw)).path.strip()
    if not p.startswith("/"):
        p = "/" + p
    return p.rstrip("/") or "/"


class InvalidSyncTokenError(ValueError):
    """Raised when a client supplies an invalid, foreign, or unissued RFC 6578 sync token."""


class SyncLimitError(ValueError):
    """Raised when a sync-collection result cannot be truncated within the requested limit (RFC 6578 §3.7)."""


@dataclass(frozen=True)
class NewLock:
    """Caller-supplied parameters for creating a WebDAV Level 2 write lock."""

    token: str
    lock_root: CollectionPath | ResourcePath | str
    scope: str
    depth: str
    timeout_seconds: int | None
    lock_root_href: str = ""
    lock_type: str = "write"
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
    coll = CollectionPath.parse(collection)
    return hashlib.sha256(coll.canonical.encode("utf-8")).hexdigest()[:16]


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
