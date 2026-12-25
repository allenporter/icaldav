"""Storage interfaces and data structures for icaldav.

RFC References:
  - RFC 4918 Section 14.16: DAV:getetag definition.
  - RFC 6578 Section 3: DAV:sync-token definitions.
"""

from __future__ import annotations

import hashlib
import re
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from yarl import URL


@dataclass(frozen=True)
class PrincipalInfo:
    """Principal metadata for WebDAV/CalDAV autodiscovery and scheduling.

    In WebDAV Access Control (RFC 3744 §2), a 'Principal' is a distinct network entity (such as a user,
    group, or service) that can be authenticated and granted access permissions on server resources.
    In CalDAV (RFC 4791 §6.2), principal resources act as identity hubs that map an authenticated user
    session to their calendar home collection (`CALDAV:calendar-home-set`) and calendar email addresses
    (`CALDAV:calendar-user-address-set`).
    """

    user_id: str
    """Unique account or user identifier string (plain text, e.g. 'user' or 'bernard')."""

    principal_path: str
    """Canonical WebDAV URL path to the principal resource (RFC 3744 §4.2, e.g. '/principals/user/')."""

    calendar_home_path: str
    """Base collection URL path where this user's calendar collections reside (RFC 4791 §6.2.1, e.g. '/')."""

    email: str
    """Calendar user address URI for scheduling and invitation mapping (RFC 4791 §6.2.2, e.g. 'mailto:user@localhost')."""

    display_name: str | None = None
    """Human-readable display name for the principal (RFC 3744 §4.1 / RFC 4918 §15.2, e.g. 'Bernard')."""

    alternate_uris: tuple[str, ...] = ()
    """Additional URIs describing the principal (RFC 3744 §4.1, e.g. ('ldap://...',))."""

    group_members: tuple[str, ...] = ()
    """Direct member principal URLs when this principal is a group (RFC 3744 §4.3).

    `get_principal*` preserves stored forward references to unregistered paths;
    `get_group_members` and `DAV:group-member-set` return registered principals only.
    """


class PrincipalStore(Protocol):
    """Protocol for resolving PrincipalInfo metadata for authenticated users.

    Layer Separation Note:
        Authentication (verifying credentials such as passwords, HTTP Basic Auth, or OAuth tokens) is handled
        upstream by HTTP middleware or authentication handlers. The PrincipalStore layer is responsible for
        metadata lookup—resolving an authenticated `user_id` string into its corresponding PrincipalInfo.
    """

    async def get_principal(self, user_id: str) -> PrincipalInfo:
        """Resolve PrincipalInfo for a given user_id."""
        ...

    async def search_principals(self, match_str: str) -> list[PrincipalInfo]:
        """Search registered principals matching substring in user_id or email."""
        ...

    async def get_principal_by_path(self, principal_path: str) -> PrincipalInfo | None:
        """Look up a registered principal by its canonical principal_path URL."""
        ...

    async def get_group_members(self, principal_path: str) -> list[str]:
        """Return sorted canonical principal URLs of direct registered members (RFC 3744 §4.3)."""
        ...

    async def get_group_membership(self, principal_path: str) -> list[str]:
        """Return sorted canonical principal URLs of direct groups containing this principal (RFC 3744 §4.4)."""
        ...

    async def get_recursive_group_membership(
        self, principal_path: str
    ) -> frozenset[str]:
        """Return canonical principal URLs of all direct and indirect groups containing this principal (RFC 3744 §2)."""
        ...

    def transaction(self, *, write: bool = False) -> AbstractAsyncContextManager[None]:
        """Run one or more store operations inside an atomic transaction."""
        ...

    async def close(self) -> None:
        """Close underlying storage resources."""
        ...


def _canonicalize_path(raw: str) -> str:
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
    """Represents a namespace-qualified WebDAV/CalDAV property tag name.

    Attributes:
        namespace: The XML namespace URI (e.g. "DAV:" or "urn:ietf:params:xml:ns:caldav").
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


class CollectionKind(StrEnum):
    """WebDAV/CalDAV collection classification stored in LocalStore."""

    CALENDAR = "calendar"
    COLLECTION = "collection"


@dataclass(frozen=True)
class CollectionPath:
    """Strongly-typed, immutable value object for a normalized CalDAV collection URI path."""

    path: str

    @classmethod
    def parse(cls, raw: str | CollectionPath) -> CollectionPath:
        """Factory creating a CollectionPath from a string or existing CollectionPath."""
        if isinstance(raw, CollectionPath):
            return raw
        return cls(path=_canonicalize_path(str(raw)))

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
    """Strongly-typed, immutable value object for a normalized CalDAV resource URI path."""

    path: str

    @classmethod
    def parse(cls, raw: str | ResourcePath) -> ResourcePath:
        """Factory creating a ResourcePath from a string or existing ResourcePath."""
        if isinstance(raw, ResourcePath):
            return raw
        return cls(path=_canonicalize_path(str(raw)))

    @property
    def collection_path(self) -> CollectionPath:
        """Derive the parent CollectionPath."""
        parent_str = self.path.rsplit("/", 1)[0]
        return CollectionPath.parse(parent_str)

    @property
    def filename(self) -> str:
        """Extract the filename component (e.g. 'event1.ics')."""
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
class CalendarResource:
    """Represents a calendar object resource stored within a collection.

    RFC References:
        - RFC 4791 Section 4.1: Calendar Collections.
        - RFC 4791 Section 5.2: Calendar Object Resources.
        - RFC 4918 Section 14.16: DAV:getetag.
    """

    path: ResourcePath
    """The strongly-typed ResourcePath (e.g. ResourcePath('/work/event1.ics'))."""

    etag: str
    """The entity tag representing the current version state of the resource."""

    ics_data: str
    """The raw RFC 5545 iCalendar content."""

    uid: str | None = None
    """The optional VEVENT/VTODO UID extracted from the iCalendar content."""

    last_modified: datetime | None = None
    """Store-managed UTC timestamp of the last body change, ignored on `save_resource`."""

    @property
    def href(self) -> str:
        """Return canonical href string for backwards compatibility."""
        return self.path.canonical


class LocalStore(Protocol):
    """Abstract protocol for server-side calendar collection and resource storage.

    Store Granularity & Architecture:
      - A single `LocalStore` instance backs a CalDAV server router (`CalDavRouter`).
      - Each collection is identified by its strongly-typed `CollectionPath` (e.g. CollectionPath('/work')).
      - Every resource is self-contained and identified by its strongly-typed `ResourcePath` (e.g. ResourcePath('/work/event1.ics')).
      - Implementations include `MemoryStore` (in-memory testing/dev) and `SQLiteStore` (persistent disk storage).
    """

    async def get_sync_token(self, collection: CollectionPath) -> str | None:
        """Retrieve the latest server-issued DAV:sync-token for a given CollectionPath.

        RFC Reference:
            - RFC 6578 Section 3: The DAV:sync-token Property.

        Args:
            collection: CollectionPath object for the calendar collection.

        Returns:
            The current sync token string, or None if the collection does not exist.
        """
        ...

    async def get_etags(self, collection: CollectionPath) -> dict[str, str]:
        """Retrieve a mapping of resource href string to etag for all items in a CollectionPath.

        RFC Reference:
            - RFC 4918 Section 14.16: DAV:getetag.

        Args:
            collection: CollectionPath object for the calendar collection.

        Returns:
            A dictionary mapping resource href string to etag string.
        """
        ...

    async def get_resource(self, path: ResourcePath) -> CalendarResource | None:
        """Retrieve a single calendar resource by its ResourcePath.

        RFC Reference:
            - RFC 4791 Section 5.2: Calendar Object Resources.

        Args:
            path: The strongly-typed ResourcePath object (e.g. ResourcePath('/work/event1.ics')).

        Returns:
            The CalendarResource object if found, or None.
        """
        ...

    async def save_resource(self, resource: CalendarResource) -> None:
        """Save or overwrite a calendar object resource in local storage.

        RFC Reference:
            - RFC 4791 Section 5.3.1: Creating Calendar Object Resources.

        Args:
            resource: The CalendarResource object to persist.
        """
        ...

    async def delete_resource(self, path: ResourcePath) -> bool:
        """Delete a calendar object resource from local storage by its ResourcePath.

        RFC Reference:
            - RFC 4918 Section 9.7: DELETE Method.

        Args:
            path: The strongly-typed ResourcePath object (e.g. ResourcePath('/work/event1.ics')).

        Returns:
            True if the resource was deleted, False if it did not exist.
        """
        ...

    async def get_resources(self, collection: CollectionPath) -> list[CalendarResource]:
        """Retrieve all calendar resources in a CollectionPath.

        Used by calendar-query REPORT (RFC 4791 §7.8) to load all resources
        for server-side filtering by component type and time range.

        Args:
            collection: CollectionPath object for the calendar collection.

        Returns:
            List of all CalendarResource objects in the collection.
        """
        ...

    async def find_resource_by_uid(
        self,
        collection: CollectionPath,
        uid: str,
        *,
        exclude_path: ResourcePath | None = None,
    ) -> ResourcePath | None:
        """Return the path of a resource in `collection` matching `uid`, if any.

        Used by CalDAV PUT/COPY/MOVE (RFC 4791 §5.3.2.1) for O(1)/O(log N)
        CALDAV:no-uid-conflict checks without loading full ICS payloads.
        """
        ...

    async def collection_exists(self, collection: CollectionPath) -> bool:
        """Check whether a CollectionPath exists in the store.

        Used by MKCOL (RFC 4918 §9.3) and MKCALENDAR (RFC 4791 §5.3.1) to prevent
        duplicate creation, and by REPORT handlers to validate the target collection.

        Args:
            collection: CollectionPath object for the collection.

        Returns:
            True if the collection exists, False otherwise.
        """
        ...

    async def get_collection_kind(
        self, collection: CollectionPath
    ) -> CollectionKind | None:
        """Return the stored CollectionKind for `collection`, or None if absent."""
        ...

    async def create_collection(
        self,
        collection: CollectionPath,
        *,
        kind: CollectionKind = CollectionKind.CALENDAR,
    ) -> None:
        """Create a new empty collection of the specified `kind`.

        Defaults to `CollectionKind.CALENDAR` for MKCALENDAR (RFC 4791 §5.3.1).
        MKCOL (RFC 4918 §9.3) passes `CollectionKind.COLLECTION` for an ordinary
        WebDAV collection without CALDAV:calendar resourcetype.

        Args:
            collection: CollectionPath object for the new collection.
            kind: Whether to create a calendar or ordinary WebDAV collection.
        """
        ...

    async def list_collections(self) -> list[CollectionPath]:
        """List all calendar collections in the store ordered by canonical path.

        Returns:
            List of CollectionPath objects currently stored.
        """
        ...

    async def delete_collection(self, collection: CollectionPath) -> bool:
        """Delete a collection and all of its resources, tombstones, properties, and ACLs.

        RFC Reference:
            - RFC 4918 Section 9.6.1: DELETE for Collections.

        Args:
            collection: CollectionPath object for the calendar collection to remove.

        Returns:
            True if the collection existed and was deleted, False if it did not exist.

        Raises:
            ValueError: If `collection` targets the root path `'/'`.
        """
        ...

    async def get_changes_since(
        self,
        collection: CollectionPath,
        sync_token: str | None = None,
        limit: int | None = None,
    ) -> SyncChanges:
        """Retrieve modified and deleted resources in a CollectionPath since a sync token.

        RFC Reference:
            - RFC 6578 Section 3.2: sync-collection Report.

        Args:
            collection: CollectionPath object for the calendar collection.
            sync_token: The previous sync token, or None/empty for initial sync.
            limit: Optional maximum number of results to return.

        Returns:
            SyncChanges containing changed resources, deleted hrefs, and the updated sync token.
        """
        ...

    async def copy_resource(
        self,
        source: ResourcePath,
        destination: ResourcePath,
        overwrite: bool = True,
    ) -> bool:
        """Copy a calendar resource from source to destination path.

        RFC Reference:
            - RFC 4918 Section 9.8: COPY Method.

        Args:
            source: ResourcePath of the resource to copy.
            destination: ResourcePath of the target location.
            overwrite: If True, overwrite existing destination resource.

        Returns:
            True if an existing destination resource was overwritten, False if created new.
        """
        ...

    async def move_resource(
        self,
        source: ResourcePath,
        destination: ResourcePath,
        overwrite: bool = True,
    ) -> bool:
        """Move a calendar resource from source to destination path.

        RFC Reference:
            - RFC 4918 Section 9.9: MOVE Method.

        Args:
            source: ResourcePath of the resource to move.
            destination: ResourcePath of the target location.
            overwrite: If True, overwrite existing destination resource.

        Returns:
            True if an existing destination resource was overwritten, False if created new.
        """
        ...

    async def copy_collection(
        self,
        source: CollectionPath,
        destination: CollectionPath,
        *,
        depth: str = "infinity",
        overwrite: bool = True,
    ) -> bool:
        """Copy a top-level collection (and members when `depth == 'infinity'`).

        Copies collection kind and dead properties while assigning fresh default ACLs
        and never duplicating locks (RFC 4918 §9.8.3, §7.6; RFC 3744 §7.4).

        Returns:
            True if an existing destination collection was overwritten, False if created new.
        """
        ...

    async def move_collection(
        self,
        source: CollectionPath,
        destination: CollectionPath,
        *,
        overwrite: bool = True,
    ) -> bool:
        """Move or rename a top-level collection and all of its members.

        Transfers dead properties and ACLs, never moves locks, and replaces any
        existing destination collection when `overwrite` is True (RFC 4918 §9.9.2,
        §9.9.3, §7.6; RFC 3744 §7.3).

        Returns:
            True if an existing destination collection was overwritten, False if created new.
        """
        ...

    async def get_properties(
        self, path: CollectionPath | ResourcePath
    ) -> dict[PropertyTag, str]:
        """Retrieve custom dead properties for a collection or resource path.

        RFC Reference:
            - RFC 4918 Section 9.2: PROPPATCH Method.

        Args:
            path: Target CollectionPath or ResourcePath.

        Returns:
            Mapping of PropertyTag to string property value.
        """
        ...

    async def set_properties(
        self,
        path: CollectionPath | ResourcePath,
        set_props: dict[PropertyTag, str],
        remove_props: list[PropertyTag] | None = None,
    ) -> None:
        """Set or remove custom dead properties on a collection or resource path.

        RFC Reference:
            - RFC 4918 Section 9.2: PROPPATCH Method.

        Args:
            path: Target CollectionPath or ResourcePath.
            set_props: Mapping of PropertyTag to new string property value.
            remove_props: Optional list of PropertyTag items to delete.
        """
        ...

    async def get_acl(self, path: CollectionPath | ResourcePath | str) -> str | None:
        """Retrieve serialized ACL JSON for `path`, or None if using the default ACL (RFC 3744 §8.1)."""
        ...

    async def set_acl(
        self, path: CollectionPath | ResourcePath | str, acl_json: str
    ) -> None:
        """Persist serialized ACL JSON for `path` (RFC 3744 §8.1)."""
        ...

    def transaction(self, *, write: bool = False) -> AbstractAsyncContextManager[None]:
        """Run one or more store operations inside an atomic transaction."""
        ...

    async def create_lock(self, lock: NewLock) -> LockRecord:
        """Persist a new lock after expiring stale rows and checking scope conflicts.

        Raises:
            LockConflictError: If an existing active lock conflicts with `lock`.
        """
        ...

    async def get_lock(self, token: str) -> LockRecord | None:
        """Return the active (unexpired) lock matching `token`, or None."""
        ...

    async def get_locks_in_scope(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return all active direct and ancestor Depth:infinity locks covering `path`."""
        ...

    async def get_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return all active locks rooted at or strictly beneath `path`."""
        ...

    async def refresh_lock(
        self,
        token: str,
        target: CollectionPath | ResourcePath | str,
        timeout_seconds: int | None,
    ) -> LockRecord | None:
        """Restart the timeout for `token` if active and covering `target`, else return None.

        Passing `timeout_seconds=None` preserves the lock's existing timeout duration.
        """
        ...

    async def delete_lock(
        self, token: str, target: CollectionPath | ResourcePath | str
    ) -> bool:
        """Delete `token` if active and covering `target`, returning True if removed."""
        ...

    async def close(self) -> None:
        """Close underlying storage resources."""
        ...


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
class SyncChanges:
    """Represents a delta synchronization result for a collection (RFC 6578).

    Attributes:
        sync_token: The new sync token representing this sync state.
        changed: List of new or modified CalendarResource items.
        deleted_hrefs: List of resource href strings deleted since the previous token.
        has_more: Whether there are additional pages of changes available (for pagination limits).
    """

    sync_token: str
    changed: list[CalendarResource]
    deleted_hrefs: list[str]
    has_more: bool = False
