"""Storage interfaces and data structures for icaldav.

RFC References:
  - RFC 4918 Section 14.16: DAV:getetag definition.
  - RFC 6578 Section 3: DAV:sync-token definitions.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from enum import StrEnum
from functools import cached_property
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


class PrincipalStore(Protocol):
    """Protocol for resolving PrincipalInfo metadata for authenticated users.

    Layer Separation Note:
        Authentication (verifying credentials such as passwords, HTTP Basic Auth, or OAuth tokens) is handled
        upstream by HTTP middleware or authentication handlers. The PrincipalStore layer is responsible for
        metadata lookup—resolving an authenticated `user_id` string into its corresponding PrincipalInfo.
    """

    async def get_principal(self, user_id: str | None = None) -> PrincipalInfo:
        """Resolve PrincipalInfo for a given user_id or return the default principal."""
        ...

    async def search_principals(self, match_str: str) -> list[PrincipalInfo]:
        """Search registered principals matching substring in user_id or email."""
        ...

    async def get_principal_by_path(self, principal_path: str) -> PrincipalInfo | None:
        """Look up a registered principal by its canonical principal_path URL."""
        ...

    async def close(self) -> None:
        """Close underlying storage resources."""
        ...


_URL_SPECIAL_CHARS = frozenset(":?#%\\")


def _canonicalize_path(raw: str) -> str:
    """Normalize a raw path or URL string to a canonical leading-slash path."""
    s = raw.strip()
    if not s:
        return "/"
    if (
        not any(ord(ch) < 0x20 or ch in _URL_SPECIAL_CHARS for ch in s)
        and "//" not in s
        and "/." not in s
        and not s.startswith(".")
    ):
        if not s.startswith("/"):
            s = "/" + s
        return s.rstrip("/") if s != "/" else s
    p = URL(s).path.strip()
    if not p.startswith("/"):
        p = "/" + p
    return p.rstrip("/") if p != "/" else p


class InvalidSyncTokenError(ValueError):
    """Raised when a client supplies an invalid, foreign, or unissued RFC 6578 sync token."""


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

    @cached_property
    def collection_path(self) -> CollectionPath:
        """Derive the parent CollectionPath."""
        parent_str = self.path.rsplit("/", 1)[0]
        return CollectionPath(path=parent_str or "/")

    @cached_property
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

    @property
    def href(self) -> str:
        """Return canonical href string for backwards compatibility."""
        return self.path.canonical


@dataclass(frozen=True)
class CollectionResourceMetadata:
    """Batched dead properties and ACL JSON for all live resources in a collection."""

    properties: dict[str, dict[PropertyTag, str]]
    acls: dict[str, str]


class LocalStore(Protocol):
    """Abstract protocol for local calendar resource and sync token persistence.

    Store Granularity & Architecture:
      - A single `LocalStore` instance represents the local database for an application or engine.
      - Each collection is identified by its strongly-typed `CollectionPath` (e.g. CollectionPath('/work')).
      - Every resource is self-contained and identified by its strongly-typed `ResourcePath` (e.g. ResourcePath('/work/event1.ics')).
      - Implementations include `MemoryStore` (in-memory caching/testing) and `SQLiteStore` (persistent disk storage).
    """

    async def get_sync_token(self, collection: CollectionPath) -> str | None:
        """Retrieve the latest DAV:sync-token for a given CollectionPath.

        RFC Reference:
            - RFC 6578 Section 3: The DAV:sync-token Property.

        Args:
            collection: CollectionPath object for the calendar collection.

        Returns:
            The current sync token string, or None if no token exists.
        """
        ...

    async def set_sync_token(self, collection: CollectionPath, token: str) -> None:
        """Store or update the DAV:sync-token for a given CollectionPath.

        RFC Reference:
            - RFC 6578 Section 3: The DAV:sync-token Property.

        Args:
            collection: CollectionPath object for the calendar collection.
            token: The new sync token string.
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

        Used by MKCALENDAR (RFC 4791 §5.3.1) to prevent duplicate creation,
        and by REPORT handlers to validate the target collection.

        Args:
            collection: CollectionPath object for the calendar collection.

        Returns:
            True if the collection exists, False otherwise.
        """
        ...

    async def create_collection(self, collection: CollectionPath) -> None:
        """Create a new empty calendar collection.

        Called by MKCALENDAR (RFC 4791 §5.3.1) to provision a new calendar
        collection with resource types DAV:collection and CALDAV:calendar.

        Args:
            collection: CollectionPath object for the new calendar collection.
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

    async def get_collection_properties_and_acls(
        self, collection: CollectionPath
    ) -> CollectionResourceMetadata:
        """Fetch dead properties and ACL JSON for all live resources in `collection`."""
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
    def initial(cls) -> SyncToken:
        """Return the initial sync token representing the start of history."""
        return cls(sequence=0)

    @classmethod
    def from_sequence(cls, seq: int) -> SyncToken:
        """Create a sync token from an integer sequence counter."""
        return cls(sequence=max(0, seq))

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
            return cls.initial()
        if isinstance(raw, SyncToken):
            return raw

        token_str = str(raw).strip()
        if not token_str:
            return cls.initial()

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

    @property
    def is_initial(self) -> bool:
        """Return True if this token represents an initial (empty) sync state."""
        return self.sequence == 0 and not bool(self.raw_uri)

    def next(self) -> SyncToken:
        """Generate the next sequential sync token."""
        return SyncToken(sequence=self.sequence + 1)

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


class ResourceKind(StrEnum):
    """Resource entity classification for WebDAV/CalDAV resources."""

    PRINCIPAL = "principal"
    ROOT = "root"
    CALENDAR = "calendar"
    RESOURCE = "resource"


@dataclass(frozen=True)
class ResourceTarget:
    """Domain model capturing target resource context for WebDAV property responses.

    Attributes:
        href: Canonical relative URI path string (e.g. "/", "/principals/user/", "/work/").
        kind: Explicit ResourceKind classification.
        displayname: Optional human-readable display name string.
        etag: Optional entity tag string for cache control.
        ctag: Optional collection change tag string for fast client sync diffing.
        sync_token: Optional synchronization token URI for RFC 6578 WebDAV Sync.
        principal: Optional PrincipalInfo metadata object for WebDAV autodiscovery properties.
        custom_properties: Optional mapping of custom property tags to string values.
    """

    href: str
    kind: ResourceKind
    displayname: str | None = None
    etag: str | None = None
    ctag: str | None = None
    sync_token: str | None = None
    principal: PrincipalInfo | None = None
    custom_properties: dict[PropertyTag, str] | None = None
    max_resource_size: int | None = None
    """Optional maximum calendar object resource size in octets (RFC 4791 §5.2.5)."""

    acl_json: str | None = None
    """Optional serialized per-resource ACL JSON (RFC 3744 §5.5, §8.1)."""

    owner_href: str | None = None
    """Optional canonical owner principal URL for ACL evaluation and DAV:owner (RFC 3744 §5.1)."""


@dataclass
class ReportResource:
    """A single resource entry in a REPORT 207 Multi-Status response.

    Attributes:
        href: Resource URI path.
        etag: Entity tag for version tracking.
        ics_data: Raw iCalendar content, if requested via calendar-data property.
    """

    href: str
    etag: str
    ics_data: str | None = None

    @cached_property
    def normalized_etag(self) -> str:
        """Return the entity tag stripped of surrounding quotes."""
        return self.etag.strip('"')

    @cached_property
    def resource_path(self) -> ResourcePath:
        """Return the strongly-typed ResourcePath object for this resource."""
        return ResourcePath.parse(self.href)

    @cached_property
    def normalized_href(self) -> str:
        """Return the canonical normalized URI href string for this resource."""
        return self.resource_path.canonical

    @cached_property
    def extracted_uid(self) -> str | None:
        """Extract iCalendar UID from raw ics_data using regex."""
        if not self.ics_data:
            return None
        match_obj = re.search(
            r"^UID:(.+)$", self.ics_data, re.MULTILINE | re.IGNORECASE
        )
        return match_obj.group(1).strip() if match_obj else None
