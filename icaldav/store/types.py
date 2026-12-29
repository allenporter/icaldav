"""Storage interfaces and data structures for icaldav.

RFC References:
  - RFC 4918 Section 14.16: DAV:getetag definition.
  - RFC 6578 Section 3: DAV:sync-token definitions.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from icaldav.protocol import DEFAULT_CALENDAR_CONTENT_TYPE
from icaldav.webdav.store.principals import WebDavPrincipal, WebDavPrincipalStore
from icaldav.webdav.store.protocols import (
    AclStore,
    CollectionCopyMoveStore,
    LockStore,
    PropertyStore,
    ResourceCopyMoveStore,
    TransactionalStore,
)
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    ResourceMeta,
    ResourcePath,
)


@dataclass(frozen=True)
class PrincipalInfo(WebDavPrincipal):
    """CalDAV principal metadata extending `WebDavPrincipal` with `calendar_home_path`."""

    calendar_home_path: str = "/"
    """Base collection URL path where this user's calendar collections reside (RFC 4791 §6.2.1)."""


class PrincipalStore(WebDavPrincipalStore, TransactionalStore, Protocol):
    """CalDAV principal directory protocol extending `WebDavPrincipalStore`."""

    async def get_principal(self, user_id: str) -> PrincipalInfo:
        """Resolve PrincipalInfo for a given user_id."""
        ...

    async def search_principals(self, match_str: str) -> list[PrincipalInfo]:
        """Search registered principals matching substring in user_id or email."""
        ...

    async def get_principal_by_path(self, principal_path: str) -> PrincipalInfo | None:
        """Look up a registered principal by its canonical principal_path URL."""
        ...

    async def list_principals(self) -> list[PrincipalInfo]:
        """Return all registered principals ordered by canonical principal_path."""
        ...

    async def close(self) -> None:
        """Close underlying storage resources."""
        ...


class CollectionKind(StrEnum):
    """WebDAV/CalDAV collection classification stored in CalendarStore."""

    CALENDAR = "calendar"
    COLLECTION = "collection"


@dataclass(frozen=True)
class CalDavCollectionMeta(CollectionMeta):
    """`CollectionMeta` carrying CalDAV `CollectionKind` classification."""

    kind: CollectionKind = CollectionKind.COLLECTION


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

    content_type: str = DEFAULT_CALENDAR_CONTENT_TYPE
    """HTTP Content-Type media type served on GET and DAV:getcontenttype (RFC 4918 §15.5)."""

    content_length: int | None = None
    """Store-managed UTF-8 byte length of `ics_data`, ignored on `save_resource`."""

    created_at: datetime | None = None
    """Store-managed UTC creation timestamp, preserved on overwrite and ignored on `save_resource`."""

    last_modified: datetime | None = None
    """Store-managed UTC timestamp of the last body change, ignored on `save_resource`."""

    @property
    def href(self) -> str:
        """Return canonical href string for backwards compatibility."""
        return self.path.canonical


class CalendarStore(
    ResourceCopyMoveStore,
    CollectionCopyMoveStore,
    PropertyStore,
    AclStore,
    LockStore,
    TransactionalStore,
    Protocol,
):
    """Abstract protocol for server-side calendar collection and resource storage.

    Store Granularity & Architecture:
      - A single `CalendarStore` instance backs a CalDAV server router (`CalDavRouter`).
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
        """Save or overwrite a calendar object resource in the store.

        RFC Reference:
            - RFC 4791 Section 5.3.1: Creating Calendar Object Resources.

        Args:
            resource: The CalendarResource object to persist.
        """
        ...

    async def delete_resource(self, path: ResourcePath) -> bool:
        """Delete a calendar object resource from the store by its ResourcePath.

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
        path: CollectionPath,
        *,
        kind: CollectionKind = CollectionKind.COLLECTION,
    ) -> CollectionMeta:
        """Create a new empty collection of the specified `kind`.

        Defaults to `CollectionKind.COLLECTION` to satisfy `WebDavStore.create_collection`;
        pass `kind=CollectionKind.CALENDAR` for calendar collections (RFC 4791 §5.3.1).
        """
        ...

    async def list_collections(self) -> list[CollectionPath]:
        """List all calendar collections in the store ordered by canonical path.

        Returns:
            List of CollectionPath objects currently stored.
        """
        ...

    async def delete_collection(self, path: CollectionPath) -> bool:
        """Delete a collection and all of its resources, tombstones, properties, and ACLs.

        RFC Reference:
            - RFC 4918 Section 9.6.1: DELETE for Collections.

        Args:
            path: CollectionPath object for the calendar collection to remove.

        Returns:
            True if the collection existed and was deleted, False if it did not exist.

        Raises:
            ValueError: If `path` targets the root path `'/'`.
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

    async def close(self) -> None:
        """Close underlying storage resources."""
        ...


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


__all__ = [
    "CalDavCollectionMeta",
    "CalendarResource",
    "CalendarStore",
    "CollectionKind",
    "CollectionMeta",
    "CollectionPath",
    "PrincipalInfo",
    "PrincipalStore",
    "ResourceMeta",
    "ResourcePath",
    "SyncChanges",
]
