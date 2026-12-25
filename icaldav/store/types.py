"""Storage interfaces and data structures for icaldav.

RFC References:
  - RFC 4918 Section 14.16: DAV:getetag definition.
  - RFC 6578 Section 3: DAV:sync-token definitions.
"""

from __future__ import annotations

from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from icaldav.protocol import DEFAULT_CALENDAR_CONTENT_TYPE
from icaldav.store.principal_types import PrincipalInfo as PrincipalInfo
from icaldav.store.principal_types import PrincipalStore as PrincipalStore
from icaldav.webdav.store.types import (
    CollectionPath as CollectionPath,
)
from icaldav.webdav.store.types import (
    InvalidSyncTokenError as InvalidSyncTokenError,
)
from icaldav.webdav.store.types import (
    LockConflictError as LockConflictError,
)
from icaldav.webdav.store.types import (
    LockRecord as LockRecord,
)
from icaldav.webdav.store.types import (
    NewLock as NewLock,
)
from icaldav.webdav.store.types import (
    PropertyTag as PropertyTag,
)
from icaldav.webdav.store.types import (
    ResourcePath as ResourcePath,
)
from icaldav.webdav.store.types import (
    SyncLimitError as SyncLimitError,
)
from icaldav.webdav.store.types import (
    SyncToken as SyncToken,
)
from icaldav.webdav.store.types import (
    canonicalize_path as canonicalize_path,
)


class CollectionKind(StrEnum):
    """WebDAV/CalDAV collection classification stored in LocalStore."""

    CALENDAR = "calendar"
    COLLECTION = "collection"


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
        """Copy a collection (and members when `depth == 'infinity'`).

        Supports leaf collections at any depth with fresh default ACLs and no
        duplicated locks (RFC 4918 §9.8.3, §7.6; RFC 3744 §7.4).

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
        """Move or rename a leaf collection and all of its members.

        Transfers dead properties and ACLs, never moves locks, and replaces an
        existing destination when `overwrite` is True (RFC 4918 §9.9.2–§9.9.3, §7.6; RFC 3744 §7.3).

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
