"""High-level Local-First Synchronization Engine for CalDAV collections.

`CalDavSyncManager` serves as the primary high-level bridge between a remote CalDAV
server collection and a local sync cache (`SyncCache`).

Why Local-First Sync?
  CalDAV servers in the wild vary widely in their compliance with WebDAV specs,
  particularly around complex server-side date queries and recurrence expansion.
  `CalDavSyncManager` solves this by downloading and maintaining an exact local cache
  of raw `.ics` calendar resources. All timeline calculations, date filtering, and
  `RRULE`/`EXDATE` expansions are performed locally in-memory using the `ical` engine.

Dual-Path Synchronization Strategy:
  - **RFC 6578 WebDAV Sync**: Uses `<sync-collection>` REPORT with a stored token.
    This fetches incremental changes (additions, modifications, deletions) in a single
    efficient HTTP request.
  - **ETag Diff Fallback**: Automatically used when connecting to servers that
    do not support RFC 6578 (e.g. Radicale, Apple iCloud). Queries metadata via `PROPFIND`
    Depth 1, diffs remote `{href: etag}` against local storage, and batch-fetches changed
    items using `<calendar-multiget>`. Exactly 2 HTTP requests regardless of calendar size.

Example:
    ```python
    from icaldav.client.auth import BasicAuth
    from icaldav.client.client import CalDavClient
    from icaldav.client.sync import CalDavSyncManager
    from icaldav.store.cache import MemorySyncCache

    store = MemorySyncCache()
    async with CalDavClient(auth=BasicAuth("user", "secret")) as client:
        sync_mgr = CalDavSyncManager(
            client, "https://caldav.example.com/calendars/user/work/", store
        )
        result = await sync_mgr.sync()
        calendar = await sync_mgr.get_calendar()
        for event in calendar.events:
            print(event.summary, event.start)
    ```


RFC References:
    - RFC 6578: WebDAV Collection Synchronization (sync-collection REPORT).
    - RFC 4791 Section 7.9: calendar-multiget REPORT.
    - RFC 4918 Section 9.1: PROPFIND Method (Depth 1 ETag query).
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum

import aiohttp
from ical.calendar import Calendar
from ical.calendar_stream import CalendarStream
from ical.exceptions import CalendarError

from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import (
    CalDavAuthError,
    CalDavError,
    CalDavPreconditionError,
    CalDavResponseTooLargeError,
)
from icaldav.engine.models import ReportResource
from icaldav.store.cache import SyncCache
from icaldav.store.types import CalendarResource
from icaldav.webdav.store.types import CollectionPath, ResourcePath
from icaldav.webdav.xml.error import DAV_VALID_SYNC_TOKEN
from icaldav.xml.propfind import PropfindItem
from icaldav.xml.report import SyncCollectionPage

_LOGGER = logging.getLogger(__name__)
_SYNC_FALLBACK_STATUSES = frozenset({400, 404, 405, 409, 412, 501})


class SyncPath(Enum):
    """Synchronization execution path used by CalDavSyncManager."""

    RFC_6578 = "rfc_6578"
    """WebDAV Collection Synchronization (RFC 6578 sync-collection REPORT)."""

    ETAG_DIFF = "etag_diff"
    """ETag diff fallback (PROPFIND Depth 1 + calendar-multiget REPORT)."""


@dataclass(frozen=True)
class SyncResult:
    """Summary metrics of a completed calendar synchronization run.

    Attributes:
        path_used: The synchronization path executed (RFC_6578 or ETAG_DIFF).
        added: Count of new resources saved to SyncCache.
        updated: Count of modified resources updated in SyncCache.
        deleted: Count of removed resources deleted from SyncCache.
        unmodified: Count of unchanged resources skipped during sync.
        sync_token: The active DAV:sync-token stored after sync completion, or None if unavailable.
    """

    path_used: SyncPath
    added: int
    updated: int
    deleted: int
    unmodified: int
    sync_token: str | None


def _partition_sync_items(
    results: Sequence[ReportResource],
    local_etags_norm: dict[str, str],
) -> tuple[list[ReportResource], list[str]]:
    """Split sync-collection items into inline payloads and raw hrefs needing multiget."""
    # Deduplicate across 507-paginated responses (last entry wins for a canonical href).
    latest = {item.normalized_href: item for item in results}
    inline_items: list[ReportResource] = []
    hrefs_to_fetch: list[str] = []

    for norm_href, item in latest.items():
        if item.ics_data:
            inline_items.append(item)
        elif local_etags_norm.get(norm_href) != item.normalized_etag:
            # Preserve the server's raw href (e.g. percent-encoding) for calendar-multiget.
            hrefs_to_fetch.append(item.href)

    return inline_items, hrefs_to_fetch


def _diff_propfind_items(
    items: Sequence[PropfindItem],
    local_etags_norm: dict[str, str],
) -> tuple[list[str], list[ResourcePath], int]:
    """Diff PROPFIND Depth 1 items against cached canonical ETags."""
    remote_etags = {
        item.normalized_href: (item.href, item.normalized_etag)
        for item in items
        if not item.is_collection and item.normalized_etag is not None
    }
    to_fetch: list[str] = []
    unmodified = 0

    for norm_href, (raw_href, r_etag) in remote_etags.items():
        if local_etags_norm.get(norm_href) != r_etag:
            to_fetch.append(raw_href)
        else:
            unmodified += 1

    to_delete = [
        ResourcePath(path=norm_key)
        for norm_key in local_etags_norm
        if norm_key not in remote_etags
    ]
    return to_fetch, to_delete, unmodified


class CalDavSyncManager:
    """High-level Local-First Synchronization Engine for CalDAV collections.

    Connects network transport (CalDavClient) to a local sync cache (SyncCache) and
    local calendar parsing (ical).
    """

    def __init__(
        self,
        client: CalDavClient,
        collection_url: str,
        store: SyncCache,
    ) -> None:
        """Initialize sync manager.

        Args:
            client: Active CalDavClient instance bound to the user's authenticated session.
            collection_url: Target remote calendar collection URL (or relative path when using a base_url session).
            store: Client SyncCache instance (MemorySyncCache or SQLiteSyncCache).
        """
        self.client = client
        self.collection_url = collection_url
        self.store = store
        self.collection_path = CollectionPath.parse(collection_url)

    async def sync(self, force_full_sync: bool = False) -> SyncResult:
        """Synchronize the local collection store with the remote CalDAV collection.

        Attempts RFC 6578 sync-collection first if supported and not forced.
        Falls back to ETag diffing via PROPFIND Depth 1 + calendar-multiget
        if RFC 6578 fails or is forced.

        Args:
            force_full_sync: If True, ignores stored sync token and forces ETag diffing.

        Returns:
            SyncResult dataclass detailing changes applied to SyncCache.
        """
        if not force_full_sync:
            stored_token = (
                await self.store.get_sync_token(self.collection_path) or ""
            ).strip()
            fetched = await self._fetch_sync_collection(stored_token)
            if fetched is not None:
                effective_token, page = fetched
                return await self._apply_sync_collection(effective_token, page)

        return await self._sync_via_etag_diff()

    async def _clear_sync_token_best_effort(self) -> None:
        """Clear any stored sync token after a failed write without masking the error."""
        try:
            await self.store.set_sync_token(self.collection_path, None)
        except Exception:
            _LOGGER.debug(
                "Failed to clear sync token for %s after sync error",
                self.collection_path,
                exc_info=True,
            )

    async def _load_local_etags(self) -> dict[str, str]:
        """Load cached ETags keyed by canonical resource path."""
        local_etags = await self.store.get_etags(self.collection_path)
        return {ResourcePath.parse(k).canonical: v for k, v in local_etags.items()}

    async def _save_resources(
        self,
        items_to_save: Sequence[ReportResource],
        local_etags_norm: dict[str, str],
    ) -> tuple[int, int, int]:
        """Persist resources to the sync cache, clearing any stored token on write failure."""
        added = 0
        updated = 0
        unchanged = 0
        try:
            # TODO: Support batch store operations (save_resources / delete_resources) in SyncCache
            for item in items_to_save:
                resource = CalendarResource(
                    path=item.resource_path,
                    etag=item.normalized_etag,
                    ics_data=item.ics_data or "",
                    uid=item.extracted_uid,
                )
                norm_href = item.normalized_href
                if norm_href not in local_etags_norm:
                    added += 1
                elif local_etags_norm[norm_href] != item.normalized_etag:
                    updated += 1
                else:
                    unchanged += 1
                await self.store.save_resource(resource)
        except BaseException:
            await self._clear_sync_token_best_effort()
            raise
        return added, updated, unchanged

    async def _fetch_and_save_resources(
        self,
        hrefs_to_fetch: list[str],
        local_etags_norm: dict[str, str],
        inline_items: Sequence[ReportResource],
    ) -> tuple[int, int, int]:
        """Batch-fetch missing payloads via calendar-multiget and save them with inline items."""
        items_to_save = list(inline_items)
        # Fetch before entering write error handling so pre-write failures keep the stored token.
        if hrefs_to_fetch:
            fetched = await self.client.calendar_multiget(
                self.collection_url, hrefs=hrefs_to_fetch
            )
            items_to_save.extend(item for item in fetched if item.ics_data)
        if not items_to_save:
            return 0, 0, 0
        return await self._save_resources(items_to_save, local_etags_norm)

    async def _delete_resources(self, paths: Sequence[ResourcePath]) -> int:
        """Delete removed resources from the sync cache, clearing any stored token on failure."""
        deleted = 0
        try:
            for path_to_del in paths:
                if await self.store.delete_resource(path_to_del):
                    deleted += 1
        except BaseException:
            await self._clear_sync_token_best_effort()
            raise
        return deleted

    async def _try_sync_collection(
        self, sync_token: str
    ) -> tuple[SyncCollectionPage | None, CalDavPreconditionError | None]:
        """Attempt one sync-collection call, returning `(page, precondition_err)` or `(None, None)` on fallback."""
        try:
            page = await self.client.sync_collection(
                self.collection_url, sync_token=sync_token, auto_paginate=True
            )
        except (CalDavAuthError, CalDavResponseTooLargeError):
            raise
        except CalDavPreconditionError as err:
            _LOGGER.debug(
                "RFC 6578 sync-collection precondition failed (%s)",
                err,
            )
            return None, err
        except CalDavError as err:
            _LOGGER.debug(
                "RFC 6578 sync-collection failed or unsupported (%s); falling back to ETag diff",
                err,
            )
            return None, None
        except aiohttp.ClientResponseError as err:
            if err.status not in _SYNC_FALLBACK_STATUSES:
                raise
            _LOGGER.debug(
                "RFC 6578 sync-collection returned HTTP %s; falling back to ETag diff",
                err.status,
            )
            return None, None
        return page, None

    async def _fetch_sync_collection(
        self, stored_token: str
    ) -> tuple[str, SyncCollectionPage] | None:
        """Fetch sync-collection changes, retrying with empty token on DAV:valid-sync-token."""
        page, err = await self._try_sync_collection(stored_token)
        if page is not None:
            return stored_token, page
        if stored_token and err is not None and DAV_VALID_SYNC_TOKEN in err.conditions:
            # RFC 6578 §3.1/§3.2: clear invalidated token and retry full sync with empty token.
            await self.store.set_sync_token(self.collection_path, None)
            retry_page, _ = await self._try_sync_collection("")
            if retry_page is not None:
                return "", retry_page
        return None

    async def _apply_sync_collection(
        self, stored_token: str, page: SyncCollectionPage
    ) -> SyncResult:
        """Apply a fetched RFC 6578 sync-collection page to the local sync cache."""
        local_etags_norm = await self._load_local_etags()
        inline_items, hrefs_to_fetch = _partition_sync_items(
            page.resources, local_etags_norm
        )
        # Parse and scope deletion paths before cache writes so invalid/foreign hrefs cannot mutate storage.
        to_delete = [
            path
            for href in page.deleted_hrefs
            if (path := ResourcePath.parse(href)).collection_path
            == self.collection_path
        ]
        if not stored_token:
            # Per RFC 6578 §3.4, an empty-token sync omits tombstones; prune stale
            # cached entries absent from the returned full listing.
            remote_paths = {item.normalized_href for item in page.resources}
            seen_deletes = {path.canonical for path in to_delete}
            to_delete.extend(
                ResourcePath(path=norm_key)
                for norm_key in local_etags_norm
                if norm_key not in remote_paths and norm_key not in seen_deletes
            )
        added, updated, _ = await self._fetch_and_save_resources(
            hrefs_to_fetch, local_etags_norm, inline_items
        )
        deleted = await self._delete_resources(to_delete)

        unmodified = max(0, len(local_etags_norm) - updated - deleted)
        new_token = (page.sync_token or "").strip() or None
        await self.store.set_sync_token(self.collection_path, new_token)

        return SyncResult(
            path_used=SyncPath.RFC_6578,
            added=added,
            updated=updated,
            deleted=deleted,
            unmodified=unmodified,
            sync_token=new_token,
        )

    async def _sync_via_etag_diff(self) -> SyncResult:
        """Execute full sync via PROPFIND Depth 1 ETag diffing + calendar-multiget fallback."""
        items = await self.client.propfind(
            self.collection_url, depth=1, props=["getetag", "resourcetype"]
        )
        local_etags_norm = await self._load_local_etags()
        to_fetch, to_delete, unmodified = _diff_propfind_items(items, local_etags_norm)
        added, updated, unchanged = await self._fetch_and_save_resources(
            to_fetch, local_etags_norm, ()
        )
        deleted = await self._delete_resources(to_delete)

        # Clear any prior token so ETag diffing never leaves a stale token behind.
        await self.store.set_sync_token(self.collection_path, None)

        return SyncResult(
            path_used=SyncPath.ETAG_DIFF,
            added=added,
            updated=updated,
            deleted=deleted,
            unmodified=unmodified + unchanged,
            sync_token=None,
        )

    async def get_calendar(self) -> Calendar:
        """Parse and aggregate all stored resources into a unified ical.calendar.Calendar.

        Returns:
            An ical.calendar.Calendar containing all parsed events, tasks, and journals.
        """
        merged_cal = Calendar()
        resources = await self.store.get_resources(self.collection_path)
        for res in resources:
            if not res.ics_data:
                continue
            try:
                stream = CalendarStream.from_ics(res.ics_data)
                for parsed_cal in stream.calendars:
                    for event in parsed_cal.events:
                        merged_cal.events.append(event)
                    for todo in parsed_cal.todos:
                        merged_cal.todos.append(todo)
                    for journal in parsed_cal.journal:
                        merged_cal.journal.append(journal)
            except (CalendarError, ValueError):
                _LOGGER.warning(
                    "Failed to parse resource %s into Calendar",
                    res.href,
                )

        return merged_cal
