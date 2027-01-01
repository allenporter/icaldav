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
    from icaldav.webdav.client.auth import BasicAuth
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
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum

import aiohttp
from ical.calendar import Calendar
from ical.calendar_stream import CalendarStream
from ical.exceptions import CalendarError
from ical.parse_context import CompatOptions, with_compat_options

from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import (
    CalDavAuthError,
    CalDavError,
    CalDavPreconditionError,
    CalDavRedirectError,
    CalDavResponseTooLargeError,
)
from icaldav.engine.models import ReportResource
from icaldav.store.cache import SyncCache, bind_sync_cache_origin
from icaldav.store.types import CalendarResource
from icaldav.webdav.protocol import DavProp
from icaldav.webdav.store.types import CollectionPath, ResourcePath, normalize_path
from icaldav.webdav.xml.error import DAV_SUPPORTED_REPORT, DAV_VALID_SYNC_TOKEN
from icaldav.xml.propfind import PropfindItem
from icaldav.xml.report import SyncCollectionPage

_LOGGER = logging.getLogger(__name__)
_SYNC_FALLBACK_STATUSES = frozenset({400, 404, 405, 409, 412, 501})
_SYNC_PRECONDITION_TAGS = frozenset({DAV_VALID_SYNC_TOKEN, DAV_SUPPORTED_REPORT})
# Keep lenient stream defaults; explicitly enable missing/duplicate/empty
# VTIMEZONE/TZID (matching ical defaults) and missing DISPLAY alarm DESCRIPTION.
_SYNC_COMPAT_OPTIONS = CompatOptions(
    allow_missing_vtimezone=True,
    allow_missing_alarm_description=True,
)


class SyncPath(StrEnum):
    """Synchronization execution path used by CalDavSyncManager."""

    RFC_6578 = "rfc_6578"
    """WebDAV Collection Synchronization (RFC 6578 sync-collection REPORT)."""

    ETAG_DIFF = "etag_diff"
    """ETag diff fallback (PROPFIND Depth 1 + calendar-multiget REPORT)."""


@dataclass(frozen=True)
class SyncItemError:
    """Structured error recorded when a remote resource fails parsing during sync.

    Attributes:
        href: Canonical resource path of the failing item.
        etag: Normalized entity tag of the failing resource version.
        reason: Human-readable parse or validation failure message.
    """

    href: str
    etag: str
    reason: str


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
        errors: Per-item parse or validation failures isolated during this sync run.
    """

    path_used: SyncPath
    added: int
    updated: int
    deleted: int
    unmodified: int
    sync_token: str | None
    errors: tuple[SyncItemError, ...] = ()


@dataclass
class _SaveOutcome:
    """Counts and per-item outcomes from validating and saving a sync batch."""

    added: int = 0
    updated: int = 0
    unchanged: int = 0
    errors: list[SyncItemError] = field(default_factory=list)
    saved_hrefs: set[str] = field(default_factory=set)
    failed_etags: dict[str, str] = field(default_factory=dict)


def _parse_calendar_stream(ics_data: str) -> CalendarStream:
    """Parse raw iCalendar text and require at least one VCALENDAR component."""
    with with_compat_options(_SYNC_COMPAT_OPTIONS):
        stream = CalendarStream.from_ics(ics_data)
    if not stream.calendars:
        raise ValueError("Payload contains no VCALENDAR component")
    return stream


def _validate_sync_items(
    items: Sequence[ReportResource],
    collection_path: CollectionPath,
) -> tuple[list[tuple[str, CalendarResource]], _SaveOutcome]:
    """Parse deduplicated, collection-scoped candidate resources, isolating malformed payloads."""
    latest = {item.normalized_href: item for item in items}
    valid_items: list[tuple[str, CalendarResource]] = []
    outcome = _SaveOutcome()

    for norm_href, item in latest.items():
        if item.resource_path.collection_path != collection_path:
            _LOGGER.warning(
                "Skipping out-of-collection sync resource %s (expected %s)",
                norm_href,
                collection_path.canonical,
            )
            continue
        etag = item.normalized_etag
        ics_data = item.ics_data or ""
        try:
            _parse_calendar_stream(ics_data)
        except (CalendarError, ValueError) as err:
            reason = str(err)
            _LOGGER.warning(
                "Skipping malformed calendar resource %s (etag=%s): %s",
                norm_href,
                etag,
                reason,
            )
            outcome.errors.append(
                SyncItemError(href=norm_href, etag=etag, reason=reason)
            )
            if etag:
                outcome.failed_etags[norm_href] = etag
            continue
        valid_items.append(
            (
                norm_href,
                CalendarResource(
                    path=item.resource_path,
                    etag=etag,
                    ics_data=ics_data,
                    uid=item.extracted_uid,
                ),
            )
        )

    return valid_items, outcome


def _partition_sync_items(
    results: Sequence[ReportResource],
    local_etags_norm: dict[str, str],
    failed_etags: Mapping[str, str],
    collection_path: CollectionPath,
) -> tuple[list[ReportResource], list[str], set[str]]:
    """Split collection-scoped sync-collection items into inline payloads, raw hrefs to fetch, and reverted failed hrefs."""
    # Deduplicate across 507-paginated responses (last entry wins for a canonical href).
    latest = {
        item.normalized_href: item
        for item in results
        if item.resource_path.collection_path == collection_path
    }
    inline_items: list[ReportResource] = []
    hrefs_to_fetch: list[str] = []
    cleared_failed: set[str] = set()

    for norm_href, item in latest.items():
        etag = item.normalized_etag
        if norm_href in failed_etags and local_etags_norm.get(norm_href) == etag:
            # Remote reverted to the already-cached valid version.
            cleared_failed.add(norm_href)
            continue
        if etag and failed_etags.get(norm_href) == etag:
            continue
        if item.ics_data is not None:
            inline_items.append(item)
        elif local_etags_norm.get(norm_href) != etag:
            # Preserve the server's raw href (e.g. percent-encoding) for calendar-multiget.
            hrefs_to_fetch.append(item.href)

    return inline_items, hrefs_to_fetch, cleared_failed


def _diff_propfind_items(
    items: Sequence[PropfindItem],
    local_etags_norm: dict[str, str],
    failed_etags: Mapping[str, str],
    collection_path: CollectionPath,
) -> tuple[list[str], list[ResourcePath], int, set[str]]:
    """Diff collection-scoped PROPFIND Depth 1 items against cached and previously failed canonical ETags."""
    remote_etags = {
        item.normalized_href: (item.href, item.normalized_etag)
        for item in items
        if not item.is_collection
        and item.normalized_etag is not None
        and ResourcePath.parse(item.href).collection_path == collection_path
    }
    to_fetch: list[str] = []
    unmodified = 0
    cleared_failed = set(failed_etags.keys() - remote_etags.keys())

    for norm_href, (raw_href, r_etag) in remote_etags.items():
        if local_etags_norm.get(norm_href) == r_etag:
            unmodified += 1
            cleared_failed.add(norm_href)
        elif r_etag and failed_etags.get(norm_href) == r_etag:
            unmodified += int(norm_href in local_etags_norm)
        else:
            to_fetch.append(raw_href)

    to_delete = [
        ResourcePath(path=norm_key)
        for norm_key in local_etags_norm.keys() - remote_etags.keys()
    ]
    return to_fetch, to_delete, unmodified, cleared_failed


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
        resolved_url = (
            client.webdav.resolve_url(collection_url)
            if isinstance(client, CalDavClient)
            else collection_url
        )
        bind_sync_cache_origin(store, resolved_url)
        # In-memory map of canonical href -> ETag for malformed resources skipped during sync.
        # Avoids re-fetching unchanged broken items on ETag diff / empty-token resyncs.
        self._failed_etags: dict[str, str] = {}

    async def sync(self, force_full_sync: bool = False) -> SyncResult:
        """Synchronize the local collection store with the remote CalDAV collection.

        Attempts RFC 6578 sync-collection first if supported and not forced.
        Falls back to ETag diffing via PROPFIND Depth 1 + calendar-multiget
        if RFC 6578 fails or is forced.

        Malformed or non-VCALENDAR payloads are isolated and reported on
        `SyncResult.errors` without aborting valid items or blocking RFC 6578
        sync-token advancement. Failed items with non-empty ETags are tracked in
        memory on this manager instance so unchanged broken resources are skipped
        until their remote ETag changes, reverts, or is deleted (re-evaluated on
        a new manager instance / process restart).

        Args:
            force_full_sync: If True, ignores stored sync token and forces ETag diffing.

        Returns:
            SyncResult dataclass detailing changes applied to SyncCache and per-item errors.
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
        return {normalize_path(k): v for k, v in local_etags.items()}

    def _update_failed_etags(
        self,
        cleared_hrefs: set[str],
        outcome: _SaveOutcome,
    ) -> None:
        """Apply tracked ETag failure updates after cache writes succeed."""
        for href in cleared_hrefs | outcome.saved_hrefs:
            self._failed_etags.pop(href, None)
        self._failed_etags.update(outcome.failed_etags)

    async def _fetch_resources(
        self,
        hrefs_to_fetch: list[str],
        inline_items: Sequence[ReportResource],
    ) -> list[ReportResource]:
        """Batch-fetch missing payloads via calendar-multiget before opening a cache write transaction."""
        items_to_save = list(inline_items)
        if hrefs_to_fetch:
            fetched = await self.client.calendar_multiget(
                self.collection_url, hrefs=hrefs_to_fetch
            )
            items_to_save.extend(item for item in fetched if item.ics_data is not None)
        return items_to_save

    async def _commit_sync_changes(
        self,
        items_to_save: Sequence[ReportResource],
        to_delete: Sequence[ResourcePath],
        local_etags_norm: dict[str, str],
        new_token: str | None,
    ) -> tuple[_SaveOutcome, int]:
        """Validate and persist all sync cache updates and token in a single write transaction."""
        valid_items, outcome = _validate_sync_items(items_to_save, self.collection_path)
        # Keep existing cached valid copies counted as unmodified when an update fails validation.
        outcome.unchanged += sum(
            1 for err in outcome.errors if err.href in local_etags_norm
        )
        deleted = 0
        try:
            async with self.store.transaction(write=True):
                for norm_href, resource in valid_items:
                    if norm_href not in local_etags_norm:
                        outcome.added += 1
                    elif local_etags_norm[norm_href] != resource.etag:
                        outcome.updated += 1
                    else:
                        outcome.unchanged += 1
                    await self.store.save_resource(resource)
                    outcome.saved_hrefs.add(norm_href)
                for path_to_del in to_delete:
                    if await self.store.delete_resource(path_to_del):
                        deleted += 1
                await self.store.set_sync_token(self.collection_path, new_token)
        except BaseException:
            await self._clear_sync_token_best_effort()
            raise
        return outcome, deleted

    async def _try_sync_collection(
        self, sync_token: str
    ) -> tuple[SyncCollectionPage | None, CalDavPreconditionError | None]:
        """Attempt one sync-collection call, returning `(page, precondition_err)` or `(None, None)` on fallback."""
        try:
            page = await self.client.sync_collection(
                self.collection_url, sync_token=sync_token, auto_paginate=True
            )
        except (CalDavAuthError, CalDavRedirectError, CalDavResponseTooLargeError):
            raise
        except CalDavPreconditionError as err:
            if err.status == 412 and not err.conditions:
                _LOGGER.debug(
                    "RFC 6578 sync-collection returned bare HTTP 412; falling back to ETag diff (%s)",
                    err,
                )
                return None, None
            if not any(tag in _SYNC_PRECONDITION_TAGS for tag in err.conditions):
                raise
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
        inline_items, hrefs_to_fetch, cleared_failed = _partition_sync_items(
            page.resources, local_etags_norm, self._failed_etags, self.collection_path
        )
        # Parse and scope deletion paths before cache writes so invalid/foreign hrefs cannot mutate storage.
        to_delete = [
            path
            for href in page.deleted_hrefs
            if (path := ResourcePath.parse(href)).collection_path
            == self.collection_path
        ]
        cleared_failed.update(path.canonical for path in to_delete)
        if not stored_token:
            # Per RFC 6578 §3.4, an empty-token sync omits tombstones; prune stale
            # cached entries absent from the returned full listing.
            remote_paths = {
                item.normalized_href
                for item in page.resources
                if item.resource_path.collection_path == self.collection_path
            }
            seen_deletes = {path.canonical for path in to_delete}
            to_delete.extend(
                ResourcePath(path=norm_key)
                for norm_key in local_etags_norm
                if norm_key not in remote_paths and norm_key not in seen_deletes
            )
            cleared_failed.update(self._failed_etags.keys() - remote_paths)
        items_to_save = await self._fetch_resources(hrefs_to_fetch, inline_items)
        new_token = (page.sync_token or "").strip() or None
        outcome, deleted = await self._commit_sync_changes(
            items_to_save, to_delete, local_etags_norm, new_token
        )

        unmodified = max(0, len(local_etags_norm) - outcome.updated - deleted)
        self._update_failed_etags(cleared_failed, outcome)

        return SyncResult(
            path_used=SyncPath.RFC_6578,
            added=outcome.added,
            updated=outcome.updated,
            deleted=deleted,
            unmodified=unmodified,
            sync_token=new_token,
            errors=tuple(outcome.errors),
        )

    async def _sync_via_etag_diff(self) -> SyncResult:
        """Execute full sync via PROPFIND Depth 1 ETag diffing + calendar-multiget fallback."""
        items = await self.client.propfind(
            self.collection_url,
            depth=1,
            props=[DavProp.GETETAG, DavProp.RESOURCETYPE],
        )
        local_etags_norm = await self._load_local_etags()
        to_fetch, to_delete, unmodified, cleared_failed = _diff_propfind_items(
            items, local_etags_norm, self._failed_etags, self.collection_path
        )
        items_to_save = await self._fetch_resources(to_fetch, ())
        # Clear any prior token so ETag diffing never leaves a stale token behind.
        outcome, deleted = await self._commit_sync_changes(
            items_to_save, to_delete, local_etags_norm, None
        )
        self._update_failed_etags(cleared_failed, outcome)

        return SyncResult(
            path_used=SyncPath.ETAG_DIFF,
            added=outcome.added,
            updated=outcome.updated,
            deleted=deleted,
            unmodified=unmodified + outcome.unchanged,
            sync_token=None,
            errors=tuple(outcome.errors),
        )

    async def get_calendar(self) -> Calendar:
        """Parse and aggregate all stored resources into a unified ical.calendar.Calendar.

        Malformed or non-VCALENDAR cached resources are logged and skipped so
        valid items remain accessible. Non-recurring `VEVENT`s missing `DTSTART`
        are retained on `events` and omitted from `timeline` iteration;
        recurring `VEVENT`s missing `DTSTART` raise `CalendarParseError` when
        iterating `timeline`.

        Returns:
            An ical.calendar.Calendar containing all parsed events, tasks, and journals.
        """
        merged_cal = Calendar()
        resources = await self.store.get_resources(self.collection_path)
        for res in resources:
            if not res.ics_data:
                continue
            try:
                stream = _parse_calendar_stream(res.ics_data)
            except (CalendarError, ValueError) as err:
                _LOGGER.warning(
                    "Failed to parse resource %s into Calendar: %s",
                    res.href,
                    err,
                )
                continue
            for parsed_cal in stream.calendars:
                merged_cal.events.extend(parsed_cal.events)
                merged_cal.todos.extend(parsed_cal.todos)
                merged_cal.journal.extend(parsed_cal.journal)

        return merged_cal
