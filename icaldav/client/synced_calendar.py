"""Write-through CalDAV helpers that keep a local `SyncCache` in sync.

Example:
    ```python
    from datetime import UTC, datetime, timedelta
    from ical.event import Event
    from icaldav.client import CalDavClient, CalDavSyncManager, SyncedCalDavCalendar
    from icaldav.client.auth import BasicAuth
    from icaldav.store import MemorySyncCache

    cache = MemorySyncCache()
    async with CalDavClient(auth=BasicAuth("user", "secret")) as client:
        sync_mgr = CalDavSyncManager(client, collection_url, cache)
        await sync_mgr.sync()
        cal = SyncedCalDavCalendar(client, collection_url, cache)
        now = datetime.now(tz=UTC)
        created = await cal.add_event(
            Event(summary="Standup", start=now, end=now + timedelta(minutes=30))
        )
        await cal.edit_event(created.item.uid, Event(summary="Daily Standup"))
        await cal.delete_event(created.item.uid)
    ```
"""

from __future__ import annotations

import uuid
from typing import Literal
from urllib.parse import quote

from ical.event import Event
from ical.todo import Todo
from ical.types import Range

from icaldav.client._commit import (
    commit_edit_plan,
    delete_with_conflict,
    fetch_strong_put_state,
    put_with_conflict,
    resolve_put_state,
)
from icaldav.client.calendar import CalendarItem
from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import CalDavError
from icaldav.client.resources import (
    apply_delete,
    apply_edit,
    build_new_resource,
    is_weak_etag,
    parse_collection_url,
    require_non_empty_etag,
    resolve_resource_url,
    validate_etag_arg,
    validate_uid,
)
from icaldav.engine.validation import extract_calendar_uid
from icaldav.protocol import ICalComponent
from icaldav.store.cache import SyncCache
from icaldav.store.types import CalendarResource
from icaldav.webdav.store.types import CollectionPath, ResourcePath

__all__ = ["SyncedCalDavCalendar"]


class SyncedCalDavCalendar:
    """Write-through `VEVENT` and `VTODO` helper backed by a local `SyncCache`.

    Reads existing resources and ETags from `store` without issuing extra HTTP
    `GET`s, sends `If-None-Match: *` on creates and `If-Match` on updates and
    deletes, and updates `store` immediately on success while leaving any stored
    `DAV:sync-token` intact so a later `CalDavSyncManager.sync()` skips unchanged
    ETags.

    Bare HTTP 412 responses on `PUT` or `DELETE` raise `CalDavPreconditionError`
    (alongside `<DAV:error>` subclasses such as `CalDavUidConflictError`) and
    leave `store` untouched. Note that if `RetryPolicy` enables `PUT`/`DELETE`
    retries, a committed write whose response dropped can yield HTTP 412 on retry
    and surface as `CalDavPreconditionError` without updating `store`.

    Per RFC 4791 §5.3.4, when a `PUT` returns an empty or weak ETag, a follow-up
    `GET` retrieves the authoritative payload and strong ETag before updating
    `store`; an empty or weak ETag on that `GET` (or invalid payload) raises
    `CalDavError` and leaves `store` untouched for the next `sync()`. On a
    `THIS_AND_FUTURE` split, both the truncated original and new future segment
    are persisted atomically inside `store.transaction(write=True)`; if the
    original `PUT` fails ambiguously (for example `5xx`, timeout, or `PUT` retry
    enabled), the split resource is kept on the server and `store` is left
    untouched to avoid duplicate local occurrences. Do not invoke write methods
    while holding a read-only `store.transaction(write=False)`.
    """

    def __init__(
        self,
        client: CalDavClient,
        collection_url: str,
        store: SyncCache,
    ) -> None:
        """Bind a write-through helper to `client`, `collection_url`, and local `store`."""
        normalized_url, origin, collection_path = parse_collection_url(collection_url)
        self.client = client
        self.collection_url = normalized_url
        self.store = store
        self._origin = origin
        self._collection_path = collection_path
        self.collection_path = CollectionPath.parse(collection_path)

    def _resolve_resource_url(self, raw_href: str) -> str:
        """Resolve a server- or caller-supplied href strictly within this collection."""
        return resolve_resource_url(
            self.collection_url, self._origin, self._collection_path, raw_href
        )

    def _cached_resource_url(self, res: CalendarResource) -> str:
        """Reconstruct and validate the wire URL for a cached resource in this collection."""
        if res.path.collection_path != self.collection_path:
            raise CalDavError(
                f"Cached resource {res.path.canonical!r} does not belong to collection "
                f"{self.collection_path.canonical!r}"
            )
        encoded_name = quote(res.path.filename, safe="")
        return self._resolve_resource_url(f"{self.collection_url}{encoded_name}")

    def _new_resource_url(self) -> str:
        """Generate a unique, URL-safe resource URL inside this collection."""
        return f"{self.collection_url}{uuid.uuid4()}.ics"

    async def _find_cached_by_uid(
        self, component_type: ICalComponent, uid: str
    ) -> tuple[str, CalendarResource]:
        """Locate the single cached resource matching `uid` strictly by iCalendar payload UID."""
        clean_uid = validate_uid(uid)
        resources = await self.store.get_resources(self.collection_path)
        matches = [
            res
            for res in resources
            if res.path.collection_path == self.collection_path
            and extract_calendar_uid(res.ics_data) == clean_uid
        ]
        if not matches:
            raise CalDavError(
                f"{component_type} with UID {clean_uid!r} not found in local sync cache"
            )
        if len(matches) > 1:
            raise CalDavError(
                f"Multiple {component_type} resources matched UID {clean_uid!r} in local sync cache"
            )
        res = matches[0]
        return self._cached_resource_url(res), res

    async def _resolve_cached_target(
        self,
        component_type: ICalComponent,
        uid: str,
        *,
        href: str | None,
        etag: str | None,
    ) -> tuple[str, str, str]:
        """Resolve `(url, effective_etag, ics_data)` from `store` without issuing HTTP `GET`."""
        clean_uid = validate_uid(uid)
        caller_etag = validate_etag_arg(etag)
        if href is not None:
            url = self._resolve_resource_url(href)
            res = await self.store.get_resource(ResourcePath.parse(url))
            if res is None:
                raise CalDavError(f"Resource {url!r} not found in local sync cache")
        else:
            url, res = await self._find_cached_by_uid(component_type, clean_uid)
        effective_etag = (
            caller_etag
            if caller_etag is not None
            else require_non_empty_etag(res.etag, context=url)
        )
        return url, effective_etag, res.ics_data

    async def _add_item[T: (Event, Todo)](
        self,
        component_type: Literal[ICalComponent.VEVENT, ICalComponent.VTODO],
        item: T,
    ) -> CalendarItem[T]:
        built = build_new_resource(component_type, item)
        url = self._new_resource_url()
        returned_etag = await put_with_conflict(
            self.client,
            url,
            built.ics_data,
            if_none_match="*",
            translate_412=True,
        )
        persisted_ics, persisted_etag, final_item = await resolve_put_state(
            self.client,
            component_type,
            url,
            built.ics_data,
            returned_etag,
            built.item,
            expected_uid=built.uid,
            recurrence_id=None,
        )
        await self.store.save_resource(
            CalendarResource(
                path=ResourcePath.parse(url),
                etag=persisted_etag,
                ics_data=persisted_ics,
                uid=built.uid,
            )
        )
        return CalendarItem(href=url, etag=persisted_etag, item=final_item)

    async def _edit_item[T: (Event, Todo)](
        self,
        component_type: Literal[ICalComponent.VEVENT, ICalComponent.VTODO],
        uid: str,
        item: T,
        *,
        recurrence_id: str | None,
        recurrence_range: Range,
        href: str | None,
        etag: str | None,
    ) -> CalendarItem[T]:
        orig_url, orig_etag, ics_data = await self._resolve_cached_target(
            component_type, uid, href=href, etag=etag
        )
        plan = apply_edit(
            ics_data,
            component_type,
            uid,
            item,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
        )
        committed = await commit_edit_plan(
            self.client,
            component_type,
            plan,
            orig_url,
            orig_etag,
            new_resource_url=self._new_resource_url,
            refresh_split_on_non_strong=True,
            translate_412=True,
        )
        primary_rid = (
            recurrence_id
            if recurrence_range == Range.NONE and plan.split is None
            else None
        )
        # Finish any RFC 4791 §5.3.4 follow-up GET before opening the local write transaction.
        orig_ics, orig_etag, orig_item = await resolve_put_state(
            self.client,
            component_type,
            committed.primary.url,
            committed.primary.ics_data,
            committed.primary.etag,
            committed.primary.item,
            expected_uid=plan.primary.uid,
            recurrence_id=primary_rid,
        )
        orig_resource = CalendarResource(
            path=ResourcePath.parse(committed.primary.url),
            etag=orig_etag,
            ics_data=orig_ics,
            uid=plan.primary.uid,
        )
        if committed.split is None:
            await self.store.save_resource(orig_resource)
            return CalendarItem(
                href=committed.primary.url, etag=orig_etag, item=orig_item
            )

        assert plan.split is not None
        split = committed.split
        split_resource = CalendarResource(
            path=ResourcePath.parse(split.url),
            etag=split.etag,
            ics_data=split.ics_data,
            uid=plan.split.uid,
        )
        async with self.store.transaction(write=True):
            await self.store.save_resource(orig_resource)
            await self.store.save_resource(split_resource)
        return CalendarItem(href=split.url, etag=split.etag, item=split.item)

    async def _delete_item(
        self,
        component_type: Literal[ICalComponent.VEVENT, ICalComponent.VTODO],
        uid: str,
        *,
        recurrence_id: str | None,
        recurrence_range: Range,
        href: str | None,
        etag: str | None,
    ) -> None:
        clean_uid = validate_uid(uid)
        caller_etag = validate_etag_arg(etag)
        if recurrence_id is None and href is not None and caller_etag is not None:
            url = self._resolve_resource_url(href)
            await delete_with_conflict(self.client, url, etag=caller_etag)
            await self.store.delete_resource(ResourcePath.parse(url))
            return

        target_url, target_etag, ics_data = await self._resolve_cached_target(
            component_type, clean_uid, href=href, etag=caller_etag
        )
        updated_ics = apply_delete(
            ics_data,
            component_type,
            clean_uid,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
        )
        if updated_ics is None:
            await delete_with_conflict(self.client, target_url, etag=target_etag)
            await self.store.delete_resource(ResourcePath.parse(target_url))
            return

        returned_etag = await put_with_conflict(
            self.client,
            target_url,
            updated_ics,
            etag=target_etag,
            translate_412=True,
        )
        clean_etag = returned_etag.strip()
        if clean_etag and not is_weak_etag(clean_etag):
            persisted_ics, persisted_etag = updated_ics, clean_etag
        else:
            persisted_ics, persisted_etag, _, _ = await fetch_strong_put_state(
                self.client, component_type, target_url, expected_uid=clean_uid
            )
        await self.store.save_resource(
            CalendarResource(
                path=ResourcePath.parse(target_url),
                etag=persisted_etag,
                ics_data=persisted_ics,
                uid=clean_uid,
            )
        )

    async def add_event(self, event: Event) -> CalendarItem[Event]:
        """Create a new `VEVENT` with `If-None-Match: *` and store it in `SyncCache`."""
        return await self._add_item(ICalComponent.VEVENT, event)

    async def edit_event(
        self,
        uid: str,
        event: Event,
        *,
        recurrence_id: str | None = None,
        recurrence_range: Range = Range.NONE,
        href: str | None = None,
        etag: str | None = None,
    ) -> CalendarItem[Event]:
        """Update a cached `VEVENT` with `If-Match` and persist the result in `SyncCache`.

        Pass a minimal patch `Event` with fresh default `dtstamp`/`uid`. Supplying
        `href` requires that resource to already exist in `SyncCache` (a cache miss
        raises `CalDavError`). On `Range.THIS_AND_FUTURE` splits, both the truncated
        original and new future resource are written atomically to `SyncCache` and
        the returned `CalendarItem` describes the new future segment.
        """
        return await self._edit_item(
            ICalComponent.VEVENT,
            uid,
            event,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
            href=href,
            etag=etag,
        )

    async def delete_event(
        self,
        uid: str,
        *,
        recurrence_id: str | None = None,
        recurrence_range: Range = Range.NONE,
        href: str | None = None,
        etag: str | None = None,
    ) -> None:
        """Delete a `VEVENT` series or recurrence instance with `If-Match` and update `SyncCache`.

        Passing both `href` and `etag` with `recurrence_id=None` sends a direct
        conditional `DELETE` without requiring a local cache hit first, then
        removes the entry from `SyncCache`. Any other `href` form requires the
        resource to exist in `SyncCache` (a cache miss raises `CalDavError`).
        """
        await self._delete_item(
            ICalComponent.VEVENT,
            uid,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
            href=href,
            etag=etag,
        )

    async def add_todo(self, todo: Todo) -> CalendarItem[Todo]:
        """Create a new `VTODO` with `If-None-Match: *` (without fabricating `dtstart`) and cache it."""
        return await self._add_item(ICalComponent.VTODO, todo)

    async def edit_todo(
        self,
        uid: str,
        todo: Todo,
        *,
        recurrence_id: str | None = None,
        recurrence_range: Range = Range.NONE,
        href: str | None = None,
        etag: str | None = None,
    ) -> CalendarItem[Todo]:
        """Update a cached `VTODO` with `If-Match` and persist the result in `SyncCache`.

        See `edit_event` for `href` cache-miss and `Range.THIS_AND_FUTURE` split semantics.
        """
        return await self._edit_item(
            ICalComponent.VTODO,
            uid,
            todo,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
            href=href,
            etag=etag,
        )

    async def delete_todo(
        self,
        uid: str,
        *,
        recurrence_id: str | None = None,
        recurrence_range: Range = Range.NONE,
        href: str | None = None,
        etag: str | None = None,
    ) -> None:
        """Delete a `VTODO` series or recurrence instance with `If-Match` and update `SyncCache`.

        See `delete_event` for direct conditional `DELETE` and `href` cache-miss semantics.
        """
        await self._delete_item(
            ICalComponent.VTODO,
            uid,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
            href=href,
            etag=etag,
        )
