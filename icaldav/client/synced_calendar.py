"""Local-first CalDAV calendar backed by a `SyncCache` with write-through mutations."""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime
from typing import TypeVar
from urllib.parse import quote

import aiohttp
from ical.calendar import Calendar
from ical.event import Event
from ical.exceptions import CalendarError
from ical.journal import Journal
from ical.todo import Todo
from ical.types import Range

from icaldav.client.calendar import CalendarItem
from icaldav.client.client import CalDavClient
from icaldav.client.commit import (
    commit_edit_plan,
    fetch_strong_put_state,
    resolve_put_state,
)
from icaldav.client.exceptions import CalDavError, CalDavNotFoundError
from icaldav.client.resources import (
    MutableComponentType,
    SerializedItem,
    apply_delete,
    apply_edit,
    build_new_resource,
    extract_validated_components,
    format_time_range,
    is_weak_etag,
    parse_collection_url,
    parse_resource_calendar,
    parse_resource_components,
    present_component_types,
    require_non_empty_etag,
    resolve_resource_url,
    select_component,
    validate_etag_arg,
    validate_uid,
)
from icaldav.client.sync import CalDavSyncManager, SyncResult
from icaldav.engine.models import TimeRange
from icaldav.engine.time_range import matches_comp_time_range, parse_time_range
from icaldav.engine.validation import extract_calendar_uid
from icaldav.protocol import ICalComponent
from icaldav.store.cache import SyncCache
from icaldav.store.types import CalendarResource
from icaldav.webdav.store.types import CollectionPath, ResourcePath

__all__ = ["SyncedCalDavCalendar"]

_LOGGER = logging.getLogger(__name__)
_CALENDAR_OBJECT_TYPES = frozenset(
    {
        ICalComponent.VEVENT,
        ICalComponent.VTODO,
        ICalComponent.VJOURNAL,
        ICalComponent.VFREEBUSY,
    }
)
_ComponentT = TypeVar("_ComponentT", Event, Todo, Journal)


class SyncedCalDavCalendar:
    """Local-first CalDAV calendar backed by a `SyncCache` with write-through mutations.

    Reads (`sync()`, `get_calendar()`, `list_*()`, `get_*()`) operate locally
    against `store` without extra network round-trips. Writes (`add_*`, `edit_*`,
    `delete_*`) read baselines from `store`, enforce RFC 4791 §5.3.4 strong
    ETags (raising `CalDavPreconditionError` on HTTP 412), and persist changes
    write-through to `store`.
    """

    def __init__(
        self,
        client: CalDavClient,
        collection_url: str,
        store: SyncCache,
    ) -> None:
        """Bind a local-first calendar to `client`, `collection_url`, and `store`."""
        normalized_url, origin, collection_path = parse_collection_url(collection_url)
        self.client = client
        self.collection_url = normalized_url
        self.store = store
        self._origin = origin
        self._collection_path = collection_path
        self.collection_path = CollectionPath.parse(collection_path)
        self._sync_manager = CalDavSyncManager(client, normalized_url, store)

    async def sync(self, *, force_full_sync: bool = False) -> SyncResult:
        """Synchronize remote changes into the local `SyncCache`."""
        return await self._sync_manager.sync(force_full_sync=force_full_sync)

    async def get_calendar(self) -> Calendar:
        """Build an `ical.calendar.Calendar` from all valid resources in the local `SyncCache`."""
        return await self._sync_manager.get_calendar()

    def _resolve_resource_url(self, raw_href: str) -> str:
        return resolve_resource_url(
            self.collection_url, self._origin, self._collection_path, raw_href
        )

    def _cached_resource_url(self, res: CalendarResource) -> str:
        if res.path.collection_path != self.collection_path:
            raise CalDavError(
                f"Cached resource {res.path.canonical!r} does not belong to collection "
                f"{self.collection_path.canonical!r}"
            )
        encoded_name = quote(res.path.filename, safe="")
        return self._resolve_resource_url(f"{self.collection_url}{encoded_name}")

    def _new_resource_url(self) -> str:
        return f"{self.collection_url}{uuid.uuid4()}.ics"

    async def _find_cached_by_uid(
        self, component_type: ICalComponent, uid: str
    ) -> tuple[str, CalendarResource] | None:
        clean_uid = validate_uid(uid)
        resources = await self.store.get_resources(self.collection_path)
        matches = [
            res
            for res in resources
            if res.path.collection_path == self.collection_path
            and extract_calendar_uid(res.ics_data, component_type=component_type)
            == clean_uid
        ]
        if not matches:
            return None
        if len(matches) > 1:
            raise CalDavError(
                f"Multiple {component_type} resources matched UID {clean_uid!r} in local sync cache"
            )
        return self._cached_resource_url(matches[0]), matches[0]

    async def _list_items(
        self,
        component_type: ICalComponent,
        *,
        start: datetime | None,
        end: datetime | None,
    ) -> list[CalendarItem[_ComponentT]]:
        time_start, time_end = format_time_range(start, end)
        time_bounds = (
            parse_time_range(TimeRange(start=time_start, end=time_end))
            if (time_start is not None or time_end is not None)
            else None
        )
        resources = await self.store.get_resources(self.collection_path)
        items: list[CalendarItem[_ComponentT]] = []
        for res in resources:
            if res.path.collection_path != self.collection_path:
                continue
            try:
                cal = parse_resource_calendar(res.ics_data)
                present = present_component_types(cal)
                if (
                    cal.method is None
                    and len(present) == 1
                    and component_type not in present
                    and next(iter(present)) in _CALENDAR_OBJECT_TYPES
                ):
                    continue
                components, _ = extract_validated_components(cal, component_type)
                if time_bounds is not None and not matches_comp_time_range(
                    cal,
                    component_type.value,
                    time_bounds[0],
                    time_bounds[1],
                    UTC,
                ):
                    continue
            except (CalendarError, CalDavError, ValueError) as err:
                _LOGGER.warning(
                    "Skipping unreadable cached resource %s: %s",
                    res.path.canonical,
                    err,
                )
                continue
            href = self._cached_resource_url(res)
            for comp in components:
                items.append(CalendarItem(href=href, etag=res.etag, item=comp))
        return items

    async def _get_item(
        self,
        component_type: ICalComponent,
        uid: str,
        *,
        recurrence_id: str | None,
    ) -> CalendarItem[_ComponentT] | None:
        found = await self._find_cached_by_uid(component_type, uid)
        if found is None:
            return None
        href, res = found
        components, timezones = parse_resource_components(
            res.ics_data, component_type, expected_uid=uid
        )
        selected = select_component(
            components, recurrence_id=recurrence_id, timezones=timezones
        )
        return (
            CalendarItem(href=href, etag=res.etag, item=selected) if selected else None
        )

    async def _resolve_target(
        self,
        component_type: ICalComponent,
        uid: str,
        *,
        href: str | None,
        etag: str | None,
    ) -> tuple[str, str, str]:
        clean_uid = validate_uid(uid)
        caller_etag = validate_etag_arg(etag)
        if href is not None:
            url = self._resolve_resource_url(href)
            res = await self.store.get_resource(ResourcePath.parse(url))
            if res is None:
                raise CalDavNotFoundError(
                    f"Resource {url!r} not found in local sync cache; run await cal.sync() first"
                )
        else:
            found = await self._find_cached_by_uid(component_type, clean_uid)
            if found is None:
                raise CalDavNotFoundError(
                    f"{component_type} with UID {clean_uid!r} not found in local sync cache; "
                    "run await cal.sync() first"
                )
            url, res = found
        effective_etag = (
            caller_etag
            if caller_etag is not None
            else require_non_empty_etag(res.etag, context=url)
        )
        return url, effective_etag, res.ics_data

    async def _put_and_cache(
        self,
        component_type: ICalComponent,
        url: str,
        built: SerializedItem[_ComponentT],
        *,
        etag: str | None = None,
        if_none_match: str | None = None,
    ) -> CalendarItem[_ComponentT]:
        returned_etag = await self.client.put_resource(
            url,
            built.ics_data,
            etag=etag,
            if_none_match=if_none_match,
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

    async def _add_item(
        self, component_type: MutableComponentType, item: _ComponentT
    ) -> CalendarItem[_ComponentT]:
        return await self._put_and_cache(
            component_type,
            self._new_resource_url(),
            build_new_resource(component_type, item),
            if_none_match="*",
        )

    async def _delete_and_uncache(self, url: str, etag: str) -> None:
        try:
            await self.client.delete_resource(url, etag=etag)
        except aiohttp.ClientResponseError as err:
            if err.status == 404:
                raise CalDavNotFoundError(f"Resource {url!r} not found") from err
            raise
        await self.store.delete_resource(ResourcePath.parse(url))

    async def _edit_recur_item[T: (Event, Todo, Journal)](
        self,
        component_type: MutableComponentType,
        uid: str,
        item: T,
        *,
        recurrence_id: str | None,
        recurrence_range: Range,
        href: str | None,
        etag: str | None,
    ) -> CalendarItem[T]:
        orig_url, orig_etag, ics_data = await self._resolve_target(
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

    async def _delete_recur_item(
        self,
        component_type: MutableComponentType,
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
            await self._delete_and_uncache(
                self._resolve_resource_url(href), caller_etag
            )
            return

        target_url, target_etag, ics_data = await self._resolve_target(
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
            await self._delete_and_uncache(target_url, target_etag)
            return

        returned_etag = await self.client.put_resource(
            target_url,
            updated_ics,
            etag=target_etag,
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

    async def list_events(
        self, *, start: datetime | None = None, end: datetime | None = None
    ) -> list[CalendarItem[Event]]:
        """List `VEVENT` items from the local `SyncCache`, optionally filtered by UTC time range."""
        return await self._list_items(ICalComponent.VEVENT, start=start, end=end)

    async def get_event(
        self, uid: str, *, recurrence_id: str | None = None
    ) -> CalendarItem[Event] | None:
        """Read a `VEVENT` by `uid` (and optional `recurrence_id`) from the local `SyncCache`."""
        return await self._get_item(
            ICalComponent.VEVENT, uid, recurrence_id=recurrence_id
        )

    async def add_event(self, event: Event) -> CalendarItem[Event]:
        """Create a new `VEVENT` resource with `If-None-Match: *` and cache it write-through."""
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
        """Update an existing cached `VEVENT` write-through (pass a minimal patch `Event`)."""
        return await self._edit_recur_item(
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
        """Delete a cached `VEVENT`, a single occurrence (`recurrence_id`), or `THIS_AND_FUTURE`."""
        await self._delete_recur_item(
            ICalComponent.VEVENT,
            uid,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
            href=href,
            etag=etag,
        )

    async def list_todos(
        self, *, start: datetime | None = None, end: datetime | None = None
    ) -> list[CalendarItem[Todo]]:
        """List `VTODO` items from the local `SyncCache`, optionally filtered by UTC time range."""
        return await self._list_items(ICalComponent.VTODO, start=start, end=end)

    async def get_todo(
        self, uid: str, *, recurrence_id: str | None = None
    ) -> CalendarItem[Todo] | None:
        """Read a `VTODO` by `uid` (and optional `recurrence_id`) from the local `SyncCache`."""
        return await self._get_item(
            ICalComponent.VTODO, uid, recurrence_id=recurrence_id
        )

    async def add_todo(self, todo: Todo) -> CalendarItem[Todo]:
        """Create a new `VTODO` resource with `If-None-Match: *` and cache it write-through."""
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
        """Update an existing cached `VTODO` write-through (pass a minimal patch `Todo`)."""
        return await self._edit_recur_item(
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
        """Delete a cached `VTODO`, a single occurrence (`recurrence_id`), or `THIS_AND_FUTURE`."""
        await self._delete_recur_item(
            ICalComponent.VTODO,
            uid,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
            href=href,
            etag=etag,
        )

    async def list_journals(
        self, *, start: datetime | None = None, end: datetime | None = None
    ) -> list[CalendarItem[Journal]]:
        """List `VJOURNAL` items from the local `SyncCache`, optionally filtered by UTC time range."""
        return await self._list_items(ICalComponent.VJOURNAL, start=start, end=end)

    async def get_journal(
        self, uid: str, *, recurrence_id: str | None = None
    ) -> CalendarItem[Journal] | None:
        """Read a `VJOURNAL` by `uid` (and optional `recurrence_id`) from the local `SyncCache`."""
        return await self._get_item(
            ICalComponent.VJOURNAL, uid, recurrence_id=recurrence_id
        )

    async def add_journal(self, journal: Journal) -> CalendarItem[Journal]:
        """Create a new `VJOURNAL` resource with `If-None-Match: *` and cache it write-through."""
        return await self._add_item(ICalComponent.VJOURNAL, journal)

    async def edit_journal(
        self,
        uid: str,
        journal: Journal,
        *,
        recurrence_id: str | None = None,
        recurrence_range: Range = Range.NONE,
        href: str | None = None,
        etag: str | None = None,
    ) -> CalendarItem[Journal]:
        """Update an existing cached `VJOURNAL` write-through (pass a minimal patch `Journal`)."""
        return await self._edit_recur_item(
            ICalComponent.VJOURNAL,
            uid,
            journal,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
            href=href,
            etag=etag,
        )

    async def delete_journal(
        self,
        uid: str,
        *,
        recurrence_id: str | None = None,
        recurrence_range: Range = Range.NONE,
        href: str | None = None,
        etag: str | None = None,
    ) -> None:
        """Delete a cached `VJOURNAL`, a single occurrence (`recurrence_id`), or `THIS_AND_FUTURE`."""
        await self._delete_recur_item(
            ICalComponent.VJOURNAL,
            uid,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
            href=href,
            etag=etag,
        )
