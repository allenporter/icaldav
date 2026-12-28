"""High-level CalDAV helpers returning typed `ical` models (stateless or `SyncCache`-backed)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Generic, TypeVar
from urllib.parse import quote

from ical.calendar import Calendar
from ical.event import Event
from ical.journal import Journal
from ical.todo import Todo
from ical.types import Range

from icaldav.client.client import CalDavClient
from icaldav.client.commit import (
    commit_edit_plan,
    delete_with_conflict,
    fetch_strong_put_state,
    put_with_conflict,
    resolve_put_state,
)
from icaldav.client.exceptions import CalDavError
from icaldav.client.resources import (
    MutableComponentType,
    SerializedItem,
    apply_delete,
    apply_edit,
    build_new_resource,
    format_time_range,
    is_weak_etag,
    parse_collection_url,
    parse_resource_components,
    require_non_empty_etag,
    resolve_resource_url,
    select_component,
    validate_etag_arg,
    validate_uid,
)
from icaldav.client.sync import CalDavSyncManager, SyncResult
from icaldav.engine.validation import extract_calendar_uid
from icaldav.protocol import ICalComponent
from icaldav.store.cache import SyncCache
from icaldav.store.types import CalendarResource
from icaldav.webdav.store.types import CollectionPath, ResourcePath

__all__ = ["CalDavCalendar", "CalendarItem"]

_ComponentT = TypeVar("_ComponentT", Event, Todo, Journal)


@dataclass(frozen=True)
class CalendarItem(Generic[_ComponentT]):
    """A typed `ical` component paired with its resource URL and ETag."""

    href: str
    etag: str
    item: _ComponentT


class CalDavCalendar:
    """High-level CalDAV helper bound to one calendar collection.

    `list_*` and `get_*` query the server live. When `store` is omitted (`None`),
    write methods (`add_*`, `edit_*`, `delete_*`) also operate statelessly against
    live CalDAV requests. When `store` is provided, `sync()` and `get_calendar()`
    manage the local `SyncCache`, and write methods read baselines from `store`
    without extra HTTP `GET`s, translate bare HTTP 412 responses into
    `CalDavPreconditionError`, enforce RFC 4791 §5.3.4 strong ETags, and persist
    changes write-through to `store`.
    """

    def __init__(
        self,
        client: CalDavClient,
        collection_url: str,
        *,
        store: SyncCache | None = None,
        timezones_by_reference: bool = False,
    ) -> None:
        """Bind a helper to `client`, `collection_url`, and optional local `SyncCache`."""
        normalized_url, origin, collection_path = parse_collection_url(collection_url)
        self.client = client
        self.collection_url = normalized_url
        self.store = store
        self.timezones_by_reference = timezones_by_reference
        self._origin = origin
        self._collection_path = collection_path
        self.collection_path = CollectionPath.parse(collection_path)
        self._sync_manager = (
            CalDavSyncManager(
                client,
                normalized_url,
                store,
                include_timezones=False if timezones_by_reference else None,
            )
            if store is not None
            else None
        )

    @property
    def _include_timezones_pref(self) -> bool | None:
        return False if self.timezones_by_reference else None

    async def detect_timezones_by_reference(self) -> bool:
        """Probe `OPTIONS` for `calendar-no-timezone` (RFC 7809 §3.1.1) and enable it when supported."""
        supported = await self.client.supports_timezones_by_reference(
            self.collection_url
        )
        self.timezones_by_reference = supported
        if self._sync_manager is not None:
            self._sync_manager.include_timezones = self._include_timezones_pref
        return supported

    def _require_sync_manager(self) -> CalDavSyncManager:
        if self._sync_manager is None:
            raise ValueError(
                "CalDavCalendar requires a SyncCache `store` to sync or load a local calendar"
            )
        return self._sync_manager

    async def sync(self, *, force_full_sync: bool = False) -> SyncResult:
        """Synchronize remote changes into the attached local `SyncCache`."""
        return await self._require_sync_manager().sync(force_full_sync=force_full_sync)

    async def get_calendar(self) -> Calendar:
        """Build an `ical.calendar.Calendar` from all valid resources in the local `SyncCache`."""
        return await self._require_sync_manager().get_calendar()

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

    async def _list_items(
        self,
        component_type: ICalComponent,
        *,
        start: datetime | None,
        end: datetime | None,
    ) -> list[CalendarItem[_ComponentT]]:
        time_start, time_end = format_time_range(start, end)
        resources = await self.client.calendar_query(
            self.collection_url,
            component=component_type,
            time_start=time_start,
            time_end=time_end,
            include_timezones=self._include_timezones_pref,
        )
        items: list[CalendarItem[_ComponentT]] = []
        for res in resources:
            if res.ics_data is None:
                continue
            href = self._resolve_resource_url(res.href)
            components, _ = parse_resource_components(res.ics_data, component_type)
            for comp in components:
                items.append(
                    CalendarItem(href=href, etag=res.normalized_etag, item=comp)
                )
        return items

    async def _fetch_by_uid(
        self, component_type: ICalComponent, uid: str
    ) -> tuple[str, str, str] | None:
        clean_uid = validate_uid(uid)
        resources = await self.client.calendar_query(
            self.collection_url,
            component=component_type,
            uid=clean_uid,
            include_timezones=self._include_timezones_pref,
        )
        matches = [
            res
            for res in resources
            if res.ics_data is not None
            and extract_calendar_uid(res.ics_data) == clean_uid
        ]
        if not matches:
            return None
        if len(matches) > 1:
            raise CalDavError(
                f"Multiple {component_type} resources matched UID {clean_uid!r}"
            )
        res = matches[0]
        assert res.ics_data is not None
        return self._resolve_resource_url(res.href), res.normalized_etag, res.ics_data

    async def _find_cached_by_uid(
        self, component_type: ICalComponent, uid: str
    ) -> tuple[str, CalendarResource]:
        assert self.store is not None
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
        return self._cached_resource_url(matches[0]), matches[0]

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
        if self.store is not None:
            if href is not None:
                url = self._resolve_resource_url(href)
                res = await self.store.get_resource(ResourcePath.parse(url))
                if res is None:
                    raise CalDavError(f"Resource {url!r} not found in local sync cache")
            else:
                url, res = await self._find_cached_by_uid(component_type, clean_uid)
            fetched_etag, ics_data = res.etag, res.ics_data
        elif href is not None:
            url = self._resolve_resource_url(href)
            ics_data, fetched_etag = await self.client.get_resource(
                url, include_timezones=self._include_timezones_pref
            )
        else:
            found = await self._fetch_by_uid(component_type, clean_uid)
            if found is None:
                raise CalDavError(f"{component_type} with UID {clean_uid!r} not found")
            url, fetched_etag, ics_data = found
        effective_etag = (
            caller_etag
            if caller_etag is not None
            else require_non_empty_etag(fetched_etag, context=url)
        )
        return url, effective_etag, ics_data

    async def _get_item(
        self,
        component_type: ICalComponent,
        uid: str,
        *,
        recurrence_id: str | None,
    ) -> CalendarItem[_ComponentT] | None:
        found = await self._fetch_by_uid(component_type, uid)
        if found is None:
            return None
        href, etag, ics_data = found
        components, timezones = parse_resource_components(
            ics_data, component_type, expected_uid=uid
        )
        selected = select_component(
            components, recurrence_id=recurrence_id, timezones=timezones
        )
        return CalendarItem(href=href, etag=etag, item=selected) if selected else None

    async def _put_and_cache(
        self,
        component_type: ICalComponent,
        url: str,
        built: SerializedItem[_ComponentT],
        *,
        etag: str | None = None,
        if_none_match: str | None = None,
    ) -> CalendarItem[_ComponentT]:
        returned_etag = await put_with_conflict(
            self.client,
            url,
            built.ics_data,
            etag=etag,
            if_none_match=if_none_match,
            translate_412=(self.store is not None),
            omit_standard_timezones=self.timezones_by_reference,
        )
        if self.store is None:
            return CalendarItem(href=url, etag=returned_etag, item=built.item)
        persisted_ics, persisted_etag, final_item = await resolve_put_state(
            self.client,
            component_type,
            url,
            built.ics_data,
            returned_etag,
            built.item,
            expected_uid=built.uid,
            recurrence_id=None,
            include_timezones=self._include_timezones_pref,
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
        if self.store is not None:
            await delete_with_conflict(self.client, url, etag=etag)
            await self.store.delete_resource(ResourcePath.parse(url))
        else:
            await self.client.delete_resource(url, etag=etag)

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
        is_synced = self.store is not None
        committed = await commit_edit_plan(
            self.client,
            component_type,
            plan,
            orig_url,
            orig_etag,
            new_resource_url=self._new_resource_url,
            refresh_split_on_non_strong=is_synced,
            translate_412=is_synced,
            omit_standard_timezones=self.timezones_by_reference,
            include_timezones=self._include_timezones_pref,
        )
        if self.store is None:
            target = (
                committed.split if committed.split is not None else committed.primary
            )
            return CalendarItem(href=target.url, etag=target.etag, item=target.item)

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

        returned_etag = await put_with_conflict(
            self.client,
            target_url,
            updated_ics,
            etag=target_etag,
            translate_412=(self.store is not None),
        )
        if self.store is None:
            return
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
        """List stored `VEVENT` components (masters and overrides, not expanded occurrences)."""
        return await self._list_items(ICalComponent.VEVENT, start=start, end=end)

    async def get_event(
        self, uid: str, *, recurrence_id: str | None = None
    ) -> CalendarItem[Event] | None:
        """Fetch the master `VEVENT` for `uid`, or an explicit override matching `recurrence_id`."""
        return await self._get_item(
            ICalComponent.VEVENT, uid, recurrence_id=recurrence_id
        )

    async def add_event(self, event: Event) -> CalendarItem[Event]:
        """Create a new `VEVENT` resource using `If-None-Match: *`."""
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
        """Update a `VEVENT` (pass a minimal patch `Event` with fresh default `dtstamp`/`uid`)."""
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
        """Delete a `VEVENT` series or recurrence instance with `If-Match`."""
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
        """List stored `VTODO` components (masters and overrides, not expanded occurrences)."""
        return await self._list_items(ICalComponent.VTODO, start=start, end=end)

    async def get_todo(
        self, uid: str, *, recurrence_id: str | None = None
    ) -> CalendarItem[Todo] | None:
        """Fetch the master `VTODO` for `uid`, or an explicit override matching `recurrence_id`."""
        return await self._get_item(
            ICalComponent.VTODO, uid, recurrence_id=recurrence_id
        )

    async def add_todo(self, todo: Todo) -> CalendarItem[Todo]:
        """Create a new `VTODO` resource using `If-None-Match: *` without fabricating `dtstart`."""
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
        """Update a `VTODO` (pass a minimal patch `Todo` with fresh default `dtstamp`/`uid`)."""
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
        """Delete a `VTODO` series or recurrence instance with `If-Match`."""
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
        """List stored `VJOURNAL` components."""
        return await self._list_items(ICalComponent.VJOURNAL, start=start, end=end)

    async def get_journal(
        self, uid: str, *, recurrence_id: str | None = None
    ) -> CalendarItem[Journal] | None:
        """Fetch the master `VJOURNAL` for `uid`, or an explicit override matching `recurrence_id`."""
        return await self._get_item(
            ICalComponent.VJOURNAL, uid, recurrence_id=recurrence_id
        )

    async def add_journal(self, journal: Journal) -> CalendarItem[Journal]:
        """Create a new `VJOURNAL` resource using `If-None-Match: *`."""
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
        """Update a `VJOURNAL` entry (whole series, single override, or `THIS_AND_FUTURE`)."""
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
        """Delete a `VJOURNAL` resource or recurrence slice with `If-Match`."""
        await self._delete_recur_item(
            ICalComponent.VJOURNAL,
            uid,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
            href=href,
            etag=etag,
        )
