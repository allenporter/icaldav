"""Stateless high-level CalDAV helpers returning typed `ical` models.

Example:
    ```python
    from datetime import UTC, datetime, timedelta
    from ical.event import Event
    from icaldav.client import CalDavCalendar, CalDavClient
    from icaldav.client.auth import BasicAuth

    async with CalDavClient(auth=BasicAuth("user", "secret")) as client:
        calendars = await client.discover_calendars("https://caldav.example.com")
        cal = CalDavCalendar(client, calendars[0].url)
        now = datetime.now(tz=UTC)
        created = await cal.add_event(
            Event(summary="Standup", start=now, end=now + timedelta(minutes=30))
        )
        await cal.edit_event(created.item.uid, Event(summary="Daily Standup"))
        await cal.delete_event(created.item.uid)
    ```
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Generic, Literal, TypeVar

from aiohttp import ClientResponseError
from ical.event import Event
from ical.journal import Journal
from ical.todo import Todo
from ical.types import Range

from icaldav.client._resources import (
    EditPlan,
    SerializedItem,
    apply_delete,
    apply_edit,
    apply_journal_edit,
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
from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import (
    CalDavAuthError,
    CalDavError,
    CalDavPreconditionError,
)
from icaldav.engine.validation import extract_calendar_uid
from icaldav.protocol import ICalComponent
from icaldav.webdav.protocol import HttpMethod

__all__ = ["CalDavCalendar", "CalendarItem"]

_LOGGER = logging.getLogger(__name__)
_ComponentT = TypeVar("_ComponentT", Event, Todo, Journal)


@dataclass(frozen=True)
class CalendarItem(Generic[_ComponentT]):
    """A typed `ical` component paired with its resource URL and ETag."""

    href: str
    etag: str
    item: _ComponentT


class CalDavCalendar:
    """Stateless high-level CalDAV helper bound to one calendar collection.

    Issues live CalDAV requests over `CalDavClient` without maintaining any local
    database or `CalDavSyncManager` cache. Writes enforce optimistic concurrency
    with `If-None-Match: *` on creates and `If-Match` on updates and deletes.

    If a `THIS_AND_FUTURE` split encounters an ambiguous failure while updating
    the original resource (for example `5xx`, timeout, connection drop, or a
    `RetryPolicy` configured to retry `PUT`), the newly created split resource is
    kept rather than deleted so future occurrences are never silently lost.
    """

    def __init__(self, client: CalDavClient, collection_url: str) -> None:
        """Bind a stateless helper to `client` and a single `collection_url`."""
        normalized_url, origin, collection_path = parse_collection_url(collection_url)
        self.client = client
        self.collection_url = normalized_url
        self._origin = origin
        self._collection_path = collection_path

    def _resolve_resource_url(self, raw_href: str) -> str:
        """Resolve a server- or caller-supplied href strictly within this collection."""
        return resolve_resource_url(
            self.collection_url, self._origin, self._collection_path, raw_href
        )

    def _new_resource_url(self) -> str:
        """Generate a unique, URL-safe resource URL inside this collection."""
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
        """Query `uid` via `calendar-query` and return `(href, etag, ics_data)` for exact match."""
        clean_uid = validate_uid(uid)
        resources = await self.client.calendar_query(
            self.collection_url,
            component=component_type,
            uid=clean_uid,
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

    async def _resolve_target(
        self,
        component_type: ICalComponent,
        uid: str,
        *,
        href: str | None,
        etag: str | None,
    ) -> tuple[str, str, str]:
        """Resolve `(url, effective_etag, ics_data)` for conditional edit/delete."""
        clean_uid = validate_uid(uid)
        caller_etag = validate_etag_arg(etag)
        if href is not None:
            url = self._resolve_resource_url(href)
            ics_data, fetched_etag = await self.client.get_resource(url)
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
        if selected is None:
            return None
        return CalendarItem(href=href, etag=etag, item=selected)

    async def _add_item(
        self,
        component_type: ICalComponent,
        item: _ComponentT,
    ) -> CalendarItem[_ComponentT]:
        built = build_new_resource(component_type, item)
        url = self._new_resource_url()
        new_etag = await self.client.put_resource(
            url, built.ics_data, if_none_match="*"
        )
        return CalendarItem(href=url, etag=new_etag, item=built.item)

    def _can_safely_rollback(self, err: Exception) -> bool:
        """Return True only when `err` proves the original PUT did not commit."""
        if not isinstance(
            err, (ClientResponseError, CalDavPreconditionError, CalDavAuthError)
        ) or not (400 <= err.status < 500):
            return False
        policy = self.client.webdav.retry_policy
        put_retried = (
            policy is not None
            and policy.max_retries > 0
            and HttpMethod.PUT in policy.retry_methods
        )
        return not put_retried

    async def _commit_edit_plan[T: (Event, Todo)](
        self,
        plan: EditPlan[T],
        orig_url: str,
        orig_etag: str,
    ) -> CalendarItem[T]:
        if plan.split is None:
            updated_etag = await self.client.put_resource(
                orig_url, plan.primary.ics_data, etag=orig_etag
            )
            return CalendarItem(
                href=orig_url, etag=updated_etag, item=plan.primary.item
            )

        if is_weak_etag(orig_etag):
            raise CalDavError(
                f"Cannot safely split recurring series at {orig_url} with weak ETag {orig_etag!r}"
            )
        split_url = self._new_resource_url()
        split_etag = await self.client.put_resource(
            split_url, plan.split.ics_data, if_none_match="*"
        )
        try:
            await self.client.put_resource(
                orig_url, plan.primary.ics_data, etag=orig_etag
            )
        except Exception as err:
            if self._can_safely_rollback(err):
                await self._rollback_split(split_url, split_etag)
            else:
                _LOGGER.warning(
                    "Keeping split resource %s because original PUT to %s failed ambiguously (%s)",
                    split_url,
                    orig_url,
                    err,
                )
            raise
        return CalendarItem(href=split_url, etag=split_etag, item=plan.split.item)

    async def _rollback_split(self, split_url: str, split_etag: str) -> None:
        """Conditionally remove a newly created split resource after a definite original PUT rejection."""
        cleaned_etag = split_etag.strip()
        if not cleaned_etag or is_weak_etag(cleaned_etag):
            _LOGGER.warning(
                "Skipping rollback DELETE for split resource %s because server returned no strong ETag",
                split_url,
            )
            return
        try:
            await self.client.delete_resource(split_url, etag=cleaned_etag)
        except Exception:
            _LOGGER.debug(
                "Best-effort rollback DELETE failed for split resource %s",
                split_url,
                exc_info=True,
            )

    async def _direct_delete(self, href: str, etag: str) -> None:
        await self.client.delete_resource(self._resolve_resource_url(href), etag=etag)

    async def _edit_recur_item[T: (Event, Todo)](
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
        return await self._commit_edit_plan(plan, orig_url, orig_etag)

    async def _delete_recur_item(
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
            await self._direct_delete(href, caller_etag)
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
            await self.client.delete_resource(target_url, etag=target_etag)
        else:
            await self.client.put_resource(target_url, updated_ics, etag=target_etag)

    async def list_events(
        self,
        *,
        start: datetime | None = None,
        end: datetime | None = None,
    ) -> list[CalendarItem[Event]]:
        """List stored `VEVENT` components (masters and overrides, not expanded occurrences)."""
        return await self._list_items(ICalComponent.VEVENT, start=start, end=end)

    async def get_event(
        self,
        uid: str,
        *,
        recurrence_id: str | None = None,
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
        """Update a `VEVENT` (pass a minimal patch `Event` with fresh default `dtstamp`/`uid`).

        When `recurrence_range=Range.THIS_AND_FUTURE` splits a recurring series
        after its first instance, future standalone overrides are discarded (per
        `ical.store.EventStore`), the new future resource is created with
        `If-None-Match: *` before truncating the original with `If-Match`, and
        the returned `CalendarItem` describes the new future segment. Invalid
        recurrence or split-UID arguments raise `ical.exceptions.EventStoreError`.
        """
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
        """Delete a `VEVENT` series or recurrence instance with `If-Match`.

        Passing both `href` and `etag` with `recurrence_id=None` issues a direct
        conditional `DELETE` without fetching the resource first. Missing
        recurrence targets raise `ical.exceptions.EventStoreError`.
        """
        await self._delete_recur_item(
            ICalComponent.VEVENT,
            uid,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
            href=href,
            etag=etag,
        )

    async def list_todos(
        self,
        *,
        start: datetime | None = None,
        end: datetime | None = None,
    ) -> list[CalendarItem[Todo]]:
        """List stored `VTODO` components (masters and overrides, not expanded occurrences)."""
        return await self._list_items(ICalComponent.VTODO, start=start, end=end)

    async def get_todo(
        self,
        uid: str,
        *,
        recurrence_id: str | None = None,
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
        """Update a `VTODO` (pass a minimal patch `Todo` with fresh default `dtstamp`/`uid`).

        See `edit_event` for `Range.THIS_AND_FUTURE` split and rollback semantics.
        Invalid recurrence or split-UID arguments raise `ical.exceptions.TodoStoreError`.
        """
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
        """Delete a `VTODO` series or recurrence instance with `If-Match`.

        Passing both `href` and `etag` with `recurrence_id=None` issues a direct
        conditional `DELETE` without fetching the resource first. Missing
        recurrence targets raise `ical.exceptions.TodoStoreError`.
        """
        await self._delete_recur_item(
            ICalComponent.VTODO,
            uid,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
            href=href,
            etag=etag,
        )

    async def list_journals(
        self,
        *,
        start: datetime | None = None,
        end: datetime | None = None,
    ) -> list[CalendarItem[Journal]]:
        """List stored `VJOURNAL` components.

        Per RFC 4791 §9.9, server-side `time-range` filters omit undated
        `VJOURNAL` entries when `start` or `end` is provided.
        """
        return await self._list_items(ICalComponent.VJOURNAL, start=start, end=end)

    async def get_journal(
        self,
        uid: str,
        *,
        recurrence_id: str | None = None,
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
        href: str | None = None,
        etag: str | None = None,
    ) -> CalendarItem[Journal]:
        """Update a `VJOURNAL` entry (master if overrides exist) with `If-Match`."""
        orig_url, orig_etag, ics_data = await self._resolve_target(
            ICalComponent.VJOURNAL, uid, href=href, etag=etag
        )
        updated: SerializedItem[Journal] = apply_journal_edit(ics_data, uid, journal)
        updated_etag = await self.client.put_resource(
            orig_url, updated.ics_data, etag=orig_etag
        )
        return CalendarItem(href=orig_url, etag=updated_etag, item=updated.item)

    async def delete_journal(
        self,
        uid: str,
        *,
        href: str | None = None,
        etag: str | None = None,
    ) -> None:
        """Delete a `VJOURNAL` resource with `If-Match`.

        Passing both `href` and `etag` issues a direct conditional `DELETE`
        without fetching the resource first.
        """
        clean_uid = validate_uid(uid)
        caller_etag = validate_etag_arg(etag)
        if href is not None and caller_etag is not None:
            await self._direct_delete(href, caller_etag)
            return
        target_url, target_etag, ics_data = await self._resolve_target(
            ICalComponent.VJOURNAL, clean_uid, href=href, etag=caller_etag
        )
        parse_resource_components(
            ics_data, ICalComponent.VJOURNAL, expected_uid=clean_uid
        )
        await self.client.delete_resource(target_url, etag=target_etag)
