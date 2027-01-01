"""Stateless high-level CalDAV helper returning typed `ical` models over live requests."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Generic, TypeVar

import aiohttp
from ical.calendar_stream import IcsCalendarStream
from ical.event import Event
from ical.exceptions import CalendarError
from ical.journal import Journal
from ical.todo import Todo
from ical.types import Range
from ical.types.period import FreeBusyType

from icaldav.client.client import CalDavClient
from icaldav.client.commit import commit_edit_plan
from icaldav.client.exceptions import CalDavError, CalDavNotFoundError
from icaldav.client.resources import (
    MutableComponentType,
    SerializedItem,
    apply_delete,
    apply_edit,
    build_new_resource,
    format_time_range,
    parse_collection_url,
    parse_resource_components,
    require_non_empty_etag,
    resolve_resource_url,
    select_component,
    validate_etag_arg,
    validate_uid,
)
from icaldav.engine.validation import extract_calendar_uid
from icaldav.protocol import ICalComponent, ICalParam

__all__ = ["CalDavCalendar", "CalendarItem", "FreeBusyPeriod", "parse_free_busy"]

_ComponentT = TypeVar("_ComponentT", Event, Todo, Journal)


@dataclass(frozen=True)
class CalendarItem(Generic[_ComponentT]):
    """A typed `ical` component paired with its resource URL and ETag."""

    href: str
    etag: str
    item: _ComponentT


@dataclass(frozen=True, order=True)
class FreeBusyPeriod:
    """A single UTC free/busy interval parsed from a `VFREEBUSY` response."""

    start: datetime
    end: datetime
    free_busy_type: FreeBusyType = FreeBusyType.BUSY

    @property
    def is_busy(self) -> bool:
        """Return True unless this interval is explicitly marked `FREE`."""
        return self.free_busy_type != FreeBusyType.FREE


def _parse_fbtype_value(raw: str) -> FreeBusyType:
    """Parse an `FBTYPE` value, defaulting blank or invalid tokens to `BUSY` (RFC 5545 §3.2.9)."""
    try:
        return FreeBusyType(raw.strip())
    except ValueError:
        return FreeBusyType.BUSY


def parse_free_busy(ics_data: str) -> list[FreeBusyPeriod]:
    """Parse a `VFREEBUSY` iCalendar payload into chronologically sorted UTC periods.

    Supports RFC 5545 `FREEBUSY` properties (`start/end` and `start/duration`
    forms, multiple comma-separated periods per line, and standard or `x-name` /
    `iana-token` `FBTYPE` values) and tolerates legacy servers (such as older
    Radicale releases) that emit one `VFREEBUSY` per interval with
    `DTSTART`/`DTEND`/`FBTYPE` properties.

    Raises:
        CalDavError: If `ics_data` is not valid iCalendar or contains a malformed period.
    """
    if not ics_data.strip():
        return []
    try:
        calendar = IcsCalendarStream.calendar_from_ics(ics_data)
    except (CalendarError, ValueError) as err:
        raise CalDavError(f"Invalid VFREEBUSY payload: {err}") from err

    periods: list[FreeBusyPeriod] = []
    for fb in calendar.freebusy:
        if fb.freebusy:
            for period in fb.freebusy:
                periods.append(
                    FreeBusyPeriod(
                        start=period.start.astimezone(UTC),
                        end=period.end_value.astimezone(UTC),
                        free_busy_type=period.free_busy_type or FreeBusyType.BUSY,
                    )
                )
            continue

        # Standard RFC 4791 §7.10 empty responses carry DTSTART/DTEND without an FBTYPE
        # property to describe the queried window; require FBTYPE for legacy quirks.
        fbtype_extra = next(
            (extra for extra in fb.extras if extra.name.upper() == ICalParam.FBTYPE),
            None,
        )
        if (
            fbtype_extra is not None
            and fb.start_datetime is not None
            and fb.end_datetime is not None
        ):
            periods.append(
                FreeBusyPeriod(
                    start=fb.start_datetime,
                    end=fb.end_datetime,
                    free_busy_type=_parse_fbtype_value(fbtype_extra.value),
                )
            )

    periods.sort()
    return periods


class CalDavCalendar:
    """Stateless high-level CalDAV helper bound to one remote calendar collection.

    Every read (`list_*`, `get_*`, `free_busy_query`) and write (`add_*`, `edit_*`, `delete_*`)
    issues live CalDAV requests against the server without maintaining a local
    cache. For local-first reads, offline `ical` timeline queries, and
    write-through sync, use `SyncedCalDavCalendar`.
    """

    def __init__(self, client: CalDavClient, collection_url: str) -> None:
        """Bind a stateless helper to `client` and `collection_url`."""
        normalized_url, origin, collection_path = parse_collection_url(collection_url)
        self.client = client
        self.collection_url = normalized_url
        self._origin = origin
        self._collection_path = collection_path

    def _resolve_resource_url(self, raw_href: str) -> str:
        return resolve_resource_url(
            self.collection_url, self._origin, self._collection_path, raw_href
        )

    def _new_resource_url(self) -> str:
        return f"{self.collection_url}{uuid.uuid4()}.ics"

    async def free_busy_query(
        self, start: datetime, end: datetime
    ) -> list[FreeBusyPeriod]:
        """Run a live CalDAV `free-busy-query` REPORT over `[start, end)` and return typed UTC periods."""
        time_start, time_end = format_time_range(start, end)
        assert time_start is not None and time_end is not None
        ics_data = await self.client.free_busy_query(
            self.collection_url, time_start=time_start, time_end=time_end
        )
        return parse_free_busy(ics_data)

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
        clean_uid = validate_uid(uid)
        resources = await self.client.calendar_query(
            self.collection_url, component=component_type, uid=clean_uid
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
        clean_uid = validate_uid(uid)
        caller_etag = validate_etag_arg(etag)
        if href is not None:
            url = self._resolve_resource_url(href)
            try:
                ics_data, fetched_etag = await self.client.get_resource(url)
            except aiohttp.ClientResponseError as err:
                if err.status == 404:
                    raise CalDavNotFoundError(f"Resource {url!r} not found") from err
                raise
        else:
            found = await self._fetch_by_uid(component_type, clean_uid)
            if found is None:
                raise CalDavNotFoundError(
                    f"{component_type} with UID {clean_uid!r} not found"
                )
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

    async def _put_item(
        self,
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
        return CalendarItem(href=url, etag=returned_etag, item=built.item)

    async def _add_item(
        self, component_type: MutableComponentType, item: _ComponentT
    ) -> CalendarItem[_ComponentT]:
        return await self._put_item(
            self._new_resource_url(),
            build_new_resource(component_type, item),
            if_none_match="*",
        )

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
        target = committed.split if committed.split is not None else committed.primary
        return CalendarItem(href=target.url, etag=target.etag, item=target.item)

    async def _delete_resource_checked(self, url: str, etag: str) -> None:
        try:
            await self.client.delete_resource(url, etag=etag)
        except aiohttp.ClientResponseError as err:
            if err.status == 404:
                raise CalDavNotFoundError(f"Resource {url!r} not found") from err
            raise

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
            await self._delete_resource_checked(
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
            await self._delete_resource_checked(target_url, target_etag)
            return

        await self.client.put_resource(target_url, updated_ics, etag=target_etag)

    async def list_events(
        self, *, start: datetime | None = None, end: datetime | None = None
    ) -> list[CalendarItem[Event]]:
        """List `VEVENT` items from the remote server, optionally filtered by UTC time range."""
        return await self._list_items(ICalComponent.VEVENT, start=start, end=end)

    async def get_event(
        self, uid: str, *, recurrence_id: str | None = None
    ) -> CalendarItem[Event] | None:
        """Fetch a `VEVENT` by `uid` (and optional `recurrence_id`) from the server."""
        return await self._get_item(
            ICalComponent.VEVENT, uid, recurrence_id=recurrence_id
        )

    async def add_event(self, event: Event) -> CalendarItem[Event]:
        """Create a new `VEVENT` resource with `If-None-Match: *`."""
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
        """Update an existing `VEVENT` (pass a minimal patch `Event` with fresh default `dtstamp`/`uid`)."""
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
        """Delete a `VEVENT`, a single occurrence (`recurrence_id`), or `THIS_AND_FUTURE`."""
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
        """List `VTODO` items from the remote server, optionally filtered by UTC time range."""
        return await self._list_items(ICalComponent.VTODO, start=start, end=end)

    async def get_todo(
        self, uid: str, *, recurrence_id: str | None = None
    ) -> CalendarItem[Todo] | None:
        """Fetch a `VTODO` by `uid` (and optional `recurrence_id`) from the server."""
        return await self._get_item(
            ICalComponent.VTODO, uid, recurrence_id=recurrence_id
        )

    async def add_todo(self, todo: Todo) -> CalendarItem[Todo]:
        """Create a new `VTODO` resource with `If-None-Match: *`."""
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
        """Update an existing `VTODO` (pass a minimal patch `Todo` with fresh default `dtstamp`/`uid`)."""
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
        """Delete a `VTODO`, a single occurrence (`recurrence_id`), or `THIS_AND_FUTURE`."""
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
        """List `VJOURNAL` items from the remote server, optionally filtered by UTC time range."""
        return await self._list_items(ICalComponent.VJOURNAL, start=start, end=end)

    async def get_journal(
        self, uid: str, *, recurrence_id: str | None = None
    ) -> CalendarItem[Journal] | None:
        """Fetch a `VJOURNAL` by `uid` (and optional `recurrence_id`) from the server."""
        return await self._get_item(
            ICalComponent.VJOURNAL, uid, recurrence_id=recurrence_id
        )

    async def add_journal(self, journal: Journal) -> CalendarItem[Journal]:
        """Create a new `VJOURNAL` resource with `If-None-Match: *`."""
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
        """Update an existing `VJOURNAL` (pass a minimal patch `Journal` with fresh default `dtstamp`/`uid`)."""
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
        """Delete a `VJOURNAL`, a single occurrence (`recurrence_id`), or `THIS_AND_FUTURE`."""
        await self._delete_recur_item(
            ICalComponent.VJOURNAL,
            uid,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
            href=href,
            etag=etag,
        )
