"""Loopback and unit tests for stateless `CalDavCalendar` helpers."""

from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta, timezone
from unittest.mock import patch
from zoneinfo import ZoneInfo

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from ical.event import Event, EventStatus
from ical.journal import Journal
from ical.todo import Todo, TodoStatus
from ical.types import Range, Recur
from ical.types.period import FreeBusyType

from icaldav.client.calendar import (
    CalDavCalendar,
    CalendarItem,
    FreeBusyPeriod,
    parse_free_busy,
)
from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import (
    CalDavError,
    CalDavNeedPrivilegesError,
    CalDavNotFoundError,
    CalDavPreconditionError,
)
from icaldav.client.resources import (
    build_new_resource,
    parse_resource_components,
    resolve_resource_url,
)
from icaldav.protocol import ICalComponent
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.types import CollectionKind
from icaldav.webdav.client.transport import RetryPolicy
from tests.client.conftest import ClientLoopback

NY_TZ = ZoneInfo("America/New_York")


@dataclass
class CalendarHarness:
    client: CalDavClient
    cal: CalDavCalendar
    server_store: MemoryStore
    collection_url: str


@pytest.fixture
def harness(loopback: ClientLoopback) -> CalendarHarness:
    return CalendarHarness(
        client=loopback.client,
        cal=CalDavCalendar(loopback.client, loopback.collection_url),
        server_store=loopback.server_store,
        collection_url=loopback.collection_url,
    )


async def test_event_crud_roundtrip_and_vtimezone(harness: CalendarHarness) -> None:
    """Create, list, edit, conditionally reject stale ETag, and delete a VEVENT."""
    start = datetime(2026, 6, 1, 10, 0, tzinfo=NY_TZ)
    created = await harness.cal.add_event(
        Event(
            uid="ev-1",
            summary="Short",
            start=start,
            end=start + timedelta(hours=1),
        )
    )
    assert isinstance(created, CalendarItem)
    assert CalendarItem.__module__ == "icaldav.client.calendar"
    assert created.href.startswith(harness.collection_url)
    assert created.etag != ""

    raw_ics, _ = await harness.client.get_resource(created.href)
    assert "BEGIN:VTIMEZONE" in raw_ics
    assert "TZID:America/New_York" in raw_ics

    listed = await harness.cal.list_events(
        start=datetime(2026, 6, 1, 0, 0, tzinfo=UTC),
        end=datetime(2026, 6, 3, 0, 0, tzinfo=UTC),
    )
    assert [item.item.uid for item in listed] == ["ev-1"]

    updated = await harness.cal.edit_event(
        "ev-1", Event(summary="Short Updated"), href=created.href, etag=created.etag
    )
    assert updated.item.summary == "Short Updated"
    assert updated.item.sequence == 1
    assert updated.etag != created.etag

    with pytest.raises(CalDavPreconditionError) as exc_info:
        await harness.cal.edit_event(
            "ev-1", Event(summary="Stale"), href=created.href, etag=created.etag
        )
    assert exc_info.value.status == 412

    await harness.cal.delete_event("ev-1", href=updated.href, etag=updated.etag)
    assert await harness.cal.list_events() == []


async def test_get_event_matches_exact_uid_not_substring(
    harness: CalendarHarness,
) -> None:
    """get_event ignores substring UID matches returned by RFC 4791 text-match."""
    start = datetime(2026, 6, 1, 10, 0, tzinfo=UTC)
    ev_short = await harness.cal.add_event(
        Event(uid="ev-1", summary="Short", start=start, end=start + timedelta(hours=1))
    )
    await harness.cal.add_event(
        Event(uid="ev-100", summary="Long", start=start, end=start + timedelta(hours=1))
    )

    fetched = await harness.cal.get_event("ev-1")
    assert fetched is not None
    assert fetched.href == ev_short.href
    assert fetched.item.uid == "ev-1"
    assert await harness.cal.get_event("missing-uid") is None


async def test_event_single_instance_override_and_delete(
    harness: CalendarHarness,
) -> None:
    """Editing a single recurring instance forks an override matched across TZ formats."""
    start = datetime(2026, 6, 1, 9, 0, tzinfo=NY_TZ)
    created = await harness.cal.add_event(
        Event(
            uid="rec-1",
            summary="Weekly",
            start=start,
            end=start + timedelta(hours=1),
            rrule=Recur.from_rrule("FREQ=WEEKLY;COUNT=4"),
        )
    )
    edited = await harness.cal.edit_event(
        created.item.uid,
        Event(summary="Moved Week 2"),
        recurrence_id="20260608T130000Z",
        recurrence_range=Range.NONE,
    )
    assert edited.item.summary == "Moved Week 2"

    ov_utc = await harness.cal.get_event("rec-1", recurrence_id="20260608T130000Z")
    ov_ny = await harness.cal.get_event(
        "rec-1", recurrence_id="TZID=America/New_York:20260608T090000"
    )
    assert ov_utc is not None
    assert ov_ny is not None
    assert ov_utc.item.summary == "Moved Week 2"
    assert ov_ny.item.summary == "Moved Week 2"

    listed = await harness.cal.list_events()
    assert len(listed) == 2
    assert {item.href for item in listed} == {created.href}
    assert {item.etag for item in listed} == {edited.etag}

    await harness.cal.delete_event("rec-1", recurrence_id="20260615T130000Z")
    master = await harness.cal.get_event("rec-1")
    assert master is not None
    assert len(master.item.exdate) == 1


async def test_get_event_custom_embedded_vtimezone_recurrence_id(
    harness: CalendarHarness,
) -> None:
    """get_event resolves RECURRENCE-ID inline TZIDs against embedded VTIMEZONEs."""
    custom_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
        "BEGIN:VTIMEZONE\r\nTZID:Custom/MyZone\r\nBEGIN:STANDARD\r\n"
        "DTSTART:19700101T000000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0200\r\n"
        "END:STANDARD\r\nEND:VTIMEZONE\r\n"
        "BEGIN:VEVENT\r\nUID:custom-1\r\nDTSTAMP:20260601T080000Z\r\n"
        "DTSTART;TZID=Custom/MyZone:20260601T100000\r\nDURATION:PT1H\r\n"
        "RRULE:FREQ=DAILY;COUNT=3\r\nSUMMARY:Master\r\nEND:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:custom-1\r\nDTSTAMP:20260601T080000Z\r\n"
        "RECURRENCE-ID;TZID=Custom/MyZone:20260602T100000\r\n"
        "DTSTART;TZID=Custom/MyZone:20260602T110000\r\nDURATION:PT1H\r\n"
        "SUMMARY:Custom Override\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    await harness.client.put_resource(f"{harness.collection_url}custom.ics", custom_ics)
    ov = await harness.cal.get_event(
        "custom-1", recurrence_id="TZID=Custom/MyZone:20260602T100000"
    )
    assert ov is not None
    assert ov.item.summary == "Custom Override"


async def test_this_and_future_first_instance_edits_in_place(
    harness: CalendarHarness,
) -> None:
    """First-instance THIS_AND_FUTURE updates the original resource without splitting."""
    start = datetime(2026, 6, 1, 9, 0, tzinfo=UTC)
    created = await harness.cal.add_event(
        Event(
            uid="first-1",
            summary="Standup",
            start=start,
            end=start + timedelta(minutes=30),
            rrule=Recur.from_rrule("FREQ=WEEKLY;COUNT=5"),
        )
    )
    updated = await harness.cal.edit_event(
        "first-1",
        Event(summary="Standup v2"),
        recurrence_id="20260601T090000Z",
        recurrence_range=Range.THIS_AND_FUTURE,
    )
    assert updated.href == created.href
    assert updated.item.uid == "first-1"
    assert updated.item.summary == "Standup v2"


async def test_this_and_future_split_and_definite_412_rollback(
    harness: CalendarHarness,
) -> None:
    """THIS_AND_FUTURE splits into a second resource and rolls back on definite 412."""
    start = datetime(2026, 6, 1, 9, 0, tzinfo=UTC)
    created = await harness.cal.add_event(
        Event(
            uid="series-1",
            summary="Standup",
            start=start,
            end=start + timedelta(minutes=30),
            rrule=Recur.from_rrule("FREQ=WEEKLY;COUNT=5"),
        )
    )
    future = await harness.cal.edit_event(
        "series-1",
        Event(uid="series-2", summary="Standup New"),
        recurrence_id="20260615T090000Z",
        recurrence_range=Range.THIS_AND_FUTURE,
    )
    assert future.href != created.href
    assert future.item.uid == "series-2"
    orig = await harness.cal.get_event("series-1")
    assert orig is not None
    assert orig.item.rrule is not None
    assert orig.item.rrule.until is not None

    with pytest.raises(CalDavPreconditionError) as exc_info:
        await harness.cal.edit_event(
            "series-2",
            Event(uid="series-3", summary="Should Roll Back"),
            recurrence_id="20260622T090000Z",
            recurrence_range=Range.THIS_AND_FUTURE,
            href=future.href,
            etag="stale-etag",
        )
    assert exc_info.value.status == 412
    assert await harness.cal.get_event("series-3") is None


async def test_this_and_future_ambiguous_502_keeps_split_resource() -> None:
    """Ambiguous 5xx on the original PUT preserves the split resource to avoid data loss."""
    put_count = 0
    deleted: list[str] = []
    series_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
        "BEGIN:VEVENT\r\nUID:amb-1\r\nDTSTAMP:20260601T090000Z\r\n"
        "DTSTART:20260601T090000Z\r\nDTEND:20260601T093000Z\r\n"
        "RRULE:FREQ=WEEKLY;COUNT=5\r\nSUMMARY:Weekly\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )

    async def handle_get(request: web.Request) -> web.Response:
        return web.Response(
            text=series_ics,
            content_type="text/calendar",
            headers={"ETag": '"orig-1"'},
        )

    async def handle_put(request: web.Request) -> web.Response:
        nonlocal put_count
        put_count += 1
        if put_count == 1:
            return web.Response(status=201, headers={"ETag": '"split-1"'})
        return web.Response(status=502, text="Bad Gateway")

    async def handle_delete(request: web.Request) -> web.Response:
        deleted.append(request.path)
        return web.Response(status=204)

    app = web.Application()
    app.router.add_get("/work/orig.ics", handle_get)
    app.router.add_put("/work/{name}", handle_put)
    app.router.add_delete("/work/{name}", handle_delete)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/work/"))
        cal = CalDavCalendar(client, url)
        with pytest.raises(aiohttp.ClientResponseError) as exc_info:
            await cal.edit_event(
                "amb-1",
                Event(uid="amb-2", summary="Split"),
                recurrence_id="20260615T090000Z",
                recurrence_range=Range.THIS_AND_FUTURE,
                href=f"{url}orig.ics",
            )
    assert exc_info.value.status == 502
    assert deleted == []


async def test_this_and_future_retry_policy_412_keeps_split_resource() -> None:
    """When PUT retries are enabled, a 412 on original PUT skips rollback deletion."""
    put_count = 0
    deleted: list[str] = []
    series_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
        "BEGIN:VEVENT\r\nUID:ret-1\r\nDTSTAMP:20260601T090000Z\r\n"
        "DTSTART:20260601T090000Z\r\nDTEND:20260601T093000Z\r\n"
        "RRULE:FREQ=WEEKLY;COUNT=5\r\nSUMMARY:Weekly\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )

    async def handle_get(request: web.Request) -> web.Response:
        return web.Response(
            text=series_ics,
            content_type="text/calendar",
            headers={"ETag": '"orig-1"'},
        )

    async def handle_put(request: web.Request) -> web.Response:
        nonlocal put_count
        put_count += 1
        if put_count == 1:
            return web.Response(status=201, headers={"ETag": '"split-1"'})
        return web.Response(status=412, text="Precondition Failed")

    async def handle_delete(request: web.Request) -> web.Response:
        deleted.append(request.path)
        return web.Response(status=204)

    app = web.Application()
    app.router.add_get("/work/orig.ics", handle_get)
    app.router.add_put("/work/{name}", handle_put)
    app.router.add_delete("/work/{name}", handle_delete)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(
            session=test_client.session, retry_policy=RetryPolicy(max_retries=1)
        ) as client,
    ):
        url = str(server.make_url("/work/"))
        cal = CalDavCalendar(client, url)
        with pytest.raises(CalDavPreconditionError) as exc_info:
            await cal.edit_event(
                "ret-1",
                Event(uid="ret-2", summary="Split"),
                recurrence_id="20260615T090000Z",
                recurrence_range=Range.THIS_AND_FUTURE,
                href=f"{url}orig.ics",
            )
    assert exc_info.value.status == 412
    assert deleted == []


async def test_this_and_future_precondition_error_rolls_back_split_resource() -> None:
    """Definite 4xx <DAV:error> precondition rejection rolls back the split resource."""
    put_count = 0
    deleted: list[str] = []
    series_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
        "BEGIN:VEVENT\r\nUID:pre-1\r\nDTSTAMP:20260601T090000Z\r\n"
        "DTSTART:20260601T090000Z\r\nDTEND:20260601T093000Z\r\n"
        "RRULE:FREQ=WEEKLY;COUNT=5\r\nSUMMARY:Weekly\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    dav_error = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:error xmlns:D="DAV:"><D:need-privileges/></D:error>'
    )

    async def handle_get(request: web.Request) -> web.Response:
        return web.Response(
            text=series_ics,
            content_type="text/calendar",
            headers={"ETag": '"orig-1"'},
        )

    async def handle_put(request: web.Request) -> web.Response:
        nonlocal put_count
        put_count += 1
        if put_count == 1:
            return web.Response(status=201, headers={"ETag": '"split-1"'})
        return web.Response(status=403, text=dav_error, content_type="application/xml")

    async def handle_delete(request: web.Request) -> web.Response:
        deleted.append(request.path)
        return web.Response(status=204)

    app = web.Application()
    app.router.add_get("/work/orig.ics", handle_get)
    app.router.add_put("/work/{name}", handle_put)
    app.router.add_delete("/work/{name}", handle_delete)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/work/"))
        cal = CalDavCalendar(client, url)
        with pytest.raises(CalDavNeedPrivilegesError) as exc_info:
            await cal.edit_event(
                "pre-1",
                Event(uid="pre-2", summary="Split"),
                recurrence_id="20260615T090000Z",
                recurrence_range=Range.THIS_AND_FUTURE,
                href=f"{url}orig.ics",
            )
    assert exc_info.value.status == 403
    assert len(deleted) == 1


async def test_todo_crud_preserves_undated_dtstart_and_sets_completed(
    harness: CalendarHarness,
) -> None:
    """VTODO creation preserves missing dtstart and editing status to COMPLETED sets completed."""
    created = await harness.cal.add_todo(Todo(uid="todo-1", summary="Buy milk"))
    assert created.item.dtstart is None
    assert created.item.sequence == 0
    assert created.item.created is not None

    updated = await harness.cal.edit_todo("todo-1", Todo(status=TodoStatus.COMPLETED))
    assert updated.item.status == TodoStatus.COMPLETED
    assert updated.item.completed is not None
    assert updated.item.sequence == 1
    assert [item.item.uid for item in await harness.cal.list_todos()] == ["todo-1"]

    await harness.cal.delete_todo("todo-1")
    assert await harness.cal.get_todo("todo-1") is None


def test_build_new_resource_normalizes_stamps_to_utc() -> None:
    """DTSTAMP, CREATED, and COMPLETED are normalized to UTC Z per RFC 5545."""
    ny_stamp = datetime(2026, 6, 1, 8, 0, tzinfo=NY_TZ)
    built = build_new_resource(
        ICalComponent.VTODO,
        Todo(
            uid="utc-1",
            summary="Done",
            dtstamp=ny_stamp,
            status=TodoStatus.COMPLETED,
        ),
    )
    assert "DTSTAMP:20260601T120000Z" in built.ics_data
    assert "CREATED:20260601T120000Z" in built.ics_data
    assert "COMPLETED:20260601T120000Z" in built.ics_data


async def test_journal_crud_and_partial_edit_preserves_sibling_override(
    harness: CalendarHarness,
) -> None:
    """VJOURNAL supports create with VTIMEZONE, partial edit preserving overrides, and delete."""
    created = await harness.cal.add_journal(
        Journal(
            uid="jrnl-1",
            summary="Daily Note",
            start=datetime(2026, 6, 1, 8, 0, tzinfo=NY_TZ),
        )
    )
    raw_ics, _ = await harness.client.get_resource(created.href)
    assert "BEGIN:VTIMEZONE" in raw_ics
    assert "TZID:America/New_York" in raw_ics

    override_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VJOURNAL\r\nUID:jrnl-rec\r\nDTSTAMP:20260601T080000Z\r\n"
        "DTSTART;VALUE=DATE:20260601\r\nRRULE:FREQ=DAILY;COUNT=3\r\n"
        "SUMMARY:Master\r\nEND:VJOURNAL\r\n"
        "BEGIN:VJOURNAL\r\nUID:jrnl-rec\r\nDTSTAMP:20260601T080000Z\r\n"
        "RECURRENCE-ID;VALUE=DATE:20260602\r\nDTSTART;VALUE=DATE:20260602\r\n"
        "SUMMARY:Override\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n"
    )
    await harness.client.put_resource(
        f"{harness.collection_url}jrnl-rec.ics", override_ics
    )

    updated = await harness.cal.edit_journal("jrnl-rec", Journal(summary="Master v2"))
    assert updated.item.summary == "Master v2"
    assert updated.item.sequence == 1

    ov = await harness.cal.get_journal("jrnl-rec", recurrence_id="20260602")
    assert ov is not None
    assert ov.item.summary == "Override"

    await harness.cal.delete_journal("jrnl-1", href=created.href, etag=created.etag)
    assert await harness.cal.get_journal("jrnl-1") is None


async def test_journal_recurring_override_edit_and_delete(
    harness: CalendarHarness,
) -> None:
    """VJOURNAL supports recurring single-instance edits and deletes via JournalStore."""
    created = await harness.cal.add_journal(
        Journal(
            uid="jrnl-recur",
            summary="Standup Notes",
            start=date(2026, 6, 1),
            rrule=Recur.from_rrule("FREQ=DAILY;COUNT=3"),
        )
    )
    edited = await harness.cal.edit_journal(
        "jrnl-recur",
        Journal(summary="Day 2 Special"),
        recurrence_id="20260602",
    )
    assert edited.item.summary == "Day 2 Special"
    assert edited.item.recurrence_id == "20260602"

    await harness.cal.delete_journal("jrnl-recur", recurrence_id="20260603")
    raw_ics, _ = await harness.client.get_resource(created.href)
    assert "EXDATE;VALUE=DATE:20260603" in raw_ics
    assert (
        await harness.cal.get_journal("jrnl-recur", recurrence_id="20260602")
        is not None
    )

    split = await harness.cal.edit_journal(
        "jrnl-recur",
        Journal(
            summary="Split Notes",
            start=datetime(2026, 6, 2, 10, 0, tzinfo=ZoneInfo("Europe/Berlin")),
            dtstamp=datetime(2026, 6, 1, 8, 0, tzinfo=NY_TZ),
        ),
        recurrence_id="20260602",
        recurrence_range=Range.THIS_AND_FUTURE,
    )
    assert split.item.uid != "jrnl-recur"
    split_ics, _ = await harness.client.get_resource(split.href)
    orig_ics, _ = await harness.client.get_resource(created.href)
    assert "TZID:Europe/Berlin" in split_ics
    assert "TZID:Europe/Berlin" not in orig_ics
    assert "DTSTAMP:20260601T120000Z" in split_ics
    assert "LAST-MODIFIED;TZID=" not in split_ics


async def test_store_errors_translated_to_caldav_error(
    harness: CalendarHarness,
) -> None:
    """StoreError from add/edit/delete (e.g. fixed-offset TZ or missing recurrence_id) maps to CalDavError."""
    fixed_tz = timezone(timedelta(hours=5))
    with pytest.raises(CalDavError):
        await harness.cal.add_todo(
            Todo(
                uid="bad-tz",
                summary="Bad TZ",
                dtstart=datetime(2026, 6, 1, 9, 0, tzinfo=fixed_tz),
            )
        )
    await harness.cal.add_event(
        Event(
            uid="ev-err",
            summary="Single",
            dtstart=datetime(2026, 6, 1, 9, 0, tzinfo=UTC),
            dtend=datetime(2026, 6, 1, 10, 0, tzinfo=UTC),
        )
    )
    with pytest.raises(CalDavError):
        await harness.cal.edit_event(
            "ev-err",
            Event(summary="Nope"),
            recurrence_id="20990101T090000Z",
        )
    with pytest.raises(CalDavError):
        await harness.cal.delete_event("ev-err", recurrence_id="20990101T090000Z")


@pytest.mark.parametrize(
    "bad_ics",
    [
        "BEGIN:VCALENDAR\r\nPRODID:-//T//EN\r\n"
        "BEGIN:VEVENT\r\nUID:m1\r\nDTSTART:20260601T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        "BEGIN:VCALENDAR\r\nVERSION:1.0\r\nPRODID:-//T//EN\r\n"
        "BEGIN:VEVENT\r\nUID:v1\r\nDTSTART:20260601T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nPRODID:-//T//EN\r\n"
        "BEGIN:VEVENT\r\nUID:m2\r\nDTSTART:20260601T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
        "BEGIN:VEVENT\r\nDTSTART:20260601T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
        "BEGIN:VEVENT\r\nUID:   \r\nDTSTART:20260601T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
        "BEGIN:VEVENT\r\nUID:a\r\nUID:b\r\nDTSTART:20260601T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
        "BEGIN:VEVENT\r\nUID:a\r\nDTSTART:20260601T090000Z\r\nEND:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:b\r\nDTSTART:20260602T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
        "BEGIN:VTIMEZONE\r\nTZID:Etc/UTC\r\n"
        "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\n"
        "END:VTIMEZONE\r\nEND:VCALENDAR\r\n",
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
        "BEGIN:X-CUSTOM\r\nUID:x1\r\nX-A:1\r\nEND:X-CUSTOM\r\nEND:VCALENDAR\r\n",
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
        "BEGIN:VEVENT\r\nUID:a\r\nDTSTART:20260601T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
        "BEGIN:VEVENT\r\nUID:a\r\nDTSTART:20260602T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
        "BEGIN:VEVENT\r\nUID:a\r\nDTSTART;TZID=America/New_York:20260601T090000\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n",
    ],
    ids=[
        "missing-version",
        "non-2-0-version",
        "with-method",
        "missing-uid",
        "whitespace-uid",
        "duplicate-uid",
        "mismatched-uids",
        "vtimezone-only",
        "top-level-x-custom",
        "multiple-vcalendars",
        "missing-vtimezone",
    ],
)
def test_parse_resource_components_enforces_rfc4791_object_rules(bad_ics: str) -> None:
    """Reject missing/non-2.0 VERSION, forbidden METHOD, invalid UIDs, and non-matching calendars."""
    with pytest.raises(CalDavError):
        parse_resource_components(bad_ics, ICalComponent.VEVENT)


async def test_weak_etag_refused_before_split(harness: CalendarHarness) -> None:
    """Reject weak ETags before creating a THIS_AND_FUTURE split resource."""
    start = datetime(2026, 6, 1, 9, 0, tzinfo=UTC)
    created = await harness.cal.add_event(
        Event(
            uid="weak-1",
            summary="Weekly",
            start=start,
            end=start + timedelta(hours=1),
            rrule=Recur.from_rrule("FREQ=WEEKLY;COUNT=3"),
        )
    )
    with pytest.raises(CalDavError, match="weak ETag"):
        await harness.cal.edit_event(
            "weak-1",
            Event(uid="weak-2", summary="Should Not Exist"),
            recurrence_id="20260608T090000Z",
            recurrence_range=Range.THIS_AND_FUTURE,
            href=created.href,
            etag='W/"abc"',
        )
    assert await harness.cal.get_event("weak-2") is None


async def test_empty_server_etag_refused_on_edit(harness: CalendarHarness) -> None:
    """Refuse unconditional overwrites when the server omits an ETag."""
    created = await harness.cal.add_event(
        Event(
            uid="no-etag",
            summary="Initial",
            start=date(2026, 6, 1),
            end=date(2026, 6, 2),
        )
    )
    raw_ics, _ = await harness.client.get_resource(created.href)
    with patch.object(harness.client, "get_resource", return_value=(raw_ics, "")):
        with pytest.raises(CalDavError, match="did not return an ETag"):
            await harness.cal.edit_event(
                "no-etag", Event(summary="Nope"), href=created.href
            )


async def test_edit_rejects_mismatched_component_type_and_uid(
    harness: CalendarHarness,
) -> None:
    """Reject wrong component types and mismatched href UIDs."""
    todo = await harness.cal.add_todo(Todo(uid="only-todo", summary="Task"))
    with pytest.raises(CalDavError, match="Expected VEVENT"):
        await harness.cal.edit_event(
            "only-todo", Event(summary="Wrong"), href=todo.href
        )

    ev = await harness.cal.add_event(
        Event(uid="ev-a", summary="A", start=date(2026, 6, 1), end=date(2026, 6, 2))
    )
    with pytest.raises(CalDavError, match="does not match expected"):
        await harness.cal.edit_event("ev-b", Event(summary="Wrong"), href=ev.href)


async def test_get_rejects_duplicate_uid_resources() -> None:
    """Fail loudly if a broken server returns multiple resources for the same UID."""
    dup_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
        "BEGIN:VEVENT\r\nUID:dup-1\r\nDTSTART:20260601T090000Z\r\n"
        "DTEND:20260601T100000Z\r\nSUMMARY:Dup\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )

    async def handle_report(request: web.Request) -> web.Response:
        xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            "<D:response><D:href>/work/a.ics</D:href>"
            '<D:propstat><D:prop><D:getetag>"e1"</D:getetag>'
            f"<C:calendar-data>{dup_ics}</C:calendar-data></D:prop>"
            "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
            "<D:response><D:href>/work/b.ics</D:href>"
            '<D:propstat><D:prop><D:getetag>"e2"</D:getetag>'
            f"<C:calendar-data>{dup_ics}</C:calendar-data></D:prop>"
            "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
            "</D:multistatus>"
        )
        return web.Response(status=207, text=xml, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        cal = CalDavCalendar(client, str(server.make_url("/work/")))
        with pytest.raises(CalDavError, match="Multiple VEVENT resources"):
            await cal.get_event("dup-1")


@pytest.mark.parametrize("bad_etag", ["", "  ", "*"])
async def test_edit_rejects_invalid_caller_etag(
    harness: CalendarHarness, bad_etag: str
) -> None:
    """Reject empty, whitespace-only, and wildcard '*' caller-supplied ETags."""
    with pytest.raises(ValueError, match="etag"):
        await harness.cal.edit_event("part-1", Event(summary="Bad"), etag=bad_etag)


async def test_href_and_etag_partial_variants(harness: CalendarHarness) -> None:
    """Support href-only and etag-only overrides on edit."""
    ev = await harness.cal.add_event(
        Event(
            uid="part-1",
            summary="Initial",
            start=date(2026, 6, 1),
            end=date(2026, 6, 2),
        )
    )
    updated = await harness.cal.edit_event(
        "part-1", Event(summary="Href Only"), href=ev.href
    )
    assert updated.item.summary == "Href Only"

    updated2 = await harness.cal.edit_event(
        "part-1", Event(summary="Etag Only"), etag=updated.etag
    )
    assert updated2.item.summary == "Etag Only"


async def test_relative_collection_url_roundtrip() -> None:
    """Support relative collection URLs with aiohttp ClientSession(base_url=...)."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    async with (
        TestServer(app) as server,
        aiohttp.ClientSession(base_url=server.make_url("/")) as session,
        CalDavClient(session=session) as client,
    ):
        cal = CalDavCalendar(client, "/work")
        assert cal.collection_url == "/work/"
        created = await cal.add_event(
            Event(
                uid="rel-1",
                summary="Relative",
                start=date(2026, 6, 1),
                end=date(2026, 6, 2),
            )
        )
        assert created.href.startswith("/work/")
        fetched = await cal.get_event("rel-1")
        assert fetched is not None
        assert fetched.href == created.href


@pytest.mark.parametrize(
    "bad_href",
    [
        "https://evil.example/work/x.ics",
        "//evil.example/work/x.ics",
        "/other/x.ics",
        "/work/../other/x.ics",
        "/work/../work/x.ics",
        "/work/./x.ics",
        "/work/%2e%2e",
        "/work/a%2fb.ics",
        "/work/a%ZZb.ics",
        "/work/a%00b.ics",
        "/work/x.ics?a=1",
        "/work/x.ics#frag",
    ],
)
def test_resolve_resource_url_rejects_unsafe_hrefs(bad_href: str) -> None:
    """Reject cross-origin, escaping, dot-segment, encoded-separator, and bad-escape hrefs."""
    with pytest.raises(CalDavError):
        resolve_resource_url("/work/", None, "/work/", bad_href)


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "ftp://example.com/work/",
        "https://user:pass@example.com/work/",
        "https://example.com/work/?a=1",
        "https://example.com/work/#frag",
        "https://example.com/work/../other/",
        "https://example.com/work/%2e%2e/",
        "https://example.com/work/%2f/",
        "https://example.com/work\\evil/",
    ],
)
def test_collection_url_validation(bad_url: str) -> None:
    """CalDavCalendar rejects malformed or unsafe collection URLs."""
    with pytest.raises(ValueError):
        CalDavCalendar(CalDavClient(), bad_url)


def test_collection_url_normalizes_host_and_default_port() -> None:
    """Normalize host casing and strip default HTTPS port in collection_url."""
    cal = CalDavCalendar(CalDavClient(), "HTTPS://EXAMPLE.COM:443/work")
    assert cal.collection_url == "https://example.com/work/"


@pytest.mark.parametrize(
    ("start", "end"),
    [
        (datetime.fromisoformat("2026-06-01T10:00:00"), None),
        (None, datetime.fromisoformat("2026-06-01T10:00:00")),
        (
            datetime(2026, 6, 2, 10, 0, tzinfo=UTC),
            datetime(2026, 6, 1, 10, 0, tzinfo=UTC),
        ),
        (
            datetime(2026, 6, 1, 10, 0, tzinfo=UTC),
            datetime(2026, 6, 1, 10, 0, tzinfo=UTC),
        ),
    ],
)
async def test_list_events_rejects_invalid_time_range(
    harness: CalendarHarness, start: datetime | None, end: datetime | None
) -> None:
    """list_events rejects naive datetimes and inverted/empty [start, end) ranges."""
    with pytest.raises(ValueError):
        await harness.cal.list_events(start=start, end=end)


async def test_absolute_collection_rejects_cross_origin_server_href() -> None:
    """Absolute collection URL rejects a server-returned cross-origin href in REPORT."""

    async def handle_report(request: web.Request) -> web.Response:
        xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            "<D:response><D:href>https://evil.example/work/x.ics</D:href>"
            '<D:propstat><D:prop><D:getetag>"e1"</D:getetag>'
            "<C:calendar-data>BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n"
            "BEGIN:VEVENT\r\nUID:x\r\nDTSTART:20260601T090000Z\r\n"
            "DTEND:20260601T100000Z\r\nSUMMARY:Evil\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            "</C:calendar-data></D:prop><D:status>HTTP/1.1 200 OK</D:status>"
            "</D:propstat></D:response></D:multistatus>"
        )
        return web.Response(status=207, text=xml, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        cal = CalDavCalendar(client, str(server.make_url("/work/")))
        with pytest.raises(CalDavError, match="outside collection origin"):
            await cal.list_events()


async def test_stateless_edit_and_delete_missing_targets_raise_not_found(
    harness: CalendarHarness,
) -> None:
    """Stateless edit_event/delete_event raise CalDavNotFoundError on missing UID or 404 href."""
    missing_href = f"{harness.collection_url}missing.ics"
    with pytest.raises(CalDavNotFoundError, match="missing-uid"):
        await harness.cal.edit_event(
            "missing-uid", Event(uid="missing-uid", summary="Updated")
        )
    with pytest.raises(CalDavNotFoundError, match="missing.ics"):
        await harness.cal.edit_event(
            "missing-uid",
            Event(uid="missing-uid", summary="Updated"),
            href=missing_href,
        )
    with pytest.raises(CalDavNotFoundError, match="missing-uid"):
        await harness.cal.delete_event("missing-uid")
    with pytest.raises(CalDavNotFoundError, match="missing.ics"):
        await harness.cal.delete_event("missing-uid", href=missing_href, etag='"e1"')


async def test_stateless_edit_and_delete_propagate_non_404_http_errors() -> None:
    """Non-404 HTTP errors (e.g. 500) propagate as ClientResponseError, not CalDavNotFoundError."""

    async def boom(_req: web.Request) -> web.Response:
        return web.Response(status=500, text="Server Error")

    app = web.Application()
    app.router.add_get("/work/{name}", boom)
    app.router.add_delete("/work/{name}", boom)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/work/"))
        cal = CalDavCalendar(client, url)
        with pytest.raises(aiohttp.ClientResponseError) as get_err:
            await cal.edit_event(
                "u1", Event(uid="u1", summary="X"), href=f"{url}ev.ics"
            )
        assert get_err.value.status == 500

        with pytest.raises(aiohttp.ClientResponseError) as del_err:
            await cal.delete_event("u1", href=f"{url}ev.ics", etag='"e1"')
        assert del_err.value.status == 500


def _vcal(body: str) -> str:
    return f"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n{body}END:VCALENDAR\r\n"


def test_parse_free_busy_start_end_duration_and_multi_period_lines() -> None:
    """parse_free_busy handles start/end, start/duration, comma-separated, and folded lines."""
    ics = _vcal(
        "BEGIN:VFREEBUSY\r\n"
        "UID:fb-1\r\n"
        "DTSTAMP:20270101T000000Z\r\n"
        "DTSTART:20270101T080000Z\r\n"
        "DTEND:20270103T180000Z\r\n"
        "FREEBUSY;FBTYPE=BUSY-UNAVAILABLE:20270101T140000Z/20270101T150000Z,\r\n"
        " 20270101T160000Z/PT1H\r\n"
        "FREEBUSY:20270101T090000Z/PT1H30M,20270101T110000Z/+PT45M\r\n"
        "FREEBUSY:20270102T000000Z/P1D\r\n"
        "END:VFREEBUSY\r\n"
    )

    assert parse_free_busy(ics) == [
        FreeBusyPeriod(
            datetime(2027, 1, 1, 9, 0, tzinfo=UTC),
            datetime(2027, 1, 1, 10, 30, tzinfo=UTC),
            FreeBusyType.BUSY,
        ),
        FreeBusyPeriod(
            datetime(2027, 1, 1, 11, 0, tzinfo=UTC),
            datetime(2027, 1, 1, 11, 45, tzinfo=UTC),
            FreeBusyType.BUSY,
        ),
        FreeBusyPeriod(
            datetime(2027, 1, 1, 14, 0, tzinfo=UTC),
            datetime(2027, 1, 1, 15, 0, tzinfo=UTC),
            FreeBusyType.BUSY_UNAVAILABLE,
        ),
        FreeBusyPeriod(
            datetime(2027, 1, 1, 16, 0, tzinfo=UTC),
            datetime(2027, 1, 1, 17, 0, tzinfo=UTC),
            FreeBusyType.BUSY_UNAVAILABLE,
        ),
        FreeBusyPeriod(
            datetime(2027, 1, 2, 0, 0, tzinfo=UTC),
            datetime(2027, 1, 3, 0, 0, tzinfo=UTC),
            FreeBusyType.BUSY,
        ),
    ]


@pytest.mark.parametrize(
    ("fbtype_param", "expected_type", "expected_busy"),
    [
        ("", FreeBusyType.BUSY, True),
        (";FBTYPE=FREE", FreeBusyType.FREE, False),
        (";FBTYPE=BUSY", FreeBusyType.BUSY, True),
        (";FBTYPE=BUSY-TENTATIVE", FreeBusyType.BUSY_TENTATIVE, True),
        (";FBTYPE=BUSY-UNAVAILABLE", FreeBusyType.BUSY_UNAVAILABLE, True),
        (";fbtype=busy-tentative", FreeBusyType.BUSY_TENTATIVE, True),
        (";FBTYPE=X-CUSTOM-BUSY", FreeBusyType("X-CUSTOM-BUSY"), True),
        (";FBTYPE=OUT-OF-OFFICE", FreeBusyType("OUT-OF-OFFICE"), True),
    ],
)
def test_parse_free_busy_fbtype_variants(
    fbtype_param: str, expected_type: FreeBusyType, expected_busy: bool
) -> None:
    """Known and x-name/iana-token FBTYPEs parse cleanly; unknown types are treated as busy."""
    ics = _vcal(
        f"BEGIN:VFREEBUSY\r\nFREEBUSY{fbtype_param}:20270101T100000Z/PT1H\r\nEND:VFREEBUSY\r\n"
    )
    periods = parse_free_busy(ics)
    assert periods == [
        FreeBusyPeriod(
            datetime(2027, 1, 1, 10, 0, tzinfo=UTC),
            datetime(2027, 1, 1, 11, 0, tzinfo=UTC),
            expected_type,
        )
    ]
    assert periods[0].is_busy is expected_busy


@pytest.mark.parametrize(
    "ics",
    [
        "",
        "   \r\n\t ",
        _vcal(""),
        _vcal(
            "BEGIN:VFREEBUSY\r\n"
            "DTSTAMP:20270101T000000Z\r\n"
            "DTSTART:20270101T080000Z\r\n"
            "DTEND:20270101T180000Z\r\n"
            "END:VFREEBUSY\r\n"
        ),
    ],
    ids=["empty", "whitespace", "no-vfreebusy", "empty-rfc4791-vfreebusy"],
)
def test_parse_free_busy_empty_responses(ics: str) -> None:
    """Empty payloads and standard RFC 4791 §7.10 empty VFREEBUSY responses return []."""
    assert parse_free_busy(ics) == []


def test_parse_free_busy_radicale_per_occurrence_quirk() -> None:
    """Tolerate legacy servers emitting one VFREEBUSY per occurrence with DTSTART/DTEND/FBTYPE."""
    ics = _vcal(
        "BEGIN:VFREEBUSY\r\n"
        "DTSTART:20270101T140000Z\r\n"
        "DTEND:20270101T150000Z\r\n"
        "FBTYPE:BUSY-TENTATIVE\r\n"
        "END:VFREEBUSY\r\n"
        "BEGIN:VFREEBUSY\r\n"
        "DTSTART:20270101T090000Z\r\n"
        "DTEND:20270101T100000Z\r\n"
        "FBTYPE:X-RADICALE\r\n"
        "END:VFREEBUSY\r\n"
        "BEGIN:VFREEBUSY\r\n"
        "DTSTART:20270101T100000Z\r\n"
        "DTEND:20270101T110000Z\r\n"
        "FBTYPE:FREE\r\n"
        "END:VFREEBUSY\r\n"
    )
    periods = parse_free_busy(ics)
    assert periods == [
        FreeBusyPeriod(
            datetime(2027, 1, 1, 9, 0, tzinfo=UTC),
            datetime(2027, 1, 1, 10, 0, tzinfo=UTC),
            FreeBusyType("X-RADICALE"),
        ),
        FreeBusyPeriod(
            datetime(2027, 1, 1, 10, 0, tzinfo=UTC),
            datetime(2027, 1, 1, 11, 0, tzinfo=UTC),
            FreeBusyType.FREE,
        ),
        FreeBusyPeriod(
            datetime(2027, 1, 1, 14, 0, tzinfo=UTC),
            datetime(2027, 1, 1, 15, 0, tzinfo=UTC),
            FreeBusyType.BUSY_TENTATIVE,
        ),
    ]
    assert [p.is_busy for p in periods] == [True, False, True]


@pytest.mark.parametrize(
    "ics",
    [
        "not valid icalendar at all",
        _vcal("BEGIN:VFREEBUSY\r\nFREEBUSY:not-a-period\r\nEND:VFREEBUSY\r\n"),
        _vcal(
            "BEGIN:VFREEBUSY\r\nFREEBUSY:20270101T110000Z/20270101T100000Z\r\nEND:VFREEBUSY\r\n"
        ),
        _vcal(
            "BEGIN:VFREEBUSY\r\nFREEBUSY:20270101T110000Z/-PT1H\r\nEND:VFREEBUSY\r\n"
        ),
    ],
    ids=["invalid-ics", "malformed-period", "inverted-end", "negative-duration"],
)
def test_parse_free_busy_rejects_invalid_payloads(ics: str) -> None:
    """Invalid iCalendar or malformed FREEBUSY periods raise CalDavError."""
    with pytest.raises(CalDavError):
        parse_free_busy(ics)


async def test_free_busy_query_roundtrip(harness: CalendarHarness) -> None:
    """free_busy_query returns typed UTC periods for opaque confirmed and tentative events."""
    window_start = datetime(2026, 6, 1, 8, 0, tzinfo=NY_TZ)
    window_end = datetime(2026, 6, 1, 18, 0, tzinfo=NY_TZ)

    assert await harness.cal.free_busy_query(window_start, window_end) == []

    await harness.cal.add_event(
        Event(
            uid="fb-busy",
            summary="Confirmed",
            start=datetime(2026, 6, 1, 14, 0, tzinfo=UTC),
            end=datetime(2026, 6, 1, 15, 0, tzinfo=UTC),
        )
    )
    await harness.cal.add_event(
        Event(
            uid="fb-tentative",
            summary="Maybe",
            start=datetime(2026, 6, 1, 16, 0, tzinfo=UTC),
            end=datetime(2026, 6, 1, 17, 0, tzinfo=UTC),
            status=EventStatus.TENTATIVE,
        )
    )
    await harness.cal.add_event(
        Event(
            uid="fb-transparent",
            summary="Free Note",
            start=datetime(2026, 6, 1, 18, 0, tzinfo=UTC),
            end=datetime(2026, 6, 1, 19, 0, tzinfo=UTC),
            transparency="TRANSPARENT",
        )
    )

    periods = await harness.cal.free_busy_query(window_start, window_end)
    assert periods == [
        FreeBusyPeriod(
            start=datetime(2026, 6, 1, 14, 0, tzinfo=UTC),
            end=datetime(2026, 6, 1, 15, 0, tzinfo=UTC),
            free_busy_type=FreeBusyType.BUSY,
        ),
        FreeBusyPeriod(
            start=datetime(2026, 6, 1, 16, 0, tzinfo=UTC),
            end=datetime(2026, 6, 1, 17, 0, tzinfo=UTC),
            free_busy_type=FreeBusyType.BUSY_TENTATIVE,
        ),
    ]


@pytest.mark.parametrize(
    ("start", "end"),
    [
        (
            datetime.fromisoformat("2026-06-01T09:00:00"),
            datetime(2026, 6, 1, 10, 0, tzinfo=UTC),
        ),
        (
            datetime(2026, 6, 1, 9, 0, tzinfo=UTC),
            datetime.fromisoformat("2026-06-01T10:00:00"),
        ),
        (
            datetime(2026, 6, 1, 10, 0, tzinfo=UTC),
            datetime(2026, 6, 1, 10, 0, tzinfo=UTC),
        ),
        (
            datetime(2026, 6, 1, 11, 0, tzinfo=UTC),
            datetime(2026, 6, 1, 10, 0, tzinfo=UTC),
        ),
    ],
)
async def test_free_busy_query_rejects_invalid_bounds(
    harness: CalendarHarness, start: datetime, end: datetime
) -> None:
    """free_busy_query rejects naive datetimes and empty or inverted [start, end) ranges."""
    with pytest.raises(ValueError):
        await harness.cal.free_busy_query(start, end)
