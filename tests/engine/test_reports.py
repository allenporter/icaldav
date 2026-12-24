"""Unit tests for CalDAV and WebDAV REPORT evaluation functions."""

import asyncio
import threading
from unittest.mock import AsyncMock

import pytest

from icaldav.engine.filter import CompFilter, ExpansionLimitError, TimeRange
from icaldav.engine.models import (
    CalendarMultigetQuery,
    CalendarQuery,
    FreeBusyQuery,
    SyncCollectionQuery,
)
from icaldav.engine.reports import (
    evaluate_calendar_multiget,
    evaluate_calendar_query,
    evaluate_free_busy_collections,
    evaluate_free_busy_query,
    evaluate_sync_collection,
)
from icaldav.store.memory import MemoryStore
from icaldav.store.types import (
    CalendarResource,
    CollectionPath,
    PropertyTag,
    ResourcePath,
)
from icaldav.xml.namespaces import CALDAV

SAMPLE_VEVENT = """BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:evt-1
DTSTART:20260810T100000Z
DTEND:20260810T110000Z
SUMMARY:Meeting 1
END:VEVENT
END:VCALENDAR"""


async def test_evaluate_sync_collection() -> None:
    """Test sync-collection evaluation returns active resources and tombstones."""
    store = MemoryStore()
    await store.create_collection("/work")

    init_res = await evaluate_sync_collection(
        store, CollectionPath("/work"), SyncCollectionQuery(sync_token="")
    )
    assert len(init_res.responses) == 0
    token_0 = init_res.sync_token
    assert token_0 is not None

    res = CalendarResource(
        path=ResourcePath.parse("/work/event1.ics"),
        etag="etag-123",
        ics_data=SAMPLE_VEVENT,
    )
    await store.save_resource(res)

    query = SyncCollectionQuery(sync_token=token_0, limit=5)
    result = await evaluate_sync_collection(store, CollectionPath("/work"), query)
    assert len(result.responses) == 1
    assert result.responses[0].href == "/work/event1.ics"
    assert result.responses[0].etag == "etag-123"
    assert result.responses[0].ics_data == SAMPLE_VEVENT
    assert result.deleted_hrefs == []
    token_1 = result.sync_token
    assert token_1 is not None

    await store.delete_resource("/work/event1.ics")

    del_result = await evaluate_sync_collection(
        store, CollectionPath("/work"), SyncCollectionQuery(sync_token=token_1)
    )
    assert len(del_result.responses) == 0
    assert del_result.deleted_hrefs == ["/work/event1.ics"]


async def test_evaluate_calendar_query() -> None:
    """Test calendar-query filtering."""
    store = MemoryStore()
    await store.create_collection("/work")
    res = CalendarResource(
        path=ResourcePath.parse("/work/event1.ics"),
        etag="etag-123",
        ics_data=SAMPLE_VEVENT,
    )
    await store.save_resource(res)

    filter_match = CompFilter(
        name="VCALENDAR",
        comp_filters=[CompFilter(name="VEVENT")],
    )
    query_match = CalendarQuery(
        comp_filter=filter_match,
        props=[PropertyTag(CALDAV, "calendar-data")],
    )
    result_match = await evaluate_calendar_query(
        store, CollectionPath("/work"), query_match, depth="1"
    )
    assert len(result_match.responses) == 1
    assert result_match.responses[0].ics_data == SAMPLE_VEVENT

    filter_miss = CompFilter(
        name="VCALENDAR",
        comp_filters=[CompFilter(name="VTODO")],
    )
    query_miss = CalendarQuery(
        comp_filter=filter_miss,
        props=[PropertyTag(CALDAV, "calendar-data")],
    )
    result_miss = await evaluate_calendar_query(
        store, CollectionPath("/work"), query_miss, depth="1"
    )
    assert len(result_miss.responses) == 0


async def test_evaluate_calendar_multiget() -> None:
    """Test calendar-multiget retrieval."""
    store = MemoryStore()
    await store.create_collection("/work")
    res = CalendarResource(
        path=ResourcePath.parse("/work/event1.ics"),
        etag="etag-123",
        ics_data=SAMPLE_VEVENT,
    )
    await store.save_resource(res)

    query = CalendarMultigetQuery(
        hrefs=["/work/event1.ics", "/work/missing.ics"],
        props=[PropertyTag(CALDAV, "calendar-data")],
    )
    result = await evaluate_calendar_multiget(store, query)
    assert len(result.responses) == 1
    assert result.responses[0].href == "/work/event1.ics"
    assert result.responses[0].ics_data == SAMPLE_VEVENT
    assert result.missing_hrefs == ["/work/missing.ics"]


async def test_evaluate_free_busy_query_and_prefetched_resources() -> None:
    """Free-busy query evaluates stored resources and respects pre-fetched resources=[]."""
    store = MemoryStore()
    await store.create_collection("/work")
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/event1.ics"),
            etag="etag-123",
            ics_data=SAMPLE_VEVENT,
        )
    )
    query = FreeBusyQuery(
        time_range=TimeRange(start="20260810T000000Z", end="20260811T000000Z")
    )

    ics_full = await evaluate_free_busy_query(
        store, CollectionPath("/work"), query, depth="1"
    )
    assert "BEGIN:VFREEBUSY" in ics_full
    assert "FREEBUSY" in ics_full

    ics_empty = await evaluate_free_busy_query(
        store, CollectionPath("/work"), query, depth="1", resources=[]
    )
    assert "BEGIN:VFREEBUSY" in ics_empty
    assert "FREEBUSY;" not in ics_empty and "FREEBUSY:" not in ics_empty


async def test_evaluate_reports_offload_work_via_to_thread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """evaluate_calendar_query and evaluate_free_busy_query offload CPU work via asyncio.to_thread."""
    store = MemoryStore()
    await store.create_collection("/work")
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/event1.ics"),
            etag="etag-123",
            ics_data=SAMPLE_VEVENT,
        )
    )
    loop_thread = threading.get_ident()
    engine_threads: list[int] = []
    real_to_thread = asyncio.to_thread

    async def spy_to_thread(func, /, *args, **kwargs):
        def record_and_run():
            if func.__module__.startswith("icaldav.engine."):
                engine_threads.append(threading.get_ident())
            return func(*args, **kwargs)

        return await real_to_thread(record_and_run)

    monkeypatch.setattr(asyncio, "to_thread", spy_to_thread)

    cal_query = CalendarQuery(
        comp_filter=CompFilter(
            name="VCALENDAR", comp_filters=[CompFilter(name="VEVENT")]
        )
    )
    await evaluate_calendar_query(store, CollectionPath("/work"), cal_query, depth="1")
    fb_query = FreeBusyQuery(
        time_range=TimeRange(start="20260810T000000Z", end="20260811T000000Z")
    )
    await evaluate_free_busy_query(store, CollectionPath("/work"), fb_query, depth="1")

    assert len(engine_threads) == 2
    assert all(tid != loop_thread for tid in engine_threads)


async def test_evaluate_reports_reject_oversized_time_range_before_store_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Oversized time-range raises ExpansionLimitError before store.get_resources (including depth=0)."""
    store = MemoryStore()
    get_resources = AsyncMock(return_value=[])
    monkeypatch.setattr(store, "get_resources", get_resources)
    wide_tr = TimeRange(start="20200101T000000Z", end="20300101T000000Z")

    with pytest.raises(ExpansionLimitError):
        await evaluate_calendar_query(
            store,
            CollectionPath("/work"),
            CalendarQuery(
                comp_filter=CompFilter(
                    name="VCALENDAR",
                    comp_filters=[CompFilter(name="VEVENT", time_range=wide_tr)],
                )
            ),
            depth="1",
        )
    with pytest.raises(ExpansionLimitError):
        await evaluate_free_busy_query(
            store, CollectionPath("/work"), FreeBusyQuery(time_range=wide_tr), depth="1"
        )
    with pytest.raises(ExpansionLimitError):
        await evaluate_free_busy_query(
            store, CollectionPath("/work"), FreeBusyQuery(time_range=wide_tr), depth="0"
        )
    get_resources.assert_not_awaited()


async def test_evaluate_free_busy_collections_per_tz_and_oversized_range(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Collection rollup uses each collection's timezone and validates range before reads."""
    store = MemoryStore()
    await store.create_collection("/est")
    await store.create_collection("/utc")
    await store.set_properties(
        "/est",
        {
            PropertyTag(CALDAV, "calendar-timezone"): (
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
                "BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n"
                "BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\n"
                "TZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nTZNAME:EST\r\n"
                "END:STANDARD\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n"
            )
        },
    )
    est_res = CalendarResource(
        path=ResourcePath.parse("/est/a.ics"),
        etag="e1",
        ics_data=(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:c1\r\n"
            "DTSTART:20260104T100000\r\nDTEND:20260104T110000\r\nEND:VEVENT\r\nEND:VCALENDAR"
        ),
    )
    utc_res = CalendarResource(
        path=ResourcePath.parse("/utc/b.ics"),
        etag="e2",
        ics_data=(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:c2\r\n"
            "DTSTART:20260104T153000Z\r\nDTEND:20260104T163000Z\r\nEND:VEVENT\r\nEND:VCALENDAR"
        ),
    )
    ics_out = await evaluate_free_busy_collections(
        store,
        [(CollectionPath("/est"), [est_res]), (CollectionPath("/utc"), [utc_res])],
        FreeBusyQuery(
            time_range=TimeRange(start="20260104T140000Z", end="20260105T000000Z")
        ),
    )
    assert "20260104T150000Z/20260104T163000Z" in ics_out

    get_props = AsyncMock(return_value={})
    monkeypatch.setattr(store, "get_properties", get_props)
    with pytest.raises(ExpansionLimitError):
        await evaluate_free_busy_collections(
            store,
            [(CollectionPath("/est"), [est_res])],
            FreeBusyQuery(
                time_range=TimeRange(start="20200101T000000Z", end="20300101T000000Z")
            ),
        )
    get_props.assert_not_awaited()
