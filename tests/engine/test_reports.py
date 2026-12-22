"""Unit tests for CalDAV and WebDAV REPORT evaluation functions."""

import pytest

from icaldav.engine.filter import CompFilter, TimeRange
from icaldav.engine.models import (
    CalendarMultigetQuery,
    CalendarQuery,
    FreeBusyQuery,
    SyncCollectionQuery,
)
from icaldav.engine.reports import (
    evaluate_calendar_multiget,
    evaluate_calendar_query,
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


@pytest.mark.asyncio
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


@pytest.mark.asyncio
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


@pytest.mark.asyncio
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


@pytest.mark.asyncio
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
