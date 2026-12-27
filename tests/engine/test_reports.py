"""Unit tests for CalDAV and WebDAV REPORT evaluation functions."""

import asyncio
import threading
from datetime import UTC
from unittest.mock import AsyncMock, patch

import pytest

from icaldav.engine.duration import ExpansionLimitError
from icaldav.engine.filter_spec import CompFilter
from icaldav.engine.models import (
    CalendarQuery,
    FreeBusyQuery,
    SyncCollectionQuery,
)
from icaldav.engine.reports import (
    evaluate_calendar_query,
    evaluate_free_busy_collections,
    evaluate_free_busy_query,
    evaluate_sync_collection,
    fetch_multiget_resources,
    project_calendar_resources,
    resolve_collection_default_tz,
)
from icaldav.engine.time_range import TimeRange
from icaldav.engine.validation import InvalidCalendarTimezoneError
from icaldav.protocol import CALDAV
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.types import CalendarResource, CollectionKind
from icaldav.webdav.engine.property_specs import (
    WebDavResourceKind,
    WebDavResourceTarget,
)
from icaldav.webdav.protocol import DAV, Depth
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath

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
    """Test sync-collection evaluation honors requested props and tombstones."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)

    init_res = await evaluate_sync_collection(
        store,
        CollectionPath("/work"),
        SyncCollectionQuery(
            sync_token="",
            props=[PropertyTag(DAV, "getetag")],
        ),
        principal_store=p_store,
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

    query = SyncCollectionQuery(
        sync_token=token_0,
        limit=5,
        props=[PropertyTag(DAV, "getetag"), PropertyTag(CALDAV, "calendar-data")],
    )
    result = await evaluate_sync_collection(
        store, CollectionPath("/work"), query, principal_store=p_store
    )
    assert len(result.responses) == 1
    assert result.responses[0].href == "/work/event1.ics"
    assert result.responses[0].propstats[0].status_code == 200
    assert (
        result.responses[0].propstats[0].properties[PropertyTag(DAV, "getetag")]
        == "etag-123"
    )
    assert (
        result.responses[0]
        .propstats[0]
        .properties[PropertyTag(CALDAV, "calendar-data")]
        == SAMPLE_VEVENT
    )
    token_1 = result.sync_token
    assert token_1 is not None

    await store.delete_resource("/work/event1.ics")

    del_result = await evaluate_sync_collection(
        store,
        CollectionPath("/work"),
        SyncCollectionQuery(sync_token=token_1, props=[PropertyTag(DAV, "getetag")]),
        principal_store=p_store,
    )
    assert len(del_result.responses) == 1
    assert del_result.responses[0].href == "/work/event1.ics"
    assert del_result.responses[0].status_code == 404


async def test_evaluate_calendar_query() -> None:
    """Test calendar-query filtering."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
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
        store, p_store, CollectionPath("/work"), query_match, depth=Depth.ONE
    )
    assert len(result_match.responses) == 1
    assert result_match.responses[0].propstats[0].status_code == 200
    assert (
        result_match.responses[0]
        .propstats[0]
        .properties[PropertyTag(CALDAV, "calendar-data")]
        == SAMPLE_VEVENT
    )

    filter_miss = CompFilter(
        name="VCALENDAR",
        comp_filters=[CompFilter(name="VTODO")],
    )
    query_miss = CalendarQuery(
        comp_filter=filter_miss,
        props=[PropertyTag(CALDAV, "calendar-data")],
    )
    result_miss = await evaluate_calendar_query(
        store, p_store, CollectionPath("/work"), query_miss, depth=Depth.ONE
    )
    assert len(result_miss.responses) == 0


async def test_evaluate_calendar_query_projects_live_dead_and_missing_props() -> None:
    """calendar-query returns live/dead props, 404 propstats, deduped tags, and prefers live calendar-data."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    path = ResourcePath.parse("/work/event1.ics")
    res = CalendarResource(path=path, etag="etag-123", ics_data=SAMPLE_VEVENT)
    await store.save_resource(res)
    custom_tag = PropertyTag("urn:example", "color")
    missing_tag = PropertyTag("urn:example", "missing")
    cal_data_tag = PropertyTag(CALDAV, "calendar-data")
    etag_tag = PropertyTag(DAV, "getetag")
    displayname_tag = PropertyTag(DAV, "displayname")
    await store.set_properties(
        path,
        {custom_tag: "blue", cal_data_tag: "SHADOWED-DEAD-VALUE"},
    )

    mixed_query = CalendarQuery(
        comp_filter=CompFilter(
            name="VCALENDAR", comp_filters=[CompFilter(name="VEVENT")]
        ),
        props=[
            etag_tag,
            etag_tag,
            cal_data_tag,
            custom_tag,
            displayname_tag,
            missing_tag,
            missing_tag,
        ],
    )
    mixed = await evaluate_calendar_query(
        store, p_store, CollectionPath("/work"), mixed_query, depth=Depth.ONE
    )
    assert len(mixed.responses) == 1
    blocks = {ps.status_code: ps.properties for ps in mixed.responses[0].propstats}
    assert list(blocks) == [200, 404]
    assert list(blocks[200]) == [etag_tag, cal_data_tag, custom_tag]
    assert blocks[200][etag_tag] == "etag-123"
    assert blocks[200][cal_data_tag] == SAMPLE_VEVENT
    assert blocks[200][custom_tag] == "blue"
    assert list(blocks[404]) == [displayname_tag, missing_tag]

    only_missing = await evaluate_calendar_query(
        store,
        p_store,
        CollectionPath("/work"),
        CalendarQuery(comp_filter=mixed_query.comp_filter, props=[missing_tag]),
        depth=Depth.ONE,
    )
    assert [ps.status_code for ps in only_missing.responses[0].propstats] == [404]

    get_props = AsyncMock(return_value={})
    snapshot_target = WebDavResourceTarget(
        href=res.href,
        kind=WebDavResourceKind.RESOURCE,
        etag="snap-etag",
        custom_properties={custom_tag: "green"},
    )
    with patch.object(store, "get_properties", get_props):
        snap_res = await evaluate_calendar_query(
            store,
            p_store,
            CollectionPath("/work"),
            CalendarQuery(
                comp_filter=mixed_query.comp_filter,
                props=[etag_tag, custom_tag],
            ),
            depth=Depth.ONE,
            resources=[res],
            resource_targets={res.href: snapshot_target},
            default_tz=UTC,
        )
    assert snap_res.responses[0].propstats[0].properties == {
        etag_tag: "snap-etag",
        custom_tag: "green",
    }
    get_props.assert_not_awaited()


async def test_evaluate_calendar_query_rejects_unregistered_principal() -> None:
    """Direct engine callers passing an unknown user_id fail loudly instead of downgrading to anonymous."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/ev.ics"),
            etag="e1",
            ics_data=SAMPLE_VEVENT,
        )
    )
    query = CalendarQuery(
        comp_filter=CompFilter(
            name="VCALENDAR", comp_filters=[CompFilter(name="VEVENT")]
        ),
        props=[PropertyTag(DAV, "current-user-privilege-set")],
    )
    with pytest.raises(PermissionError, match="Unknown principal"):
        await evaluate_calendar_query(
            store,
            p_store,
            CollectionPath("/work"),
            query,
            depth=Depth.ONE,
            user_id="ghost",
            default_tz=UTC,
        )


async def test_fetch_and_project_calendar_multiget() -> None:
    """Test multiget resource fetching and unified WebDavMultiStatus property projection."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    res = CalendarResource(
        path=ResourcePath.parse("/work/event1.ics"),
        etag="etag-123",
        ics_data=SAMPLE_VEVENT,
    )
    await store.save_resource(res)

    found, missing = await fetch_multiget_resources(
        store, ["/work/event1.ics", "/work/missing.ics"], None
    )
    assert missing == ["/work/missing.ics"]
    responses = await project_calendar_resources(
        store,
        None,
        found,
        props=[PropertyTag(CALDAV, "calendar-data")],
    )
    assert len(responses) == 1
    assert responses[0].href == "/work/event1.ics"
    assert (
        responses[0].propstats[0].properties[PropertyTag(CALDAV, "calendar-data")]
        == SAMPLE_VEVENT
    )
    assert PropertyTag("DAV:", "getetag") not in responses[0].propstats[0].properties

    etag_only = await project_calendar_resources(
        store,
        None,
        found,
        props=[PropertyTag("DAV:", "getetag")],
    )
    assert etag_only[0].propstats[0].properties == {
        PropertyTag("DAV:", "getetag"): "etag-123"
    }

    # Unknown property emits a 404 propstat alongside 200 getetag.
    unknown_tag = PropertyTag("urn:example", "missing-prop")
    mixed = await project_calendar_resources(
        store,
        None,
        found,
        props=[PropertyTag("DAV:", "getetag"), unknown_tag],
    )
    by_status = {ps.status_code: ps.properties for ps in mixed[0].propstats}
    assert by_status[200] == {PropertyTag("DAV:", "getetag"): "etag-123"}
    assert unknown_tag in by_status[404]

    # Passing resource_targets without caller_known fails closed for ACL-gated props.
    with pytest.raises(ValueError, match="caller_known is required"):
        await project_calendar_resources(
            store,
            None,
            found,
            props=[PropertyTag("DAV:", "acl")],
            resource_targets={
                res.href: WebDavResourceTarget(
                    href=res.href, kind=WebDavResourceKind.RESOURCE
                )
            },
            caller_known=None,
        )


async def test_resolve_collection_default_tz_defaults_to_utc() -> None:
    """resolve_collection_default_tz falls back to UTC when calendar-timezone is absent."""
    store = MemoryStore()
    await store.create_collection("/plain-tz", kind=CollectionKind.CALENDAR)
    tz = await resolve_collection_default_tz(store, CollectionPath("/plain-tz"))
    offset = tz.utcoffset(None)
    assert offset is not None
    assert offset.total_seconds() == 0


async def test_evaluate_free_busy_query_and_prefetched_resources() -> None:
    """Free-busy query evaluates stored resources and respects pre-fetched resources=[]."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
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
        store, CollectionPath("/work"), query, depth=Depth.ONE
    )
    assert "BEGIN:VFREEBUSY" in ics_full
    assert "FREEBUSY" in ics_full

    ics_empty = await evaluate_free_busy_query(
        store, CollectionPath("/work"), query, depth=Depth.ONE, resources=[]
    )
    assert "BEGIN:VFREEBUSY" in ics_empty
    assert "FREEBUSY;" not in ics_empty and "FREEBUSY:" not in ics_empty


async def test_evaluate_reports_offload_work_via_to_thread() -> None:
    """evaluate_calendar_query and evaluate_free_busy_query offload CPU work via asyncio.to_thread."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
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

    cal_query = CalendarQuery(
        comp_filter=CompFilter(
            name="VCALENDAR", comp_filters=[CompFilter(name="VEVENT")]
        )
    )
    fb_query = FreeBusyQuery(
        time_range=TimeRange(start="20260810T000000Z", end="20260811T000000Z")
    )
    with patch.object(asyncio, "to_thread", spy_to_thread):
        await evaluate_calendar_query(
            store,
            InMemoryPrincipalStore(),
            CollectionPath("/work"),
            cal_query,
            depth=Depth.ONE,
        )
        await evaluate_free_busy_query(
            store, CollectionPath("/work"), fb_query, depth=Depth.ONE
        )

    assert len(engine_threads) == 2
    assert all(tid != loop_thread for tid in engine_threads)


async def test_evaluate_reports_reject_oversized_time_range_before_store_read() -> None:
    """Oversized time-range raises ExpansionLimitError before store.get_resources (including depth=0)."""
    store = MemoryStore()
    get_resources = AsyncMock(return_value=[])
    wide_tr = TimeRange(start="20200101T000000Z", end="20300101T000000Z")

    with patch.object(store, "get_resources", get_resources):
        with pytest.raises(ExpansionLimitError):
            await evaluate_calendar_query(
                store,
                InMemoryPrincipalStore(),
                CollectionPath("/work"),
                CalendarQuery(
                    comp_filter=CompFilter(
                        name="VCALENDAR",
                        comp_filters=[CompFilter(name="VEVENT", time_range=wide_tr)],
                    )
                ),
                depth=Depth.ONE,
            )
        with pytest.raises(ExpansionLimitError):
            await evaluate_free_busy_query(
                store,
                CollectionPath("/work"),
                FreeBusyQuery(time_range=wide_tr),
                depth=Depth.ONE,
            )
        with pytest.raises(ExpansionLimitError):
            await evaluate_free_busy_query(
                store,
                CollectionPath("/work"),
                FreeBusyQuery(time_range=wide_tr),
                depth=Depth.ZERO,
            )
    get_resources.assert_not_awaited()


async def test_evaluate_free_busy_collections_per_tz_and_oversized_range() -> None:
    """Collection rollup uses each collection's timezone and validates range before reads."""
    store = MemoryStore()
    await store.create_collection("/est", kind=CollectionKind.CALENDAR)
    await store.create_collection("/utc", kind=CollectionKind.CALENDAR)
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
    with (
        patch.object(store, "get_properties", get_props),
        pytest.raises(ExpansionLimitError),
    ):
        await evaluate_free_busy_collections(
            store,
            [(CollectionPath("/est"), [est_res])],
            FreeBusyQuery(
                time_range=TimeRange(start="20200101T000000Z", end="20300101T000000Z")
            ),
        )
    get_props.assert_not_awaited()


async def test_evaluate_calendar_query_timezone_override_and_validation() -> None:
    """Request timezone overrides collection timezone (skipping get_properties) and rejects invalid payloads at Depth: 0."""
    store = MemoryStore()
    await store.create_collection("/tz", kind=CollectionKind.CALENDAR)
    await store.set_properties(
        "/tz",
        {
            PropertyTag(CALDAV, "calendar-timezone"): (
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
                "BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n"
                "BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\n"
                "TZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\n"
                "END:VTIMEZONE\r\nEND:VCALENDAR\r\n"
            )
        },
    )
    tokyo_vtz = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTIMEZONE\r\nTZID:Asia/Tokyo\r\n"
        "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n"
        "TZOFFSETFROM:+0900\r\nTZOFFSETTO:+0900\r\nEND:STANDARD\r\n"
        "END:VTIMEZONE\r\nEND:VCALENDAR\r\n"
    )
    floating_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:fl-1\r\n"
        "DTSTART:20260115T100000\r\nDTEND:20260115T110000\r\nEND:VEVENT\r\nEND:VCALENDAR"
    )
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/tz/fl.ics"), etag="e1", ics_data=floating_ics
        )
    )
    # 10:00–11:00 JST = 01:00–02:00Z; 10:00–11:00 EST = 15:00–16:00Z.
    jst_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(start="20260115T003000Z", end="20260115T023000Z"),
            )
        ],
    )
    est_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(start="20260115T150000Z", end="20260115T153000Z"),
            )
        ],
    )
    p_store = InMemoryPrincipalStore()
    fallback_miss = await evaluate_calendar_query(
        store,
        p_store,
        CollectionPath("/tz"),
        CalendarQuery(comp_filter=jst_filter),
        depth=Depth.ONE,
    )
    assert fallback_miss.responses == []
    fallback_hit = await evaluate_calendar_query(
        store,
        p_store,
        CollectionPath("/tz"),
        CalendarQuery(comp_filter=est_filter),
        depth=Depth.ONE,
    )
    assert [r.href for r in fallback_hit.responses] == ["/tz/fl.ics"]

    get_props = AsyncMock(return_value={})
    with patch.object(store, "get_properties", get_props):
        override_res = await evaluate_calendar_query(
            store,
            p_store,
            CollectionPath("/tz"),
            CalendarQuery(comp_filter=jst_filter, timezone=tokyo_vtz),
            depth=Depth.ONE,
        )
    assert [r.href for r in override_res.responses] == ["/tz/fl.ics"]
    get_props.assert_not_awaited()

    get_resources = AsyncMock(return_value=[])
    with (
        patch.object(store, "get_resources", get_resources),
        pytest.raises(InvalidCalendarTimezoneError),
    ):
        await evaluate_calendar_query(
            store,
            p_store,
            CollectionPath("/tz"),
            CalendarQuery(comp_filter=jst_filter, timezone="NOT-ICALENDAR"),
            depth=Depth.ZERO,
        )
    get_resources.assert_not_awaited()


async def test_fetch_multiget_resources_deduplicates_and_caps_response_bytes() -> None:
    """fetch_multiget_resources deduplicates hrefs and raises ExpansionLimitError past byte cap."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/e1.ics"),
            etag="e1",
            ics_data=SAMPLE_VEVENT,
        )
    )
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/e2.ics"),
            etag="e2",
            ics_data=SAMPLE_VEVENT,
        )
    )
    found, missing = await fetch_multiget_resources(
        store,
        ["/work/e1.ics", "/work/e1.ics", "/work/missing.ics", "/work/missing.ics"],
        CollectionPath("/work"),
    )
    assert [r.href for r in found] == ["/work/e1.ics"]
    assert missing == ["/work/missing.ics"]

    with pytest.raises(ExpansionLimitError, match="exceeds limit"):
        await fetch_multiget_resources(
            store,
            ["/work/e1.ics", "/work/e2.ics"],
            CollectionPath("/work"),
            max_response_bytes=len(SAMPLE_VEVENT.encode("utf-8")),
        )
