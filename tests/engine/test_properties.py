"""Unit tests for WebDAV/CalDAV property resolution, PROPFIND, and principal search."""

import pytest

from icaldav.engine.models import (
    PrincipalSearchQuery,
    PropfindQuery,
    SearchCriteria,
)
from icaldav.engine.properties import evaluate_principal_search, evaluate_propfind
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalInfo
from icaldav.store.types import CalendarResource, PropertyTag, ResourcePath
from icaldav.xml.namespaces import (
    CALDAV,
    CALSERVER,
    DAV,
    CalDavReport,
    DavProp,
    DavReport,
)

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
async def test_evaluate_propfind_root() -> None:
    """Test PROPFIND on the root path."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore()

    query = PropfindQuery(
        href="/",
        depth=0,
        requested_props=None,
        user_id="user",
    )
    result = await evaluate_propfind(store, p_store, query)
    assert len(result.responses) == 1
    resp = result.responses[0]
    assert resp.href == "/"
    ok_block = next(b for b in resp.propstats if b.status_code == 200)
    assert PropertyTag(DAV, "resourcetype") in ok_block.properties
    assert ok_block.properties[PropertyTag(DAV, "resourcetype")] == ["collection"]


@pytest.mark.asyncio
async def test_evaluate_propfind_principal() -> None:
    """Test PROPFIND on a principal path with display_name set."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="user",
                principal_path="/principals/user/",
                calendar_home_path="/",
                email="mailto:user@localhost",
                display_name="User Display Name",
            )
        ]
    )

    query = PropfindQuery(
        href="/principals/user/",
        depth=0,
        requested_props=[
            PropertyTag(DAV, "resourcetype"),
            PropertyTag(DAV, "displayname"),
            PropertyTag(DAV, "nonexistent"),
        ],
        user_id="user",
    )
    result = await evaluate_propfind(store, p_store, query)
    assert len(result.responses) == 1
    resp = result.responses[0]
    assert resp.href == "/principals/user/"

    ok_block = next(b for b in resp.propstats if b.status_code == 200)
    assert ok_block.properties[PropertyTag(DAV, "resourcetype")] == [
        "collection",
        "principal",
    ]
    assert ok_block.properties[PropertyTag(DAV, "displayname")] == "User Display Name"

    err_block = next(b for b in resp.propstats if b.status_code == 404)
    assert PropertyTag(DAV, "nonexistent") in err_block.properties


@pytest.mark.asyncio
async def test_evaluate_propfind_principal_without_displayname() -> None:
    """Test PROPFIND on a principal path where display_name is not set (404 for displayname)."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="user",
                principal_path="/principals/user/",
                calendar_home_path="/",
                email="mailto:user@localhost",
                display_name=None,
            )
        ]
    )

    query = PropfindQuery(
        href="/principals/user/",
        depth=0,
        requested_props=[
            PropertyTag(DAV, "resourcetype"),
            PropertyTag(DAV, "displayname"),
        ],
        user_id="user",
    )
    result = await evaluate_propfind(store, p_store, query)
    assert len(result.responses) == 1
    resp = result.responses[0]

    ok_block = next(b for b in resp.propstats if b.status_code == 200)
    assert ok_block.properties[PropertyTag(DAV, "resourcetype")] == [
        "collection",
        "principal",
    ]
    assert PropertyTag(DAV, "displayname") not in ok_block.properties

    err_block = next(b for b in resp.propstats if b.status_code == 404)
    assert PropertyTag(DAV, "displayname") in err_block.properties


@pytest.mark.asyncio
async def test_evaluate_propfind_calendar_collection() -> None:
    """Test PROPFIND on a calendar collection."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore()

    await store.create_collection("/work")

    res = CalendarResource(
        path=ResourcePath.parse("/work/event1.ics"),
        etag="etag-123",
        ics_data=SAMPLE_VEVENT,
    )
    await store.save_resource(res)
    expected_token = await store.get_sync_token("/work")
    assert expected_token is not None

    query_d0 = PropfindQuery(
        href="/work/",
        depth=0,
        requested_props=None,
        user_id="user",
    )
    result_d0 = await evaluate_propfind(store, p_store, query_d0)
    assert len(result_d0.responses) == 1
    assert result_d0.responses[0].href == "/work/"
    ok_block = next(b for b in result_d0.responses[0].propstats if b.status_code == 200)
    assert ok_block.properties[PropertyTag(DAV, "sync-token")] == expected_token
    ctag = ok_block.properties[PropertyTag(CALSERVER, "getctag")]
    assert isinstance(ctag, str) and ctag.startswith('"ctag-')

    query_d1 = PropfindQuery(
        href="/work/",
        depth=1,
        requested_props=[
            PropertyTag(DAV, "getetag"),
            PropertyTag(DAV, "resourcetype"),
        ],
        user_id="user",
    )
    result_d1 = await evaluate_propfind(store, p_store, query_d1)
    assert len(result_d1.responses) == 2
    assert result_d1.responses[0].href == "/work/"
    assert result_d1.responses[1].href == "/work/event1.ics"
    res_ok = next(b for b in result_d1.responses[1].propstats if b.status_code == 200)
    assert res_ok.properties[PropertyTag(DAV, "getetag")] == "etag-123"
    assert res_ok.properties[PropertyTag(DAV, "resourcetype")] == []


@pytest.mark.asyncio
async def test_evaluate_propfind_resource() -> None:
    """Test PROPFIND on a single resource."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore()

    await store.create_collection("/work")
    res = CalendarResource(
        path=ResourcePath.parse("/work/event1.ics"),
        etag="etag-123",
        ics_data=SAMPLE_VEVENT,
    )
    await store.save_resource(res)

    query = PropfindQuery(
        href="/work/event1.ics",
        depth=0,
        requested_props=[PropertyTag(DAV, "getetag")],
        user_id="user",
    )
    result = await evaluate_propfind(store, p_store, query)
    assert len(result.responses) == 1
    ok_block = next(b for b in result.responses[0].propstats if b.status_code == 200)
    assert ok_block.properties[PropertyTag(DAV, "getetag")] == "etag-123"


@pytest.mark.asyncio
async def test_evaluate_propfind_missing_resource() -> None:
    """Test PROPFIND on a non-existent path raises FileNotFoundError."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore()

    query = PropfindQuery(
        href="/work/missing.ics",
        depth=0,
        requested_props=None,
        user_id="user",
    )
    with pytest.raises(FileNotFoundError):
        await evaluate_propfind(store, p_store, query)


@pytest.mark.asyncio
async def test_evaluate_principal_search() -> None:
    """Test principal-property-search."""
    p_store = InMemoryPrincipalStore()

    dummy = PrincipalInfo(
        user_id="testuser",
        principal_path="/principals/testuser/",
        calendar_home_path="/calendars/testuser/",
        email="mailto:test@example.com",
    )
    await p_store.add_principal(dummy)

    query_search = PrincipalSearchQuery(
        criteria=[SearchCriteria(prop_tag="email", match="test@example.com")],
        props=[PropertyTag(DAV, "displayname")],
        user_id="testuser",
    )
    result_search = await evaluate_principal_search(p_store, query_search)
    assert len(result_search.responses) == 1
    assert result_search.responses[0].href == "/principals/testuser/"

    query_default = PrincipalSearchQuery(
        criteria=[],
        props=[PropertyTag(DAV, "displayname")],
        user_id="testuser",
    )
    result_default = await evaluate_principal_search(p_store, query_default)
    assert len(result_default.responses) == 1
    assert result_default.responses[0].href == "/principals/testuser/"


@pytest.mark.asyncio
async def test_engine_supported_calendar_component_set_includes_vjournal() -> None:
    """Calendar collections advertise VEVENT, VTODO, and VJOURNAL."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore()
    await store.create_collection("/work")

    comp_tag = PropertyTag(CALDAV, "supported-calendar-component-set")
    result = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(href="/work/", depth=0, requested_props=[comp_tag], user_id=None),
    )
    assert result.responses[0].propstats[0].properties[comp_tag] == [
        "VEVENT",
        "VTODO",
        "VJOURNAL",
    ]


@pytest.mark.asyncio
async def test_evaluate_propfind_max_resource_size_and_prefetched_resources() -> None:
    """Explicit max_resource_size is exposed and pre-fetched resources=[] skips extra store reads."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore()
    await store.create_collection("/work")
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/event1.ics"),
            etag="etag-123",
            ics_data=SAMPLE_VEVENT,
        )
    )

    mrs_tag = PropertyTag(CALDAV, "max-resource-size")
    result = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(href="/work/", depth=1, requested_props=[mrs_tag], user_id=None),
        max_resource_size=65536,
        resources=[],
    )
    assert len(result.responses) == 1
    assert result.responses[0].propstats[0].properties[mrs_tag] == "65536"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("href", "expected_status", "expected_value"),
    [
        (
            "/",
            200,
            [PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH)],
        ),
        (
            "/principals/user/",
            200,
            [PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH)],
        ),
        (
            "/work/",
            200,
            [
                PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
                PropertyTag(DAV, DavReport.SYNC_COLLECTION),
                PropertyTag(CALDAV, CalDavReport.CALENDAR_QUERY),
                PropertyTag(CALDAV, CalDavReport.CALENDAR_MULTIGET),
                PropertyTag(CALDAV, CalDavReport.FREE_BUSY_QUERY),
            ],
        ),
        ("/work/event1.ics", 404, ""),
    ],
    ids=["root", "principal", "calendar", "resource"],
)
async def test_evaluate_propfind_supported_report_set_by_kind(
    href: str,
    expected_status: int,
    expected_value: list[PropertyTag] | str,
) -> None:
    """DAV:supported-report-set advertises only reports supported on each target kind."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore()
    await store.create_collection("/work")
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/event1.ics"),
            etag="etag-123",
            ics_data=SAMPLE_VEVENT,
        )
    )

    srs_tag = PropertyTag(DAV, DavProp.SUPPORTED_REPORT_SET)
    result = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(href=href, depth=0, requested_props=[srs_tag], user_id=None),
    )
    assert len(result.responses) == 1
    assert len(result.responses[0].propstats) == 1
    block = result.responses[0].propstats[0]
    assert block.status_code == expected_status
    assert block.properties[srs_tag] == expected_value


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("href", "absent_tag"),
    [
        ("/", PropertyTag(DAV, DavProp.GETETAG)),
        ("/principals/user/", PropertyTag(DAV, DavProp.GETETAG)),
        ("/work/", PropertyTag(DAV, DavProp.GETETAG)),
        ("/work/event1.ics", PropertyTag(CALDAV, "max-resource-size")),
    ],
    ids=["root", "principal", "calendar", "resource"],
)
async def test_evaluate_propfind_allprop_omits_404_propstat(
    href: str,
    absent_tag: PropertyTag,
) -> None:
    """allprop emits only a 200 propstat and omits undefined properties without 404 blocks."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore()
    await store.create_collection("/work")
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/event1.ics"),
            etag="etag-123",
            ics_data=SAMPLE_VEVENT,
        )
    )

    result = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(href=href, depth=0, requested_props=None, user_id=None),
    )
    assert len(result.responses) == 1
    propstats = result.responses[0].propstats
    assert [block.status_code for block in propstats] == [200]
    assert absent_tag not in propstats[0].properties
