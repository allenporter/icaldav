"""Unit tests for WebDAV/CalDAV property resolution, PROPFIND, and principal search."""

import xml.etree.ElementTree as ET

import pytest

from icaldav.engine.acl import AccessControlEntry, PrincipalMatchKind, serialize_acl
from icaldav.engine.models import (
    ExpandedPropertyValue,
    ExpandPropertyQuery,
    PrincipalSearchQuery,
    PropertyExpandSpec,
    PropfindQuery,
    SearchCriteria,
    SpecialPropertyValue,
)
from icaldav.engine.properties import (
    MAX_EXPAND_PROPERTY_EXPANSIONS,
    PROPERTY_SPECS,
    ExpandLimitError,
    evaluate_expand_property,
    evaluate_principal_search,
    evaluate_propfind,
)
from icaldav.engine.proppatch import (
    COLLECTION_ONLY_CALDAV_PROPERTIES,
    PROTECTED_PROPERTIES,
)
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalInfo
from icaldav.store.types import (
    CalendarResource,
    CollectionPath,
    PropertyTag,
    ResourcePath,
)
from icaldav.xml.codec import encode_infoset
from icaldav.xml.namespaces import (
    CALDAV,
    CALSERVER,
    DAV,
    CalDavReport,
    DavPrivilege,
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


@pytest.mark.parametrize(
    ("href", "expected_status", "expected_value"),
    [
        (
            "/",
            200,
            [
                PropertyTag(DAV, DavReport.EXPAND_PROPERTY),
                PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
            ],
        ),
        (
            "/principals/user/",
            200,
            [
                PropertyTag(DAV, DavReport.EXPAND_PROPERTY),
                PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
            ],
        ),
        (
            "/work/",
            200,
            [
                PropertyTag(DAV, DavReport.EXPAND_PROPERTY),
                PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
                PropertyTag(DAV, DavReport.SYNC_COLLECTION),
                PropertyTag(CALDAV, CalDavReport.CALENDAR_QUERY),
                PropertyTag(CALDAV, CalDavReport.CALENDAR_MULTIGET),
                PropertyTag(CALDAV, CalDavReport.FREE_BUSY_QUERY),
            ],
        ),
        ("/work/event1.ics", 200, [PropertyTag(DAV, DavReport.EXPAND_PROPERTY)]),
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


async def test_evaluate_expand_property_multi_hop_and_target_principal_isolation() -> (
    None
):
    """Multi-hop expansion resolves target principal metadata while keeping current-user-principal on caller."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/calendars/alice/",
        email="mailto:alice@example.com",
        display_name="Alice",
    )
    bob = PrincipalInfo(
        user_id="bob",
        principal_path="/principals/bob/",
        calendar_home_path="/calendars/bob/",
        email="mailto:bob@example.com",
        display_name="Bob",
    )
    store = MemoryStore()
    p_store = InMemoryPrincipalStore(principals=[alice, bob])
    await store.create_collection(CollectionPath.parse("/work/"))
    read_acl = serialize_acl(
        [
            AccessControlEntry(
                principal_href="/principals/alice/",
                grant=(PropertyTag(DAV, DavPrivilege.ALL),),
            ),
            AccessControlEntry(
                principal_href="/principals/bob/",
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
            ),
        ]
    )
    await store.set_acl("/work/", read_acl)
    await store.set_acl("/principals/alice/", read_acl)

    query = ExpandPropertyQuery(
        href="/work/",
        depth=0,
        properties=(
            PropertyExpandSpec(
                tag=PropertyTag(DAV, DavProp.OWNER),
                children=(
                    PropertyExpandSpec(
                        tag=PropertyTag(DAV, DavProp.PRINCIPAL_URL),
                        children=(
                            PropertyExpandSpec(
                                tag=PropertyTag(DAV, DavProp.DISPLAYNAME)
                            ),
                            PropertyExpandSpec(
                                tag=PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL)
                            ),
                        ),
                    ),
                ),
            ),
        ),
        user_id="bob",
    )
    ms = await evaluate_expand_property(
        store, p_store, query, owner_href="/principals/alice/"
    )
    owner_val = ms.responses[0].propstats[0].properties[PropertyTag(DAV, DavProp.OWNER)]
    assert isinstance(owner_val, ExpandedPropertyValue)
    alice_status = owner_val.expanded_hrefs["/principals/alice/"]
    purl_val = alice_status.propstats[0].properties[
        PropertyTag(DAV, DavProp.PRINCIPAL_URL)
    ]
    assert isinstance(purl_val, ExpandedPropertyValue)
    inner_props = purl_val.expanded_hrefs["/principals/alice/"].propstats[0].properties
    assert inner_props[PropertyTag(DAV, DavProp.DISPLAYNAME)] == "Alice"
    assert (
        inner_props[PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL)]
        == "/principals/bob/"
    )


async def test_evaluate_expand_property_handles_empty_cycles_external_missing_and_unregistered() -> (
    None
):
    """Empty requests emit 200 propstat; cycles and external hrefs stay unexpanded; unregistered callers fail closed."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/calendars/alice/",
        email="mailto:alice@example.com",
        display_name="Alice",
    )
    store = MemoryStore()
    p_store = InMemoryPrincipalStore(principals=[alice])
    await store.create_collection(CollectionPath.parse("/work/"))
    await store.set_properties(
        CollectionPath.parse("/work/"),
        {
            PropertyTag("urn:x", "links"): encode_infoset(
                ET.fromstring(
                    '<x:links xmlns:x="urn:x" xmlns:d="DAV:">'
                    "<d:href>/missing.ics</d:href>"
                    "<d:href>/work/missing.ics</d:href>"
                    "<d:href>mailto:alice@example.com</d:href>"
                    "<d:href>https://evil.example/work/a.ics</d:href>"
                    "<d:href>//evil.example/work/a.ics</d:href>"
                    "<d:href>/work/%2e%2e/secret.ics</d:href>"
                    "<d:href>/work/a.ics?</d:href>"
                    "<d:href>/principals/</d:href>"
                    "</x:links>"
                )
            )
        },
    )

    empty_ms = await evaluate_expand_property(
        store,
        p_store,
        ExpandPropertyQuery(href="/work/", depth=0, properties=(), user_id="alice"),
        owner_href="/principals/alice/",
    )
    assert [ps.status_code for ps in empty_ms.responses[0].propstats] == [200]
    assert empty_ms.responses[0].propstats[0].properties == {}

    links_ms = await evaluate_expand_property(
        store,
        p_store,
        ExpandPropertyQuery(
            href="/work/",
            depth=0,
            properties=(
                PropertyExpandSpec(
                    tag=PropertyTag("urn:x", "links"),
                    children=(
                        PropertyExpandSpec(tag=PropertyTag(DAV, DavProp.RESOURCETYPE)),
                    ),
                ),
            ),
            user_id="alice",
        ),
        owner_href="/principals/alice/",
    )
    links_val = (
        links_ms.responses[0].propstats[0].properties[PropertyTag("urn:x", "links")]
    )
    assert isinstance(links_val, ExpandedPropertyValue)
    assert set(links_val.expanded_hrefs) == {
        "/missing.ics",
        "/work/missing.ics",
        "/principals/",
    }
    assert links_val.expanded_hrefs["/work/missing.ics"].status_code == 404
    assert links_val.expanded_hrefs["/principals/"].propstats[0].properties == {
        PropertyTag(DAV, DavProp.RESOURCETYPE): ["collection"]
    }

    cycle_ms = await evaluate_expand_property(
        store,
        p_store,
        ExpandPropertyQuery(
            href="/principals/alice/",
            depth=0,
            properties=(
                PropertyExpandSpec(
                    tag=PropertyTag(DAV, DavProp.OWNER),
                    children=(
                        PropertyExpandSpec(
                            tag=PropertyTag(DAV, DavProp.OWNER),
                            children=(
                                PropertyExpandSpec(
                                    tag=PropertyTag(DAV, DavProp.DISPLAYNAME)
                                ),
                            ),
                        ),
                    ),
                ),
            ),
            user_id="alice",
        ),
        owner_href="/principals/alice/",
    )
    outer_owner = (
        cycle_ms.responses[0].propstats[0].properties[PropertyTag(DAV, DavProp.OWNER)]
    )
    assert isinstance(outer_owner, ExpandedPropertyValue)
    inner_owner = (
        outer_owner.expanded_hrefs["/principals/alice/"]
        .propstats[0]
        .properties[PropertyTag(DAV, DavProp.OWNER)]
    )
    assert inner_owner == "/principals/alice/"

    # Granting DAV:unauthenticated must NOT grant access to an unregistered authenticated user.
    await store.set_acl(
        "/principals/alice/",
        serialize_acl(
            [
                AccessControlEntry(
                    principal_kind=PrincipalMatchKind.UNAUTHENTICATED,
                    grant=(PropertyTag(DAV, DavPrivilege.READ),),
                )
            ]
        ),
    )
    unreg_ms = await evaluate_expand_property(
        store,
        p_store,
        ExpandPropertyQuery(
            href="/principals/alice/",
            depth=0,
            properties=(PropertyExpandSpec(tag=PropertyTag(DAV, DavProp.DISPLAYNAME)),),
            user_id="ghost",
        ),
    )
    assert [ps.status_code for ps in unreg_ms.responses[0].propstats] == [403]

    unreg_empty_ms = await evaluate_expand_property(
        store,
        p_store,
        ExpandPropertyQuery(href="/missing/", depth=0, properties=(), user_id="ghost"),
    )
    assert unreg_empty_ms.responses[0].status_code == 403


async def test_evaluate_expand_property_enforces_expansion_budget() -> None:
    """Repeated hrefs chaining past MAX_EXPAND_PROPERTY_EXPANSIONS raise ExpandLimitError."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore()
    await store.create_collection(CollectionPath.parse("/work/"))
    refs = "".join(f"<d:href>/work/e{i}.ics</d:href>" for i in range(33))
    for i in range(33):
        res_path = ResourcePath.parse(f"/work/e{i}.ics")
        await store.save_resource(
            CalendarResource(path=res_path, etag=f"e{i}", ics_data=SAMPLE_VEVENT)
        )
        await store.set_properties(
            res_path,
            {
                PropertyTag("urn:x", "fan"): encode_infoset(
                    ET.fromstring(
                        f'<x:fan xmlns:x="urn:x" xmlns:d="DAV:">{refs}</x:fan>'
                    )
                )
            },
        )
    await store.set_properties(
        CollectionPath.parse("/work/"),
        {
            PropertyTag("urn:x", "fan"): encode_infoset(
                ET.fromstring(f'<x:fan xmlns:x="urn:x" xmlns:d="DAV:">{refs}</x:fan>')
            )
        },
    )
    assert 33 + 33 * 33 > MAX_EXPAND_PROPERTY_EXPANSIONS
    with pytest.raises(ExpandLimitError):
        await evaluate_expand_property(
            store,
            p_store,
            ExpandPropertyQuery(
                href="/work/",
                depth=0,
                properties=(
                    PropertyExpandSpec(
                        tag=PropertyTag("urn:x", "fan"),
                        children=(
                            PropertyExpandSpec(
                                tag=PropertyTag("urn:x", "fan"),
                                children=(
                                    PropertyExpandSpec(
                                        tag=PropertyTag(DAV, DavProp.GETETAG)
                                    ),
                                ),
                            ),
                        ),
                    ),
                ),
                user_id="user",
            ),
            owner_href="/principals/user/",
        )


async def test_propfind_principals_collection_and_unknown_principal() -> None:
    """PROPFIND /principals/ reports collection only; unknown principals raise FileNotFoundError."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore()

    coll_ms = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(
            href="/principals/",
            depth=0,
            requested_props=[PropertyTag(DAV, DavProp.RESOURCETYPE)],
            user_id="user",
        ),
    )
    assert coll_ms.responses[0].propstats[0].properties[
        PropertyTag(DAV, DavProp.RESOURCETYPE)
    ] == ["collection"]

    with pytest.raises(FileNotFoundError):
        await evaluate_propfind(
            store,
            p_store,
            PropfindQuery(
                href="/principals/unknown/",
                depth=0,
                requested_props=[PropertyTag(DAV, DavProp.RESOURCETYPE)],
                user_id="user",
            ),
            owner_href="/principals/user/",
        )


async def test_evaluate_principal_search_preserves_caller_and_owner() -> None:
    """principal-property-search exposes target displayname alongside caller current-user-principal and owner."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/calendars/alice/",
        email="mailto:alice@example.com",
        display_name="Alice",
    )
    bob = PrincipalInfo(
        user_id="bob",
        principal_path="/principals/bob/",
        calendar_home_path="/calendars/bob/",
        email="mailto:bob@example.com",
        display_name="Bob",
    )
    p_store = InMemoryPrincipalStore(principals=[alice, bob])
    ms = await evaluate_principal_search(
        p_store,
        PrincipalSearchQuery(
            criteria=[SearchCriteria(prop_tag="email", match="bob@example.com")],
            props=[
                PropertyTag(DAV, DavProp.DISPLAYNAME),
                PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL),
                PropertyTag(DAV, DavProp.OWNER),
            ],
            user_id="alice",
        ),
        owner_href="/principals/alice/",
    )
    props = ms.responses[0].propstats[0].properties
    assert props[PropertyTag(DAV, DavProp.DISPLAYNAME)] == "Bob"
    assert (
        props[PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL)] == "/principals/alice/"
    )
    assert props[PropertyTag(DAV, DavProp.OWNER)] == "/principals/alice/"


async def test_evaluate_propfind_owner_requires_explicit_owner_href() -> None:
    """evaluate_propfind uses explicit owner_href and does not infer owner from caller user_id."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore()
    owner_tag = PropertyTag(DAV, "owner")
    query = PropfindQuery(
        href="/", depth=0, requested_props=[owner_tag], user_id="user"
    )

    unowned = await evaluate_propfind(store, p_store, query)
    assert (
        unowned.responses[0].propstats[0].properties[owner_tag]
        is SpecialPropertyValue.EMPTY_HREF
    )

    owned = await evaluate_propfind(
        store, p_store, query, owner_href="/principals/alice/"
    )
    assert owned.responses[0].propstats[0].properties[owner_tag] == "/principals/alice/"


async def test_evaluate_propfind_sentinels_and_empty_acl() -> None:
    """Sentinels distinguish empty hrefs, unauthenticated, and 404 None; empty ACL fails closed."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore()
    await store.create_collection("/work")
    await store.set_acl("/work/", serialize_acl([]))

    requested = [
        PropertyTag(DAV, DavProp.OWNER),
        PropertyTag(DAV, DavProp.GROUP),
        PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL),
        PropertyTag(DAV, DavProp.ACL),
        PropertyTag(DAV, DavProp.CURRENT_USER_PRIVILEGE_SET),
        PropertyTag(DAV, "missing-prop"),
    ]
    ms = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(
            href="/work/",
            depth=0,
            requested_props=requested,
            user_id=None,
        ),
        owner_href="/principals/alice/",
    )
    ok_props = next(
        ps for ps in ms.responses[0].propstats if ps.status_code == 200
    ).properties
    err_props = next(
        ps for ps in ms.responses[0].propstats if ps.status_code == 404
    ).properties
    assert ok_props[PropertyTag(DAV, DavProp.OWNER)] == "/principals/alice/"
    assert ok_props[PropertyTag(DAV, DavProp.GROUP)] is SpecialPropertyValue.EMPTY_HREF
    assert (
        ok_props[PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL)]
        is SpecialPropertyValue.UNAUTHENTICATED
    )
    # Explicit empty ACL must fail closed rather than reverting to default owner ACL.
    assert ok_props[PropertyTag(DAV, DavProp.ACL)] == []
    assert ok_props[PropertyTag(DAV, DavProp.CURRENT_USER_PRIVILEGE_SET)] == []
    assert err_props == {PropertyTag(DAV, "missing-prop"): None}


def test_property_specs_drive_proppatch_registries() -> None:
    """PROPPATCH protection sets derive from PROPERTY_SPECS and exclude collection-only tags from allprop."""
    assert PropertyTag(DAV, DavProp.RESOURCETYPE) in PROTECTED_PROPERTIES
    assert PropertyTag(DAV, DavProp.ACL) in PROTECTED_PROPERTIES
    assert PropertyTag(DAV, DavProp.DISPLAYNAME) not in PROTECTED_PROPERTIES
    assert (
        PropertyTag(CALDAV, "calendar-description") in COLLECTION_ONLY_CALDAV_PROPERTIES
    )
    assert PropertyTag(CALDAV, "calendar-timezone") in COLLECTION_ONLY_CALDAV_PROPERTIES
    for tag in COLLECTION_ONLY_CALDAV_PROPERTIES:
        assert not PROPERTY_SPECS[tag].include_in_allprop


@pytest.mark.parametrize(
    ("criteria", "expected_hrefs"),
    [
        (
            [
                SearchCriteria(prop_tag="displayname", match="  alice  "),
                SearchCriteria(prop_tag="email", match="alice@example.com"),
            ],
            ["/principals/alice/"],
        ),
        (
            [
                SearchCriteria(prop_tag="displayname", match="Alice"),
                SearchCriteria(prop_tag="email", match="bob@example.com"),
            ],
            [],
        ),
        (
            [SearchCriteria(prop_tag="displayname", match="example.com")],
            [],
        ),
        (
            [SearchCriteria(prop_tag="displayname", match="charlie")],
            [],
        ),
        (
            [SearchCriteria(prop_tag="calendar-user-address-set", match="bob@")],
            ["/principals/bob/"],
        ),
        (
            [SearchCriteria(prop_tag="bogus", match="alice")],
            [],
        ),
        (
            [SearchCriteria(prop_tag="bogus", match="")],
            [],
        ),
        (
            [
                SearchCriteria(prop_tag="displayname", match="Alice"),
                SearchCriteria(prop_tag="bogus", match=""),
            ],
            [],
        ),
        (
            [SearchCriteria(prop_tag="displayname", match="   ")],
            [],
        ),
        (
            [
                SearchCriteria(prop_tag="displayname", match="Alice"),
                SearchCriteria(prop_tag="email", match="   "),
            ],
            [],
        ),
    ],
    ids=[
        "and-match-with-trim",
        "and-mismatch",
        "email-does-not-match-displayname",
        "missing-displayname-does-not-match",
        "calendar-user-address-set",
        "unsearchable-prop",
        "unsearchable-empty-match",
        "mixed-valid-and-unsearchable-empty",
        "whitespace-only-match",
        "and-valid-with-whitespace-only",
    ],
)
async def test_evaluate_principal_search_and_prop_scoping(
    criteria: list[SearchCriteria],
    expected_hrefs: list[str],
) -> None:
    """evaluate_principal_search applies logical AND scoped to each criterion's prop_tag."""
    principals = [
        PrincipalInfo(
            user_id="alice",
            principal_path="/principals/alice/",
            calendar_home_path="/calendars/alice/",
            email="mailto:alice@example.com",
            display_name="Alice",
        ),
        PrincipalInfo(
            user_id="bob",
            principal_path="/principals/bob/",
            calendar_home_path="/calendars/bob/",
            email="mailto:bob@example.com",
            display_name="Bob",
        ),
        PrincipalInfo(
            user_id="charlie",
            principal_path="/principals/charlie/",
            calendar_home_path="/calendars/charlie/",
            email="mailto:charlie@example.com",
            display_name=None,
        ),
    ]
    p_store = InMemoryPrincipalStore(principals=principals)
    ms = await evaluate_principal_search(
        p_store,
        PrincipalSearchQuery(
            criteria=criteria,
            props=[PropertyTag(DAV, DavProp.DISPLAYNAME)],
            user_id="alice",
        ),
    )
    assert [r.href for r in ms.responses] == expected_hrefs
