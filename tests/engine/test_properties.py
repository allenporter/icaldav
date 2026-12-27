"""Unit tests for WebDAV/CalDAV property resolution, PROPFIND, and principal search."""

import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator, Sequence
from datetime import UTC, datetime
from unittest.mock import patch

import pytest

from icaldav.engine.acl import DEFAULT_SUPPORTED_PRIVILEGES
from icaldav.engine.property_specs import (
    CALDAV_PRINCIPAL_REPORT_CONFIG,
    PROPERTY_SPECS,
    caldav_property_specs,
    classify_caldav_collection,
    resolve_caldav_supported_reports,
)
from icaldav.protocol import CALDAV, CALSERVER, CalDavProp, CalDavReport, CalDavTag
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.types import (
    CalendarResource,
    CalendarStore,
    CollectionKind,
    PrincipalInfo,
    PrincipalStore,
)
from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
    serialize_acl,
)
from icaldav.webdav.engine.expand import (
    MAX_EXPAND_PROPERTY_EXPANSIONS,
    ExpandLimitError,
)
from icaldav.webdav.engine.expand import (
    evaluate_expand_property as _webdav_evaluate_expand_property,
)
from icaldav.webdav.engine.models import (
    AclPrincipalPropSetQuery,
    ExpandedPropertyValue,
    ExpandPropertyQuery,
    PrincipalMatchQuery,
    PrincipalSearchQuery,
    PropertyExpandSpec,
    PropfindMode,
    PropfindQuery,
    PropfindRequest,
    SearchCriteria,
    SpecialPropertyValue,
    WebDavMultiStatus,
)
from icaldav.webdav.engine.principal_reports import (
    UnsupportedReportError,
)
from icaldav.webdav.engine.principal_reports import (
    evaluate_acl_principal_prop_set as _webdav_evaluate_acl_principal_prop_set,
)
from icaldav.webdav.engine.principal_reports import (
    evaluate_principal_match as _webdav_evaluate_principal_match,
)
from icaldav.webdav.engine.principal_search import (
    evaluate_principal_search as _webdav_evaluate_principal_search,
)
from icaldav.webdav.engine.prop_eval import evaluate_resource_properties
from icaldav.webdav.engine.prop_eval import (
    required_privileges_for_propfind as _webdav_required_privileges_for_propfind,
)
from icaldav.webdav.engine.property_specs import (
    WebDavResourceKind,
    WebDavResourceTarget,
)
from icaldav.webdav.engine.propfind import evaluate_webdav_propfind
from icaldav.webdav.engine.propfind_targets import PropfindDeps
from icaldav.webdav.protocol import DAV, DavPrivilege, DavProp, DavReport
from icaldav.webdav.store.protocols import (
    AclStore,
    LockStore,
    PropertyStore,
    SyncStore,
    WebDavStore,
)
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath
from icaldav.webdav.xml.codec import encode_infoset
from icaldav.xml.proppatch import encode_supported_calendar_component_set

PROTECTED_PROPERTIES: frozenset[PropertyTag] = frozenset(
    tag for tag, spec in PROPERTY_SPECS.items() if spec.protected
)
COLLECTION_ONLY_CALDAV_PROPERTIES: frozenset[PropertyTag] = frozenset(
    tag for tag, spec in PROPERTY_SPECS.items() if spec.collection_only
)


def _deps(
    store: CalendarStore,
    principal_store: PrincipalStore,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
) -> PropfindDeps:
    assert isinstance(store, WebDavStore)
    return PropfindDeps(
        store=store,
        specs=caldav_property_specs(max_resource_size),
        property_store=store if isinstance(store, PropertyStore) else None,
        lock_store=store if isinstance(store, LockStore) else None,
        acl_store=store if isinstance(store, AclStore) else None,
        sync_store=store if isinstance(store, SyncStore) else None,
        principal_store=principal_store,
        owner_href=owner_href,
        collection_classifier=classify_caldav_collection,
        supported_privileges=DEFAULT_SUPPORTED_PRIVILEGES,
        supported_reports_resolver=resolve_caldav_supported_reports,
    )


def required_privileges_for_propfind(
    request: PropfindRequest,
) -> tuple[PropertyTag, ...]:
    return _webdav_required_privileges_for_propfind(request, PROPERTY_SPECS)


async def evaluate_propfind(
    store: CalendarStore,
    principal_store: PrincipalStore,
    query: PropfindQuery,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
    resources: Sequence[CalendarResource] | None = None,
    collections: Sequence[CollectionPath] | None = None,
) -> WebDavMultiStatus:
    deps = _deps(
        store,
        principal_store,
        owner_href=owner_href,
        max_resource_size=max_resource_size,
    )
    allowed_res = {res.href for res in resources} if resources is not None else None
    allowed_colls = (
        {f"{c.canonical}/" for c in collections if c.canonical != "/.well-known"}
        if collections is not None
        else None
    )
    seen: set[str] = set()

    def _allow_member(href: str, _raw_acl: str | None) -> bool:
        if href == "/.well-known/" or href in seen:
            return False
        if (
            allowed_res is not None
            and not href.endswith("/")
            and href not in allowed_res
        ):
            return False
        if (
            allowed_colls is not None
            and href.endswith("/")
            and href not in allowed_colls
        ):
            return False
        seen.add(href)
        return True

    return await evaluate_webdav_propfind(deps, query, allow_member=_allow_member)


async def evaluate_expand_property(
    store: CalendarStore,
    principal_store: PrincipalStore,
    query: ExpandPropertyQuery,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
    origin: tuple[str, str, int] | None = None,
    base_path: str = "",
    resources: Sequence[CalendarResource] | None = None,
    collections: Sequence[CollectionPath] | None = None,
) -> WebDavMultiStatus:
    deps = _deps(
        store,
        principal_store,
        owner_href=owner_href,
        max_resource_size=max_resource_size,
    )
    allowed_child_hrefs: frozenset[str] | None = None
    if resources is not None or collections is not None:
        allowed: set[str] = set()
        if resources is not None:
            allowed.update(res.href for res in resources)
        if collections is not None:
            allowed.update(f"{coll.canonical}/" for coll in collections)
        allowed_child_hrefs = frozenset(allowed)
    return await _webdav_evaluate_expand_property(
        deps,
        query,
        origin=origin,
        base_path=base_path,
        config=CALDAV_PRINCIPAL_REPORT_CONFIG,
        allowed_child_hrefs=allowed_child_hrefs,
    )


async def evaluate_acl_principal_prop_set(
    store: CalendarStore,
    principal_store: PrincipalStore,
    query: AclPrincipalPropSetQuery,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
    origin: tuple[str, str, int] | None = None,
    base_path: str = "",
) -> WebDavMultiStatus:
    deps = _deps(
        store,
        principal_store,
        owner_href=owner_href,
        max_resource_size=max_resource_size,
    )
    return await _webdav_evaluate_acl_principal_prop_set(
        deps,
        query,
        origin=origin,
        base_path=base_path,
        config=CALDAV_PRINCIPAL_REPORT_CONFIG,
    )


async def evaluate_principal_match(
    store: CalendarStore,
    principal_store: PrincipalStore,
    query: PrincipalMatchQuery,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
    origin: tuple[str, str, int] | None = None,
    base_path: str = "",
) -> WebDavMultiStatus:
    deps = _deps(
        store,
        principal_store,
        owner_href=owner_href,
        max_resource_size=max_resource_size,
    )
    return await _webdav_evaluate_principal_match(
        deps,
        query,
        origin=origin,
        base_path=base_path,
        config=CALDAV_PRINCIPAL_REPORT_CONFIG,
    )


async def evaluate_principal_search(
    store: CalendarStore,
    principal_store: PrincipalStore,
    query: PrincipalSearchQuery,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
    origin: tuple[str, str, int] | None = None,
) -> WebDavMultiStatus:
    deps = _deps(
        store,
        principal_store,
        owner_href=owner_href,
        max_resource_size=max_resource_size,
    )
    return await _webdav_evaluate_principal_search(
        deps,
        query,
        origin=origin,
        config=CALDAV_PRINCIPAL_REPORT_CONFIG,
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


async def test_evaluate_propfind_root(
    store: MemoryStore, p_store: InMemoryPrincipalStore
) -> None:
    """Test PROPFIND on the root path."""

    query = PropfindQuery(
        href="/",
        depth=0,
        request=PropfindRequest(mode=PropfindMode.ALLPROP),
        user_id="user",
    )
    result = await evaluate_propfind(store, p_store, query)
    assert len(result.responses) == 1
    resp = result.responses[0]
    assert resp.href == "/"
    ok_block = next(b for b in resp.propstats if b.status_code == 200)
    assert PropertyTag(DAV, "resourcetype") in ok_block.properties
    assert ok_block.properties[PropertyTag(DAV, "resourcetype")] == ["collection"]


async def test_evaluate_propfind_principal(store: MemoryStore) -> None:
    """Test PROPFIND on a principal path with display_name set."""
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
        request=PropfindRequest(
            mode=PropfindMode.PROP,
            props=(
                PropertyTag(DAV, "resourcetype"),
                PropertyTag(DAV, "displayname"),
                PropertyTag(DAV, "nonexistent"),
            ),
        ),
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


async def test_evaluate_propfind_principal_allprop_omits_calendar_home_set() -> None:
    """Bare allprop omits CALDAV:calendar-home-set and DAV:current-user-principal; allprop+include returns them."""
    home_tag = PropertyTag(CALDAV, "calendar-home-set")
    cup_tag = PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL)
    store, p_store = await _make_work_calendar_with_principals()

    bare = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(
            href="/principals/alice/",
            depth=0,
            request=PropfindRequest(mode=PropfindMode.ALLPROP),
            user_id="alice",
        ),
    )
    bare_ok = next(b for b in bare.responses[0].propstats if b.status_code == 200)
    assert home_tag not in bare_ok.properties
    assert cup_tag not in bare_ok.properties

    included = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(
            href="/principals/alice/",
            depth=0,
            request=PropfindRequest(
                mode=PropfindMode.ALLPROP, props=(home_tag, cup_tag)
            ),
            user_id="alice",
        ),
    )
    included_ok = next(
        b for b in included.responses[0].propstats if b.status_code == 200
    )
    assert included_ok.properties[home_tag] == "/calendars/alice/"
    assert included_ok.properties[cup_tag] == "/principals/alice/"

    propnames = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(
            href="/principals/alice/",
            depth=0,
            request=PropfindRequest(mode=PropfindMode.PROPNAME),
            user_id="alice",
        ),
    )
    propname_ok = next(
        b for b in propnames.responses[0].propstats if b.status_code == 200
    )
    assert home_tag in propname_ok.properties


async def test_evaluate_propfind_principal_without_displayname(
    store: MemoryStore,
) -> None:
    """PROPFIND on a principal with display_name=None falls back to user_id (RFC 3744 §4)."""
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
        request=PropfindRequest(
            mode=PropfindMode.PROP,
            props=(
                PropertyTag(DAV, "resourcetype"),
                PropertyTag(DAV, "displayname"),
            ),
        ),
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
    assert ok_block.properties[PropertyTag(DAV, "displayname")] == "user"
    assert not any(b.status_code == 404 for b in resp.propstats)


async def test_evaluate_propfind_calendar_collection(
    store: MemoryStore, p_store: InMemoryPrincipalStore
) -> None:
    """Test PROPFIND on a calendar collection."""

    await store.create_collection("/work", kind=CollectionKind.CALENDAR)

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
        request=PropfindRequest(mode=PropfindMode.ALLPROP),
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
        request=PropfindRequest(
            mode=PropfindMode.PROP,
            props=(
                PropertyTag(DAV, "getetag"),
                PropertyTag(DAV, "resourcetype"),
            ),
        ),
        user_id="user",
    )
    result_d1 = await evaluate_propfind(store, p_store, query_d1)
    assert len(result_d1.responses) == 2
    assert result_d1.responses[0].href == "/work/"
    assert result_d1.responses[1].href == "/work/event1.ics"
    res_ok = next(b for b in result_d1.responses[1].propstats if b.status_code == 200)
    assert res_ok.properties[PropertyTag(DAV, "getetag")] == "etag-123"
    assert res_ok.properties[PropertyTag(DAV, "resourcetype")] == []


async def test_evaluate_propfind_resource(
    store: MemoryStore, p_store: InMemoryPrincipalStore
) -> None:
    """Test PROPFIND on a single resource."""

    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    res = CalendarResource(
        path=ResourcePath.parse("/work/event1.ics"),
        etag="etag-123",
        ics_data=SAMPLE_VEVENT,
    )
    await store.save_resource(res)

    query = PropfindQuery(
        href="/work/event1.ics",
        depth=0,
        request=PropfindRequest(
            mode=PropfindMode.PROP, props=(PropertyTag(DAV, "getetag"),)
        ),
        user_id="user",
    )
    result = await evaluate_propfind(store, p_store, query)
    assert len(result.responses) == 1
    ok_block = next(b for b in result.responses[0].propstats if b.status_code == 200)
    assert ok_block.properties[PropertyTag(DAV, "getetag")] == "etag-123"


async def test_evaluate_propfind_missing_resource(
    store: MemoryStore, p_store: InMemoryPrincipalStore
) -> None:
    """Test PROPFIND on a non-existent path raises FileNotFoundError."""

    query = PropfindQuery(
        href="/work/missing.ics",
        depth=0,
        request=PropfindRequest(mode=PropfindMode.ALLPROP),
        user_id="user",
    )
    with pytest.raises(FileNotFoundError):
        await evaluate_propfind(store, p_store, query)


@pytest.mark.parametrize("depth", [0, 1])
async def test_evaluate_propfind_missing_collection_raises(
    store: MemoryStore, p_store: InMemoryPrincipalStore, depth: int
) -> None:
    """PROPFIND on a nonexistent top-level collection raises FileNotFoundError."""

    query = PropfindQuery(
        href="/missing/",
        depth=depth,
        request=PropfindRequest(mode=PropfindMode.ALLPROP),
        user_id="user",
    )
    with pytest.raises(FileNotFoundError):
        await evaluate_propfind(store, p_store, query)


async def test_evaluate_principal_search(
    store: MemoryStore, p_store: InMemoryPrincipalStore
) -> None:
    """Test principal-property-search."""

    dummy = PrincipalInfo(
        user_id="testuser",
        principal_path="/principals/testuser/",
        calendar_home_path="/calendars/testuser/",
        email="mailto:test@example.com",
    )
    await p_store.add_principal(dummy)

    query_search = PrincipalSearchQuery(
        criteria=[
            SearchCriteria(prop_tag=PropertyTag(DAV, "email"), match="test@example.com")
        ],
        props=[PropertyTag(DAV, "displayname")],
        user_id="testuser",
    )
    result_search = await evaluate_principal_search(
        store,
        p_store,
        query_search,
        owner_href="/principals/testuser/",
    )
    assert len(result_search.responses) == 1
    assert result_search.responses[0].href == "/principals/testuser/"

    query_empty = PrincipalSearchQuery(
        criteria=[],
        props=[PropertyTag(DAV, "displayname")],
        user_id="testuser",
    )
    result_empty = await evaluate_principal_search(
        store,
        p_store,
        query_empty,
        owner_href="/principals/testuser/",
    )
    assert result_empty.responses == []


async def test_engine_supported_calendar_component_set_includes_vjournal(
    store: MemoryStore, p_store: InMemoryPrincipalStore
) -> None:
    """Calendar collections advertise VEVENT, VTODO, and VJOURNAL."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)

    comp_tag = PropertyTag(CALDAV, "supported-calendar-component-set")
    result = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(
            href="/work/",
            depth=0,
            request=PropfindRequest(mode=PropfindMode.PROP, props=(comp_tag,)),
            user_id=None,
        ),
    )
    assert result.responses[0].propstats[0].properties[comp_tag] == [
        "VEVENT",
        "VTODO",
        "VJOURNAL",
    ]


async def test_engine_supported_calendar_component_set_uses_stored_value(
    store: MemoryStore, p_store: InMemoryPrincipalStore
) -> None:
    """Persisted supported-calendar-component-set overrides the default advertisement."""
    await store.create_collection("/tasks", kind=CollectionKind.CALENDAR)
    comp_tag = PropertyTag(CALDAV, "supported-calendar-component-set")
    await store.set_properties(
        CollectionPath.parse("/tasks/"),
        {comp_tag: encode_supported_calendar_component_set(["VTODO"])},
    )

    result = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(
            href="/tasks/",
            depth=0,
            request=PropfindRequest(mode=PropfindMode.PROP, props=(comp_tag,)),
            user_id=None,
        ),
    )
    assert result.responses[0].propstats[0].properties[comp_tag] == ["VTODO"]


async def test_evaluate_propfind_max_resource_size_and_prefetched_resources(
    store: MemoryStore, p_store: InMemoryPrincipalStore
) -> None:
    """Explicit max_resource_size is exposed and pre-fetched resources=[] skips extra store reads."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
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
        PropfindQuery(
            href="/work/",
            depth=1,
            request=PropfindRequest(mode=PropfindMode.PROP, props=(mrs_tag,)),
            user_id=None,
        ),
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
                PropertyTag(DAV, DavReport.ACL_PRINCIPAL_PROP_SET),
                PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
                PropertyTag(DAV, DavReport.PRINCIPAL_MATCH),
                PropertyTag(DAV, DavReport.PRINCIPAL_SEARCH_PROPERTY_SET),
                PropertyTag(CALDAV, CalDavReport.FREE_BUSY_QUERY),
            ],
        ),
        (
            "/principals/",
            200,
            [
                PropertyTag(DAV, DavReport.EXPAND_PROPERTY),
                PropertyTag(DAV, DavReport.ACL_PRINCIPAL_PROP_SET),
                PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
                PropertyTag(DAV, DavReport.PRINCIPAL_MATCH),
                PropertyTag(DAV, DavReport.PRINCIPAL_SEARCH_PROPERTY_SET),
                PropertyTag(CALDAV, CalDavReport.FREE_BUSY_QUERY),
            ],
        ),
        (
            "/principals/user/",
            200,
            [
                PropertyTag(DAV, DavReport.EXPAND_PROPERTY),
                PropertyTag(DAV, DavReport.ACL_PRINCIPAL_PROP_SET),
                PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
            ],
        ),
        (
            "/work/",
            200,
            [
                PropertyTag(DAV, DavReport.EXPAND_PROPERTY),
                PropertyTag(DAV, DavReport.ACL_PRINCIPAL_PROP_SET),
                PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
                PropertyTag(DAV, DavReport.PRINCIPAL_MATCH),
                PropertyTag(DAV, DavReport.PRINCIPAL_SEARCH_PROPERTY_SET),
                PropertyTag(CALDAV, CalDavReport.FREE_BUSY_QUERY),
                PropertyTag(DAV, DavReport.SYNC_COLLECTION),
                PropertyTag(CALDAV, CalDavReport.CALENDAR_QUERY),
                PropertyTag(CALDAV, CalDavReport.CALENDAR_MULTIGET),
            ],
        ),
        (
            "/work/event1.ics",
            200,
            [
                PropertyTag(DAV, DavReport.EXPAND_PROPERTY),
                PropertyTag(DAV, DavReport.ACL_PRINCIPAL_PROP_SET),
                PropertyTag(CALDAV, CalDavReport.CALENDAR_QUERY),
                PropertyTag(CALDAV, CalDavReport.CALENDAR_MULTIGET),
            ],
        ),
    ],
    ids=["root", "collection", "principal", "calendar", "resource"],
)
async def test_evaluate_propfind_supported_report_set_by_kind(
    store: MemoryStore,
    p_store: InMemoryPrincipalStore,
    href: str,
    expected_status: int,
    expected_value: list[PropertyTag] | str,
) -> None:
    """DAV:supported-report-set advertises only reports supported on each target kind."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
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
        PropfindQuery(
            href=href,
            depth=0,
            request=PropfindRequest(mode=PropfindMode.PROP, props=(srs_tag,)),
            user_id=None,
        ),
    )
    assert len(result.responses) == 1
    assert len(result.responses[0].propstats) == 1
    block = result.responses[0].propstats[0]
    assert block.status_code == expected_status
    assert block.properties[srs_tag] == expected_value


@pytest.mark.parametrize(
    ("href", "expected_status", "expected_value"),
    [
        ("/", 404, None),
        ("/principals/", 404, None),
        ("/principals/user/", 404, None),
        ("/ordinary/", 404, None),
        ("/work/", 200, ["i;ascii-casemap", "i;octet"]),
        ("/work/event1.ics", 200, ["i;ascii-casemap", "i;octet"]),
    ],
    ids=["root", "principals", "principal", "ordinary", "calendar", "resource"],
)
async def test_evaluate_propfind_supported_collation_set_by_kind(
    store: MemoryStore,
    p_store: InMemoryPrincipalStore,
    href: str,
    expected_status: int,
    expected_value: list[str] | None,
) -> None:
    """icaldav exposes supported-collation-set only on calendar collections and calendar object resources."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    await store.create_collection("/ordinary", kind=CollectionKind.COLLECTION)
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/event1.ics"),
            etag="etag-123",
            ics_data=SAMPLE_VEVENT,
        )
    )

    scs_tag = PropertyTag(CALDAV, CalDavProp.SUPPORTED_COLLATION_SET)
    assert scs_tag in PROTECTED_PROPERTIES
    assert not PROPERTY_SPECS[scs_tag].include_in_allprop
    result = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(
            href=href,
            depth=0,
            request=PropfindRequest(mode=PropfindMode.PROP, props=(scs_tag,)),
            user_id=None,
        ),
    )
    block = result.responses[0].propstats[0]
    assert block.status_code == expected_status
    assert block.properties[scs_tag] == expected_value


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
    store: MemoryStore,
    p_store: InMemoryPrincipalStore,
    href: str,
    absent_tag: PropertyTag,
) -> None:
    """allprop emits only a 200 propstat and omits undefined properties without 404 blocks."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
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
        PropfindQuery(
            href=href,
            depth=0,
            request=PropfindRequest(mode=PropfindMode.ALLPROP),
            user_id=None,
        ),
    )
    assert len(result.responses) == 1
    propstats = result.responses[0].propstats
    assert [block.status_code for block in propstats] == [200]
    assert absent_tag not in propstats[0].properties


async def test_evaluate_expand_property_multi_hop_and_target_principal_isolation(
    store: MemoryStore,
) -> None:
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
    p_store = InMemoryPrincipalStore(principals=[alice, bob])
    await store.create_collection(
        CollectionPath.parse("/work/"), kind=CollectionKind.CALENDAR
    )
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


async def test_evaluate_expand_property_handles_empty_cycles_external_missing_and_unregistered(
    store: MemoryStore,
) -> None:
    """Empty requests emit 200 propstat; cycles and external hrefs stay unexpanded; unregistered callers fail closed."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/calendars/alice/",
        email="mailto:alice@example.com",
        display_name="Alice",
    )
    p_store = InMemoryPrincipalStore(principals=[alice])
    await store.create_collection(
        CollectionPath.parse("/work/"), kind=CollectionKind.CALENDAR
    )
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


async def test_evaluate_expand_property_enforces_expansion_budget(
    store: MemoryStore, p_store: InMemoryPrincipalStore
) -> None:
    """Repeated hrefs chaining past MAX_EXPAND_PROPERTY_EXPANSIONS raise ExpandLimitError."""
    await store.create_collection(
        CollectionPath.parse("/work/"), kind=CollectionKind.CALENDAR
    )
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


async def test_evaluate_expand_property_counts_duplicate_href_multiplicity(
    store: MemoryStore, p_store: InMemoryPrincipalStore
) -> None:
    """Chained duplicate <DAV:href> entries in dead XML properties hit ExpandLimitError."""
    await store.create_collection(
        CollectionPath.parse("/work/"), kind=CollectionKind.CALENDAR
    )
    # 3 levels of 12 identical hrefs => 12^3 = 1728 rendered subtrees > 1024
    for idx in range(3):
        res_path = ResourcePath.parse(f"/work/n{idx}.ics")
        await store.save_resource(
            CalendarResource(path=res_path, etag=f"n{idx}", ics_data=SAMPLE_VEVENT)
        )
        if idx < 2:
            dups = f"<d:href>/work/n{idx + 1}.ics</d:href>" * 12
            await store.set_properties(
                res_path,
                {
                    PropertyTag("urn:x", "fan"): encode_infoset(
                        ET.fromstring(
                            f'<x:fan xmlns:x="urn:x" xmlns:d="DAV:">{dups}</x:fan>'
                        )
                    )
                },
            )
    root_dups = "<d:href>/work/n0.ics</d:href>" * 12
    await store.set_properties(
        CollectionPath.parse("/work/"),
        {
            PropertyTag("urn:x", "fan"): encode_infoset(
                ET.fromstring(
                    f'<x:fan xmlns:x="urn:x" xmlns:d="DAV:">{root_dups}</x:fan>'
                )
            )
        },
    )
    fan_tag = PropertyTag("urn:x", "fan")
    with pytest.raises(ExpandLimitError):
        await evaluate_expand_property(
            store,
            p_store,
            ExpandPropertyQuery(
                href="/work/",
                depth=0,
                properties=(
                    PropertyExpandSpec(
                        tag=fan_tag,
                        children=(
                            PropertyExpandSpec(
                                tag=fan_tag,
                                children=(
                                    PropertyExpandSpec(
                                        tag=fan_tag,
                                        children=(
                                            PropertyExpandSpec(
                                                tag=PropertyTag(DAV, DavProp.GETETAG)
                                            ),
                                        ),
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


async def test_propfind_principals_collection_and_unknown_principal(
    store: MemoryStore, p_store: InMemoryPrincipalStore
) -> None:
    """PROPFIND /principals/ reports collection only; unknown principals raise FileNotFoundError."""

    coll_ms = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(
            href="/principals/",
            depth=0,
            request=PropfindRequest(
                mode=PropfindMode.PROP,
                props=(PropertyTag(DAV, DavProp.RESOURCETYPE),),
            ),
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
                request=PropfindRequest(
                    mode=PropfindMode.PROP,
                    props=(PropertyTag(DAV, DavProp.RESOURCETYPE),),
                ),
                user_id="user",
            ),
            owner_href="/principals/user/",
        )


async def test_evaluate_principal_search_preserves_caller_and_owner(
    store: MemoryStore,
) -> None:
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
        store,
        p_store,
        PrincipalSearchQuery(
            criteria=[
                SearchCriteria(
                    prop_tag=PropertyTag(DAV, "email"), match="bob@example.com"
                )
            ],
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


async def test_evaluate_propfind_owner_requires_explicit_owner_href(
    store: MemoryStore, p_store: InMemoryPrincipalStore
) -> None:
    """evaluate_propfind uses explicit owner_href and does not infer owner from caller user_id."""
    owner_tag = PropertyTag(DAV, "owner")
    query = PropfindQuery(
        href="/",
        depth=0,
        request=PropfindRequest(mode=PropfindMode.PROP, props=(owner_tag,)),
        user_id="user",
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


async def test_evaluate_propfind_sentinels_and_empty_acl(
    store: MemoryStore, p_store: InMemoryPrincipalStore
) -> None:
    """Sentinels distinguish empty hrefs, unauthenticated, and 404 None; empty ACL fails closed."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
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
            request=PropfindRequest(mode=PropfindMode.PROP, props=tuple(requested)),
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


@pytest.fixture
async def store() -> AsyncGenerator[MemoryStore]:
    """Yield a fresh in-memory calendar store closed on teardown."""
    mem = MemoryStore()
    try:
        yield mem
    finally:
        await mem.close()


@pytest.fixture
async def p_store() -> AsyncGenerator[InMemoryPrincipalStore]:
    """Yield a fresh default in-memory principal store closed on teardown."""
    principals = InMemoryPrincipalStore()
    try:
        yield principals
    finally:
        await principals.close()


def test_evaluate_resource_standard_live_metadata_and_null_omission() -> None:
    """Standard live metadata formats RFC 3339/bytes/media-type and returns 404 when unset."""
    created = datetime(2026, 3, 4, 5, 6, 7, tzinfo=UTC)
    modified = datetime(2026, 3, 5, 6, 7, 8, tzinfo=UTC)
    tags = (
        PropertyTag(DAV, DavProp.CREATIONDATE),
        PropertyTag(DAV, DavProp.GETCONTENTLENGTH),
        PropertyTag(DAV, DavProp.GETCONTENTTYPE),
        PropertyTag(DAV, DavProp.GETLASTMODIFIED),
    )
    populated = WebDavResourceTarget(
        href="/work/ev.ics",
        kind=WebDavResourceKind.RESOURCE,
        content_type="text/calendar; charset=utf-8",
        content_length=128,
        created_at=created,
        last_modified=modified,
    )
    status = evaluate_resource_properties(populated, tags, PROPERTY_SPECS)
    assert [b.status_code for b in status.propstats] == [200]
    props = status.propstats[0].properties
    assert props[PropertyTag(DAV, DavProp.CREATIONDATE)] == "2026-03-04T05:06:07Z"
    assert props[PropertyTag(DAV, DavProp.GETCONTENTLENGTH)] == "128"
    assert (
        props[PropertyTag(DAV, DavProp.GETCONTENTTYPE)]
        == "text/calendar; charset=utf-8"
    )
    assert (
        props[PropertyTag(DAV, DavProp.GETLASTMODIFIED)]
        == "Thu, 05 Mar 2026 06:07:08 GMT"
    )

    unset = WebDavResourceTarget(
        href="/work/",
        kind=WebDavResourceKind.COLLECTION,
        collection_kind=CalDavTag.CALENDAR,
    )
    unset_status = evaluate_resource_properties(unset, tags, PROPERTY_SPECS)
    assert [b.status_code for b in unset_status.propstats] == [404]
    assert set(unset_status.propstats[0].properties) == set(tags)


def test_property_specs_drive_proppatch_registries() -> None:
    """PROPPATCH protection sets derive from PROPERTY_SPECS and exclude collection-only tags from allprop."""
    assert PropertyTag(DAV, DavProp.RESOURCETYPE) in PROTECTED_PROPERTIES
    assert PropertyTag(DAV, DavProp.ACL) in PROTECTED_PROPERTIES
    assert PropertyTag(DAV, DavProp.DISPLAYNAME) not in PROTECTED_PROPERTIES
    for prop in (
        DavProp.CREATIONDATE,
        DavProp.GETCONTENTLENGTH,
        DavProp.GETCONTENTTYPE,
        DavProp.GETLASTMODIFIED,
    ):
        tag = PropertyTag(DAV, prop)
        assert tag in PROTECTED_PROPERTIES
        assert PROPERTY_SPECS[tag].include_in_allprop
    assert (
        PropertyTag(CALDAV, "calendar-description") in COLLECTION_ONLY_CALDAV_PROPERTIES
    )
    assert PropertyTag(CALDAV, "calendar-timezone") in COLLECTION_ONLY_CALDAV_PROPERTIES
    for tag in COLLECTION_ONLY_CALDAV_PROPERTIES:
        assert not PROPERTY_SPECS[tag].include_in_allprop


async def _make_work_calendar_with_principals(
    *,
    work_acl: list[AccessControlEntry] | None = None,
    work_props: dict[PropertyTag, str] | None = None,
) -> tuple[MemoryStore, InMemoryPrincipalStore]:
    """Create a MemoryStore with `/work/` and Alice/Bob principals."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/calendars/alice/",
        email="mailto:alice@example.com",
    )
    bob = PrincipalInfo(
        user_id="bob",
        principal_path="/principals/bob/",
        calendar_home_path="/calendars/bob/",
        email="mailto:bob@example.com",
    )
    store = MemoryStore()
    p_store = InMemoryPrincipalStore(principals=[alice, bob])
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    if work_props is not None:
        await store.set_properties(CollectionPath.parse("/work/"), work_props)
    if work_acl is not None:
        await store.set_acl("/work/", serialize_acl(work_acl))
    return store, p_store


async def test_evaluate_propfind_propname_includes_live_and_dead_props() -> None:
    """propname lists defined live (even non-allprop) and stored dead props as NAME_ONLY."""
    store, p_store = await _make_work_calendar_with_principals(
        work_props={
            PropertyTag(CALDAV, "calendar-description"): "Team calendar",
            PropertyTag("urn:example", "custom"): "value",
        }
    )
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/ev.ics"),
            etag="etag-1",
            ics_data=SAMPLE_VEVENT,
        )
    )

    ms = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(
            href="/work/",
            depth=1,
            request=PropfindRequest(mode=PropfindMode.PROPNAME),
            user_id="alice",
        ),
        owner_href="/principals/alice/",
        max_resource_size=4096,
    )
    assert [r.href for r in ms.responses] == ["/work/", "/work/ev.ics"]
    coll_props = ms.responses[0].propstats[0].properties
    res_props = ms.responses[1].propstats[0].properties
    assert all(v is SpecialPropertyValue.NAME_ONLY for v in coll_props.values())
    assert all(v is SpecialPropertyValue.NAME_ONLY for v in res_props.values())
    assert {
        PropertyTag(DAV, DavProp.RESOURCETYPE),
        PropertyTag(DAV, DavProp.OWNER),
        PropertyTag(DAV, DavProp.ACL),
        PropertyTag(DAV, DavProp.CURRENT_USER_PRIVILEGE_SET),
        PropertyTag(DAV, DavProp.LOCKDISCOVERY),
        PropertyTag(CALDAV, "max-resource-size"),
        PropertyTag(CALDAV, "calendar-description"),
        PropertyTag("urn:example", "custom"),
    }.issubset(coll_props)
    assert PropertyTag(CALDAV, "calendar-timezone") not in coll_props
    assert PropertyTag(DAV, DavProp.GETETAG) in res_props
    assert PropertyTag(CALDAV, "max-resource-size") not in res_props


async def test_evaluate_propfind_propname_omits_restricted_acl_props_per_target() -> (
    None
):
    """propname keeps DAV:read props even without owner_href and omits restricted ACL props when denied."""
    store, p_store = await _make_work_calendar_with_principals(
        work_acl=[
            AccessControlEntry(
                principal_href="/principals/bob/",
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
            )
        ]
    )

    ms_bob = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(
            href="/work/",
            depth=0,
            request=PropfindRequest(mode=PropfindMode.PROPNAME),
            user_id="bob",
        ),
        owner_href="/principals/alice/",
    )
    bob_props = ms_bob.responses[0].propstats[0].properties
    assert PropertyTag(DAV, DavProp.RESOURCETYPE) in bob_props
    assert PropertyTag(DAV, DavProp.ACL) not in bob_props
    assert PropertyTag(DAV, DavProp.CURRENT_USER_PRIVILEGE_SET) not in bob_props

    # Direct engine call with owner_href=None still exposes DAV:read properties.
    ms_unowned = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(
            href="/",
            depth=0,
            request=PropfindRequest(mode=PropfindMode.PROPNAME),
            user_id=None,
        ),
    )
    unowned_props = ms_unowned.responses[0].propstats[0].properties
    assert PropertyTag(DAV, DavProp.RESOURCETYPE) in unowned_props
    assert PropertyTag(DAV, DavProp.ACL) not in unowned_props
    assert PropertyTag(DAV, DavProp.CURRENT_USER_PRIVILEGE_SET) not in unowned_props


async def test_evaluate_propfind_allprop_with_include() -> None:
    """allprop + include adds requested live/dead props, omits duplicates, and reports 403/404."""
    custom_acl = [
        AccessControlEntry(
            principal_href="/principals/alice/",
            grant=(PropertyTag(DAV, DavPrivilege.ALL),),
        ),
        AccessControlEntry(
            principal_href="/principals/bob/",
            grant=(PropertyTag(DAV, DavPrivilege.READ),),
        ),
    ]
    store, p_store = await _make_work_calendar_with_principals(
        work_acl=custom_acl,
        work_props={PropertyTag(CALDAV, "calendar-description"): "Shared"},
    )

    include = (
        PropertyTag(DAV, DavProp.DISPLAYNAME),
        PropertyTag(DAV, DavProp.OWNER),
        PropertyTag(CALDAV, "calendar-description"),
        PropertyTag(CALDAV, "max-resource-size"),
        PropertyTag(DAV, DavProp.ACL),
        PropertyTag("urn:example", "missing"),
    )
    ms_alice = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(
            href="/work/",
            depth=0,
            request=PropfindRequest(mode=PropfindMode.ALLPROP, props=include),
            user_id="alice",
        ),
        owner_href="/principals/alice/",
        max_resource_size=8192,
    )
    by_status = {b.status_code: b.properties for b in ms_alice.responses[0].propstats}
    assert set(by_status) == {200, 404}
    assert by_status[200][PropertyTag(DAV, DavProp.OWNER)] == "/principals/alice/"
    assert by_status[200][PropertyTag(CALDAV, "calendar-description")] == "Shared"
    assert by_status[200][PropertyTag(CALDAV, "max-resource-size")] == "8192"
    assert by_status[200][PropertyTag(DAV, DavProp.ACL)] == custom_acl
    assert by_status[404] == {PropertyTag("urn:example", "missing"): None}

    ms_bob = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(
            href="/work/",
            depth=0,
            request=PropfindRequest(mode=PropfindMode.ALLPROP, props=include),
            user_id="bob",
        ),
        owner_href="/principals/alice/",
        max_resource_size=8192,
    )
    bob_by_status = {b.status_code: b.properties for b in ms_bob.responses[0].propstats}
    assert set(bob_by_status) == {200, 403, 404}
    assert PropertyTag(DAV, DavProp.ACL) not in bob_by_status[200]
    assert bob_by_status[403] == {PropertyTag(DAV, DavProp.ACL): None}
    assert bob_by_status[404] == {PropertyTag("urn:example", "missing"): None}


def test_required_privileges_for_propfind_deduplicates_read() -> None:
    """PROPNAME requires only DAV:read; ALLPROP deduplicates DAV:read alongside include privs."""
    read_priv = PropertyTag(DAV, DavPrivilege.READ)
    read_acl = PropertyTag(DAV, DavPrivilege.READ_ACL)
    assert required_privileges_for_propfind(
        PropfindRequest(mode=PropfindMode.PROPNAME)
    ) == (read_priv,)
    assert required_privileges_for_propfind(
        PropfindRequest(
            mode=PropfindMode.ALLPROP,
            props=(PropertyTag(DAV, DavProp.OWNER), PropertyTag(DAV, DavProp.ACL)),
        )
    ) == (read_priv, read_acl)


@pytest.mark.parametrize(
    ("criteria", "expected_hrefs"),
    [
        (
            [
                SearchCriteria(
                    prop_tag=PropertyTag(DAV, DavProp.DISPLAYNAME), match="  alice  "
                ),
                SearchCriteria(
                    prop_tag=PropertyTag(DAV, "email"), match="alice@example.com"
                ),
            ],
            ["/principals/alice/"],
        ),
        (
            [
                SearchCriteria(
                    prop_tag=PropertyTag(DAV, DavProp.DISPLAYNAME), match="Alice"
                ),
                SearchCriteria(
                    prop_tag=PropertyTag(DAV, "email"), match="bob@example.com"
                ),
            ],
            [],
        ),
        (
            [
                SearchCriteria(
                    prop_tag=PropertyTag(DAV, DavProp.DISPLAYNAME), match="example.com"
                )
            ],
            [],
        ),
        (
            [
                SearchCriteria(
                    prop_tag=PropertyTag(DAV, DavProp.DISPLAYNAME), match="charlie"
                )
            ],
            ["/principals/charlie/"],
        ),
        (
            [
                SearchCriteria(
                    prop_tag=PropertyTag(CALDAV, "calendar-user-address-set"),
                    match="bob@",
                )
            ],
            ["/principals/bob/"],
        ),
        (
            [SearchCriteria(prop_tag=PropertyTag(DAV, "bogus"), match="alice")],
            [],
        ),
        (
            [SearchCriteria(prop_tag=PropertyTag(DAV, "bogus"), match="")],
            [],
        ),
        (
            [
                SearchCriteria(
                    prop_tag=PropertyTag(DAV, DavProp.DISPLAYNAME), match="Alice"
                ),
                SearchCriteria(prop_tag=PropertyTag(DAV, "bogus"), match=""),
            ],
            [],
        ),
        (
            [
                SearchCriteria(
                    prop_tag=PropertyTag(DAV, DavProp.DISPLAYNAME), match="   "
                )
            ],
            [],
        ),
        (
            [
                SearchCriteria(
                    prop_tag=PropertyTag(DAV, DavProp.DISPLAYNAME), match="Alice"
                ),
                SearchCriteria(prop_tag=PropertyTag(DAV, "email"), match="   "),
            ],
            [],
        ),
    ],
    ids=[
        "and-match-with-trim",
        "and-mismatch",
        "email-does-not-match-displayname",
        "missing-displayname-falls-back-to-user-id",
        "calendar-user-address-set",
        "unsearchable-prop",
        "unsearchable-empty-match",
        "mixed-valid-and-unsearchable-empty",
        "whitespace-only-match",
        "and-valid-with-whitespace-only",
    ],
)
async def test_evaluate_principal_search_and_prop_scoping(
    store: MemoryStore,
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
        store,
        p_store,
        PrincipalSearchQuery(
            criteria=criteria,
            props=[PropertyTag(DAV, DavProp.DISPLAYNAME)],
            user_id="alice",
        ),
        owner_href="/principals/alice/",
    )
    assert [r.href for r in ms.responses] == expected_hrefs


async def test_evaluate_principal_search_unknown_user_returns_empty(
    store: MemoryStore,
) -> None:
    """evaluate_principal_search returns no matches for an unknown user_id instead of KeyError."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/calendars/alice/",
        email="mailto:alice@example.com",
        display_name="Alice",
    )
    p_store = InMemoryPrincipalStore(principals=[alice])
    try:
        ms = await evaluate_principal_search(
            store,
            p_store,
            PrincipalSearchQuery(
                href="/principals/",
                criteria=[
                    SearchCriteria(
                        prop_tag=PropertyTag(DAV, DavProp.DISPLAYNAME), match="Alice"
                    )
                ],
                props=[PropertyTag(DAV, DavProp.DISPLAYNAME)],
                user_id="ghost",
            ),
            owner_href="/principals/alice/",
        )
        assert ms.responses == []
    finally:
        await p_store.close()


async def test_evaluate_propfind_root_depth1_enumerates_and_filters_reserved(
    store: MemoryStore, p_store: InMemoryPrincipalStore
) -> None:
    """evaluate_propfind on '/' Depth: 1 lists direct collections plus /principals/ without duplicates."""
    await store.create_collection(
        CollectionPath(path="/work"), kind=CollectionKind.CALENDAR
    )
    await store.create_collection(
        CollectionPath(path="/folder"), kind=CollectionKind.COLLECTION
    )
    await store.create_collection(
        CollectionPath(path="/work/nested"), kind=CollectionKind.CALENDAR
    )
    await store.create_collection(
        CollectionPath(path="/.well-known"), kind=CollectionKind.COLLECTION
    )
    await store.create_collection(
        CollectionPath(path="/principals"), kind=CollectionKind.COLLECTION
    )
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/ev.ics"),
            etag='"e1"',
            ics_data=SAMPLE_VEVENT,
        )
    )

    ms = await evaluate_propfind(
        store,
        p_store,
        PropfindQuery(
            href="/",
            depth=1,
            request=PropfindRequest(mode=PropfindMode.ALLPROP),
            user_id="user",
        ),
    )
    assert [r.href for r in ms.responses] == ["/", "/folder/", "/principals/", "/work/"]
    by_href = {
        r.href: next(b for b in r.propstats if b.status_code == 200).properties
        for r in ms.responses
    }
    assert by_href["/work/"][PropertyTag(DAV, DavProp.RESOURCETYPE)] == [
        "collection",
        "calendar",
    ]
    assert PropertyTag(DAV, DavProp.SYNC_TOKEN) in by_href["/work/"]
    assert PropertyTag(CALSERVER, "getctag") in by_href["/work/"]
    assert by_href["/folder/"][PropertyTag(DAV, DavProp.RESOURCETYPE)] == ["collection"]
    assert PropertyTag(DAV, DavProp.SYNC_TOKEN) not in by_href["/folder/"]
    assert PropertyTag(CALSERVER, "getctag") not in by_href["/folder/"]
    assert by_href["/principals/"][PropertyTag(DAV, DavProp.RESOURCETYPE)] == [
        "collection"
    ]


async def test_evaluate_acl_principal_prop_set_non_principal_and_dedup(
    store: MemoryStore,
) -> None:
    """acl-principal-prop-set deduplicates canonical hrefs and returns 404 for non-principals."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/",
        email="mailto:alice@example.com",
        display_name="Alice",
    )
    p_store = InMemoryPrincipalStore([alice])
    await store.create_collection("/cal", kind=CollectionKind.CALENDAR)
    await store.set_acl(
        "/cal",
        serialize_acl(
            [
                AccessControlEntry(
                    principal_href="http://localhost/principals/alice",
                    grant=(PropertyTag(DAV, DavPrivilege.READ),),
                ),
                AccessControlEntry(
                    principal_kind=PrincipalMatchKind.PROPERTY,
                    principal_property=PropertyTag(DAV, DavProp.OWNER),
                    grant=(PropertyTag(DAV, DavPrivilege.READ_ACL),),
                ),
                AccessControlEntry(
                    principal_href="/work/",
                    grant=(PropertyTag(DAV, DavPrivilege.READ),),
                ),
            ]
        ),
    )

    ms = await evaluate_acl_principal_prop_set(
        store,
        p_store,
        AclPrincipalPropSetQuery(
            href="/cal/",
            props=(PropertyTag(DAV, DavProp.DISPLAYNAME),),
            user_id="alice",
        ),
        owner_href="/principals/alice/",
        origin=("http", "localhost", 80),
    )
    assert [(r.href, r.status_code) for r in ms.responses] == [
        ("/principals/alice/", None),
        ("/work/", 404),
    ]
    assert ms.responses[0].propstats[0].properties == {
        PropertyTag(DAV, DavProp.DISPLAYNAME): "Alice"
    }


async def test_evaluate_acl_principal_prop_set_uniform_href_formats(
    store: MemoryStore,
) -> None:
    """Same-origin absolute missing ACEs stay relative; seeded cross-origin ACEs promote all hrefs to absolute."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/",
        email="mailto:alice@example.com",
        display_name="Alice",
    )
    p_store = InMemoryPrincipalStore([alice])
    await store.create_collection("/cal", kind=CollectionKind.CALENDAR)
    await store.set_acl(
        "/cal",
        serialize_acl(
            [
                AccessControlEntry(
                    principal_href="http://localhost/principals/alice/",
                    grant=(PropertyTag(DAV, DavPrivilege.ALL),),
                ),
                AccessControlEntry(
                    principal_href="http://localhost/principals/missing",
                    grant=(PropertyTag(DAV, DavPrivilege.READ),),
                ),
            ]
        ),
    )
    ms_local = await evaluate_acl_principal_prop_set(
        store,
        p_store,
        AclPrincipalPropSetQuery(
            href="/cal/",
            props=(PropertyTag(DAV, DavProp.DISPLAYNAME),),
            user_id="alice",
        ),
        owner_href="/principals/alice/",
        origin=("http", "localhost", 80),
    )
    assert [(r.href, r.status_code) for r in ms_local.responses] == [
        ("/principals/alice/", None),
        ("/principals/missing/", 404),
    ]

    await store.set_acl(
        "/cal",
        serialize_acl(
            [
                AccessControlEntry(
                    principal_href="/principals/alice/",
                    grant=(PropertyTag(DAV, DavPrivilege.ALL),),
                ),
                AccessControlEntry(
                    principal_href="https://other.example/principals/bob/",
                    grant=(PropertyTag(DAV, DavPrivilege.READ),),
                ),
            ]
        ),
    )
    ms_cross = await evaluate_acl_principal_prop_set(
        store,
        p_store,
        AclPrincipalPropSetQuery(
            href="/cal/",
            props=(PropertyTag(DAV, DavProp.DISPLAYNAME),),
            user_id="alice",
        ),
        owner_href="/principals/alice/",
        origin=("http", "localhost", 8080),
    )
    assert [(r.href, r.status_code) for r in ms_cross.responses] == [
        ("http://localhost:8080/principals/alice/", None),
        ("https://other.example/principals/bob/", 404),
    ]

    # When origin is omitted in a direct engine call, entries are preserved verbatim rather than dropped.
    ms_no_origin = await evaluate_acl_principal_prop_set(
        store,
        p_store,
        AclPrincipalPropSetQuery(
            href="/cal/",
            props=(PropertyTag(DAV, DavProp.DISPLAYNAME),),
            user_id="alice",
        ),
        owner_href="/principals/alice/",
    )
    assert [(r.href, r.status_code) for r in ms_no_origin.responses] == [
        ("/principals/alice/", None),
        ("https://other.example/principals/bob/", 404),
    ]

    # Mounted base_path strips prefix once (no /dav/dav/) and skips wrong-prefix, malformed, and non-http(s) ACEs.
    await store.set_acl(
        "/cal",
        serialize_acl(
            [
                AccessControlEntry(
                    principal_href="http://localhost:8080/dav/principals/alice/",
                    grant=(PropertyTag(DAV, DavPrivilege.ALL),),
                ),
                AccessControlEntry(
                    principal_href="http://localhost:8080/other/bob/",
                    grant=(PropertyTag(DAV, DavPrivilege.READ),),
                ),
                AccessControlEntry(
                    principal_href="https://other.example/principals/bob smith/",
                    grant=(PropertyTag(DAV, DavPrivilege.READ),),
                ),
                AccessControlEntry(
                    principal_href="/bad/../path",
                    grant=(PropertyTag(DAV, DavPrivilege.READ),),
                ),
                AccessControlEntry(
                    principal_href="mailto:bob@example.com",
                    grant=(PropertyTag(DAV, DavPrivilege.READ),),
                ),
                AccessControlEntry(
                    principal_href="//other.example/bob",
                    grant=(PropertyTag(DAV, DavPrivilege.READ),),
                ),
                AccessControlEntry(
                    principal_href="https://other.example/principals/carol/",
                    grant=(PropertyTag(DAV, DavPrivilege.READ),),
                ),
            ]
        ),
    )
    ms_mounted = await evaluate_acl_principal_prop_set(
        store,
        p_store,
        AclPrincipalPropSetQuery(
            href="/cal/",
            props=(PropertyTag(DAV, DavProp.DISPLAYNAME),),
            user_id="alice",
        ),
        owner_href="/principals/alice/",
        origin=("http", "localhost", 8080),
        base_path="/dav",
    )
    assert [(r.href, r.status_code) for r in ms_mounted.responses] == [
        ("http://localhost:8080/dav/principals/alice/", None),
        ("https://other.example/principals/carol/", 404),
    ]


async def test_evaluate_principal_match_skips_caller_fallback_and_acl_props(
    store: MemoryStore,
) -> None:
    """principal-match never matches DAV:principal-URL on non-principals or DAV:acl, and matches dead hrefs."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/",
        email="mailto:alice@example.com",
        display_name="Alice",
    )
    bob = PrincipalInfo(
        user_id="bob",
        principal_path="/principals/bob/",
        calendar_home_path="/",
        email="mailto:bob@example.com",
        display_name="Bob",
    )
    p_store = InMemoryPrincipalStore([alice, bob])
    await store.create_collection("/cal", kind=CollectionKind.CALENDAR)
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/cal/ev.ics"),
            etag="e1",
            ics_data=SAMPLE_VEVENT,
        )
    )
    assignee_el = ET.Element("{urn:example}assignee")
    ET.SubElement(assignee_el, "{DAV:}href").text = "/principals/alice/"
    custom_tag = PropertyTag("urn:example", "assignee")
    await store.set_properties(
        ResourcePath.parse("/cal/ev.ics"), {custom_tag: encode_infoset(assignee_el)}
    )
    await store.set_acl(
        "/cal/ev.ics",
        serialize_acl(
            [
                AccessControlEntry(
                    principal_href="/principals/alice/",
                    grant=(PropertyTag(DAV, DavPrivilege.READ),),
                )
            ]
        ),
    )

    # DAV:principal-URL on non-principal /cal/ev.ics must NOT match caller Alice.
    ms_purl = await evaluate_principal_match(
        store,
        p_store,
        PrincipalMatchQuery(
            href="/cal/",
            self_match=False,
            principal_property=PropertyTag(DAV, DavProp.PRINCIPAL_URL),
            props=None,
            user_id="alice",
        ),
        owner_href="/principals/bob/",
    )
    assert ms_purl.responses == []

    # DAV:acl must NOT match even when Alice holds DAV:read-acl.
    ms_acl = await evaluate_principal_match(
        store,
        p_store,
        PrincipalMatchQuery(
            href="/cal/",
            self_match=False,
            principal_property=PropertyTag(DAV, DavProp.ACL),
            props=None,
            user_id="alice",
        ),
        owner_href="/principals/alice/",
    )
    assert ms_acl.responses == []

    # Dead XML Infoset <DAV:href> property matches Alice.
    ms_dead = await evaluate_principal_match(
        store,
        p_store,
        PrincipalMatchQuery(
            href="/cal/",
            self_match=False,
            principal_property=custom_tag,
            props=None,
            user_id="alice",
        ),
        owner_href="/principals/bob/",
    )
    assert [(r.href, r.status_code) for r in ms_dead.responses] == [
        ("/cal/ev.ics", 200)
    ]

    with pytest.raises(UnsupportedReportError):
        await evaluate_principal_match(
            store,
            p_store,
            PrincipalMatchQuery(
                href="/cal/ev.ics",
                self_match=True,
                principal_property=None,
                props=None,
                user_id="alice",
            ),
            owner_href="/principals/alice/",
        )


async def test_evaluate_propfind_root_depth1_explicit_collections_and_encoded_path(
    store: MemoryStore, p_store: InMemoryPrincipalStore
) -> None:
    """Passing collections= skips list_collections(), preserves raw CollectionPath keys, and skips deleted rows."""
    special = CollectionPath(path="/my%20cal?x")
    deleted = CollectionPath(path="/gone")
    await store.create_collection(special, kind=CollectionKind.CALENDAR)
    await store.create_collection(
        CollectionPath(path="/unlisted"), kind=CollectionKind.CALENDAR
    )
    await store.set_properties(
        special, {PropertyTag(DAV, DavProp.DISPLAYNAME): "Special"}
    )

    async def fail_list() -> list[CollectionPath]:
        raise AssertionError("list_collections must not be called")

    with patch.object(store, "list_collections", fail_list):
        ms = await evaluate_propfind(
            store,
            p_store,
            PropfindQuery(
                href="/",
                depth=1,
                request=PropfindRequest(
                    mode=PropfindMode.PROP,
                    props=(PropertyTag(DAV, DavProp.DISPLAYNAME),),
                ),
                user_id="user",
            ),
            collections=[
                special,
                special,
                deleted,
                CollectionPath(path="/.well-known"),
            ],
        )
    assert [r.href for r in ms.responses] == ["/", "/my%20cal?x/"]
    ok_props = next(
        b for b in ms.responses[1].propstats if b.status_code == 200
    ).properties
    assert ok_props[PropertyTag(DAV, DavProp.DISPLAYNAME)] == "Special"
