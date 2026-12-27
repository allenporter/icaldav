"""Unit tests for server PROPFIND handlers."""

import xml.etree.ElementTree as ET

import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalInfo
from icaldav.store.types import CalendarResource, CollectionKind
from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
    serialize_acl,
)
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath
from icaldav.webdav.xml.codec import MAX_XML_DEPTH
from icaldav.webdav.xml.namespaces import DAV, DavPrivilege, DavProp, DavReport, qname
from icaldav.xml.namespaces import CALDAV, CalDavProp, CalDavReport

from ..conftest import ANON_AUTH


async def test_root_propfind_autodiscovery() -> None:
    """Test PROPFIND / root autodiscovery endpoint with explicit discovery properties."""
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:current-user-principal/><C:calendar-home-set/></D:prop>"
        b"</D:propfind>"
    )
    store = MemoryStore()
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        resp = await client.request("PROPFIND", "/", data=body)
        assert resp.status == 207
        xml_text = await resp.text()
        assert "current-user-principal" in xml_text
        assert "calendar-home-set" in xml_text


async def test_propfind_collection_depths() -> None:
    """Test PROPFIND on collection with Depth 0 vs Depth 1."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        # Depth 0 returns collection node only
        resp_d0 = await client.request("PROPFIND", "/work", headers={"Depth": "0"})
        assert resp_d0.status == 207

        # Depth 1 returns collection and items
        resp_d1 = await client.request("PROPFIND", "/work", headers={"Depth": "1"})
        assert resp_d1.status == 207


async def test_propfind_individual_resource() -> None:
    """Test PROPFIND query on an individual calendar object resource."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        # Non-existent resource returns 404
        pf_resp = await client.request("PROPFIND", "/work/missing.ics")
        assert pf_resp.status == 404

        # Upload resource
        ics_payload = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:999\r\nEND:VEVENT\r\nEND:VCALENDAR"
        assert (
            await client.put(
                "/work/event999.ics",
                data=ics_payload,
                headers={"Content-Type": "text/calendar"},
            )
        ).status == 201

        # PROPFIND existing resource returns 207 Multi-Status XML
        pf_resp = await client.request("PROPFIND", "/work/event999.ics")
        assert pf_resp.status == 207
        xml_text = await pf_resp.text()
        assert "/work/event999.ics" in xml_text
        assert "getetag" in xml_text


async def test_propfind_404_propstat_grouping() -> None:
    """Test PROPFIND with requested <d:prop> grouping 200 OK and 404 Not Found propstats."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    propfind_xml = b"""<?xml version="1.0"?>
<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
    <d:prop>
        <d:resourcetype/>
        <d:unsupported_custom_property/>
    </d:prop>
</d:propfind>"""

    async with TestClient(TestServer(app)) as client:
        resp = await client.request("PROPFIND", "/work", data=propfind_xml)
        assert resp.status == 207
        xml_text = await resp.text()
        assert "HTTP/1.1 200 OK" in xml_text
        assert "HTTP/1.1 404 Not Found" in xml_text
        assert "unsupported_custom_property" in xml_text


@pytest.mark.parametrize("target", ["/", "/work/"])
@pytest.mark.parametrize("bad_depth", ["garbage", "2"])
async def test_propfind_invalid_depth_returns_400(target: str, bad_depth: str) -> None:
    """PROPFIND rejects invalid Depth headers on collections with 400 Bad Request."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        resp = await client.request("PROPFIND", target, headers={"Depth": bad_depth})
        assert resp.status == 400


@pytest.mark.parametrize(
    ("bad_body", "expected_text"),
    [
        (
            b'<!DOCTYPE d:propfind><d:propfind xmlns:d="DAV:"><d:allprop/></d:propfind>',
            "DOCTYPE",
        ),
        (
            (b"<a>" * (MAX_XML_DEPTH + 1)) + (b"</a>" * (MAX_XML_DEPTH + 1)),
            "nesting depth",
        ),
        (b"<unclosed", "Invalid XML"),
        (b"\xff\xfe", "Invalid XML"),
    ],
    ids=["doctype", "excessive-depth", "malformed-xml", "invalid-utf8"],
)
async def test_propfind_rejects_unsafe_or_malformed_xml_with_400(
    bad_body: bytes,
    expected_text: str,
) -> None:
    """PROPFIND rejects DOCTYPE, excessive nesting depth, and invalid XML with 400."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        resp = await client.request("PROPFIND", "/work/", data=bad_body)
        assert resp.status == 400
        assert expected_text in await resp.text()


_ALLPROP_BODY = (
    b'<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
)


@pytest.mark.parametrize(
    "body",
    [_ALLPROP_BODY, b""],
    ids=["allprop-xml", "empty-body"],
)
async def test_propfind_allprop_returns_only_200_propstat(body: bytes) -> None:
    """RFC 4918 §9.1: allprop and empty-body PROPFIND return only 200 OK propstats (no 404)."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/work/")).status == 201

        resp = await client.request(
            "PROPFIND", "/work/", data=body, headers={"Depth": "0"}
        )
        assert resp.status == 207
        root = ET.fromstring(await resp.read())
        responses = root.findall(qname(DAV, "response"))
        assert len(responses) == 1
        propstats = responses[0].findall(qname(DAV, "propstat"))
        assert [ps.findtext(qname(DAV, "status")) for ps in propstats] == [
            "HTTP/1.1 200 OK"
        ]


@pytest.mark.parametrize(
    ("target", "expected_reports"),
    [
        (
            "/",
            [
                qname(DAV, DavReport.EXPAND_PROPERTY),
                qname(DAV, DavReport.ACL_PRINCIPAL_PROP_SET),
                qname(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
                qname(DAV, DavReport.PRINCIPAL_MATCH),
                qname(DAV, DavReport.PRINCIPAL_SEARCH_PROPERTY_SET),
                qname(CALDAV, CalDavReport.FREE_BUSY_QUERY),
            ],
        ),
        (
            "/principals/",
            [
                qname(DAV, DavReport.EXPAND_PROPERTY),
                qname(DAV, DavReport.ACL_PRINCIPAL_PROP_SET),
                qname(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
                qname(DAV, DavReport.PRINCIPAL_MATCH),
                qname(DAV, DavReport.PRINCIPAL_SEARCH_PROPERTY_SET),
                qname(CALDAV, CalDavReport.FREE_BUSY_QUERY),
            ],
        ),
        (
            "/work/",
            [
                qname(DAV, DavReport.EXPAND_PROPERTY),
                qname(DAV, DavReport.ACL_PRINCIPAL_PROP_SET),
                qname(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
                qname(DAV, DavReport.PRINCIPAL_MATCH),
                qname(DAV, DavReport.PRINCIPAL_SEARCH_PROPERTY_SET),
                qname(DAV, DavReport.SYNC_COLLECTION),
                qname(CALDAV, CalDavReport.CALENDAR_QUERY),
                qname(CALDAV, CalDavReport.CALENDAR_MULTIGET),
                qname(CALDAV, CalDavReport.FREE_BUSY_QUERY),
            ],
        ),
        (
            "/work/ev.ics",
            [
                qname(DAV, DavReport.EXPAND_PROPERTY),
                qname(DAV, DavReport.ACL_PRINCIPAL_PROP_SET),
                qname(CALDAV, CalDavReport.CALENDAR_QUERY),
                qname(CALDAV, CalDavReport.CALENDAR_MULTIGET),
            ],
        ),
    ],
    ids=["root", "collection", "calendar", "resource"],
)
async def test_propfind_supported_report_set_matches_implemented_reports(
    target: str,
    expected_reports: list[str],
) -> None:
    """DAV:supported-report-set advertises expand-property everywhere and sync-collection on calendars only."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    srs_body = (
        b'<?xml version="1.0"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:supported-report-set/></D:prop></D:propfind>'
    )
    expand_body = (
        b'<?xml version="1.0"?>'
        b'<D:expand-property xmlns:D="DAV:"><D:property name="owner"/></D:expand-property>'
    )
    ics = b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:srs-1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await client.put(
                "/work/ev.ics", data=ics, headers={"Content-Type": "text/calendar"}
            )
        ).status == 201

        pf_resp = await client.request(
            "PROPFIND", target, data=srs_body, headers={"Depth": "0"}
        )
        assert pf_resp.status == 207
        root = ET.fromstring(await pf_resp.read())
        responses = root.findall(qname(DAV, "response"))
        assert len(responses) == 1
        propstats = responses[0].findall(qname(DAV, "propstat"))
        assert [ps.findtext(qname(DAV, "status")) for ps in propstats] == [
            "HTTP/1.1 200 OK"
        ]
        srs = propstats[0].find(
            f"{qname(DAV, 'prop')}/{qname(DAV, DavProp.SUPPORTED_REPORT_SET)}"
        )
        assert srs is not None
        supported_reports = list(srs)
        assert all(sr.tag == qname(DAV, "supported-report") for sr in supported_reports)
        assert all(
            len(sr) == 1 and sr[0].tag == qname(DAV, "report") and len(sr[0]) == 1
            for sr in supported_reports
        )
        assert sorted(sr[0][0].tag for sr in supported_reports) == sorted(
            expected_reports
        )

        expand_resp = await client.request("REPORT", target, data=expand_body)
        assert expand_resp.status == 207


async def _setup_bob_work_store(
    bob_grants: tuple[PropertyTag, ...],
    *,
    with_description: bool = False,
) -> tuple[MemoryStore, InMemoryPrincipalStore]:
    """Create a store with Alice as owner, Bob granted `bob_grants` on `/work/`."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/calendars/alice/",
                email="mailto:alice@example.com",
            ),
            PrincipalInfo(
                user_id="bob",
                principal_path="/principals/bob/",
                calendar_home_path="/calendars/bob/",
                email="mailto:bob@example.com",
            ),
        ]
    )
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    if with_description:
        await store.set_properties(
            CollectionPath.parse("/work/"),
            {PropertyTag(CALDAV, CalDavProp.CALENDAR_DESCRIPTION): "Work"},
        )
    await store.set_acl(
        "/work/",
        serialize_acl(
            [AccessControlEntry(principal_href="/principals/bob/", grant=bob_grants)]
        ),
    )
    return store, p_store


async def test_propfind_propname_returns_empty_names_and_respects_acl() -> None:
    """RFC 4918 §9.1: propname returns empty property names and omits restricted ACL props when denied."""
    store, p_store = await _setup_bob_work_store(
        (PropertyTag(DAV, DavPrivilege.READ),),
        with_description=True,
    )
    app = create_app(
        store,
        principal_store=p_store,
        owner_href="/principals/alice/",
        default_user="bob",
    )
    propname_body = (
        b'<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>'
    )
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "PROPFIND", "/work/", data=propname_body, headers={"Depth": "0"}
        )
        assert resp.status == 207
        root = ET.fromstring(await resp.read())
        propstats = root.findall(f".//{qname(DAV, 'propstat')}")
        assert [ps.findtext(qname(DAV, "status")) for ps in propstats] == [
            "HTTP/1.1 200 OK"
        ]
        prop = propstats[0].find(qname(DAV, "prop"))
        assert prop is not None
        assert all(len(child) == 0 and child.text is None for child in prop)
        tags = {child.tag for child in prop}
        assert qname(DAV, DavProp.OWNER) in tags
        assert qname(CALDAV, CalDavProp.CALENDAR_DESCRIPTION) in tags
        assert qname(DAV, DavProp.ACL) not in tags
        assert qname(DAV, DavProp.CURRENT_USER_PRIVILEGE_SET) not in tags


async def test_propfind_allprop_include_depth1_preserves_readable_child() -> None:
    """allprop + include returns included props, 404 for missing, and keeps readable Depth:1 children."""
    store, p_store = await _setup_bob_work_store(
        (
            PropertyTag(DAV, DavPrivilege.READ),
            PropertyTag(DAV, DavPrivilege.READ_ACL),
        ),
        with_description=True,
    )
    app = create_app(
        store,
        principal_store=p_store,
        owner_href="/principals/alice/",
        default_user="bob",
    )
    ics = b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:inc-1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/ev.ics"),
            etag="etag-1",
            ics_data=ics.decode(),
        )
    )
    await store.set_acl(
        "/work/ev.ics",
        serialize_acl(
            [
                AccessControlEntry(
                    principal_href="/principals/bob/",
                    grant=(PropertyTag(DAV, DavPrivilege.READ),),
                )
            ]
        ),
    )
    include_body = (
        b'<?xml version="1.0"?>'
        b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:allprop/>"
        b"<D:include><D:owner/><D:acl/><C:calendar-description/><D:missing/></D:include>"
        b"</D:propfind>"
    )
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "PROPFIND", "/work/", data=include_body, headers={"Depth": "1"}
        )
        assert resp.status == 207
        root = ET.fromstring(await resp.read())
        responses = root.findall(qname(DAV, "response"))
        hrefs = [r.findtext(qname(DAV, "href")) for r in responses]
        assert hrefs == ["/work/", "/work/ev.ics"]
        coll_ps = responses[0].findall(qname(DAV, "propstat"))
        assert [ps.findtext(qname(DAV, "status")) for ps in coll_ps] == [
            "HTTP/1.1 200 OK",
            "HTTP/1.1 404 Not Found",
        ]
        coll_200 = coll_ps[0].find(qname(DAV, "prop"))
        assert coll_200 is not None
        assert (
            coll_200.findtext(f"{qname(DAV, DavProp.OWNER)}/{qname(DAV, 'href')}")
            == "/principals/alice/"
        )
        assert coll_200.find(qname(DAV, DavProp.ACL)) is not None
        assert (
            coll_200.findtext(qname(CALDAV, CalDavProp.CALENDAR_DESCRIPTION)) == "Work"
        )
        coll_404 = coll_ps[1].find(qname(DAV, "prop"))
        assert coll_404 is not None
        assert coll_404.find(qname(DAV, "missing")) is not None

        ev_ps = responses[1].findall(qname(DAV, "propstat"))
        assert [ps.findtext(qname(DAV, "status")) for ps in ev_ps] == [
            "HTTP/1.1 200 OK",
            "HTTP/1.1 403 Forbidden",
            "HTTP/1.1 404 Not Found",
        ]
        ev_200 = ev_ps[0].find(qname(DAV, "prop"))
        assert ev_200 is not None
        assert ev_200.find(qname(DAV, DavProp.GETETAG)) is not None
        assert ev_200.find(qname(DAV, DavProp.ACL)) is None
        ev_403 = ev_ps[1].find(qname(DAV, "prop"))
        assert ev_403 is not None
        assert ev_403.find(qname(DAV, DavProp.ACL)) is not None


@pytest.mark.parametrize(
    "bad_body",
    [
        b'<D:propfind xmlns:D="DAV:"><D:allprop/><D:propname/></D:propfind>',
        b'<D:propfind xmlns:D="DAV:"><D:include><D:owner/></D:include></D:propfind>',
        b'<D:propfind xmlns:D="DAV:"><D:expired-props/></D:propfind>',
        b'<wrong xmlns="urn:other"><allprop/></wrong>',
    ],
    ids=["allprop-and-propname", "include-alone", "unknown-dav-child", "wrong-root"],
)
async def test_propfind_invalid_body_returns_400(bad_body: bytes) -> None:
    """Invalid PROPFIND bodies return 400 Bad Request per RFC 4918 §14.20 and Appendix A."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        resp = await client.request("PROPFIND", "/", data=bad_body)
        assert resp.status == 400


async def test_propfind_allprop_include_acl_denied_on_target_returns_403() -> None:
    """allprop + include requesting DAV:acl without DAV:read-acl on target returns 403."""
    store, p_store = await _setup_bob_work_store((PropertyTag(DAV, DavPrivilege.READ),))
    app = create_app(
        store,
        principal_store=p_store,
        owner_href="/principals/alice/",
        default_user="bob",
    )
    body = b'<D:propfind xmlns:D="DAV:"><D:allprop/><D:include><D:acl/></D:include></D:propfind>'
    async with TestClient(TestServer(app)) as client:
        resp = await client.request("PROPFIND", "/work/", data=body)
        assert resp.status == 403


async def test_root_propfind_depth1_enumerates_collections_and_excludes_depth2() -> (
    None
):
    """PROPFIND / Depth: 1 lists calendars, MKCOL collections, and /principals/; Depth: 0/omitted list '/' only."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:r1\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    body = (
        b'<?xml version="1.0"?>'
        b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:resourcetype/><D:sync-token/><C:max-resource-size/></D:prop>"
        b"</D:propfind>"
    )
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/work/")).status == 201
        assert (await client.request("MKCOL", "/folder/")).status == 201
        assert (
            await client.put(
                "/work/ev.ics", data=ics, headers={"Content-Type": "text/calendar"}
            )
        ).status == 201

        for headers in ({}, {"Depth": "0"}):
            resp = await client.request("PROPFIND", "/", data=body, headers=headers)
            assert resp.status == 207
            root = ET.fromstring(await resp.read())
            assert [
                r.findtext(qname(DAV, "href"))
                for r in root.findall(qname(DAV, "response"))
            ] == ["/"]

        resp_d1 = await client.request(
            "PROPFIND", "/", data=body, headers={"Depth": "1"}
        )
        assert resp_d1.status == 207
        root_d1 = ET.fromstring(await resp_d1.read())
        responses = {
            r.findtext(qname(DAV, "href")): r
            for r in root_d1.findall(qname(DAV, "response"))
        }
        assert list(responses) == ["/", "/folder/", "/principals/", "/work/"]
        work_rt = responses["/work/"].find(
            f".//{qname(DAV, 'prop')}/{qname(DAV, DavProp.RESOURCETYPE)}"
        )
        assert work_rt is not None
        assert [c.tag for c in work_rt] == [
            qname(DAV, "collection"),
            qname(CALDAV, "calendar"),
        ]
        assert (
            responses["/work/"].find(
                f".//{qname(DAV, 'prop')}/{qname(DAV, DavProp.SYNC_TOKEN)}"
            )
            is not None
        )
        assert (
            responses["/work/"].find(
                f".//{qname(DAV, 'prop')}/{qname(CALDAV, CalDavProp.MAX_RESOURCE_SIZE)}"
            )
            is not None
        )
        folder_rt = responses["/folder/"].find(
            f".//{qname(DAV, 'prop')}/{qname(DAV, DavProp.RESOURCETYPE)}"
        )
        assert folder_rt is not None
        assert [c.tag for c in folder_rt] == [qname(DAV, "collection")]
        assert (
            responses["/folder/"].find(
                f".//{qname(DAV, 'propstat')}[{qname(DAV, 'status')}='HTTP/1.1 200 OK']"
                f"/{qname(DAV, 'prop')}/{qname(DAV, DavProp.SYNC_TOKEN)}"
            )
            is None
        )
        principals_resp = await client.request(
            "PROPFIND", "/principals/", data=body, headers={"Depth": "1"}
        )
        assert principals_resp.status == 207
        principals_root = ET.fromstring(await principals_resp.read())
        assert [
            r.findtext(qname(DAV, "href"))
            for r in principals_root.findall(qname(DAV, "response"))
        ] == ["/principals/", "/principals/user/"]


async def test_root_propfind_depth1_acl_filtering_and_modes() -> None:
    """PROPFIND / Depth: 1 filters child collections per ACL across allprop, propname, include, and prop."""
    store, p_store = await _setup_bob_work_store((PropertyTag(DAV, DavPrivilege.READ),))
    await store.create_collection("/secret", kind=CollectionKind.CALENDAR)
    await store.create_collection("/empty_acl", kind=CollectionKind.CALENDAR)
    await store.set_acl("/empty_acl/", "[]")
    await store.set_acl(
        "/",
        serialize_acl(
            [
                AccessControlEntry(
                    principal_href="/principals/bob/",
                    grant=(
                        PropertyTag(DAV, DavPrivilege.READ),
                        PropertyTag(DAV, DavPrivilege.READ_ACL),
                    ),
                )
            ]
        ),
    )
    app = create_app(
        store,
        principal_store=p_store,
        owner_href="/principals/alice/",
        default_user="bob",
    )
    async with TestClient(TestServer(app)) as client:
        # allprop omits unreadable /secret/, /empty_acl/, and /principals/
        r_all = await client.request(
            "PROPFIND", "/", data=_ALLPROP_BODY, headers={"Depth": "1"}
        )
        assert r_all.status == 207
        all_hrefs = [
            r.findtext(qname(DAV, "href"))
            for r in ET.fromstring(await r_all.read()).findall(qname(DAV, "response"))
        ]
        assert all_hrefs == ["/", "/work/"]

        # propname keeps readable /work/ and omits DAV:acl on it
        propname_body = b'<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>'
        r_pn = await client.request(
            "PROPFIND", "/", data=propname_body, headers={"Depth": "1"}
        )
        assert r_pn.status == 207
        pn_entries = {
            r.findtext(qname(DAV, "href")): r
            for r in ET.fromstring(await r_pn.read()).findall(qname(DAV, "response"))
        }
        assert list(pn_entries) == ["/", "/work/"]
        assert pn_entries["/"].find(f".//{qname(DAV, DavProp.ACL)}") is not None
        assert pn_entries["/work/"].find(f".//{qname(DAV, DavProp.ACL)}") is None

        # allprop + include <D:acl/> returns 403 propstat on /work/ (missing read-acl)
        inc_body = (
            b'<?xml version="1.0"?>'
            b'<D:propfind xmlns:D="DAV:"><D:allprop/><D:include><D:acl/></D:include></D:propfind>'
        )
        r_inc = await client.request(
            "PROPFIND", "/", data=inc_body, headers={"Depth": "1"}
        )
        assert r_inc.status == 207
        inc_entries = {
            r.findtext(qname(DAV, "href")): r
            for r in ET.fromstring(await r_inc.read()).findall(qname(DAV, "response"))
        }
        assert list(inc_entries) == ["/", "/work/"]
        work_ps = inc_entries["/work/"].findall(qname(DAV, "propstat"))
        assert [ps.findtext(qname(DAV, "status")) for ps in work_ps] == [
            "HTTP/1.1 200 OK",
            "HTTP/1.1 403 Forbidden",
        ]
        assert work_ps[1].find(f".//{qname(DAV, DavProp.ACL)}") is not None

        # explicit prop requesting <D:acl/> omits /work/ because bob lacks read-acl on /work/
        prop_acl_body = (
            b'<?xml version="1.0"?>'
            b'<D:propfind xmlns:D="DAV:"><D:prop><D:acl/></D:prop></D:propfind>'
        )
        r_prop = await client.request(
            "PROPFIND", "/", data=prop_acl_body, headers={"Depth": "1"}
        )
        assert r_prop.status == 207
        assert [
            r.findtext(qname(DAV, "href"))
            for r in ET.fromstring(await r_prop.read()).findall(qname(DAV, "response"))
        ] == ["/"]


async def test_root_propfind_depth1_reports_root_infinity_lock_on_children() -> None:
    """PROPFIND / Depth: 1 exposes an active root Depth: infinity lock in DAV:lockdiscovery."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    lock_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:lockinfo xmlns:D="DAV:">'
        b"<D:lockscope><D:exclusive/></D:lockscope>"
        b"<D:locktype><D:write/></D:locktype>"
        b"</D:lockinfo>"
    )
    ld_body = (
        b'<?xml version="1.0"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:lockdiscovery/></D:prop></D:propfind>'
    )
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/work/")).status == 201
        lock_resp = await client.request(
            "LOCK", "/", data=lock_body, headers={"Depth": "infinity"}
        )
        assert lock_resp.status == 200
        resp = await client.request(
            "PROPFIND", "/", data=ld_body, headers={"Depth": "1"}
        )
        assert resp.status == 207
        entries = {
            r.findtext(qname(DAV, "href")): r
            for r in ET.fromstring(await resp.read()).findall(qname(DAV, "response"))
        }
        assert list(entries) == ["/", "/principals/", "/work/"]
        assert entries["/work/"].find(f".//{qname(DAV, 'activelock')}") is not None


async def test_root_propfind_depth1_anonymous_and_denied_root() -> None:
    """Anonymous callers see only unauthenticated-readable children; denied root returns 403."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore()
    await store.create_collection("/public", kind=CollectionKind.CALENDAR)
    await store.create_collection("/private", kind=CollectionKind.CALENDAR)
    unauth_read = serialize_acl(
        [
            AccessControlEntry(
                principal_kind=PrincipalMatchKind.UNAUTHENTICATED,
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
            )
        ]
    )
    app_denied = create_app(
        store,
        principal_store=p_store,
        auth=ANON_AUTH,
        owner_href="/principals/user/",
    )
    async with TestClient(TestServer(app_denied)) as client:
        assert (
            await client.request(
                "PROPFIND", "/", data=_ALLPROP_BODY, headers={"Depth": "1"}
            )
        ).status == 403

        await store.set_acl("/", unauth_read)
        await store.set_acl("/public/", unauth_read)
        app_public = create_app(
            store,
            principal_store=p_store,
            auth=ANON_AUTH,
            owner_href="/principals/user/",
        )
        async with TestClient(TestServer(app_public)) as public_client:
            resp = await public_client.request(
                "PROPFIND", "/", data=_ALLPROP_BODY, headers={"Depth": "1"}
            )
            assert resp.status == 207
            hrefs = [
                r.findtext(qname(DAV, "href"))
                for r in ET.fromstring(await resp.read()).findall(
                    qname(DAV, "response")
                )
            ]
            assert hrefs == ["/", "/public/"]


@pytest.mark.parametrize("target", ["/missing", "/missing/"])
@pytest.mark.parametrize("depth", ["0", "1"])
@pytest.mark.parametrize(
    "body",
    [
        b"",
        _ALLPROP_BODY,
        b'<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>',
        (
            b'<?xml version="1.0"?>'
            b'<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/><D:acl/></D:prop></D:propfind>'
        ),
    ],
    ids=["empty", "allprop", "propname", "explicit-prop"],
)
async def test_propfind_nonexistent_collection_returns_404(
    target: str, depth: str, body: bytes
) -> None:
    """PROPFIND on unmapped collections returns 404 without creating them."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "PROPFIND", target, data=body, headers={"Depth": depth}
        )
        assert resp.status == 404
        assert await store.collection_exists("/missing") is False


async def test_propfind_deleted_collection_and_acl_precedence() -> None:
    """Deleted collections return 404 on PROPFIND; unauthorized callers still get 403 first."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/gone/")).status == 201
        assert (await client.delete("/gone/")).status == 204
        resp = await client.request(
            "PROPFIND", "/gone/", data=_ALLPROP_BODY, headers={"Depth": "1"}
        )
        assert resp.status == 404
        assert (
            await client.request("PROPFIND", "/principals/missing/", data=_ALLPROP_BODY)
        ).status == 404

        unauth_app = create_app(
            store,
            principal_store=InMemoryPrincipalStore(),
            auth=ANON_AUTH,
            owner_href="/principals/user/",
        )
        async with TestClient(TestServer(unauth_app)) as unauth_client:
            denied = await unauth_client.request(
                "PROPFIND", "/missing/", data=_ALLPROP_BODY, headers={"Depth": "0"}
            )
            assert denied.status == 403
            assert (
                ET.fromstring(await denied.read()).find(
                    f".//{qname(DAV, 'need-privileges')}"
                )
                is not None
            )


async def test_propfind_nested_ordinary_home_lists_direct_authorized_children() -> None:
    """PROPFIND Depth:1 on /calendars/alice/ lists authorized direct children with leaf displayname."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/calendars/alice/",
                email="mailto:alice@example.com",
            ),
            PrincipalInfo(
                user_id="bob",
                principal_path="/principals/bob/",
                calendar_home_path="/calendars/bob/",
                email="mailto:bob@example.com",
            ),
        ]
    )
    await store.create_collection("/calendars", kind=CollectionKind.COLLECTION)
    await store.create_collection("/calendars/alice", kind=CollectionKind.COLLECTION)
    await store.create_collection("/calendars/alice/work", kind=CollectionKind.CALENDAR)
    await store.create_collection(
        "/calendars/alice/secret", kind=CollectionKind.CALENDAR
    )
    await store.create_collection(
        "/calendars/alice/folders", kind=CollectionKind.COLLECTION
    )
    await store.create_collection(
        "/calendars/alice/folders/sub", kind=CollectionKind.CALENDAR
    )
    await store.create_collection("/calendars/bob", kind=CollectionKind.CALENDAR)
    read_acl = serialize_acl(
        [
            AccessControlEntry(
                principal_href="/principals/bob/",
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
            )
        ]
    )
    await store.set_acl("/calendars/alice/", read_acl)
    await store.set_acl("/calendars/alice/work/", read_acl)
    await store.set_acl("/calendars/alice/folders/", read_acl)
    app = create_app(
        store,
        principal_store=p_store,
        owner_href="/principals/alice/",
        default_user="bob",
    )
    body = b'<D:propfind xmlns:D="DAV:"><D:prop><D:displayname/></D:prop></D:propfind>'
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "PROPFIND", "/calendars/alice/", data=body, headers={"Depth": "1"}
        )
        assert resp.status == 207
        responses = ET.fromstring(await resp.read()).findall(qname(DAV, "response"))
        by_href = {
            r.findtext(qname(DAV, "href")): r.findtext(
                f".//{qname(DAV, DavProp.DISPLAYNAME)}"
            )
            for r in responses
        }
        assert by_href == {
            "/calendars/alice/": "alice",
            "/calendars/alice/folders/": "folders",
            "/calendars/alice/work/": "work",
        }


@pytest.mark.parametrize(
    "depth_headers",
    [
        [("Depth", "0")],
        [("Depth", "1")],
        [("Depth", "infinity")],
        [("Depth", "garbage")],
        [("Depth", "2")],
        [("Depth", "0"), ("Depth", "1")],
    ],
    ids=["0", "1", "infinity", "garbage", "2", "duplicate"],
)
async def test_propfind_leaf_ignores_depth_header(
    depth_headers: list[tuple[str, str]],
) -> None:
    """RFC 4918 §10.2: PROPFIND on a leaf resource ignores Depth while collections enforce it."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n"
        "UID:leaf-depth\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    await store.save_resource(
        CalendarResource(
            path=ResourcePath(path="/work/event.ics"), etag='"e1"', ics_data=ics
        )
    )
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        leaf_resp = await client.request(
            "PROPFIND", "/work/event.ics", headers=depth_headers
        )
        assert leaf_resp.status == 207
        hrefs = [
            r.findtext(qname(DAV, "href"))
            for r in ET.fromstring(await leaf_resp.read()).findall(
                qname(DAV, "response")
            )
        ]
        assert hrefs == ["/work/event.ics"]

        missing_resp = await client.request(
            "PROPFIND", "/work/missing.ics", headers=depth_headers
        )
        assert missing_resp.status == 404

        coll_resp = await client.request(
            "PROPFIND", "/work/", headers={"Depth": "garbage"}
        )
        assert coll_resp.status == 400


async def test_caldav_propfind_depth_infinity_rejected_after_acl_check() -> None:
    """CalDavRouter rejects PROPFIND Depth: infinity with 403 propfind-finite-depth after ACL checks."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    auth_app = create_app(
        store,
        principal_store=InMemoryPrincipalStore(),
        auth=ANON_AUTH,
        owner_href="/principals/user/",
    )
    async with TestClient(TestServer(auth_app)) as client:
        denied = await client.request(
            "PROPFIND", "/work/", data=_ALLPROP_BODY, headers={"Depth": "infinity"}
        )
        assert denied.status == 403
        denied_xml = ET.fromstring(await denied.read())
        assert denied_xml.tag == qname(DAV, "error")
        assert denied_xml.find(qname(DAV, "need-privileges")) is not None
        assert denied_xml.find(qname(DAV, "propfind-finite-depth")) is None

    owner_app = create_app(store, default_user="user")
    async with TestClient(TestServer(owner_app)) as client:
        for depth_val in ("infinity", "INFINITY"):
            resp = await client.request(
                "PROPFIND", "/work/", data=_ALLPROP_BODY, headers={"Depth": depth_val}
            )
            assert resp.status == 403
            err_xml = ET.fromstring(await resp.read())
            assert err_xml.tag == qname(DAV, "error")
            assert err_xml.find(qname(DAV, "propfind-finite-depth")) is not None
