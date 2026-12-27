"""Unit tests for server REPORT handlers."""

import xml.etree.ElementTree as ET
from unittest.mock import AsyncMock, patch

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request

from icaldav.client.client import CalDavClient
from icaldav.engine.freebusy import MAX_FREE_BUSY_INSTANCES
from icaldav.protocol import CALDAV
from icaldav.server.auth import HttpAuthConfig
from icaldav.server.handlers.multiget import handle_calendar_multiget
from icaldav.server.router import CalDavRouter, create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.types import CollectionKind, PrincipalInfo
from icaldav.webdav.protocol import DAV, qname
from icaldav.webdav.server.access import USER_REQUEST_KEY
from icaldav.webdav.server.auth import dict_bearer_verifier
from icaldav.webdav.server.http import DavHttpError
from icaldav.xml.report import DEFAULT_MAX_MULTIGET_HREFS, build_calendar_multiget_xml

from ..conftest import ANON_AUTH, ServerTestClient


async def test_report_error_paths() -> None:
    """Test router error responses for invalid REPORT requests."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        # Empty body REPORT returns 400
        resp = await client.request("REPORT", "/work", data="")
        assert resp.status == 400

        # Invalid XML REPORT returns 400
        resp = await client.request("REPORT", "/work", data="<not-valid-xml")
        assert resp.status == 400

        # Unsupported REPORT type tag returns 403 <D:supported-report/> (RFC 3253 §3.6)
        resp = await client.request(
            "REPORT", "/work", data="<unsupported-report xmlns='DAV:'/>"
        )
        assert resp.status == 403
        assert b"supported-report" in await resp.read()

        # Spoofed namespace matching a valid local name returns 403 <D:supported-report/>
        resp = await client.request(
            "REPORT",
            "/work",
            data='<evil:calendar-query xmlns:evil="urn:evil"/>',
        )
        assert resp.status == 403
        assert b"supported-report" in await resp.read()

        # DOCTYPE/entity declarations are rejected before dispatching
        resp = await client.request(
            "REPORT",
            "/work",
            data='<!DOCTYPE c:calendar-query [<!ENTITY x "y">]><c:calendar-query xmlns:c="urn:ietf:params:xml:ns:caldav"/>',
        )
        assert resp.status == 400


async def test_report_calendar_multiget_collection_scoping() -> None:
    """Test calendar-multiget scopes hrefs to the target collection."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    await store.create_collection("/personal", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    ics_work = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:work-1\r\nEND:VEVENT\r\nEND:VCALENDAR"
    ics_personal = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:secret-1\r\nEND:VEVENT\r\nEND:VCALENDAR"

    async with TestClient(TestServer(app)) as client:
        assert (
            await client.put(
                "/work/ev1.ics",
                data=ics_work,
                headers={"Content-Type": "text/calendar"},
            )
        ).status == 201
        assert (
            await client.put(
                "/personal/secret.ics",
                data=ics_personal,
                headers={"Content-Type": "text/calendar"},
            )
        ).status == 201

        multiget_xml = build_calendar_multiget_xml(
            hrefs=["/work/ev1.ics", "/personal/secret.ics", "/"]
        )
        resp = await client.request("REPORT", "/work/", data=multiget_xml)
        assert resp.status == 207
        xml_text = await resp.text()
        assert "UID:work-1" in xml_text
        assert "UID:secret-1" not in xml_text
        assert "HTTP/1.1 200 OK" in xml_text
        assert "HTTP/1.1 404 Not Found" in xml_text
        assert "/personal/secret.ics" in xml_text


async def test_report_principal_property_search() -> None:
    """Test principal-property-search REPORT filtering using CalDavClient."""
    p_alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/calendars/alice/",
        email="mailto:alice@example.com",
        display_name="Alice",
    )
    p_bob = PrincipalInfo(
        user_id="bob",
        principal_path="/principals/bob/",
        calendar_home_path="/calendars/bob/",
        email="mailto:bob@example.com",
        display_name="Bob",
    )
    p_store = InMemoryPrincipalStore(principals=[p_alice, p_bob])
    store = MemoryStore()
    app = create_app(store, principal_store=p_store, default_user="alice")

    async with (
        TestClient(TestServer(app)) as test_client,
        CalDavClient(session=test_client.session) as caldav_client,
    ):
        # Search matching 'alice'
        results_alice = await caldav_client.principal_property_search(
            url=str(test_client.make_url("/")),
            match="alice",
        )
        assert len(results_alice) == 1
        assert results_alice[0].href == "/principals/alice/"

        # Search matching non-existent user
        results_none = await caldav_client.principal_property_search(
            url=str(test_client.make_url("/")),
            match="nonexistent",
        )
        assert len(results_none) == 0


async def test_report_sync_collection() -> None:
    """Test sync-collection REPORT dispatching using CalDavClient."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    async with (
        TestClient(TestServer(app)) as test_client,
        CalDavClient(session=test_client.session) as caldav_client,
    ):
        url = str(test_client.make_url("/work/"))
        page = await caldav_client.sync_collection(url=url, sync_token="")
        assert isinstance(page.resources, list)
        assert page.sync_token is not None

        delta = await caldav_client.sync_collection(url=url, sync_token=page.sync_token)
        assert delta.resources == []
        assert delta.deleted_hrefs == []


@pytest.mark.parametrize(
    ("depth", "body"),
    [
        (
            "1",
            '<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop></D:sync-collection>',
        ),
        (
            "0",
            '<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:prop><D:getetag/></D:prop></D:sync-collection>',
        ),
        (
            "0",
            '<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>0</D:sync-level><D:prop><D:getetag/></D:prop></D:sync-collection>',
        ),
        (
            "0",
            '<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level><D:limit><D:nresults>0</D:nresults></D:limit><D:prop><D:getetag/></D:prop></D:sync-collection>',
        ),
        (
            "0",
            '<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level><D:limit><D:nresults>abc</D:nresults></D:limit><D:prop><D:getetag/></D:prop></D:sync-collection>',
        ),
        (
            "0",
            '<D:sync-collection xmlns:D="DAV:"><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop></D:sync-collection>',
        ),
        (
            "0",
            '<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level></D:sync-collection>',
        ),
        (
            "0",
            '<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop></D:sync-collection>',
        ),
        (
            "0",
            '<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level><D:limit/><D:prop><D:getetag/></D:prop></D:sync-collection>',
        ),
        (
            "0",
            '<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level><D:limit><D:nresults>-1</D:nresults></D:limit><D:prop><D:getetag/></D:prop></D:sync-collection>',
        ),
        (
            "0",
            '<D:sync-collection xmlns:D="DAV:" xmlns:X="urn:ext"><D:sync-token/><X:sync-level>1</X:sync-level><D:prop><D:getetag/></D:prop></D:sync-collection>',
        ),
    ],
    ids=[
        "depth-1",
        "missing-sync-level",
        "invalid-sync-level-0",
        "limit-zero",
        "limit-non-int",
        "missing-sync-token",
        "missing-prop",
        "duplicate-sync-token",
        "empty-limit",
        "negative-limit",
        "non-dav-sync-level",
    ],
)
async def test_report_sync_collection_invalid_marshalling_returns_400(
    depth: str, body: str
) -> None:
    """RFC 6578 §3.2/§3.3/§3.7: malformed Depth, sync-level, or limit returns 400."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as test_client:
        resp = await test_client.request(
            "REPORT",
            "/work/",
            data=body.encode("utf-8"),
            headers={"Depth": depth, "Content-Type": "application/xml"},
        )
        assert resp.status == 400


async def test_report_sync_collection_duplicate_depth_header_returns_400() -> None:
    """RFC 6578 §3.2: duplicate Depth headers (e.g. Depth: 0 and Depth: 1) return 400."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    body = (
        '<D:sync-collection xmlns:D="DAV:">'
        "<D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop>"
        "</D:sync-collection>"
    )
    async with TestClient(TestServer(app)) as test_client:
        resp = await test_client.request(
            "REPORT",
            "/work/",
            data=body.encode("utf-8"),
            headers=[
                ("Depth", "0"),
                ("Depth", "1"),
                ("Content-Type", "application/xml"),
            ],
        )
        assert resp.status == 400


async def test_report_calendar_query_invalid_depth_returns_400() -> None:
    """RFC 4791 §7.8: invalid or duplicate Depth headers on calendar-query return 400."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    valid_body = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        b"</C:calendar-query>"
    )

    async with TestClient(TestServer(app)) as test_client:
        resp_bad_depth = await test_client.request(
            "REPORT",
            "/work/",
            data=valid_body,
            headers={"Depth": "2", "Content-Type": "application/xml"},
        )
        assert resp_bad_depth.status == 400

        resp_dup_depth = await test_client.request(
            "REPORT",
            "/work/",
            data=valid_body,
            headers=[
                ("Depth", "0"),
                ("Depth", "1"),
                ("Content-Type", "application/xml"),
            ],
        )
        assert resp_dup_depth.status == 400


async def test_report_calendar_query_unsupported_collation_returns_403() -> None:
    """RFC 4791 §7.5: unsupported text-match collation returns 403 <C:supported-collation/>."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    bad_collation_body = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/></D:prop>"
        b'<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
        b'<C:prop-filter name="SUMMARY"><C:text-match collation="i;bogus">x</C:text-match></C:prop-filter>'
        b"</C:comp-filter></C:comp-filter></C:filter>"
        b"</C:calendar-query>"
    )

    async with TestClient(TestServer(app)) as test_client:
        resp = await test_client.request(
            "REPORT",
            "/work/",
            data=bad_collation_body,
            headers={"Depth": "1", "Content-Type": "application/xml"},
        )
        assert resp.status == 403
        root = ET.fromstring(await resp.read())
        assert root.tag == qname(DAV, "error")
        assert root.find(qname(CALDAV, "supported-collation")) is not None


async def test_report_malformed_principal_search_and_multiget_return_400() -> None:
    """Malformed XML in principal-property-search and calendar-multiget returns 400, not 500."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    router = CalDavRouter(store, default_user="user")
    req = make_mocked_request("REPORT", "/work/")
    req[USER_REQUEST_KEY] = "user"

    with pytest.raises(DavHttpError) as exc_info:
        await router.webdav_router.report_handler._handle_principal_property_search(
            req,
            b"<D:principal-property-search xmlns:D='DAV:'><broken",
        )
    assert exc_info.value.status == 400

    with pytest.raises(DavHttpError) as mg_exc:
        await handle_calendar_multiget(
            router.ctx,
            router.webdav_router.ctx,
            req,
            b"<C:calendar-multiget xmlns:C='urn:ietf:params:xml:ns:caldav'><broken",
        )
    assert mg_exc.value.status == 400


def _single_sync_token(root: ET.Element) -> str:
    """Assert exactly one non-empty `<DAV:sync-token>` element exists and return it."""
    tokens = root.findall(qname(DAV, "sync-token"))
    assert len(tokens) == 1 and tokens[0].text
    return tokens[0].text


def _index_unique_responses(root: ET.Element) -> dict[str, ET.Element]:
    """Index `<DAV:response>` elements by `<DAV:href>`, rejecting missing or duplicate hrefs."""
    by_href: dict[str, ET.Element] = {}
    for resp in root.findall(qname(DAV, "response")):
        href = resp.findtext(qname(DAV, "href"))
        assert href
        assert href not in by_href, f"Duplicate DAV:response for {href!r}"
        by_href[href] = resp
    return by_href


def _assert_changed_200_propstat(resp: ET.Element) -> None:
    """Assert a changed member response has a 200 OK propstat with getetag and no direct status."""
    assert resp.find(qname(DAV, "status")) is None
    propstats = resp.findall(qname(DAV, "propstat"))
    assert len(propstats) == 1
    assert propstats[0].findtext(qname(DAV, "status")) == "HTTP/1.1 200 OK"
    assert (
        propstats[0].find(f"{qname(DAV, 'prop')}/{qname(DAV, 'getetag')}") is not None
    )


async def test_report_sync_collection_delta_pagination_emits_507_and_error() -> None:
    """RFC 6578 §3.6/§3.7: truncated delta page emits 200, 404, 507 + error condition, and intermediate token."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    headers_ics = {"Content-Type": "text/calendar"}
    headers_xml = {"Depth": "0", "Content-Type": "application/xml"}

    def _ics(uid: str, summary: str) -> str:
        return (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n"
            f"UID:{uid}\r\nSUMMARY:{summary}\r\nEND:VEVENT\r\nEND:VCALENDAR"
        )

    def _sync_body(token: str, limit: int) -> bytes:
        tok_xml = (
            f"<D:sync-token>{token}</D:sync-token>" if token else "<D:sync-token/>"
        )
        return (
            '<D:sync-collection xmlns:D="DAV:">'
            f"{tok_xml}<D:sync-level>1</D:sync-level>"
            f"<D:limit><D:nresults>{limit}</D:nresults></D:limit>"
            "<D:prop><D:getetag/></D:prop></D:sync-collection>"
        ).encode()

    async with TestClient(TestServer(app)) as client:
        for name, uid in (("z.ics", "uid-z"), ("m.ics", "uid-m"), ("a.ics", "uid-a")):
            resp = await client.put(
                f"/work/{name}", data=_ics(uid, name), headers=headers_ics
            )
            assert resp.status == 201

        init = await client.request(
            "REPORT", "/work/", data=_sync_body("", 10), headers=headers_xml
        )
        assert init.status == 207
        tok0 = _single_sync_token(ET.fromstring(await init.read()))

        assert (
            await client.put(
                "/work/z.ics", data=_ics("uid-z", "updated"), headers=headers_ics
            )
        ).status in (200, 204)
        assert (await client.delete("/work/m.ics")).status in (200, 204)
        assert (
            await client.put(
                "/work/b.ics", data=_ics("uid-b", "new"), headers=headers_ics
            )
        ).status == 201

        p1 = await client.request(
            "REPORT", "/work/", data=_sync_body(tok0, 2), headers=headers_xml
        )
        assert p1.status == 207
        p1_root = ET.fromstring(await p1.read())
        p1_by_href = _index_unique_responses(p1_root)
        assert set(p1_by_href) == {"/work/z.ics", "/work/m.ics", "/work/"}
        _assert_changed_200_propstat(p1_by_href["/work/z.ics"])
        assert p1_by_href["/work/m.ics"].find(qname(DAV, "propstat")) is None
        assert (
            p1_by_href["/work/m.ics"].findtext(qname(DAV, "status"))
            == "HTTP/1.1 404 Not Found"
        )
        trunc = p1_by_href["/work/"]
        assert trunc.find(qname(DAV, "propstat")) is None
        assert (
            trunc.findtext(qname(DAV, "status")) == "HTTP/1.1 507 Insufficient Storage"
        )
        assert (
            trunc.find(
                f"{qname(DAV, 'error')}/{qname(DAV, 'number-of-matches-within-limits')}"
            )
            is not None
        )
        tok1 = _single_sync_token(p1_root)
        assert tok1 != tok0

        p2 = await client.request(
            "REPORT", "/work/", data=_sync_body(tok1, 2), headers=headers_xml
        )
        assert p2.status == 207
        p2_root = ET.fromstring(await p2.read())
        p2_by_href = _index_unique_responses(p2_root)
        assert set(p2_by_href) == {"/work/b.ics"}
        _assert_changed_200_propstat(p2_by_href["/work/b.ics"])
        tok2 = _single_sync_token(p2_root)
        assert tok2 != tok1

        done = await client.request(
            "REPORT", "/work/", data=_sync_body(tok2, 2), headers=headers_xml
        )
        assert done.status == 207
        done_root = ET.fromstring(await done.read())
        assert done_root.findall(qname(DAV, "response")) == []
        assert _single_sync_token(done_root) == tok2


async def test_report_calendar_multiget_enforces_configured_href_cap() -> None:
    """calendar-multiget enforces max_multiget_hrefs via create_app (exact=207, over=400)."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, max_multiget_hrefs=2, default_user="user")

    async with TestClient(TestServer(app)) as client:
        ok_xml = build_calendar_multiget_xml(hrefs=["/work/a.ics", "/work/b.ics"])
        ok_resp = await client.request("REPORT", "/work/", data=ok_xml)
        assert ok_resp.status == 207

        over_xml = build_calendar_multiget_xml(
            hrefs=["/work/a.ics", "/work/b.ics", "/work/c.ics"]
        )
        over_resp = await client.request("REPORT", "/work/", data=over_xml)
        assert over_resp.status == 400
        assert "href element count exceeds limit of 2" in await over_resp.text()

        root_over_resp = await client.request("REPORT", "/", data=over_xml)
        assert root_over_resp.status == 400
        assert "href element count exceeds limit of 2" in await root_over_resp.text()

        dup_and_empty_xml = (
            b'<c:calendar-multiget xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:">'
            b"<d:href>/work/a.ics</d:href><d:href>/work/a.ics</d:href><d:href/>"
            b"</c:calendar-multiget>"
        )
        dup_resp = await client.request("REPORT", "/work/", data=dup_and_empty_xml)
        assert dup_resp.status == 400


async def test_report_calendar_multiget_default_cap_and_unlimited_override() -> None:
    """Anonymous callers get 403 before cap; authorized callers get 400; None disables cap."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    over_xml = build_calendar_multiget_xml(
        hrefs=[f"/work/e{i}.ics" for i in range(DEFAULT_MAX_MULTIGET_HREFS + 1)]
    )

    # RFC 4918 §8.1: anonymous caller gets 403 <D:need-privileges/> before href cap validation.
    anon_app = create_app(store, auth=ANON_AUTH)
    capped_app = create_app(store, default_user="user")
    unlimited_app = create_app(store, max_multiget_hrefs=None, default_user="user")
    async with (
        TestClient(TestServer(anon_app)) as anon_client,
        TestClient(TestServer(capped_app)) as capped_client,
        TestClient(TestServer(unlimited_app)) as unlimited_client,
    ):
        denied = await anon_client.request("REPORT", "/work/", data=over_xml)
        assert denied.status == 403
        resp = await capped_client.request("REPORT", "/work/", data=over_xml)
        assert resp.status == 400
        assert (
            f"href element count exceeds limit of {DEFAULT_MAX_MULTIGET_HREFS}"
            in await resp.text()
        )
        ok = await unlimited_client.request("REPORT", "/work/", data=over_xml)
        assert ok.status == 207
        root = ET.fromstring(await ok.read())
        assert (
            len(root.findall(qname(DAV, "response"))) == DEFAULT_MAX_MULTIGET_HREFS + 1
        )


@pytest.mark.parametrize(
    ("body", "depth"),
    [
        (
            b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:prop><D:getetag/></D:prop>"
            b'<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
            b'<C:time-range start="20200101T000000Z" end="20300101T000000Z"/>'
            b"</C:comp-filter></C:comp-filter></C:filter>"
            b"</C:calendar-query>",
            "1",
        ),
        (
            b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b'<C:time-range start="20200101T000000Z" end="20300101T000000Z"/>'
            b"</C:free-busy-query>",
            "1",
        ),
        (
            b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b'<C:time-range start="20200101T000000Z" end="20300101T000000Z"/>'
            b"</C:free-busy-query>",
            "0",
        ),
    ],
    ids=["calendar-query-d1", "free-busy-d1", "free-busy-d0"],
)
async def test_report_oversized_time_range_returns_507(body: bytes, depth: str) -> None:
    """Oversized bounded time-range returns 507 <D:number-of-matches-within-limits/>."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")

    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "REPORT",
            "/work/",
            data=body,
            headers={"Depth": depth, "Content-Type": "application/xml"},
        )
        assert resp.status == 507
        root = ET.fromstring(await resp.read())
        assert root.tag == qname(DAV, "error")
        assert root.find(qname(DAV, "number-of-matches-within-limits")) is not None


async def test_report_free_busy_instance_limit_returns_507() -> None:
    """Excessive FREQ=SECONDLY expansion in a valid 1-day free-busy-query returns 507."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user", max_free_busy_instances=100)
    dos_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:sec-dos\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260101T000000Z\r\nDTEND:20260101T000001Z\r\n"
        "RRULE:FREQ=SECONDLY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    fb_1d = (
        b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<C:time-range start="20260101T000000Z" end="20260102T000000Z"/>'
        b"</C:free-busy-query>"
    )

    async with TestClient(TestServer(app)) as client:
        assert (
            await client.put(
                "/work/dos.ics", data=dos_ics, headers={"Content-Type": "text/calendar"}
            )
        ).status == 201

        resp = await client.request(
            "REPORT",
            "/work/",
            data=fb_1d,
            headers={"Depth": "1", "Content-Type": "application/xml"},
        )
        assert resp.status == 507
        root = ET.fromstring(await resp.read())
        assert root.tag == qname(DAV, "error")
        assert root.find(qname(DAV, "number-of-matches-within-limits")) is not None


def _create_alice_bob_app(
    *, max_free_busy_instances: int = MAX_FREE_BUSY_INSTANCES
) -> web.Application:
    """Create an authenticated app owned by Alice with Bob as an ungranted principal."""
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
    auth = HttpAuthConfig(
        bearer_verifier=dict_bearer_verifier({"tok-alice": "alice", "tok-bob": "bob"})
    )
    return create_app(
        MemoryStore(),
        principal_store=p_store,
        auth=auth,
        owner_href="/principals/alice/",
        max_free_busy_instances=max_free_busy_instances,
    )


async def test_report_free_busy_oversized_range_preserves_acl_404_opacity() -> None:
    """Unauthorized caller sending oversized free-busy-query still receives 404, not 507."""
    app = _create_alice_bob_app()
    fb_wide = (
        b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<C:time-range start="20200101T000000Z" end="20300101T000000Z"/>'
        b"</C:free-busy-query>"
    )
    async with TestClient(TestServer(app)) as client:
        assert (
            await client.request(
                "MKCALENDAR",
                "/work/",
                headers={"Authorization": "Bearer tok-alice"},
            )
        ).status == 201

        alice_resp = await client.request(
            "REPORT",
            "/work/",
            data=fb_wide,
            headers={
                "Authorization": "Bearer tok-alice",
                "Depth": "1",
                "Content-Type": "application/xml",
            },
        )
        assert alice_resp.status == 507

        bob_resp = await client.request(
            "REPORT",
            "/work/",
            data=fb_wide,
            headers={
                "Authorization": "Bearer tok-bob",
                "Depth": "1",
                "Content-Type": "application/xml",
            },
        )
        assert bob_resp.status == 404


async def test_report_expand_property_targets_and_depth() -> None:
    """DAV:expand-property works on root, principal, calendar (Depth 0/1), and resource."""
    p_alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/calendars/alice/",
        email="mailto:alice@example.com",
        display_name="Alice Example",
    )
    store = MemoryStore()
    app = create_app(
        store,
        principal_store=InMemoryPrincipalStore(principals=[p_alice]),
        default_user="alice",
    )
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:exp-1\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    expand_owner = (
        b'<D:expand-property xmlns:D="DAV:">'
        b'<D:property name="owner">'
        b'<D:property name="displayname"/>'
        b'<D:property name="calendar-home-set" namespace="urn:ietf:params:xml:ns:caldav"/>'
        b"</D:property></D:expand-property>"
    )
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await client.put(
                "/work/e1.ics", data=ics, headers={"Content-Type": "text/calendar"}
            )
        ).status == 201

        for target in ("/", "/principals/alice/", "/work/", "/work/e1.ics"):
            resp = await client.request(
                "REPORT",
                target,
                data=expand_owner,
                headers={"Depth": "0", "Content-Type": "application/xml"},
            )
            assert resp.status == 207
            root = ET.fromstring(await resp.read())
            responses = root.findall(qname(DAV, "response"))
            assert len(responses) == 1
            owner_resp = responses[0].find(
                f".//{qname(DAV, 'owner')}/{qname(DAV, 'response')}"
            )
            assert owner_resp is not None
            assert owner_resp.findtext(qname(DAV, "href")) == "/principals/alice/"
            assert (
                owner_resp.findtext(f".//{qname(DAV, 'displayname')}")
                == "Alice Example"
            )
            assert (
                owner_resp.findtext(
                    f".//{qname(CALDAV, 'calendar-home-set')}/{qname(DAV, 'href')}"
                )
                == "/calendars/alice/"
            )

        d1_resp = await client.request(
            "REPORT",
            "/work/",
            data=expand_owner,
            headers={"Depth": "1", "Content-Type": "application/xml"},
        )
        assert d1_resp.status == 207
        d1_hrefs = [
            r.findtext(qname(DAV, "href"))
            for r in ET.fromstring(await d1_resp.read()).findall(qname(DAV, "response"))
        ]
        assert d1_hrefs == ["/work/", "/work/e1.ics"]

        missing_resp = await client.request(
            "REPORT",
            "/missing/",
            data=expand_owner,
            headers={"Depth": "0", "Content-Type": "application/xml"},
        )
        assert missing_resp.status == 404


@pytest.mark.parametrize(
    ("depth", "body", "expected_status"),
    [
        ("2", b'<D:expand-property xmlns:D="DAV:"/>', 400),
        ("0", b'<X:expand-property xmlns:X="urn:wrong"/>', 403),
        (
            "0",
            b'<D:expand-property xmlns:D="DAV:"><D:property/></D:expand-property>',
            400,
        ),
    ],
    ids=["invalid-depth", "wrong-root-ns", "missing-name"],
)
async def test_report_expand_property_invalid_requests_return_400(
    depth: str, body: bytes, expected_status: int
) -> None:
    """Malformed DAV:expand-property XML or invalid Depth returns 400; unknown namespace returns 403."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "REPORT",
            "/work/",
            data=body,
            headers={"Depth": depth, "Content-Type": "application/xml"},
        )
        assert resp.status == expected_status


async def test_report_expand_property_same_origin_vs_cross_origin_hrefs() -> None:
    """Same-origin absolute hrefs expand while cross-origin absolute hrefs stay raw DAV:href."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    expand_links = (
        b'<D:expand-property xmlns:D="DAV:">'
        b'<D:property name="links" namespace="urn:x">'
        b'<D:property name="resourcetype"/>'
        b"</D:property></D:expand-property>"
    )
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/work/")).status == 201
        same_origin_url = str(client.make_url("/principals/user/"))
        cross_origin_url = "https://other.example/principals/user/"
        patch = (
            '<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:x">'
            "<D:set><D:prop><X:links>"
            f"<D:href>{same_origin_url}</D:href>"
            f"<D:href>{cross_origin_url}</D:href>"
            "</X:links></D:prop></D:set></D:propertyupdate>"
        ).encode()
        assert (
            await client.request(
                "PROPPATCH",
                "/work/",
                data=patch,
                headers={"Content-Type": "application/xml"},
            )
        ).status == 207

        resp = await client.request(
            "REPORT",
            "/work/",
            data=expand_links,
            headers={"Depth": "0", "Content-Type": "application/xml"},
        )
        assert resp.status == 207
        links = ET.fromstring(await resp.read()).find(f".//{qname('urn:x', 'links')}")
        assert links is not None
        assert [c.tag for c in links] == [qname(DAV, "response"), qname(DAV, "href")]
        assert links[0].findtext(qname(DAV, "href")) == same_origin_url
        assert links[1].text == cross_origin_url


async def test_report_expand_property_limit_returns_507() -> None:
    """Exceeding expansion budget in DAV:expand-property returns 507 with number-of-matches-within-limits."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:lim\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    refs = "".join(f"<D:href>/work/e{i}.ics</D:href>" for i in range(33))
    patch = (
        '<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:x">'
        f"<D:set><D:prop><X:fan>{refs}</X:fan></D:prop></D:set></D:propertyupdate>"
    ).encode()
    query = (
        b'<D:expand-property xmlns:D="DAV:">'
        b'<D:property name="fan" namespace="urn:x">'
        b'<D:property name="fan" namespace="urn:x">'
        b'<D:property name="getetag"/>'
        b"</D:property></D:property></D:expand-property>"
    )
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await client.request(
                "PROPPATCH",
                "/work/",
                data=patch,
                headers={"Content-Type": "application/xml"},
            )
        ).status == 207
        for i in range(33):
            ev_ics = ics.replace(b"UID:lim", f"UID:lim-{i}".encode())
            assert (
                await client.put(
                    f"/work/e{i}.ics",
                    data=ev_ics,
                    headers={"Content-Type": "text/calendar"},
                )
            ).status == 201
            assert (
                await client.request(
                    "PROPPATCH",
                    f"/work/e{i}.ics",
                    data=patch,
                    headers={"Content-Type": "application/xml"},
                )
            ).status == 207

        resp = await client.request(
            "REPORT",
            "/work/",
            data=query,
            headers={"Depth": "0", "Content-Type": "application/xml"},
        )
        assert resp.status == 507
        root = ET.fromstring(await resp.read())
        assert root.tag == qname(DAV, "error")
        assert root.find(qname(DAV, "number-of-matches-within-limits")) is not None


async def test_report_free_busy_root_global_limit_and_opacity() -> None:
    """Root free-busy enforces global max_free_busy_instances and validates range after ACL."""
    app = _create_alice_bob_app(max_free_busy_instances=7)
    rec_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260101T000000Z\r\nDTEND:20260101T000001Z\r\n"
        "RRULE:FREQ=SECONDLY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    fb_4s = (
        b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<C:time-range start="20260101T000000Z" end="20260101T000004Z"/>'
        b"</C:free-busy-query>"
    )
    fb_wide = (
        b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<C:time-range start="20200101T000000Z" end="20300101T000000Z"/>'
        b"</C:free-busy-query>"
    )
    alice_hdrs = {
        "Authorization": "Bearer tok-alice",
        "Depth": "infinity",
        "Content-Type": "application/xml",
    }
    bob_hdrs = {
        "Authorization": "Bearer tok-bob",
        "Depth": "infinity",
        "Content-Type": "application/xml",
    }
    async with TestClient(TestServer(app)) as client:
        for coll, uid in (("c1", "u1"), ("c2", "u2")):
            assert (
                await client.request(
                    "MKCALENDAR",
                    f"/{coll}/",
                    headers={"Authorization": "Bearer tok-alice"},
                )
            ).status == 201
            assert (
                await client.put(
                    f"/{coll}/ev.ics",
                    data=rec_ics.format(uid=uid),
                    headers={
                        "Authorization": "Bearer tok-alice",
                        "Content-Type": "text/calendar",
                    },
                )
            ).status == 201

        # 4 + 4 = 8 > 7 across c1 and c2 triggers 507 globally.
        assert (
            await client.request("REPORT", "/", data=fb_4s, headers=alice_hdrs)
        ).status == 507
        assert (
            await client.request("REPORT", "/", data=fb_wide, headers=alice_hdrs)
        ).status == 507
        assert (
            await client.request("REPORT", "/", data=fb_wide, headers=bob_hdrs)
        ).status == 404


async def test_report_free_busy_leaf_acl_opacity() -> None:
    """Unauthorized leaf matches missing 404; authorized read-free-busy or read returns 403."""
    app = _create_alice_bob_app()
    fb_body = (
        b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<C:time-range start="20260101T000000Z" end="20260102T000000Z"/>'
        b"</C:free-busy-query>"
    )
    ev_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:leaf-acl\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260101T090000Z\r\nDTEND:20260101T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    grant_rfb = (
        b'<D:acl xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><C:read-free-busy/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    alice_hdrs = {
        "Authorization": "Bearer tok-alice",
        "Depth": "0",
        "Content-Type": "application/xml",
    }
    bob_hdrs = {
        "Authorization": "Bearer tok-bob",
        "Depth": "0",
        "Content-Type": "application/xml",
    }
    async with TestClient(TestServer(app)) as client:
        assert (
            await client.request(
                "MKCALENDAR", "/cal/", headers={"Authorization": "Bearer tok-alice"}
            )
        ).status == 201
        assert (
            await client.put(
                "/cal/secret.ics",
                data=ev_ics,
                headers={
                    "Authorization": "Bearer tok-alice",
                    "Content-Type": "text/calendar",
                },
            )
        ).status == 201

        missing = await client.request(
            "REPORT", "/cal/missing.ics", data=fb_body, headers=bob_hdrs
        )
        denied = await client.request(
            "REPORT", "/cal/secret.ics", data=fb_body, headers=bob_hdrs
        )
        assert missing.status == denied.status == 404
        assert await missing.text() == await denied.text()

        assert (
            await client.request(
                "REPORT", "/cal/secret.ics", data=fb_body, headers=alice_hdrs
            )
        ).status == 403
        assert (
            await client.request(
                "ACL", "/cal/secret.ics", data=grant_rfb, headers=alice_hdrs
            )
        ).status == 200
        assert (
            await client.request(
                "REPORT", "/cal/secret.ics", data=fb_body, headers=bob_hdrs
            )
        ).status == 403


async def test_report_free_busy_root_oversized_range_skips_list_collections() -> None:
    """Authorized oversized root free-busy-query returns 507 before store.list_collections."""
    store = MemoryStore()
    list_collections = AsyncMock(return_value=[])
    app = create_app(store, default_user="user")
    fb_wide = (
        b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<C:time-range start="20200101T000000Z" end="20300101T000000Z"/>'
        b"</C:free-busy-query>"
    )
    with patch.object(store, "list_collections", list_collections):
        async with TestClient(TestServer(app)) as client:
            resp = await client.request(
                "REPORT",
                "/",
                data=fb_wide,
                headers={"Depth": "infinity", "Content-Type": "application/xml"},
            )
            assert resp.status == 507
    list_collections.assert_not_awaited()


_NONEXISTENT_REPORT_CASES = [
    (
        "calendar-query-d0",
        "0",
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        b"</C:calendar-query>",
    ),
    (
        "calendar-query-d1",
        "1",
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        b"</C:calendar-query>",
    ),
    (
        "calendar-multiget",
        "1",
        b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/></D:prop><D:href>/missing/ev.ics</D:href>"
        b"</C:calendar-multiget>",
    ),
    (
        "sync-collection-empty-token",
        "0",
        b'<D:sync-collection xmlns:D="DAV:">'
        b"<D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop>"
        b"</D:sync-collection>",
    ),
    (
        "sync-collection-bogus-token",
        "0",
        b'<D:sync-collection xmlns:D="DAV:">'
        b"<D:sync-token>data:,bogus:1</D:sync-token><D:sync-level>1</D:sync-level>"
        b"<D:prop><D:getetag/></D:prop></D:sync-collection>",
    ),
    (
        "principal-property-search",
        "0",
        b'<D:principal-property-search xmlns:D="DAV:">'
        b"<D:property-search><D:prop><D:displayname/></D:prop><D:match>alice</D:match></D:property-search>"
        b"<D:prop><D:displayname/></D:prop></D:principal-property-search>",
    ),
    (
        "free-busy-query",
        "1",
        b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<C:time-range start="20260101T000000Z" end="20260102T000000Z"/>'
        b"</C:free-busy-query>",
    ),
    (
        "expand-property",
        "0",
        b'<D:expand-property xmlns:D="DAV:"><D:property name="owner"/></D:expand-property>',
    ),
]


@pytest.mark.parametrize("target", ["/missing", "/missing/", "/principals/missing/"])
@pytest.mark.parametrize(
    ("depth", "body"),
    [(d, b) for _, d, b in _NONEXISTENT_REPORT_CASES],
    ids=[name for name, _, _ in _NONEXISTENT_REPORT_CASES],
)
async def test_report_nonexistent_collection_or_principal_returns_404(
    target: str, depth: str, body: bytes
) -> None:
    """All REPORT types return 404 on nonexistent collections and principals without creating them."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "REPORT",
            target,
            data=body,
            headers={"Depth": depth, "Content-Type": "application/xml"},
        )
        assert resp.status == 404
        assert await store.collection_exists("/missing") is False


@pytest.mark.parametrize("target", ["/missing/", "/principals/missing/"])
@pytest.mark.parametrize(
    ("depth", "body"),
    [(d, b) for name, d, b in _NONEXISTENT_REPORT_CASES if name != "free-busy-query"],
    ids=[name for name, _, _ in _NONEXISTENT_REPORT_CASES if name != "free-busy-query"],
)
async def test_report_nonexistent_target_acl_precedence(
    target: str, depth: str, body: bytes
) -> None:
    """Unauthorized callers get 403 <D:need-privileges/> before 404 on non-free-busy REPORTs."""
    app = _create_alice_bob_app()
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "REPORT",
            target,
            data=body,
            headers={
                "Authorization": "Bearer tok-bob",
                "Depth": depth,
                "Content-Type": "application/xml",
            },
        )
        assert resp.status == 403
        assert (
            ET.fromstring(await resp.read()).find(f".//{qname(DAV, 'need-privileges')}")
            is not None
        )


@pytest.mark.parametrize("target", ["/missing/", "/principals/missing/"])
async def test_report_free_busy_nonexistent_target_unauthorized_404_opacity(
    target: str,
) -> None:
    """Unauthorized callers still get 404 opacity on free-busy-query for missing targets."""
    _, depth, body = next(
        case for case in _NONEXISTENT_REPORT_CASES if case[0] == "free-busy-query"
    )
    app = _create_alice_bob_app()
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "REPORT",
            target,
            data=body,
            headers={
                "Authorization": "Bearer tok-bob",
                "Depth": depth,
                "Content-Type": "application/xml",
            },
        )
        assert resp.status == 404


async def test_report_nonexistent_collection_404_beats_filter_and_pps_malformed_returns_400() -> (
    None
):
    """404 beats unsupported collation on calendar-query; malformed principal-property-search returns 400."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    bad_collation_body = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/></D:prop>"
        b'<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
        b'<C:prop-filter name="SUMMARY"><C:text-match collation="i;bogus">x</C:text-match></C:prop-filter>'
        b"</C:comp-filter></C:comp-filter></C:filter>"
        b"</C:calendar-query>"
    )
    bad_pps_body = b'<D:principal-property-search xmlns:D="DAV:"><broken'
    async with TestClient(TestServer(app)) as client:
        assert (
            await client.request(
                "REPORT",
                "/missing/",
                data=bad_collation_body,
                headers={"Depth": "1", "Content-Type": "application/xml"},
            )
        ).status == 404
        assert (
            await client.request(
                "REPORT",
                "/missing/",
                data=bad_pps_body,
                headers={"Depth": "0", "Content-Type": "application/xml"},
            )
        ).status == 400


@pytest.mark.parametrize(
    "body",
    [
        b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav"/>',
        b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:filter/></C:calendar-query>',
    ],
    ids=["missing-filter", "empty-filter"],
)
async def test_report_calendar_query_missing_comp_filter_returns_400(
    store: MemoryStore,
    client: ServerTestClient,
    body: bytes,
) -> None:
    """calendar-query REPORT missing <C:filter>/<C:comp-filter> returns 400 rather than 500."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    resp = await client.request(
        "REPORT",
        "/work/",
        data=body,
        headers={"Depth": "1", "Content-Type": "application/xml"},
    )
    assert resp.status == 400
    assert "comp-filter" in await resp.text()


async def test_report_calendar_query_timezone_override_and_errors() -> None:
    """calendar-query <C:timezone> overrides collection TZ, rejects invalid payloads with 403, and checks ACL first."""
    app = _create_alice_bob_app()
    alice_hdrs = {"Authorization": "Bearer tok-alice", "Depth": "1"}
    bob_hdrs = {"Authorization": "Bearer tok-bob", "Depth": "1"}
    ny_vtz = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n"
        "BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\n"
        "TZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\n"
        "END:VTIMEZONE\r\nEND:VCALENDAR\r\n"
    )
    tokyo_vtz = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTIMEZONE\r\nTZID:Asia/Tokyo\r\n"
        "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n"
        "TZOFFSETFROM:+0900\r\nTZOFFSETTO:+0900\r\nEND:STANDARD\r\n"
        "END:VTIMEZONE\r\nEND:VCALENDAR\r\n"
    )
    mkcal_body = (
        '<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:set><D:prop>"
        f"<C:calendar-timezone>{ny_vtz}</C:calendar-timezone>"
        "</D:prop></D:set></C:mkcalendar>"
    ).encode()
    floating_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:tz-1\r\n"
        "DTSTART:20260115T100000\r\nDTEND:20260115T110000\r\nEND:VEVENT\r\nEND:VCALENDAR"
    )
    base_filter = (
        "<D:prop><D:getetag/></D:prop>"
        '<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
        '<C:time-range start="20260115T003000Z" end="20260115T023000Z"/>'
        "</C:comp-filter></C:comp-filter></C:filter>"
    )
    tokyo_query = (
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"{base_filter}<C:timezone>{tokyo_vtz}</C:timezone></C:calendar-query>"
    ).encode()
    bad_tz_query = (
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"{base_filter}<C:timezone>NOT-ICALENDAR</C:timezone></C:calendar-query>"
    ).encode()

    async with TestClient(TestServer(app)) as client:
        assert (
            await client.request(
                "MKCALENDAR",
                "/tz/",
                data=mkcal_body,
                headers={"Authorization": "Bearer tok-alice"},
            )
        ).status == 201
        assert (
            await client.put(
                "/tz/fl.ics",
                data=floating_ics,
                headers={
                    "Authorization": "Bearer tok-alice",
                    "Content-Type": "text/calendar",
                },
            )
        ).status == 201

        ok_resp = await client.request(
            "REPORT", "/tz/", data=tokyo_query, headers=alice_hdrs
        )
        assert ok_resp.status == 207
        assert "/tz/fl.ics" in await ok_resp.text()

        bad_resp = await client.request(
            "REPORT", "/tz/", data=bad_tz_query, headers=alice_hdrs
        )
        assert bad_resp.status == 403
        bad_root = ET.fromstring(await bad_resp.read())
        assert bad_root.tag == qname(DAV, "error")
        assert bad_root.find(qname(CALDAV, "valid-calendar-data")) is not None

        # Unauthorized caller gets need-privileges rather than valid-calendar-data.
        bob_resp = await client.request(
            "REPORT", "/tz/", data=bad_tz_query, headers=bob_hdrs
        )
        assert bob_resp.status == 403
        bob_root = ET.fromstring(await bob_resp.read())
        assert bob_root.find(qname(DAV, "need-privileges")) is not None
        assert bob_root.find(qname(CALDAV, "valid-calendar-data")) is None


async def test_report_calendar_query_props_and_404_propstat() -> None:
    """calendar-query evaluates arbitrary live/dead WebDAV properties and emits 404 propstats."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:p-1\r\n"
        "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
        "SUMMARY:Props Event\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    proppatch = (
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example">'
        b"<D:set><D:prop><X:custom>hello</X:custom></D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    query_mixed = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:X="urn:example">'
        b"<D:prop><D:getetag/><C:calendar-data/><D:getlastmodified/><D:resourcetype/>"
        b"<X:custom/><D:displayname/><X:missing/></D:prop>"
        b'<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"/></C:comp-filter></C:filter>'
        b"</C:calendar-query>"
    )
    query_only_missing = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:X="urn:example">'
        b"<D:prop><X:missing/></D:prop>"
        b'<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"/></C:comp-filter></C:filter>'
        b"</C:calendar-query>"
    )
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/props/")).status == 201
        assert (
            await client.put(
                "/props/ev.ics", data=ics, headers={"Content-Type": "text/calendar"}
            )
        ).status == 201
        assert (
            await client.request("PROPPATCH", "/props/ev.ics", data=proppatch)
        ).status == 207

        resp = await client.request(
            "REPORT", "/props/", data=query_mixed, headers={"Depth": "1"}
        )
        assert resp.status == 207
        root = ET.fromstring(await resp.read())
        by_status: dict[str | None, dict[str, str]] = {}
        for ps in root.findall(f".//{qname(DAV, 'propstat')}"):
            status = ps.findtext(qname(DAV, "status"))
            assert status not in by_status, f"Duplicate propstat status {status!r}"
            props_map: dict[str, str] = {}
            for el in ps.findall(f"{qname(DAV, 'prop')}/*"):
                assert el.tag not in props_map, f"Duplicate prop {el.tag!r}"
                props_map[el.tag] = el.text or ""
            by_status[status] = props_map
        assert set(by_status) == {"HTTP/1.1 200 OK", "HTTP/1.1 404 Not Found"}
        assert by_status["HTTP/1.1 200 OK"]["{urn:example}custom"] == "hello"
        assert "UID:p-1" in by_status["HTTP/1.1 200 OK"][qname(CALDAV, "calendar-data")]
        assert qname(DAV, "getetag") in by_status["HTTP/1.1 200 OK"]
        assert by_status["HTTP/1.1 200 OK"][qname(DAV, "getlastmodified")]
        assert qname(DAV, "resourcetype") in by_status["HTTP/1.1 200 OK"]
        assert set(by_status["HTTP/1.1 404 Not Found"]) == {
            qname(DAV, "displayname"),
            "{urn:example}missing",
        }

        missing_resp = await client.request(
            "REPORT", "/props/", data=query_only_missing, headers={"Depth": "1"}
        )
        assert missing_resp.status == 207
        missing_root = ET.fromstring(await missing_resp.read())
        statuses = [
            ps.findtext(qname(DAV, "status"))
            for ps in missing_root.findall(f".//{qname(DAV, 'propstat')}")
        ]
        assert statuses == ["HTTP/1.1 404 Not Found"]


@pytest.mark.parametrize(
    "filter_xml",
    [
        b'<C:comp-filter name="VEVENT"/>',
        b'<C:comp-filter name="VCALENDAR"><C:comp-filter name="VTODO"><C:comp-filter name="VEVENT"/></C:comp-filter></C:comp-filter>',
        b'<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:prop-filter name="SUMMARY"><C:time-range start="20260701T000000Z" end="20260801T000000Z"/></C:prop-filter></C:comp-filter></C:comp-filter>',
    ],
    ids=["non-vcalendar-root", "vevent-in-vtodo", "time-range-on-summary"],
)
async def test_report_calendar_query_valid_filter_errors_and_404_precedence(
    filter_xml: bytes,
) -> None:
    """Invalid nesting, non-VCALENDAR roots, and non-date time-ranges return 403 <C:valid-filter/> after 404."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    body = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/></D:prop>"
        b"<C:filter>" + filter_xml + b"</C:filter></C:calendar-query>"
    )
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "REPORT", "/work/", data=body, headers={"Depth": "1"}
        )
        assert resp.status == 403
        root = ET.fromstring(await resp.read())
        assert root.tag == qname(DAV, "error")
        assert root.find(qname(CALDAV, "valid-filter")) is not None

        missing = await client.request(
            "REPORT", "/missing/", data=body, headers={"Depth": "1"}
        )
        assert missing.status == 404


async def test_report_calendar_query_prop_privilege_enforcement() -> None:
    """Requesting DAV:acl requires both DAV:read and DAV:read-acl on collection and children."""
    app = _create_alice_bob_app()
    alice = {"Authorization": "Bearer tok-alice"}
    bob = {"Authorization": "Bearer tok-bob", "Depth": "1"}
    ics_pub = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:pub\r\n"
        "SUMMARY:Public\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    ics_priv = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:priv\r\n"
        "SUMMARY:Secret\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    acl_read_only = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal><D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    acl_read_acl_only = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal><D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal><D:grant><D:privilege><D:read-acl/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    acl_both = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal><D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege><D:privilege><D:read-acl/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    query_acl = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:acl/></D:prop>"
        b'<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
        b'<C:prop-filter name="SUMMARY"><C:text-match>Secret</C:text-match></C:prop-filter>'
        b"</C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"
    )
    query_all_acl = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:acl/></D:prop>"
        b'<C:filter><C:comp-filter name="VCALENDAR"/></C:filter></C:calendar-query>'
    )
    async with TestClient(TestServer(app)) as client:
        assert (
            await client.request("MKCALENDAR", "/cal/", headers=alice)
        ).status == 201
        assert (
            await client.put(
                "/cal/pub.ics",
                data=ics_pub,
                headers={**alice, "Content-Type": "text/calendar"},
            )
        ).status == 201
        assert (
            await client.put(
                "/cal/priv.ics",
                data=ics_priv,
                headers={**alice, "Content-Type": "text/calendar"},
            )
        ).status == 201

        # read-only cannot read DAV:acl
        assert (
            await client.request("ACL", "/cal/", data=acl_read_only, headers=alice)
        ).status == 200
        denied_read = await client.request(
            "REPORT", "/cal/", data=query_all_acl, headers=bob
        )
        assert denied_read.status == 403
        assert (
            ET.fromstring(await denied_read.read()).find(
                f".//{qname(DAV, 'need-privileges')}"
            )
            is not None
        )

        # read-acl without read cannot probe SUMMARY via filter oracle
        assert (
            await client.request("ACL", "/cal/", data=acl_read_acl_only, headers=alice)
        ).status == 200
        denied_oracle = await client.request(
            "REPORT", "/cal/", data=query_acl, headers=bob
        )
        assert denied_oracle.status == 403
        assert (
            ET.fromstring(await denied_oracle.read()).find(
                f".//{qname(DAV, 'need-privileges')}"
            )
            is not None
        )

        # With both on /cal/ and /cal/pub.ics (but read-only on /cal/priv.ics), only pub.ics is returned
        assert (
            await client.request("ACL", "/cal/", data=acl_both, headers=alice)
        ).status == 200
        assert (
            await client.request("ACL", "/cal/pub.ics", data=acl_both, headers=alice)
        ).status == 200
        assert (
            await client.request(
                "ACL", "/cal/priv.ics", data=acl_read_only, headers=alice
            )
        ).status == 200
        ok_resp = await client.request(
            "REPORT", "/cal/", data=query_all_acl, headers=bob
        )
        assert ok_resp.status == 207
        hrefs = [
            el.findtext(qname(DAV, "href"))
            for el in ET.fromstring(await ok_resp.read()).findall(
                qname(DAV, "response")
            )
        ]
        assert hrefs == ["/cal/pub.ics"]


async def test_report_leaf_calendar_multiget_same_origin_and_percent_encoding() -> None:
    """Leaf calendar-multiget accepts same-origin absolute and percent-encoded matching hrefs."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:leaf-mg-1\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/work/")).status == 201
        assert (
            await client.put(
                "/work/my%20event.ics",
                data=ics,
                headers={"Content-Type": "text/calendar"},
            )
        ).status == 201

        same_origin_href = str(client.make_url("/work/my%20event.ics"))
        for href, depth in (
            ("/work/my%20event.ics", "0"),
            (same_origin_href, "invalid"),
        ):
            resp = await client.request(
                "REPORT",
                "/work/my%20event.ics",
                data=build_calendar_multiget_xml(hrefs=[href]),
                headers={"Depth": depth, "Content-Type": "application/xml"},
            )
            assert resp.status == 207
            xml_text = await resp.text()
            assert "/work/my%20event.ics" in xml_text
            assert "UID:leaf-mg-1" in xml_text

        for bad_href in (
            "https://evil.example/work/my%20event.ics",
            "//evil.example/work/my%20event.ics",
            "/work/my%20event.ics/",
            "/work/my%20event.ics?x=1",
            "/work/other.ics",
        ):
            bad_resp = await client.request(
                "REPORT",
                "/work/my%20event.ics",
                data=build_calendar_multiget_xml(hrefs=[bad_href]),
                headers={"Content-Type": "application/xml"},
            )
            assert bad_resp.status == 400


async def test_report_leaf_calendar_query_tz_fallback_and_acl() -> None:
    """Leaf calendar-query uses parent timezone fallback, enforces DAV:read-acl, and returns 404 propstats."""
    app = _create_alice_bob_app()
    alice_hdrs = {"Authorization": "Bearer tok-alice"}
    bob_hdrs = {"Authorization": "Bearer tok-bob"}
    tokyo_vtz = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTIMEZONE\r\nTZID:Asia/Tokyo\r\n"
        "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n"
        "TZOFFSETFROM:+0900\r\nTZOFFSETTO:+0900\r\nEND:STANDARD\r\n"
        "END:VTIMEZONE\r\nEND:VCALENDAR\r\n"
    )
    mkcal_body = (
        '<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:set><D:prop>"
        f"<C:calendar-timezone>{tokyo_vtz}</C:calendar-timezone>"
        "</D:prop></D:set></C:mkcalendar>"
    ).encode()
    floating_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:leaf-cq\r\n"
        "DTSTART:20260115T100000\r\nDTEND:20260115T110000\r\nEND:VEVENT\r\nEND:VCALENDAR"
    )
    jst_query = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/></D:prop>"
        b'<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">'
        b'<C:time-range start="20260115T003000Z" end="20260115T023000Z"/>'
        b"</C:comp-filter></C:comp-filter></C:filter>"
        b"</C:calendar-query>"
    )
    acl_prop_query = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:X="urn:example">'
        b"<D:prop><D:getetag/><D:acl/><X:missing/></D:prop>"
        b'<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        b"</C:calendar-query>"
    )
    grant_bob_read = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    sync_body = (
        b'<D:sync-collection xmlns:D="DAV:">'
        b"<D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop>"
        b"</D:sync-collection>"
    )

    async with TestClient(TestServer(app)) as client:
        assert (
            await client.request(
                "MKCALENDAR", "/tz/", data=mkcal_body, headers=alice_hdrs
            )
        ).status == 201
        assert (
            await client.put(
                "/tz/fl.ics",
                data=floating_ics,
                headers={**alice_hdrs, "Content-Type": "text/calendar"},
            )
        ).status == 201

        hit = await client.request(
            "REPORT", "/tz/fl.ics", data=jst_query, headers=alice_hdrs
        )
        assert hit.status == 207
        assert "/tz/fl.ics" in await hit.text()

        assert (
            await client.request(
                "REPORT", "/tz/missing.ics", data=jst_query, headers=alice_hdrs
            )
        ).status == 404

        denied = await client.request(
            "REPORT", "/tz/fl.ics", data=jst_query, headers=bob_hdrs
        )
        assert denied.status == 403
        assert (
            ET.fromstring(await denied.read()).find(qname(DAV, "need-privileges"))
            is not None
        )

        # sync-collection returns 405 and principal-property-search returns 403 supported-report on leaf resources.
        assert (
            await client.request(
                "REPORT", "/tz/fl.ics", data=sync_body, headers=alice_hdrs
            )
        ).status == 405
        pps_leaf = await client.request(
            "REPORT",
            "/tz/fl.ics",
            data=(
                b'<D:principal-property-search xmlns:D="DAV:">'
                b"<D:property-search><D:prop><D:displayname/></D:prop><D:match>alice</D:match></D:property-search>"
                b"</D:principal-property-search>"
            ),
            headers=alice_hdrs,
        )
        assert pps_leaf.status == 403
        assert (
            ET.fromstring(await pps_leaf.read()).find(qname(DAV, "supported-report"))
            is not None
        )

        alice_acl_q = await client.request(
            "REPORT", "/tz/fl.ics", data=acl_prop_query, headers=alice_hdrs
        )
        assert alice_acl_q.status == 207
        propstats = ET.fromstring(await alice_acl_q.read()).findall(
            f".//{qname(DAV, 'propstat')}"
        )
        by_status = {ps.findtext(qname(DAV, "status")): ps for ps in propstats}
        assert set(by_status) == {"HTTP/1.1 200 OK", "HTTP/1.1 404 Not Found"}
        assert by_status["HTTP/1.1 200 OK"].find(f".//{qname(DAV, 'acl')}") is not None
        assert (
            by_status["HTTP/1.1 404 Not Found"].find(
                f".//{qname('urn:example', 'missing')}"
            )
            is not None
        )

        assert (
            await client.request(
                "ACL", "/tz/fl.ics", data=grant_bob_read, headers=alice_hdrs
            )
        ).status == 200
        bob_acl_denied = await client.request(
            "REPORT", "/tz/fl.ics", data=acl_prop_query, headers=bob_hdrs
        )
        assert bob_acl_denied.status == 403
        assert (
            ET.fromstring(await bob_acl_denied.read()).find(
                qname(DAV, "need-privileges")
            )
            is not None
        )


async def test_report_root_and_principals_reject_calendar_reports() -> None:
    """Root `/`, `/principals/`, and mapped principals reject calendar REPORTs with 403 supported-report."""
    app = _create_alice_bob_app()
    alice_hdrs = {"Authorization": "Bearer tok-alice"}
    cq_body = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        b"</C:calendar-query>"
    )
    mg_body = build_calendar_multiget_xml(hrefs=["/tz/fl.ics"])
    sync_body = (
        b'<D:sync-collection xmlns:D="DAV:">'
        b"<D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop>"
        b"</D:sync-collection>"
    )
    async with TestClient(TestServer(app)) as client:
        for target in ("/", "/principals/", "/principals/alice/"):
            for body in (cq_body, mg_body, sync_body):
                resp = await client.request(
                    "REPORT", target, data=body, headers=alice_hdrs
                )
                assert resp.status == 403
                root = ET.fromstring(await resp.read())
                assert root.tag == qname(DAV, "error")
                assert root.find(qname(DAV, "supported-report")) is not None

        assert (
            await client.request(
                "REPORT", "/principals/missing/", data=cq_body, headers=alice_hdrs
            )
        ).status == 404


async def test_report_partial_calendar_data_validation_and_depth_zero() -> None:
    """Validate <C:calendar-data> bounds (400 vs 507) after ACL checks and before Depth: 0."""
    app = _create_alice_bob_app()
    alice_hdrs = {"Authorization": "Bearer tok-alice"}
    bob_hdrs = {"Authorization": "Bearer tok-bob"}
    bad_range = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<D:prop><C:calendar-data><C:expand start="20260102T000000Z" end="20260101T000000Z"/>'
        b"</C:calendar-data></D:prop>"
        b'<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        b"</C:calendar-query>"
    )
    huge_span = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<D:prop><C:calendar-data><C:expand start="20200101T000000Z" end="20300101T000000Z"/>'
        b"</C:calendar-data></D:prop>"
        b'<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        b"</C:calendar-query>"
    )
    huge_mg = (
        b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<D:prop><C:calendar-data><C:expand start="20200101T000000Z" end="20300101T000000Z"/>'
        b"</C:calendar-data></D:prop>"
        b"<D:href>/tz/fl.ics</D:href>"
        b"</C:calendar-multiget>"
    )
    async with TestClient(TestServer(app)) as client:
        assert (
            await client.request("MKCALENDAR", "/tz/", headers=alice_hdrs)
        ).status == 201
        # Unauthorized caller gets 403 rather than probing validation errors.
        assert (
            await client.request(
                "REPORT", "/tz/", data=bad_range, headers={"Depth": "0", **bob_hdrs}
            )
        ).status == 403
        # Depth: 0 still validates invalid expand bounds (400) and excessive span (507).
        assert (
            await client.request(
                "REPORT", "/tz/", data=bad_range, headers={"Depth": "0", **alice_hdrs}
            )
        ).status == 400
        too_big = await client.request(
            "REPORT", "/tz/", data=huge_span, headers={"Depth": "0", **alice_hdrs}
        )
        assert too_big.status == 507
        assert (
            ET.fromstring(await too_big.read()).find(
                qname(DAV, "number-of-matches-within-limits")
            )
            is not None
        )
        mg_big = await client.request(
            "REPORT", "/tz/", data=huge_mg, headers=alice_hdrs
        )
        assert mg_big.status == 507
        assert (
            ET.fromstring(await mg_big.read()).find(
                qname(DAV, "number-of-matches-within-limits")
            )
            is not None
        )


async def test_report_acl_principal_prop_set_limit_returns_507() -> None:
    """RFC 3744 §9.2: exceeding match limit returns 507 <D:number-of-matches-within-limits/>."""
    app = _create_alice_bob_app()
    alice_hdrs = {"Authorization": "Bearer tok-alice"}
    acl_xml = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    rep_xml = (
        b'<D:acl-principal-prop-set xmlns:D="DAV:">'
        b"<D:prop><D:displayname/></D:prop>"
        b"</D:acl-principal-prop-set>"
    )
    with patch("icaldav.webdav.engine.expand.MAX_EXPAND_PROPERTY_EXPANSIONS", 1):
        async with TestClient(TestServer(app)) as client:
            assert (
                await client.request("MKCALENDAR", "/tz/", headers=alice_hdrs)
            ).status == 201
            assert (
                await client.request("ACL", "/tz/", data=acl_xml, headers=alice_hdrs)
            ).status == 200
            resp = await client.request(
                "REPORT", "/tz/", data=rep_xml, headers=alice_hdrs
            )
            assert resp.status == 507
            root = ET.fromstring(await resp.read())
            assert root.find(qname(DAV, "number-of-matches-within-limits")) is not None


async def test_nested_home_free_busy_rollup_and_expand_property_depth1() -> None:
    """free-busy-query Depth:infinity rolls up nested calendars; expand-property lists child collections."""
    store = MemoryStore()
    p_alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/calendars/alice/",
        email="mailto:alice@example.com",
        display_name="Alice",
    )
    app = create_app(
        store,
        principal_store=InMemoryPrincipalStore([p_alice]),
        default_user="alice",
        owner_href="/principals/alice/",
    )
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:fb-nested\r\nDTSTAMP:20260715T090000Z\r\n"
        b"DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCOL", "/calendars/")).status == 201
        assert (await client.request("MKCOL", "/calendars/alice/")).status == 201
        assert (
            await client.request("MKCALENDAR", "/calendars/alice/work/")
        ).status == 201
        assert (await client.request("MKCOL", "/calendars/bob/")).status == 201
        assert (
            await client.request("MKCALENDAR", "/calendars/bob/personal/")
        ).status == 201
        assert (
            await client.put(
                "/calendars/alice/work/ev.ics",
                data=ics,
                headers={"Content-Type": "text/calendar"},
            )
        ).status == 201
        assert (
            await client.put(
                "/calendars/bob/personal/other.ics",
                data=ics.replace(b"fb-nested", b"fb-bob")
                .replace(b"100000Z", b"140000Z")
                .replace(b"110000Z", b"150000Z"),
                headers={"Content-Type": "text/calendar"},
            )
        ).status == 201

        fb_resp = await client.request(
            "REPORT",
            "/calendars/alice/",
            headers={"Depth": "infinity", "Content-Type": "application/xml"},
            data=(
                b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b'<C:time-range start="20260715T000000Z" end="20260716T000000Z"/>'
                b"</C:free-busy-query>"
            ),
        )
        assert fb_resp.status == 200
        fb_text = await fb_resp.text()
        assert "20260715T100000Z/20260715T110000Z" in fb_text
        assert "20260715T140000Z" not in fb_text

        exp_resp = await client.request(
            "REPORT",
            "/calendars/alice/",
            headers={"Depth": "1", "Content-Type": "application/xml"},
            data=b'<D:expand-property xmlns:D="DAV:"><D:property name="displayname"/></D:expand-property>',
        )
        assert exp_resp.status == 207
        hrefs = [
            r.findtext(qname(DAV, "href"))
            for r in ET.fromstring(await exp_resp.read()).findall(
                qname(DAV, "response")
            )
        ]
        assert hrefs == ["/calendars/alice/", "/calendars/alice/work/"]


async def test_report_calendar_multiget_deduplicates_collection_hrefs() -> None:
    """RFC 4918 §14.24: collection calendar-multiget emits one response per canonical href."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    await store.create_collection("/personal", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    ics_a = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n"
        "UID:dedup-a\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    ics_b = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n"
        "UID:dedup-b\r\nDTSTART:20260716T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    ics_secret = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n"
        "UID:secret-dup\r\nDTSTART:20260717T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )

    async with TestClient(TestServer(app)) as client:
        for path, body in (
            ("/work/a.ics", ics_a),
            ("/work/b.ics", ics_b),
            ("/personal/secret.ics", ics_secret),
        ):
            assert (
                await client.put(
                    path, data=body, headers={"Content-Type": "text/calendar"}
                )
            ).status == 201

        abs_a = str(client.make_url("/work/a.ics"))
        multiget_xml = build_calendar_multiget_xml(
            hrefs=[
                "/work/a.ics",
                "/work/b.ics",
                "/work/a.ics",
                abs_a,
                "/work/%61.ics",
                "/work/missing.ics",
                "/work/missing.ics",
                "/personal/secret.ics",
                "/personal/secret.ics",
            ]
        )
        resp = await client.request("REPORT", "/work/", data=multiget_xml)
        assert resp.status == 207
        raw_body = await resp.read()
        assert b"secret-dup" not in raw_body
        responses = ET.fromstring(raw_body).findall(qname(DAV, "response"))
        hrefs = [r.findtext(qname(DAV, "href")) for r in responses]
        assert hrefs == [
            "/work/a.ics",
            "/work/b.ics",
            "/work/missing.ics",
            "/personal/secret.ics",
        ]
        assert responses[2].findtext(qname(DAV, "status")) == "HTTP/1.1 404 Not Found"
        assert responses[3].findtext(qname(DAV, "status")) == "HTTP/1.1 404 Not Found"


@pytest.mark.parametrize(
    "depth_headers",
    [
        [("Depth", "0"), ("Content-Type", "application/xml")],
        [("Depth", "1"), ("Content-Type", "application/xml")],
        [("Depth", "infinity"), ("Content-Type", "application/xml")],
        [("Depth", "bogus"), ("Content-Type", "application/xml")],
        [("Depth", "0"), ("Depth", "1"), ("Content-Type", "application/xml")],
    ],
    ids=["0", "1", "infinity", "bogus", "duplicate"],
)
async def test_report_leaf_query_and_expand_property_ignore_depth_header(
    depth_headers: list[tuple[str, str]],
) -> None:
    """RFC 4918 §10.2: leaf calendar-query and expand-property ignore Depth headers."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n"
        "UID:leaf-rep\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    query_body = (
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b'<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        b"</C:calendar-query>"
    )
    expand_body = b'<D:expand-property xmlns:D="DAV:"><D:property name="displayname"/></D:expand-property>'

    async with TestClient(TestServer(app)) as client:
        assert (
            await client.put(
                "/work/ev.ics", data=ics, headers={"Content-Type": "text/calendar"}
            )
        ).status == 201

        for body in (query_body, expand_body):
            resp = await client.request(
                "REPORT", "/work/ev.ics", data=body, headers=depth_headers
            )
            assert resp.status == 207
            hrefs = [
                r.findtext(qname(DAV, "href"))
                for r in ET.fromstring(await resp.read()).findall(
                    qname(DAV, "response")
                )
            ]
            assert hrefs == ["/work/ev.ics"]

        coll_expand_bad = await client.request(
            "REPORT",
            "/work/",
            data=expand_body,
            headers={"Depth": "2", "Content-Type": "application/xml"},
        )
        assert coll_expand_bad.status == 400
