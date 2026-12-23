"""Unit tests for server REPORT handlers."""

import xml.etree.ElementTree as ET

import pytest
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request

from icaldav.client.client import CalDavClient
from icaldav.server.access import USER_REQUEST_KEY
from icaldav.server.router import CalDavRouter, create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalInfo
from icaldav.xml.namespaces import CALDAV, DAV, qname
from icaldav.xml.report import build_calendar_multiget_xml


@pytest.mark.asyncio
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

        # Unsupported REPORT type tag returns 400
        resp = await client.request(
            "REPORT", "/work", data="<unsupported-report xmlns='DAV:'/>"
        )
        assert resp.status == 400


@pytest.mark.asyncio
async def test_report_calendar_multiget_collection_scoping() -> None:
    """Test calendar-multiget scopes hrefs to the target collection."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    ics_work = (
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:work-1\r\nEND:VEVENT\r\nEND:VCALENDAR"
    )
    ics_personal = (
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:secret-1\r\nEND:VEVENT\r\nEND:VCALENDAR"
    )

    async with TestClient(TestServer(app)) as client:
        assert (await client.put("/work/ev1.ics", data=ics_work)).status == 201
        assert (
            await client.put("/personal/secret.ics", data=ics_personal)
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


@pytest.mark.asyncio
async def test_report_principal_property_search() -> None:
    """Test principal-property-search REPORT filtering using CalDavClient."""
    p_alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/calendars/alice/",
        email="mailto:alice@example.com",
    )
    p_bob = PrincipalInfo(
        user_id="bob",
        principal_path="/principals/bob/",
        calendar_home_path="/calendars/bob/",
        email="mailto:bob@example.com",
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


@pytest.mark.asyncio
async def test_report_sync_collection() -> None:
    """Test sync-collection REPORT dispatching using CalDavClient."""
    store = MemoryStore()
    await store.create_collection("/work")
    app = create_app(store, default_user="user")
    async with (
        TestClient(TestServer(app)) as test_client,
        CalDavClient(session=test_client.session) as caldav_client,
    ):
        url = str(test_client.make_url("/work/"))
        resources, token = await caldav_client.sync_collection(url=url, sync_token="")
        assert isinstance(resources, list)
        assert token is not None

        delta, _ = await caldav_client.sync_collection(url=url, sync_token=token)
        assert delta == []


@pytest.mark.asyncio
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
    await store.create_collection("/work")
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as test_client:
        resp = await test_client.request(
            "REPORT",
            "/work/",
            data=body.encode("utf-8"),
            headers={"Depth": depth, "Content-Type": "application/xml"},
        )
        assert resp.status == 400


@pytest.mark.asyncio
async def test_report_sync_collection_duplicate_depth_header_returns_400() -> None:
    """RFC 6578 §3.2: duplicate Depth headers (e.g. Depth: 0 and Depth: 1) return 400."""
    store = MemoryStore()
    await store.create_collection("/work")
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


@pytest.mark.asyncio
async def test_report_calendar_query_invalid_depth_returns_400() -> None:
    """RFC 4791 §7.8: invalid or duplicate Depth headers on calendar-query return 400."""
    store = MemoryStore()
    await store.create_collection("/work")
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


@pytest.mark.asyncio
async def test_report_calendar_query_unsupported_collation_returns_403() -> None:
    """RFC 4791 §7.5: unsupported text-match collation returns 403 <C:supported-collation/>."""
    store = MemoryStore()
    await store.create_collection("/work")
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


@pytest.mark.asyncio
async def test_report_malformed_principal_search_and_multiget_return_400() -> None:
    """Malformed XML in principal-property-search and calendar-multiget returns 400, not 500."""
    store = MemoryStore()
    await store.create_collection("/work")
    router = CalDavRouter(store)
    req = make_mocked_request("REPORT", "/work/")
    req[USER_REQUEST_KEY] = "user"

    resp_pps = await router.report_handler._handle_principal_property_search(
        req, b"<D:principal-property-search xmlns:D='DAV:'><broken"
    )
    assert resp_pps.status == 400

    resp_mg = await router.report_handler._handle_calendar_multiget(
        req,
        "work",
        b"<C:calendar-multiget xmlns:C='urn:ietf:params:xml:ns:caldav'><broken",
    )
    assert resp_mg.status == 400
