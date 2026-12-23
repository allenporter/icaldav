"""Unit tests for CalDavRouter application creation and top-level router dispatch."""

import xml.etree.ElementTree as ET

from icaldav.server.router import CalDavRouter
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import PrincipalInfo
from icaldav.xml.namespaces import (
    CALDAV,
    DAV,
    DEFAULT_MAX_RESOURCE_SIZE,
    CalDavProp,
    qname,
)
from tests.conftest import ServerClientFactory, TestHttpClient


async def test_router_create_app(server_client: TestHttpClient) -> None:
    """Test CalDavRouter instantiation and create_app factory."""
    resp = await server_client.options("/work")
    assert resp.status == 200
    assert "PROPFIND" in resp.headers["Allow"]
    assert "calendar-access" in resp.headers["DAV"]

    resp_slash = await server_client.options("/work/")
    assert resp_slash.status == 200

    propfind_resp = await server_client.request("PROPFIND", "/work/")
    assert propfind_resp.status == 207

    report_resp = await server_client.request("REPORT", "/work/", data=b"invalid body")
    assert report_resp.status == 400


async def test_router_with_custom_principal_store(
    make_server_client: ServerClientFactory,
) -> None:
    """Test CalDavRouter with custom PrincipalStore integration."""
    custom = PrincipalInfo(
        user_id="custom",
        principal_path="/principals/custom/",
        calendar_home_path="/custom_home/",
        email="mailto:custom@example.com",
    )
    client = await make_server_client(principals=[custom], default_user="custom")
    resp = await client.request("PROPFIND", "/")
    assert resp.status == 207
    body = await resp.text()
    assert "/principals/custom/" in body
    assert "/custom_home/" in body


async def test_router_default_max_resource_size_alignment(
    server_client: TestHttpClient,
) -> None:
    """Router accepts payloads above the old 2 MiB cap up to DEFAULT_MAX_RESOURCE_SIZE."""
    explicit_propfind = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><C:max-resource-size/></D:prop>"
        b"</D:propfind>"
    )
    large_description = "A" * (2 * 1024 * 1024 + 1024)
    large_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:large-event@example.com\r\n"
        "DTSTART:20260715T100000Z\r\n"
        f"DESCRIPTION:{large_description}\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    ).encode()

    propfind_resp = await server_client.request(
        "PROPFIND", "/work/", data=explicit_propfind
    )
    assert propfind_resp.status == 207
    root = ET.fromstring(await propfind_resp.text())
    propstat = root.find(f".//{qname(DAV, 'propstat')}")
    assert propstat is not None
    status_elem = propstat.find(qname(DAV, "status"))
    assert status_elem is not None and "200 OK" in (status_elem.text or "")
    mrs_elem = propstat.find(f".//{qname(CALDAV, CalDavProp.MAX_RESOURCE_SIZE)}")
    assert mrs_elem is not None
    assert mrs_elem.text == str(DEFAULT_MAX_RESOURCE_SIZE)

    put_resp = await server_client.put("/work/large.ics", data=large_ics)
    assert put_resp.status == 201


async def test_router_shares_single_principal_store_and_context(
    memory_store: MemoryStore,
) -> None:
    """All handlers share one ServerContext and PrincipalStore."""
    router = CalDavRouter(memory_store, max_resource_size=4096)

    handlers = (
        router.propfind_handler,
        router.report_handler,
        router.resource_handler,
        router.collection_handler,
        router.acl_handler,
    )
    for handler in handlers:
        assert handler.ctx is router.ctx
        assert handler.ctx.principal_store is router.principal_store

    assert router.ctx.max_resource_size == 4096


async def test_router_head_on_resource_and_well_known(
    server_client: TestHttpClient,
) -> None:
    """HEAD returns 200 with ETag and empty body for resources, 404 when missing, 301 for .well-known."""
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:head-test@example.com\r\n"
        "DTSTART:20260715T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )

    missing_resp = await server_client.head("/work/missing.ics")
    assert missing_resp.status == 404
    assert await missing_resp.read() == b""

    put_resp = await server_client.put("/work/head.ics", data=ics.encode("utf-8"))
    assert put_resp.status == 201
    expected_etag = put_resp.headers["ETag"]

    head_resp = await server_client.head("/work/head.ics")
    assert head_resp.status == 200
    assert head_resp.headers["ETag"] == expected_etag
    assert "text/calendar" in head_resp.headers["Content-Type"]
    assert int(head_resp.headers["Content-Length"]) == len(ics.encode("utf-8"))
    assert await head_resp.read() == b""

    wk_resp = await server_client.head("/.well-known/caldav", allow_redirects=False)
    assert wk_resp.status == 301
    assert wk_resp.headers["Location"] == "/"
    assert await wk_resp.read() == b""
