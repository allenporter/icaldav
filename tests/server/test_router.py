"""Unit tests for CalDavRouter application creation and top-level router dispatch."""

import xml.etree.ElementTree as ET

import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.server.router import CalDavRouter
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.xml.namespaces import (
    CALDAV,
    DAV,
    DEFAULT_MAX_RESOURCE_SIZE,
    CalDavProp,
    qname,
)


@pytest.mark.asyncio
async def test_router_create_app() -> None:
    """Test CalDavRouter instantiation and create_app factory."""
    store = MemoryStore()
    router = CalDavRouter(store)
    app = router.create_app()
    assert app is not None

    async with TestClient(TestServer(app)) as client:
        resp = await client.options("/work")
        assert resp.status == 200
        assert "PROPFIND" in resp.headers["Allow"]
        assert "calendar-access" in resp.headers["DAV"]

        resp_slash = await client.options("/work/")
        assert resp_slash.status == 200

        propfind_resp = await client.request("PROPFIND", "/work/")
        assert propfind_resp.status == 207

        report_resp = await client.request("REPORT", "/work/", data=b"invalid body")
        assert report_resp.status == 400


@pytest.mark.asyncio
async def test_router_with_custom_principal_store() -> None:
    """Test CalDavRouter with custom PrincipalStore integration."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore.create_single_user(
        user_id="custom",
        principal_path="/principals/custom/",
        calendar_home_path="/custom_home/",
        email="mailto:custom@example.com",
    )
    router = CalDavRouter(store, principal_store=p_store)
    app = router.create_app()

    async with TestClient(TestServer(app)) as client:
        resp = await client.request("PROPFIND", "/")
        assert resp.status == 207
        body = await resp.text()
        assert "/principals/custom/" in body
        assert "/custom_home/" in body


@pytest.mark.asyncio
async def test_router_default_max_resource_size_alignment() -> None:
    """Router accepts payloads above the old 2 MiB cap up to DEFAULT_MAX_RESOURCE_SIZE."""
    store = MemoryStore()
    app = CalDavRouter(store).create_app()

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
    ).encode("utf-8")

    async with TestClient(TestServer(app)) as client:
        propfind_resp = await client.request(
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

        put_resp = await client.put("/work/large.ics", data=large_ics)
        assert put_resp.status == 201
