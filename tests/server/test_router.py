"""Unit tests for CalDavRouter application creation and top-level router dispatch."""

import xml.etree.ElementTree as ET
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.engine.freebusy import MAX_FREE_BUSY_INSTANCES
from icaldav.server.auth import HttpAuthConfig, dict_bearer_verifier
from icaldav.server.context import DEFAULT_MAX_RESOURCE_SIZE
from icaldav.server.router import CalDavRouter
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalInfo
from icaldav.xml.namespaces import (
    CALDAV,
    DAV,
    CalDavProp,
    qname,
)
from icaldav.xml.report import DEFAULT_MAX_MULTIGET_HREFS


async def test_router_create_app() -> None:
    """Test CalDavRouter instantiation and create_app factory."""
    store = MemoryStore()
    router = CalDavRouter(store, default_user="user")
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
        assert propfind_resp.status == 404

        report_resp = await client.request("REPORT", "/work/", data=b"invalid body")
        assert report_resp.status == 400


async def test_router_with_custom_principal_store() -> None:
    """Test CalDavRouter with custom PrincipalStore integration."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="custom",
                principal_path="/principals/custom/",
                calendar_home_path="/custom_home/",
                email="mailto:custom@example.com",
            )
        ]
    )
    router = CalDavRouter(store, principal_store=p_store, default_user="custom")
    app = router.create_app()

    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:current-user-principal/><C:calendar-home-set/></D:prop>"
        b"</D:propfind>"
    )
    async with TestClient(TestServer(app)) as client:
        resp = await client.request("PROPFIND", "/", data=body)
        assert resp.status == 207
        resp_body = await resp.text()
        assert "/principals/custom/" in resp_body
        assert "/custom_home/" in resp_body


@pytest.mark.parametrize("bad_owner", ["", "   ", "/"])
def test_router_rejects_empty_owner_href(bad_owner: str) -> None:
    """CalDavRouter rejects blank or root-only owner_href values."""
    with pytest.raises(ValueError, match="owner_href"):
        CalDavRouter(MemoryStore(), owner_href=bad_owner)


async def test_router_owner_href_normalization_and_fail_closed() -> None:
    """Authenticated callers fail closed without owner_href and succeed once owner_href matches."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/",
        email="mailto:alice@example.com",
    )
    auth = HttpAuthConfig(bearer_verifier=dict_bearer_verifier({"tok": "alice"}))
    hdrs = {"Authorization": "Bearer tok"}

    app_unowned = CalDavRouter(
        MemoryStore(), principal_store=InMemoryPrincipalStore([alice]), auth=auth
    ).create_app()
    async with TestClient(TestServer(app_unowned)) as client:
        assert (await client.request("PROPFIND", "/", headers=hdrs)).status == 403

    router_owned = CalDavRouter(
        MemoryStore(),
        principal_store=InMemoryPrincipalStore([alice]),
        auth=auth,
        owner_href="principals/alice",
    )
    assert router_owned.owner_href == "/principals/alice/"
    async with TestClient(TestServer(router_owned.create_app())) as client:
        assert (await client.request("PROPFIND", "/", headers=hdrs)).status == 207


async def test_router_unregistered_default_user_fails_closed() -> None:
    """An unregistered default_user returns 403 rather than crashing with KeyError."""
    app = CalDavRouter(
        MemoryStore(),
        principal_store=InMemoryPrincipalStore([]),
        default_user="ghost",
    ).create_app()
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("PROPFIND", "/")).status == 403


async def test_router_default_max_resource_size_alignment() -> None:
    """Router accepts payloads above the old 2 MiB cap up to DEFAULT_MAX_RESOURCE_SIZE."""
    store = MemoryStore()
    await store.create_collection("/work")
    app = CalDavRouter(store, default_user="user").create_app()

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

        put_resp = await client.put(
            "/work/large.ics",
            data=large_ics,
            headers={"Content-Type": "text/calendar"},
        )
        assert put_resp.status == 201


async def test_router_shares_single_principal_store_and_context() -> None:
    """All handlers share one ServerContext and PrincipalStore."""
    store = MemoryStore()
    router = CalDavRouter(
        store,
        max_resource_size=4096,
        max_multiget_hrefs=25,
        max_free_busy_instances=250,
    )

    handlers = (
        router.propfind_handler,
        router.report_handler,
        router.resource_handler,
        router.collection_handler,
        router.acl_handler,
        router.lock_handler,
    )
    for handler in handlers:
        assert handler.ctx is router.ctx
        assert handler.ctx.principal_store is router.principal_store

    assert router.ctx.max_resource_size == 4096
    assert router.max_multiget_hrefs == 25
    assert router.ctx.max_multiget_hrefs == 25
    assert router.max_free_busy_instances == 250
    assert router.ctx.max_free_busy_instances == 250
    default_router = CalDavRouter(store)
    assert default_router.ctx.max_multiget_hrefs == DEFAULT_MAX_MULTIGET_HREFS
    assert default_router.ctx.max_free_busy_instances == MAX_FREE_BUSY_INSTANCES


@pytest.mark.parametrize("bad_limit", [0, -1])
def test_router_rejects_invalid_max_free_busy_instances(bad_limit: int) -> None:
    """CalDavRouter rejects non-positive max_free_busy_instances values."""
    with pytest.raises(ValueError, match="positive integer"):
        CalDavRouter(MemoryStore(), max_free_busy_instances=bad_limit)


@pytest.mark.parametrize(
    "bad_limit", [0, -1, True, False, 1.5, float("nan"), float("inf")]
)
def test_router_rejects_invalid_max_multiget_hrefs(bad_limit: Any) -> None:
    """CalDavRouter rejects non-positive, boolean, and non-int max_multiget_hrefs values."""
    with pytest.raises(ValueError, match="positive integer"):
        CalDavRouter(MemoryStore(), max_multiget_hrefs=bad_limit)


async def test_router_head_on_resource_and_well_known() -> None:
    """HEAD returns 200 with ETag and empty body for resources, 404 when missing, 301 for .well-known."""
    store = MemoryStore()
    await store.create_collection("/work")
    app = CalDavRouter(store, default_user="user").create_app()
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:head-test@example.com\r\n"
        "DTSTART:20260715T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )

    async with TestClient(TestServer(app)) as client:
        missing_resp = await client.head("/work/missing.ics")
        assert missing_resp.status == 404
        assert await missing_resp.read() == b""

        put_resp = await client.put(
            "/work/head.ics",
            data=ics.encode("utf-8"),
            headers={"Content-Type": "text/calendar"},
        )
        assert put_resp.status == 201
        expected_etag = put_resp.headers["ETag"]

        head_resp = await client.head("/work/head.ics")
        assert head_resp.status == 200
        assert head_resp.headers["ETag"] == expected_etag
        assert "text/calendar" in head_resp.headers["Content-Type"]
        assert int(head_resp.headers["Content-Length"]) == len(ics.encode("utf-8"))
        assert await head_resp.read() == b""

        for wk_path in ("/.well-known/caldav", "/.well-known/caldav/"):
            wk_resp = await client.head(wk_path, allow_redirects=False)
            assert wk_resp.status == 301
            assert wk_resp.headers["Location"] == "/"
            assert await wk_resp.read() == b""


@pytest.mark.parametrize(
    "method",
    ["GET", "HEAD", "PUT", "DELETE", "PROPPATCH", "COPY", "MOVE"],
)
@pytest.mark.parametrize("path", ["/principals", "/principals/alice"])
async def test_router_blocks_principals_fallthrough_with_405(
    method: str, path: str
) -> None:
    """Principal paths reject resource/collection methods with 405 instead of falling through."""
    store = MemoryStore()
    app = CalDavRouter(store, default_user="user").create_app()
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            method, path, headers={"Destination": "/work/x.ics"}
        )
        assert resp.status == 405
        assert await store.collection_exists("/principals") is False
        assert await store.get_resource("/principals/alice") is None


async def test_router_mkcalendar_on_principals_returns_dav_errors() -> None:
    """MKCALENDAR returns 405 resource-must-be-null on mapped principals and 403 location-ok otherwise."""
    store = MemoryStore()
    app = CalDavRouter(store, default_user="user").create_app()
    async with TestClient(TestServer(app)) as client:
        for mapped in ("/principals", "/principals/user/"):
            resp = await client.request("MKCALENDAR", mapped)
            assert resp.status == 405
            assert resp.headers.get("Cache-Control") == "no-cache"
            assert resp.content_type == "application/xml"
            allow = {
                m.strip() for m in resp.headers.get("Allow", "").split(",") if m.strip()
            }
            assert allow and "MKCALENDAR" not in allow
            root = ET.fromstring(await resp.read())
            assert root.tag == qname(DAV, "error")
            assert root.find(qname(DAV, "resource-must-be-null")) is not None

        unmapped = await client.request("MKCALENDAR", "/principals/alice")
        assert unmapped.status == 403
        assert unmapped.headers.get("Cache-Control") == "no-cache"
        assert unmapped.content_type == "application/xml"
        unmapped_root = ET.fromstring(await unmapped.read())
        assert unmapped_root.tag == qname(DAV, "error")
        assert (
            unmapped_root.find(qname(CALDAV, "calendar-collection-location-ok"))
            is not None
        )
        assert await store.collection_exists("/principals") is False
        assert await store.get_resource("/principals/alice") is None


async def test_router_principals_allow_header_and_prefix_collection() -> None:
    """Unregistered methods on /principals/ emit clean Allow; /principals2/ still routes normally."""
    store = MemoryStore()
    app = CalDavRouter(store, default_user="user").create_app()
    async with TestClient(TestServer(app)) as client:
        pf = await client.request("PROPFIND", "/principals")
        assert pf.status == 207
        assert "/principals/" in await pf.text()

        post = await client.post("/principals/alice")
        assert post.status == 405
        allow = {
            m.strip() for m in post.headers.get("Allow", "").split(",") if m.strip()
        }
        # MKCOL and MKCALENDAR are routed on /{tail:.*} so they return WebDAV/CalDAV
        # precondition errors and Cache-Control headers on every path.
        for forbidden in (
            "GET",
            "HEAD",
            "PUT",
            "DELETE",
            "PROPPATCH",
            "COPY",
            "MOVE",
        ):
            assert forbidden not in allow

        assert (await client.request("MKCALENDAR", "/principals2/")).status == 201
        ics = (
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            b"BEGIN:VEVENT\r\nUID:p2\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
        assert (
            await client.put(
                "/principals2/ev.ics",
                data=ics,
                headers={"Content-Type": "text/calendar"},
            )
        ).status == 201
        assert (await client.get("/principals2/ev.ics")).status == 200
