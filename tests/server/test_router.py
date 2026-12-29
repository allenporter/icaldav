"""Unit tests for CalDavRouter application creation and top-level router dispatch."""

import asyncio
import gzip
import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any
from unittest.mock import patch

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from icaldav.client import CalDavClient
from icaldav.engine.freebusy import MAX_FREE_BUSY_INSTANCES
from icaldav.protocol import CALDAV, CalDavProp
from icaldav.server import (
    CalendarLimits,
    MutationObserver,
    register_well_known_redirect,
)
from icaldav.server.auth import HttpAuthConfig
from icaldav.server.context import DEFAULT_MAX_RESOURCE_SIZE
from icaldav.server.handlers.collection import ALLOW_WELL_KNOWN
from icaldav.server.router import CalDavRouter, create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import MemoryPrincipalStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalDavCollectionMeta, CollectionKind, PrincipalInfo
from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
    serialize_acl,
)
from icaldav.webdav.protocol import DAV, DavPrivilege, qname
from icaldav.webdav.server.auth import dict_basic_verifier, dict_bearer_verifier
from icaldav.webdav.server.policy import WebDavPolicy
from icaldav.webdav.server.router import WebDavRouter
from icaldav.webdav.store.memory import MemoryWebDavStore
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
)
from icaldav.xml.report import DEFAULT_MAX_MULTIGET_HREFS

from .conftest import ANON_AUTH, ClientFactory, ServerTestClient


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


async def test_router_with_custom_principal_store(make_client: ClientFactory) -> None:
    """Test CalDavRouter with custom PrincipalStore integration."""
    p_store = MemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="custom",
                principal_path="/principals/custom/",
                calendar_home_path="/custom_home/",
                email="mailto:custom@example.com",
            )
        ]
    )
    client = await make_client(principal_store=p_store, default_user="custom")

    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:current-user-principal/><C:calendar-home-set/></D:prop>"
        b"</D:propfind>"
    )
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
        MemoryStore(), principal_store=MemoryPrincipalStore([alice]), auth=auth
    ).create_app()
    async with TestClient(TestServer(app_unowned)) as client:
        assert (await client.request("PROPFIND", "/", headers=hdrs)).status == 403

    router_owned = CalDavRouter(
        MemoryStore(),
        principal_store=MemoryPrincipalStore([alice]),
        auth=auth,
        owner_href="principals/alice",
    )
    assert router_owned.owner_href == "/principals/alice/"
    async with TestClient(TestServer(router_owned.create_app())) as client:
        assert (await client.request("PROPFIND", "/", headers=hdrs)).status == 207


async def test_router_unregistered_default_user_fails_closed(
    make_client: ClientFactory,
) -> None:
    """An unregistered default_user returns 403 rather than crashing with KeyError."""
    client = await make_client(
        principal_store=MemoryPrincipalStore([]),
        default_user="ghost",
    )
    assert (await client.request("PROPFIND", "/")).status == 403


async def test_router_default_user_seeds_default_principal_store(
    make_client: ClientFactory,
) -> None:
    """Omitting principal_store seeds default_user so custom single-user dev mode works."""
    client = await make_client(principal_store=None, default_user="alice")
    assert (await client.request("PROPFIND", "/")).status == 207


async def test_router_default_max_resource_size_alignment(
    store: MemoryStore, client: ServerTestClient
) -> None:
    """Router accepts payloads above the old 2 MiB cap up to DEFAULT_MAX_RESOURCE_SIZE."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)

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

    propfind_resp = await client.request("PROPFIND", "/work/", data=explicit_propfind)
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
    """All handlers share one ServerContext, WebDavContext, and PrincipalStore."""
    store = MemoryStore()
    router = CalDavRouter(
        store,
        default_user="user",
        max_resource_size=4096,
        max_multiget_hrefs=25,
        max_free_busy_instances=250,
    )

    wd_router = router.webdav_router
    for handler in (
        wd_router.propfind_handler,
        wd_router.report_handler,
        wd_router.resource_handler,
        wd_router.collection_handler,
        wd_router.acl_handler,
        wd_router.lock_handler,
    ):
        assert handler.ctx is wd_router.ctx
        assert handler.ctx.principal_store is router.principal_store

    assert router.report_handler.ctx is router.ctx
    assert router.collection_handler.ctx is router.ctx
    assert router.collection_handler.webdav_ctx is wd_router.ctx
    assert router.ctx.principal_store is router.principal_store
    assert router.ctx.max_resource_size == 4096
    assert wd_router.ctx.max_resource_size == 4096
    assert router.max_multiget_hrefs == 25
    assert router.ctx.max_multiget_hrefs == 25
    assert router.max_free_busy_instances == 250
    assert router.ctx.max_free_busy_instances == 250
    default_router = CalDavRouter(store, default_user="user")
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


def test_router_accepts_calendar_limits() -> None:
    """CalDavRouter stores and forwards an explicit CalendarLimits instance."""
    limits = CalendarLimits(
        min_date_time=datetime(2026, 1, 1, tzinfo=UTC),
        max_date_time=datetime(2027, 1, 1, tzinfo=UTC),
        max_instances=10,
        max_attendees_per_instance=5,
    )
    router = CalDavRouter(MemoryStore(), default_user="user", limits=limits)
    assert router.limits == limits
    assert router.ctx.calendar_limits == limits


async def test_router_head_on_resource_and_well_known(
    store: MemoryStore, client: ServerTestClient
) -> None:
    """HEAD returns 200 with ETag and empty body for resources, 404 when missing, 301 for .well-known."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:head-test@example.com\r\n"
        "DTSTART:20260715T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )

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
    ["GET", "HEAD", "PUT", "DELETE", "PROPPATCH"],
)
@pytest.mark.parametrize("path", ["/principals", "/principals/alice"])
async def test_router_blocks_principals_fallthrough_with_405(
    store: MemoryStore, client: ServerTestClient, method: str, path: str
) -> None:
    """Principal paths reject resource/collection methods with 405 instead of falling through."""
    resp = await client.request(method, path, headers={"Destination": "/work/x.ics"})
    assert resp.status == 405
    assert await store.collection_exists("/principals") is False
    assert await store.get_resource("/principals/alice") is None


async def test_router_mkcalendar_on_principals_returns_dav_errors(
    store: MemoryStore, client: ServerTestClient
) -> None:
    """MKCALENDAR returns 403 resource-must-be-null on mapped principals and 403 location-ok otherwise."""
    for mapped in ("/principals", "/principals/user/"):
        resp = await client.request("MKCALENDAR", mapped)
        assert resp.status == 403
        assert resp.headers.get("Cache-Control") == "no-cache"
        assert resp.content_type == "application/xml"
        assert "Allow" not in resp.headers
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
        unmapped_root.find(qname(CALDAV, "calendar-collection-location-ok")) is not None
    )
    assert await store.collection_exists("/principals") is False
    assert await store.get_resource("/principals/alice") is None


async def test_router_principals_allow_header_and_prefix_collection(
    client: ServerTestClient,
) -> None:
    """Unregistered methods on /principals/ emit clean Allow; /principals2/ still routes normally."""
    pf = await client.request("PROPFIND", "/principals")
    assert pf.status == 207
    assert "/principals/" in await pf.text()

    post = await client.post("/principals/alice")
    assert post.status == 405
    allow = {m.strip() for m in post.headers.get("Allow", "").split(",") if m.strip()}
    # MKCOL and MKCALENDAR are routed on /{tail:.*} so they return WebDAV/CalDAV
    # precondition errors and Cache-Control headers on every path.
    for forbidden in (
        "GET",
        "HEAD",
        "PUT",
        "DELETE",
        "PROPPATCH",
    ):
        assert forbidden not in allow
    assert {"COPY", "MOVE"} <= allow

    for method in ("COPY", "MOVE"):
        for target in ("/", "/principals/", "/principals/user/"):
            resp = await client.request(
                method, target, headers={"Destination": "/other/"}
            )
            assert resp.status == 403
            assert resp.headers.get("Cache-Control") == "no-store"
            body_resp = await client.request(
                method,
                target,
                headers={"Destination": "/other/"},
                data=b"unexpected",
            )
            assert body_resp.status == 415
            assert body_resp.headers.get("Cache-Control") == "no-store"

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


async def test_router_nested_calendar_home_full_lifecycle(
    make_client: ClientFactory,
) -> None:
    """Multi-segment calendar homes support discovery, CRUD, REPORT, ACL, LOCK, and cross-depth COPY/MOVE."""
    p_store = MemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/calendars/alice/",
                email="mailto:alice@example.com",
            )
        ]
    )
    client = await make_client(principal_store=p_store, default_user="alice")
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:nested-ev@example.com\r\n"
        b"DTSTAMP:20260715T090000Z\r\nDTSTART:20260715T100000Z\r\n"
        b"DTEND:20260715T110000Z\r\nSUMMARY:Nested\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    xml_hdr = {"Content-Type": "application/xml"}
    assert (await client.request("MKCOL", "/calendars/")).status == 201
    assert (await client.request("MKCOL", "/calendars/alice/")).status == 201
    assert (await client.request("MKCALENDAR", "/calendars/alice/work/")).status == 201
    assert (await client.request("MKCALENDAR", "/flat/")).status == 201

    put_resp = await client.put(
        "/calendars/alice/work/ev.ics",
        data=ics,
        headers={"Content-Type": "text/calendar"},
    )
    assert put_resp.status == 201
    etag = put_resp.headers["ETag"]

    get_resp = await client.get("/calendars/alice/work/ev.ics")
    assert get_resp.status == 200
    assert get_resp.headers["ETag"] == etag
    head_resp = await client.head("/calendars/alice/work/ev.ics")
    assert head_resp.status == 200
    assert head_resp.headers["ETag"] == etag
    assert await head_resp.read() == b""

    assert (
        await client.request(
            "PROPPATCH",
            "/calendars/alice/work/",
            headers=xml_hdr,
            data=(
                b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>'
                b"<D:displayname>Work</D:displayname></D:prop></D:set></D:propertyupdate>"
            ),
        )
    ).status == 207
    assert (
        await client.request(
            "PROPFIND",
            "/calendars/alice/work/ev.ics",
            headers={"Depth": "0", **xml_hdr},
            data=b'<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>',
        )
    ).status == 207
    assert (
        await client.request(
            "PROPFIND",
            "/calendars/alice/work/ev.ics/",
            headers={"Depth": "0", **xml_hdr},
            data=b'<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>',
        )
    ).status == 404

    assert (
        await client.request(
            "REPORT",
            "/calendars/alice/work/",
            headers={"Depth": "1", **xml_hdr},
            data=(
                b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
                b'<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
                b"</C:calendar-query>"
            ),
        )
    ).status == 207
    assert (
        await client.request(
            "REPORT",
            "/calendars/alice/work/",
            headers=xml_hdr,
            data=(
                b'<C:calendar-multiget xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
                b"<D:prop><D:getetag/></D:prop>"
                b"<D:href>/calendars/alice/work/ev.ics</D:href></C:calendar-multiget>"
            ),
        )
    ).status == 207
    assert (
        await client.request(
            "REPORT",
            "/calendars/alice/work/",
            headers={"Depth": "0", **xml_hdr},
            data=(
                b'<D:sync-collection xmlns:D="DAV:"><D:sync-token/>'
                b"<D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop>"
                b"</D:sync-collection>"
            ),
        )
    ).status == 207
    assert (
        await client.request(
            "ACL",
            "/calendars/alice/work/",
            headers=xml_hdr,
            data=(
                b'<D:acl xmlns:D="DAV:"><D:ace><D:principal>'
                b"<D:href>/principals/alice/</D:href></D:principal>"
                b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace></D:acl>"
            ),
        )
    ).status == 200
    lock_resp = await client.request(
        "LOCK",
        "/calendars/alice/work/ev.ics",
        headers={"Depth": "0", **xml_hdr},
        data=(
            b'<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope>'
            b"<D:locktype><D:write/></D:locktype></D:lockinfo>"
        ),
    )
    assert lock_resp.status == 200
    assert (
        await client.request(
            "UNLOCK",
            "/calendars/alice/work/ev.ics",
            headers={"Lock-Token": lock_resp.headers["Lock-Token"]},
        )
    ).status == 204

    assert (
        await client.request(
            "COPY",
            "/calendars/alice/work/ev.ics",
            headers={"Destination": "/flat/ev.ics"},
        )
    ).status == 201
    assert (await client.get("/flat/ev.ics")).status == 200
    assert (await client.delete("/calendars/alice/work/ev.ics")).status == 204
    assert (await client.get("/calendars/alice/work/ev.ics")).status == 404


@pytest.mark.parametrize(
    ("method", "path", "expected_status"),
    [
        ("GET", "/calendars/alice/work", 405),
        ("HEAD", "/calendars/alice/work", 405),
        ("PUT", "/calendars/alice/work", 405),
        ("GET", "/calendars/alice/missing/", 404),
        ("HEAD", "/calendars/alice/missing/", 404),
        ("PUT", "/calendars/alice/missing/", 405),
    ],
)
async def test_router_collection_methods_and_missing_trailing_slash(
    store: MemoryStore,
    client: ServerTestClient,
    method: str,
    path: str,
    expected_status: int,
) -> None:
    """GET/HEAD/PUT return 405 on collections; GET/HEAD return 404 on unmapped trailing-slash URLs."""
    await store.create_collection("/calendars", kind=CollectionKind.COLLECTION)
    await store.create_collection("/calendars/alice", kind=CollectionKind.COLLECTION)
    await store.create_collection("/calendars/alice/work", kind=CollectionKind.CALENDAR)
    resp = await client.request(method, path)
    assert resp.status == expected_status


@pytest.mark.parametrize(
    ("method", "raw_path", "expected_status"),
    [
        ("GET", "/principals%2Falice", 400),
        ("DELETE", "/principals%2Falice", 400),
        ("PUT", "/principals%2Falice/ev.ics", 400),
        ("GET", "/.well-known%2Fcaldav", 400),
        ("GET", "/%70rincipals/alice", 405),
        ("DELETE", "/%70rincipals/alice", 405),
        ("DELETE", "/%2e%77ell-known/caldav", 405),
    ],
)
async def test_router_blocks_encoded_reserved_prefixes(
    store: MemoryStore,
    client: ServerTestClient,
    method: str,
    raw_path: str,
    expected_status: int,
) -> None:
    """Percent-encoded /principals and /.well-known prefixes reject encoded slashes (400) and unsupported methods (405)."""
    reader, writer = await asyncio.open_connection(client.host, client.port)
    try:
        req = (
            f"{method} {raw_path} HTTP/1.1\r\n"
            "Host: localhost\r\nConnection: close\r\n\r\n"
        )
        writer.write(req.encode("ascii"))
        await writer.drain()
        raw_resp = await reader.read()
    finally:
        writer.close()
        await writer.wait_closed()
    status_line = raw_resp.split(b"\r\n", 1)[0].decode("ascii")
    assert (
        f" {expected_status} " in status_line
    ), f"{method} {raw_path!r} got {status_line!r}"
    assert await store.collection_exists("/principals") is False
    assert await store.collection_exists("/.well-known") is False


@pytest.mark.parametrize(
    "method", ["GET", "HEAD", "PROPFIND", "OPTIONS", "PUT", "DELETE", "POST"]
)
@pytest.mark.parametrize(
    "path",
    [
        "/.well-known",
        "/.well-known/",
        "/.well-known/other",
        "/.well-known/caldav/extra",
    ],
)
async def test_router_unmapped_well_known_returns_404(
    client: ServerTestClient, method: str, path: str
) -> None:
    """Unmapped /.well-known paths return 404 without a contradicting Allow header."""
    resp = await client.request(method, path, allow_redirects=False)
    assert resp.status == 404
    assert "Allow" not in resp.headers


@pytest.mark.parametrize("method", ["GET", "HEAD", "PROPFIND", "OPTIONS"])
@pytest.mark.parametrize(
    "path",
    [
        "/.well-known",
        "/.well-known/",
        "/.well-known/other",
        "/.well-known/caldav/extra",
    ],
)
async def test_router_unmapped_well_known_requires_auth(
    make_client: ClientFactory, method: str, path: str
) -> None:
    """Unmapped /.well-known paths still enforce authentication when allow_anonymous=False."""
    client = await make_client(
        auth=HttpAuthConfig(
            basic_verifier=dict_basic_verifier({"alice": "secret"}),
            allow_anonymous=False,
            require_tls_for_basic=False,
        ),
        default_user=None,
    )
    resp = await client.request(method, path, allow_redirects=False)
    assert resp.status == 401


@pytest.mark.parametrize(
    ("method", "expected_priv"),
    [("GET", "read"), ("PUT", "write-content")],
)
async def test_router_unauth_collection_get_put_do_not_leak_existence(
    store: MemoryStore,
    make_client: ClientFactory,
    method: str,
    expected_priv: str,
) -> None:
    """Unauthenticated GET/PUT return 403 <D:need-privileges> for both existing and missing collections."""
    await store.create_collection("/private", kind=CollectionKind.CALENDAR)
    client = await make_client(
        auth=ANON_AUTH, default_user=None, owner_href="/principals/alice/"
    )
    for path in ("/private", "/missing"):
        resp = await client.request(method, path)
        assert resp.status == 403
        root = ET.fromstring(await resp.read())
        assert root.find(f".//{qname(DAV, 'need-privileges')}") is not None
        assert root.find(f".//{qname(DAV, expected_priv)}") is not None
        assert root.findtext(f".//{qname(DAV, 'href')}") == f"{path}/"


async def test_router_unknown_method_does_not_leak_collection_existence(
    store: MemoryStore,
    make_client: ClientFactory,
) -> None:
    """Unknown HTTP methods return uniform 405 Allow headers for existing and missing nested collections."""
    await store.create_collection("/home", kind=CollectionKind.COLLECTION)
    await store.create_collection("/home/private", kind=CollectionKind.CALENDAR)
    client = await make_client(
        auth=ANON_AUTH, default_user=None, owner_href="/principals/alice/"
    )
    existing = await client.request("PATCH", "/home/private")
    missing = await client.request("PATCH", "/home/missing")
    assert existing.status == missing.status == 405
    assert existing.headers["Allow"] == missing.headers["Allow"]


async def test_router_unauth_collection_head_does_not_leak_existence(
    store: MemoryStore,
    make_client: ClientFactory,
) -> None:
    """Unauthenticated HEAD returns 403 for both existing and missing collections."""
    await store.create_collection("/private", kind=CollectionKind.CALENDAR)
    client = await make_client(
        auth=ANON_AUTH, default_user=None, owner_href="/principals/alice/"
    )
    existing = await client.head("/private")
    missing = await client.head("/missing")
    assert existing.status == missing.status == 403
    assert await existing.read() == await missing.read() == b""


async def test_router_single_decode_preserves_special_chars_and_blocks_escape(
    store: MemoryStore,
    make_client: ClientFactory,
) -> None:
    """Nested resource %3F/%23 do not collide, %252F cannot escape collections, and bad collection paths return 400."""
    principals = [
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
    client = await make_client(
        principal_store=MemoryPrincipalStore(principals=principals),
        default_user="alice",
        owner_href="/principals/alice/",
    )
    ics_q = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:q-ev\r\nDTSTART:20260715T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    ics_h = ics_q.replace(b"q-ev", b"h-ev")
    xml_hdr = {"Content-Type": "application/xml"}
    ics_hdr = {"Content-Type": "text/calendar"}
    assert (await client.request("MKCOL", "/calendars/")).status == 201
    assert (await client.request("MKCOL", "/calendars/alice/")).status == 201
    assert (await client.request("MKCALENDAR", "/calendars/alice/work/")).status == 201
    assert (await client.request("MKCOL", "/calendars/alice/ord/")).status == 201
    assert (
        await client.request("MKCALENDAR", "/calendars/alice/ord/sub/")
    ).status == 201

    assert (
        await client.put("/calendars/alice/work/a%3Fb.ics", data=ics_q, headers=ics_hdr)
    ).status == 201
    assert (
        await client.put("/calendars/alice/work/a%23b.ics", data=ics_h, headers=ics_hdr)
    ).status == 201
    assert (await client.get("/calendars/alice/work/a%3Fb.ics")).status == 200
    assert (await client.get("/calendars/alice/work/a%23b.ics")).status == 200
    for path in (
        "/calendars/alice/work/a%3Fb.ics",
        "/calendars/alice/work/a%23b.ics",
    ):
        assert (
            await client.request(
                "PROPFIND",
                path,
                headers={"Depth": "0", **xml_hdr},
                data=b'<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>',
            )
        ).status == 207
        assert (
            await client.request(
                "REPORT",
                path,
                headers=xml_hdr,
                data=(
                    b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
                    b'<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
                    b"</C:calendar-query>"
                ),
            )
        ).status == 207
        assert (
            await client.request(
                "ACL",
                path,
                headers=xml_hdr,
                data=(
                    b'<D:acl xmlns:D="DAV:"><D:ace><D:principal>'
                    b"<D:href>/principals/alice/</D:href></D:principal>"
                    b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace></D:acl>"
                ),
            )
        ).status == 200

    # Malformed collection paths reject consistently with 400 across methods.
    assert (await client.get("/calendars/alice/work%3Ffoo/")).status == 400
    assert (await client.get("/%20cal/")).status == 400
    assert (
        await client.put(
            "/calendars/alice/work%3Ffoo/ev.ics", data=ics_q, headers=ics_hdr
        )
    ).status == 400
    assert (
        await client.put(
            "/calendars/alice/ord%252Fsub/ev2.ics", data=ics_q, headers=ics_hdr
        )
    ).status == 400
    assert (
        await client.request(
            "COPY",
            "/calendars/alice/work/a%3Fb.ics",
            headers={"Destination": "/calendars/alice/work%3Ffoo/c.ics"},
        )
    ).status == 400
    assert await store.get_resource("/calendars/alice/ord/sub/ev2.ics") is None
    assert len(await store.get_resources("/calendars/alice/work")) == 2

    # Double-encoded %252F must not escape /ord/ into nested calendar /ord/sub/.
    await store.set_acl(
        "/calendars/alice/ord/sub/",
        serialize_acl(
            [
                AccessControlEntry(
                    principal_href="/principals/bob/",
                    grant=(PropertyTag(DAV, DavPrivilege.BIND),),
                )
            ]
        ),
    )
    bob = await make_client(
        principal_store=MemoryPrincipalStore(principals=principals),
        default_user="bob",
        owner_href="/principals/alice/",
    )
    esc = await bob.put(
        "/calendars/alice/ord/sub%252Fbob.ics", data=ics_q, headers=ics_hdr
    )
    assert esc.status == 403
    assert await store.get_resource("/calendars/alice/ord/sub/bob.ics") is None


def test_create_app_rejects_acl_store_without_auth_or_default_user() -> None:
    """create_app rejects ACL-capable stores when neither auth nor default_user is given."""
    with pytest.raises(
        ValueError, match=r"auth=HttpAuthConfig\(\.\.\.\).*default_user="
    ):
        create_app(SQLiteStore(":memory:"))


def test_create_app_rejects_auth_without_principal_store() -> None:
    """create_app with auth fails fast when principal_store is omitted."""
    with pytest.raises(ValueError, match="principal_store"):
        create_app(
            MemoryStore(),
            auth=HttpAuthConfig(
                basic_verifier=dict_basic_verifier({"alice": "secret"}),
                require_tls_for_basic=False,
            ),
        )


@pytest.mark.parametrize(
    ("auth", "default_user", "headers"),
    [
        (None, "user", {}),
        (
            HttpAuthConfig(
                basic_verifier=dict_basic_verifier({"user": "secret"}),
                allow_anonymous=True,
                require_tls_for_basic=False,
            ),
            None,
            {"Authorization": "Basic dXNlcjpzZWNyZXQ="},
        ),
    ],
    ids=["default_user", "auth"],
)
async def test_create_app_closes_sqlite_and_principal_stores_on_cleanup(
    auth: HttpAuthConfig | None,
    default_user: str | None,
    headers: dict[str, str],
) -> None:
    """App shutdown closes both SQLiteStore and PrincipalStore, and manual close remains idempotent."""
    store = SQLiteStore(":memory:")
    principal_store = MemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="user",
                principal_path="/principals/user/",
                calendar_home_path="/",
                email="mailto:user@example.com",
            )
        ]
    )
    app = create_app(
        store,
        principal_store=principal_store,
        auth=auth,
        default_user=default_user,
        owner_href="/principals/user/",
    )
    async with TestClient(TestServer(app)) as client:
        assert (
            await client.request(
                "PROPFIND",
                "/",
                headers={"Depth": "0", **headers},
                data=b'<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/></D:prop></D:propfind>',
            )
        ).status == 207
        assert store.has_active_connection
        assert principal_store.has_active_connection

    assert not store.has_active_connection
    assert not principal_store.has_active_connection
    await store.close()
    await principal_store.close()


async def test_caldav_router_base_path_subapp_lifecycle() -> None:
    """CalDavRouter/create_app mounted under /dav handles discovery, CRUD, REPORTs, ACL, and errors."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/calendars/alice/",
        email="mailto:alice@example.com",
    )
    store = MemoryStore()
    p_store = MemoryPrincipalStore([alice])
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret"}),
        allow_anonymous=True,
        require_tls_for_basic=False,
    )
    dav_app = create_app(
        store,
        principal_store=p_store,
        auth=auth,
        owner_href="/principals/alice/",
        base_path="/dav/",
    )
    parent = web.Application()
    parent.add_subapp("/dav", dav_app)
    hdrs = {"Authorization": "Basic YWxpY2U6c2VjcmV0"}
    xml_hdr = {**hdrs, "Content-Type": "application/xml"}
    ics_hdr = {**hdrs, "Content-Type": "text/calendar"}
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:bp-ev@example.com\r\n"
        b"DTSTAMP:20260715T090000Z\r\nDTSTART:20260715T100000Z\r\n"
        b"DTEND:20260715T110000Z\r\nSUMMARY:Mounted\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )

    async with TestClient(TestServer(parent)) as client:
        # Unauthenticated /.well-known/caldav exemption works under /dav and redirects to /dav/.
        wk = await client.get("/dav/.well-known/caldav", allow_redirects=False)
        assert wk.status == 301
        assert wk.headers["Location"] == "/dav/"
        wk_post = await client.post("/dav/.well-known/caldav", headers=hdrs)
        assert wk_post.status == 405

        # PROPFIND on bare /dav emits prefixed principal/home hrefs while preserving mailto:.
        pf = await client.request(
            "PROPFIND",
            "/dav",
            headers={**xml_hdr, "Depth": "0"},
            data=(
                b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b"<D:prop><D:current-user-principal/><C:calendar-home-set/>"
                b"<C:calendar-user-address-set/></D:prop></D:propfind>"
            ),
        )
        assert pf.status == 207
        pf_xml = ET.fromstring(await pf.read())
        assert (
            pf_xml.findtext(f".//{qname(DAV, 'response')}/{qname(DAV, 'href')}")
            == "/dav/"
        )
        assert (
            pf_xml.findtext(
                f".//{qname(DAV, 'current-user-principal')}/{qname(DAV, 'href')}"
            )
            == "/dav/principals/alice/"
        )
        assert (
            pf_xml.findtext(
                f".//{qname(CALDAV, 'calendar-home-set')}/{qname(DAV, 'href')}"
            )
            == "/dav/calendars/alice/"
        )
        assert (
            pf_xml.findtext(
                f".//{qname(CALDAV, 'calendar-user-address-set')}/{qname(DAV, 'href')}"
            )
            == "mailto:alice@example.com"
        )

        # MKCOL, MKCALENDAR, PUT, GET, COPY/MOVE keep store keys canonical.
        assert (
            await client.request("MKCOL", "/dav/calendars/", headers=hdrs)
        ).status == 201
        assert (
            await client.request("MKCOL", "/dav/calendars/alice/", headers=hdrs)
        ).status == 201
        assert (
            await client.request(
                "MKCALENDAR", "/dav/calendars/alice/work/", headers=hdrs
            )
        ).status == 201
        assert await store.collection_exists("/calendars/alice/work")
        assert (
            await client.put(
                "/dav/calendars/alice/work/ev.ics", data=ics, headers=ics_hdr
            )
        ).status == 201
        assert (
            await client.get("/dav/calendars/alice/work/ev.ics", headers=hdrs)
        ).status == 200
        assert (
            await client.request(
                "COPY",
                "/dav/calendars/alice/work/ev.ics",
                headers={**hdrs, "Destination": "/other/ev.ics"},
            )
        ).status == 502

        # NO_UID_CONFLICT prefixes conflicting resource href.
        conflict = await client.put(
            "/dav/calendars/alice/work/dup.ics", data=ics, headers=ics_hdr
        )
        assert conflict.status == 403
        conflict_xml = ET.fromstring(await conflict.read())
        assert (
            conflict_xml.findtext(f".//{qname(DAV, 'href')}")
            == "/dav/calendars/alice/work/ev.ics"
        )

        # calendar-query, calendar-multiget (valid + cross-prefix), expand-property, sync-collection.
        cq = await client.request(
            "REPORT",
            "/dav/calendars/alice/work/",
            headers={**xml_hdr, "Depth": "1"},
            data=(
                b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
                b'<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
                b"</C:calendar-query>"
            ),
        )
        assert cq.status == 207
        cq_xml = ET.fromstring(await cq.read())
        assert (
            cq_xml.findtext(f".//{qname(DAV, 'response')}/{qname(DAV, 'href')}")
            == "/dav/calendars/alice/work/ev.ics"
        )

        mg_ok = await client.request(
            "REPORT",
            "/dav/calendars/alice/work/",
            headers=xml_hdr,
            data=(
                b'<C:calendar-multiget xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
                b"<D:prop><D:getetag/></D:prop>"
                b"<D:href>/dav/calendars/alice/work/ev.ics</D:href>"
                b"<D:href>/dav/calendars/alice/work/missing.ics</D:href>"
                b"</C:calendar-multiget>"
            ),
        )
        assert mg_ok.status == 207
        mg_hrefs = [
            el.text
            for el in ET.fromstring(await mg_ok.read()).findall(
                f".//{qname(DAV, 'response')}/{qname(DAV, 'href')}"
            )
        ]
        assert mg_hrefs == [
            "/dav/calendars/alice/work/ev.ics",
            "/dav/calendars/alice/work/missing.ics",
        ]

        mg_cross = await client.request(
            "REPORT",
            "/dav/calendars/alice/work/",
            headers=xml_hdr,
            data=(
                b'<C:calendar-multiget xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
                b"<D:prop><D:getetag/></D:prop>"
                b"<D:href>/other/calendars/alice/work/ev.ics</D:href>"
                b"</C:calendar-multiget>"
            ),
        )
        assert mg_cross.status == 400

        mg_leaf_cross = await client.request(
            "REPORT",
            "/dav/calendars/alice/work/ev.ics",
            headers=xml_hdr,
            data=(
                b'<C:calendar-multiget xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
                b"<D:prop><D:getetag/></D:prop>"
                b"<D:href>/other/calendars/alice/work/ev.ics</D:href>"
                b"</C:calendar-multiget>"
            ),
        )
        assert mg_leaf_cross.status == 400

        exp = await client.request(
            "REPORT",
            "/dav/",
            headers={**xml_hdr, "Depth": "0"},
            data=(
                b'<D:expand-property xmlns:D="DAV:">'
                b'<D:property name="current-user-principal">'
                b'<D:property name="displayname"/></D:property></D:expand-property>'
            ),
        )
        assert exp.status == 207
        exp_xml = ET.fromstring(await exp.read())
        assert (
            exp_xml.findtext(
                f".//{qname(DAV, 'current-user-principal')}/{qname(DAV, 'response')}/{qname(DAV, 'href')}"
            )
            == "/dav/principals/alice/"
        )

        sync_resp = await client.request(
            "REPORT",
            "/dav/calendars/alice/work/",
            headers={**xml_hdr, "Depth": "0"},
            data=(
                b'<D:sync-collection xmlns:D="DAV:"><D:sync-token/>'
                b"<D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop>"
                b"</D:sync-collection>"
            ),
        )
        assert sync_resp.status == 207
        assert (
            ET.fromstring(await sync_resp.read()).findtext(
                f".//{qname(DAV, 'response')}/{qname(DAV, 'href')}"
            )
            == "/dav/calendars/alice/work/ev.ics"
        )

        # ACL stores canonical key and rejects cross-prefix principal URLs.
        assert (
            await client.request(
                "ACL",
                "/dav/calendars/alice/work/",
                headers=xml_hdr,
                data=(
                    b'<D:acl xmlns:D="DAV:"><D:ace><D:principal>'
                    b"<D:href>/dav/principals/alice/</D:href></D:principal>"
                    b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace></D:acl>"
                ),
            )
        ).status == 200
        stored_acl = await store.get_acl("/calendars/alice/work")
        assert stored_acl is not None
        assert "/principals/alice/" in stored_acl and "/dav/" not in stored_acl

        assert (
            await client.request(
                "MOVE",
                "/dav/calendars/alice/work/ev.ics",
                headers={**hdrs, "Destination": "/dav/calendars/alice/work/ev2.ics"},
            )
        ).status == 201
        assert await store.get_resource("/calendars/alice/work/ev2.ics") is not None

        # Dead XML ACE principal property skips cross-prefix hrefs instead of fabricating /dav/other/...
        dead_prop_ns = "https://example.com/ns"
        dead_prop_tag = PropertyTag(dead_prop_ns, "cross-owner")
        await store.set_properties(
            "/calendars/alice/work",
            {
                dead_prop_tag: (
                    f'\x00xml:<x:cross-owner xmlns:x="{dead_prop_ns}" xmlns:D="DAV:">'
                    "<D:href>/other/principals/alice/</D:href></x:cross-owner>"
                )
            },
            [],
        )
        await store.set_acl(
            "/calendars/alice/work",
            serialize_acl(
                [
                    AccessControlEntry(
                        principal_href="/principals/alice/",
                        grant=(PropertyTag(DAV, DavPrivilege.ALL),),
                    ),
                    AccessControlEntry(
                        principal_kind=PrincipalMatchKind.PROPERTY,
                        principal_property=dead_prop_tag,
                        grant=(PropertyTag(DAV, DavPrivilege.READ),),
                    ),
                ]
            ),
        )
        apps = await client.request(
            "REPORT",
            "/dav/calendars/alice/work/",
            headers=xml_hdr,
            data=(
                b'<D:acl-principal-prop-set xmlns:D="DAV:">'
                b"<D:prop><D:displayname/></D:prop>"
                b"</D:acl-principal-prop-set>"
            ),
        )
        assert apps.status == 207
        apps_hrefs = [
            el.text
            for el in ET.fromstring(await apps.read()).findall(
                f".//{qname(DAV, 'response')}/{qname(DAV, 'href')}"
            )
        ]
        assert apps_hrefs == ["/dav/principals/alice/"]

        # MKCALENDAR 207 failed-property multistatus prefixes the target href.
        bad_mkcal = await client.request(
            "MKCALENDAR",
            "/dav/calendars/alice/bad/",
            headers=xml_hdr,
            data=(
                b'<C:mkcalendar xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
                b"<D:set><D:prop><D:getetag>nope</D:getetag></D:prop></D:set>"
                b"</C:mkcalendar>"
            ),
        )
        assert bad_mkcal.status == 207
        assert (
            ET.fromstring(await bad_mkcal.read()).findtext(
                f".//{qname(DAV, 'response')}/{qname(DAV, 'href')}"
            )
            == "/dav/calendars/alice/bad"
        )


async def test_caldav_router_mutation_observers_and_base_path(
    make_client: ClientFactory,
) -> None:
    """CalDavRouter emits canonical post-commit mutation events and isolates listener errors."""
    events: list[tuple[object, ...]] = []

    class RecordingObserver(MutationObserver):
        async def on_collection_created(
            self, path: CollectionPath, meta: CollectionMeta
        ) -> None:
            kind = meta.kind if isinstance(meta, CalDavCollectionMeta) else None
            events.append(("collection_created", path.canonical, kind))

        async def on_collection_deleted(self, path: CollectionPath) -> None:
            events.append(("collection_deleted", path.canonical))

        async def on_resource_put(
            self, path: ResourcePath, meta: ResourceMeta, *, created: bool
        ) -> None:
            events.append(("put", path.canonical, meta.content_length, created))

        async def on_resource_delete(self, path: ResourcePath) -> None:
            events.append(("delete", path.canonical))

    class FailingObserver(MutationObserver):
        async def on_collection_created(
            self, path: CollectionPath, meta: CollectionMeta
        ) -> None:
            del path, meta
            raise RuntimeError("mkcalendar hook failure")

        async def on_resource_put(
            self, path: ResourcePath, meta: ResourceMeta, *, created: bool
        ) -> None:
            del path, meta, created
            raise RuntimeError("put hook failure")

    ics_v1 = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:evt-1@example.com\r\nDTSTAMP:20260101T000000Z\r\n"
        b"DTSTART:20260101T100000Z\r\nDTEND:20260101T110000Z\r\nSUMMARY:One\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    ics_v2 = ics_v1.replace(b"SUMMARY:One", b"SUMMARY:Two")
    bad_mkcal_body = (
        b'<C:mkcalendar xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
        b"<D:set><D:prop><D:getetag>nope</D:getetag></D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    ics_hdr = {"Content-Type": "text/calendar; charset=utf-8"}

    client = await make_client(
        base_path="/dav",
        observers=[FailingObserver(), RecordingObserver()],
    )
    assert (
        await client.request(
            "MKCALENDAR",
            "/dav/bad/",
            data=bad_mkcal_body,
            headers={"Content-Type": "application/xml"},
        )
    ).status == 207
    assert (await client.request("MKCALENDAR", "/dav/work/")).status == 201
    assert (
        await client.put("/dav/work/bad.ics", data=b"not-ical", headers=ics_hdr)
    ).status == 403
    assert (
        await client.put("/dav/work/ev.ics", data=ics_v1, headers=ics_hdr)
    ).status == 201
    assert (
        await client.put("/dav/work/ev.ics", data=ics_v2, headers=ics_hdr)
    ).status == 204
    assert (
        await client.request(
            "MOVE",
            "/dav/work/ev.ics",
            headers={"Destination": "/dav/work/ev-moved.ics"},
        )
    ).status == 201
    assert (await client.delete("/dav/work/ev-moved.ics")).status == 204
    assert (await client.delete("/dav/work/")).status == 204

    assert events == [
        ("collection_created", "/work", CollectionKind.CALENDAR),
        ("put", "/work/ev.ics", len(ics_v1), True),
        ("put", "/work/ev.ics", len(ics_v2), False),
        ("delete", "/work/ev.ics"),
        ("put", "/work/ev-moved.ics", len(ics_v2), True),
        ("delete", "/work/ev-moved.ics"),
        ("collection_deleted", "/work"),
    ]


async def test_caldav_router_mkcalendar_rolls_back_without_firing_observer() -> None:
    """CalDavRouter does not invoke observers if MKCALENDAR transaction commit fails."""
    events: list[CollectionPath] = []

    class RecordingObserver(MutationObserver):
        async def on_collection_created(
            self, path: CollectionPath, meta: CollectionMeta
        ) -> None:
            del meta
            events.append(path)

    store = SQLiteStore(":memory:")
    router = CalDavRouter(store, default_user="user", observers=[RecordingObserver()])
    real_tx = store.transaction

    @asynccontextmanager
    async def failing_commit(*, write: bool = False) -> AsyncGenerator[None]:
        async with real_tx(write=write):
            yield
            if write:
                raise RuntimeError("commit failed")

    async with TestClient(TestServer(router.create_app())) as client:
        with patch.object(store, "transaction", failing_commit):
            resp = await client.request("MKCALENDAR", "/work/")
        assert resp.status == 500

    assert events == []


def test_router_rejects_store_without_acl_store() -> None:
    """CalDavRouter rejects WebDavStore implementations missing AclStore methods."""
    backing = MemoryStore()

    class _NoAclStoreProxy:
        def __getattr__(self, name: str) -> Any:
            if name in ("get_acls_batch", "delete_acl"):
                raise AttributeError(name)
            return getattr(backing, name)

    bad_store: Any = _NoAclStoreProxy()
    with pytest.raises(TypeError, match="AclStore"):
        CalDavRouter(bad_store, default_user="alice")


async def _raw_options_star(
    make_client: ClientFactory,
    auth_line: bytes,
) -> tuple[str, set[str], str]:
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/",
        email="mailto:alice@example.com",
    )
    client = await make_client(
        principal_store=MemoryPrincipalStore([alice]),
        auth=HttpAuthConfig(
            bearer_verifier=dict_bearer_verifier({"tok-alice": "alice"}),
            allow_anonymous=True,
        ),
        default_user=None,
        owner_href=alice.principal_path,
    )
    reader, writer = await asyncio.open_connection(client.host, client.port)
    try:
        writer.write(
            b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\n"
            + auth_line
            + b"Connection: close\r\n\r\n"
        )
        await writer.drain()
        raw = (await reader.read()).decode("utf-8", errors="replace")
    finally:
        writer.close()
        await writer.wait_closed()
    head, body = raw.split("\r\n\r\n", 1)
    lines = head.split("\r\n")
    dav_tokens = {
        tok.strip()
        for line in lines[1:]
        if line.lower().startswith("dav:")
        for tok in line.split(":", 1)[1].split(",")
        if tok.strip()
    }
    return lines[0], dav_tokens, body


async def test_router_raw_options_star_authorized_advertises_capabilities(
    make_client: ClientFactory,
) -> None:
    """Authorized raw HTTP OPTIONS * returns 200 with full DAV compliance tokens."""
    status_line, dav_tokens, _ = await _raw_options_star(
        make_client, b"Authorization: Bearer tok-alice\r\n"
    )
    assert status_line.startswith("HTTP/1.1 200 OK")
    assert {"1", "2", "access-control", "calendar-access"}.issubset(dav_tokens)


async def test_router_raw_options_star_unauthorized_enforces_dav_read(
    make_client: ClientFactory,
) -> None:
    """Unauthorized raw HTTP OPTIONS * returns 403 <DAV:need-privileges> for '/'."""
    status_line, dav_tokens, body = await _raw_options_star(make_client, b"")
    assert status_line.startswith("HTTP/1.1 403 Forbidden")
    assert dav_tokens == set()
    root = ET.fromstring(body)
    assert root.tag == qname(DAV, "error")
    assert root.find(f".//{qname(DAV, 'need-privileges')}") is not None
    href = root.find(f".//{qname(DAV, 'href')}")
    assert href is not None and href.text == "/"
    assert root.find(f".//{qname(DAV, 'read')}") is not None


async def test_router_post_slashless_does_not_leak_collection_existence(
    store: MemoryStore,
    make_client: ClientFactory,
) -> None:
    """Unauthorized slashless POST returns identical 403 need-privileges href for existing and missing."""
    await store.create_collection("/home", kind=CollectionKind.COLLECTION)
    await store.create_collection("/home/private", kind=CollectionKind.CALENDAR)
    client = await make_client(
        auth=ANON_AUTH, default_user=None, owner_href="/principals/alice/"
    )
    existing = await client.post("/home/private", data=b"x")
    missing = await client.post("/home/missing", data=b"x")
    assert existing.status == missing.status == 403
    assert await existing.text() == await missing.text()
    assert "/home/" in await existing.text()


async def test_router_post_caldav_preconditions_and_observer() -> None:
    """POST enforces CalDAV PUT preconditions, request headers, and fires on_resource_put."""
    events: list[tuple[str, bool]] = []

    class _Recorder(MutationObserver):
        async def on_resource_put(
            self, path: ResourcePath, meta: ResourceMeta, *, created: bool
        ) -> None:
            del meta
            events.append((path.canonical, created))

    store = MemoryStore()
    app = create_app(
        store,
        default_user="user",
        max_resource_size=300,
        observers=[_Recorder()],
    )
    ics = (
        b"BEGIN:VCALENDAR\r\n"
        b"VERSION:2.0\r\n"
        b"PRODID:-//Test//Test//EN\r\n"
        b"BEGIN:VEVENT\r\n"
        b"UID:post-precond-1\r\n"
        b"DTSTAMP:20260701T100000Z\r\n"
        b"DTSTART:20260701T100000Z\r\n"
        b"DTEND:20260701T110000Z\r\n"
        b"SUMMARY:Ok\r\n"
        b"END:VEVENT\r\n"
        b"END:VCALENDAR\r\n"
    )
    ics_hdr = {"Content-Type": "text/calendar; charset=utf-8"}

    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201

        bad_type = await client.post(
            "/cal/", headers={"Content-Type": "text/plain"}, data=b"hi"
        )
        assert bad_type.status == 403
        assert "supported-calendar-data" in await bad_type.text()

        bad_ics = await client.post("/cal/", headers=ics_hdr, data=b"NOT ICAL")
        assert bad_ics.status == 403
        assert "valid-calendar-data" in await bad_ics.text()

        too_big = await client.post("/cal/", headers=ics_hdr, data=b"x" * 350)
        assert too_big.status == 403
        assert "max-resource-size" in await too_big.text()

        bad_range = await client.post(
            "/cal/",
            headers={**ics_hdr, "Content-Range": "bytes 0-1/2"},
            data=ics,
        )
        assert bad_range.status == 400

        bad_enc = await client.post(
            "/cal/",
            headers={**ics_hdr, "Content-Encoding": "gzip"},
            data=gzip.compress(ics),
        )
        assert bad_enc.status == 415

        bad_inm = await client.post(
            "/cal/", headers={**ics_hdr, "If-None-Match": "*"}, data=ics
        )
        assert bad_inm.status == 412

        created = await client.post("/cal/", headers=ics_hdr, data=ics)
        assert created.status == 201
        loc = created.headers["Location"]
        assert loc.startswith("/cal/") and loc.endswith(".ics")
        assert events == [(loc, True)]

        conflict = await client.post("/cal/", headers=ics_hdr, data=ics)
        assert conflict.status == 403
        assert "no-uid-conflict" in await conflict.text()


async def test_router_post_custom_member_name_validation_and_collision() -> None:
    """Invalid generated member names fail with 500; colliding names fail with 409."""

    class _BadNamePolicy(WebDavPolicy):
        async def new_member_name(
            self, request: web.Request, collection: CollectionPath
        ) -> str:
            del request, collection
            return "../escape"

    class _FixedNamePolicy(WebDavPolicy):
        async def new_member_name(
            self, request: web.Request, collection: CollectionPath
        ) -> str:
            del request, collection
            return "same"

    bad_app = WebDavRouter(MemoryWebDavStore(), policy=_BadNamePolicy()).create_app()
    async with TestClient(TestServer(bad_app)) as client:
        assert (await client.request("MKCOL", "/c/")).status == 201
        resp = await client.post("/c/", data=b"x")
        assert resp.status == 500

    class _CountingPolicy(WebDavPolicy):
        def __init__(self) -> None:
            self.calls = 0

        async def new_member_name(
            self, request: web.Request, collection: CollectionPath
        ) -> str:
            del request, collection
            self.calls += 1
            return f"item-{self.calls}"

    counting = _CountingPolicy()
    counting_app = WebDavRouter(MemoryWebDavStore(), policy=counting).create_app()
    async with TestClient(TestServer(counting_app)) as client:
        assert (await client.request("MKCOL", "/c/")).status == 201
        resp = await client.post("/c/", data=b"one")
        assert resp.status == 201
        assert resp.headers["Location"] == "/c/item-1"
        assert counting.calls == 1

    fixed_app = WebDavRouter(
        MemoryWebDavStore(), policy=_FixedNamePolicy()
    ).create_app()
    async with TestClient(TestServer(fixed_app)) as client:
        assert (await client.request("MKCOL", "/c/")).status == 201
        first = await client.post("/c/", data=b"one")
        assert first.status == 201
        assert first.headers["Location"] == "/c/same"
        second = await client.post("/c/", data=b"two")
        assert second.status == 409


async def test_concurrent_propfind_and_expand_property_no_deadlock() -> None:
    """Concurrent PROPFIND and REPORT DAV:expand-property on :memory: SQLite stores do not deadlock."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/",
        email="mailto:alice@example.com",
        display_name="Alice",
    )
    team = PrincipalInfo(
        user_id="team",
        principal_path="/principals/team/",
        calendar_home_path="/",
        display_name="Team",
        group_members=("/principals/alice/",),
    )
    allprop_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
    )
    expand_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:expand-property xmlns:D="DAV:">'
        b'<D:property name="group-member-set"><D:property name="displayname"/></D:property>'
        b"</D:expand-property>"
    )
    store = SQLiteStore(":memory:")
    p_store = MemoryPrincipalStore(principals=[alice, team])
    app = create_app(
        store,
        principal_store=p_store,
        default_user="alice",
        owner_href=alice.principal_path,
    )
    xml_headers = {"Content-Type": "application/xml; charset=utf-8", "Depth": "0"}
    try:
        async with TestClient(TestServer(app)) as client:
            assert (await client.request("MKCALENDAR", "/cal/")).status == 201

            async def _run_pair() -> list[int]:
                pf, exp = await asyncio.gather(
                    client.request(
                        "PROPFIND", "/cal/", headers=xml_headers, data=allprop_body
                    ),
                    client.request(
                        "REPORT",
                        "/principals/team/",
                        headers=xml_headers,
                        data=expand_body,
                    ),
                )
                return [pf.status, exp.status]

            results = await asyncio.wait_for(
                asyncio.gather(*(_run_pair() for _ in range(16))), timeout=5.0
            )
            assert results == [[207, 207]] * 16
    finally:
        await p_store.close()
        await store.close()


@pytest.mark.parametrize("backend", ["memory", "sqlite"])
async def test_slashless_collection_content_location_header(backend: str) -> None:
    """RFC 4918 §5.2 SHOULD: emit canonical trailing-slash Content-Location on slashless collections."""
    store = MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    p_store = MemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/users/alice/",
                display_name="Alice",
            ),
        ]
    )
    app = create_app(store, principal_store=p_store, default_user="alice")
    allprop_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
    )
    xml_headers = {"Content-Type": "application/xml; charset=utf-8", "Depth": "0"}
    try:
        async with TestClient(TestServer(app)) as client:
            assert (await client.request("MKCOL", "/my%20work/")).status == 201
            assert (
                await client.request(
                    "PUT",
                    "/my%20work/note.txt",
                    headers={"Content-Type": "text/plain"},
                    data=b"hello",
                )
            ).status == 201

            for path, expected in (
                ("/my%20work", "/my%20work/"),
                ("/my%20work?foo=1", "/my%20work/"),
                ("/principals", "/principals/"),
                ("/principals/users", "/principals/users/"),
                ("/principals/users/alice", "/principals/users/alice/"),
            ):
                resp = await client.request(
                    "PROPFIND", path, headers=xml_headers, data=allprop_body
                )
                assert resp.status == 207
                assert resp.headers.get("Content-Location") == expected

            for method, path, body in (
                ("PROPFIND", "/my%20work/", allprop_body),
                ("PROPFIND", "/principals/users/", allprop_body),
                ("PROPFIND", "/my%20work/note.txt", allprop_body),
                ("PROPFIND", "/missing", allprop_body),
                ("OPTIONS", "/my%20work", b""),
            ):
                resp = await client.request(
                    method, path, headers=xml_headers, data=body
                )
                assert resp.headers.get("Content-Location") is None
    finally:
        await p_store.close()
        await store.close()


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "PROPFIND"])
@pytest.mark.parametrize("path", ["/.well-known/caldav", "/.well-known/caldav/"])
async def test_register_well_known_redirect_discovery_methods(
    method: str, path: str
) -> None:
    """register_well_known_redirect redirects RFC 6764 discovery methods permanently."""
    parent = web.Application()
    register_well_known_redirect(parent, "/dav/")
    async with TestClient(TestServer(parent)) as client:
        resp = await client.request(method, path, allow_redirects=False)
        assert resp.status == 301
        assert resp.headers["Location"] == "/dav/"
        assert await resp.read() == b""


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "MKCOL", "MKCALENDAR"])
async def test_register_well_known_redirect_rejects_non_discovery_methods(
    method: str,
) -> None:
    """register_well_known_redirect returns 405 with Allow header on non-discovery methods."""
    parent = web.Application()
    register_well_known_redirect(parent, "/dav")
    async with TestClient(TestServer(parent)) as client:
        resp = await client.request(
            method, "/.well-known/caldav", allow_redirects=False
        )
        assert resp.status == 405
        assert resp.headers["Allow"] == ALLOW_WELL_KNOWN


async def test_register_well_known_redirect_end_to_end_discovery() -> None:
    """CalDavClient.discover_calendars discovers calendars from domain root via /dav mount."""
    parent = web.Application()
    caldav_app = create_app(MemoryStore(), default_user="user", base_path="/dav")
    parent.add_subapp("/dav", caldav_app)
    register_well_known_redirect(parent, "/dav")

    async with TestServer(parent) as server, CalDavClient() as client:
        base_url = str(server.make_url("/")).rstrip("/")
        await client.mkcalendar(f"{base_url}/dav/work/", displayname="Work")
        calendars = await client.discover_calendars(base_url)

    assert len(calendars) == 1
    assert calendars[0].url == f"{base_url}/dav/work/"
    assert calendars[0].displayname == "Work"


@pytest.mark.parametrize("bad_base_path", ["dav", "/dav//sub", "/../dav", "/dav?x=1"])
def test_register_well_known_redirect_rejects_invalid_base_path(
    bad_base_path: str,
) -> None:
    """register_well_known_redirect fails fast on invalid base_path values."""
    with pytest.raises(ValueError, match="base_path"):
        register_well_known_redirect(web.Application(), bad_base_path)
