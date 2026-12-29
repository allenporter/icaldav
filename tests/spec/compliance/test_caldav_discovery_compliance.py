"""Live wire compliance suite for `I-DISCOVERY-001`..`I-DISCOVERY-007` (RFC 6764, 5397, 4791)."""

from __future__ import annotations

import asyncio
import base64
import ssl
import subprocess
import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from icaldav.client.client import CalDavClient
from icaldav.client.discovery import CalendarInfo
from icaldav.client.exceptions import CalDavAuthError, CalDavError
from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import CalDavRouter, create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import MemoryPrincipalStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarStore, CollectionKind, PrincipalInfo
from icaldav.webdav.client.auth import BasicAuth, BearerAuth
from icaldav.webdav.server.asgi import AsgiMessage
from icaldav.webdav.server.auth import dict_basic_verifier, dict_bearer_verifier
from icaldav.webdav.server.router import WebDavRouter
from icaldav.webdav.store.memory import MemoryWebDavStore

from ..caldav_bridge import (
    CalDavWireBridge,
    StoreBackend,
    VerbatimProperty,
    parse_multistatus_verbatim,
)
from ..invariant_registry import evaluate_raw
from ..oracle_policy import (
    PolicyConfig,
    WellKnownAuthMode,
)
from ..wire_helpers import (
    BACKENDS,
    ICS_HEADERS,
    XML_HEADERS,
    require_http_status_code,
    user_headers,
)

_DAV_CURRENT_USER_PRINCIPAL = "{DAV:}current-user-principal"
_DAV_PRINCIPAL_URL = "{DAV:}principal-URL"
_DAV_HREF = "{DAV:}href"
_DAV_RESOURCETYPE = "{DAV:}resourcetype"
_CALDAV_HOME_SET = "{urn:ietf:params:xml:ns:caldav}calendar-home-set"

_CURRENT_PRINCIPAL_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:current-user-principal/></D:prop></D:propfind>'
)
_PRINCIPAL_URL_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:principal-URL/></D:prop></D:propfind>'
)
_HOME_SET_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b"<D:prop><C:calendar-home-set/></D:prop></D:propfind>"
)
_ALLPROP_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
)
_RESOURCETYPE_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/></D:prop></D:propfind>'
)
_PROPPATCH_CURRENT_PRINCIPAL = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>'
    b"<D:current-user-principal><D:href>/principals/hijack/</D:href></D:current-user-principal>"
    b"</D:prop></D:set></D:propertyupdate>"
)


def _find_prop(
    body: bytes, target_href: str, clark_tag: str
) -> tuple[int, VerbatimProperty]:
    """Return `(propstat_status_code, VerbatimProperty)` for `clark_tag` on `target_href`."""
    ms = parse_multistatus_verbatim(body)
    entry = next(e for e in ms.entries if e.href == target_href)
    for ps in entry.propstats:
        matches = ps.props_by_tag(clark_tag)
        if matches:
            assert len(matches) == 1, f"Duplicate {clark_tag} in propstat"
            return require_http_status_code(ps.status), matches[0]
    raise AssertionError(f"{clark_tag} missing on {target_href!r}")


def _extract_direct_href_texts(prop: VerbatimProperty) -> list[str]:
    """Extract raw verbatim text of direct `<DAV:href>` children from XML."""
    elem = ET.fromstring(prop.xml)
    return [child.text or "" for child in elem if child.tag == _DAV_HREF]


@pytest.mark.spec_invariant("I-DISCOVERY-001")
@pytest.mark.parametrize("path", ["/.well-known/caldav", "/.well-known/caldav/"])
async def test_i_discovery_001_well_known_get_redirects(
    bridge: CalDavWireBridge,
    path: str,
) -> None:
    """I-DISCOVERY-001: GET /.well-known/caldav (with or without trailing slash) returns a 3xx redirect."""
    resp = await bridge.request("GET", path)
    policy = PolicyConfig(well_known_auth_mode=WellKnownAuthMode.ALLOW_UNAUTHENTICATED)
    assert (
        evaluate_raw(
            "well_known_caldav_redirect",
            policy=policy,
            operation={
                "kind": "well_known_request",
                "authenticated": False,
            },
            response={
                "status": resp.status,
                "location": resp.header("Location"),
                "www_authenticate": resp.header("WWW-Authenticate"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-DISCOVERY-001")
@pytest.mark.parametrize("path", ["/.well-known/caldav", "/.well-known/caldav/"])
async def test_i_discovery_001_well_known_propfind_redirects(
    bridge: CalDavWireBridge,
    path: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-001: PROPFIND /.well-known/caldav (with or without trailing slash) redirects."""
    resp = await bridge.request(
        "PROPFIND",
        path,
        headers={"Depth": "0", **XML_HEADERS},
        body=_CURRENT_PRINCIPAL_PROPFIND,
    )
    assert (
        evaluate_raw(
            "well_known_caldav_redirect",
            policy=spec_policy,
            operation={
                "kind": "well_known_request",
                "authenticated": True,
            },
            response={
                "status": resp.status,
                "location": resp.header("Location"),
                "www_authenticate": resp.header("WWW-Authenticate"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-DISCOVERY-001")
@pytest.mark.parametrize("path", ["/.well-known/caldav", "/.well-known/caldav/"])
async def test_i_discovery_001_well_known_options_redirects(
    bridge: CalDavWireBridge,
    path: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-001: OPTIONS /.well-known/caldav (with or without trailing slash) redirects."""
    resp = await bridge.request("OPTIONS", path)
    assert (
        evaluate_raw(
            "well_known_caldav_redirect",
            policy=spec_policy,
            operation={
                "kind": "well_known_request",
                "authenticated": True,
            },
            response={
                "status": resp.status,
                "location": resp.header("Location"),
                "www_authenticate": resp.header("WWW-Authenticate"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-DISCOVERY-001")
@pytest.mark.parametrize("status", [301, 303, 307])
async def test_i_discovery_001_client_follows_well_known_redirects(
    status: int,
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-001: CalDavClient follows 301/303/307 redirects on /.well-known/caldav."""
    followed_targets: list[str] = []

    async def handle_wk(request: web.Request) -> web.Response:
        return web.Response(status=status, headers={"Location": "/dav/"})

    async def handle_dav(request: web.Request) -> web.Response:
        followed_targets.append(str(request.url))
        body = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<d:multistatus xmlns:d="DAV:">'
            "<d:response><d:href>/dav/</d:href><d:propstat><d:prop>"
            "<d:current-user-principal><d:href>/principals/alice/</d:href></d:current-user-principal>"
            "</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
            "</d:multistatus>"
        )
        return web.Response(status=207, text=body, content_type="application/xml")

    app = web.Application()
    app.router.add_route("PROPFIND", "/.well-known/caldav", handle_wk)
    app.router.add_route("PROPFIND", "/dav/", handle_dav)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        base = str(server.make_url("")).rstrip("/")
        principal = await client.discover_principal(base)
        assert (
            evaluate_raw(
                "well_known_caldav_redirect",
                policy=spec_policy,
                operation={
                    "kind": "client_redirect",
                    "expected_target": f"{base}/dav/",
                },
                response={
                    "followed_target": followed_targets[-1]
                    if followed_targets
                    else None,
                    "succeeded": principal == f"{base}/principals/alice/",
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-DISCOVERY-002")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_discovery_002_authenticated_current_user_principal(
    backend: StoreBackend,
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-002: authenticated PROPFIND returns DAV:href matching principal-URL."""
    alice_headers = {
        "Depth": "0",
        **XML_HEADERS,
        **_basic_auth_headers("alice", "secret"),
    }
    async with _auth_discovery_bridge(backend, allow_anonymous=True) as auth_bridge:
        resp = await auth_bridge.request(
            "PROPFIND",
            "/",
            headers=alice_headers,
            body=_CURRENT_PRINCIPAL_PROPFIND,
        )
        prop_status, prop = _find_prop(resp.body, "/", _DAV_CURRENT_USER_PRINCIPAL)
        hrefs = _extract_direct_href_texts(prop)
        href = hrefs[0] if len(hrefs) == 1 else None

        principal_resp = await auth_bridge.request(
            "PROPFIND",
            href or "/principals/alice/",
            headers=alice_headers,
            body=_PRINCIPAL_URL_PROPFIND,
        )
        assert principal_resp.status == 207
        _, purl_prop = _find_prop(
            principal_resp.body, href or "/principals/alice/", _DAV_PRINCIPAL_URL
        )
        principal_urls = _extract_direct_href_texts(purl_prop)

    assert (
        evaluate_raw(
            "current_user_principal_semantics",
            policy=spec_policy,
            operation={"kind": "authenticated_propfind"},
            response={
                "status": resp.status,
                "prop_status": prop_status,
                "child_tags": list(prop.child_tags),
                "href": href,
            },
            after={"principal_urls": principal_urls},
        )
        == []
    )


@pytest.mark.spec_invariant("I-DISCOVERY-002")
async def test_i_discovery_002_unauthenticated_current_user_principal(
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-002: anonymous PROPFIND on a non-ACL router without HTTP auth returns <DAV:unauthenticated/>."""
    app = WebDavRouter(
        MemoryWebDavStore(), principal_store=MemoryPrincipalStore()
    ).create_app()
    async with CalDavWireBridge(app=app) as bridge:
        resp = await bridge.request(
            "PROPFIND",
            "/",
            headers={"Depth": "0", **XML_HEADERS},
            body=_CURRENT_PRINCIPAL_PROPFIND,
        )
    prop_status, prop = _find_prop(resp.body, "/", _DAV_CURRENT_USER_PRINCIPAL)
    assert (
        evaluate_raw(
            "current_user_principal_semantics",
            policy=spec_policy,
            operation={"kind": "unauthenticated_propfind"},
            response={
                "status": resp.status,
                "prop_status": prop_status,
                "child_tags": list(prop.child_tags),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-DISCOVERY-002")
async def test_i_discovery_002_current_user_principal_is_protected(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-002: PROPPATCH attempting to modify DAV:current-user-principal is rejected."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    resp = await bridge.request(
        "PROPPATCH",
        "/cal",
        headers=XML_HEADERS,
        body=_PROPPATCH_CURRENT_PRINCIPAL,
    )
    prop_status = (
        _find_prop(resp.body, "/cal/", _DAV_CURRENT_USER_PRINCIPAL)[0]
        if resp.status == 207
        else None
    )
    assert (
        evaluate_raw(
            "current_user_principal_semantics",
            policy=spec_policy,
            operation={"kind": "proppatch_protected"},
            response={"status": resp.status, "prop_status": prop_status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-DISCOVERY-003")
async def test_i_discovery_003_principal_calendar_home_set(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-003: PROPFIND on principal returns valid CALDAV:calendar-home-set <DAV:href>s."""
    resp = await multi_user_bridge.request(
        "PROPFIND",
        "/principals/alice/",
        headers={"Depth": "0", **XML_HEADERS, **user_headers("alice")},
        body=_HOME_SET_PROPFIND,
    )
    prop_status, prop = _find_prop(resp.body, "/principals/alice/", _CALDAV_HOME_SET)
    assert (
        evaluate_raw(
            "calendar_home_set_and_resourcetype",
            policy=spec_policy,
            operation={"kind": "principal_home_set"},
            response={
                "status": resp.status,
                "prop_status": prop_status,
                "child_tags": list(prop.child_tags),
                "hrefs": _extract_direct_href_texts(prop),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-DISCOVERY-003")
async def test_i_discovery_003_allprop_omits_calendar_home_set(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-003: bare PROPFIND DAV:allprop omits CALDAV:calendar-home-set under EXCLUDE."""
    resp = await multi_user_bridge.request(
        "PROPFIND",
        "/principals/alice/",
        headers={"Depth": "0", **XML_HEADERS, **user_headers("alice")},
        body=_ALLPROP_PROPFIND,
    )
    ms = parse_multistatus_verbatim(resp.body)
    entry = next(e for e in ms.entries if e.href == "/principals/alice/")
    returned_tags = [
        p.tag
        for ps in entry.propstats
        if require_http_status_code(ps.status) == 200
        for p in ps.props
    ]
    assert (
        evaluate_raw(
            "calendar_home_set_and_resourcetype",
            policy=spec_policy,
            operation={"kind": "allprop_home_set"},
            response={"status": resp.status, "returned_prop_tags": returned_tags},
        )
        == []
    )


@pytest.mark.spec_invariant("I-DISCOVERY-003")
async def test_i_discovery_003_calendar_and_ordinary_resourcetype(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-003: calendar collection reports DAV:collection + CALDAV:calendar; MKCOL omits calendar."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    cal_resp = await bridge.request(
        "PROPFIND",
        "/cal/",
        headers={"Depth": "0", **XML_HEADERS},
        body=_RESOURCETYPE_PROPFIND,
    )
    cal_status, cal_rt = _find_prop(cal_resp.body, "/cal/", _DAV_RESOURCETYPE)
    assert (
        evaluate_raw(
            "calendar_home_set_and_resourcetype",
            policy=spec_policy,
            operation={"kind": "calendar_resourcetype", "expect_calendar": True},
            response={
                "status": cal_resp.status,
                "prop_status": cal_status,
                "resourcetype": list(cal_rt.child_tags),
            },
        )
        == []
    )

    assert (await bridge.request("MKCOL", "/folder/")).status == 201
    dir_resp = await bridge.request(
        "PROPFIND",
        "/folder/",
        headers={"Depth": "0", **XML_HEADERS},
        body=_RESOURCETYPE_PROPFIND,
    )
    dir_status, dir_rt = _find_prop(dir_resp.body, "/folder/", _DAV_RESOURCETYPE)
    assert (
        evaluate_raw(
            "calendar_home_set_and_resourcetype",
            policy=spec_policy,
            operation={"kind": "calendar_resourcetype", "expect_calendar": False},
            response={
                "status": dir_resp.status,
                "prop_status": dir_status,
                "resourcetype": list(dir_rt.child_tags),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-DISCOVERY-004")
async def test_i_discovery_004_calendar_resourcetype_and_nested_prohibition(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-004: calendar/ordinary/leaf resourcetype and nested MKCALENDAR rejection."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (await bridge.request("MKCOL", "/folder/")).status == 201
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:rt-1@example.com\r\nDTSTAMP:20260715T000000Z\r\n"
        b"DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        await bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers={"Content-Type": "text/calendar; charset=utf-8"},
            body=ics,
        )
    ).status == 201

    for path, resource_kind in (
        ("/", "ordinary_collection"),
        ("/cal/", "calendar"),
        ("/folder/", "ordinary_collection"),
        ("/cal/ev.ics", "resource"),
    ):
        for body in (_RESOURCETYPE_PROPFIND, _ALLPROP_PROPFIND):
            resp = await bridge.request(
                "PROPFIND",
                path,
                headers={"Depth": "0", **XML_HEADERS},
                body=body,
            )
            prop_status, rt = _find_prop(resp.body, path, _DAV_RESOURCETYPE)
            assert (
                evaluate_raw(
                    "calendar_collection_semantics",
                    policy=spec_policy,
                    operation={"kind": "resourcetype", "resource_kind": resource_kind},
                    response={
                        "status": resp.status,
                        "prop_status": prop_status,
                        "resourcetype": list(rt.child_tags),
                    },
                )
                == []
            )

    # Verify Depth: 1 on /cal/ reports calendar on /cal/ and empty resourcetype on /cal/ev.ics.
    d1_resp = await bridge.request(
        "PROPFIND",
        "/cal/",
        headers={"Depth": "1", **XML_HEADERS},
        body=_RESOURCETYPE_PROPFIND,
    )
    for target_href, target_kind in (
        ("/cal/", "calendar"),
        ("/cal/ev.ics", "resource"),
    ):
        prop_status, rt = _find_prop(d1_resp.body, target_href, _DAV_RESOURCETYPE)
        assert (
            evaluate_raw(
                "calendar_collection_semantics",
                policy=spec_policy,
                operation={"kind": "resourcetype", "resource_kind": target_kind},
                response={
                    "status": d1_resp.status,
                    "prop_status": prop_status,
                    "resourcetype": list(rt.child_tags),
                },
            )
            == []
        )

    # Nested calendar collections at any depth (with or without trailing slash) are forbidden.
    for nested_path in ("/cal/nested/", "/cal/nested", "/cal/sub/nested/"):
        nested = await bridge.request("MKCALENDAR", nested_path)
        list_resp = await bridge.request(
            "PROPFIND",
            "/cal/",
            headers={"Depth": "1", **XML_HEADERS},
            body=_RESOURCETYPE_PROPFIND,
        )
        member_hrefs = {
            e.href for e in parse_multistatus_verbatim(list_resp.body).entries
        }
        assert (
            evaluate_raw(
                "calendar_collection_semantics",
                policy=spec_policy,
                operation={"kind": "nested_calendar_forbidden"},
                response={"status": nested.status},
                after={"exists": nested_path in member_hrefs},
            )
            == []
        )


@pytest.mark.spec_invariant("I-DISCOVERY-004")
async def test_i_discovery_004_principal_resourcetype_and_multi_user(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-004: principal omits CALDAV:calendar; non-owner cannot nest calendars."""
    alice = user_headers("alice")
    bob = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/cal/", headers=alice)
    ).status == 201

    p_resp = await multi_user_bridge.request(
        "PROPFIND",
        "/principals/alice/",
        headers={"Depth": "0", **XML_HEADERS, **alice},
        body=_RESOURCETYPE_PROPFIND,
    )
    prop_status, rt = _find_prop(p_resp.body, "/principals/alice/", _DAV_RESOURCETYPE)
    assert (
        evaluate_raw(
            "calendar_collection_semantics",
            policy=spec_policy,
            operation={"kind": "resourcetype", "resource_kind": "ordinary_collection"},
            response={
                "status": p_resp.status,
                "prop_status": prop_status,
                "resourcetype": list(rt.child_tags),
            },
        )
        == []
    )

    nested_bob = await multi_user_bridge.request(
        "MKCALENDAR", "/cal/nested/", headers=bob
    )
    assert (
        evaluate_raw(
            "calendar_collection_semantics",
            policy=spec_policy,
            operation={"kind": "nested_calendar_forbidden"},
            response={"status": nested_bob.status},
            after={"exists": False},
        )
        == []
    )


_ALLPROP_INCLUDE_CUP_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:allprop/>'
    b"<D:include><D:current-user-principal/></D:include></D:propfind>"
)
_PROPNAME_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>'
)
_SAMPLE_EVENT_ICS = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:disc-auth-1\r\nDTSTAMP:20260715T000000Z\r\n"
    b"DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)


def _basic_auth_headers(username: str, password: str) -> dict[str, str]:
    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return {"Authorization": f"Basic {token}"}


@asynccontextmanager
async def _auth_discovery_bridge(
    backend: StoreBackend, *, allow_anonymous: bool
) -> AsyncGenerator[CalDavWireBridge]:
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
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
    principal_store = MemoryPrincipalStore(principals=[alice, bob])
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret", "bob": "secret"}),
        bearer_verifier=dict_bearer_verifier({"tok-alice": "alice"}),
        allow_anonymous=allow_anonymous,
        require_tls_for_basic=False,
    )
    app = create_app(
        store,
        principal_store=principal_store,
        auth=auth,
        owner_href=alice.principal_path,
    )
    try:
        async with CalDavWireBridge(app=app) as wire_bridge:
            yield wire_bridge
    finally:
        await principal_store.close()
        await store.close()


async def _seed_public_and_private_resources(bridge: CalDavWireBridge) -> None:
    alice_auth = _basic_auth_headers("alice", "secret")
    assert (
        await bridge.request("MKCALENDAR", "/cal/", headers=alice_auth)
    ).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers={**alice_auth, **ICS_HEADERS},
            body=_SAMPLE_EVENT_ICS,
        )
    ).status == 201
    assert (
        await bridge.request("MKCALENDAR", "/bob-cal/", headers=alice_auth)
    ).status == 201
    bob_only_acl = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    assert (
        await bridge.request(
            "ACL",
            "/bob-cal/",
            headers={**alice_auth, **XML_HEADERS},
            body=bob_only_acl,
        )
    ).status == 200
    unauth_acl = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:unauthenticated/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    assert (
        await bridge.request(
            "ACL",
            "/cal/",
            headers={**alice_auth, **XML_HEADERS},
            body=unauth_acl,
        )
    ).status == 200


@pytest.mark.spec_invariant("I-DISCOVERY-005")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("allow_anonymous", [False, True])
@pytest.mark.parametrize(
    ("target", "target_kind"),
    [
        ("/", "endpoint"),
        ("/principals/alice/", "endpoint"),
        ("/cal/", "endpoint"),
        ("/cal/ev.ics", "endpoint"),
        ("/missing/", "endpoint"),
        ("/.well-known/caldav", "well_known"),
    ],
)
@pytest.mark.parametrize(
    "body",
    [_CURRENT_PRINCIPAL_PROPFIND, _ALLPROP_INCLUDE_CUP_PROPFIND],
    ids=["explicit-prop", "allprop-include"],
)
async def test_i_discovery_005_unauthenticated_cup_propfind_forces_401(
    backend: StoreBackend,
    allow_anonymous: bool,
    target: str,
    target_kind: str,
    body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-005: unauthenticated PROPFIND retrieving DAV:current-user-principal forces 401."""
    async with _auth_discovery_bridge(
        backend, allow_anonymous=allow_anonymous
    ) as auth_bridge:
        await _seed_public_and_private_resources(auth_bridge)
        resp = await auth_bridge.request(
            "PROPFIND",
            target,
            headers={"Depth": "0", **XML_HEADERS},
            body=body,
        )
        assert (
            evaluate_raw(
                "current_user_principal_auth_enforcement",
                policy=spec_policy,
                operation={
                    "kind": "propfind_with_auth",
                    "target_kind": target_kind,
                    "requests_current_user_principal": True,
                    "auth_state": "unauthenticated",
                },
                response={
                    "status": resp.status,
                    "location": resp.header("Location"),
                    "www_authenticate": ", ".join(resp.headers_all("WWW-Authenticate")),
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-DISCOVERY-005")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("allow_anonymous", [False, True])
@pytest.mark.parametrize(
    "bad_auth",
    [
        _basic_auth_headers("alice", "wrong-password"),
        {"Authorization": "Bearer wrong-token"},
    ],
    ids=["bad-basic", "bad-bearer"],
)
async def test_i_discovery_005_invalid_credentials_return_401(
    backend: StoreBackend,
    allow_anonymous: bool,
    bad_auth: dict[str, str],
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-005: invalid Basic/Bearer credentials always return 401 with WWW-Authenticate."""
    async with _auth_discovery_bridge(
        backend, allow_anonymous=allow_anonymous
    ) as auth_bridge:
        resp = await auth_bridge.request(
            "PROPFIND",
            "/",
            headers={"Depth": "0", **XML_HEADERS, **bad_auth},
            body=_CURRENT_PRINCIPAL_PROPFIND,
        )
        assert (
            evaluate_raw(
                "current_user_principal_auth_enforcement",
                policy=spec_policy,
                operation={
                    "kind": "propfind_with_auth",
                    "target_kind": "endpoint",
                    "requests_current_user_principal": True,
                    "auth_state": "invalid_credentials",
                },
                response={
                    "status": resp.status,
                    "www_authenticate": ", ".join(resp.headers_all("WWW-Authenticate")),
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-DISCOVERY-005")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    "body",
    [_ALLPROP_PROPFIND, b"", _RESOURCETYPE_PROPFIND],
    ids=["allprop", "empty", "resourcetype"],
)
async def test_i_discovery_005_allow_anonymous_non_cup_propfind_omits_cup(
    backend: StoreBackend,
    body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-005: anonymous non-principal PROPFIND under allow_anonymous=True omits DAV:current-user-principal."""
    async with _auth_discovery_bridge(backend, allow_anonymous=True) as auth_bridge:
        await _seed_public_and_private_resources(auth_bridge)
        public_resp = await auth_bridge.request(
            "PROPFIND",
            "/cal/",
            headers={"Depth": "0", **XML_HEADERS},
            body=body,
        )
        entry = next(
            e
            for e in parse_multistatus_verbatim(public_resp.body).entries
            if e.href == "/cal/"
        )
        returned_tags = [p.tag for ps in entry.propstats for p in ps.props]
        assert (
            evaluate_raw(
                "current_user_principal_auth_enforcement",
                policy=spec_policy,
                operation={
                    "kind": "propfind_with_auth",
                    "target_kind": "endpoint",
                    "requests_current_user_principal": False,
                    "auth_state": "unauthenticated",
                },
                response={
                    "status": public_resp.status,
                    "returned_prop_tags": returned_tags,
                },
            )
            == []
        )

        private_resp = await auth_bridge.request(
            "PROPFIND",
            "/",
            headers={"Depth": "0", **XML_HEADERS},
            body=body,
        )
        assert (
            evaluate_raw(
                "current_user_principal_auth_enforcement",
                policy=spec_policy,
                operation={
                    "kind": "propfind_with_auth",
                    "target_kind": "endpoint",
                    "requests_current_user_principal": False,
                    "auth_state": "unauthenticated",
                },
                response={"status": private_resp.status},
            )
            == []
        )


@pytest.mark.spec_invariant("I-DISCOVERY-005")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_discovery_005_allow_anonymous_propname_returns_name_only(
    backend: StoreBackend,
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-005: anonymous DAV:propname returns empty name-only elements without values."""
    async with _auth_discovery_bridge(backend, allow_anonymous=True) as auth_bridge:
        await _seed_public_and_private_resources(auth_bridge)
        resp = await auth_bridge.request(
            "PROPFIND",
            "/cal/",
            headers={"Depth": "0", **XML_HEADERS},
            body=_PROPNAME_PROPFIND,
        )
        _, prop = _find_prop(resp.body, "/cal/", _DAV_CURRENT_USER_PRINCIPAL)
        assert (
            evaluate_raw(
                "current_user_principal_auth_enforcement",
                policy=spec_policy,
                operation={
                    "kind": "propfind_with_auth",
                    "target_kind": "endpoint",
                    "requests_current_user_principal": False,
                    "propname": True,
                    "auth_state": "unauthenticated",
                },
                response={
                    "status": resp.status,
                    "cup_child_tags": list(prop.child_tags),
                    "cup_text": prop.text,
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-DISCOVERY-005")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("allow_anonymous", [False, True])
@pytest.mark.parametrize(
    "auth_headers",
    [
        _basic_auth_headers("alice", "secret"),
        {"Authorization": "Bearer tok-alice"},
    ],
    ids=["basic", "bearer"],
)
async def test_i_discovery_005_authenticated_cup_returns_principal_href(
    backend: StoreBackend,
    allow_anonymous: bool,
    auth_headers: dict[str, str],
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-005: authenticated Basic/Bearer PROPFIND returns principal href or 403 on denied ACL."""
    async with _auth_discovery_bridge(
        backend, allow_anonymous=allow_anonymous
    ) as auth_bridge:
        await _seed_public_and_private_resources(auth_bridge)
        wk_resp = await auth_bridge.request(
            "PROPFIND",
            "/.well-known/caldav",
            headers={"Depth": "0", **XML_HEADERS, **auth_headers},
            body=_CURRENT_PRINCIPAL_PROPFIND,
        )
        assert (
            evaluate_raw(
                "current_user_principal_auth_enforcement",
                policy=spec_policy,
                operation={
                    "kind": "propfind_with_auth",
                    "target_kind": "well_known",
                    "requests_current_user_principal": True,
                    "auth_state": "authenticated",
                },
                response={
                    "status": wk_resp.status,
                    "location": wk_resp.header("Location"),
                },
            )
            == []
        )

        resp = await auth_bridge.request(
            "PROPFIND",
            "/",
            headers={"Depth": "0", **XML_HEADERS, **auth_headers},
            body=_CURRENT_PRINCIPAL_PROPFIND,
        )
        prop_status, prop = _find_prop(resp.body, "/", _DAV_CURRENT_USER_PRINCIPAL)
        hrefs = _extract_direct_href_texts(prop)
        assert (
            evaluate_raw(
                "current_user_principal_auth_enforcement",
                policy=spec_policy,
                operation={
                    "kind": "propfind_with_auth",
                    "target_kind": "endpoint",
                    "requests_current_user_principal": True,
                    "auth_state": "authenticated",
                    "acl_allows_read": True,
                },
                response={
                    "status": resp.status,
                    "prop_status": prop_status,
                    "child_tags": list(prop.child_tags),
                    "href": hrefs[0] if len(hrefs) == 1 else None,
                },
                after={"principal_urls": ["/principals/alice/"]},
            )
            == []
        )

        denied = await auth_bridge.request(
            "PROPFIND",
            "/bob-cal/",
            headers={"Depth": "0", **XML_HEADERS, **auth_headers},
            body=_CURRENT_PRINCIPAL_PROPFIND,
        )
        assert (
            evaluate_raw(
                "current_user_principal_auth_enforcement",
                policy=spec_policy,
                operation={
                    "kind": "propfind_with_auth",
                    "target_kind": "endpoint",
                    "requests_current_user_principal": True,
                    "auth_state": "authenticated",
                    "acl_allows_read": False,
                },
                response={"status": denied.status},
            )
            == []
        )


def _ms_xml(href: str, ok_body: str) -> web.Response:
    body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
        f"<d:response><d:href>{href}</d:href><d:propstat><d:prop>{ok_body}</d:prop>"
        "<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
        "</d:multistatus>"
    )
    return web.Response(status=207, text=body, content_type="application/xml")


@pytest.mark.spec_invariant("I-DISCOVERY-006")
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
async def test_i_discovery_006_client_preserves_propfind_depth_and_auth_across_redirects(
    status: int,
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-006: client preserves PROPFIND, Depth, and same-origin auth across 301/302/303/307/308."""
    hops: list[tuple[str, str | None, str | None, str]] = []

    async def handle_wk(request: web.Request) -> web.Response:
        hops.append(
            (
                request.method,
                request.headers.get("Depth"),
                request.headers.get("Authorization"),
                str(request.url),
            )
        )
        return web.Response(status=status, headers={"Location": "/dav/"})

    async def handle_dav(request: web.Request) -> web.Response:
        hops.append(
            (
                request.method,
                request.headers.get("Depth"),
                request.headers.get("Authorization"),
                str(request.url),
            )
        )
        return _ms_xml(
            "/dav/",
            "<d:current-user-principal><d:href>/principals/alice/</d:href></d:current-user-principal>",
        )

    async def handle_principal(request: web.Request) -> web.Response:
        hops.append(
            (
                request.method,
                request.headers.get("Depth"),
                request.headers.get("Authorization"),
                str(request.url),
            )
        )
        return web.Response(
            status=status, headers={"Location": "/principals/v2/alice/"}
        )

    async def handle_principal_v2(request: web.Request) -> web.Response:
        hops.append(
            (
                request.method,
                request.headers.get("Depth"),
                request.headers.get("Authorization"),
                str(request.url),
            )
        )
        return _ms_xml(
            "/principals/v2/alice/",
            "<c:calendar-home-set><d:href>/homes/alice/</d:href></c:calendar-home-set>",
        )

    async def handle_home(request: web.Request) -> web.Response:
        hops.append(
            (
                request.method,
                request.headers.get("Depth"),
                request.headers.get("Authorization"),
                str(request.url),
            )
        )
        return web.Response(status=status, headers={"Location": "v2/"})

    async def handle_home_v2(request: web.Request) -> web.Response:
        hops.append(
            (
                request.method,
                request.headers.get("Depth"),
                request.headers.get("Authorization"),
                str(request.url),
            )
        )
        return _ms_xml(
            "/homes/alice/v2/work/",
            "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>"
            "<d:displayname>Work</d:displayname>",
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/.well-known/caldav", handle_wk)
    app.router.add_route("PROPFIND", "/dav/", handle_dav)
    app.router.add_route("PROPFIND", "/principals/alice/", handle_principal)
    app.router.add_route("PROPFIND", "/principals/v2/alice/", handle_principal_v2)
    app.router.add_route("PROPFIND", "/homes/alice/", handle_home)
    app.router.add_route("PROPFIND", "/homes/alice/v2/", handle_home_v2)

    auth = BearerAuth("tok-123", require_tls=False)
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session, auth=auth) as client,
    ):
        base = str(server.make_url("")).rstrip("/")
        cals = await client.discover_calendars(base)
        assert (
            evaluate_raw(
                "client_discovery_redirect_semantics",
                policy=spec_policy,
                operation={
                    "kind": "follow_discovery_redirects",
                    "expected_methods": ["PROPFIND"] * 6,
                    "expected_depths": ["0", "0", "0", "0", "1", "1"],
                    "expected_target": f"{base}/homes/alice/v2/",
                    "expected_auth_headers": ["Bearer tok-123"] * 6,
                    "expected_result": [f"{base}/homes/alice/v2/work/"],
                },
                response={
                    "succeeded": True,
                    "observed_methods": [h[0] for h in hops],
                    "observed_depths": [h[1] for h in hops],
                    "followed_target": hops[-1][3] if hops else None,
                    "observed_auth_headers": [h[2] for h in hops],
                    "result": [c.url for c in cals],
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-DISCOVERY-006")
async def test_i_discovery_006_cross_origin_a_to_b_to_a_strips_auth_permanently(
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-006: cross-origin redirect strips Authorization and keeps it disabled on A -> B -> A."""
    hops: list[tuple[str, str | None, str | None, str]] = []
    b_app = web.Application()
    a_app = web.Application()
    a_final_url = ""

    async def handle_b(request: web.Request) -> web.Response:
        hops.append(
            (
                request.method,
                request.headers.get("Depth"),
                request.headers.get("Authorization"),
                str(request.url),
            )
        )
        return web.Response(status=302, headers={"Location": a_final_url})

    b_app.router.add_route("PROPFIND", "/bounce/", handle_b)

    async with TestServer(b_app) as b_server:
        b_url = str(b_server.make_url("/bounce/"))

        async def handle_wk(request: web.Request) -> web.Response:
            hops.append(
                (
                    request.method,
                    request.headers.get("Depth"),
                    request.headers.get("Authorization"),
                    str(request.url),
                )
            )
            return web.Response(status=301, headers={"Location": b_url})

        async def handle_back(request: web.Request) -> web.Response:
            hops.append(
                (
                    request.method,
                    request.headers.get("Depth"),
                    request.headers.get("Authorization"),
                    str(request.url),
                )
            )
            return _ms_xml(
                "/back/",
                "<d:current-user-principal><d:href>/principals/alice/</d:href></d:current-user-principal>",
            )

        a_app.router.add_route("PROPFIND", "/.well-known/caldav", handle_wk)
        a_app.router.add_route("PROPFIND", "/back/", handle_back)

        async with (
            TestServer(a_app) as a_server,
            TestClient(a_server) as test_client,
            CalDavClient(
                session=test_client.session,
                auth=BearerAuth("secret-tok", require_tls=False),
            ) as client,
        ):
            base = str(a_server.make_url("")).rstrip("/")
            a_final_url = f"{base}/back/"
            principal = await client.discover_principal(base)
            assert (
                evaluate_raw(
                    "client_discovery_redirect_semantics",
                    policy=spec_policy,
                    operation={
                        "kind": "follow_discovery_redirects",
                        "expected_methods": ["PROPFIND", "PROPFIND", "PROPFIND"],
                        "expected_depths": ["0", "0", "0"],
                        "expected_target": a_final_url,
                        "expected_auth_headers": ["Bearer secret-tok", None, None],
                        "expected_result": f"{base}/principals/alice/",
                    },
                    response={
                        "succeeded": True,
                        "observed_methods": [h[0] for h in hops],
                        "observed_depths": [h[1] for h in hops],
                        "followed_target": hops[-1][3] if hops else None,
                        "observed_auth_headers": [h[2] for h in hops],
                        "result": principal,
                    },
                )
                == []
            )


@pytest.mark.spec_invariant("I-DISCOVERY-006")
@pytest.mark.parametrize(
    "location_headers",
    [
        ["/loop/"],
        [],
        ["/a/", "/b/"],
        ["ftp://example.com/dav/"],
    ],
    ids=[
        "redirect-loop",
        "missing-location",
        "duplicate-location",
        "invalid-scheme",
    ],
)
async def test_i_discovery_006_rejects_unsafe_or_invalid_redirects(
    location_headers: list[str],
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-006: client rejects redirect loops, missing/duplicate Locations, and invalid schemes."""

    async def handle_target(request: web.Request) -> web.Response:
        resp = web.Response(status=307)
        for loc in location_headers:
            resp.headers.add("Location", loc)
        return resp

    app = web.Application()
    app.router.add_route("PROPFIND", "/loop/", handle_target)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(
            session=test_client.session,
            auth=BearerAuth("secret-tok", require_tls=False),
        ) as client,
    ):
        base = str(server.make_url("")).rstrip("/")
        raised = False
        try:
            await client.discover_principal(f"{base}/loop/")
        except CalDavError:
            raised = True

        assert (
            evaluate_raw(
                "client_discovery_redirect_semantics",
                policy=spec_policy,
                operation={"kind": "reject_unsafe_or_invalid_redirect"},
                response={
                    "rejected": raised,
                    "error_raised": raised,
                    "auth_sent_on_downgrade_or_cross_origin": False,
                },
            )
            == []
        )


def _create_localhost_ssl_contexts(
    tmp_path: Path,
) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """Create ephemeral server and verified client SSLContexts for 127.0.0.1."""
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ssl.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    client_ssl = ssl.create_default_context(cafile=str(cert_path))
    return server_ssl, client_ssl


@pytest.mark.spec_invariant("I-DISCOVERY-006")
async def test_i_discovery_006_rejects_https_downgrade(
    tmp_path: Path, spec_policy: PolicyConfig
) -> None:
    """I-DISCOVERY-006: client rejects direct and sticky HTTPS-to-HTTP redirect downgrades."""
    server_ssl, client_ssl = _create_localhost_ssl_contexts(tmp_path)
    downgrade_hits = 0

    async def handle_http_downgrade(request: web.Request) -> web.Response:
        nonlocal downgrade_hits
        downgrade_hits += 1
        return web.Response(status=200)

    tls_redirect_target = ""

    async def handle_http_upgrade(request: web.Request) -> web.Response:
        return web.Response(status=301, headers={"Location": tls_redirect_target})

    http_downgrade_target = ""

    async def handle_tls_downgrade(request: web.Request) -> web.Response:
        return web.Response(status=301, headers={"Location": http_downgrade_target})

    http_app = web.Application()
    http_app.router.add_route("PROPFIND", "/.well-known/caldav", handle_http_upgrade)
    http_app.router.add_route("PROPFIND", "/downgrade/", handle_http_downgrade)

    tls_app = web.Application()
    tls_app.router.add_route("PROPFIND", "/.well-known/caldav", handle_tls_downgrade)
    tls_app.router.add_route("PROPFIND", "/dav/", handle_tls_downgrade)

    tls_server = TestServer(tls_app)
    await tls_server.start_server(ssl=server_ssl)
    try:
        async with (
            TestServer(http_app) as http_server,
            aiohttp.ClientSession(
                connector=aiohttp.TCPConnector(ssl=client_ssl)
            ) as session,
            CalDavClient(
                session=session, auth=BearerAuth("secret-tok", require_tls=False)
            ) as client,
        ):
            http_downgrade_target = f"http://127.0.0.1:{http_server.port}/downgrade/"
            tls_redirect_target = f"https://127.0.0.1:{tls_server.port}/dav/"

            for start_url in (
                f"https://127.0.0.1:{tls_server.port}/",
                f"http://127.0.0.1:{http_server.port}/",
            ):
                raised = False
                try:
                    await client.discover_principal(start_url)
                except CalDavError:
                    raised = True
                assert (
                    evaluate_raw(
                        "client_discovery_redirect_semantics",
                        policy=spec_policy,
                        operation={"kind": "reject_unsafe_or_invalid_redirect"},
                        response={
                            "rejected": raised,
                            "error_raised": raised,
                            "auth_sent_on_downgrade_or_cross_origin": downgrade_hits
                            > 0,
                        },
                    )
                    == []
                )
    finally:
        await tls_server.close()


@pytest.mark.spec_invariant("I-DISCOVERY-006")
@pytest.mark.parametrize("wk_status", [404, 405])
async def test_i_discovery_006_well_known_404_405_fallback_to_root(
    wk_status: int,
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-006: client falls back to / when initial /.well-known/caldav returns 404 or 405."""
    probed: list[str] = []

    async def handle_wk(request: web.Request) -> web.Response:
        probed.append(request.path)
        return web.Response(status=wk_status)

    async def handle_root(request: web.Request) -> web.Response:
        probed.append(request.path)
        return _ms_xml(
            "/",
            "<d:current-user-principal><d:href>/principals/alice/</d:href></d:current-user-principal>",
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/.well-known/caldav", handle_wk)
    app.router.add_route("PROPFIND", "/", handle_root)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        base = str(server.make_url("")).rstrip("/")
        principal = await client.discover_principal(base)
        assert (
            evaluate_raw(
                "client_discovery_redirect_semantics",
                policy=spec_policy,
                operation={
                    "kind": "well_known_fallback",
                    "initial_status": wk_status,
                    "redirected_before_error": False,
                },
                response={
                    "probed_paths": probed,
                    "succeeded": principal == f"{base}/principals/alice/",
                    "error_kind": None,
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-DISCOVERY-006")
async def test_i_discovery_006_no_fallback_on_401(spec_policy: PolicyConfig) -> None:
    """I-DISCOVERY-006: client raises CalDavAuthError without falling back to / on 401."""
    probed: list[str] = []

    async def handle_wk(request: web.Request) -> web.Response:
        probed.append(request.path)
        return web.Response(
            status=401, headers={"WWW-Authenticate": 'Basic realm="CalDAV"'}
        )

    async def handle_root(request: web.Request) -> web.Response:
        probed.append(request.path)
        return web.Response(status=207)

    app = web.Application()
    app.router.add_route("PROPFIND", "/.well-known/caldav", handle_wk)
    app.router.add_route("PROPFIND", "/", handle_root)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        base = str(server.make_url("")).rstrip("/")
        error_kind: str | None = None
        try:
            await client.discover_principal(base)
        except CalDavAuthError:
            error_kind = "auth"

        assert (
            evaluate_raw(
                "client_discovery_redirect_semantics",
                policy=spec_policy,
                operation={
                    "kind": "well_known_fallback",
                    "initial_status": 401,
                    "redirected_before_error": False,
                },
                response={
                    "probed_paths": probed,
                    "succeeded": False,
                    "error_kind": error_kind,
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-DISCOVERY-006")
async def test_i_discovery_006_no_fallback_after_redirect_and_live_server_interop(
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-006: post-redirect 404 never falls back to /; loopback CalDavRouter interop succeeds."""
    probed: list[str] = []

    async def handle_wk(request: web.Request) -> web.Response:
        probed.append(request.path)
        return web.Response(status=301, headers={"Location": "/dav/"})

    async def handle_dav(request: web.Request) -> web.Response:
        probed.append(request.path)
        return web.Response(status=404)

    async def handle_root(request: web.Request) -> web.Response:
        probed.append(request.path)
        return web.Response(status=207)

    app = web.Application()
    app.router.add_route("PROPFIND", "/.well-known/caldav", handle_wk)
    app.router.add_route("PROPFIND", "/dav/", handle_dav)
    app.router.add_route("PROPFIND", "/", handle_root)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        base = str(server.make_url("")).rstrip("/")
        error_kind: str | None = None
        try:
            await client.discover_principal(base)
        except aiohttp.ClientResponseError:
            error_kind = "http"

        assert (
            evaluate_raw(
                "client_discovery_redirect_semantics",
                policy=spec_policy,
                operation={
                    "kind": "well_known_fallback",
                    "initial_status": 404,
                    "redirected_before_error": True,
                },
                response={
                    "probed_paths": probed,
                    "succeeded": False,
                    "error_kind": error_kind,
                },
            )
            == []
        )

    # Full loopback against CalDavRouter with allow_anonymous=True:
    # unauthenticated client gets 401; authenticated client follows /.well-known/caldav -> / -> calendars.
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/",
        email="mailto:alice@example.com",
        display_name="Alice",
    )
    store = MemoryStore()
    await store.create_collection("/cal", kind=CollectionKind.CALENDAR)
    principal_store = MemoryPrincipalStore(principals=[alice])
    server_app = create_app(
        store,
        principal_store=principal_store,
        auth=HttpAuthConfig(
            basic_verifier=dict_basic_verifier({"alice": "secret"}),
            allow_anonymous=True,
            require_tls_for_basic=False,
        ),
        owner_href=alice.principal_path,
    )
    try:
        async with (
            TestServer(server_app) as cal_server,
            TestClient(cal_server) as cal_test_client,
        ):
            cal_base = str(cal_server.make_url("")).rstrip("/")
            async with CalDavClient(session=cal_test_client.session) as anon_client:
                with pytest.raises(CalDavAuthError) as exc_info:
                    await anon_client.discover_principal(cal_base)
                assert exc_info.value.status == 401
            async with CalDavClient(
                session=cal_test_client.session,
                auth=BasicAuth("alice", "secret", require_tls=False),
            ) as alice_client:
                cals = await alice_client.discover_calendars(cal_base)
                assert cals == [CalendarInfo(url=f"{cal_base}/cal/", displayname="cal")]
    finally:
        await principal_store.close()
        await store.close()


def _split_dav_tokens(headers: Sequence[str]) -> list[str]:
    return [tok.strip() for hdr in headers for tok in hdr.split(",") if tok.strip()]


@pytest.mark.spec_invariant("I-DISCOVERY-007")
@pytest.mark.parametrize(
    "target",
    [
        "/",
        "/cal/",
        "/cal",
        "/cal/a.ics",
        "/ord/",
        "/calendars/alice/",
        "/principals/",
        "/principals/alice/",
        "/principals/alice",
        "/missing/",
        "/missing",
        "/cal/missing.ics",
    ],
)
async def test_i_discovery_007_options_advertises_calendar_access(
    multi_user_bridge: CalDavWireBridge,
    target: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-007: OPTIONS advertises calendar-access and access-control across resource kinds."""
    alice = user_headers("alice")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/cal/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/a.ics",
            headers={**alice, **ICS_HEADERS},
            body=_SAMPLE_EVENT_ICS,
        )
    ).status == 201
    assert (
        await multi_user_bridge.request("MKCOL", "/ord/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request("MKCOL", "/calendars/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request("MKCOL", "/calendars/alice/", headers=alice)
    ).status == 201

    resp = await multi_user_bridge.request("OPTIONS", target, headers=alice)
    assert (
        evaluate_raw(
            "options_calendar_access_advertisement",
            policy=spec_policy,
            operation={"kind": "options_calendar_access"},
            response={
                "status": resp.status,
                "dav_tokens": _split_dav_tokens(resp.headers_all("DAV")),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-DISCOVERY-007")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    "target",
    [
        "/dav",
        "/dav/",
        "/dav/cal/",
        "/dav/cal/a.ics",
        "/dav/ord/",
        "/dav/calendars/alice/",
        "/dav/principals/alice/",
        "/dav/missing/",
    ],
)
async def test_i_discovery_007_options_calendar_access_subapp_base_path(
    backend: StoreBackend,
    target: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-007: OPTIONS advertises calendar-access under a base_path='/dav' subapp mount."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/calendars/alice/",
        email="mailto:alice@example.com",
        display_name="Alice",
    )
    principal_store = MemoryPrincipalStore(principals=[alice])
    subapp = CalDavRouter(
        store,
        principal_store=principal_store,
        default_user="alice",
        owner_href=alice.principal_path,
        base_path="/dav",
    ).create_app()
    parent = web.Application()
    parent.add_subapp("/dav", subapp)
    try:
        async with CalDavWireBridge(app=parent) as sub_bridge:
            assert (await sub_bridge.request("MKCALENDAR", "/dav/cal/")).status == 201
            assert (
                await sub_bridge.request(
                    "PUT",
                    "/dav/cal/a.ics",
                    headers=ICS_HEADERS,
                    body=_SAMPLE_EVENT_ICS,
                )
            ).status == 201
            assert (await sub_bridge.request("MKCOL", "/dav/ord/")).status == 201
            assert (await sub_bridge.request("MKCOL", "/dav/calendars/")).status == 201
            assert (
                await sub_bridge.request("MKCOL", "/dav/calendars/alice/")
            ).status == 201
            resp = await sub_bridge.request("OPTIONS", target)
            assert (
                evaluate_raw(
                    "options_calendar_access_advertisement",
                    policy=spec_policy,
                    operation={"kind": "options_calendar_access"},
                    response={
                        "status": resp.status,
                        "dav_tokens": _split_dav_tokens(resp.headers_all("DAV")),
                    },
                )
                == []
            )
    finally:
        await principal_store.close()
        await store.close()


def _alice_router(*, auth: HttpAuthConfig | None = None) -> CalDavRouter:
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/",
        email="mailto:alice@example.com",
        display_name="Alice",
    )
    return CalDavRouter(
        MemoryStore(),
        principal_store=MemoryPrincipalStore(principals=[alice]),
        auth=auth,
        default_user=None if auth is not None else "alice",
        owner_href=alice.principal_path,
    )


@pytest.mark.spec_invariant("I-DISCOVERY-007")
async def test_i_discovery_007_options_star_raw_http(
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-007: raw TCP OPTIONS * HTTP/1.1 advertises calendar-access and access-control."""
    app = _alice_router().create_app()
    async with TestServer(app) as server:
        reader, writer = await asyncio.open_connection(server.host, server.port)
        try:
            writer.write(
                b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            await writer.drain()
            raw = (await reader.read()).decode("utf-8", errors="replace")
        finally:
            writer.close()
            await writer.wait_closed()
    head, *_ = raw.split("\r\n\r\n", 1)
    lines = head.split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    dav_headers = [
        line.split(":", 1)[1].strip()
        for line in lines[1:]
        if line.lower().startswith("dav:")
    ]
    assert (
        evaluate_raw(
            "options_calendar_access_advertisement",
            policy=spec_policy,
            operation={"kind": "options_calendar_access"},
            response={
                "status": status,
                "dav_tokens": _split_dav_tokens(dav_headers),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-DISCOVERY-007")
async def test_i_discovery_007_options_star_invalid_auth_returns_401() -> None:
    """I-DISCOVERY-007: raw TCP OPTIONS * with invalid Authorization returns 401 before dispatch."""
    auth = HttpAuthConfig(
        bearer_verifier=dict_bearer_verifier({"tok-alice": "alice"}),
        allow_anonymous=True,
    )
    app = _alice_router(auth=auth).create_app()
    async with TestServer(app) as server:
        reader, writer = await asyncio.open_connection(server.host, server.port)
        try:
            writer.write(
                b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\n"
                b"Authorization: Bearer wrong\r\nConnection: close\r\n\r\n"
            )
            await writer.drain()
            raw = (await reader.read()).decode("utf-8", errors="replace")
        finally:
            writer.close()
            await writer.wait_closed()
    assert raw.startswith("HTTP/1.1 401 Unauthorized")


@pytest.mark.spec_invariant("I-DISCOVERY-007")
async def test_i_discovery_007_options_star_asgi(
    spec_policy: PolicyConfig,
) -> None:
    """I-DISCOVERY-007: ASGI OPTIONS * advertises calendar-access and access-control."""
    asgi_app = _alice_router().create_asgi_app()
    status = 0
    headers: list[tuple[bytes, bytes]] = []

    async def receive() -> AsgiMessage:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(msg: AsgiMessage) -> None:
        nonlocal status, headers
        if msg["type"] == "http.response.start":
            status = int(str(msg["status"]))
            raw_headers = msg.get("headers")
            assert isinstance(raw_headers, list)
            headers = raw_headers

    try:
        await asgi_app(
            {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "OPTIONS",
                "scheme": "http",
                "path": "*",
                "raw_path": b"*",
                "query_string": b"",
                "root_path": "",
                "headers": [(b"host", b"localhost")],
            },
            receive,
            send,
        )
    finally:
        await asgi_app.cleanup()
    dav_headers = [
        val.decode("latin-1") for name, val in headers if name.lower() == b"dav"
    ]
    assert (
        evaluate_raw(
            "options_calendar_access_advertisement",
            policy=spec_policy,
            operation={"kind": "options_calendar_access"},
            response={
                "status": status,
                "dav_tokens": _split_dav_tokens(dav_headers),
            },
        )
        == []
    )
