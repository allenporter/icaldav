"""Live wire compliance suite for `I-DISCOVERY-001`..`I-DISCOVERY-004` (RFC 6764, 5397, 4791)."""

from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from icaldav.client.client import CalDavClient

from .caldav_bridge import (
    CalDavWireBridge,
    VerbatimProperty,
    parse_multistatus_verbatim,
)
from .invariant_registry import evaluate_raw
from .oracle_policy import (
    ICALDAV_SERVER_POLICY,
    PolicyConfig,
    WellKnownAuthMode,
)
from .wire_helpers import XML_HEADERS, require_http_status_code, user_headers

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
                "method": "GET",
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
            policy=ICALDAV_SERVER_POLICY,
            operation={
                "kind": "well_known_request",
                "method": "PROPFIND",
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
) -> None:
    """I-DISCOVERY-001: OPTIONS /.well-known/caldav (with or without trailing slash) redirects."""
    resp = await bridge.request("OPTIONS", path)
    assert (
        evaluate_raw(
            "well_known_caldav_redirect",
            policy=ICALDAV_SERVER_POLICY,
            operation={
                "kind": "well_known_request",
                "method": "OPTIONS",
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
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "kind": "client_redirect",
                    "redirect_status": status,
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
async def test_i_discovery_002_authenticated_current_user_principal(
    multi_user_bridge: CalDavWireBridge,
) -> None:
    """I-DISCOVERY-002: authenticated PROPFIND returns DAV:href matching principal-URL."""
    resp = await multi_user_bridge.request(
        "PROPFIND",
        "/",
        headers={"Depth": "0", **XML_HEADERS, **user_headers("alice")},
        body=_CURRENT_PRINCIPAL_PROPFIND,
    )
    prop_status, prop = _find_prop(resp.body, "/", _DAV_CURRENT_USER_PRINCIPAL)
    hrefs = _extract_direct_href_texts(prop)
    href = hrefs[0] if len(hrefs) == 1 else None

    principal_resp = await multi_user_bridge.request(
        "PROPFIND",
        href or "/principals/alice/",
        headers={"Depth": "0", **XML_HEADERS, **user_headers("alice")},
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
            policy=ICALDAV_SERVER_POLICY,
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
    multi_user_bridge: CalDavWireBridge,
) -> None:
    """I-DISCOVERY-002: anonymous PROPFIND on publicly readable resource returns <DAV:unauthenticated/>."""
    # Grant DAV:read to DAV:unauthenticated on /cal/ so unauthenticated PROPFIND returns 207.
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=user_headers("alice")
        )
    ).status == 201
    acl_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:"><D:ace>'
        b"<D:principal><D:unauthenticated/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant>"
        b"</D:ace></D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/",
            headers={**XML_HEADERS, **user_headers("alice")},
            body=acl_body,
        )
    ).status == 200

    resp = await multi_user_bridge.request(
        "PROPFIND",
        "/cal/",
        headers={"Depth": "0", **XML_HEADERS},
        body=_CURRENT_PRINCIPAL_PROPFIND,
    )
    prop_status, prop = _find_prop(resp.body, "/cal/", _DAV_CURRENT_USER_PRINCIPAL)
    assert (
        evaluate_raw(
            "current_user_principal_semantics",
            policy=ICALDAV_SERVER_POLICY,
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
        _find_prop(resp.body, "/cal", _DAV_CURRENT_USER_PRINCIPAL)[0]
        if resp.status == 207
        else None
    )
    assert (
        evaluate_raw(
            "current_user_principal_semantics",
            policy=ICALDAV_SERVER_POLICY,
            operation={"kind": "proppatch_protected"},
            response={"status": resp.status, "prop_status": prop_status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-DISCOVERY-003")
async def test_i_discovery_003_principal_calendar_home_set(
    multi_user_bridge: CalDavWireBridge,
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
            policy=ICALDAV_SERVER_POLICY,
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
            policy=ICALDAV_SERVER_POLICY,
            operation={"kind": "allprop_home_set"},
            response={"status": resp.status, "returned_prop_tags": returned_tags},
        )
        == []
    )


@pytest.mark.spec_invariant("I-DISCOVERY-003")
async def test_i_discovery_003_calendar_and_ordinary_resourcetype(
    bridge: CalDavWireBridge,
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
            policy=ICALDAV_SERVER_POLICY,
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
            policy=ICALDAV_SERVER_POLICY,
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
                    policy=ICALDAV_SERVER_POLICY,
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
                policy=ICALDAV_SERVER_POLICY,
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
                policy=ICALDAV_SERVER_POLICY,
                operation={"kind": "nested_calendar_forbidden"},
                response={"status": nested.status},
                after={"exists": nested_path in member_hrefs},
            )
            == []
        )


@pytest.mark.spec_invariant("I-DISCOVERY-004")
async def test_i_discovery_004_principal_resourcetype_and_multi_user(
    multi_user_bridge: CalDavWireBridge,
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
            policy=ICALDAV_SERVER_POLICY,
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
            policy=ICALDAV_SERVER_POLICY,
            operation={"kind": "nested_calendar_forbidden"},
            response={"status": nested_bob.status},
            after={"exists": False},
        )
        == []
    )
