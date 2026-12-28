"""Live wire compliance suite for `I-ACL-001`, `I-ACL-002`, `I-ACL-005`, and `I-ACL-008` (RFC 3744 §3.12, §4.2, §5, §7.2, §9.4; RFC 4791 §6.1.1).

Runs clean-room RFC 3744 ACL discovery & live-property invariants against `CalDavRouter`
over real HTTP via the zero-fixup `CalDavWireBridge` on both `memory` and `sqlite` backends.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest
from aiohttp import ClientResponseError, web
from aiohttp.test_utils import TestClient, TestServer
from aiohttp.typedefs import Handler

from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import CalDavAuthError
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarStore, PrincipalInfo
from icaldav.xml.propfind import PropfindItem

from ..caldav_bridge import CalDavWireBridge
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import BACKENDS, ICS_HEADERS, XML_HEADERS, user_headers
from ..wire_helpers import extract_props_and_statuses as _extract_props_and_statuses

_EXPLICIT_ACL_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:">'
    b"<D:prop>"
    b"<D:owner/>"
    b"<D:group/>"
    b"<D:supported-privilege-set/>"
    b"<D:current-user-privilege-set/>"
    b"<D:acl/>"
    b"<D:acl-restrictions/>"
    b"<D:inherited-acl-set/>"
    b"<D:principal-collection-set/>"
    b"</D:prop>"
    b"</D:propfind>"
)

_ALLPROP_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
)


@pytest.mark.spec_invariant("I-ACL-002")
async def test_control_owner_present(bridge: CalDavWireBridge) -> None:
    """Passing control: explicit PROPFIND for DAV:owner on calendar returns 200 OK."""
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:owner/></D:prop></D:propfind>'
    )
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    resp = await bridge.request(
        "PROPFIND", "/cal/", headers={**XML_HEADERS, "Depth": "0"}, body=body
    )
    assert resp.status == 207
    statuses, _ = _extract_props_and_statuses(resp.body)
    assert statuses.get("{DAV:}owner") == 200


@pytest.mark.parametrize(
    "prop_xml",
    [
        b"<D:owner><D:href>/principals/other/</D:href></D:owner>",
        b"<D:group><D:href>/principals/grp/</D:href></D:group>",
        b"<D:supported-privilege-set/>",
        b"<D:current-user-privilege-set/>",
        b"<D:acl/>",
        b"<D:acl-restrictions/>",
        b"<D:inherited-acl-set/>",
        b"<D:principal-collection-set/>",
    ],
)
@pytest.mark.spec_invariant("I-ACL-002")
async def test_control_proppatch_all_acl_props_protected(
    bridge: CalDavWireBridge, prop_xml: bytes
) -> None:
    """Passing control: PROPPATCH on every Section 5 ACL property returns 403."""
    patch = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:">'
        b"<D:set><D:prop>" + prop_xml + b"</D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    resp = await bridge.request("PROPPATCH", "/cal/", headers=XML_HEADERS, body=patch)
    assert resp.status == 207
    statuses, _ = _extract_props_and_statuses(resp.body)
    assert list(statuses.values()) == [403]


@pytest.mark.spec_invariant("I-ACL-002")
@pytest.mark.parametrize("target", ["/", "/principals/user/", "/cal/ev.ics"])
async def test_i_acl_002_explicit_acl_props_on_non_calendar_targets(
    bridge: CalDavWireBridge,
    target: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-002: Root, principal, and calendar object resources also expose all Section 5 ACL props."""
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:acl-res-1\r\nDTSTAMP:20260101T000000Z\r\n"
        b"DTSTART:20260104T150000Z\r\nDTEND:20260104T160000Z\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    if target == "/cal/ev.ics":
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        assert (
            await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics)
        ).status == 201
    resp = await bridge.request(
        "PROPFIND",
        target,
        headers={**XML_HEADERS, "Depth": "0"},
        body=_EXPLICIT_ACL_PROPFIND,
    )
    statuses, xml_by_tag = _extract_props_and_statuses(resp.body)
    violations = evaluate_raw(
        "acl_live_properties_and_discovery",
        policy=spec_policy,
        operation={"kind": "explicit_props"},
        response={
            "status": resp.status,
            "prop_statuses": statuses,
            "prop_xml": xml_by_tag,
        },
    )
    assert violations == []


@pytest.mark.spec_invariant("I-ACL-001")
async def test_i_acl_001_supported_privilege_set_tree(
    bridge: CalDavWireBridge, spec_policy: PolicyConfig
) -> None:
    """I-ACL-001: DAV:supported-privilege-set obeys §3.12 aggregation and includes CALDAV:read-free-busy."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    resp = await bridge.request(
        "PROPFIND",
        "/cal/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_EXPLICIT_ACL_PROPFIND,
    )
    assert resp.status == 207
    _, xml_by_tag = _extract_props_and_statuses(resp.body)
    violations = evaluate_raw(
        "acl_privilege_tree_and_current_user_set",
        policy=spec_policy,
        operation={"kind": "privilege_tree"},
        response={
            "supported_privilege_set_xml": xml_by_tag.get(
                "{DAV:}supported-privilege-set"
            )
        },
    )
    assert violations == []


@pytest.mark.spec_invariant("I-ACL-001")
async def test_i_acl_001_current_user_privilege_set_format(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-001: DAV:current-user-privilege-set lists each privilege in its own <DAV:privilege>."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    resp = await bridge.request(
        "PROPFIND",
        "/cal/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_EXPLICIT_ACL_PROPFIND,
    )
    assert resp.status == 207
    _, xml_by_tag = _extract_props_and_statuses(resp.body)
    violations = evaluate_raw(
        "acl_privilege_tree_and_current_user_set",
        policy=spec_policy,
        operation={"kind": "current_user_privileges"},
        response={
            "supported_privilege_set_xml": xml_by_tag.get(
                "{DAV:}supported-privilege-set"
            ),
            "current_user_privilege_set_xml": xml_by_tag.get(
                "{DAV:}current-user-privilege-set"
            ),
        },
    )
    assert violations == []


@pytest.mark.spec_invariant("I-ACL-002")
async def test_i_acl_002_explicit_acl_live_properties(
    bridge: CalDavWireBridge, spec_policy: PolicyConfig
) -> None:
    """I-ACL-002: Explicit PROPFIND returns 200 OK with valid XML for Section 5 ACL properties."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    resp = await bridge.request(
        "PROPFIND",
        "/cal/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_EXPLICIT_ACL_PROPFIND,
    )
    statuses, xml_by_tag = _extract_props_and_statuses(resp.body)
    violations = evaluate_raw(
        "acl_live_properties_and_discovery",
        policy=spec_policy,
        operation={"kind": "explicit_props"},
        response={
            "status": resp.status,
            "prop_statuses": statuses,
            "prop_xml": xml_by_tag,
        },
    )
    assert violations == []


@pytest.mark.spec_invariant("I-ACL-002")
async def test_i_acl_002_allprop_excludes_acl_properties(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-002: PROPFIND DAV:allprop excludes Section 5 ACL properties under AclAllpropMode.EXCLUDE."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    resp = await bridge.request(
        "PROPFIND",
        "/cal/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_ALLPROP_PROPFIND,
    )
    statuses, _ = _extract_props_and_statuses(resp.body)
    returned_props = list(statuses.keys())
    violations = evaluate_raw(
        "acl_live_properties_and_discovery",
        policy=spec_policy,
        operation={"kind": "allprop"},
        response={"status": resp.status, "returned_props": returned_props},
    )
    assert violations == []


@pytest.mark.spec_invariant("I-ACL-002")
async def test_i_acl_002_options_advertises_access_control(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-002: OPTIONS DAV response header includes 'access-control' token."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    resp = await bridge.request("OPTIONS", "/cal/")
    dav_tokens = [
        tok.strip()
        for hdr in resp.headers_all("DAV")
        for tok in hdr.split(",")
        if tok.strip()
    ]
    violations = evaluate_raw(
        "acl_live_properties_and_discovery",
        policy=spec_policy,
        operation={"kind": "options"},
        response={"status": resp.status, "dav_tokens": dav_tokens},
    )
    assert violations == []


_PRINCIPAL_URL_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:principal-URL/></D:prop></D:propfind>'
)

_PRINCIPAL_URL_PROPPATCH_SET = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propertyupdate xmlns:D="DAV:">'
    b"<D:set><D:prop>"
    b"<D:principal-URL><D:href>/principals/hijack/</D:href></D:principal-URL>"
    b"</D:prop></D:set>"
    b"</D:propertyupdate>"
)

_PRINCIPAL_URL_PROPPATCH_REMOVE = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propertyupdate xmlns:D="DAV:">'
    b"<D:remove><D:prop><D:principal-URL/></D:prop></D:remove>"
    b"</D:propertyupdate>"
)


@pytest.mark.spec_invariant("I-ACL-005")
@pytest.mark.parametrize(
    "target_principal",
    ["/principals/alice/", "/principals/bob/"],
    ids=["alice-own", "alice-reads-bob"],
)
async def test_i_acl_005_principal_url_explicit_propfind_owner(
    multi_user_bridge: CalDavWireBridge,
    target_principal: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-005: Explicit PROPFIND on principal returns DAV:principal-URL matching the target principal."""
    resp = await multi_user_bridge.request(
        "PROPFIND",
        target_principal,
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_PRINCIPAL_URL_PROPFIND,
    )
    statuses, xml_by_tag = _extract_props_and_statuses(resp.body)
    assert (
        evaluate_raw(
            "acl_principal_url_property",
            policy=spec_policy,
            operation={"kind": "explicit_propfind", "expected_href": target_principal},
            response={
                "status": resp.status,
                "prop_status": statuses.get("{DAV:}principal-URL"),
                "principal_url_xml": xml_by_tag.get("{DAV:}principal-URL"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-005")
async def test_i_acl_005_principal_url_non_owner_acl_grant(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-005: Non-owner is denied before grant and receives valid DAV:principal-URL after DAV:read grant."""
    denied = await multi_user_bridge.request(
        "PROPFIND",
        "/principals/bob/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("bob")},
        body=_PRINCIPAL_URL_PROPFIND,
    )
    assert denied.status == 403

    grant_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:"><D:ace>'
        b"<D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant>"
        b"</D:ace></D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/principals/bob/",
            headers={**XML_HEADERS, **user_headers("alice")},
            body=grant_body,
        )
    ).status == 200

    resp = await multi_user_bridge.request(
        "PROPFIND",
        "/principals/bob/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("bob")},
        body=_PRINCIPAL_URL_PROPFIND,
    )
    statuses, xml_by_tag = _extract_props_and_statuses(resp.body)
    assert (
        evaluate_raw(
            "acl_principal_url_property",
            policy=spec_policy,
            operation={
                "kind": "explicit_propfind",
                "expected_href": "/principals/bob/",
            },
            response={
                "status": resp.status,
                "prop_status": statuses.get("{DAV:}principal-URL"),
                "principal_url_xml": xml_by_tag.get("{DAV:}principal-URL"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-005")
async def test_i_acl_005_principal_url_allprop(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-005: PROPFIND DAV:allprop on principal honors PrincipalPropsAllpropMode."""
    resp = await multi_user_bridge.request(
        "PROPFIND",
        "/principals/alice/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_ALLPROP_PROPFIND,
    )
    statuses, _ = _extract_props_and_statuses(resp.body)
    assert (
        evaluate_raw(
            "acl_principal_url_property",
            policy=spec_policy,
            operation={"kind": "allprop"},
            response={"status": resp.status, "returned_props": list(statuses.keys())},
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-005")
async def test_i_acl_005_principal_url_unauthenticated_access(
    multi_user_bridge: CalDavWireBridge,
) -> None:
    """I-ACL-005: Unauthenticated PROPFIND on /principals/alice/ is denied (403) without leaking principal-URL."""
    resp = await multi_user_bridge.request(
        "PROPFIND",
        "/principals/alice/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_PRINCIPAL_URL_PROPFIND,
    )
    assert resp.status == 403
    assert b"principal-URL" not in resp.body


@pytest.mark.spec_invariant("I-ACL-005")
@pytest.mark.parametrize(
    "patch_body",
    [_PRINCIPAL_URL_PROPPATCH_SET, _PRINCIPAL_URL_PROPPATCH_REMOVE],
    ids=["set", "remove"],
)
async def test_i_acl_005_principal_url_proppatch_protected_on_principal(
    multi_user_bridge: CalDavWireBridge,
    patch_body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-005: PROPPATCH set/remove on DAV:principal-URL on a principal is rejected and leaves it unchanged."""
    patch_resp = await multi_user_bridge.request(
        "PROPPATCH",
        "/principals/alice/",
        headers={**XML_HEADERS, **user_headers("alice")},
        body=patch_body,
    )
    prop_status = (
        _extract_props_and_statuses(patch_resp.body)[0].get("{DAV:}principal-URL")
        if patch_resp.status == 207
        else None
    )
    after_resp = await multi_user_bridge.request(
        "PROPFIND",
        "/principals/alice/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_PRINCIPAL_URL_PROPFIND,
    )
    assert after_resp.status == 207
    _, after_xml = _extract_props_and_statuses(after_resp.body)
    after_href = ET.fromstring(after_xml["{DAV:}principal-URL"]).findtext("{DAV:}href")
    assert (
        evaluate_raw(
            "acl_principal_url_property",
            policy=spec_policy,
            before={"principal_url": "/principals/alice/"},
            operation={"kind": "proppatch_protected"},
            response={"status": patch_resp.status, "prop_status": prop_status},
            after={"principal_url": after_href},
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-005")
@pytest.mark.parametrize(
    "patch_body",
    [_PRINCIPAL_URL_PROPPATCH_SET, _PRINCIPAL_URL_PROPPATCH_REMOVE],
    ids=["set", "remove"],
)
async def test_i_acl_005_principal_url_proppatch_protected_on_calendar(
    multi_user_bridge: CalDavWireBridge,
    patch_body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-005: PROPPATCH set/remove on DAV:principal-URL on a calendar collection is rejected with 207/403."""
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=user_headers("alice")
        )
    ).status == 201
    patch_resp = await multi_user_bridge.request(
        "PROPPATCH",
        "/cal/",
        headers={**XML_HEADERS, **user_headers("alice")},
        body=patch_body,
    )
    prop_status = (
        _extract_props_and_statuses(patch_resp.body)[0].get("{DAV:}principal-URL")
        if patch_resp.status == 207
        else None
    )
    assert (
        evaluate_raw(
            "acl_principal_url_property",
            policy=spec_policy,
            operation={"kind": "proppatch_protected", "is_principal": False},
            response={"status": patch_resp.status, "prop_status": prop_status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-005")
async def test_i_acl_005_unmapped_principal_returns_404(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-005: PROPFIND on an unmapped principal URL returns 404 Not Found."""
    resp = await multi_user_bridge.request(
        "PROPFIND",
        "/principals/nonexistent/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_PRINCIPAL_URL_PROPFIND,
    )
    assert (
        evaluate_raw(
            "acl_principal_url_property",
            policy=spec_policy,
            operation={"kind": "unmapped_principal"},
            response={"status": resp.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-005")
async def test_i_acl_005_principal_url_identifies_principal_in_acl_request(
    multi_user_bridge: CalDavWireBridge,
) -> None:
    """I-ACL-005 (RFC 3744 §4.2): DAV:principal-URL href can be used directly in an ACL request."""
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/shared/", headers=user_headers("alice")
        )
    ).status == 201
    # Bob initially denied on alice's calendar
    denied = await multi_user_bridge.request(
        "PROPFIND",
        "/shared/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("bob")},
        body=_PRINCIPAL_URL_PROPFIND,
    )
    assert denied.status == 403

    # Fetch bob's DAV:principal-URL and use that exact href in an ACL grant
    bob_prop = await multi_user_bridge.request(
        "PROPFIND",
        "/principals/bob/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_PRINCIPAL_URL_PROPFIND,
    )
    assert bob_prop.status == 207
    _, bob_xml = _extract_props_and_statuses(bob_prop.body)
    bob_href = ET.fromstring(bob_xml["{DAV:}principal-URL"]).findtext("{DAV:}href")
    assert bob_href == "/principals/bob/"

    acl_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:acl xmlns:D="DAV:"><D:ace>'
        f"<D:principal><D:href>{bob_href}</D:href></D:principal>"
        "<D:grant><D:privilege><D:read/></D:privilege></D:grant>"
        "</D:ace></D:acl>"
    ).encode()
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/shared/",
            headers={**XML_HEADERS, **user_headers("alice")},
            body=acl_body,
        )
    ).status == 200

    # Bob can now read /shared/
    allowed = await multi_user_bridge.request(
        "PROPFIND",
        "/shared/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("bob")},
        body=_PRINCIPAL_URL_PROPFIND,
    )
    assert allowed.status == 207


def _propfind_items_to_entries(items: list[PropfindItem]) -> list[dict[str, object]]:
    """Serialize `PropfindItem` 200 OK propstats only for I-ACL-008 verification."""
    entries: list[dict[str, object]] = []
    for item in items:
        ok_props: dict[str, str] = {}
        for ps in item.propstats:
            if ps.status_code != 200:
                continue
            for tag, val in ps.properties.items():
                ok_props[f"{{{tag.namespace}}}{tag.name}"] = str(val)
        entries.append({"href": item.href, "ok_props": ok_props})
    return entries


@pytest.mark.spec_invariant("I-ACL-008")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("query_match", ["alice", "nonexistent"])
async def test_i_acl_008_client_principal_search_live_backends(
    backend: str,
    query_match: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-008: CalDavClient.principal_property_search against real router backends."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    principals = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/",
                email="mailto:alice@example.com",
                display_name="Alice",
            ),
            PrincipalInfo(
                user_id="bob",
                principal_path="/principals/bob/",
                calendar_home_path="/",
                email="mailto:bob@example.com",
                display_name="Bob",
            ),
        ]
    )
    captured: list[dict[str, object]] = []

    @web.middleware
    async def capture_wire(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        req_body = await request.read()
        resp = await handler(request)
        assert isinstance(resp, web.Response)
        captured.append(
            {
                "method": request.method,
                "depth": request.headers.get("Depth"),
                "request_body": req_body,
                "status": resp.status,
                "response_body": resp.body,
            }
        )
        return resp

    app = create_app(store, principal_store=principals, default_user="alice")
    app.middlewares.append(capture_wire)
    try:
        async with (
            TestServer(app) as server,
            TestClient(server) as test_client,
            CalDavClient(session=test_client.session) as client,
        ):
            items = await client.principal_property_search(
                url=str(server.make_url("/")),
                match=query_match,
            )
    finally:
        await principals.close()
        await store.close()

    assert len(captured) == 1
    wire = captured[0]
    assert (
        evaluate_raw(
            "acl_client_principal_property_search",
            policy=spec_policy,
            operation={
                "method": wire["method"],
                "depth": wire["depth"],
                "expected_prop_tag": "{DAV:}displayname",
                "expected_match": query_match,
                "request_body": wire["request_body"],
            },
            response={
                "server_status": wire["status"],
                "error_kind": None,
                "server_response_xml": wire["response_body"],
                "returned_entries": _propfind_items_to_entries(items),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-008")
async def test_i_acl_008_client_principal_search_custom_ns_and_mixed_propstats(
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-008: custom namespace property search keeps 200 props separate from 403 props."""
    raw_resp = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:multistatus xmlns:D="DAV:" xmlns:E="http://example.com/ns/">'
        b"<D:response><D:href>/principals/jdoe/</D:href>"
        b"<D:propstat><D:prop><D:displayname>Jane Doe</D:displayname></D:prop>"
        b"<D:status>HTTP/1.1 200 OK</D:status></D:propstat>"
        b"<D:propstat><D:prop><E:salary>100</E:salary></D:prop>"
        b"<D:status>HTTP/1.1 403 Forbidden</D:status></D:propstat>"
        b"</D:response></D:multistatus>"
    )
    captured: dict[str, object] = {}

    async def handle_report(request: web.Request) -> web.Response:
        captured["method"] = request.method
        captured["depth"] = request.headers.get("Depth")
        captured["request_body"] = await request.read()
        return web.Response(status=207, body=raw_resp, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/principals/", handle_report)
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        items = await client.principal_property_search(
            url=str(server.make_url("/principals/")),
            match="Sales",
            prop_tag="{http://example.com/ns/}title",
        )

    assert (
        evaluate_raw(
            "acl_client_principal_property_search",
            policy=spec_policy,
            operation={
                "method": captured["method"],
                "depth": captured["depth"],
                "expected_prop_tag": "{http://example.com/ns/}title",
                "expected_match": "Sales",
                "request_body": captured["request_body"],
            },
            response={
                "server_status": 207,
                "error_kind": None,
                "server_response_xml": raw_resp,
                "returned_entries": _propfind_items_to_entries(items),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-008")
@pytest.mark.parametrize(
    ("status", "expected_error_kind"),
    [
        (401, "auth_error"),
        (403, "auth_error"),
        (200, "http_error"),
        (400, "http_error"),
        (404, "http_error"),
        (500, "http_error"),
    ],
)
async def test_i_acl_008_client_principal_search_error_statuses(
    status: int,
    expected_error_kind: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-008: auth and non-207 responses surface errors instead of returning []."""
    captured: dict[str, object] = {}

    async def handle_report(request: web.Request) -> web.Response:
        captured["method"] = request.method
        captured["depth"] = request.headers.get("Depth")
        captured["request_body"] = await request.read()
        return web.Response(status=status, text="error")

    app = web.Application()
    app.router.add_route("REPORT", "/principals/", handle_report)
    error_kind: str | None = None
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        try:
            await client.principal_property_search(
                url=str(server.make_url("/principals/")),
                match="alice",
            )
        except CalDavAuthError:
            error_kind = "auth_error"
        except ClientResponseError:
            error_kind = "http_error"

    assert error_kind == expected_error_kind
    assert (
        evaluate_raw(
            "acl_client_principal_property_search",
            policy=spec_policy,
            operation={
                "method": captured["method"],
                "depth": captured["depth"],
                "expected_prop_tag": "{DAV:}displayname",
                "expected_match": "alice",
                "request_body": captured["request_body"],
            },
            response={
                "server_status": status,
                "error_kind": error_kind,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-020")
@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    ("user_id", "raw_display_name", "expected_displayname"),
    [
        ("alice", "Alice Example", "Alice Example"),
        ("dave", "  Dave  ", "Dave"),
        ("bob", None, "bob"),
        ("carol", "   ", "carol"),
    ],
    ids=["explicit", "trimmed-whitespace", "none-fallback", "whitespace-fallback"],
)
async def test_i_acl_020_principal_core_props_and_search_parity(
    backend: str,
    user_id: str,
    raw_display_name: str | None,
    expected_displayname: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-020: Principals report DAV:principal, non-empty DAV:displayname, and search parity."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    principal_path = f"/principals/{user_id}/"
    principals = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id=user_id,
                principal_path=principal_path,
                calendar_home_path="/",
                email=f"mailto:{user_id}@example.com",
                display_name=raw_display_name,
            )
        ]
    )
    app = create_app(store, principal_store=principals, default_user=user_id)
    pf_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/><D:displayname/></D:prop></D:propfind>'
    )
    search_body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:principal-property-search xmlns:D="DAV:">'
        "<D:property-search><D:prop><D:displayname/></D:prop>"
        f"<D:match>{expected_displayname}</D:match></D:property-search>"
        "<D:prop><D:displayname/></D:prop>"
        "</D:principal-property-search>"
    ).encode()
    async with CalDavWireBridge(app=app) as bridge:
        pf_resp = await bridge.request(
            "PROPFIND",
            principal_path,
            headers={**XML_HEADERS, "Depth": "0"},
            body=pf_body,
        )
        statuses, xml_by_tag = _extract_props_and_statuses(pf_resp.body)
        dn_xml = xml_by_tag.get("{DAV:}displayname")
        dn_text = ET.fromstring(dn_xml).text if dn_xml is not None else None
        assert (
            evaluate_raw(
                "acl_principal_core_properties",
                policy=spec_policy,
                operation={
                    "kind": "principal_props",
                    "expected_displayname": expected_displayname,
                },
                response={
                    "status": pf_resp.status,
                    "resourcetype_status": statuses.get("{DAV:}resourcetype"),
                    "resourcetype_xml": xml_by_tag.get("{DAV:}resourcetype", ""),
                    "displayname_status": statuses.get("{DAV:}displayname"),
                    "displayname": dn_text or "",
                },
            )
            == []
        )

        search_resp = await bridge.request(
            "REPORT", "/principals/", headers=XML_HEADERS, body=search_body
        )
        root = ET.fromstring(search_resp.body)
        matched_hrefs = [
            href
            for r in root.findall("{DAV:}response")
            if (href := r.findtext("{DAV:}href")) is not None
        ]
        assert (
            evaluate_raw(
                "acl_principal_core_properties",
                policy=spec_policy,
                operation={
                    "kind": "search_parity",
                    "expected_href": principal_path,
                },
                response={
                    "status": search_resp.status,
                    "matched_hrefs": matched_hrefs,
                },
            )
            == []
        )


def _extract_wire_prop_tags(body: bytes) -> list[str]:
    """Return property tags (or all DAV: element tags) actually present in a wire response."""
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return []
    if root.tag == "{DAV:}multistatus":
        statuses, _ = _extract_props_and_statuses(body)
        return sorted(statuses.keys())
    return sorted({el.tag for el in root.iter() if el.tag.startswith("{DAV:}")})


@pytest.mark.spec_invariant("I-ACL-022")
@pytest.mark.parametrize(
    "missing_target",
    ["/missing/", "/cal/missing.ics", "/principals/nobody/"],
    ids=["collection", "resource", "principal"],
)
async def test_i_acl_022_null_resources_exclude_acl_properties(
    multi_user_bridge: CalDavWireBridge,
    missing_target: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-022: Unmapped resources return 404 (owner) or 403 (bob/anon) without ACL properties."""
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=user_headers("alice")
        )
    ).status == 201

    owner_resp = await multi_user_bridge.request(
        "PROPFIND",
        missing_target,
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_EXPLICIT_ACL_PROPFIND,
    )
    assert (
        evaluate_raw(
            "acl_null_resource_exclusion",
            policy=spec_policy,
            operation={"kind": "null_resource", "authorized": True},
            response={
                "status": owner_resp.status,
                "returned_props": _extract_wire_prop_tags(owner_resp.body),
            },
        )
        == []
    )
    for tag in (
        b"owner",
        b"group",
        b"supported-privilege-set",
        b"current-user-privilege-set",
        b"acl",
        b"acl-restrictions",
        b"inherited-acl-set",
        b"principal-collection-set",
    ):
        assert tag not in owner_resp.body

    for hdrs, authenticated in ((user_headers("bob"), True), ({}, False)):
        denied_resp = await multi_user_bridge.request(
            "PROPFIND",
            missing_target,
            headers={**XML_HEADERS, "Depth": "0", **hdrs},
            body=_EXPLICIT_ACL_PROPFIND,
        )
        assert (
            evaluate_raw(
                "acl_null_resource_exclusion",
                policy=spec_policy,
                operation={
                    "kind": "null_resource",
                    "authorized": False,
                    "authenticated": authenticated,
                },
                response={
                    "status": denied_resp.status,
                    "returned_props": _extract_wire_prop_tags(denied_resp.body),
                },
            )
            == []
        )


@pytest.mark.spec_invariant("I-ACL-022")
async def test_i_acl_022_mapped_ordinary_collection_exposes_acl_properties(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-022 (control): Mapped ordinary MKCOL collection exposes all Section 5 ACL properties."""
    assert (await bridge.request("MKCOL", "/ord/")).status == 201
    resp = await bridge.request(
        "PROPFIND",
        "/ord/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_EXPLICIT_ACL_PROPFIND,
    )
    statuses, _ = _extract_props_and_statuses(resp.body)
    assert (
        evaluate_raw(
            "acl_null_resource_exclusion",
            policy=spec_policy,
            operation={"kind": "mapped_resource"},
            response={"status": resp.status, "prop_statuses": statuses},
        )
        == []
    )
