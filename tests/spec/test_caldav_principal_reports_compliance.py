"""Live wire compliance suite for `I-ACL-009` .. `I-ACL-012` (RFC 3744 §9.2–§9.5).

Runs clean-room principal REPORT invariants against `CalDavRouter` over real HTTP
via the zero-fixup `CalDavWireBridge` across both `memory` and `sqlite` store backends.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator
from unittest.mock import patch

import pytest
from aiohttp import web
from aiohttp.typedefs import Handler

from icaldav.server.access import USER_REQUEST_KEY
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalInfo
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarStore

from .caldav_bridge import CalDavWireBridge, StoreBackend, parse_multistatus_verbatim
from .conftest import ANON_AUTH
from .invariant_registry import evaluate_raw
from .oracle_policy import PolicyConfig
from .wire_helpers import (
    ICS_HEADERS,
    XML_HEADERS,
    make_ics,
    require_http_status_code,
    user_headers,
)

_ALICE = PrincipalInfo(
    user_id="alice",
    principal_path="/principals/alice/",
    calendar_home_path="/",
    email="mailto:alice@example.com",
    display_name="Alice",
)
_BOB = PrincipalInfo(
    user_id="bob",
    principal_path="/principals/bob/",
    calendar_home_path="/",
    email="mailto:bob@example.com",
    display_name="Bob",
)
_CAROL = PrincipalInfo(
    user_id="carol",
    principal_path="/principals/carol/",
    calendar_home_path="/",
    email="mailto:carol@example.com",
    display_name="Carol",
)
_SUBTEAM = PrincipalInfo(
    user_id="subteam",
    principal_path="/principals/subteam/",
    calendar_home_path="/",
    email="mailto:subteam@example.com",
    display_name="Subteam",
    group_members=("/principals/alice/",),
)
_TEAM = PrincipalInfo(
    user_id="team",
    principal_path="/principals/team/",
    calendar_home_path="/",
    email="mailto:team@example.com",
    display_name="Team",
    group_members=("/principals/subteam/",),
)
_ALL_PRINCIPALS = (_ALICE, _BOB, _CAROL, _SUBTEAM, _TEAM)

_SRS_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:supported-report-set/></D:prop></D:propfind>'
)
_ACL_PROP_SET_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:acl-principal-prop-set xmlns:D="DAV:" xmlns:X="urn:example">'
    b"<D:prop><D:displayname/><X:missing/></D:prop>"
    b"</D:acl-principal-prop-set>"
)
_SELF_MATCH_NO_PROP = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:principal-match xmlns:D="DAV:"><D:self/></D:principal-match>'
)
_OWNER_MATCH_NO_PROP = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:principal-match xmlns:D="DAV:">'
    b"<D:principal-property><D:owner/></D:principal-property>"
    b"</D:principal-match>"
)
_SEARCH_PROP_SET_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:principal-search-property-set xmlns:D="DAV:"/>'
)


@web.middleware
async def _user_middleware(
    request: web.Request, handler: Handler
) -> web.StreamResponse:
    user = request.headers.get("X-Test-User")
    if user:
        request[USER_REQUEST_KEY] = user
    return await handler(request)


async def _make_principal_bridge(
    backend: StoreBackend, *, owner_href: str
) -> tuple[CalDavWireBridge, CalendarStore, InMemoryPrincipalStore]:
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    principal_store = InMemoryPrincipalStore(principals=list(_ALL_PRINCIPALS))
    app = create_app(
        store,
        principal_store=principal_store,
        auth=ANON_AUTH,
        owner_href=owner_href,
    )
    app.middlewares.append(_user_middleware)
    return CalDavWireBridge(app=app), store, principal_store


@pytest.fixture(params=("memory", "sqlite"))
async def report_bridge(
    request: pytest.FixtureRequest,
) -> AsyncGenerator[CalDavWireBridge]:
    """Yield a `CalDavWireBridge` owned by Alice across memory and sqlite backends."""
    bridge, store, principal_store = await _make_principal_bridge(
        request.param, owner_href=_ALICE.principal_path
    )
    try:
        async with bridge as wire_bridge:
            yield wire_bridge
    finally:
        await principal_store.close()
        await store.close()


@pytest.fixture(params=("memory", "sqlite"))
async def team_owner_bridge(
    request: pytest.FixtureRequest,
) -> AsyncGenerator[CalDavWireBridge]:
    """Yield a `CalDavWireBridge` whose default owner is `/principals/team/`."""
    bridge, store, principal_store = await _make_principal_bridge(
        request.param, owner_href=_TEAM.principal_path
    )
    try:
        async with bridge as wire_bridge:
            yield wire_bridge
    finally:
        await principal_store.close()
        await store.close()


async def _set_acl(
    bridge: CalDavWireBridge, target: str, acl_xml: bytes, *, as_user: str = "alice"
) -> None:
    resp = await bridge.request(
        "ACL", target, headers={**XML_HEADERS, **user_headers(as_user)}, body=acl_xml
    )
    assert resp.status == 200


def _summarize_multistatus(body: bytes) -> list[dict[str, object]]:
    """Extract verbatim entries from a 207 response without fixups."""
    ms = parse_multistatus_verbatim(body)
    summarized: list[dict[str, object]] = []
    for entry in ms.entries:
        ok_props: dict[str, object] = {}
        forbidden_props: list[str] = []
        missing_props: list[str] = []
        for ps in entry.propstats:
            code = require_http_status_code(ps.status)
            for prop in ps.props:
                if code == 200:
                    ok_props[prop.tag] = prop.text
                elif code == 403:
                    forbidden_props.append(prop.tag)
                elif code == 404:
                    missing_props.append(prop.tag)
        summarized.append(
            {
                "href": entry.href,
                "direct_statuses": [
                    require_http_status_code(s) for s in entry.statuses
                ],
                "has_propstats": bool(entry.propstats),
                "ok_props": ok_props,
                "forbidden_props": forbidden_props,
                "missing_props": missing_props,
            }
        )
    return summarized


async def _fetch_supported_reports(bridge: CalDavWireBridge, target: str) -> list[str]:
    """PROPFIND `DAV:supported-report-set` on `target` and return Clark tags."""
    resp = await bridge.request(
        "PROPFIND",
        target,
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_SRS_PROPFIND,
    )
    assert resp.status == 207
    ms = parse_multistatus_verbatim(resp.body)
    srs_props = ms.entries[0].propstats[0].props_by_tag("{DAV:}supported-report-set")
    assert len(srs_props) == 1
    srs_el = ET.fromstring(srs_props[0].xml)
    return [
        rep_child.tag
        for sr in srs_el.findall("{DAV:}supported-report")
        for rep_el in sr.findall("{DAV:}report")
        for rep_child in rep_el
    ]


@pytest.mark.spec_invariant("I-ACL-009", "I-ACL-010", "I-ACL-011", "I-ACL-012")
@pytest.mark.parametrize(
    ("target", "expect_match_and_search"),
    [
        ("/", True),
        ("/principals/", True),
        ("/cal/", True),
        ("/ord/", True),
        ("/principals/alice/", False),
        ("/cal/ev.ics", False),
    ],
    ids=["root", "principals", "calendar", "ordinary", "principal", "leaf"],
)
async def test_supported_report_set_advertises_principal_reports(
    report_bridge: CalDavWireBridge,
    target: str,
    expect_match_and_search: bool,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-009/010/011/012: DAV:supported-report-set advertises §9.2–§9.5 per resource kind."""
    assert (
        await report_bridge.request(
            "MKCALENDAR", "/cal/", headers=user_headers("alice")
        )
    ).status == 201
    assert (
        await report_bridge.request("MKCOL", "/ord/", headers=user_headers("alice"))
    ).status == 201
    assert (
        await report_bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers={**ICS_HEADERS, **user_headers("alice")},
            body=make_ics("srs-ev", "SRS"),
        )
    ).status == 201

    reports = await _fetch_supported_reports(report_bridge, target)
    resp_payload = {"status": 207, "supported_reports": reports}

    assert (
        evaluate_raw(
            "acl_principal_prop_set_query",
            policy=spec_policy,
            operation={"kind": "supported_report_set", "expected_present": True},
            response=resp_payload,
        )
        == []
    )
    assert (
        evaluate_raw(
            "principal_match_query",
            policy=spec_policy,
            operation={
                "kind": "supported_report_set",
                "expected_present": expect_match_and_search,
            },
            response=resp_payload,
        )
        == []
    )
    assert (
        evaluate_raw(
            "principal_search_property_set_query",
            policy=spec_policy,
            operation={
                "kind": "supported_report_set",
                "expected_present": expect_match_and_search,
            },
            response=resp_payload,
        )
        == []
    )
    assert (
        evaluate_raw(
            "principal_property_search_query",
            policy=spec_policy,
            operation={
                "kind": "supported_report_set",
                "expected_present": target != "/cal/ev.ics",
            },
            response=resp_payload,
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-009")
@pytest.mark.parametrize(
    "target", ["/cal/", "/ord/", "/cal/ev.ics", "/principals/alice/"]
)
async def test_i_acl_009_dedup_href_property_and_pseudo_exclusion(
    report_bridge: CalDavWireBridge,
    target: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-009: Deduplicates href/property ACEs, skips pseudo-principals, and separates 200/404 propstats."""
    assert (
        await report_bridge.request(
            "MKCALENDAR", "/cal/", headers=user_headers("alice")
        )
    ).status == 201
    assert (
        await report_bridge.request("MKCOL", "/ord/", headers=user_headers("alice"))
    ).status == 201
    assert (
        await report_bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers={**ICS_HEADERS, **user_headers("alice")},
            body=make_ics("acl-prop-1", "ACL Prop Set"),
        )
    ).status == 201

    acl_xml = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:all/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:authenticated/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:invert><D:principal><D:href>/principals/team/</D:href></D:principal></D:invert>"
        b"<D:deny><D:privilege><D:write-content/></D:privilege></D:deny></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read-acl/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    await _set_acl(report_bridge, target, acl_xml)

    # Default owner is Alice, so DAV:property <D:owner/> resolves to /principals/alice/ (deduped).
    # Now set an explicit ACL with Bob via href and Alice via DAV:property <D:owner/> to test both!
    acl_with_owner_prop = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:all/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:property><D:owner/></D:property></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:invert><D:principal><D:href>/principals/team/</D:href></D:principal></D:invert>"
        b"<D:deny><D:privilege><D:write-content/></D:privilege></D:deny></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read-acl/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    await _set_acl(report_bridge, target, acl_with_owner_prop)

    resp = await report_bridge.request(
        "REPORT",
        target,
        headers={**XML_HEADERS, **user_headers("alice")},
        body=_ACL_PROP_SET_BODY,
    )
    entries = _summarize_multistatus(resp.body)
    expected_props = {
        "/principals/team/": {
            "ok_props": {"{DAV:}displayname": "Team"},
            "forbidden_props": [],
            "missing_props": ["{urn:example}missing"],
        },
        "/principals/bob/": {
            "ok_props": {"{DAV:}displayname": "Bob"},
            "forbidden_props": [],
            "missing_props": ["{urn:example}missing"],
        },
        "/principals/alice/": {
            "ok_props": {"{DAV:}displayname": "Alice"},
            "forbidden_props": [],
            "missing_props": ["{urn:example}missing"],
        },
    }
    assert (
        evaluate_raw(
            "acl_principal_prop_set_query",
            policy=spec_policy,
            operation={
                "kind": "prop_set_query",
                "expected_href_principals": ["/principals/team/", "/principals/bob/"],
                "expected_property_principals": ["/principals/alice/"],
                "excluded_pseudo_principals": [
                    "all",
                    "authenticated",
                    "unauthenticated",
                ],
                "expected_props_by_href": expected_props,
            },
            response={"status": resp.status, "entries": entries},
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-009")
async def test_i_acl_009_pseudo_only_acl_returns_empty_multistatus(
    report_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-009: Resource ACL containing only pseudo-principals returns 207 with empty multistatus."""
    assert (
        await report_bridge.request(
            "MKCALENDAR", "/pseudo/", headers=user_headers("alice")
        )
    ).status == 201
    await _set_acl(
        report_bridge,
        "/pseudo/",
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:all/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege><D:privilege><D:read-acl/></D:privilege></D:grant></D:ace>"
        b"</D:acl>",
    )
    resp = await report_bridge.request(
        "REPORT",
        "/pseudo/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_ACL_PROP_SET_BODY,
    )
    assert (
        evaluate_raw(
            "acl_principal_prop_set_query",
            policy=spec_policy,
            operation={
                "kind": "prop_set_query",
                "expected_href_principals": [],
                "expected_property_principals": [],
                "excluded_pseudo_principals": ["all"],
            },
            response={
                "status": resp.status,
                "entries": _summarize_multistatus(resp.body),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-015")
async def test_i_acl_009_access_control_and_referenced_principal_non_leak(
    report_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-009: Enforces target DAV:read/DAV:read-acl and never leaks denied referenced principals."""
    assert (
        await report_bridge.request(
            "MKCALENDAR", "/sec/", headers=user_headers("alice")
        )
    ).status == 201
    await _set_acl(
        report_bridge,
        "/sec/",
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/carol/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege><D:privilege><D:read-acl/></D:privilege></D:grant></D:ace>"
        b"</D:acl>",
    )

    # Unauthenticated caller -> 403 need-privileges
    anon = await report_bridge.request(
        "REPORT", "/sec/", headers=XML_HEADERS, body=_ACL_PROP_SET_BODY
    )
    assert (
        evaluate_raw(
            "acl_principal_prop_set_access",
            policy=spec_policy,
            operation={
                "kind": "denied_target",
                "authenticated": False,
                "requires_privilege": "{DAV:}read",
            },
            response={"status": anon.status, "body": anon.body.decode("utf-8")},
        )
        == []
    )

    # Bob has DAV:read only (no DAV:read-acl) -> 403 need-privileges under REQUIRE_READ_ACL
    bob_denied = await report_bridge.request(
        "REPORT",
        "/sec/",
        headers={**XML_HEADERS, **user_headers("bob")},
        body=_ACL_PROP_SET_BODY,
    )
    assert (
        evaluate_raw(
            "acl_principal_prop_set_access",
            policy=spec_policy,
            operation={
                "kind": "denied_target",
                "authenticated": True,
                "requires_privilege": "{DAV:}read-acl",
            },
            response={
                "status": bob_denied.status,
                "body": bob_denied.body.decode("utf-8"),
            },
        )
        == []
    )

    # Restrict /principals/bob/ so Carol cannot read it, then have Carol run acl-principal-prop-set on /sec/
    await _set_acl(
        report_bridge,
        "/principals/bob/",
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"</D:acl>",
    )
    carol_resp = await report_bridge.request(
        "REPORT",
        "/sec/",
        headers={**XML_HEADERS, **user_headers("carol")},
        body=_ACL_PROP_SET_BODY,
    )
    assert (
        evaluate_raw(
            "acl_principal_prop_set_access",
            policy=spec_policy,
            operation={
                "kind": "denied_referenced_principal",
                "principal_href": "/principals/bob/",
            },
            response={
                "status": carol_resp.status,
                "body": carol_resp.body.decode("utf-8", errors="replace"),
                "entries": _summarize_multistatus(carol_resp.body),
            },
        )
        == []
    )
    assert b"Bob" not in carol_resp.body

    # Restricted property DAV:acl on /principals/bob/ when Alice grants Carol DAV:read only on /principals/bob/
    await _set_acl(
        report_bridge,
        "/principals/bob/",
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/carol/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>",
    )
    acl_req = (
        b'<D:acl-principal-prop-set xmlns:D="DAV:">'
        b"<D:prop><D:displayname/><D:acl/></D:prop>"
        b"</D:acl-principal-prop-set>"
    )
    carol_partial = await report_bridge.request(
        "REPORT",
        "/sec/",
        headers={**XML_HEADERS, **user_headers("carol")},
        body=acl_req,
    )
    assert carol_partial.status == 207
    by_href = {e["href"]: e for e in _summarize_multistatus(carol_partial.body)}
    assert by_href["/principals/bob/"]["ok_props"] == {"{DAV:}displayname": "Bob"}
    assert by_href["/principals/bob/"]["forbidden_props"] == ["{DAV:}acl"]


@pytest.mark.spec_invariant("I-ACL-009")
@pytest.mark.parametrize(
    ("headers", "body"),
    [
        ({"Depth": "1"}, _ACL_PROP_SET_BODY),
        ({"Depth": "infinity"}, _ACL_PROP_SET_BODY),
        ({}, b""),
        ({}, b'<D:acl-principal-prop-set xmlns:D="DAV:"/>'),
        (
            {},
            b'<D:acl-principal-prop-set xmlns:D="DAV:"><D:prop/><D:prop/></D:acl-principal-prop-set>',
        ),
    ],
    ids=["depth-1", "depth-inf", "empty-body", "no-children", "dup-prop"],
)
async def test_i_acl_009_invalid_depth_or_body_returns_400(
    report_bridge: CalDavWireBridge,
    headers: dict[str, str],
    body: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-009: Non-0 Depth and invalid acl-principal-prop-set bodies return 400."""
    resp = await report_bridge.request(
        "REPORT",
        "/",
        headers={**XML_HEADERS, **user_headers("alice"), **headers},
        body=body,
    )
    assert (
        evaluate_raw(
            "acl_principal_prop_set_query",
            policy=spec_policy,
            operation={"kind": "invalid_request"},
            response={"status": resp.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-010")
async def test_i_acl_010_self_match_on_principals_and_root_with_groups(
    report_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-010: DAV:self on /principals/ and / matches user and direct/transitive groups."""
    await _set_acl(
        report_bridge,
        "/principals/",
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:authenticated/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>",
    )
    # Give Bob read access to /principals/alice/, /principals/subteam/, /principals/team/ (none matched for Bob)
    # and Alice already has owner DAV:all everywhere.
    resp_alice = await report_bridge.request(
        "REPORT",
        "/principals/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_SELF_MATCH_NO_PROP,
    )
    assert (
        evaluate_raw(
            "principal_match_query",
            policy=spec_policy,
            operation={
                "kind": "match_query",
                "expected_hrefs": [
                    "/principals/alice/",
                    "/principals/subteam/",
                    "/principals/team/",
                ],
                "prop_requested": False,
            },
            response={
                "status": resp_alice.status,
                "entries": _summarize_multistatus(resp_alice.body),
            },
        )
        == []
    )

    # Root '/' with <D:self/> and <D:prop> matches Alice's principals only (not '/', '/principals/', or calendars).
    assert (
        await report_bridge.request(
            "MKCALENDAR", "/cal/", headers=user_headers("alice")
        )
    ).status == 201
    self_with_prop = (
        b'<D:principal-match xmlns:D="DAV:">'
        b"<D:self/>"
        b"<D:prop><D:displayname/><D:principal-URL/></D:prop>"
        b"</D:principal-match>"
    )
    resp_root = await report_bridge.request(
        "REPORT",
        "/",
        headers={**XML_HEADERS, **user_headers("alice")},
        body=self_with_prop,
    )
    assert (
        evaluate_raw(
            "principal_match_query",
            policy=spec_policy,
            operation={
                "kind": "match_query",
                "expected_hrefs": [
                    "/principals/alice/",
                    "/principals/subteam/",
                    "/principals/team/",
                ],
                "prop_requested": True,
                "expected_props_by_href": {
                    "/principals/alice/": {
                        "ok_props": {
                            "{DAV:}displayname": "Alice",
                            "{DAV:}principal-URL": "",
                        },
                        "forbidden_props": [],
                        "missing_props": [],
                    },
                    "/principals/subteam/": {
                        "ok_props": {
                            "{DAV:}displayname": "Subteam",
                            "{DAV:}principal-URL": "",
                        },
                        "forbidden_props": [],
                        "missing_props": [],
                    },
                    "/principals/team/": {
                        "ok_props": {
                            "{DAV:}displayname": "Team",
                            "{DAV:}principal-URL": "",
                        },
                        "forbidden_props": [],
                        "missing_props": [],
                    },
                },
            },
            response={
                "status": resp_root.status,
                "entries": _summarize_multistatus(resp_root.body),
            },
        )
        == []
    )

    # Calendar collection with <D:self/> returns empty 207 multistatus.
    resp_cal = await report_bridge.request(
        "REPORT",
        "/cal/",
        headers={**XML_HEADERS, **user_headers("alice")},
        body=_SELF_MATCH_NO_PROP,
    )
    assert (
        evaluate_raw(
            "principal_match_query",
            policy=spec_policy,
            operation={
                "kind": "match_query",
                "expected_hrefs": [],
                "prop_requested": False,
            },
            response={
                "status": resp_cal.status,
                "entries": _summarize_multistatus(resp_cal.body),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-010")
async def test_i_acl_010_principal_property_owner_matches_group_and_hides_unreadable(
    team_owner_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-010: <D:principal-property><D:owner/> matches group-owned resources and hides unreadable ones."""
    # Default owner is /principals/team/ (Alice is a transitive member; Carol is NOT).
    assert (
        await team_owner_bridge.request(
            "MKCALENDAR", "/team-cal/", headers=user_headers("alice")
        )
    ).status == 201
    assert (
        await team_owner_bridge.request(
            "PUT",
            "/team-cal/ev1.ics",
            headers={**ICS_HEADERS, **user_headers("alice")},
            body=make_ics("pm-1", "Team Event"),
        )
    ).status == 201
    assert (
        await team_owner_bridge.request(
            "PUT",
            "/team-cal/secret.ics",
            headers={**ICS_HEADERS, **user_headers("alice")},
            body=make_ics("pm-2", "Secret Event"),
        )
    ).status == 201
    # Deny DAV:read on secret.ics for Alice while granting Alice DAV:read only (no read-acl) on ev1.ics.
    await _set_acl(
        team_owner_bridge,
        "/team-cal/secret.ics",
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"</D:acl>",
    )
    await _set_acl(
        team_owner_bridge,
        "/team-cal/ev1.ics",
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"</D:acl>",
    )

    # Without DAV:prop -> direct 200 status, omits secret.ics.
    resp_no_prop = await team_owner_bridge.request(
        "REPORT",
        "/team-cal/",
        headers={**XML_HEADERS, **user_headers("alice")},
        body=_OWNER_MATCH_NO_PROP,
    )
    assert (
        evaluate_raw(
            "principal_match_query",
            policy=spec_policy,
            operation={
                "kind": "match_query",
                "expected_hrefs": ["/team-cal/ev1.ics"],
                "prop_requested": False,
            },
            response={
                "status": resp_no_prop.status,
                "entries": _summarize_multistatus(resp_no_prop.body),
            },
        )
        == []
    )

    # With DAV:prop requesting DAV:getetag, DAV:acl (forbidden for Alice on ev1.ics), and missing prop.
    owner_with_prop = (
        b'<D:principal-match xmlns:D="DAV:" xmlns:X="urn:example">'
        b"<D:principal-property><D:owner/></D:principal-property>"
        b"<D:prop><D:displayname/><D:acl/><X:missing/></D:prop>"
        b"</D:principal-match>"
    )
    resp_with_prop = await team_owner_bridge.request(
        "REPORT",
        "/team-cal/",
        headers={**XML_HEADERS, **user_headers("alice")},
        body=owner_with_prop,
    )
    entries = _summarize_multistatus(resp_with_prop.body)
    assert (
        evaluate_raw(
            "principal_match_query",
            policy=spec_policy,
            operation={
                "kind": "match_query",
                "expected_hrefs": ["/team-cal/ev1.ics"],
                "prop_requested": True,
                "expected_props_by_href": {
                    "/team-cal/ev1.ics": {
                        "ok_props": {},
                        "forbidden_props": ["{DAV:}acl"],
                        "missing_props": ["{DAV:}displayname", "{urn:example}missing"],
                    }
                },
            },
            response={"status": resp_with_prop.status, "entries": entries},
        )
        == []
    )

    # Carol is not in Team -> empty 207 multistatus even when allowed DAV:read on /team-cal/.
    await _set_acl(
        team_owner_bridge,
        "/team-cal/",
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/team/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/carol/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>",
    )
    carol_resp = await team_owner_bridge.request(
        "REPORT",
        "/team-cal/",
        headers={**XML_HEADERS, **user_headers("carol")},
        body=_OWNER_MATCH_NO_PROP,
    )
    assert (
        evaluate_raw(
            "principal_match_query",
            policy=spec_policy,
            operation={
                "kind": "match_query",
                "expected_hrefs": [],
                "prop_requested": False,
            },
            response={
                "status": carol_resp.status,
                "entries": _summarize_multistatus(carol_resp.body),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-010")
async def test_i_acl_010_root_traversal_respects_intermediate_collection_acl(
    report_bridge: CalDavWireBridge,
) -> None:
    """I-ACL-010: Root DAV:principal-match skips collections where caller lacks DAV:read."""
    assert (
        await report_bridge.request(
            "MKCALENDAR", "/pub/", headers=user_headers("alice")
        )
    ).status == 201
    assert (
        await report_bridge.request(
            "MKCALENDAR", "/priv/", headers=user_headers("alice")
        )
    ).status == 201
    assert (
        await report_bridge.request(
            "PUT",
            "/pub/ev.ics",
            headers={**ICS_HEADERS, **user_headers("alice")},
            body=make_ics("pub-1", "Pub"),
        )
    ).status == 201
    assert (
        await report_bridge.request(
            "PUT",
            "/priv/ev.ics",
            headers={**ICS_HEADERS, **user_headers("alice")},
            body=make_ics("priv-1", "Priv"),
        )
    ).status == 201
    # Deny Alice on /priv/ while leaving /priv/ev.ics readable so traversal stops at unreadable parents.
    await _set_acl(
        report_bridge,
        "/priv/",
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"</D:acl>",
    )
    resp = await report_bridge.request(
        "REPORT",
        "/",
        headers={**XML_HEADERS, **user_headers("alice")},
        body=_OWNER_MATCH_NO_PROP,
    )
    hrefs = {e["href"] for e in _summarize_multistatus(resp.body)}
    assert "/pub/" in hrefs
    assert "/pub/ev.ics" in hrefs
    assert "/priv/" not in hrefs
    assert "/priv/ev.ics" not in hrefs


@pytest.mark.spec_invariant("I-ACL-010", "I-ACL-016")
async def test_i_acl_010_unsupported_targets_denied_and_invalid_requests(
    report_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-010: Rejects leaf/principal targets with 403 supported-report, denied with 403, bad Depth/XML with 400."""
    assert (
        await report_bridge.request("MKCALENDAR", "/pm/", headers=user_headers("alice"))
    ).status == 201
    assert (
        await report_bridge.request(
            "PUT",
            "/pm/ev.ics",
            headers={**ICS_HEADERS, **user_headers("alice")},
            body=make_ics("pm-unsup", "Unsup"),
        )
    ).status == 201

    for target in ("/pm/ev.ics", "/principals/alice/"):
        unsup = await report_bridge.request(
            "REPORT",
            target,
            headers={**XML_HEADERS, **user_headers("alice")},
            body=_SELF_MATCH_NO_PROP,
        )
        assert (
            evaluate_raw(
                "principal_match_targets_and_access",
                policy=spec_policy,
                operation={"kind": "unsupported_target"},
                response={
                    "status": unsup.status,
                    "body": unsup.body.decode("utf-8"),
                },
            )
            == []
        )

    denied = await report_bridge.request(
        "REPORT",
        "/pm/",
        headers={**XML_HEADERS, **user_headers("bob")},
        body=_SELF_MATCH_NO_PROP,
    )
    assert (
        evaluate_raw(
            "principal_match_targets_and_access",
            policy=spec_policy,
            operation={"kind": "denied_target", "authenticated": True},
            response={"status": denied.status, "body": denied.body.decode("utf-8")},
        )
        == []
    )

    for headers, body in (
        ({"Depth": "1"}, _SELF_MATCH_NO_PROP),
        ({"Depth": "infinity"}, _SELF_MATCH_NO_PROP),
        ({}, b'<D:principal-match xmlns:D="DAV:"/>'),
        (
            {},
            b'<D:principal-match xmlns:D="DAV:"><D:self/><D:principal-property><D:owner/></D:principal-property></D:principal-match>',
        ),
    ):
        bad = await report_bridge.request(
            "REPORT",
            "/pm/",
            headers={**XML_HEADERS, **user_headers("alice"), **headers},
            body=body,
        )
        assert (
            evaluate_raw(
                "principal_match_query",
                policy=spec_policy,
                operation={"kind": "invalid_request"},
                response={"status": bad.status},
            )
            == []
        )


@pytest.mark.spec_invariant("I-ACL-011")
async def test_i_acl_011_principal_search_property_set_and_consistency(
    report_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-011: /principals/ returns 200 XML with xml:lang and every advertised prop works in §9.4 search."""
    resp = await report_bridge.request(
        "REPORT",
        "/principals/",
        headers={**XML_HEADERS, **user_headers("alice")},
        body=_SEARCH_PROP_SET_BODY,
    )
    assert (
        evaluate_raw(
            "principal_search_property_set_query",
            policy=spec_policy,
            operation={
                "kind": "search_property_set",
                "expected_properties": [
                    "{DAV:}displayname",
                    "{urn:ietf:params:xml:ns:caldav}calendar-user-address-set",
                ],
            },
            response={"status": resp.status, "body": resp.body.decode("utf-8")},
        )
        == []
    )

    # Verify every advertised property from §9.5 actually works in §9.4 principal-property-search.
    root = ET.fromstring(resp.body)
    for item in root.findall("{DAV:}principal-search-property"):
        prop_el = item.find("{DAV:}prop")
        assert prop_el is not None and len(prop_el) == 1
        prop_child = prop_el[0]
        tag = prop_child.tag
        ns, local = tag[1:].split("}", 1)
        search_body = (
            f'<?xml version="1.0" encoding="utf-8"?>'
            f'<D:principal-property-search xmlns:D="DAV:" xmlns:P="{ns}">'
            f"<D:property-search><D:prop><P:{local}/></D:prop><D:match>alice</D:match></D:property-search>"
            f"<D:prop><D:displayname/></D:prop>"
            f"</D:principal-property-search>"
        ).encode()
        search_resp = await report_bridge.request(
            "REPORT",
            "/principals/",
            headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
            body=search_body,
        )
        assert search_resp.status == 207
        matched = [e["href"] for e in _summarize_multistatus(search_resp.body)]
        assert (
            evaluate_raw(
                "principal_search_property_set_query",
                policy=spec_policy,
                operation={
                    "kind": "searchable_consistency",
                    "property": tag,
                    "expected_hrefs": ["/principals/alice/"],
                },
                response={"status": search_resp.status, "matched_hrefs": matched},
            )
            == []
        )


@pytest.mark.spec_invariant("I-ACL-017")
async def test_i_acl_011_access_control_unsupported_and_invalid_requests(
    report_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-011: Enforces DAV:read, rejects leaf/principal/unmapped targets, and rejects Depth != 0 or non-empty body."""
    denied = await report_bridge.request(
        "REPORT",
        "/principals/",
        headers={**XML_HEADERS, **user_headers("bob")},
        body=_SEARCH_PROP_SET_BODY,
    )
    assert (
        evaluate_raw(
            "principal_search_property_set_errors",
            policy=spec_policy,
            operation={"kind": "denied_target", "authenticated": True},
            response={"status": denied.status, "body": denied.body.decode("utf-8")},
        )
        == []
    )

    assert (
        await report_bridge.request("MKCALENDAR", "/ps/", headers=user_headers("alice"))
    ).status == 201
    assert (
        await report_bridge.request(
            "PUT",
            "/ps/ev.ics",
            headers={**ICS_HEADERS, **user_headers("alice")},
            body=make_ics("ps-1", "PS"),
        )
    ).status == 201

    for target in ("/ps/ev.ics", "/principals/alice/"):
        unsup = await report_bridge.request(
            "REPORT",
            target,
            headers={**XML_HEADERS, **user_headers("alice")},
            body=_SEARCH_PROP_SET_BODY,
        )
        assert unsup.status == 403
        assert ET.fromstring(unsup.body).find("{DAV:}supported-report") is not None

    assert (
        await report_bridge.request(
            "REPORT",
            "/missing-coll/",
            headers={**XML_HEADERS, **user_headers("alice")},
            body=_SEARCH_PROP_SET_BODY,
        )
    ).status == 404

    for headers, body in (
        ({"Depth": "1"}, _SEARCH_PROP_SET_BODY),
        ({"Depth": "infinity"}, _SEARCH_PROP_SET_BODY),
        (
            {},
            b'<D:principal-search-property-set xmlns:D="DAV:"><D:prop/></D:principal-search-property-set>',
        ),
        (
            {},
            b'<D:principal-search-property-set xmlns:D="DAV:">text</D:principal-search-property-set>',
        ),
    ):
        bad = await report_bridge.request(
            "REPORT",
            "/principals/",
            headers={**XML_HEADERS, **user_headers("alice"), **headers},
            body=body,
        )
        assert (
            evaluate_raw(
                "principal_search_property_set_errors",
                policy=spec_policy,
                operation={"kind": "invalid_request"},
                response={"status": bad.status},
            )
            == []
        )


@pytest.mark.spec_invariant("I-ACL-012")
@pytest.mark.parametrize(
    ("target", "apply_pcs", "expected_hrefs"),
    [
        ("/", False, ["/principals/alice/"]),
        ("/principals/", False, ["/principals/alice/"]),
        ("/cal/", False, []),
        ("/ord/", False, []),
        ("/principals/alice/", False, []),
        ("/cal/", True, ["/principals/alice/"]),
        ("/ord/", True, ["/principals/alice/"]),
        ("/principals/alice/", True, ["/principals/alice/"]),
    ],
    ids=[
        "root-scoped",
        "principals-scoped",
        "cal-scoped-empty",
        "ord-scoped-empty",
        "principal-scoped-empty",
        "cal-apply-pcs",
        "ord-apply-pcs",
        "principal-apply-pcs",
    ],
)
async def test_i_acl_012_search_scoping_and_apply_to_pcs(
    report_bridge: CalDavWireBridge,
    target: str,
    apply_pcs: bool,
    expected_hrefs: list[str],
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-012: Enforces Request-URI collection scoping and DAV:apply-to-principal-collection-set."""
    assert (
        await report_bridge.request(
            "MKCALENDAR", "/cal/", headers=user_headers("alice")
        )
    ).status == 201
    assert (
        await report_bridge.request("MKCOL", "/ord/", headers=user_headers("alice"))
    ).status == 201

    pcs_elem = "<D:apply-to-principal-collection-set/>" if apply_pcs else ""
    body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:principal-property-search xmlns:D="DAV:">'
        f"<D:property-search><D:prop><D:displayname/></D:prop><D:match>ali</D:match></D:property-search>"
        f"{pcs_elem}"
        f"</D:principal-property-search>"
    ).encode()
    resp = await report_bridge.request(
        "REPORT",
        target,
        headers={**XML_HEADERS, **user_headers("alice")},
        body=body,
    )
    assert (
        evaluate_raw(
            "principal_property_search_query",
            policy=spec_policy,
            operation={"kind": "search_query", "expected_hrefs": expected_hrefs},
            response={
                "status": resp.status,
                "entries": _summarize_multistatus(resp.body),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-012")
@pytest.mark.parametrize("backend", ["memory", "sqlite"])
async def test_i_acl_012_matching_unicode_logical_and_prop_projection(
    backend: StoreBackend,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-012: Caseless Unicode matching, logical-AND criteria, RFC 3744 §10 ignore, and 200/403/404 propstats."""
    elodie = PrincipalInfo(
        user_id="elodie",
        principal_path="/principals/elodie/",
        calendar_home_path="/",
        email="mailto:elodie@example.com",
        display_name="Élodie Martin",
    )
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    principal_store = InMemoryPrincipalStore(principals=[*_ALL_PRINCIPALS, elodie])
    app = create_app(
        store,
        principal_store=principal_store,
        auth=ANON_AUTH,
        owner_href=_ALICE.principal_path,
    )
    app.middlewares.append(_user_middleware)
    try:
        async with CalDavWireBridge(app=app) as bridge:
            # Grant Carol DAV:read on /principals/ and /principals/alice/ (no read-acl on /principals/alice/).
            read_only_acl = (
                b'<D:acl xmlns:D="DAV:">'
                b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
                b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
                b"<D:ace><D:principal><D:href>/principals/carol/</D:href></D:principal>"
                b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
                b"</D:acl>"
            )
            await _set_acl(bridge, "/principals/", read_only_acl)
            await _set_acl(bridge, "/principals/alice/", read_only_acl)

            # 1. Non-ASCII Unicode caseless match + foreign extension element (§10) + 200/403/404 propstats.
            unicode_body = (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<D:principal-property-search xmlns:D="DAV:" xmlns:X="urn:example">'
                b"<X:hint>ignored</X:hint>"
                b"<D:property-search><D:prop><D:displayname/></D:prop><D:match>\xc3\xa9lodie</D:match></D:property-search>"
                b"<D:prop><D:displayname/></D:prop>"
                b"</D:principal-property-search>"
            )
            u_resp = await bridge.request(
                "REPORT",
                "/principals/",
                headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
                body=unicode_body,
            )
            assert (
                evaluate_raw(
                    "principal_property_search_query",
                    policy=spec_policy,
                    operation={
                        "kind": "search_query",
                        "expected_hrefs": ["/principals/elodie/"],
                        "prop_requested": True,
                        "expected_props_by_href": {
                            "/principals/elodie/": {
                                "ok_props": {"{DAV:}displayname": "Élodie Martin"},
                                "forbidden_props": [],
                                "missing_props": [],
                            }
                        },
                    },
                    response={
                        "status": u_resp.status,
                        "entries": _summarize_multistatus(u_resp.body),
                    },
                )
                == []
            )

            # 2. Multi-property <D:property-search> + multiple <D:property-search> logical AND + 200/403/404 propstats.
            and_body = (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<D:principal-property-search xmlns:D="DAV:" '
                b'xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:X="urn:example">'
                b"<D:property-search>"
                b"<D:prop><D:displayname/><C:calendar-user-address-set/></D:prop>"
                b"<D:match>alice</D:match>"
                b"</D:property-search>"
                b"<D:property-search>"
                b"<D:prop><C:calendar-user-address-set/></D:prop>"
                b"<D:match>EXAMPLE.COM</D:match>"
                b"</D:property-search>"
                b"<D:prop><D:displayname/><D:acl/><X:missing/></D:prop>"
                b"</D:principal-property-search>"
            )
            carol_resp = await bridge.request(
                "REPORT",
                "/principals/",
                headers={**XML_HEADERS, **user_headers("carol")},
                body=and_body,
            )
            assert (
                evaluate_raw(
                    "principal_property_search_query",
                    policy=spec_policy,
                    operation={
                        "kind": "search_query",
                        "expected_hrefs": ["/principals/alice/"],
                        "prop_requested": True,
                        "expected_props_by_href": {
                            "/principals/alice/": {
                                "ok_props": {"{DAV:}displayname": "Alice"},
                                "forbidden_props": ["{DAV:}acl"],
                                "missing_props": ["{urn:example}missing"],
                            }
                        },
                    },
                    response={
                        "status": carol_resp.status,
                        "entries": _summarize_multistatus(carol_resp.body),
                    },
                )
                == []
            )

            # 3. Unsearchable property never matches.
            unsearchable_body = (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<D:principal-property-search xmlns:D="DAV:">'
                b"<D:property-search><D:prop><D:resourcetype/></D:prop><D:match>principal</D:match></D:property-search>"
                b"</D:principal-property-search>"
            )
            uns_resp = await bridge.request(
                "REPORT",
                "/principals/",
                headers={**XML_HEADERS, **user_headers("alice")},
                body=unsearchable_body,
            )
            assert (
                evaluate_raw(
                    "principal_property_search_query",
                    policy=spec_policy,
                    operation={"kind": "search_query", "expected_hrefs": []},
                    response={
                        "status": uns_resp.status,
                        "entries": _summarize_multistatus(uns_resp.body),
                    },
                )
                == []
            )
    finally:
        await principal_store.close()
        await store.close()


@pytest.mark.spec_invariant("I-ACL-012", "I-ACL-018")
async def test_i_acl_012_acl_enforcement_and_pcs_denial(
    report_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-012: Enforces DAV:read on target, PCS href on apply-to-pcs denial, and hides unreadable principals."""
    assert (
        await report_bridge.request(
            "MKCALENDAR", "/cal/", headers=user_headers("alice")
        )
    ).status == 201
    grant_carol_read = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/carol/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    await _set_acl(report_bridge, "/cal/", grant_carol_read)

    # 1. Anonymous caller denied on /principals/.
    search_alice = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:principal-property-search xmlns:D="DAV:">'
        b"<D:property-search><D:prop><D:displayname/></D:prop><D:match>Alice</D:match></D:property-search>"
        b"</D:principal-property-search>"
    )
    anon_resp = await report_bridge.request(
        "REPORT", "/principals/", headers=XML_HEADERS, body=search_alice
    )
    assert (
        evaluate_raw(
            "principal_property_search_targets_and_access",
            policy=spec_policy,
            operation={
                "kind": "denied_target",
                "authenticated": False,
                "expected_denied_href": "/principals/",
            },
            response={
                "status": anon_resp.status,
                "body": anon_resp.body.decode("utf-8"),
            },
        )
        == []
    )

    # 2. Carol can read /cal/ but NOT /principals/: apply-to-pcs fails with 403 naming /principals/.
    pcs_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:principal-property-search xmlns:D="DAV:">'
        b"<D:property-search><D:prop><D:displayname/></D:prop><D:match>Alice</D:match></D:property-search>"
        b"<D:apply-to-principal-collection-set/>"
        b"</D:principal-property-search>"
    )
    pcs_denied = await report_bridge.request(
        "REPORT",
        "/cal/",
        headers={**XML_HEADERS, **user_headers("carol")},
        body=pcs_body,
    )
    assert (
        evaluate_raw(
            "principal_property_search_targets_and_access",
            policy=spec_policy,
            operation={
                "kind": "denied_target",
                "authenticated": True,
                "expected_denied_href": "/principals/",
            },
            response={
                "status": pcs_denied.status,
                "body": pcs_denied.body.decode("utf-8"),
            },
        )
        == []
    )

    # 3. Grant Carol DAV:read on /principals/ and /principals/carol/ only -> /principals/alice/ is hidden.
    await _set_acl(report_bridge, "/principals/", grant_carol_read)
    await _set_acl(report_bridge, "/principals/carol/", grant_carol_read)
    search_example = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:principal-property-search xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:property-search><D:prop><C:calendar-user-address-set/></D:prop><D:match>example.com</D:match></D:property-search>"
        b"</D:principal-property-search>"
    )
    carol_resp = await report_bridge.request(
        "REPORT",
        "/principals/",
        headers={**XML_HEADERS, **user_headers("carol")},
        body=search_example,
    )
    assert (
        evaluate_raw(
            "principal_property_search_query",
            policy=spec_policy,
            operation={
                "kind": "search_query",
                "expected_hrefs": ["/principals/carol/"],
            },
            response={
                "status": carol_resp.status,
                "entries": _summarize_multistatus(carol_resp.body),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-012", "I-ACL-018")
async def test_i_acl_012_unsupported_missing_invalid_and_limit_exceeded(
    report_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-012: Leaf 403 supported-report, missing 404, invalid Depth/XML 400, and 507 match limit."""
    assert (
        await report_bridge.request(
            "MKCALENDAR", "/cal/", headers=user_headers("alice")
        )
    ).status == 201
    assert (
        await report_bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers={**ICS_HEADERS, **user_headers("alice")},
            body=make_ics("pps-1", "PPS"),
        )
    ).status == 201

    valid_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:principal-property-search xmlns:D="DAV:">'
        b"<D:property-search><D:prop><D:displayname/></D:prop><D:match>e</D:match></D:property-search>"
        b"</D:principal-property-search>"
    )

    leaf_resp = await report_bridge.request(
        "REPORT",
        "/cal/ev.ics",
        headers={**XML_HEADERS, **user_headers("alice")},
        body=valid_body,
    )
    assert (
        evaluate_raw(
            "principal_property_search_targets_and_access",
            policy=spec_policy,
            operation={"kind": "unsupported_target"},
            response={
                "status": leaf_resp.status,
                "body": leaf_resp.body.decode("utf-8"),
            },
        )
        == []
    )

    for missing in ("/missing/", "/principals/missing/", "/cal/missing.ics"):
        miss_resp = await report_bridge.request(
            "REPORT",
            missing,
            headers={**XML_HEADERS, **user_headers("alice")},
            body=valid_body,
        )
        assert (
            evaluate_raw(
                "principal_property_search_targets_and_access",
                policy=spec_policy,
                operation={"kind": "missing_target"},
                response={"status": miss_resp.status},
            )
            == []
        )

    invalid_cases: tuple[tuple[dict[str, str], bytes], ...] = (
        ({"Depth": "1"}, valid_body),
        ({"Depth": "infinity"}, valid_body),
        ({}, b""),
        ({}, b'<D:principal-property-search xmlns:D="DAV:"/>'),
        (
            {},
            b'<D:principal-property-search xmlns:D="DAV:"><D:prop><D:displayname/></D:prop><D:property-search><D:prop><D:displayname/></D:prop><D:match>a</D:match></D:property-search></D:principal-property-search>',
        ),
        (
            {},
            b'<D:principal-property-search xmlns:D="DAV:"><D:property-search><D:prop><D:displayname/></D:prop><D:match>a</D:match></D:property-search><D:apply-to-principal-collection-set/><D:prop/></D:principal-property-search>',
        ),
        (
            {},
            b'<D:principal-property-search xmlns:D="DAV:"><D:property-search><D:prop><D:displayname/></D:prop><D:match><D:bad/>a</D:match></D:property-search></D:principal-property-search>',
        ),
    )
    for extra_hdrs, body in invalid_cases:
        bad = await report_bridge.request(
            "REPORT",
            "/principals/",
            headers={**XML_HEADERS, **user_headers("alice"), **extra_hdrs},
            body=body,
        )
        assert (
            evaluate_raw(
                "principal_property_search_query",
                policy=spec_policy,
                operation={"kind": "invalid_request"},
                response={"status": bad.status},
            )
            == []
        )

    with patch("icaldav.engine.expand.MAX_EXPAND_PROPERTY_EXPANSIONS", 1):
        limit_resp = await report_bridge.request(
            "REPORT",
            "/principals/",
            headers={**XML_HEADERS, **user_headers("alice")},
            body=valid_body,
        )
    assert (
        evaluate_raw(
            "principal_property_search_query",
            policy=spec_policy,
            operation={"kind": "limit_exceeded"},
            response={
                "status": limit_resp.status,
                "body": limit_resp.body.decode("utf-8"),
            },
        )
        == []
    )
