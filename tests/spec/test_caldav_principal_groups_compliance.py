"""Live wire compliance suite for `I-ACL-006` and `I-ACL-007` (RFC 3744 §2, §4.1, §4.3, §4.4, §5.5.1, §6).

Runs clean-room principal group property and recursive group ACL evaluation
invariants against `CalDavRouter` over real HTTP using `MemoryStore` and the
SQLite-backed `InMemoryPrincipalStore`.
"""

from __future__ import annotations

import asyncio
import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator

import pytest
from aiohttp import web
from aiohttp.typedefs import Handler

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarStore, PrincipalInfo
from icaldav.webdav.server.access import USER_REQUEST_KEY

from .caldav_bridge import CalDavWireBridge, StoreBackend
from .conftest import ANON_AUTH
from .invariant_registry import evaluate_raw
from .oracle_policy import PolicyConfig
from .wire_helpers import BACKENDS, ICS_HEADERS, XML_HEADERS, user_headers
from .wire_helpers import extract_props_and_statuses as _extract_props_and_statuses

_ALICE = PrincipalInfo(
    user_id="alice",
    principal_path="/principals/alice/",
    calendar_home_path="/",
    email="mailto:alice@example.com",
    display_name="Alice",
    alternate_uris=("ldap://dir.example.com/cn=alice", "mailto:alice@example.com"),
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
    alternate_uris=("ldap://dir.example.com/cn=team", "mailto:team@example.com"),
    group_members=("/principals/subteam/",),
)
_CYCLE_A = PrincipalInfo(
    user_id="cycle_a",
    principal_path="/principals/cycle-a/",
    calendar_home_path="/",
    email="mailto:cycle-a@example.com",
    display_name="Cycle A",
    group_members=("/principals/cycle-b/", "/principals/bob/"),
)
_CYCLE_B = PrincipalInfo(
    user_id="cycle_b",
    principal_path="/principals/cycle-b/",
    calendar_home_path="/",
    email="mailto:cycle-b@example.com",
    display_name="Cycle B",
    group_members=("/principals/cycle-a/",),
)
_ALL_PRINCIPALS = (_ALICE, _BOB, _CAROL, _SUBTEAM, _TEAM, _CYCLE_A, _CYCLE_B)

_GROUP_PROPS_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop>'
    b"<D:alternate-URI-set/>"
    b"<D:group-member-set/>"
    b"<D:group-membership/>"
    b"<D:principal-URL/>"
    b"</D:prop></D:propfind>"
)

_ALLPROP_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
)

_CUPS_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:current-user-privilege-set/></D:prop></D:propfind>'
)

_BASIC_ICS = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:grp-ev-1\r\nDTSTAMP:20260101T000000Z\r\n"
    b"DTSTART:20260104T150000Z\r\nDTEND:20260104T160000Z\r\nSUMMARY:Team Sync\r\n"
    b"END:VEVENT\r\nEND:VCALENDAR\r\n"
)


@web.middleware
async def _user_middleware(
    request: web.Request, handler: Handler
) -> web.StreamResponse:
    user = request.headers.get("X-Test-User")
    if user:
        request[USER_REQUEST_KEY] = user
    return await handler(request)


async def _make_bridge(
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
    app.middlewares.insert(0, _user_middleware)
    return CalDavWireBridge(app=app), store, principal_store


@pytest.fixture(params=BACKENDS)
async def group_bridge(
    request: pytest.FixtureRequest,
) -> AsyncGenerator[CalDavWireBridge]:
    """Yield a `CalDavWireBridge` seeded with users, nested groups, and a cycle."""
    bridge, store, principal_store = await _make_bridge(
        request.param, owner_href=_ALICE.principal_path
    )
    try:
        async with bridge as wire_bridge:
            yield wire_bridge
    finally:
        await principal_store.close()
        await store.close()


@pytest.fixture(params=BACKENDS)
async def group_owner_bridge(
    request: pytest.FixtureRequest,
) -> AsyncGenerator[CalDavWireBridge]:
    """Yield a `CalDavWireBridge` whose default resource owner is `/principals/team/`."""
    bridge, store, principal_store = await _make_bridge(
        request.param, owner_href=_TEAM.principal_path
    )
    try:
        async with bridge as wire_bridge:
            yield wire_bridge
    finally:
        await principal_store.close()
        await store.close()


def _extract_href_texts(xml_str: str) -> list[str]:
    """Strictly extract leaf `<DAV:href>` texts, failing on unexpected children or empty tags."""
    root = ET.fromstring(xml_str)
    hrefs: list[str] = []
    for child in root:
        assert (
            child.tag == "{DAV:}href"
        ), f"Unexpected child {child.tag!r} in {xml_str!r}"
        assert len(child) == 0, f"Nested element inside <DAV:href> in {xml_str!r}"
        assert (
            child.text is not None and child.text != ""
        ), f"Empty <DAV:href> in {xml_str!r}"
        hrefs.append(child.text)
    return hrefs


async def _set_acl(
    bridge: CalDavWireBridge, target: str, acl_xml: bytes, *, as_user: str = "alice"
) -> None:
    resp = await bridge.request(
        "ACL", target, headers={**XML_HEADERS, **user_headers(as_user)}, body=acl_xml
    )
    assert resp.status == 200


@pytest.mark.spec_invariant("I-ACL-006")
@pytest.mark.parametrize(
    ("target", "is_group", "expected_alt", "expected_members", "expected_groups"),
    [
        (
            "/principals/team/",
            True,
            ["ldap://dir.example.com/cn=team", "mailto:team@example.com"],
            ["/principals/subteam/"],
            [],
        ),
        (
            "/principals/subteam/",
            True,
            [],
            ["/principals/alice/"],
            ["/principals/team/"],
        ),
        (
            "/principals/alice/",
            False,
            ["ldap://dir.example.com/cn=alice", "mailto:alice@example.com"],
            [],
            ["/principals/subteam/"],
        ),
        ("/principals/carol/", False, [], [], []),
    ],
    ids=["top-group", "nested-group", "nested-member-direct-only", "ungrouped-user"],
)
async def test_i_acl_006_explicit_principal_group_and_alternate_uri_props(
    group_bridge: CalDavWireBridge,
    target: str,
    is_group: bool,
    expected_alt: list[str],
    expected_members: list[str],
    expected_groups: list[str],
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-006: Explicit PROPFIND returns §4.1, §4.3, and direct-only §4.4 properties."""
    resp = await group_bridge.request(
        "PROPFIND",
        target,
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_GROUP_PROPS_PROPFIND,
    )
    statuses, xml_by_tag = _extract_props_and_statuses(resp.body)
    returned_members = _extract_href_texts(xml_by_tag["{DAV:}group-member-set"])
    member_principal_urls: dict[str, str] = {}
    for member_href in returned_members:
        member_resp = await group_bridge.request(
            "PROPFIND",
            member_href,
            headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
            body=_GROUP_PROPS_PROPFIND,
        )
        assert member_resp.status == 207
        _, member_xml = _extract_props_and_statuses(member_resp.body)
        member_principal_urls[member_href] = _extract_href_texts(
            member_xml["{DAV:}principal-URL"]
        )[0]
    violations = evaluate_raw(
        "acl_principal_group_properties_read",
        policy=spec_policy,
        operation={
            "kind": "explicit_principal_props",
            "is_group": is_group,
            "expected_alternate_uris": expected_alt,
            "expected_direct_members": expected_members,
            "expected_direct_groups": expected_groups,
            "member_principal_urls": member_principal_urls,
        },
        response={
            "status": resp.status,
            "prop_statuses": statuses,
            "prop_xml": xml_by_tag,
        },
    )
    assert violations == []


@pytest.mark.spec_invariant("I-ACL-006")
async def test_i_acl_006_non_owner_with_read_grant_reads_group_props(
    group_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-006: Non-owner authenticated caller receives group props after DAV:read grant."""
    denied = await group_bridge.request(
        "PROPFIND",
        "/principals/team/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("carol")},
        body=_GROUP_PROPS_PROPFIND,
    )
    assert (
        evaluate_raw(
            "acl_group_membership_evaluation",
            policy=spec_policy,
            operation={
                "kind": "group_access",
                "expected_allowed": False,
                "authenticated": True,
                "required_privilege": "{DAV:}read",
                "target_href": "/principals/team/",
            },
            response={"status": denied.status, "body": denied.body.decode("utf-8")},
        )
        == []
    )
    await _set_acl(
        group_bridge,
        "/principals/team/",
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/carol/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>",
    )
    allowed = await group_bridge.request(
        "PROPFIND",
        "/principals/team/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("carol")},
        body=_GROUP_PROPS_PROPFIND,
    )
    statuses, xml_by_tag = _extract_props_and_statuses(allowed.body)
    assert (
        evaluate_raw(
            "acl_principal_group_properties_read",
            policy=spec_policy,
            operation={
                "kind": "explicit_principal_props",
                "is_group": True,
                "expected_alternate_uris": [
                    "ldap://dir.example.com/cn=team",
                    "mailto:team@example.com",
                ],
                "expected_direct_members": ["/principals/subteam/"],
                "expected_direct_groups": [],
                "member_principal_urls": {
                    "/principals/subteam/": "/principals/subteam/"
                },
            },
            response={
                "status": allowed.status,
                "prop_statuses": statuses,
                "prop_xml": xml_by_tag,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-006")
async def test_i_acl_006_direct_bidirectionality_across_all_principals(
    group_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-006: Every direct group-member-set edge matches the reverse group-membership edge."""
    principals: dict[str, dict[str, list[str]]] = {}
    for p in _ALL_PRINCIPALS:
        resp = await group_bridge.request(
            "PROPFIND",
            p.principal_path,
            headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
            body=_GROUP_PROPS_PROPFIND,
        )
        assert resp.status == 207
        _, xml_by_tag = _extract_props_and_statuses(resp.body)
        principals[p.principal_path] = {
            "direct_members": _extract_href_texts(xml_by_tag["{DAV:}group-member-set"]),
            "direct_groups": _extract_href_texts(xml_by_tag["{DAV:}group-membership"]),
        }
    violations = evaluate_raw(
        "acl_principal_group_properties_read",
        policy=spec_policy,
        operation={"kind": "direct_bidirectionality"},
        response={"principals": principals},
    )
    assert violations == []


@pytest.mark.spec_invariant("I-ACL-006")
@pytest.mark.parametrize(
    "target", ["/principals/team/", "/principals/alice/"], ids=["group", "user"]
)
async def test_i_acl_006_allprop_excludes_group_and_alternate_uri_props(
    group_bridge: CalDavWireBridge,
    target: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-006: Bare PROPFIND DAV:allprop omits §4.1, §4.3, and §4.4 under EXCLUDE policy."""
    resp = await group_bridge.request(
        "PROPFIND",
        target,
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_ALLPROP_PROPFIND,
    )
    statuses, _ = _extract_props_and_statuses(resp.body)
    assert (
        evaluate_raw(
            "acl_principal_group_properties_read",
            policy=spec_policy,
            operation={"kind": "allprop"},
            response={"status": resp.status, "returned_props": list(statuses.keys())},
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-014")
@pytest.mark.parametrize(
    ("prop_tag", "op_kind", "target", "patch_body", "requested_hrefs"),
    [
        (
            "{DAV:}alternate-URI-set",
            "proppatch_protected",
            "/principals/alice/",
            b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>'
            b"<D:alternate-URI-set><D:href>https://evil.example/</D:href></D:alternate-URI-set>"
            b"</D:prop></D:set></D:propertyupdate>",
            ["https://evil.example/"],
        ),
        (
            "{DAV:}alternate-URI-set",
            "proppatch_protected",
            "/principals/alice/",
            b'<D:propertyupdate xmlns:D="DAV:"><D:remove><D:prop>'
            b"<D:alternate-URI-set/>"
            b"</D:prop></D:remove></D:propertyupdate>",
            [],
        ),
        (
            "{DAV:}group-membership",
            "proppatch_protected",
            "/principals/alice/",
            b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>'
            b"<D:group-membership><D:href>/principals/team/</D:href></D:group-membership>"
            b"</D:prop></D:set></D:propertyupdate>",
            ["/principals/team/"],
        ),
        (
            "{DAV:}group-membership",
            "proppatch_protected",
            "/principals/alice/",
            b'<D:propertyupdate xmlns:D="DAV:"><D:remove><D:prop>'
            b"<D:group-membership/>"
            b"</D:prop></D:remove></D:propertyupdate>",
            [],
        ),
        (
            "{DAV:}group-member-set",
            "proppatch_group_member_set",
            "/principals/team/",
            b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>'
            b"<D:group-member-set><D:href>/principals/carol/</D:href></D:group-member-set>"
            b"</D:prop></D:set></D:propertyupdate>",
            ["/principals/carol/"],
        ),
        (
            "{DAV:}group-member-set",
            "proppatch_group_member_set",
            "/principals/team/",
            b'<D:propertyupdate xmlns:D="DAV:"><D:remove><D:prop>'
            b"<D:group-member-set/>"
            b"</D:prop></D:remove></D:propertyupdate>",
            [],
        ),
    ],
    ids=[
        "alt-uri-set",
        "alt-uri-remove",
        "membership-set",
        "membership-remove",
        "member-set-set",
        "member-set-remove",
    ],
)
async def test_i_acl_006_proppatch_on_principal_returns_405_unchanged(
    group_bridge: CalDavWireBridge,
    prop_tag: str,
    op_kind: str,
    target: str,
    patch_body: bytes,
    requested_hrefs: list[str],
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-006: PROPPATCH set/remove on principals is rejected (405) and preserves values."""
    before_resp = await group_bridge.request(
        "PROPFIND",
        target,
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_GROUP_PROPS_PROPFIND,
    )
    _, before_xml = _extract_props_and_statuses(before_resp.body)
    before_hrefs = _extract_href_texts(before_xml[prop_tag])

    patch_resp = await group_bridge.request(
        "PROPPATCH",
        target,
        headers={**XML_HEADERS, **user_headers("alice")},
        body=patch_body,
    )
    assert patch_resp.status == 405

    after_resp = await group_bridge.request(
        "PROPFIND",
        target,
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_GROUP_PROPS_PROPFIND,
    )
    _, after_xml = _extract_props_and_statuses(after_resp.body)
    after_hrefs = _extract_href_texts(after_xml[prop_tag])
    assert (
        evaluate_raw(
            "acl_principal_group_properties_write",
            policy=spec_policy,
            before={"hrefs": before_hrefs},
            operation={
                "kind": op_kind,
                "property": prop_tag,
                "requested_hrefs": requested_hrefs,
            },
            response={"status": patch_resp.status, "prop_status": None},
            after={"hrefs": after_hrefs},
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-014")
@pytest.mark.parametrize(
    ("prop_tag", "op_kind", "inner_xml", "requested_hrefs"),
    [
        (
            "{DAV:}alternate-URI-set",
            "proppatch_protected",
            b"<D:alternate-URI-set><D:href>https://evil.example/</D:href></D:alternate-URI-set>",
            ["https://evil.example/"],
        ),
        (
            "{DAV:}group-membership",
            "proppatch_protected",
            b"<D:group-membership><D:href>/principals/team/</D:href></D:group-membership>",
            ["/principals/team/"],
        ),
        (
            "{DAV:}group-member-set",
            "proppatch_group_member_set",
            b"<D:group-member-set><D:href>/principals/carol/</D:href></D:group-member-set>",
            ["/principals/carol/"],
        ),
    ],
    ids=["alt-uri", "group-membership", "group-member-set"],
)
async def test_i_acl_006_proppatch_on_calendar_rejects_protected_207_403(
    group_bridge: CalDavWireBridge,
    prop_tag: str,
    op_kind: str,
    inner_xml: bytes,
    requested_hrefs: list[str],
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-006: PROPPATCH on a calendar collection rejects §4.1/§4.3/§4.4 with 207/403."""
    assert (
        await group_bridge.request("MKCALENDAR", "/cal/", headers=user_headers("alice"))
    ).status == 201
    patch_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop>'
        + inner_xml
        + b"</D:prop></D:set></D:propertyupdate>"
    )
    patch_resp = await group_bridge.request(
        "PROPPATCH",
        "/cal/",
        headers={**XML_HEADERS, **user_headers("alice")},
        body=patch_body,
    )
    statuses, _ = _extract_props_and_statuses(patch_resp.body)
    assert statuses.get(prop_tag) == 403
    assert (
        evaluate_raw(
            "acl_principal_group_properties_write",
            policy=spec_policy,
            before={"hrefs": []},
            operation={
                "kind": op_kind,
                "property": prop_tag,
                "requested_hrefs": requested_hrefs,
            },
            response={
                "status": patch_resp.status,
                "prop_status": statuses.get(prop_tag),
            },
            after={"hrefs": []},
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-014")
@pytest.mark.parametrize("target", ["/", "/principals/"])
async def test_i_acl_006_root_and_principals_collection_return_404(
    group_bridge: CalDavWireBridge,
    target: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-006: Root `/` and `/principals/` do not define §4.1, §4.3, or §4.4 properties."""
    resp = await group_bridge.request(
        "PROPFIND",
        target,
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_GROUP_PROPS_PROPFIND,
    )
    statuses, _ = _extract_props_and_statuses(resp.body)
    assert (
        evaluate_raw(
            "acl_principal_group_properties_write",
            policy=spec_policy,
            operation={"kind": "non_principal_props"},
            response={"status": resp.status, "prop_statuses": statuses},
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-014")
async def test_i_acl_006_calendar_and_leaf_resource_return_404(
    group_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-006: Calendar collections and leaf `.ics` resources return 404 for §4.1/§4.3/§4.4."""
    assert (
        await group_bridge.request("MKCALENDAR", "/cal/", headers=user_headers("alice"))
    ).status == 201
    assert (
        await group_bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers={**ICS_HEADERS, **user_headers("alice")},
            body=_BASIC_ICS,
        )
    ).status == 201
    for target in ("/cal/", "/cal/ev.ics"):
        resp = await group_bridge.request(
            "PROPFIND",
            target,
            headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
            body=_GROUP_PROPS_PROPFIND,
        )
        statuses, _ = _extract_props_and_statuses(resp.body)
        assert (
            evaluate_raw(
                "acl_principal_group_properties_write",
                policy=spec_policy,
                operation={"kind": "non_principal_props"},
                response={"status": resp.status, "prop_statuses": statuses},
            )
            == []
        )


@pytest.mark.spec_invariant("I-ACL-014")
async def test_i_acl_006_ordinary_collection_returns_404(
    group_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-006: Ordinary MKCOL collections return 404 for §4.1, §4.3, and §4.4."""
    assert (
        await group_bridge.request("MKCOL", "/plain/", headers=user_headers("alice"))
    ).status == 201
    resp = await group_bridge.request(
        "PROPFIND",
        "/plain/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_GROUP_PROPS_PROPFIND,
    )
    statuses, _ = _extract_props_and_statuses(resp.body)
    assert (
        evaluate_raw(
            "acl_principal_group_properties_write",
            policy=spec_policy,
            operation={"kind": "non_principal_props"},
            response={"status": resp.status, "prop_statuses": statuses},
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-006")
async def test_i_acl_006_unauthenticated_and_unmapped_principal_controls(
    group_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-006: Unauthenticated PROPFIND denies with need-privileges without leaking; unmapped returns 404."""
    unauth = await group_bridge.request(
        "PROPFIND",
        "/principals/team/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_GROUP_PROPS_PROPFIND,
    )
    assert (
        evaluate_raw(
            "acl_group_membership_evaluation",
            policy=spec_policy,
            operation={
                "kind": "group_access",
                "expected_allowed": False,
                "authenticated": False,
                "required_privilege": "{DAV:}read",
                "target_href": "/principals/team/",
            },
            response={"status": unauth.status, "body": unauth.body.decode("utf-8")},
        )
        == []
    )
    assert b"group-member-set" not in unauth.body
    assert b"alternate-URI-set" not in unauth.body
    assert b"group-membership" not in unauth.body

    missing = await group_bridge.request(
        "PROPFIND",
        "/principals/missing/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_GROUP_PROPS_PROPFIND,
    )
    assert missing.status == 404


@pytest.mark.spec_invariant("I-ACL-006")
async def test_i_acl_006_expand_property_expands_members_and_preserves_ldap_uri(
    group_bridge: CalDavWireBridge,
) -> None:
    """I-ACL-006: expand-property expands group-member-set/membership and leaves ldap:// unexpanded."""
    expand_team = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:expand-property xmlns:D="DAV:">'
        b'<D:property name="alternate-URI-set"><D:property name="displayname"/></D:property>'
        b'<D:property name="group-member-set"><D:property name="displayname"/></D:property>'
        b"</D:expand-property>"
    )
    team_resp = await group_bridge.request(
        "REPORT",
        "/principals/team/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=expand_team,
    )
    assert team_resp.status == 207
    team_root = ET.fromstring(team_resp.body)
    alt_elem = team_root.find(".//{DAV:}alternate-URI-set")
    assert alt_elem is not None
    assert alt_elem.findall("{DAV:}response") == []
    assert _extract_href_texts(ET.tostring(alt_elem, encoding="unicode")) == [
        "ldap://dir.example.com/cn=team",
        "mailto:team@example.com",
    ]
    member_elem = team_root.find(".//{DAV:}group-member-set")
    assert member_elem is not None
    member_resp_elem = member_elem.find("{DAV:}response")
    assert member_resp_elem is not None
    assert member_resp_elem.findtext("{DAV:}href") == "/principals/subteam/"
    assert member_resp_elem.findtext(".//{DAV:}displayname") == "Subteam"

    expand_sub = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:expand-property xmlns:D="DAV:">'
        b'<D:property name="group-membership"><D:property name="displayname"/></D:property>'
        b"</D:expand-property>"
    )
    sub_resp = await group_bridge.request(
        "REPORT",
        "/principals/subteam/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=expand_sub,
    )
    assert sub_resp.status == 207
    sub_root = ET.fromstring(sub_resp.body)
    grp_resp_elem = sub_root.find(".//{DAV:}group-membership/{DAV:}response")
    assert grp_resp_elem is not None
    assert grp_resp_elem.findtext("{DAV:}href") == "/principals/team/"
    assert grp_resp_elem.findtext(".//{DAV:}displayname") == "Team"


@pytest.mark.spec_invariant("I-ACL-006")
async def test_i_acl_006_principal_property_search_returns_group_and_alt_uri_props(
    group_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-006: principal-property-search renders §4.1, §4.3, and §4.4 with 200 propstat."""
    search_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:principal-property-search xmlns:D="DAV:">'
        b"<D:property-search><D:prop><D:displayname/></D:prop><D:match>Team</D:match></D:property-search>"
        b"<D:prop><D:alternate-URI-set/><D:group-member-set/><D:group-membership/></D:prop>"
        b"</D:principal-property-search>"
    )
    search_resp = await group_bridge.request(
        "REPORT",
        "/principals/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=search_body,
    )
    assert search_resp.status == 207
    root = ET.fromstring(search_resp.body)
    by_href = {
        resp_elem.findtext("{DAV:}href"): resp_elem
        for resp_elem in root.findall("{DAV:}response")
    }
    team_elem = by_href["/principals/team/"]
    assert team_elem is not None
    statuses, xml_by_tag = _extract_props_and_statuses(
        f'<D:multistatus xmlns:D="DAV:">{ET.tostring(team_elem, encoding="unicode")}</D:multistatus>'.encode()
    )
    assert (
        evaluate_raw(
            "acl_principal_group_properties_read",
            policy=spec_policy,
            operation={
                "kind": "explicit_principal_props",
                "is_group": True,
                "expected_alternate_uris": [
                    "ldap://dir.example.com/cn=team",
                    "mailto:team@example.com",
                ],
                "expected_direct_members": ["/principals/subteam/"],
                "expected_direct_groups": [],
                "member_principal_urls": {
                    "/principals/subteam/": "/principals/subteam/"
                },
            },
            response={
                "status": search_resp.status,
                "prop_statuses": statuses,
                "prop_xml": xml_by_tag,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-007")
@pytest.mark.parametrize(
    "member_user", ["subteam", "alice"], ids=["direct", "transitive"]
)
async def test_i_acl_007_group_href_grant_authorizes_direct_and_transitive_members(
    group_bridge: CalDavWireBridge,
    member_user: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-007: Group DAV:href grant authorizes direct and transitive members and denies non-members/anon."""
    assert (
        await group_bridge.request(
            "MKCALENDAR", "/team/", headers=user_headers("alice")
        )
    ).status == 201
    await _set_acl(
        group_bridge,
        "/team/",
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/team/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege>"
        b"<D:privilege><D:read-current-user-privilege-set/></D:privilege></D:grant></D:ace>"
        b"</D:acl>",
    )

    member_resp = await group_bridge.request(
        "PROPFIND",
        "/team/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers(member_user)},
        body=_CUPS_PROPFIND,
    )
    assert (
        evaluate_raw(
            "acl_group_membership_evaluation",
            policy=spec_policy,
            operation={
                "kind": "group_access",
                "expected_allowed": True,
                "allowed_statuses": [207],
                "authenticated": True,
                "required_privilege": "{DAV:}read-current-user-privilege-set",
                "target_href": "/team/",
            },
            response={"status": member_resp.status},
        )
        == []
    )
    statuses, xml_by_tag = _extract_props_and_statuses(member_resp.body)
    assert (
        evaluate_raw(
            "acl_group_membership_evaluation",
            policy=spec_policy,
            operation={
                "kind": "group_cups",
                "expected_included": [
                    "{DAV:}read",
                    "{DAV:}read-current-user-privilege-set",
                ],
                "expected_excluded": ["{DAV:}write-content", "{DAV:}write-acl"],
            },
            response={
                "status": member_resp.status,
                "prop_status": statuses.get("{DAV:}current-user-privilege-set"),
                "cups_xml": xml_by_tag.get("{DAV:}current-user-privilege-set"),
            },
        )
        == []
    )

    for label, hdrs, authed in (
        ("carol", user_headers("carol"), True),
        ("anon", {}, False),
    ):
        denied = await group_bridge.request(
            "PROPFIND",
            "/team/",
            headers={**XML_HEADERS, "Depth": "0", **hdrs},
            body=_CUPS_PROPFIND,
        )
        assert (
            evaluate_raw(
                "acl_group_membership_evaluation",
                policy=spec_policy,
                operation={
                    "kind": "group_access",
                    "expected_allowed": False,
                    "authenticated": authed,
                    "required_privilege": "{DAV:}read-current-user-privilege-set",
                    "target_href": "/team/",
                },
                response={
                    "status": denied.status,
                    "body": denied.body.decode("utf-8"),
                },
            )
            == []
        ), label


@pytest.mark.spec_invariant("I-ACL-007")
async def test_i_acl_007_group_write_grant_on_ordinary_collection_and_calendar_put_delete(
    group_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-007: Group write privileges govern PUT, DELETE, and PROPFIND on ordinary and calendar collections."""
    assert (
        await group_bridge.request("MKCOL", "/shared/", headers=user_headers("alice"))
    ).status == 201
    assert (
        await group_bridge.request(
            "MKCALENDAR", "/cal-w/", headers=user_headers("alice")
        )
    ).status == 201
    acl_xml = (
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/team/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege>"
        b"<D:privilege><D:write/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    await _set_acl(group_bridge, "/shared/", acl_xml)
    await _set_acl(group_bridge, "/cal-w/", acl_xml)

    shared_ok = await group_bridge.request(
        "PROPFIND",
        "/shared/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("subteam")},
        body=_ALLPROP_PROPFIND,
    )
    assert shared_ok.status == 207

    put_ok = await group_bridge.request(
        "PUT",
        "/cal-w/ev.ics",
        headers={**ICS_HEADERS, **user_headers("subteam")},
        body=_BASIC_ICS,
    )
    assert (
        evaluate_raw(
            "acl_group_membership_evaluation",
            policy=spec_policy,
            operation={
                "kind": "group_access",
                "expected_allowed": True,
                "allowed_statuses": [201],
                "authenticated": True,
                "required_privilege": "{DAV:}bind",
                "target_href": "/cal-w/",
            },
            response={"status": put_ok.status},
        )
        == []
    )
    put_denied = await group_bridge.request(
        "PUT",
        "/cal-w/denied.ics",
        headers={**ICS_HEADERS, **user_headers("carol")},
        body=_BASIC_ICS,
    )
    assert (
        evaluate_raw(
            "acl_group_membership_evaluation",
            policy=spec_policy,
            operation={
                "kind": "group_access",
                "expected_allowed": False,
                "authenticated": True,
                "required_privilege": "{DAV:}bind",
                "target_href": "/cal-w/",
            },
            response={
                "status": put_denied.status,
                "body": put_denied.body.decode("utf-8"),
            },
        )
        == []
    )
    del_ok = await group_bridge.request(
        "DELETE", "/cal-w/ev.ics", headers=user_headers("alice")
    )
    assert del_ok.status == 204


@pytest.mark.spec_invariant("I-ACL-007")
async def test_i_acl_007_cyclic_groups_terminate_and_match_members(
    group_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-007: Cyclic group graphs terminate safely, grant members, and deny non-members."""
    assert (
        await group_bridge.request("MKCALENDAR", "/cyc/", headers=user_headers("alice"))
    ).status == 201
    await _set_acl(
        group_bridge,
        "/cyc/",
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/cycle-b/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>",
    )

    bob_resp = await group_bridge.request(
        "PROPFIND",
        "/cyc/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("bob")},
        body=_ALLPROP_PROPFIND,
    )
    assert (
        evaluate_raw(
            "acl_group_membership_evaluation",
            policy=spec_policy,
            operation={
                "kind": "group_access",
                "expected_allowed": True,
                "allowed_statuses": [207],
                "authenticated": True,
                "required_privilege": "{DAV:}read",
                "target_href": "/cyc/",
            },
            response={"status": bob_resp.status},
        )
        == []
    )

    carol_resp = await group_bridge.request(
        "PROPFIND",
        "/cyc/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("carol")},
        body=_ALLPROP_PROPFIND,
    )
    assert (
        evaluate_raw(
            "acl_group_membership_evaluation",
            policy=spec_policy,
            operation={
                "kind": "group_access",
                "expected_allowed": False,
                "authenticated": True,
                "required_privilege": "{DAV:}read",
                "target_href": "/cyc/",
            },
            response={
                "status": carol_resp.status,
                "body": carol_resp.body.decode("utf-8"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-007")
async def test_i_acl_007_property_owner_group_matches_across_propfind_and_calendar_query(
    group_owner_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-007: DAV:property <DAV:owner/> matches transitive group members across PROPFIND and calendar-query."""
    assert (
        await group_owner_bridge.request(
            "MKCALENDAR", "/grp-own/", headers=user_headers("alice")
        )
    ).status == 201
    await _set_acl(
        group_owner_bridge,
        "/grp-own/",
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:property><D:owner/></D:property></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"</D:acl>",
    )
    assert (
        await group_owner_bridge.request(
            "PUT",
            "/grp-own/ev.ics",
            headers={**ICS_HEADERS, **user_headers("alice")},
            body=_BASIC_ICS,
        )
    ).status == 201

    pf_resp = await group_owner_bridge.request(
        "PROPFIND",
        "/grp-own/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_CUPS_PROPFIND,
    )
    pf_statuses, pf_xml = _extract_props_and_statuses(pf_resp.body)
    assert (
        evaluate_raw(
            "acl_group_membership_evaluation",
            policy=spec_policy,
            operation={
                "kind": "group_cups",
                "expected_included": ["{DAV:}read", "{DAV:}write-content"],
                "expected_excluded": [],
            },
            response={
                "status": pf_resp.status,
                "prop_status": pf_statuses.get("{DAV:}current-user-privilege-set"),
                "cups_xml": pf_xml.get("{DAV:}current-user-privilege-set"),
            },
        )
        == []
    )

    query_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/><D:current-user-privilege-set/></D:prop>"
        b'<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
        b"</C:calendar-query>"
    )
    q_resp = await group_owner_bridge.request(
        "REPORT",
        "/grp-own/",
        headers={**XML_HEADERS, "Depth": "1", **user_headers("alice")},
        body=query_body,
    )
    statuses, xml_by_tag = _extract_props_and_statuses(q_resp.body)
    assert (
        evaluate_raw(
            "acl_group_membership_evaluation",
            policy=spec_policy,
            operation={
                "kind": "group_cups",
                "expected_included": ["{DAV:}read", "{DAV:}write-content"],
                "expected_excluded": [],
            },
            response={
                "status": q_resp.status,
                "prop_status": statuses.get("{DAV:}current-user-privilege-set"),
                "cups_xml": xml_by_tag.get("{DAV:}current-user-privilege-set"),
            },
        )
        == []
    )

    carol_denied = await group_owner_bridge.request(
        "GET", "/grp-own/ev.ics", headers=user_headers("carol")
    )
    assert (
        evaluate_raw(
            "acl_group_membership_evaluation",
            policy=spec_policy,
            operation={
                "kind": "group_access",
                "expected_allowed": False,
                "authenticated": True,
                "required_privilege": "{DAV:}read",
                "target_href": "/grp-own/ev.ics",
            },
            response={
                "status": carol_denied.status,
                "body": carol_denied.body.decode("utf-8"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-007")
@pytest.mark.parametrize(
    "member_user", ["subteam", "alice"], ids=["direct", "transitive"]
)
async def test_i_acl_007_self_on_group_principal_matches_members(
    group_bridge: CalDavWireBridge,
    member_user: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-007: DAV:self on a group principal authorizes direct/transitive members and denies others."""
    await _set_acl(
        group_bridge,
        "/principals/team/",
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:self/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>",
    )

    member_resp = await group_bridge.request(
        "PROPFIND",
        "/principals/team/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers(member_user)},
        body=_GROUP_PROPS_PROPFIND,
    )
    assert member_resp.status == 207

    for label, hdrs, authed in (
        ("carol", user_headers("carol"), True),
        ("anon", {}, False),
    ):
        denied = await group_bridge.request(
            "PROPFIND",
            "/principals/team/",
            headers={**XML_HEADERS, "Depth": "0", **hdrs},
            body=_GROUP_PROPS_PROPFIND,
        )
        assert (
            evaluate_raw(
                "acl_group_membership_evaluation",
                policy=spec_policy,
                operation={
                    "kind": "group_access",
                    "expected_allowed": False,
                    "authenticated": authed,
                    "required_privilege": "{DAV:}read",
                    "target_href": "/principals/team/",
                },
                response={
                    "status": denied.status,
                    "body": denied.body.decode("utf-8"),
                },
            )
            == []
        ), label


@pytest.mark.spec_invariant("I-ACL-007")
async def test_i_acl_007_invert_group_excludes_members_and_allows_non_members_and_anon(
    group_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-007: DAV:invert around a group excludes members while matching non-members and anon."""
    assert (
        await group_bridge.request("MKCALENDAR", "/inv/", headers=user_headers("alice"))
    ).status == 201
    await _set_acl(
        group_bridge,
        "/inv/",
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        b"<D:ace><D:invert><D:principal><D:href>/principals/team/</D:href></D:principal></D:invert>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>",
    )
    for hdrs in (user_headers("carol"), {}):
        allowed = await group_bridge.request(
            "PROPFIND",
            "/inv/",
            headers={**XML_HEADERS, "Depth": "0", **hdrs},
            body=_ALLPROP_PROPFIND,
        )
        assert allowed.status == 207

    denied = await group_bridge.request(
        "PROPFIND",
        "/inv/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_ALLPROP_PROPFIND,
    )
    assert (
        evaluate_raw(
            "acl_group_membership_evaluation",
            policy=spec_policy,
            operation={
                "kind": "group_access",
                "expected_allowed": False,
                "authenticated": True,
                "required_privilege": "{DAV:}read",
                "target_href": "/inv/",
            },
            response={"status": denied.status, "body": denied.body.decode("utf-8")},
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-007")
async def test_i_acl_007_group_and_user_first_match_precedence(
    group_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-007: First-match ACE ordering honors both group-deny-before-user-grant and user-grant-before-group-deny."""
    assert (
        await group_bridge.request(
            "MKCALENDAR", "/deny-first/", headers=user_headers("alice")
        )
    ).status == 201
    await _set_acl(
        group_bridge,
        "/deny-first/",
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/team/</D:href></D:principal>"
        b"<D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"</D:acl>",
    )
    denied = await group_bridge.request(
        "PROPFIND",
        "/deny-first/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_ALLPROP_PROPFIND,
    )
    assert (
        evaluate_raw(
            "acl_group_membership_evaluation",
            policy=spec_policy,
            operation={
                "kind": "group_access",
                "expected_allowed": False,
                "authenticated": True,
                "required_privilege": "{DAV:}read",
                "target_href": "/deny-first/",
            },
            response={"status": denied.status, "body": denied.body.decode("utf-8")},
        )
        == []
    )

    assert (
        await group_bridge.request(
            "MKCALENDAR", "/grant-first/", headers=user_headers("alice")
        )
    ).status == 201
    await _set_acl(
        group_bridge,
        "/grant-first/",
        b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/team/</D:href></D:principal>"
        b"<D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace>"
        b"</D:acl>",
    )
    allowed = await group_bridge.request(
        "PROPFIND",
        "/grant-first/",
        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
        body=_ALLPROP_PROPFIND,
    )
    assert (
        evaluate_raw(
            "acl_group_membership_evaluation",
            policy=spec_policy,
            operation={
                "kind": "group_access",
                "expected_allowed": True,
                "allowed_statuses": [207],
                "authenticated": True,
                "required_privilege": "{DAV:}read",
                "target_href": "/grant-first/",
            },
            response={"status": allowed.status},
        )
        == []
    )


async def test_concurrent_propfind_and_expand_property_no_deadlock() -> None:
    """Concurrent PROPFIND and REPORT DAV:expand-property on :memory: SQLite stores do not deadlock."""
    bridge, store, principal_store = await _make_bridge(
        "sqlite", owner_href=_ALICE.principal_path
    )
    expand_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:expand-property xmlns:D="DAV:">'
        b'<D:property name="group-member-set"><D:property name="displayname"/></D:property>'
        b"</D:expand-property>"
    )
    try:
        async with bridge as wire_bridge:
            assert (
                await wire_bridge.request(
                    "MKCALENDAR", "/cal/", headers=user_headers("alice")
                )
            ).status == 201

            async def _run_pair() -> list[int]:
                pf, exp = await asyncio.gather(
                    wire_bridge.request(
                        "PROPFIND",
                        "/cal/",
                        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
                        body=_ALLPROP_PROPFIND,
                    ),
                    wire_bridge.request(
                        "REPORT",
                        "/principals/team/",
                        headers={**XML_HEADERS, "Depth": "0", **user_headers("alice")},
                        body=expand_body,
                    ),
                )
                return [pf.status, exp.status]

            results = await asyncio.wait_for(
                asyncio.gather(*(_run_pair() for _ in range(16))), timeout=5.0
            )
            assert results == [[207, 207]] * 16
    finally:
        await principal_store.close()
        await store.close()
