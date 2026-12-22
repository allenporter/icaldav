"""Live wire compliance suite for `I-ACL-004` (RFC 3744 §6/§7 & RFC 4791 §6.1/§7.10).

Tests ordered ACE evaluation, method privilege enforcement, `<DAV:need-privileges>`,
`CALDAV:free-busy-query` 404/403 access control, and `MOVE`/`COPY` ACL preservation/reset
over real HTTP via `CalDavWireBridge` on both `memory` and `sqlite` backends.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import pytest
from aiohttp import web
from aiohttp.typedefs import Handler

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalInfo
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import LocalStore

from .caldav_bridge import CalDavWireBridge, StoreBackend, parse_multistatus_verbatim
from .invariant_registry import evaluate_raw
from .oracle_policy import ICALDAV_SERVER_POLICY
from .test_caldav_acl_method_compliance import _fetch_acl_aces

XML_HEADERS = {"Content-Type": "application/xml; charset=utf-8"}
BACKENDS: tuple[StoreBackend, ...] = ("memory", "sqlite")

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

_SAMPLE_ICS = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:acl-enf-1\r\nDTSTAMP:20260101T000000Z\r\n"
    b"DTSTART:20260104T150000Z\r\nDTEND:20260104T160000Z\r\n"
    b"END:VEVENT\r\nEND:VCALENDAR\r\n"
)

_FREE_BUSY_QUERY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b'<C:time-range start="20260104T000000Z" end="20260105T000000Z"/>'
    b"</C:free-busy-query>"
)


@web.middleware
async def _test_user_middleware(
    request: web.Request, handler: Handler
) -> web.StreamResponse:
    """Populate `request['user']` from `X-Test-User` header for multi-principal tests."""
    user = request.headers.get("X-Test-User")
    if user:
        request["user"] = user
    return await handler(request)


def _user_headers(user: str | None, *, xml: bool = False) -> dict[str, str]:
    """Build request headers optionally setting `X-Test-User` and XML Content-Type."""
    headers: dict[str, str] = dict(XML_HEADERS) if xml else {}
    if user is not None:
        headers["X-Test-User"] = user
    return headers


@asynccontextmanager
async def _multi_user_bridge(
    backend: StoreBackend,
) -> AsyncGenerator[CalDavWireBridge]:
    """Create a CalDavWireBridge with `alice` and `bob` principals and user middleware."""
    store: LocalStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    principal_store = InMemoryPrincipalStore(principals=[_ALICE, _BOB])
    app = create_app(store, principal_store=principal_store)
    app.middlewares.append(_test_user_middleware)
    try:
        async with CalDavWireBridge(app=app) as bridge:
            yield bridge
    finally:
        if isinstance(store, SQLiteStore):
            await store.close()


def _parse_current_user_privileges(body: bytes) -> set[str]:
    """Strictly extract Clark-notation privilege tags from PROPFIND current-user-privilege-set (zero-fixup)."""
    ms = parse_multistatus_verbatim(body)
    if len(ms.entries) != 1:
        raise AssertionError(f"Expected 1 multistatus entry, got {len(ms.entries)}")
    for ps in ms.entries[0].propstats:
        for prop in ps.props_by_tag("{DAV:}current-user-privilege-set"):
            if ps.status is None or " 200 " not in ps.status:
                raise AssertionError(
                    f"Expected 200 OK propstat for current-user-privilege-set, got {ps.status!r}"
                )
            elem = ET.fromstring(prop.xml)
            privs: set[str] = set()
            for child in elem:
                if child.tag != "{DAV:}privilege" or len(child) != 1:
                    raise AssertionError(
                        f"Malformed current-user-privilege-set child: {ET.tostring(child, encoding='unicode')}"
                    )
                privs.add(child[0].tag)
            return privs
    raise AssertionError(
        "DAV:current-user-privilege-set not found in PROPFIND response"
    )


def test_parse_current_user_privileges_rejects_malformed_or_non_200() -> None:
    """Zero-fixup canary: _parse_current_user_privileges fails loudly on non-200 or malformed children."""
    non_200 = (
        b'<D:multistatus xmlns:D="DAV:"><D:response><D:href>/cal/</D:href>'
        b"<D:propstat><D:prop><D:current-user-privilege-set/></D:prop>"
        b"<D:status>HTTP/1.1 403 Forbidden</D:status></D:propstat>"
        b"</D:response></D:multistatus>"
    )
    with pytest.raises(AssertionError, match="200 OK"):
        _parse_current_user_privileges(non_200)

    malformed = (
        b'<D:multistatus xmlns:D="DAV:"><D:response><D:href>/cal/</D:href>'
        b"<D:propstat><D:prop><D:current-user-privilege-set>"
        b"<D:privilege><D:read/><D:write/></D:privilege>"
        b"</D:current-user-privilege-set></D:prop>"
        b"<D:status>HTTP/1.1 200 OK</D:status></D:propstat>"
        b"</D:response></D:multistatus>"
    )
    with pytest.raises(AssertionError, match="Malformed"):
        _parse_current_user_privileges(malformed)


# ---------------------------------------------------------------------------
# Passing controls (already satisfied by PR #112 / PR #114)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_004_move_preserves_custom_aces(backend: StoreBackend) -> None:
    """I-ACL-004 (control): RFC 3744 §7.3 MOVE preserves non-inherited, non-protected ACEs."""
    custom_acl = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    async with _multi_user_bridge(backend) as bridge:
        assert (
            await bridge.request("MKCALENDAR", "/cal/", headers=_user_headers("alice"))
        ).status == 201
        assert (
            await bridge.request(
                "PUT", "/cal/a.ics", headers=_user_headers("alice"), body=_SAMPLE_ICS
            )
        ).status == 201
        assert (
            await bridge.request(
                "ACL",
                "/cal/a.ics",
                headers=_user_headers("alice", xml=True),
                body=custom_acl,
            )
        ).status == 200
        before_aces, _ = await _fetch_acl_aces(
            bridge, "/cal/a.ics", headers=_user_headers("alice")
        )

        resp = await bridge.request(
            "MOVE",
            "/cal/a.ics",
            headers={**_user_headers("alice"), "Destination": "/cal/b.ics"},
        )
        after_aces, _ = await _fetch_acl_aces(
            bridge, "/cal/b.ics", headers=_user_headers("alice")
        )
        violations = evaluate_raw(
            "acl_evaluation_and_enforcement",
            policy=ICALDAV_SERVER_POLICY,
            before={"source_acl_aces": before_aces},
            operation={"kind": "copy_move_acl", "method": "MOVE"},
            response={"status": resp.status},
            after={"dest_acl_aces": after_aces},
        )
        assert violations == []


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_004_copy_resets_destination_acl(backend: StoreBackend) -> None:
    """I-ACL-004 (control): RFC 3744 §7.4 COPY resets destination ACL to creation default."""
    custom_acl = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    async with _multi_user_bridge(backend) as bridge:
        assert (
            await bridge.request("MKCALENDAR", "/cal/", headers=_user_headers("alice"))
        ).status == 201
        assert (
            await bridge.request("MKCALENDAR", "/dst/", headers=_user_headers("alice"))
        ).status == 201
        assert (
            await bridge.request(
                "PUT", "/cal/a.ics", headers=_user_headers("alice"), body=_SAMPLE_ICS
            )
        ).status == 201
        default_aces, _ = await _fetch_acl_aces(
            bridge, "/cal/a.ics", headers=_user_headers("alice")
        )
        assert (
            await bridge.request(
                "ACL",
                "/cal/a.ics",
                headers=_user_headers("alice", xml=True),
                body=custom_acl,
            )
        ).status == 200
        before_aces, _ = await _fetch_acl_aces(
            bridge, "/cal/a.ics", headers=_user_headers("alice")
        )

        resp = await bridge.request(
            "COPY",
            "/cal/a.ics",
            headers={**_user_headers("alice"), "Destination": "/dst/copy.ics"},
        )
        after_aces, _ = await _fetch_acl_aces(
            bridge, "/dst/copy.ics", headers=_user_headers("alice")
        )
        violations = evaluate_raw(
            "acl_evaluation_and_enforcement",
            policy=ICALDAV_SERVER_POLICY,
            before={"source_acl_aces": before_aces},
            operation={"kind": "copy_move_acl", "method": "COPY"},
            response={"status": resp.status},
            after={"dest_acl_aces": after_aces, "default_acl_aces": default_aces},
        )
        assert violations == []


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_004_free_busy_query_on_resource_returns_403(
    backend: StoreBackend,
) -> None:
    """I-ACL-004 (control): RFC 4791 §7.10 free-busy-query on a calendar object resource MUST return 403."""
    async with _multi_user_bridge(backend) as bridge:
        assert (
            await bridge.request("MKCALENDAR", "/cal/", headers=_user_headers("alice"))
        ).status == 201
        assert (
            await bridge.request(
                "PUT", "/cal/a.ics", headers=_user_headers("alice"), body=_SAMPLE_ICS
            )
        ).status == 201
        resp = await bridge.request(
            "REPORT",
            "/cal/a.ics",
            headers=_user_headers("alice", xml=True),
            body=_FREE_BUSY_QUERY,
        )
        violations = evaluate_raw(
            "acl_evaluation_and_enforcement",
            policy=ICALDAV_SERVER_POLICY,
            operation={
                "kind": "free_busy_query_access",
                "target_is_collection": False,
                "expected_allowed": False,
            },
            response={"status": resp.status},
        )
        assert violations == []


# ---------------------------------------------------------------------------
# Strict xfail burndowns for PR 6 (ACL evaluation engine & method enforcement)
# ---------------------------------------------------------------------------


@pytest.mark.xfail(
    strict=True,
    reason="PR 6 burndown: GET does not yet evaluate per-resource ACL or return 403 <D:need-privileges>",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_004_get_denied_returns_403_need_privileges(
    backend: StoreBackend,
) -> None:
    """I-ACL-004: Denied GET returns 403 with <D:error><D:need-privileges> listing DAV:read."""
    alice_only_acl = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    async with _multi_user_bridge(backend) as bridge:
        assert (
            await bridge.request("MKCALENDAR", "/cal/", headers=_user_headers("alice"))
        ).status == 201
        assert (
            await bridge.request(
                "PUT", "/cal/a.ics", headers=_user_headers("alice"), body=_SAMPLE_ICS
            )
        ).status == 201
        assert (
            await bridge.request(
                "ACL",
                "/cal/a.ics",
                headers=_user_headers("alice", xml=True),
                body=alice_only_acl,
            )
        ).status == 200

        # Authorized control: alice can GET
        ok_resp = await bridge.request(
            "GET", "/cal/a.ics", headers=_user_headers("alice")
        )
        assert (
            evaluate_raw(
                "acl_evaluation_and_enforcement",
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "kind": "method_access",
                    "expected_allowed": True,
                    "allowed_statuses": [200],
                },
                response={"status": ok_resp.status},
            )
            == []
        )

        # Denied: bob lacks DAV:read
        denied = await bridge.request("GET", "/cal/a.ics", headers=_user_headers("bob"))
        violations = evaluate_raw(
            "acl_evaluation_and_enforcement",
            policy=ICALDAV_SERVER_POLICY,
            operation={
                "kind": "method_access",
                "expected_allowed": False,
                "required_privilege": "{DAV:}read",
                "target_href": "/cal/a.ics",
            },
            response={"status": denied.status, "body": denied.body},
        )
        assert violations == []


@pytest.mark.xfail(
    strict=True,
    reason="PR 6 burndown: ordered first-match grant-before-deny vs deny-before-grant is not yet enforced",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_004_first_match_ace_ordering(backend: StoreBackend) -> None:
    """I-ACL-004: RFC 3744 §6 ordered first-match: grant-then-deny allows; deny-then-grant denies."""
    grant_then_deny = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:all/></D:principal>"
        b"<D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace>"
        b"</D:acl>"
    )
    deny_then_grant = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace>"
        b"<D:ace><D:principal><D:all/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    async with _multi_user_bridge(backend) as bridge:
        assert (
            await bridge.request("MKCALENDAR", "/cal/", headers=_user_headers("alice"))
        ).status == 201
        assert (
            await bridge.request(
                "PUT", "/cal/a.ics", headers=_user_headers("alice"), body=_SAMPLE_ICS
            )
        ).status == 201

        assert (
            await bridge.request(
                "ACL",
                "/cal/a.ics",
                headers=_user_headers("alice", xml=True),
                body=grant_then_deny,
            )
        ).status == 200
        allowed_resp = await bridge.request(
            "GET", "/cal/a.ics", headers=_user_headers("bob")
        )
        assert (
            evaluate_raw(
                "acl_evaluation_and_enforcement",
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "kind": "method_access",
                    "expected_allowed": True,
                    "allowed_statuses": [200],
                },
                response={"status": allowed_resp.status},
            )
            == []
        )

        assert (
            await bridge.request(
                "ACL",
                "/cal/a.ics",
                headers=_user_headers("alice", xml=True),
                body=deny_then_grant,
            )
        ).status == 200
        denied_resp = await bridge.request(
            "GET", "/cal/a.ics", headers=_user_headers("bob")
        )
        assert (
            evaluate_raw(
                "acl_evaluation_and_enforcement",
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "kind": "method_access",
                    "expected_allowed": False,
                    "required_privilege": "{DAV:}read",
                    "target_href": "/cal/a.ics",
                },
                response={"status": denied_resp.status, "body": denied_resp.body},
            )
            == []
        )


@pytest.mark.xfail(
    strict=True,
    reason="PR 6 burndown: DAV:invert ACE evaluation is not yet enforced",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_004_invert_ace_denies_non_matching_principals(
    backend: StoreBackend,
) -> None:
    """I-ACL-004: <D:invert> denies everyone except alice while granting alice."""
    invert_acl = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:invert><D:principal><D:href>/principals/alice/</D:href></D:principal></D:invert>"
        b"<D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace>"
        b"<D:ace><D:principal><D:all/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    async with _multi_user_bridge(backend) as bridge:
        assert (
            await bridge.request("MKCALENDAR", "/cal/", headers=_user_headers("alice"))
        ).status == 201
        assert (
            await bridge.request(
                "PUT", "/cal/a.ics", headers=_user_headers("alice"), body=_SAMPLE_ICS
            )
        ).status == 201
        assert (
            await bridge.request(
                "ACL",
                "/cal/a.ics",
                headers=_user_headers("alice", xml=True),
                body=invert_acl,
            )
        ).status == 200

        alice_resp = await bridge.request(
            "GET", "/cal/a.ics", headers=_user_headers("alice")
        )
        assert alice_resp.status == 200

        bob_resp = await bridge.request(
            "GET", "/cal/a.ics", headers=_user_headers("bob")
        )
        violations = evaluate_raw(
            "acl_evaluation_and_enforcement",
            policy=ICALDAV_SERVER_POLICY,
            operation={
                "kind": "method_access",
                "expected_allowed": False,
                "required_privilege": "{DAV:}read",
                "target_href": "/cal/a.ics",
            },
            response={"status": bob_resp.status, "body": bob_resp.body},
        )
        assert violations == []


@pytest.mark.xfail(
    strict=True,
    reason="PR 6 burndown: write-content, unbind, and write-acl privileges are not yet enforced on PUT/DELETE/ACL",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_004_write_delete_and_acl_method_privileges(
    backend: StoreBackend,
) -> None:
    """I-ACL-004: RFC 3744 Appendix B enforces write-content on PUT, unbind on DELETE, write-acl on ACL."""
    read_only_for_bob = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    async with _multi_user_bridge(backend) as bridge:
        assert (
            await bridge.request("MKCALENDAR", "/cal/", headers=_user_headers("alice"))
        ).status == 201
        assert (
            await bridge.request(
                "PUT", "/cal/a.ics", headers=_user_headers("alice"), body=_SAMPLE_ICS
            )
        ).status == 201
        assert (
            await bridge.request(
                "ACL",
                "/cal/",
                headers=_user_headers("alice", xml=True),
                body=read_only_for_bob,
            )
        ).status == 200
        assert (
            await bridge.request(
                "ACL",
                "/cal/a.ics",
                headers=_user_headers("alice", xml=True),
                body=read_only_for_bob,
            )
        ).status == 200

        # PUT existing resource requires DAV:write-content
        put_resp = await bridge.request(
            "PUT", "/cal/a.ics", headers=_user_headers("bob"), body=_SAMPLE_ICS
        )
        assert (
            evaluate_raw(
                "acl_evaluation_and_enforcement",
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "kind": "method_access",
                    "expected_allowed": False,
                    "required_privilege": "{DAV:}write-content",
                    "target_href": "/cal/a.ics",
                },
                response={"status": put_resp.status, "body": put_resp.body},
            )
            == []
        )

        # DELETE requires DAV:unbind on parent collection
        del_resp = await bridge.request(
            "DELETE", "/cal/a.ics", headers=_user_headers("bob")
        )
        assert (
            evaluate_raw(
                "acl_evaluation_and_enforcement",
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "kind": "method_access",
                    "expected_allowed": False,
                    "required_privilege": "{DAV:}unbind",
                    "target_href": "/cal/",
                },
                response={"status": del_resp.status, "body": del_resp.body},
            )
            == []
        )

        # ACL requires DAV:write-acl on target
        acl_resp = await bridge.request(
            "ACL",
            "/cal/a.ics",
            headers=_user_headers("bob", xml=True),
            body=b'<D:acl xmlns:D="DAV:"/>',
        )
        assert (
            evaluate_raw(
                "acl_evaluation_and_enforcement",
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "kind": "method_access",
                    "expected_allowed": False,
                    "required_privilege": "{DAV:}write-acl",
                    "target_href": "/cal/a.ics",
                },
                response={"status": acl_resp.status, "body": acl_resp.body},
            )
            == []
        )


@pytest.mark.xfail(
    strict=True,
    reason="PR 6 burndown: CALDAV:read-free-busy isolation and free-busy-query 404 denial are not yet enforced",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_004_free_busy_query_privilege_and_404_denial(
    backend: StoreBackend,
) -> None:
    """I-ACL-004: CALDAV:read-free-busy allows free-busy-query without GET; lacking it returns 404."""
    free_busy_only_for_bob = (
        b'<D:acl xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><C:read-free-busy/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    alice_only = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    async with _multi_user_bridge(backend) as bridge:
        assert (
            await bridge.request("MKCALENDAR", "/cal/", headers=_user_headers("alice"))
        ).status == 201
        assert (
            await bridge.request(
                "PUT", "/cal/a.ics", headers=_user_headers("alice"), body=_SAMPLE_ICS
            )
        ).status == 201
        assert (
            await bridge.request(
                "ACL",
                "/cal/",
                headers=_user_headers("alice", xml=True),
                body=free_busy_only_for_bob,
            )
        ).status == 200
        assert (
            await bridge.request(
                "ACL",
                "/cal/a.ics",
                headers=_user_headers("alice", xml=True),
                body=free_busy_only_for_bob,
            )
        ).status == 200

        # Bob has CALDAV:read-free-busy -> free-busy-query succeeds with 200 + FREEBUSY
        fb_ok = await bridge.request(
            "REPORT",
            "/cal/",
            headers={**_user_headers("bob", xml=True), "Depth": "1"},
            body=_FREE_BUSY_QUERY,
        )
        fb_text = fb_ok.body.decode("utf-8", errors="replace")
        assert (
            evaluate_raw(
                "acl_evaluation_and_enforcement",
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "kind": "free_busy_query_access",
                    "target_is_collection": True,
                    "expected_allowed": True,
                    "expected_busy_count": 1,
                },
                response={
                    "status": fb_ok.status,
                    "has_vfreebusy": fb_text.count("BEGIN:VFREEBUSY") == 1,
                    "freebusy_prop_count": sum(
                        1
                        for line in fb_text.splitlines()
                        if line.startswith("FREEBUSY")
                    ),
                },
            )
            == []
        )

        # Bob does NOT have DAV:read -> GET is denied with 403
        get_denied = await bridge.request(
            "GET", "/cal/a.ics", headers=_user_headers("bob")
        )
        assert (
            evaluate_raw(
                "acl_evaluation_and_enforcement",
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "kind": "method_access",
                    "expected_allowed": False,
                    "required_privilege": "{DAV:}read",
                    "target_href": "/cal/a.ics",
                },
                response={"status": get_denied.status, "body": get_denied.body},
            )
            == []
        )

        # Revoke bob's CALDAV:read-free-busy on /cal/ -> free-busy-query MUST return 404
        assert (
            await bridge.request(
                "ACL",
                "/cal/",
                headers=_user_headers("alice", xml=True),
                body=alice_only,
            )
        ).status == 200
        fb_denied = await bridge.request(
            "REPORT",
            "/cal/",
            headers={**_user_headers("bob", xml=True), "Depth": "1"},
            body=_FREE_BUSY_QUERY,
        )
        assert (
            evaluate_raw(
                "acl_evaluation_and_enforcement",
                policy=ICALDAV_SERVER_POLICY,
                operation={
                    "kind": "free_busy_query_access",
                    "target_is_collection": True,
                    "expected_allowed": False,
                },
                response={"status": fb_denied.status},
            )
            == []
        )


@pytest.mark.xfail(
    strict=True,
    reason="PR 6 burndown: DAV:current-user-privilege-set is still static instead of dynamically evaluated from ACL",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_004_current_user_privilege_set_reflects_evaluated_acl(
    backend: StoreBackend,
) -> None:
    """I-ACL-004: DAV:current-user-privilege-set reflects the caller's effective evaluated privileges."""
    read_only_for_bob = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege>"
        b"<D:privilege><D:read-current-user-privilege-set/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    propfind_cups = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:current-user-privilege-set/></D:prop></D:propfind>'
    )
    async with _multi_user_bridge(backend) as bridge:
        assert (
            await bridge.request("MKCALENDAR", "/cal/", headers=_user_headers("alice"))
        ).status == 201
        assert (
            await bridge.request(
                "ACL",
                "/cal/",
                headers=_user_headers("alice", xml=True),
                body=read_only_for_bob,
            )
        ).status == 200

        resp = await bridge.request(
            "PROPFIND",
            "/cal/",
            headers={**_user_headers("bob", xml=True), "Depth": "0"},
            body=propfind_cups,
        )
        assert resp.status == 207
        privs = _parse_current_user_privileges(resp.body)
        assert "{DAV:}read" in privs
        assert "{urn:ietf:params:xml:ns:caldav}read-free-busy" in privs
        assert "{DAV:}write" not in privs
        assert "{DAV:}write-acl" not in privs
