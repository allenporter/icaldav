"""Live wire compliance suite for `I-ACL-004` and `I-ACL-019` (RFC 3744 §6/§7 & RFC 4791 §6.1/§7.10).

Tests ordered ACE evaluation, method privilege enforcement, `<DAV:need-privileges>`,
`CALDAV:free-busy-query` 404/403 access control, and `MOVE`/`COPY` ACL preservation/reset
over real HTTP via `CalDavWireBridge` on both `memory` and `sqlite` backends.
"""

from __future__ import annotations

import pytest

from .caldav_bridge import CalDavWireBridge
from .invariant_registry import evaluate_raw
from .oracle_policy import PolicyConfig
from .wire_helpers import ICS_HEADERS
from .wire_helpers import fetch_acl_aces as _fetch_acl_aces
from .wire_helpers import (
    parse_current_user_privileges as _parse_current_user_privileges,
)
from .wire_helpers import user_headers as _user_headers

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


@pytest.mark.spec_invariant("I-ACL-004")
async def test_i_acl_004_move_preserves_custom_aces(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-004 (control): RFC 3744 §7.3 MOVE preserves non-inherited, non-protected ACEs."""
    custom_acl = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=_user_headers("alice")
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/a.ics",
            headers={**_user_headers("alice"), **ICS_HEADERS},
            body=_SAMPLE_ICS,
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/a.ics",
            headers=_user_headers("alice", xml=True),
            body=custom_acl,
        )
    ).status in (200, 204)
    before_aces, _ = await _fetch_acl_aces(
        multi_user_bridge, "/cal/a.ics", headers=_user_headers("alice")
    )

    resp = await multi_user_bridge.request(
        "MOVE",
        "/cal/a.ics",
        headers={**_user_headers("alice"), "Destination": "/cal/b.ics"},
    )
    after_aces, _ = await _fetch_acl_aces(
        multi_user_bridge, "/cal/b.ics", headers=_user_headers("alice")
    )
    violations = evaluate_raw(
        "acl_evaluation_and_enforcement",
        policy=spec_policy,
        before={"source_acl_aces": before_aces},
        operation={"kind": "copy_move_acl", "method": "MOVE"},
        response={"status": resp.status},
        after={"dest_acl_aces": after_aces},
    )
    assert violations == []


@pytest.mark.spec_invariant("I-ACL-004")
async def test_i_acl_004_copy_resets_destination_acl(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-004 (control): RFC 3744 §7.4 COPY resets destination ACL to creation default."""
    custom_acl = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=_user_headers("alice")
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/dst/", headers=_user_headers("alice")
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/a.ics",
            headers={**_user_headers("alice"), **ICS_HEADERS},
            body=_SAMPLE_ICS,
        )
    ).status == 201
    default_aces, _ = await _fetch_acl_aces(
        multi_user_bridge, "/cal/a.ics", headers=_user_headers("alice")
    )
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/a.ics",
            headers=_user_headers("alice", xml=True),
            body=custom_acl,
        )
    ).status in (200, 204)
    before_aces, _ = await _fetch_acl_aces(
        multi_user_bridge, "/cal/a.ics", headers=_user_headers("alice")
    )

    resp = await multi_user_bridge.request(
        "COPY",
        "/cal/a.ics",
        headers={**_user_headers("alice"), "Destination": "/dst/copy.ics"},
    )
    after_aces, _ = await _fetch_acl_aces(
        multi_user_bridge, "/dst/copy.ics", headers=_user_headers("alice")
    )
    violations = evaluate_raw(
        "acl_evaluation_and_enforcement",
        policy=spec_policy,
        before={"source_acl_aces": before_aces},
        operation={"kind": "copy_move_acl", "method": "COPY"},
        response={"status": resp.status},
        after={"dest_acl_aces": after_aces, "default_acl_aces": default_aces},
    )
    assert violations == []


@pytest.mark.spec_invariant("I-ACL-019")
async def test_i_acl_019_free_busy_query_on_resource_returns_403(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-019 (control): RFC 4791 §7.10 free-busy-query on a calendar object resource MUST return 403."""
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=_user_headers("alice")
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/a.ics",
            headers={**_user_headers("alice"), **ICS_HEADERS},
            body=_SAMPLE_ICS,
        )
    ).status == 201
    resp = await multi_user_bridge.request(
        "REPORT",
        "/cal/a.ics",
        headers=_user_headers("alice", xml=True),
        body=_FREE_BUSY_QUERY,
    )
    violations = evaluate_raw(
        "acl_free_busy_query_access",
        policy=spec_policy,
        operation={
            "kind": "free_busy_query_access",
            "target_is_collection": False,
            "expected_allowed": False,
        },
        response={"status": resp.status},
    )
    assert violations == []


# ---------------------------------------------------------------------------
# ACL evaluation engine & method enforcement
# ---------------------------------------------------------------------------


@pytest.mark.spec_invariant("I-ACL-004")
async def test_i_acl_004_get_denied_returns_403_need_privileges(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-004: Denied GET returns 403 with <D:error><D:need-privileges> listing DAV:read."""
    alice_only_acl = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=_user_headers("alice")
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/a.ics",
            headers={**_user_headers("alice"), **ICS_HEADERS},
            body=_SAMPLE_ICS,
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/a.ics",
            headers=_user_headers("alice", xml=True),
            body=alice_only_acl,
        )
    ).status in (200, 204)

    # Authorized control: alice can GET
    ok_resp = await multi_user_bridge.request(
        "GET", "/cal/a.ics", headers=_user_headers("alice")
    )
    assert (
        evaluate_raw(
            "acl_evaluation_and_enforcement",
            policy=spec_policy,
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
    denied = await multi_user_bridge.request(
        "GET", "/cal/a.ics", headers=_user_headers("bob")
    )
    violations = evaluate_raw(
        "acl_evaluation_and_enforcement",
        policy=spec_policy,
        operation={
            "kind": "method_access",
            "expected_allowed": False,
            "required_privilege": "{DAV:}read",
            "target_href": "/cal/a.ics",
        },
        response={"status": denied.status, "body": denied.body},
    )
    assert violations == []


@pytest.mark.spec_invariant("I-ACL-004")
async def test_i_acl_004_first_match_ace_ordering(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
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
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=_user_headers("alice")
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/a.ics",
            headers={**_user_headers("alice"), **ICS_HEADERS},
            body=_SAMPLE_ICS,
        )
    ).status == 201

    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/a.ics",
            headers=_user_headers("alice", xml=True),
            body=grant_then_deny,
        )
    ).status in (200, 204)
    allowed_resp = await multi_user_bridge.request(
        "GET", "/cal/a.ics", headers=_user_headers("bob")
    )
    assert (
        evaluate_raw(
            "acl_evaluation_and_enforcement",
            policy=spec_policy,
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
        await multi_user_bridge.request(
            "ACL",
            "/cal/a.ics",
            headers=_user_headers("alice", xml=True),
            body=deny_then_grant,
        )
    ).status in (200, 204)
    denied_resp = await multi_user_bridge.request(
        "GET", "/cal/a.ics", headers=_user_headers("bob")
    )
    assert (
        evaluate_raw(
            "acl_evaluation_and_enforcement",
            policy=spec_policy,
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


@pytest.mark.spec_invariant("I-ACL-004")
async def test_i_acl_004_invert_ace_denies_non_matching_principals(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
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
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=_user_headers("alice")
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/a.ics",
            headers={**_user_headers("alice"), **ICS_HEADERS},
            body=_SAMPLE_ICS,
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/a.ics",
            headers=_user_headers("alice", xml=True),
            body=invert_acl,
        )
    ).status in (200, 204)

    alice_resp = await multi_user_bridge.request(
        "GET", "/cal/a.ics", headers=_user_headers("alice")
    )
    assert alice_resp.status == 200

    bob_resp = await multi_user_bridge.request(
        "GET", "/cal/a.ics", headers=_user_headers("bob")
    )
    violations = evaluate_raw(
        "acl_evaluation_and_enforcement",
        policy=spec_policy,
        operation={
            "kind": "method_access",
            "expected_allowed": False,
            "required_privilege": "{DAV:}read",
            "target_href": "/cal/a.ics",
        },
        response={"status": bob_resp.status, "body": bob_resp.body},
    )
    assert violations == []


@pytest.mark.spec_invariant("I-ACL-004")
async def test_i_acl_004_write_delete_and_acl_method_privileges(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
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
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=_user_headers("alice")
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/a.ics",
            headers={**_user_headers("alice"), **ICS_HEADERS},
            body=_SAMPLE_ICS,
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/",
            headers=_user_headers("alice", xml=True),
            body=read_only_for_bob,
        )
    ).status in (200, 204)
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/a.ics",
            headers=_user_headers("alice", xml=True),
            body=read_only_for_bob,
        )
    ).status in (200, 204)

    # PUT existing resource requires DAV:write-content
    put_resp = await multi_user_bridge.request(
        "PUT", "/cal/a.ics", headers=_user_headers("bob"), body=_SAMPLE_ICS
    )
    assert (
        evaluate_raw(
            "acl_evaluation_and_enforcement",
            policy=spec_policy,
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
    del_resp = await multi_user_bridge.request(
        "DELETE", "/cal/a.ics", headers=_user_headers("bob")
    )
    assert (
        evaluate_raw(
            "acl_evaluation_and_enforcement",
            policy=spec_policy,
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
    acl_resp = await multi_user_bridge.request(
        "ACL",
        "/cal/a.ics",
        headers=_user_headers("bob", xml=True),
        body=b'<D:acl xmlns:D="DAV:"/>',
    )
    assert (
        evaluate_raw(
            "acl_evaluation_and_enforcement",
            policy=spec_policy,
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


@pytest.mark.spec_invariant("I-ACL-004", "I-ACL-019")
async def test_i_acl_019_free_busy_query_privilege_and_404_denial(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-019: CALDAV:read-free-busy allows free-busy-query without GET; lacking it returns 404."""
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
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=_user_headers("alice")
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/a.ics",
            headers={**_user_headers("alice"), **ICS_HEADERS},
            body=_SAMPLE_ICS,
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/",
            headers=_user_headers("alice", xml=True),
            body=free_busy_only_for_bob,
        )
    ).status in (200, 204)
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/a.ics",
            headers=_user_headers("alice", xml=True),
            body=free_busy_only_for_bob,
        )
    ).status in (200, 204)

    # Bob has CALDAV:read-free-busy -> free-busy-query succeeds with 200 + FREEBUSY
    fb_ok = await multi_user_bridge.request(
        "REPORT",
        "/cal/",
        headers={**_user_headers("bob", xml=True), "Depth": "1"},
        body=_FREE_BUSY_QUERY,
    )
    fb_text = fb_ok.body.decode("utf-8", errors="replace")
    assert (
        evaluate_raw(
            "acl_free_busy_query_access",
            policy=spec_policy,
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
                    1 for line in fb_text.splitlines() if line.startswith("FREEBUSY")
                ),
            },
        )
        == []
    )

    # Bob does NOT have DAV:read -> GET is denied with 403
    get_denied = await multi_user_bridge.request(
        "GET", "/cal/a.ics", headers=_user_headers("bob")
    )
    assert (
        evaluate_raw(
            "acl_evaluation_and_enforcement",
            policy=spec_policy,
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
        await multi_user_bridge.request(
            "ACL",
            "/cal/",
            headers=_user_headers("alice", xml=True),
            body=alice_only,
        )
    ).status in (200, 204)
    fb_denied = await multi_user_bridge.request(
        "REPORT",
        "/cal/",
        headers={**_user_headers("bob", xml=True), "Depth": "1"},
        body=_FREE_BUSY_QUERY,
    )
    assert (
        evaluate_raw(
            "acl_free_busy_query_access",
            policy=spec_policy,
            operation={
                "kind": "free_busy_query_access",
                "target_is_collection": True,
                "expected_allowed": False,
            },
            response={"status": fb_denied.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-004")
async def test_i_acl_004_current_user_privilege_set_reflects_evaluated_acl(
    multi_user_bridge: CalDavWireBridge,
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
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=_user_headers("alice")
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/",
            headers=_user_headers("alice", xml=True),
            body=read_only_for_bob,
        )
    ).status in (200, 204)

    resp = await multi_user_bridge.request(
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


@pytest.mark.spec_invariant("I-ACL-021")
@pytest.mark.parametrize(
    ("target", "expected_href"),
    [
        ("/", "/"),
        ("/cal/", "/cal/"),
        ("/cal", "/cal/"),
        ("/cal/a.ics", "/cal/a.ics"),
        ("/ord/", "/ord/"),
        ("/principals/alice/", "/principals/alice/"),
        ("/principals/alice", "/principals/alice/"),
        ("/missing/", "/missing/"),
        ("/missing", "/missing/"),
        ("/cal/missing.ics", "/cal/missing.ics"),
    ],
    ids=[
        "root",
        "calendar",
        "calendar-no-slash",
        "resource",
        "ordinary-col",
        "principal",
        "principal-no-slash",
        "unmapped-col",
        "unmapped-no-slash",
        "unmapped-resource",
    ],
)
async def test_i_acl_021_options_enforces_dav_read(
    multi_user_bridge: CalDavWireBridge,
    target: str,
    expected_href: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-021: OPTIONS enforces DAV:read across root, collections, leaf resources, principals, and unmapped URLs."""
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=_user_headers("alice")
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/a.ics",
            headers={**_user_headers("alice"), **ICS_HEADERS},
            body=_SAMPLE_ICS,
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "MKCOL", "/ord/", headers=_user_headers("alice")
        )
    ).status == 201

    owner_resp = await multi_user_bridge.request(
        "OPTIONS", target, headers=_user_headers("alice")
    )
    owner_dav = [
        tok.strip()
        for hdr in owner_resp.headers_all("DAV")
        for tok in hdr.split(",")
        if tok.strip()
    ]
    assert (
        evaluate_raw(
            "acl_options_read_enforcement",
            policy=spec_policy,
            operation={
                "kind": "options_access",
                "expected_allowed": True,
                "target_href": expected_href,
            },
            response={"status": owner_resp.status, "dav_tokens": owner_dav},
        )
        == []
    )

    for hdrs, authenticated in ((_user_headers("bob"), True), ({}, False)):
        denied_resp = await multi_user_bridge.request("OPTIONS", target, headers=hdrs)
        assert (
            evaluate_raw(
                "acl_options_read_enforcement",
                policy=spec_policy,
                operation={
                    "kind": "options_access",
                    "expected_allowed": False,
                    "authenticated": authenticated,
                    "required_privilege": "{DAV:}read",
                    "target_href": expected_href,
                },
                response={"status": denied_resp.status, "body": denied_resp.body},
            )
            == []
        )


@pytest.mark.spec_invariant("I-ACL-021")
async def test_i_acl_021_options_allowed_after_read_grant(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-021: Granting DAV:read allows non-owner OPTIONS with access-control."""
    grant_read = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=_user_headers("alice")
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/a.ics",
            headers={**_user_headers("alice"), **ICS_HEADERS},
            body=_SAMPLE_ICS,
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/cal/a.ics",
            headers=_user_headers("alice", xml=True),
            body=grant_read,
        )
    ).status == 200
    resp = await multi_user_bridge.request(
        "OPTIONS", "/cal/a.ics", headers=_user_headers("bob")
    )
    dav_tokens = [
        tok.strip()
        for hdr in resp.headers_all("DAV")
        for tok in hdr.split(",")
        if tok.strip()
    ]
    assert (
        evaluate_raw(
            "acl_options_read_enforcement",
            policy=spec_policy,
            operation={
                "kind": "options_access",
                "expected_allowed": True,
                "target_href": "/cal/a.ics",
            },
            response={"status": resp.status, "dav_tokens": dav_tokens},
        )
        == []
    )


@pytest.mark.parametrize("method", ["COPY", "MOVE"])
@pytest.mark.parametrize("source_path", ["/", "/principals/alice/"])
async def test_root_and_principal_reject_copymove_without_acl_change(
    multi_user_bridge: CalDavWireBridge,
    method: str,
    source_path: str,
) -> None:
    """RFC 3744 §7.3/§7.4: COPY/MOVE on '/' and principals fail with 403 without altering ACLs."""
    before_aces = await _fetch_acl_aces(
        multi_user_bridge, source_path, headers=_user_headers("alice")
    )
    resp = await multi_user_bridge.request(
        method,
        source_path,
        headers={**_user_headers("alice"), "Destination": "/dst/"},
    )
    assert resp.status == 403
    after_aces = await _fetch_acl_aces(
        multi_user_bridge, source_path, headers=_user_headers("alice")
    )
    assert after_aces == before_aces


@pytest.mark.parametrize("method", ["COPY", "MOVE"])
async def test_well_known_rejects_copymove(
    multi_user_bridge: CalDavWireBridge,
    method: str,
) -> None:
    """RFC 3744 §7.3/§7.4: COPY/MOVE on /.well-known/caldav fail with 405."""
    resp = await multi_user_bridge.request(
        method,
        "/.well-known/caldav",
        headers={**_user_headers("alice"), "Destination": "/dst/"},
    )
    assert resp.status == 405


_RFB_ONLY_FOR_BOB = (
    b'<D:acl xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
    b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
    b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
    b"<D:grant><D:privilege><C:read-free-busy/></D:privilege></D:grant></D:ace>"
    b"</D:acl>"
)

_CALENDAR_QUERY_ALL = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b"<D:prop><D:getetag/></D:prop>"
    b'<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
    b"</C:calendar-query>"
)

_CALENDAR_MULTIGET_A = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b"<D:prop><D:getetag/></D:prop>"
    b"<D:href>/cal/a.ics</D:href>"
    b"</C:calendar-multiget>"
)

_SYNC_COLLECTION_INIT = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:sync-collection xmlns:D="DAV:">'
    b"<D:sync-token/><D:sync-level>1</D:sync-level>"
    b"<D:prop><D:getetag/></D:prop>"
    b"</D:sync-collection>"
)

_PROPFIND_RESOURCETYPE = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/></D:prop></D:propfind>'
)


@pytest.mark.spec_invariant("I-ACL-025")
@pytest.mark.parametrize(
    "target",
    ["/cal/", "/ord/", "/cal/a.ics"],
    ids=["calendar", "ordinary", "resource"],
)
async def test_i_acl_025_read_free_busy_supported_across_resource_kinds(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
    target: str,
) -> None:
    """I-ACL-025: CALDAV:read-free-busy is accepted and persisted on calendars, ordinary collections, and objects."""
    alice = _user_headers("alice")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/cal/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request("MKCOL", "/ord/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT", "/cal/a.ics", headers={**alice, **ICS_HEADERS}, body=_SAMPLE_ICS
        )
    ).status == 201

    acl_resp = await multi_user_bridge.request(
        "ACL",
        target,
        headers=_user_headers("alice", xml=True),
        body=_RFB_ONLY_FOR_BOB,
    )
    aces, _ = await _fetch_acl_aces(multi_user_bridge, target, headers=alice)
    persisted = any(
        ace.get("principal") == "/principals/bob/"
        and ace.get("action") == "grant"
        and not ace.get("invert")
        and "{urn:ietf:params:xml:ns:caldav}read-free-busy"
        in (ace.get("privileges") or [])
        for ace in aces
    )
    assert (
        evaluate_raw(
            "caldav_acl_method_adherence",
            policy=spec_policy,
            operation={"kind": "read_free_busy_supported_target"},
            response={"status": acl_resp.status, "grant_persisted": persisted},
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-025")
@pytest.mark.parametrize(
    ("method", "target", "headers", "body"),
    [
        ("GET", "/cal/a.ics", {}, None),
        ("HEAD", "/cal/a.ics", {}, None),
        ("OPTIONS", "/cal/", {}, None),
        ("OPTIONS", "/ord/", {}, None),
        ("OPTIONS", "/cal/a.ics", {}, None),
        ("PROPFIND", "/cal/", {"Depth": "0"}, _PROPFIND_RESOURCETYPE),
        ("PROPFIND", "/ord/", {"Depth": "0"}, _PROPFIND_RESOURCETYPE),
        ("PROPFIND", "/cal/a.ics", {"Depth": "0"}, _PROPFIND_RESOURCETYPE),
        ("REPORT", "/cal/", {"Depth": "1"}, _CALENDAR_QUERY_ALL),
        ("REPORT", "/cal/", {}, _CALENDAR_MULTIGET_A),
        ("REPORT", "/cal/", {"Depth": "0"}, _SYNC_COLLECTION_INIT),
    ],
    ids=[
        "get-resource",
        "head-resource",
        "options-calendar",
        "options-ordinary",
        "options-resource",
        "propfind-calendar",
        "propfind-ordinary",
        "propfind-resource",
        "calendar-query",
        "calendar-multiget",
        "sync-collection",
    ],
)
async def test_i_acl_025_read_free_busy_does_not_imply_dav_read(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
    method: str,
    target: str,
    headers: dict[str, str],
    body: bytes | None,
) -> None:
    """I-ACL-025: granting only CALDAV:read-free-busy does not authorize GET/HEAD/OPTIONS/PROPFIND/REPORTs."""
    alice = _user_headers("alice")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/cal/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request("MKCOL", "/ord/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT", "/cal/a.ics", headers={**alice, **ICS_HEADERS}, body=_SAMPLE_ICS
        )
    ).status == 201
    for path in ("/cal/", "/ord/", "/cal/a.ics"):
        assert (
            await multi_user_bridge.request(
                "ACL",
                path,
                headers=_user_headers("alice", xml=True),
                body=_RFB_ONLY_FOR_BOB,
            )
        ).status in (200, 204)

    # Passing control: bob genuinely holds CALDAV:read-free-busy on /cal/.
    assert (
        await multi_user_bridge.request(
            "REPORT",
            "/cal/",
            headers={**_user_headers("bob", xml=True), "Depth": "1"},
            body=_FREE_BUSY_QUERY,
        )
    ).status == 200

    req_headers = {**_user_headers("bob", xml=body is not None), **headers}
    resp = await multi_user_bridge.request(
        method, target, headers=req_headers, body=body
    )
    assert (
        evaluate_raw(
            "caldav_acl_method_adherence",
            policy=spec_policy,
            operation={
                "kind": "read_free_busy_non_implication",
                "method": method,
                "authenticated": True,
                "required_privilege": "{DAV:}read",
                "target_href": target,
            },
            response={"status": resp.status, "body": resp.body},
        )
        == []
    )


@pytest.mark.spec_invariant("I-ACL-004")
async def test_i_acl_004_delegated_mkcalendar_on_calendar_home_set(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-ACL-004: MKCALENDAR under a dedicated calendar-home-set enforces delegated DAV:bind."""
    alice = _user_headers("alice")
    assert (
        await multi_user_bridge.request("MKCOL", "/calendars/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request("MKCOL", "/calendars/alice/", headers=alice)
    ).status == 201

    denied = await multi_user_bridge.request(
        "MKCALENDAR", "/calendars/alice/work/", headers=_user_headers("bob")
    )
    assert (
        evaluate_raw(
            "acl_evaluation_and_enforcement",
            policy=spec_policy,
            operation={
                "kind": "method_access",
                "expected_allowed": False,
                "authenticated": True,
                "required_privilege": "{DAV:}bind",
                "target_href": "/",
            },
            response={"status": denied.status, "body": denied.body},
        )
        == []
    )

    delegate_bind = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:bind/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/calendars/alice/",
            headers=_user_headers("alice", xml=True),
            body=delegate_bind,
        )
    ).status in (200, 204)

    allowed = await multi_user_bridge.request(
        "MKCALENDAR", "/calendars/alice/work/", headers=_user_headers("bob")
    )
    assert (
        evaluate_raw(
            "acl_evaluation_and_enforcement",
            policy=spec_policy,
            operation={
                "kind": "method_access",
                "expected_allowed": True,
                "allowed_statuses": [201],
            },
            response={"status": allowed.status},
        )
        == []
    )
