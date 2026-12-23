"""Live wire compliance suite for `I-LOCK-003` .. `I-LOCK-004` (RFC 4918 Lock Enforcement & If Header).

Runs clean-room RFC 4918 write-lock enforcement, `If` header evaluation, collection `Depth` locks,
and `DELETE`/`COPY`/`MOVE` lock lifecycle invariants against `CalDavRouter` over real HTTP via
the zero-fixup `CalDavWireBridge`.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from .caldav_bridge import CalDavWireBridge, parse_multistatus_verbatim
from .invariant_registry import evaluate_raw
from .oracle_policy import ICALDAV_SERVER_POLICY
from .wire_helpers import (
    ICS_HEADERS,
    XML_HEADERS,
    extract_props_and_statuses,
    make_ics,
    require_http_status_code,
    user_headers,
)

_LOCK_ENF_NOT_IMPL = pytest.mark.xfail(
    strict=True,
    reason="REQ-4918-9.10-1: WebDAV Level 2 write-lock enforcement and If header not yet implemented",
)

_LOCKDISCOVERY_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:lockdiscovery/></D:prop></D:propfind>'
)

_DEAD_PROPPATCH = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example:spec">'
    b"<D:set><D:prop><X:note>updated</X:note></D:prop></D:set>"
    b"</D:propertyupdate>"
)


def _lock_body(scope: str = "exclusive") -> bytes:
    """Build a minimal RFC 4918 `<DAV:lockinfo>` XML payload."""
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:lockinfo xmlns:D="DAV:">'
        f"<D:lockscope><D:{scope}/></D:lockscope>"
        "<D:locktype><D:write/></D:locktype>"
        "</D:lockinfo>"
    ).encode()


async def _active_lock_tokens(
    bridge: CalDavWireBridge, path: str, *, user: str | None = None
) -> list[str]:
    """Query `DAV:lockdiscovery` on `path` and return all `<DAV:locktoken><DAV:href>` URIs."""
    resp = await bridge.request(
        "PROPFIND",
        path,
        headers={**user_headers(user, xml=True), "Depth": "0"},
        body=_LOCKDISCOVERY_PROPFIND,
    )
    assert resp.status == 207
    _, xml_by_tag = extract_props_and_statuses(resp.body)
    root = ET.fromstring(xml_by_tag["{DAV:}lockdiscovery"])
    return [el.text for el in root.findall(".//{DAV:}locktoken/{DAV:}href") if el.text]


async def test_control_unlocked_put_and_copy_succeed(bridge: CalDavWireBridge) -> None:
    """Passing control: unlocked PUT and cross-calendar COPY succeed normally."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/cal2/")).status == 201
    ics = make_ics("lock-enf-ctrl-1", "Unlocked Event")
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics)
    ).status == 201
    copy_resp = await bridge.request(
        "COPY", "/cal/ev.ics", headers={"Destination": "/cal2/ev-copy.ics"}
    )
    assert copy_resp.status == 201


@_LOCK_ENF_NOT_IMPL
async def test_i_lock_003_put_proppatch_delete_blocked_without_token_and_allowed_with_token(
    bridge: CalDavWireBridge,
) -> None:
    """I-LOCK-003: PUT/PROPPATCH/DELETE on locked resource fail with 423 without token, succeed with If."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    ics_v1 = make_ics("lock-enf-1", "V1")
    ics_v2 = make_ics("lock-enf-1", "V2")
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics_v1)
    ).status == 201

    lock_resp = await bridge.request(
        "LOCK",
        "/cal/ev.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert lock_resp.status == 200
    tok_hdr = lock_resp.header("Lock-Token")
    assert tok_hdr is not None
    tok_uri = tok_hdr[1:-1]
    before = {"lock_tokens": {"/cal/ev.ics": tok_uri}, "lock_creators": {}}

    # GET succeeds without token
    get_resp = await bridge.request("GET", "/cal/ev.ics")
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=ICALDAV_SERVER_POLICY,
            before=before,
            operation={
                "kind": "write_lock_enforcement",
                "method": "GET",
                "affected_locked_resources": ["/cal/ev.ics"],
                "submitted_tokens": [],
            },
            response={"status": get_resp.status},
        )
        == []
    )

    # PUT without token -> 423 + lock-token-submitted
    put_no_tok = await bridge.request(
        "PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics_v2
    )
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=ICALDAV_SERVER_POLICY,
            before=before,
            operation={
                "kind": "write_lock_enforcement",
                "method": "PUT",
                "affected_locked_resources": ["/cal/ev.ics"],
                "submitted_tokens": [],
            },
            response={
                "status": put_no_tok.status,
                "body_xml": put_no_tok.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )

    # PROPPATCH without token -> 423
    pp_no_tok = await bridge.request(
        "PROPPATCH", "/cal/ev.ics", headers=XML_HEADERS, body=_DEAD_PROPPATCH
    )
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=ICALDAV_SERVER_POLICY,
            before=before,
            operation={
                "kind": "write_lock_enforcement",
                "method": "PROPPATCH",
                "affected_locked_resources": ["/cal/ev.ics"],
                "submitted_tokens": [],
            },
            response={
                "status": pp_no_tok.status,
                "body_xml": pp_no_tok.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )

    # PUT with If: (<token>) -> 204
    put_ok = await bridge.request(
        "PUT",
        "/cal/ev.ics",
        headers={**ICS_HEADERS, "If": f"({tok_hdr})"},
        body=ics_v2,
    )
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=ICALDAV_SERVER_POLICY,
            before=before,
            operation={
                "kind": "write_lock_enforcement",
                "method": "PUT",
                "affected_locked_resources": ["/cal/ev.ics"],
                "submitted_tokens": [tok_uri],
            },
            response={"status": put_ok.status},
        )
        == []
    )

    # DELETE without token -> 423 + lock-token-submitted
    del_no_tok = await bridge.request("DELETE", "/cal/ev.ics")
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=ICALDAV_SERVER_POLICY,
            before=before,
            operation={
                "kind": "write_lock_enforcement",
                "method": "DELETE",
                "affected_locked_resources": ["/cal/ev.ics"],
                "submitted_tokens": [],
            },
            response={
                "status": del_no_tok.status,
                "body_xml": del_no_tok.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )

    # DELETE with If: (<token>) -> 204
    del_ok = await bridge.request(
        "DELETE", "/cal/ev.ics", headers={"If": f"({tok_hdr})"}
    )
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=ICALDAV_SERVER_POLICY,
            before=before,
            operation={
                "kind": "write_lock_enforcement",
                "method": "DELETE",
                "affected_locked_resources": ["/cal/ev.ics"],
                "submitted_tokens": [tok_uri],
            },
            response={"status": del_ok.status},
        )
        == []
    )


# Currently passes via ACL 403 on bob's PUT; #138 still adds lock-creator enforcement
# for non-creators who do hold DAV:write-content.
async def test_i_lock_003_non_creator_cannot_use_creators_lock_token(
    multi_user_bridge: CalDavWireBridge,
) -> None:
    """I-LOCK-003: Non-creator submitting creator's lock token MUST still be rejected (§6.4)."""
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=user_headers("alice")
        )
    ).status == 201
    ics_v1 = make_ics("lock-creator-1", "V1")
    ics_v2 = make_ics("lock-creator-1", "V2")
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers={**ICS_HEADERS, **user_headers("alice")},
            body=ics_v1,
        )
    ).status == 201

    lock_resp = await multi_user_bridge.request(
        "LOCK",
        "/cal/ev.ics",
        headers={**user_headers("alice", xml=True), "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert lock_resp.status == 200
    tok_hdr = lock_resp.header("Lock-Token")
    assert tok_hdr is not None
    tok_uri = tok_hdr[1:-1]

    bob_put = await multi_user_bridge.request(
        "PUT",
        "/cal/ev.ics",
        headers={**ICS_HEADERS, **user_headers("bob"), "If": f"({tok_hdr})"},
        body=ics_v2,
    )
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=ICALDAV_SERVER_POLICY,
            before={
                "lock_tokens": {"/cal/ev.ics": tok_uri},
                "lock_creators": {"/cal/ev.ics": "alice"},
            },
            operation={
                "kind": "write_lock_enforcement",
                "method": "PUT",
                "affected_locked_resources": ["/cal/ev.ics"],
                "principal": "bob",
                "submitted_tokens": [tok_uri],
            },
            response={"status": bob_put.status},
        )
        == []
    )


@_LOCK_ENF_NOT_IMPL
async def test_i_lock_003_if_header_evaluation_and_precedence(
    bridge: CalDavWireBridge,
) -> None:
    """I-LOCK-003: False If returns 412; disjunction submits token even from false branch; mixed If returns 400."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    ics_v1 = make_ics("lock-if-1", "V1")
    ics_v2 = make_ics("lock-if-1", "V2")
    put_resp = await bridge.request(
        "PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics_v1
    )
    assert put_resp.status == 201
    etag = put_resp.header("ETag")
    assert etag is not None

    lock_resp = await bridge.request(
        "LOCK",
        "/cal/ev.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert lock_resp.status == 200
    tok_hdr = lock_resp.header("Lock-Token")
    assert tok_hdr is not None
    tok_uri = tok_hdr[1:-1]
    resources = {
        "/cal/ev.ics": {"exists": True, "etag": etag, "tokens": [tok_uri]},
    }

    # Wrong token in If -> 412 (not 423)
    wrong_if = "(<urn:uuid:99999999-9999-9999-9999-999999999999>)"
    r_412 = await bridge.request(
        "PUT", "/cal/ev.ics", headers={**ICS_HEADERS, "If": wrong_if}, body=ics_v2
    )
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=ICALDAV_SERVER_POLICY,
            before={"resources": resources},
            operation={
                "kind": "if_header_eval",
                "request_uri": "/cal/ev.ics",
                "if_header": wrong_if,
            },
            response={"status": r_412.status},
        )
        == []
    )

    # Disjunction: first list false (wrong ETag) but submits token; second list (Not <DAV:no-lock>) true
    disj_if = f'({tok_hdr} ["wrong-etag"]) (Not <DAV:no-lock>)'
    r_ok = await bridge.request(
        "PUT", "/cal/ev.ics", headers={**ICS_HEADERS, "If": disj_if}, body=ics_v2
    )
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=ICALDAV_SERVER_POLICY,
            before={"resources": resources},
            operation={
                "kind": "if_header_eval",
                "request_uri": "/cal/ev.ics",
                "if_header": disj_if,
                "expected_submitted_tokens": [tok_uri, "DAV:no-lock"],
            },
            response={"status": r_ok.status},
        )
        == []
    )

    # Mixed untagged and tagged lists -> 400
    mixed_if = f"({tok_hdr}) </cal/ev.ics> ([{etag}])"
    r_400 = await bridge.request(
        "PUT", "/cal/ev.ics", headers={**ICS_HEADERS, "If": mixed_if}, body=ics_v2
    )
    assert (
        evaluate_raw(
            "lock_enforcement_and_if_header",
            policy=ICALDAV_SERVER_POLICY,
            before={"resources": resources},
            operation={
                "kind": "if_header_eval",
                "request_uri": "/cal/ev.ics",
                "if_header": mixed_if,
            },
            response={"status": r_400.status},
        )
        == []
    )


@_LOCK_ENF_NOT_IMPL
async def test_i_lock_004_collection_depth_0_vs_depth_infinity(
    bridge: CalDavWireBridge,
) -> None:
    """I-LOCK-004: Depth:0 allows existing member PUT but blocks new member PUT; Depth:infinity blocks both."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    ics_v1 = make_ics("lock-col-1", "V1")
    ics_v2 = make_ics("lock-col-1", "V2")
    ics_new = make_ics("lock-col-2", "New")
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics_v1)
    ).status == 201

    # Depth:0 lock on /cal/
    lock0 = await bridge.request(
        "LOCK",
        "/cal/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert lock0.status == 200
    tok0_hdr = lock0.header("Lock-Token")
    assert tok0_hdr is not None

    # Existing member PUT allowed without collection token
    put_existing = await bridge.request(
        "PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics_v2
    )
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=ICALDAV_SERVER_POLICY,
            before={"collection_uri": "/cal/", "collection_lock_depth": "0"},
            operation={
                "kind": "collection_depth_lock",
                "action": "modify_member",
                "collection_token_submitted": False,
            },
            response={"status": put_existing.status},
        )
        == []
    )

    # New member PUT blocked with 423 without collection token
    put_new_blocked = await bridge.request(
        "PUT", "/cal/new.ics", headers=ICS_HEADERS, body=ics_new
    )
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=ICALDAV_SERVER_POLICY,
            before={"collection_uri": "/cal/", "collection_lock_depth": "0"},
            operation={
                "kind": "collection_depth_lock",
                "action": "add_member",
                "collection_token_submitted": False,
            },
            response={
                "status": put_new_blocked.status,
                "body_xml": put_new_blocked.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )

    # Unlock Depth:0 and acquire Depth:infinity lock on /cal/
    assert (
        await bridge.request("UNLOCK", "/cal/", headers={"Lock-Token": tok0_hdr})
    ).status in (200, 204)
    lock_inf = await bridge.request(
        "LOCK",
        "/cal/",
        headers={**XML_HEADERS, "Depth": "infinity"},
        body=_lock_body("exclusive"),
    )
    assert lock_inf.status == 200

    # Existing member PUT now blocked with 423 without collection token
    put_existing_blocked = await bridge.request(
        "PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics_v1
    )
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=ICALDAV_SERVER_POLICY,
            before={"collection_uri": "/cal/", "collection_lock_depth": "infinity"},
            operation={
                "kind": "collection_depth_lock",
                "action": "modify_member",
                "collection_token_submitted": False,
            },
            response={
                "status": put_existing_blocked.status,
                "body_xml": put_existing_blocked.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )


@_LOCK_ENF_NOT_IMPL
async def test_i_lock_004_collection_depth_infinity_conflict_is_atomic(
    bridge: CalDavWireBridge,
) -> None:
    """I-LOCK-004: Depth:infinity LOCK hitting locked descendant fails atomically (207 + 424, no partial lock)."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    ics = make_ics("lock-atom-1", "Locked Child")
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics)
    ).status == 201
    child_lock = await bridge.request(
        "LOCK",
        "/cal/ev.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert child_lock.status == 200

    col_lock = await bridge.request(
        "LOCK",
        "/cal/",
        headers={**XML_HEADERS, "Depth": "infinity"},
        body=_lock_body("exclusive"),
    )
    ms_entries: dict[str, int] = {}
    if col_lock.status == 207:
        ms = parse_multistatus_verbatim(col_lock.body)
        for entry in ms.entries:
            assert entry.href is not None and len(entry.statuses) == 1
            ms_entries[entry.href] = require_http_status_code(entry.statuses[0])
    col_tokens = await _active_lock_tokens(bridge, "/cal/")
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=ICALDAV_SERVER_POLICY,
            operation={
                "kind": "collection_lock_conflict",
                "request_uri": "/cal/",
                "conflicting_descendant": "/cal/ev.ics",
            },
            response={
                "status": col_lock.status,
                "multistatus_entries": ms_entries,
                "body_xml": col_lock.body.decode("utf-8", errors="replace"),
            },
            after={"collection_locked": bool(col_tokens)},
        )
        == []
    )


@_LOCK_ENF_NOT_IMPL
async def test_i_lock_004_copy_move_delete_lock_lifecycle(
    bridge: CalDavWireBridge,
) -> None:
    """I-LOCK-004: COPY does not duplicate locks; MOVE drops source lock; DELETE deletes lock."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/cal2/")).status == 201
    ics = make_ics("lock-life-dcm-1", "Event")
    assert (
        await bridge.request("PUT", "/cal/a.ics", headers=ICS_HEADERS, body=ics)
    ).status == 201

    lock_a = await bridge.request(
        "LOCK",
        "/cal/a.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert lock_a.status == 200
    tok_a_hdr = lock_a.header("Lock-Token")
    assert tok_a_hdr is not None
    tok_a = tok_a_hdr[1:-1]

    # COPY from locked source to another calendar (no token required for source) does NOT duplicate lock
    copy_resp = await bridge.request(
        "COPY", "/cal/a.ics", headers={"Destination": "/cal2/b.ics"}
    )
    b_tokens = await _active_lock_tokens(bridge, "/cal2/b.ics")
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=ICALDAV_SERVER_POLICY,
            operation={"kind": "delete_copy_move_lifecycle", "method": "COPY"},
            response={"status": copy_resp.status},
            after={"dest_has_source_lock": tok_a in b_tokens},
        )
        == []
    )

    # MOVE locked /cal/a.ics to /cal/c.ics (with If token) drops direct lock
    move_resp = await bridge.request(
        "MOVE",
        "/cal/a.ics",
        headers={"Destination": "/cal/c.ics", "If": f"({tok_a_hdr})"},
    )
    c_tokens = await _active_lock_tokens(bridge, "/cal/c.ics")
    # Recreating /cal/a.ics without a lock token proves the source lock was deleted
    recreate_a = await bridge.request(
        "PUT",
        "/cal/a.ics",
        headers=ICS_HEADERS,
        body=make_ics("lock-life-dcm-2", "Recreated A"),
    )
    a_tokens_after = (
        await _active_lock_tokens(bridge, "/cal/a.ics")
        if recreate_a.status in (200, 201, 204)
        else [tok_a]
    )
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=ICALDAV_SERVER_POLICY,
            operation={"kind": "delete_copy_move_lifecycle", "method": "MOVE"},
            response={"status": move_resp.status},
            after={
                "source_lock_still_active": (recreate_a.status == 423)
                or (tok_a in a_tokens_after),
                "dest_has_source_lock": tok_a in c_tokens,
            },
        )
        == []
    )

    # LOCK /cal/c.ics then DELETE with If token -> lock MUST be deleted (§6.1 #8)
    lock_c = await bridge.request(
        "LOCK",
        "/cal/c.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert lock_c.status == 200
    tok_c_hdr = lock_c.header("Lock-Token")
    assert tok_c_hdr is not None
    tok_c = tok_c_hdr[1:-1]

    del_c = await bridge.request(
        "DELETE", "/cal/c.ics", headers={"If": f"({tok_c_hdr})"}
    )
    recreate_c = await bridge.request(
        "PUT",
        "/cal/c.ics",
        headers=ICS_HEADERS,
        body=make_ics("lock-life-dcm-3", "Recreated C"),
    )
    c_tokens_after = (
        await _active_lock_tokens(bridge, "/cal/c.ics")
        if recreate_c.status in (200, 201, 204)
        else [tok_c]
    )
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=ICALDAV_SERVER_POLICY,
            operation={"kind": "delete_copy_move_lifecycle", "method": "DELETE"},
            response={"status": del_c.status},
            after={
                "lock_still_active": (recreate_c.status == 423)
                or (tok_c in c_tokens_after)
            },
        )
        == []
    )
