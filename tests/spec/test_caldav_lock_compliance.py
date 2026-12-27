"""Live wire compliance suite for `I-LOCK-001` .. `I-LOCK-002` (RFC 4918 WebDAV Level 2 Locks).

Runs clean-room RFC 4918 Class 2 capability, live lock property, and LOCK/UNLOCK lifecycle
invariants against `CalDavRouter` over real HTTP via the zero-fixup `CalDavWireBridge`.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

import pytest

from .caldav_bridge import CalDavWireBridge, parse_multistatus_verbatim
from .invariant_registry import evaluate_raw
from .oracle_policy import PolicyConfig
from .wire_helpers import (
    ICS_HEADERS,
    XML_HEADERS,
    extract_props_and_statuses,
    make_ics,
    require_http_status_code,
    user_headers,
)

_LOCK_PROPS_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop>'
    b"<D:supportedlock/><D:lockdiscovery/>"
    b"</D:prop></D:propfind>"
)

_LOCKDISCOVERY_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:lockdiscovery/></D:prop></D:propfind>'
)

_OWNER_XML = (
    '<D:owner xmlns:D="DAV:"><D:href>mailto:alice@example.com</D:href></D:owner>'
)


def _lock_body(scope: str = "exclusive", *, owner_xml: str | None = None) -> bytes:
    """Build a minimal RFC 4918 §9.10 `<DAV:lockinfo>` XML request payload."""
    owner_part = owner_xml or ""
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:lockinfo xmlns:D="DAV:">'
        f"<D:lockscope><D:{scope}/></D:lockscope>"
        "<D:locktype><D:write/></D:locktype>"
        f"{owner_part}"
        "</D:lockinfo>"
    ).encode()


def _extract_active_tokens(lockdiscovery_xml: str) -> list[str]:
    """Extract `<DAV:locktoken><DAV:href>` strings from `<DAV:lockdiscovery>` XML."""
    root = ET.fromstring(lockdiscovery_xml)
    return [
        href.text for href in root.findall(".//{DAV:}locktoken/{DAV:}href") if href.text
    ]


def _parse_csv_header(value: str | None) -> list[str]:
    """Split a comma-separated HTTP header value into stripped non-empty tokens."""
    if not value:
        return []
    return [part.strip() for part in value.split(",") if part.strip()]


async def test_control_options_advertises_class_1(bridge: CalDavWireBridge) -> None:
    """Passing control: OPTIONS /cal/ returns 200 OK with DAV Class 1."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    resp = await bridge.request("OPTIONS", "/cal/")
    assert resp.status == 200
    assert "1" in _parse_csv_header(resp.header("DAV"))


async def test_control_baseline_put_and_get(bridge: CalDavWireBridge) -> None:
    """Passing control: PUT and GET on a calendar resource succeed."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    ics = make_ics("lock-ctrl-1", "Control Event")
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics)
    ).status == 201
    resp = await bridge.request("GET", "/cal/ev.ics")
    assert resp.status == 200
    assert resp.body == ics


@pytest.mark.spec_invariant("I-LOCK-001")
@pytest.mark.parametrize("target", ["/", "/principals/", "/cal/", "/cal/ev.ics"])
async def test_i_lock_001_options_advertises_class_2(
    bridge: CalDavWireBridge, spec_policy: PolicyConfig, target: str
) -> None:
    """I-LOCK-001: OPTIONS advertises DAV Class 1 and 2 and LOCK/UNLOCK in Allow across targets."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers=ICS_HEADERS,
            body=make_ics("lock-opt-1", "Options Event"),
        )
    ).status == 201
    resp = await bridge.request("OPTIONS", target)
    allow_hdr = resp.header("Allow")
    violations = evaluate_raw(
        "lock_discovery_and_capabilities",
        policy=spec_policy,
        operation={"kind": "options"},
        response={
            "status": resp.status,
            "dav_tokens": _parse_csv_header(resp.header("DAV")),
            "allow_methods": _parse_csv_header(allow_hdr)
            if allow_hdr is not None
            else None,
        },
    )
    assert violations == []


@pytest.mark.spec_invariant("I-LOCK-001")
async def test_i_lock_001_supportedlock_and_empty_lockdiscovery(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-001: PROPFIND returns valid DAV:supportedlock and empty DAV:lockdiscovery."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    ics = make_ics("lock-props-1", "Props Event")
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics)
    ).status == 201

    resp = await bridge.request(
        "PROPFIND",
        "/cal/ev.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_LOCK_PROPS_PROPFIND,
    )
    assert resp.status == 207
    statuses, xml_by_tag = extract_props_and_statuses(resp.body)

    sup_violations = evaluate_raw(
        "lock_discovery_and_capabilities",
        policy=spec_policy,
        operation={"kind": "supportedlock"},
        response={
            "status": statuses.get("{DAV:}supportedlock"),
            "supportedlock_xml": xml_by_tag.get("{DAV:}supportedlock"),
        },
    )
    assert sup_violations == []

    ld_violations = evaluate_raw(
        "lock_discovery_and_capabilities",
        policy=spec_policy,
        operation={"kind": "lockdiscovery", "expected_lock_count": 0},
        response={
            "status": statuses.get("{DAV:}lockdiscovery"),
            "lockdiscovery_xml": xml_by_tag.get("{DAV:}lockdiscovery"),
        },
    )
    assert ld_violations == []


@pytest.mark.spec_invariant("I-LOCK-001")
@pytest.mark.parametrize(
    "prop_xml",
    [b"<D:supportedlock/>", b"<D:lockdiscovery/>"],
    ids=["supportedlock", "lockdiscovery"],
)
async def test_i_lock_001_proppatch_lock_props_protected(
    bridge: CalDavWireBridge,
    prop_xml: bytes,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-001: PROPPATCH on DAV:supportedlock or DAV:lockdiscovery returns 403."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    patch = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:">'
        b"<D:set><D:prop>" + prop_xml + b"</D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    resp = await bridge.request("PROPPATCH", "/cal/", headers=XML_HEADERS, body=patch)
    assert resp.status == 207
    ms = parse_multistatus_verbatim(resp.body)
    assert len(ms.entries) == 1 and len(ms.entries[0].propstats) == 1
    ps = ms.entries[0].propstats[0]
    violations = evaluate_raw(
        "lock_discovery_and_capabilities",
        policy=spec_policy,
        operation={"kind": "proppatch_protected"},
        response={
            "status": resp.status,
            "propstat_status": require_http_status_code(ps.status),
            "error_xml": ps.errors[0] if ps.errors else None,
        },
    )
    assert violations == []


@pytest.mark.spec_invariant("I-LOCK-001", "I-LOCK-002")
async def test_i_lock_002_lock_create_refresh_and_unlock(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-002: Full LOCK create -> PROPFIND lockdiscovery -> refresh -> UNLOCK lifecycle."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    ics = make_ics("lock-life-1", "Lifecycle Event")
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics)
    ).status == 201

    # 1. Create exclusive lock with owner and Timeout header (Depth omitted -> defaults to infinity)
    create_resp = await bridge.request(
        "LOCK",
        "/cal/ev.ics",
        headers={**XML_HEADERS, "Timeout": "Second-3600"},
        body=_lock_body("exclusive", owner_xml=_OWNER_XML),
    )
    create_violations = evaluate_raw(
        "lock_lifecycle_and_compatibility",
        policy=spec_policy,
        before={"parent_exists": True, "existing_scopes": [], "existing_tokens": []},
        operation={
            "kind": "lock_create",
            "scope": "exclusive",
            "owner_xml": _OWNER_XML,
        },
        response={
            "status": create_resp.status,
            "lock_token_header": create_resp.header("Lock-Token"),
            "body_xml": create_resp.body.decode("utf-8", errors="replace"),
        },
    )
    assert create_violations == []
    lock_token_hdr = create_resp.header("Lock-Token")
    assert lock_token_hdr is not None
    token_uri = lock_token_hdr[1:-1]

    # 2. PROPFIND DAV:lockdiscovery exposes the active lock with preserved owner
    pf_locked = await bridge.request(
        "PROPFIND",
        "/cal/ev.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_LOCKDISCOVERY_PROPFIND,
    )
    assert pf_locked.status == 207
    statuses, xml_by_tag = extract_props_and_statuses(pf_locked.body)
    assert (
        evaluate_raw(
            "lock_discovery_and_capabilities",
            policy=spec_policy,
            operation={
                "kind": "lockdiscovery",
                "expected_lock_count": 1,
                "expected_owner_xml": _OWNER_XML,
            },
            response={
                "status": statuses.get("{DAV:}lockdiscovery"),
                "lockdiscovery_xml": xml_by_tag.get("{DAV:}lockdiscovery"),
            },
        )
        == []
    )

    # 3. Refresh lock (empty body, If header, Depth ignored, no Lock-Token header returned)
    refresh_resp = await bridge.request(
        "LOCK",
        "/cal/ev.ics",
        headers={"If": f"({lock_token_hdr})", "Timeout": "Second-7200", "Depth": "0"},
    )
    assert (
        evaluate_raw(
            "lock_lifecycle_and_compatibility",
            policy=spec_policy,
            before={"in_scope_tokens": [token_uri]},
            operation={
                "kind": "lock_refresh",
                "if_token": token_uri,
                "expected_depth": "infinity",
            },
            response={
                "status": refresh_resp.status,
                "lock_token_header": refresh_resp.header("Lock-Token"),
                "body_xml": refresh_resp.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )

    # 4. UNLOCK removes the lock entirely
    unlock_resp = await bridge.request(
        "UNLOCK", "/cal/ev.ics", headers={"Lock-Token": lock_token_hdr}
    )
    pf_after = await bridge.request(
        "PROPFIND",
        "/cal/ev.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_LOCKDISCOVERY_PROPFIND,
    )
    assert pf_after.status == 207
    _, after_xml = extract_props_and_statuses(pf_after.body)
    active_after = _extract_active_tokens(after_xml["{DAV:}lockdiscovery"])
    assert (
        evaluate_raw(
            "lock_lifecycle_and_compatibility",
            policy=spec_policy,
            before={"in_scope_tokens": [token_uri]},
            operation={
                "kind": "unlock",
                "lock_token_header": lock_token_hdr,
                "is_creator": True,
            },
            response={"status": unlock_resp.status},
            after={"active_tokens": active_after},
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-002")
async def test_i_lock_002_exclusive_conflict_returns_423(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-002: Conflicting LOCK on an exclusively locked resource returns 423 Locked."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    ics = make_ics("lock-conflict-1", "Conflict Event")
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics)
    ).status == 201

    first = await bridge.request(
        "LOCK",
        "/cal/ev.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert first.status == 200
    first_hdr = first.header("Lock-Token")
    assert first_hdr is not None
    first_token = first_hdr[1:-1]

    second = await bridge.request(
        "LOCK",
        "/cal/ev.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert (
        evaluate_raw(
            "lock_lifecycle_and_compatibility",
            policy=spec_policy,
            before={
                "parent_exists": True,
                "existing_scopes": ["exclusive"],
                "existing_tokens": [first_token],
            },
            operation={"kind": "lock_create", "scope": "exclusive", "depth": "0"},
            response={
                "status": second.status,
                "body_xml": second.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-002")
async def test_i_lock_002_shared_locks_grant_distinct_tokens(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-002: Multiple shared write locks succeed with distinct globally unique tokens."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    ics = make_ics("lock-shared-1", "Shared Event")
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics)
    ).status == 201

    first = await bridge.request(
        "LOCK",
        "/cal/ev.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_lock_body("shared"),
    )
    assert first.status == 200
    first_hdr = first.header("Lock-Token")
    assert first_hdr is not None
    first_token = first_hdr[1:-1]

    second = await bridge.request(
        "LOCK",
        "/cal/ev.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_lock_body("shared"),
    )
    assert (
        evaluate_raw(
            "lock_lifecycle_and_compatibility",
            policy=spec_policy,
            before={
                "parent_exists": True,
                "existing_scopes": ["shared"],
                "existing_tokens": [first_token],
            },
            operation={"kind": "lock_create", "scope": "shared", "depth": "0"},
            response={
                "status": second.status,
                "lock_token_header": second.header("Lock-Token"),
                "body_xml": second.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-002")
async def test_i_lock_002_invalid_depth_and_missing_parent(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-002: LOCK with Depth: 1 returns 400; LOCK under missing parent returns 409."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    ics = make_ics("lock-depth-1", "Depth Event")
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics)
    ).status == 201

    bad_depth = await bridge.request(
        "LOCK",
        "/cal/ev.ics",
        headers={**XML_HEADERS, "Depth": "1"},
        body=_lock_body("exclusive"),
    )
    assert (
        evaluate_raw(
            "lock_lifecycle_and_compatibility",
            policy=spec_policy,
            before={"parent_exists": True, "existing_scopes": []},
            operation={"kind": "lock_create", "scope": "exclusive", "depth": "1"},
            response={"status": bad_depth.status},
        )
        == []
    )

    missing_parent = await bridge.request(
        "LOCK",
        "/no-such-col/ev.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert (
        evaluate_raw(
            "lock_lifecycle_and_compatibility",
            policy=spec_policy,
            before={"parent_exists": False, "existing_scopes": []},
            operation={"kind": "lock_create", "scope": "exclusive", "depth": "0"},
            response={"status": missing_parent.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-002")
async def test_i_lock_002_lock_unmapped_in_calendar_collection(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-002: LOCK on unmapped URL inside a calendar collection follows REJECT_UNMAPPED."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    resp = await bridge.request(
        "LOCK",
        "/cal/new.ics",
        headers={**XML_HEADERS, "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert (
        evaluate_raw(
            "lock_lifecycle_and_compatibility",
            policy=spec_policy,
            operation={"kind": "lock_unmapped", "depth": "0"},
            response={
                "status": resp.status,
                "lock_token_header": resp.header("Lock-Token"),
                "body_xml": resp.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-002")
async def test_i_lock_002_refresh_invalid_token_and_unlock_errors(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-002: Invalid refresh returns 412; missing/unknown UNLOCK returns 400/409."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    ics = make_ics("lock-err-1", "Error Event")
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics)
    ).status == 201

    bogus = "urn:uuid:99999999-9999-9999-9999-999999999999"
    bad_refresh = await bridge.request(
        "LOCK", "/cal/ev.ics", headers={"If": f"(<{bogus}>)"}
    )
    assert (
        evaluate_raw(
            "lock_lifecycle_and_compatibility",
            policy=spec_policy,
            before={"in_scope_tokens": []},
            operation={"kind": "lock_refresh", "if_token": bogus},
            response={
                "status": bad_refresh.status,
                "body_xml": bad_refresh.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )

    missing_hdr = await bridge.request("UNLOCK", "/cal/ev.ics")
    assert (
        evaluate_raw(
            "lock_lifecycle_and_compatibility",
            policy=spec_policy,
            before={"in_scope_tokens": []},
            operation={"kind": "unlock"},
            response={"status": missing_hdr.status},
        )
        == []
    )

    unknown_tok = await bridge.request(
        "UNLOCK", "/cal/ev.ics", headers={"Lock-Token": f"<{bogus}>"}
    )
    assert (
        evaluate_raw(
            "lock_lifecycle_and_compatibility",
            policy=spec_policy,
            before={"in_scope_tokens": []},
            operation={"kind": "unlock", "lock_token_header": f"<{bogus}>"},
            response={
                "status": unknown_tok.status,
                "body_xml": unknown_tok.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-002")
async def test_i_lock_002_unlock_unauthorized_non_creator_returns_403(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-LOCK-002: Non-creator without DAV:unlock privilege gets 403 Forbidden on UNLOCK."""
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/cal/", headers=user_headers("alice")
        )
    ).status == 201
    ics = make_ics("lock-acl-1", "ACL Lock Event")
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/cal/ev.ics",
            headers={**ICS_HEADERS, **user_headers("alice")},
            body=ics,
        )
    ).status == 201

    lock_resp = await multi_user_bridge.request(
        "LOCK",
        "/cal/ev.ics",
        headers={**user_headers("alice", xml=True), "Depth": "0"},
        body=_lock_body("exclusive"),
    )
    assert lock_resp.status == 200
    token_hdr = lock_resp.header("Lock-Token")
    assert token_hdr is not None
    token_uri = token_hdr[1:-1]

    bob_unlock = await multi_user_bridge.request(
        "UNLOCK",
        "/cal/ev.ics",
        headers={**user_headers("bob"), "Lock-Token": token_hdr},
    )
    assert (
        evaluate_raw(
            "lock_lifecycle_and_compatibility",
            policy=spec_policy,
            before={"in_scope_tokens": [token_uri]},
            operation={
                "kind": "unlock",
                "lock_token_header": token_hdr,
                "is_creator": False,
                "has_unlock_privilege": False,
            },
            response={"status": bob_unlock.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-LOCK-002")
async def test_i_lock_002_lockinfo_ignores_foreign_extension_and_rejects_bad_dav(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """RFC 4918 §17: LOCK ignores unknown non-DAV extension children and rejects invalid DAV children."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    ics = make_ics("lock-ext-1", "Extension Event")
    assert (
        await bridge.request("PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=ics)
    ).status == 201

    for bad_body in (
        b'<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:extra/></D:lockinfo>',
        b'<D:lockinfo xmlns:D="DAV:" xmlns:X="urn:example:ext"><X:only-ext/></D:lockinfo>',
        b'<D:lockinfo xmlns:D="DAV:" xmlns:X="urn:example:ext"><X:ext/><D:lockscope><D:exclusive/></D:lockscope><D:lockscope><D:shared/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>',
    ):
        bad_resp = await bridge.request(
            "LOCK", "/cal/ev.ics", headers={"Depth": "0", **XML_HEADERS}, body=bad_body
        )
        assert bad_resp.status == 400
    pf_before = await bridge.request(
        "PROPFIND",
        "/cal/ev.ics",
        headers={"Depth": "0", **XML_HEADERS},
        body=_LOCKDISCOVERY_PROPFIND,
    )
    assert pf_before.status == 207
    assert _extract_active_tokens(pf_before.body.decode("utf-8")) == []

    ext_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:lockinfo xmlns:D="DAV:" xmlns:X="urn:example:ext" X:hint="1">'
        b"<X:ext>ignored<D:lockscope><D:shared/></D:lockscope>"
        b"<D:owner>decoy</D:owner></X:ext>"
        b"<null-ext/>"
        b"<D:lockscope><D:exclusive/></D:lockscope>"
        b"<D:locktype><D:write/></D:locktype>"
        b"<D:owner><D:href>mailto:alice@example.com</D:href></D:owner>"
        b"</D:lockinfo>"
    )
    ok_resp = await bridge.request(
        "LOCK", "/cal/ev.ics", headers={"Depth": "0", **XML_HEADERS}, body=ext_body
    )
    assert (
        evaluate_raw(
            "lock_lifecycle_and_compatibility",
            policy=spec_policy,
            before={
                "parent_exists": True,
                "existing_scopes": [],
                "existing_tokens": [],
            },
            operation={
                "kind": "lock_create",
                "scope": "exclusive",
                "depth": "0",
                "owner_xml": _OWNER_XML,
            },
            response={
                "status": ok_resp.status,
                "lock_token_header": ok_resp.header("Lock-Token"),
                "body_xml": ok_resp.body.decode("utf-8", errors="replace"),
            },
        )
        == []
    )
