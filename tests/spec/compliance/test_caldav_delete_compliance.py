"""Live wire compliance suite for `I-DELETE-001` (RFC 4918 §9.6, §9.6.1)."""

from __future__ import annotations

import pytest

from ..caldav_bridge import CalDavWireBridge, parse_multistatus_verbatim
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import ICS_HEADERS, XML_HEADERS, make_ics, require_http_status_code

_LOCK_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:lockinfo xmlns:D="DAV:">'
    b"<D:lockscope><D:exclusive/></D:lockscope>"
    b"<D:locktype><D:write/></D:locktype>"
    b"</D:lockinfo>"
)

_LOCKDISCOVERY_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:lockdiscovery/></D:prop></D:propfind>'
)


async def _lock_resource(bridge: CalDavWireBridge, path: str, *, depth: str) -> str:
    resp = await bridge.request(
        "LOCK", path, headers={"Depth": depth, **XML_HEADERS}, body=_LOCK_BODY
    )
    assert resp.status == 200
    token = resp.header("Lock-Token")
    assert token is not None
    return token


async def _has_active_lock(bridge: CalDavWireBridge, path: str) -> bool:
    resp = await bridge.request(
        "PROPFIND",
        path,
        headers={"Depth": "0", **XML_HEADERS},
        body=_LOCKDISCOVERY_PROPFIND,
    )
    assert resp.status == 207
    ms = parse_multistatus_verbatim(resp.body)
    target = next(e for e in ms.entries if e.href == path)
    for ps in target.propstats:
        if require_http_status_code(ps.status) == 200:
            ld = ps.props_by_tag("{DAV:}lockdiscovery")
            if ld:
                return "{DAV:}activelock" in ld[0].child_tags
    raise AssertionError(f"DAV:lockdiscovery missing on {path!r}")


@pytest.mark.spec_invariant("I-DELETE-001")
@pytest.mark.parametrize(
    ("create_method", "coll_path"),
    [("MKCALENDAR", "/cal-leaf-del/"), ("MKCOL", "/ord-leaf-del/")],
    ids=["calendar", "ordinary"],
)
async def test_i_delete_001_resource_removes_mapping_and_lock(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
    create_method: str,
    coll_path: str,
) -> None:
    """I-DELETE-001: DELETE removes resource mapping (GET/HEAD/PROPFIND -> 404) and destroys its lock."""
    assert (await bridge.request(create_method, coll_path)).status == 201
    res_path = f"{coll_path}a.ics"
    assert (
        await bridge.request(
            "PUT", res_path, headers=ICS_HEADERS, body=make_ics("del-a", "A")
        )
    ).status == 201
    token = await _lock_resource(bridge, res_path, depth="0")
    assert await _has_active_lock(bridge, res_path) is True

    resp = await bridge.request("DELETE", res_path, headers={"If": f"({token})"})
    get_status = (await bridge.request("GET", res_path)).status
    head_status = (await bridge.request("HEAD", res_path)).status
    pf_status = (
        await bridge.request(
            "PROPFIND",
            res_path,
            headers={"Depth": "0", **XML_HEADERS},
            body=_LOCKDISCOVERY_PROPFIND,
        )
    ).status
    # Re-creating the resource must not inherit the destroyed lock.
    assert (
        await bridge.request(
            "PUT", res_path, headers=ICS_HEADERS, body=make_ics("del-a2", "A2")
        )
    ).status == 201
    lock_active = await _has_active_lock(bridge, res_path)

    assert (
        evaluate_raw(
            "delete_semantics_and_atomicity",
            policy=spec_policy,
            operation={"kind": "delete_resource"},
            response={"status": resp.status},
            after={
                "get_status": get_status,
                "head_status": head_status,
                "propfind_status": pf_status,
                "lock_active": lock_active,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-DELETE-001")
@pytest.mark.parametrize(
    ("create_method", "coll_path"),
    [("MKCALENDAR", "/cal-del/"), ("MKCOL", "/ord-del/")],
    ids=["calendar", "ordinary"],
)
async def test_i_delete_001_collection_removes_subtree_and_locks(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
    create_method: str,
    coll_path: str,
) -> None:
    """I-DELETE-001: DELETE on a collection removes all members and destroys subtree locks."""
    assert (await bridge.request(create_method, coll_path)).status == 201
    m1 = f"{coll_path}m1.ics"
    m2 = f"{coll_path}m2.ics"
    assert (
        await bridge.request("PUT", m1, headers=ICS_HEADERS, body=make_ics("d1", "One"))
    ).status == 201
    assert (
        await bridge.request("PUT", m2, headers=ICS_HEADERS, body=make_ics("d2", "Two"))
    ).status == 201
    col_token = await _lock_resource(bridge, coll_path, depth="0")
    m1_token = await _lock_resource(bridge, m1, depth="0")
    assert await _has_active_lock(bridge, coll_path) is True
    assert await _has_active_lock(bridge, m1) is True

    resp = await bridge.request(
        "DELETE",
        coll_path,
        headers={"If": f"<{coll_path}> ({col_token}) <{m1}> ({m1_token})"},
    )
    get_status = (await bridge.request("GET", coll_path)).status
    head_status = (await bridge.request("HEAD", coll_path)).status
    pf_status = (
        await bridge.request(
            "PROPFIND",
            coll_path,
            headers={"Depth": "0", **XML_HEADERS},
            body=_LOCKDISCOVERY_PROPFIND,
        )
    ).status
    member_statuses = [
        (await bridge.request("GET", m1)).status,
        (await bridge.request("GET", m2)).status,
    ]
    assert (await bridge.request(create_method, coll_path)).status == 201
    assert (
        await bridge.request(
            "PUT", m1, headers=ICS_HEADERS, body=make_ics("d1b", "One")
        )
    ).status == 201
    lock_active = await _has_active_lock(bridge, coll_path) or await _has_active_lock(
        bridge, m1
    )

    assert (
        evaluate_raw(
            "delete_semantics_and_atomicity",
            policy=spec_policy,
            operation={"kind": "delete_collection"},
            response={"status": resp.status},
            after={
                "get_status": get_status,
                "head_status": head_status,
                "propfind_status": pf_status,
                "member_statuses": member_statuses,
                "lock_active": lock_active,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-DELETE-001")
@pytest.mark.parametrize(
    "missing_path", ["/missing.ics", "/missing-col/"], ids=["leaf", "collection"]
)
async def test_i_delete_001_missing_returns_404(
    bridge: CalDavWireBridge, spec_policy: PolicyConfig, missing_path: str
) -> None:
    """I-DELETE-001: DELETE on an unmapped URL returns 404 Not Found."""
    resp = await bridge.request("DELETE", missing_path)
    assert (
        evaluate_raw(
            "delete_semantics_and_atomicity",
            policy=spec_policy,
            operation={"kind": "delete_missing"},
            response={"status": resp.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-DELETE-001")
async def test_i_delete_001_blocked_member_preserves_collection_and_sibling(
    bridge: CalDavWireBridge, spec_policy: PolicyConfig
) -> None:
    """I-DELETE-001: DELETE on a collection with a locked descendant preserves the whole subtree."""
    assert (await bridge.request("MKCALENDAR", "/atomic/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/atomic/locked.ics",
            headers=ICS_HEADERS,
            body=make_ics("lk-1", "Locked"),
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/atomic/sibling.ics",
            headers=ICS_HEADERS,
            body=make_ics("sb-1", "Sibling"),
        )
    ).status == 201
    await _lock_resource(bridge, "/atomic/locked.ics", depth="0")
    assert await _has_active_lock(bridge, "/atomic/locked.ics") is True

    resp = await bridge.request("DELETE", "/atomic/")
    col_exists = (
        await bridge.request(
            "PROPFIND",
            "/atomic/",
            headers={"Depth": "0", **XML_HEADERS},
            body=_LOCKDISCOVERY_PROPFIND,
        )
    ).status == 207
    member_exists = (await bridge.request("GET", "/atomic/locked.ics")).status == 200
    sibling_exists = (await bridge.request("GET", "/atomic/sibling.ics")).status == 200

    assert (
        evaluate_raw(
            "delete_semantics_and_atomicity",
            policy=spec_policy,
            operation={"kind": "delete_collection_blocked_atomic"},
            response={"status": resp.status},
            after={
                "collection_exists": col_exists,
                "member_exists": member_exists,
                "sibling_exists": sibling_exists,
            },
        )
        == []
    )
