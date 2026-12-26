"""Live wire compliance suite for `I-MKCOL-001` and `I-MKCOL-002` (RFC 4918 §9.3, RFC 3744 §3.9/§7.1.1)."""

from __future__ import annotations

import pytest

from .caldav_bridge import CalDavWireBridge, parse_multistatus_verbatim
from .invariant_registry import evaluate_raw
from .oracle_policy import PolicyConfig
from .wire_helpers import (
    XML_HEADERS,
    extract_dav_error_tag,
    require_http_status_code,
    user_headers,
)

_RESOURCETYPE_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/></D:prop></D:propfind>'
)


async def _propfind_resourcetype(
    bridge: CalDavWireBridge, path: str
) -> tuple[list[str], list[str]]:
    resp = await bridge.request(
        "PROPFIND",
        path,
        headers={"Depth": "1", **XML_HEADERS},
        body=_RESOURCETYPE_PROPFIND,
    )
    assert resp.status == 207
    ms = parse_multistatus_verbatim(resp.body)
    target = next(e for e in ms.entries if e.href == path)
    members = [e.href for e in ms.entries if e.href != path and e.href is not None]
    for ps in target.propstats:
        if require_http_status_code(ps.status) == 200:
            rt = ps.props_by_tag("{DAV:}resourcetype")
            if rt:
                return list(rt[0].child_tags), members
    raise AssertionError(f"DAV:resourcetype missing on {path!r}")


@pytest.mark.spec_invariant("I-MKCOL-001")
async def test_i_mkcol_001_create_and_already_mapped(
    bridge: CalDavWireBridge, spec_policy: PolicyConfig
) -> None:
    """I-MKCOL-001: unmapped MKCOL returns 201 ordinary collection; duplicate returns 405."""
    resp = await bridge.request("MKCOL", "/folder/")
    resourcetype, members = await _propfind_resourcetype(bridge, "/folder/")
    assert (
        evaluate_raw(
            "mkcol_creation_and_access",
            policy=spec_policy,
            operation={"kind": "create", "expect_ordinary_collection": True},
            response={
                "status": resp.status,
                "cache_control": resp.header("Cache-Control"),
            },
            after={
                "exists": True,
                "resourcetype": resourcetype,
                "members": members,
            },
        )
        == []
    )

    dup = await bridge.request("MKCOL", "/folder/")
    assert (
        evaluate_raw(
            "mkcol_creation_and_access",
            policy=spec_policy,
            operation={"kind": "already_mapped"},
            response={
                "status": dup.status,
                "cache_control": dup.header("Cache-Control"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-MKCOL-002")
async def test_i_mkcol_002_missing_ancestor_nested_and_body(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-MKCOL-002: missing ancestor -> 409, nested -> 403, non-empty body -> 415."""
    conflict = await bridge.request("MKCOL", "/missing/child/")
    # Probe without trailing slash because resource PROPFIND is routed without one.
    child_probe = await bridge.request(
        "PROPFIND",
        "/missing/child",
        headers={"Depth": "0", **XML_HEADERS},
        body=_RESOURCETYPE_PROPFIND,
    )
    # Creating /missing/ afterward succeeds with 201 iff 409 did not auto-create it.
    ancestor_after = await bridge.request("MKCOL", "/missing/")
    assert (
        evaluate_raw(
            "mkcol_ancestors_and_body_validation",
            policy=spec_policy,
            operation={"kind": "missing_ancestor"},
            response={
                "status": conflict.status,
                "cache_control": conflict.header("Cache-Control"),
            },
            after={
                "exists": child_probe.status != 404,
                "ancestor_created": ancestor_after.status != 201,
            },
        )
        == []
    )

    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    nested = await bridge.request("MKCOL", "/cal/sub/")
    nested_probe = await bridge.request(
        "PROPFIND",
        "/cal/sub",
        headers={"Depth": "0", **XML_HEADERS},
        body=_RESOURCETYPE_PROPFIND,
    )
    _, cal_members = await _propfind_resourcetype(bridge, "/cal/")
    assert (
        evaluate_raw(
            "mkcol_ancestors_and_body_validation",
            policy=spec_policy,
            operation={"kind": "nested_collection"},
            response={
                "status": nested.status,
                "cache_control": nested.header("Cache-Control"),
            },
            after={"exists": nested_probe.status != 404 or "/cal/sub/" in cal_members},
        )
        == []
    )

    with_body = await bridge.request(
        "MKCOL",
        "/with-body/",
        headers={"Content-Type": "text/plain"},
        body=b"unsupported",
    )
    body_after = await bridge.request("MKCOL", "/with-body/")
    assert (
        evaluate_raw(
            "mkcol_ancestors_and_body_validation",
            policy=spec_policy,
            operation={"kind": "non_empty_body"},
            response={
                "status": with_body.status,
                "cache_control": with_body.header("Cache-Control"),
            },
            after={"exists": body_after.status != 201},
        )
        == []
    )


@pytest.mark.spec_invariant("I-MKCOL-001")
async def test_i_mkcol_001_requires_bind_privilege(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-MKCOL-001: caller lacking DAV:bind on parent receives 403 <DAV:need-privileges> with no-store."""
    denied = await multi_user_bridge.request(
        "MKCOL", "/bob-dir/", headers=user_headers("bob")
    )
    alice_create = await multi_user_bridge.request(
        "MKCOL", "/bob-dir/", headers=user_headers("alice")
    )
    assert (
        evaluate_raw(
            "mkcol_creation_and_access",
            policy=spec_policy,
            operation={"kind": "denied"},
            response={
                "status": denied.status,
                "cache_control": denied.header("Cache-Control"),
                "error_tag": extract_dav_error_tag(denied.body),
            },
            after={"exists": alice_create.status != 201},
        )
        == []
    )
