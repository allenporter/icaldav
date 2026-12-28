"""Live wire compliance suite for `I-MKCOL-001` and `I-MKCOL-002` (RFC 4918 §9.3, RFC 3744 §3.9/§7.1.1)."""

from __future__ import annotations

import pytest

from ..caldav_bridge import CalDavWireBridge, parse_multistatus_verbatim
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import (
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


async def _probe_collection(
    bridge: CalDavWireBridge, path: str
) -> tuple[bool, list[str]]:
    resp = await bridge.request(
        "PROPFIND",
        path,
        headers={"Depth": "0", **XML_HEADERS},
        body=_RESOURCETYPE_PROPFIND,
    )
    assert resp.status in (
        207,
        404,
    ), f"Expected 207 or 404 probing {path!r}, got {resp.status}"
    if resp.status == 404:
        return False, []
    ms = parse_multistatus_verbatim(resp.body)
    target = next(e for e in ms.entries if e.href == path)
    for ps in target.propstats:
        if require_http_status_code(ps.status) == 200:
            rt = ps.props_by_tag("{DAV:}resourcetype")
            if rt:
                return True, list(rt[0].child_tags)
    raise AssertionError(f"DAV:resourcetype missing on {path!r}")


@pytest.mark.spec_invariant("I-MKCOL-002")
@pytest.mark.parametrize(
    ("setup_colls", "parent_href", "target", "missing_ancestor"),
    [
        pytest.param((), "/", "/missing/child/", "/missing/", id="root-missing"),
        pytest.param(
            ("/files/",),
            "/files/",
            "/files/missing/nested/",
            "/files/missing/",
            id="under-ordinary",
        ),
    ],
)
async def test_i_mkcol_002_missing_ancestor(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
    setup_colls: tuple[str, ...],
    parent_href: str,
    target: str,
    missing_ancestor: str,
) -> None:
    """I-MKCOL-002: missing ancestor (at root or under ordinary collection) returns 409."""
    for coll in setup_colls:
        assert (await bridge.request("MKCOL", coll)).status == 201
    conflict = await bridge.request("MKCOL", target)
    exists_slash, _ = await _probe_collection(bridge, target)
    _, parent_members = await _propfind_resourcetype(bridge, parent_href)
    ancestor_after = await bridge.request("MKCOL", missing_ancestor)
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
                "exists": exists_slash,
                "ancestor_created": missing_ancestor in parent_members
                or ancestor_after.status != 201,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-MKCOL-002")
async def test_i_mkcol_002_missing_ancestor_nested_and_body(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-MKCOL-002: nested under calendar -> 403, nested under ordinary -> 201, non-empty body -> 415."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    nested = await bridge.request("MKCOL", "/cal/sub/")
    cal_sub_exists, _ = await _probe_collection(bridge, "/cal/sub/")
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
            after={"exists": cal_sub_exists or "/cal/sub/" in cal_members},
        )
        == []
    )

    assert (await bridge.request("MKCOL", "/files/")).status == 201
    nested_ord = await bridge.request("MKCOL", "/files/sub/")
    ord_sub_exists, ord_resourcetype = await _probe_collection(bridge, "/files/sub/")
    _, files_members = await _propfind_resourcetype(bridge, "/files/")
    assert (
        evaluate_raw(
            "mkcol_ancestors_and_body_validation",
            policy=spec_policy,
            operation={"kind": "nested_ordinary_collection"},
            response={
                "status": nested_ord.status,
                "cache_control": nested_ord.header("Cache-Control"),
            },
            after={
                "exists": ord_sub_exists or "/files/sub/" in files_members,
                "resourcetype": ord_resourcetype,
            },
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
