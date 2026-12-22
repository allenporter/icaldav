"""Live wire compliance suite for `I-ACL-003` (RFC 3744 §8.1 ACL Method & Preconditions).

Runs clean-room RFC 3744 §8.1 invariants against `CalDavRouter` over real HTTP via the
zero-fixup `CalDavWireBridge` on both `memory` and `sqlite` backends. Unimplemented
`ACL` method functionality is tracked as `@pytest.mark.xfail(strict=True)` burndowns.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

import pytest

from .caldav_bridge import (
    CalDavWireBridge,
    StoreBackend,
    parse_multistatus_verbatim,
)
from .invariant_registry import evaluate_raw
from .oracle_policy import ICALDAV_SERVER_POLICY

XML_HEADERS = {"Content-Type": "application/xml; charset=utf-8"}
BACKENDS: tuple[StoreBackend, ...] = ("memory", "sqlite")

_ACL_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:acl/></D:prop></D:propfind>'
)


def _extract_principal(elem: ET.Element) -> str:
    """Extract canonical principal identifier from `<DAV:principal>`."""
    children = list(elem)
    assert len(children) == 1
    child = children[0]
    if child.tag == "{DAV:}href":
        return (child.text or "").strip()
    return child.tag.removeprefix("{DAV:}")


def _parse_status_code(status_line: str | None) -> int:
    assert status_line is not None
    parts = status_line.split()
    assert len(parts) >= 2 and parts[1].isdigit(), f"Bad DAV:status: {status_line!r}"
    return int(parts[1])


def _parse_acl_aces(acl_xml: str) -> list[dict[str, Any]]:
    """Parse a `<DAV:acl>` XML fragment into clean-room ACE dicts (strict zero-fixup)."""
    root = ET.fromstring(acl_xml)
    assert root.tag == "{DAV:}acl"
    aces: list[dict[str, Any]] = []
    for ace in root:
        assert ace.tag == "{DAV:}ace"
        if (
            ace.find("{DAV:}protected") is not None
            or ace.find("{DAV:}inherited") is not None
        ):
            continue
        invert_elem = ace.find("{DAV:}invert")
        direct_principal = ace.find("{DAV:}principal")
        assert (invert_elem is None) != (direct_principal is None), (
            "ACE must have exactly one of <DAV:principal> or <DAV:invert>"
        )
        principal_elem = (
            invert_elem.find("{DAV:}principal")
            if invert_elem is not None
            else direct_principal
        )
        assert principal_elem is not None
        grant_elem = ace.find("{DAV:}grant")
        deny_elem = ace.find("{DAV:}deny")
        assert (grant_elem is None) != (deny_elem is None), (
            "ACE must have exactly one of <DAV:grant> or <DAV:deny>"
        )
        action_elem = grant_elem if grant_elem is not None else deny_elem
        assert action_elem is not None
        children = list(action_elem)
        assert children, "DAV:grant/DAV:deny must contain at least one <DAV:privilege>"
        privs: list[str] = []
        for priv in children:
            assert priv.tag == "{DAV:}privilege" and len(priv) == 1, (
                f"Malformed privilege child in ACE: {ET.tostring(priv, encoding='unicode')}"
            )
            privs.append(priv[0].tag)
        aces.append(
            {
                "principal": _extract_principal(principal_elem),
                "invert": invert_elem is not None,
                "action": "grant" if grant_elem is not None else "deny",
                "privileges": privs,
            }
        )
    return aces


async def _fetch_acl_aces(bridge: CalDavWireBridge, path: str) -> list[dict[str, Any]]:
    """PROPFIND `<DAV:acl>` on `path` and return parsed mutable ACE dicts (requiring 200 OK)."""
    resp = await bridge.request(
        "PROPFIND", path, headers={**XML_HEADERS, "Depth": "0"}, body=_ACL_PROPFIND
    )
    assert resp.status == 207
    ms = parse_multistatus_verbatim(resp.body)
    assert len(ms.entries) == 1
    for ps in ms.entries[0].propstats:
        code = _parse_status_code(ps.status)
        for prop in ps.props:
            if prop.tag == "{DAV:}acl":
                assert code == 200, f"Expected 200 OK for DAV:acl, got {code}"
                return _parse_acl_aces(prop.xml)
    raise AssertionError(f"DAV:acl missing on {path}")


@pytest.mark.parametrize("backend", BACKENDS)
async def test_control_default_acl_readable_via_propfind(backend: StoreBackend) -> None:
    """Passing control: PROPFIND DAV:acl returns default owner DAV:all ACE."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        aces = await _fetch_acl_aces(bridge, "/cal/")
        assert aces == [
            {
                "principal": "/principals/user/",
                "invert": False,
                "action": "grant",
                "privileges": ["{DAV:}all"],
            }
        ]


@pytest.mark.xfail(
    strict=True,
    reason="RFC 3744 §8.1: ACL HTTP method not yet implemented (returns 405)",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_003_replace_aces_exact_order(backend: StoreBackend) -> None:
    """I-ACL-003: ACL replaces non-protected ACEs with exact ordered grant/deny/invert list."""
    acl_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:ace><D:principal><D:href>/principals/user/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:authenticated/></D:principal>"
        b"<D:grant><D:privilege><C:read-free-busy/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:invert><D:principal><D:href>/principals/user/</D:href></D:principal></D:invert>"
        b"<D:deny><D:privilege><D:write/></D:privilege></D:deny></D:ace>"
        b"</D:acl>"
    )
    expected = [
        {
            "principal": "/principals/user/",
            "invert": False,
            "action": "grant",
            "privileges": ["{DAV:}all"],
        },
        {
            "principal": "authenticated",
            "invert": False,
            "action": "grant",
            "privileges": ["{urn:ietf:params:xml:ns:caldav}read-free-busy"],
        },
        {
            "principal": "/principals/user/",
            "invert": True,
            "action": "deny",
            "privileges": ["{DAV:}write"],
        },
    ]
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        before = await _fetch_acl_aces(bridge, "/cal/")
        resp = await bridge.request("ACL", "/cal/", headers=XML_HEADERS, body=acl_body)
        after = await _fetch_acl_aces(bridge, "/cal/")
        violations = evaluate_raw(
            "acl_method_semantics_and_preconditions",
            policy=ICALDAV_SERVER_POLICY,
            before={"acl_aces": before},
            operation={"kind": "replace_aces", "requested_aces": expected},
            response={"status": resp.status},
            after={"acl_aces": after},
        )
        assert violations == []


@pytest.mark.xfail(
    strict=True,
    reason="RFC 3744 §8.1.5: ACL HTTP method not yet implemented (returns 405)",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_003_malformed_ace_returns_400_and_preserves_acl(
    backend: StoreBackend,
) -> None:
    """I-ACL-003: Malformed ACE (both grant and deny) returns 400 and leaves ACL unchanged."""
    bad_acl = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:all/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant>"
        b"<D:deny><D:privilege><D:write/></D:privilege></D:deny>"
        b"</D:ace></D:acl>"
    )
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        before = await _fetch_acl_aces(bridge, "/cal/")
        resp = await bridge.request("ACL", "/cal/", headers=XML_HEADERS, body=bad_acl)
        after = await _fetch_acl_aces(bridge, "/cal/")
        violations = evaluate_raw(
            "acl_method_semantics_and_preconditions",
            policy=ICALDAV_SERVER_POLICY,
            before={"acl_aces": before},
            operation={"kind": "syntax_error"},
            response={"status": resp.status},
            after={"acl_aces": after},
        )
        assert violations == []


@pytest.mark.xfail(
    strict=True,
    reason="RFC 3744 §8.1.1: ACL HTTP method not yet implemented (returns 405)",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_003_unsupported_privilege_returns_precondition_error(
    backend: StoreBackend,
) -> None:
    """I-ACL-003: Unsupported privilege fails with 403/409 <D:not-supported-privilege/> atomically."""
    bad_priv_acl = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:" xmlns:X="urn:example:custom">'
        b"<D:ace><D:principal><D:href>/principals/user/</D:href></D:principal>"
        b"<D:grant><D:privilege><X:nonexistent/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        before = await _fetch_acl_aces(bridge, "/cal/")
        resp = await bridge.request(
            "ACL", "/cal/", headers=XML_HEADERS, body=bad_priv_acl
        )
        after = await _fetch_acl_aces(bridge, "/cal/")
        violations = evaluate_raw(
            "acl_method_semantics_and_preconditions",
            policy=ICALDAV_SERVER_POLICY,
            before={"acl_aces": before},
            operation={
                "kind": "precondition_failure",
                "expected_error": "{DAV:}not-supported-privilege",
            },
            response={"status": resp.status, "body": resp.body},
            after={"acl_aces": after},
        )
        assert violations == []


@pytest.mark.xfail(
    strict=True,
    reason="RFC 3744 §8.1.1: ACL HTTP method not yet implemented (returns 405)",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_003_unrecognized_principal_returns_precondition_error(
    backend: StoreBackend,
) -> None:
    """I-ACL-003: Unrecognized principal href fails with 403/409 <D:recognized-principal/> atomically."""
    bad_principal_acl = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/nobody/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        before = await _fetch_acl_aces(bridge, "/cal/")
        resp = await bridge.request(
            "ACL", "/cal/", headers=XML_HEADERS, body=bad_principal_acl
        )
        after = await _fetch_acl_aces(bridge, "/cal/")
        violations = evaluate_raw(
            "acl_method_semantics_and_preconditions",
            policy=ICALDAV_SERVER_POLICY,
            before={"acl_aces": before},
            operation={
                "kind": "precondition_failure",
                "expected_error": "{DAV:}recognized-principal",
            },
            response={"status": resp.status, "body": resp.body},
            after={"acl_aces": after},
        )
        assert violations == []
