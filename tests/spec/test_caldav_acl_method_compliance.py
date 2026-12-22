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

_EMPTY_PRINCIPAL_TAGS = frozenset(
    {
        "{DAV:}all",
        "{DAV:}authenticated",
        "{DAV:}unauthenticated",
        "{DAV:}self",
    }
)
_ACE_ALLOWED_TAGS = frozenset(
    {
        "{DAV:}principal",
        "{DAV:}invert",
        "{DAV:}grant",
        "{DAV:}deny",
        "{DAV:}protected",
        "{DAV:}inherited",
    }
)


def _extract_principal(elem: ET.Element) -> str:
    """Strictly extract canonical principal identifier from `<DAV:principal>` (zero-fixup)."""
    children = list(elem)
    if len(children) != 1:
        raise AssertionError(
            f"DAV:principal must have 1 child, got {[c.tag for c in children]}"
        )
    child = children[0]
    if child.tag == "{DAV:}href":
        assert len(child) == 0, "DAV:href must not contain child elements"
        if not child.text or child.text != child.text.strip():
            raise AssertionError(
                f"DAV:href must be non-empty without whitespace: {child.text!r}"
            )
        return child.text
    if child.tag in _EMPTY_PRINCIPAL_TAGS:
        assert len(child) == 0 and not child.text, f"{child.tag} must be EMPTY"
        return child.tag.removeprefix("{DAV:}")
    if child.tag == "{DAV:}property":
        prop_children = list(child)
        assert len(prop_children) == 1, "DAV:property must have 1 child element"
        return f"property:{prop_children[0].tag}"
    raise AssertionError(f"Invalid DAV:principal child: {child.tag!r}")


def _parse_status_code(status_line: str | None) -> int:
    assert status_line is not None
    parts = status_line.split()
    assert len(parts) >= 2 and parts[1].isdigit(), f"Bad DAV:status: {status_line!r}"
    return int(parts[1])


def _parse_ace_privileges(action_elem: ET.Element) -> list[str]:
    """Validate and extract privilege tags from `<DAV:grant>` or `<DAV:deny>`."""
    children = list(action_elem)
    assert children, "DAV:grant/DAV:deny must contain at least one <DAV:privilege>"
    privs: list[str] = []
    for priv in children:
        if priv.tag != "{DAV:}privilege" or len(priv) != 1:
            raise AssertionError(
                f"Malformed privilege child in ACE: {ET.tostring(priv, encoding='unicode')}"
            )
        privs.append(priv[0].tag)
    return privs


def _parse_ace(ace: ET.Element) -> tuple[dict[str, Any], bool]:
    """Strictly validate a `<DAV:ace>` element and return `(ace_dict, is_immutable)`."""
    assert ace.tag == "{DAV:}ace", f"Unexpected child in DAV:acl: {ace.tag!r}"
    tags = [c.tag for c in ace]
    assert all(t in _ACE_ALLOWED_TAGS for t in tags), f"Unexpected ACE children: {tags}"
    assert len(tags) == len(set(tags)), f"Duplicate child tags in ACE: {tags}"

    invert_elems = [c for c in ace if c.tag == "{DAV:}invert"]
    principal_elems = [c for c in ace if c.tag == "{DAV:}principal"]
    if len(invert_elems) + len(principal_elems) != 1:
        raise AssertionError(
            "ACE must have exactly one of <DAV:principal> or <DAV:invert>"
        )
    if invert_elems:
        inv_children = list(invert_elems[0])
        if len(inv_children) != 1 or inv_children[0].tag != "{DAV:}principal":
            raise AssertionError("DAV:invert must contain exactly one <DAV:principal>")
        principal_elem = inv_children[0]
    else:
        principal_elem = principal_elems[0]

    grants = [c for c in ace if c.tag == "{DAV:}grant"]
    denies = [c for c in ace if c.tag == "{DAV:}deny"]
    if len(grants) + len(denies) != 1:
        raise AssertionError("ACE must have exactly one of <DAV:grant> or <DAV:deny>")
    action_elem = grants[0] if grants else denies[0]
    protected = any(c.tag == "{DAV:}protected" for c in ace)
    inherited = any(c.tag == "{DAV:}inherited" for c in ace)
    ace_dict: dict[str, Any] = {
        "principal": _extract_principal(principal_elem),
        "invert": bool(invert_elems),
        "action": "grant" if grants else "deny",
        "privileges": _parse_ace_privileges(action_elem),
    }
    if protected or inherited:
        ace_dict["protected"] = protected
        ace_dict["inherited"] = inherited
    return ace_dict, (protected or inherited)


def _parse_acl_aces(
    acl_xml: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse `<DAV:acl>` strictly into `(mutable_aces, immutable_aces)`."""
    root = ET.fromstring(acl_xml)
    assert root.tag == "{DAV:}acl"
    mutable: list[dict[str, Any]] = []
    immutable: list[dict[str, Any]] = []
    for ace in root:
        ace_dict, is_immutable = _parse_ace(ace)
        (immutable if is_immutable else mutable).append(ace_dict)
    return mutable, immutable


async def _fetch_acl_aces(
    bridge: CalDavWireBridge, path: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """PROPFIND `<DAV:acl>` on `path` and return `(mutable_aces, immutable_aces)`."""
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


# --- Codec self-tests (zero-fixup canaries per tests/spec/AGENTS.md) ---


def test_acl_codec_parses_valid_principals_and_splits_immutable() -> None:
    """Codec preserves <D:property> child tag and separates protected/inherited ACEs."""
    xml = (
        '<D:acl xmlns:D="DAV:">'
        "<D:ace><D:principal><D:property><D:owner/></D:property></D:principal>"
        "<D:grant><D:privilege><D:all/></D:privilege></D:grant><D:protected/></D:ace>"
        "<D:ace><D:principal><D:all/></D:principal>"
        "<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        "</D:acl>"
    )
    mutable, immutable = _parse_acl_aces(xml)
    assert mutable == [
        {
            "principal": "all",
            "invert": False,
            "action": "grant",
            "privileges": ["{DAV:}read"],
        }
    ]
    assert immutable == [
        {
            "principal": "property:{DAV:}owner",
            "invert": False,
            "action": "grant",
            "privileges": ["{DAV:}all"],
            "protected": True,
            "inherited": False,
        }
    ]


@pytest.mark.parametrize(
    "bad_xml",
    [
        '<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href> /p/ </D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        '<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:bogus/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        '<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:principal><D:self/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        '<D:acl xmlns:D="DAV:"><D:ace><D:invert><D:principal><D:all/></D:principal><D:principal><D:self/></D:principal></D:invert><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>',
        '<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant><D:deny><D:privilege><D:write/></D:privilege></D:deny></D:ace></D:acl>',
        '<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:all/></D:principal><D:grant><D:privilege/></D:grant></D:ace></D:acl>',
    ],
)
def test_acl_codec_rejects_malformed_wire_xml(bad_xml: str) -> None:
    """Zero-fixup canary: malformed ACE XML fails loudly instead of normalizing."""
    with pytest.raises(AssertionError):
        _parse_acl_aces(bad_xml)


# --- Live compliance tests ---


@pytest.mark.parametrize("backend", BACKENDS)
async def test_control_default_acl_readable_via_propfind(backend: StoreBackend) -> None:
    """Passing control: PROPFIND DAV:acl returns default owner DAV:all ACE."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        aces, immutable = await _fetch_acl_aces(bridge, "/cal/")
        assert immutable == []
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
        before, before_imm = await _fetch_acl_aces(bridge, "/cal/")
        resp = await bridge.request("ACL", "/cal/", headers=XML_HEADERS, body=acl_body)
        after, after_imm = await _fetch_acl_aces(bridge, "/cal/")
        violations = evaluate_raw(
            "acl_method_semantics_and_preconditions",
            policy=ICALDAV_SERVER_POLICY,
            before={"acl_aces": before, "immutable_aces": before_imm},
            operation={"kind": "replace_aces", "requested_aces": expected},
            response={"status": resp.status},
            after={"acl_aces": after, "immutable_aces": after_imm},
        )
        assert violations == []


@pytest.mark.xfail(
    strict=True,
    reason="RFC 3744 §8.1: ACL HTTP method not yet implemented (returns 405)",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_003_empty_acl_clears_mutable_aces(backend: StoreBackend) -> None:
    """I-ACL-003: Empty <DAV:acl/> clears all mutable ACEs on a calendar object resource."""
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:acl-empty-1\r\nDTSTAMP:20260101T000000Z\r\n"
        b"DTSTART:20260104T150000Z\r\nDTEND:20260104T160000Z\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    empty_acl = b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:"/>'
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        assert (await bridge.request("PUT", "/cal/ev.ics", body=ics)).status == 201
        before, before_imm = await _fetch_acl_aces(bridge, "/cal/ev.ics")
        resp = await bridge.request(
            "ACL", "/cal/ev.ics", headers=XML_HEADERS, body=empty_acl
        )
        after, after_imm = await _fetch_acl_aces(bridge, "/cal/ev.ics")
        violations = evaluate_raw(
            "acl_method_semantics_and_preconditions",
            policy=ICALDAV_SERVER_POLICY,
            before={"acl_aces": before, "immutable_aces": before_imm},
            operation={"kind": "replace_aces", "requested_aces": []},
            response={"status": resp.status},
            after={"acl_aces": after, "immutable_aces": after_imm},
        )
        assert violations == []


@pytest.mark.xfail(
    strict=True,
    reason="RFC 3744 §8.1: ACL HTTP method not yet implemented (returns 405)",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_003_missing_resource_returns_404(backend: StoreBackend) -> None:
    """I-ACL-003: ACL on a non-existent resource returns 404 Not Found."""
    empty_acl = b'<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:"/>'
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request(
            "ACL", "/cal/missing.ics", headers=XML_HEADERS, body=empty_acl
        )
        assert resp.status == 404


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
        before, before_imm = await _fetch_acl_aces(bridge, "/cal/")
        resp = await bridge.request("ACL", "/cal/", headers=XML_HEADERS, body=bad_acl)
        after, after_imm = await _fetch_acl_aces(bridge, "/cal/")
        violations = evaluate_raw(
            "acl_method_semantics_and_preconditions",
            policy=ICALDAV_SERVER_POLICY,
            before={"acl_aces": before, "immutable_aces": before_imm},
            operation={"kind": "syntax_error"},
            response={"status": resp.status},
            after={"acl_aces": after, "immutable_aces": after_imm},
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
        before, before_imm = await _fetch_acl_aces(bridge, "/cal/")
        resp = await bridge.request(
            "ACL", "/cal/", headers=XML_HEADERS, body=bad_priv_acl
        )
        after, after_imm = await _fetch_acl_aces(bridge, "/cal/")
        violations = evaluate_raw(
            "acl_method_semantics_and_preconditions",
            policy=ICALDAV_SERVER_POLICY,
            before={"acl_aces": before, "immutable_aces": before_imm},
            operation={
                "kind": "precondition_failure",
                "expected_error": "{DAV:}not-supported-privilege",
            },
            response={"status": resp.status, "body": resp.body},
            after={"acl_aces": after, "immutable_aces": after_imm},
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
        before, before_imm = await _fetch_acl_aces(bridge, "/cal/")
        resp = await bridge.request(
            "ACL", "/cal/", headers=XML_HEADERS, body=bad_principal_acl
        )
        after, after_imm = await _fetch_acl_aces(bridge, "/cal/")
        violations = evaluate_raw(
            "acl_method_semantics_and_preconditions",
            policy=ICALDAV_SERVER_POLICY,
            before={"acl_aces": before, "immutable_aces": before_imm},
            operation={
                "kind": "precondition_failure",
                "expected_error": "{DAV:}recognized-principal",
            },
            response={"status": resp.status, "body": resp.body},
            after={"acl_aces": after, "immutable_aces": after_imm},
        )
        assert violations == []
