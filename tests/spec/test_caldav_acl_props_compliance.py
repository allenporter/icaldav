"""Live wire compliance suite for `I-ACL-001` .. `I-ACL-002` (RFC 3744 §3.12, §5, §7.2; RFC 4791 §6.1.1).

Runs clean-room RFC 3744 ACL discovery & live-property invariants against `CalDavRouter`
over real HTTP via the zero-fixup `CalDavWireBridge` on both `memory` and `sqlite` backends.
Unimplemented/buggy `icaldav` features are tracked as explicit `@pytest.mark.xfail(strict=True)`
burndown entries paired with non-xfail passing controls.
"""

from __future__ import annotations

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

_EXPLICIT_ACL_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:">'
    b"<D:prop>"
    b"<D:owner/>"
    b"<D:group/>"
    b"<D:supported-privilege-set/>"
    b"<D:current-user-privilege-set/>"
    b"<D:acl/>"
    b"<D:acl-restrictions/>"
    b"<D:inherited-acl-set/>"
    b"<D:principal-collection-set/>"
    b"</D:prop>"
    b"</D:propfind>"
)

_ALLPROP_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
)


def _parse_status_code(status_line: str | None) -> int:
    assert status_line is not None
    parts = status_line.split()
    assert len(parts) >= 2 and parts[1].isdigit(), f"Bad DAV:status: {status_line!r}"
    return int(parts[1])


def _extract_props_and_statuses(body: bytes) -> tuple[dict[str, int], dict[str, str]]:
    """Extract per-property HTTP status codes and raw XML from a single-entry 207 response."""
    ms = parse_multistatus_verbatim(body)
    assert len(ms.entries) == 1
    statuses: dict[str, int] = {}
    xml_by_tag: dict[str, str] = {}
    for ps in ms.entries[0].propstats:
        code = _parse_status_code(ps.status)
        for prop in ps.props:
            if prop.tag in statuses and statuses[prop.tag] != code:
                raise AssertionError(
                    f"Conflicting statuses for {prop.tag!r}: {statuses[prop.tag]} vs {code}"
                )
            statuses[prop.tag] = code
            if code == 200:
                xml_by_tag[prop.tag] = prop.xml
    return statuses, xml_by_tag


@pytest.mark.parametrize("backend", BACKENDS)
async def test_control_owner_present(backend: StoreBackend) -> None:
    """Passing control: explicit PROPFIND for DAV:owner on calendar returns 200 OK."""
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:owner/></D:prop></D:propfind>'
    )
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request(
            "PROPFIND", "/cal/", headers={**XML_HEADERS, "Depth": "0"}, body=body
        )
        assert resp.status == 207
        statuses, _ = _extract_props_and_statuses(resp.body)
        assert statuses.get("{DAV:}owner") == 200


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize(
    "prop_xml",
    [
        b"<D:owner><D:href>/principals/other/</D:href></D:owner>",
        b"<D:group><D:href>/principals/grp/</D:href></D:group>",
        b"<D:supported-privilege-set/>",
        b"<D:current-user-privilege-set/>",
        b"<D:acl/>",
        b"<D:acl-restrictions/>",
        b"<D:inherited-acl-set/>",
        b"<D:principal-collection-set/>",
    ],
)
async def test_control_proppatch_all_acl_props_protected(
    backend: StoreBackend, prop_xml: bytes
) -> None:
    """Passing control: PROPPATCH on every Section 5 ACL property returns 403."""
    patch = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:">'
        b"<D:set><D:prop>" + prop_xml + b"</D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request(
            "PROPPATCH", "/cal/", headers=XML_HEADERS, body=patch
        )
        assert resp.status == 207
        statuses, _ = _extract_props_and_statuses(resp.body)
        assert list(statuses.values()) == [403]


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("target", ["/", "/principals/user/", "/cal/ev.ics"])
async def test_i_acl_002_explicit_acl_props_on_non_calendar_targets(
    backend: StoreBackend, target: str
) -> None:
    """I-ACL-002: Root, principal, and calendar object resources also expose all Section 5 ACL props."""
    ics = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
        b"BEGIN:VEVENT\r\nUID:acl-res-1\r\nDTSTAMP:20260101T000000Z\r\n"
        b"DTSTART:20260104T150000Z\r\nDTEND:20260104T160000Z\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    async with CalDavWireBridge(backend=backend) as bridge:
        if target == "/cal/ev.ics":
            assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
            assert (await bridge.request("PUT", "/cal/ev.ics", body=ics)).status == 201
        resp = await bridge.request(
            "PROPFIND",
            target,
            headers={**XML_HEADERS, "Depth": "0"},
            body=_EXPLICIT_ACL_PROPFIND,
        )
        statuses, xml_by_tag = _extract_props_and_statuses(resp.body)
        violations = evaluate_raw(
            "acl_live_properties_and_discovery",
            policy=ICALDAV_SERVER_POLICY,
            operation={"kind": "explicit_props"},
            response={
                "status": resp.status,
                "prop_statuses": statuses,
                "prop_xml": xml_by_tag,
            },
        )
        assert violations == []


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_001_supported_privilege_set_tree(backend: StoreBackend) -> None:
    """I-ACL-001: DAV:supported-privilege-set obeys §3.12 aggregation and includes CALDAV:read-free-busy."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request(
            "PROPFIND",
            "/cal/",
            headers={**XML_HEADERS, "Depth": "0"},
            body=_EXPLICIT_ACL_PROPFIND,
        )
        assert resp.status == 207
        _, xml_by_tag = _extract_props_and_statuses(resp.body)
        violations = evaluate_raw(
            "acl_privilege_tree_and_current_user_set",
            policy=ICALDAV_SERVER_POLICY,
            operation={"kind": "privilege_tree"},
            response={
                "supported_privilege_set_xml": xml_by_tag.get(
                    "{DAV:}supported-privilege-set"
                )
            },
        )
        assert violations == []


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_001_current_user_privilege_set_format(
    backend: StoreBackend,
) -> None:
    """I-ACL-001: DAV:current-user-privilege-set lists each privilege in its own <DAV:privilege>."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request(
            "PROPFIND",
            "/cal/",
            headers={**XML_HEADERS, "Depth": "0"},
            body=_EXPLICIT_ACL_PROPFIND,
        )
        assert resp.status == 207
        _, xml_by_tag = _extract_props_and_statuses(resp.body)
        violations = evaluate_raw(
            "acl_privilege_tree_and_current_user_set",
            policy=ICALDAV_SERVER_POLICY,
            operation={"kind": "current_user_privileges"},
            response={
                "supported_privilege_set_xml": xml_by_tag.get(
                    "{DAV:}supported-privilege-set"
                ),
                "current_user_privilege_set_xml": xml_by_tag.get(
                    "{DAV:}current-user-privilege-set"
                ),
            },
        )
        assert violations == []


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_002_explicit_acl_live_properties(backend: StoreBackend) -> None:
    """I-ACL-002: Explicit PROPFIND returns 200 OK with valid XML for Section 5 ACL properties."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request(
            "PROPFIND",
            "/cal/",
            headers={**XML_HEADERS, "Depth": "0"},
            body=_EXPLICIT_ACL_PROPFIND,
        )
        statuses, xml_by_tag = _extract_props_and_statuses(resp.body)
        violations = evaluate_raw(
            "acl_live_properties_and_discovery",
            policy=ICALDAV_SERVER_POLICY,
            operation={"kind": "explicit_props"},
            response={
                "status": resp.status,
                "prop_statuses": statuses,
                "prop_xml": xml_by_tag,
            },
        )
        assert violations == []


@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_002_allprop_excludes_acl_properties(backend: StoreBackend) -> None:
    """I-ACL-002: PROPFIND DAV:allprop excludes Section 5 ACL properties under AclAllpropMode.EXCLUDE."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request(
            "PROPFIND",
            "/cal/",
            headers={**XML_HEADERS, "Depth": "0"},
            body=_ALLPROP_PROPFIND,
        )
        statuses, _ = _extract_props_and_statuses(resp.body)
        returned_props = list(statuses.keys())
        violations = evaluate_raw(
            "acl_live_properties_and_discovery",
            policy=ICALDAV_SERVER_POLICY,
            operation={"kind": "allprop"},
            response={"status": resp.status, "returned_props": returned_props},
        )
        assert violations == []


@pytest.mark.xfail(
    strict=True,
    reason="RFC 3744 §7.2: OPTIONS DAV header does not yet advertise 'access-control'",
)
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_acl_002_options_advertises_access_control(
    backend: StoreBackend,
) -> None:
    """I-ACL-002: OPTIONS DAV response header includes 'access-control' token."""
    async with CalDavWireBridge(backend=backend) as bridge:
        assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
        resp = await bridge.request("OPTIONS", "/cal/")
        dav_tokens = [
            tok.strip()
            for hdr in resp.headers_all("DAV")
            for tok in hdr.split(",")
            if tok.strip()
        ]
        violations = evaluate_raw(
            "acl_live_properties_and_discovery",
            policy=ICALDAV_SERVER_POLICY,
            operation={"kind": "options"},
            response={"status": resp.status, "dav_tokens": dav_tokens},
        )
        assert violations == []
