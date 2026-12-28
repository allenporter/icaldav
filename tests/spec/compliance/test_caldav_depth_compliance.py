"""Live cross-method Depth compliance matrix (`I-PROPFIND-004`, `I-DEPTH-001`..`I-DEPTH-004`).

Covers:
- `I-PROPFIND-004` (RFC 4918 §9.1, §9.1.1): PROPFIND `Depth: infinity`, omitted `Depth`,
  and ACL precedence on collections and unmapped collection URLs.
- `I-DEPTH-001` (RFC 4918 §10.2): leaf-resource `Depth` ignore across `PROPFIND`,
  `DELETE`, `COPY`, `MOVE`, `calendar-query`, `calendar-multiget`, `free-busy-query`,
  and `expand-property`.
- `I-DEPTH-002` (RFC 4918 §9.6.1, §9.8.3, §9.9.2, §9.10.2, §9.10.3): WebDAV collection
  `DELETE`/`COPY`/`MOVE` and `LOCK` create/refresh `Depth` rules.
- `I-DEPTH-003` (RFC 4791 §7.8–§7.10): CalDAV `calendar-query`, `calendar-multiget`,
  and `free-busy-query` `Depth` rules.
- `I-DEPTH-004` (RFC 3744 §9.2–§9.5, RFC 6578 §3.2): `Depth: 0`-only REPORTs.

Notes:
- Principals carry `<DAV:collection/>` in `DAV:resourcetype` and are not RFC 4918 §10.2 leaves.
- `DAV:expand-property` currently clamps `Depth: infinity` to `1` (deferred until
  RFC 3253 is mirrored under `docs/rfcs/`).
- `LOCK /principals/` with `Depth: 0` returns `404` because `LockHandler._target_exists`
  only checks `get_principal_by_path` (pinned by `tests/server/handlers/test_lock.py:175`).
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator
from typing import Any

import pytest
import pytest_asyncio

from ..caldav_bridge import CalDavWireBridge, WireResponse, parse_multistatus_verbatim
from ..conftest import bridge_params, open_wire_bridge
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import ICS_HEADERS, XML_HEADERS, user_headers

_DAV_NS = "DAV:"
_SAMPLE_ICS = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:depth-1@example.com\r\nDTSTAMP:20260715T000000Z\r\n"
    b"DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\nSUMMARY:Depth\r\n"
    b"END:VEVENT\r\nEND:VCALENDAR\r\n"
)
_PROPFIND_RT = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/></D:prop></D:propfind>'
)
_EXCLUSIVE_LOCK = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope>'
    b"<D:locktype><D:write/></D:locktype></D:lockinfo>"
)
_CALENDAR_QUERY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b'<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
    b"</C:calendar-query>"
)
_MULTIGET_LEAF_OR_COLL = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b"<D:prop><D:getetag/></D:prop><D:href>/cal/ev.ics</D:href>"
    b"</C:calendar-multiget>"
)
_FREE_BUSY_QUERY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
    b'<C:time-range start="20260715T000000Z" end="20260716T000000Z"/>'
    b"</C:free-busy-query>"
)
_SYNC_COLLECTION = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:sync-collection xmlns:D="DAV:">'
    b"<D:sync-token/><D:sync-level>1</D:sync-level>"
    b"<D:prop><D:getetag/></D:prop></D:sync-collection>"
)
_EXPAND_PROPERTY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:expand-property xmlns:D="DAV:"><D:property name="displayname"/></D:expand-property>'
)
_ACL_PRINCIPAL_PROP_SET = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:acl-principal-prop-set xmlns:D="DAV:">'
    b"<D:prop><D:displayname/></D:prop></D:acl-principal-prop-set>"
)
_PRINCIPAL_MATCH = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:principal-match xmlns:D="DAV:"><D:self/>'
    b"<D:prop><D:displayname/></D:prop></D:principal-match>"
)
_PRINCIPAL_PROPERTY_SEARCH = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:principal-property-search xmlns:D="DAV:">'
    b"<D:property-search><D:prop><D:displayname/></D:prop><D:match>User</D:match></D:property-search>"
    b"<D:prop><D:displayname/></D:prop></D:principal-property-search>"
)
_PRINCIPAL_SEARCH_PROP_SET = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:principal-search-property-set xmlns:D="DAV:"/>'
)
_DEPTH_HEADER_SETS: dict[str, tuple[tuple[str, str], ...]] = {
    "omitted": (),
    "0": (("Depth", "0"),),
    "1": (("Depth", "1"),),
    "infinity": (("Depth", "infinity"),),
    "INFINITY": (("Depth", "INFINITY"),),
    "2": (("Depth", "2"),),
    "bogus": (("Depth", "bogus"),),
    "duplicate": (("Depth", "0"), ("Depth", "1")),
}
_TARGET_PATHS: dict[str, str] = {
    "root": "/",
    "principals": "/principals/",
    "principal": "/principals/user/",
    "ordinary": "/ord/",
    "calendar": "/cal/",
    "leaf": "/cal/ev.ics",
}
# Flat ordinary collection avoids CalDavPolicy's child-collection COPY/MOVE restriction.
_METHOD_TARGET_OVERRIDES: dict[tuple[str, str], str] = {
    ("COPY", "ordinary"): "/flat/",
    ("MOVE", "ordinary"): "/flat/",
}
_ALL_HREFS: dict[str, list[str]] = {
    "/": [
        "/",
        "/cal/",
        "/cal/ev.ics",
        "/cal2/",
        "/flat/",
        "/ord/",
        "/ord/sub/",
        "/ord/sub/ev.ics",
        "/principals/",
        "/principals/user/",
    ],
    "/principals/": ["/principals/", "/principals/user/"],
    "/principals/user/": ["/principals/user/"],
    "/ord/": ["/ord/", "/ord/sub/", "/ord/sub/ev.ics"],
    "/cal/": ["/cal/", "/cal/ev.ics"],
    "/missing/": ["/missing/"],
}
_REPORT_BODIES: dict[str, bytes] = {
    "calendar-query": _CALENDAR_QUERY,
    "calendar-multiget": _MULTIGET_LEAF_OR_COLL,
    "free-busy-query": _FREE_BUSY_QUERY,
    "sync-collection": _SYNC_COLLECTION,
    "expand-property": _EXPAND_PROPERTY,
    "acl-principal-prop-set": _ACL_PRINCIPAL_PROP_SET,
    "principal-match": _PRINCIPAL_MATCH,
    "principal-property-search": _PRINCIPAL_PROPERTY_SEARCH,
    "principal-search-property-set": _PRINCIPAL_SEARCH_PROP_SET,
}
_EXTRA_COLLECTION_HEADERS: dict[str, tuple[tuple[str, str], ...]] = {
    "COPY": (("Destination", "/dest/"),),
    "MOVE": (("Destination", "/dest/"),),
    "LOCK": tuple(XML_HEADERS.items()),
}
_EXTRA_LEAF_HEADERS: dict[str, tuple[tuple[str, str], ...]] = {
    "COPY": (("Destination", "/cal2/dst.ics"),),
    "MOVE": (("Destination", "/cal2/dst.ics"),),
}
_EXTRA_COLLECTION_BODIES: dict[str, bytes] = {"LOCK": _EXCLUSIVE_LOCK}


def _xml_headers(depth_key: str) -> list[tuple[str, str]]:
    return [*XML_HEADERS.items(), *_DEPTH_HEADER_SETS[depth_key]]


def _hrefs_of(body: bytes) -> list[str]:
    ms = parse_multistatus_verbatim(body)
    return [href for entry in ms.entries for href in entry.hrefs]


def _propfind_depth_response(resp: WireResponse) -> dict[str, Any]:
    if resp.status == 207:
        return {"status": resp.status, "hrefs": _hrefs_of(resp.body)}
    return {"status": resp.status, "body": resp.body.decode("utf-8")}


def _report_obs(
    resp: WireResponse,
    *,
    error_tag: str | None,
    expected_hrefs: list[str] | None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {"status": resp.status}
    if error_tag is not None:
        payload["body"] = resp.body.decode("utf-8")
    if expected_hrefs is not None:
        payload["hrefs"] = _hrefs_of(resp.body)
    return payload


async def _seed_hierarchy(bridge: CalDavWireBridge) -> None:
    assert (await bridge.request("MKCOL", "/ord/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/ord/sub/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/ord/sub/ev.ics", headers=ICS_HEADERS, body=_SAMPLE_ICS
        )
    ).status == 201
    assert (await bridge.request("MKCOL", "/flat/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/cal2/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/cal/ev.ics", headers=ICS_HEADERS, body=_SAMPLE_ICS
        )
    ).status == 201


@pytest_asyncio.fixture(scope="module", loop_scope="module", params=bridge_params())
async def seeded_bridge(
    request: pytest.FixtureRequest,
) -> AsyncGenerator[CalDavWireBridge]:
    """Module-scoped pre-seeded bridge shared by read-only Depth compliance tests."""
    async with open_wire_bridge(request.param) as wire_bridge:
        await _seed_hierarchy(wire_bridge)
        yield wire_bridge


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.spec_invariant("I-PROPFIND-004")
@pytest.mark.parametrize(
    "target_path",
    ["/", "/principals/", "/principals/user/", "/ord/", "/cal/", "/missing/"],
)
@pytest.mark.parametrize("depth_key", ["infinity", "INFINITY"])
async def test_i_propfind_004_collection_infinity_rejected(
    seeded_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
    target_path: str,
    depth_key: str,
) -> None:
    """I-PROPFIND-004: PROPFIND Depth: infinity on collections/unmapped returns 403 propfind-finite-depth."""
    resp = await seeded_bridge.request(
        "PROPFIND", target_path, headers=_xml_headers(depth_key), body=_PROPFIND_RT
    )
    assert (
        evaluate_raw(
            "propfind_depth_infinity_and_omitted",
            policy=spec_policy,
            operation={
                "kind": "collection_infinity",
                "expected_all_hrefs": _ALL_HREFS[target_path],
            },
            response=_propfind_depth_response(resp),
        )
        == []
    )


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.spec_invariant("I-PROPFIND-004")
@pytest.mark.parametrize(
    ("target_path", "depth0", "depth1"),
    [
        ("/", ["/"], ["/", "/cal/", "/cal2/", "/flat/", "/ord/", "/principals/"]),
        ("/principals/", ["/principals/"], ["/principals/", "/principals/user/"]),
        ("/principals/user/", ["/principals/user/"], ["/principals/user/"]),
        ("/ord/", ["/ord/"], ["/ord/", "/ord/sub/"]),
        ("/cal/", ["/cal/"], ["/cal/", "/cal/ev.ics"]),
    ],
)
async def test_i_propfind_004_collection_omitted_depth(
    seeded_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
    target_path: str,
    depth0: list[str],
    depth1: list[str],
) -> None:
    """I-PROPFIND-004: omitted Depth on PROPFIND complies with PropfindOmittedDepthMode."""
    resp = await seeded_bridge.request(
        "PROPFIND", target_path, headers=_xml_headers("omitted"), body=_PROPFIND_RT
    )
    assert (
        evaluate_raw(
            "propfind_depth_infinity_and_omitted",
            policy=spec_policy,
            operation={
                "kind": "collection_omitted",
                "depth0_hrefs": depth0,
                "depth1_hrefs": depth1,
                "expected_all_hrefs": _ALL_HREFS[target_path],
            },
            response=_propfind_depth_response(resp),
        )
        == []
    )


@pytest.mark.spec_invariant("I-PROPFIND-004")
async def test_i_propfind_004_infinity_checks_acl_before_finite_depth(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """Unauthorized callers get 403 <DAV:error><DAV:need-privileges/></DAV:error> first."""
    alice = user_headers("alice")
    bob = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/cal/", headers=alice)
    ).status == 201

    headers = _xml_headers("infinity")
    for caller in ({}, bob):
        denied = await multi_user_bridge.request(
            "PROPFIND", "/cal/", headers=[*headers, *caller.items()], body=_PROPFIND_RT
        )
        assert denied.status == 403
        root = ET.fromstring(denied.body)
        assert root.tag == f"{{{_DAV_NS}}}error"
        assert root.find(f"{{{_DAV_NS}}}need-privileges") is not None
        assert root.find(f"{{{_DAV_NS}}}propfind-finite-depth") is None

    alice_resp = await multi_user_bridge.request(
        "PROPFIND", "/cal/", headers=[*headers, *alice.items()], body=_PROPFIND_RT
    )
    assert (
        evaluate_raw(
            "propfind_depth_infinity_and_omitted",
            policy=spec_policy,
            operation={
                "kind": "collection_infinity",
                "expected_all_hrefs": ["/cal/"],
            },
            response=_propfind_depth_response(alice_resp),
        )
        == []
    )


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.spec_invariant("I-DEPTH-001")
@pytest.mark.parametrize(
    "depth_key",
    ["omitted", "0", "1", "infinity", "INFINITY", "2", "bogus", "duplicate"],
)
async def test_i_depth_001_leaf_propfind_ignores_depth(
    seeded_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
    depth_key: str,
) -> None:
    """I-DEPTH-001 / RFC 4918 §10.2: leaf PROPFIND ignores all Depth values."""
    resp = await seeded_bridge.request(
        "PROPFIND", "/cal/ev.ics", headers=_xml_headers(depth_key), body=_PROPFIND_RT
    )
    assert (
        evaluate_raw(
            "leaf_depth_ignore",
            policy=spec_policy,
            operation={
                "kind": "leaf_ignore",
                "method": "PROPFIND",
                "depth": depth_key,
                "baseline_status": 207,
                "baseline_hrefs": ["/cal/ev.ics"],
            },
            response={"status": resp.status, "hrefs": _hrefs_of(resp.body)},
        )
        == []
    )


@pytest.mark.spec_invariant("I-DEPTH-001")
@pytest.mark.parametrize(
    ("method", "baseline_status"),
    [("DELETE", 204), ("COPY", 201), ("MOVE", 201)],
)
@pytest.mark.parametrize(
    "depth_key", ["omitted", "0", "1", "infinity", "2", "bogus", "duplicate"]
)
async def test_i_depth_001_leaf_delete_copy_move_ignore_depth(
    bridge: CalDavWireBridge,
    method: str,
    baseline_status: int,
    depth_key: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-DEPTH-001 / RFC 4918 §10.2: leaf DELETE, COPY, and MOVE match omitted-Depth baseline."""
    await _seed_hierarchy(bridge)
    headers = [
        *_DEPTH_HEADER_SETS[depth_key],
        *_EXTRA_LEAF_HEADERS.get(method, ()),
    ]
    resp = await bridge.request(method, "/cal/ev.ics", headers=headers)
    assert (
        evaluate_raw(
            "leaf_depth_ignore",
            policy=spec_policy,
            operation={
                "kind": "leaf_ignore",
                "method": method,
                "depth": depth_key,
                "baseline_status": baseline_status,
            },
            response={"status": resp.status},
        )
        == []
    )


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.spec_invariant("I-DEPTH-001")
@pytest.mark.parametrize(
    ("report_name", "baseline_status", "baseline_hrefs"),
    [
        ("calendar-query", 207, ["/cal/ev.ics"]),
        ("calendar-multiget", 207, ["/cal/ev.ics"]),
        ("free-busy-query", 403, None),
        ("expand-property", 207, None),
    ],
)
@pytest.mark.parametrize("depth_key", ["omitted", "0", "1", "infinity", "bogus"])
async def test_i_depth_001_leaf_reports_ignore_depth(
    seeded_bridge: CalDavWireBridge,
    report_name: str,
    baseline_status: int,
    baseline_hrefs: list[str] | None,
    depth_key: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-DEPTH-001 / RFC 4918 §10.2: leaf calendar-query, multiget, free-busy, and expand-property ignore Depth."""
    resp = await seeded_bridge.request(
        "REPORT",
        "/cal/ev.ics",
        headers=_xml_headers(depth_key),
        body=_REPORT_BODIES[report_name],
    )
    op: dict[str, Any] = {
        "kind": "leaf_ignore",
        "method": f"REPORT:{report_name}",
        "depth": depth_key,
        "baseline_status": baseline_status,
    }
    if baseline_hrefs is not None:
        op["baseline_hrefs"] = baseline_hrefs
    assert (
        evaluate_raw(
            "leaf_depth_ignore",
            policy=spec_policy,
            operation=op,
            response=_report_obs(resp, error_tag=None, expected_hrefs=baseline_hrefs),
        )
        == []
    )


@pytest.mark.spec_invariant("I-DEPTH-002")
@pytest.mark.parametrize(
    ("method", "target_kind", "depth_key", "expected_status", "op_kind"),
    [
        # DELETE on collections (§9.6.1) and non-deletable system targets.
        ("DELETE", "root", "omitted", 405, "collection_method_depth"),
        ("DELETE", "root", "infinity", 405, "collection_method_depth"),
        ("DELETE", "principals", "omitted", 405, "collection_method_depth"),
        ("DELETE", "principal", "omitted", 405, "collection_method_depth"),
        ("DELETE", "ordinary", "omitted", 204, "collection_method_depth"),
        ("DELETE", "ordinary", "infinity", 204, "collection_method_depth"),
        ("DELETE", "ordinary", "0", 400, "collection_method_depth"),
        ("DELETE", "ordinary", "1", 400, "collection_method_depth"),
        ("DELETE", "ordinary", "bogus", 400, "collection_method_depth"),
        ("DELETE", "ordinary", "duplicate", 400, "collection_method_depth"),
        ("DELETE", "calendar", "omitted", 204, "collection_method_depth"),
        ("DELETE", "calendar", "infinity", 204, "collection_method_depth"),
        ("DELETE", "calendar", "0", 400, "collection_method_depth"),
        ("DELETE", "calendar", "1", 400, "collection_method_depth"),
        ("DELETE", "calendar", "2", 400, "collection_method_depth"),
        # COPY on collections (§9.8.3) and reserved targets (§9.8/§9.8.5 403 Forbidden).
        ("COPY", "root", "omitted", 403, "collection_method_depth"),
        ("COPY", "principals", "omitted", 403, "collection_method_depth"),
        ("COPY", "principal", "omitted", 403, "collection_method_depth"),
        ("COPY", "ordinary", "omitted", 201, "collection_method_depth"),
        ("COPY", "ordinary", "0", 201, "collection_method_depth"),
        ("COPY", "ordinary", "infinity", 201, "collection_method_depth"),
        ("COPY", "ordinary", "1", 400, "collection_method_depth"),
        ("COPY", "ordinary", "bogus", 400, "collection_method_depth"),
        ("COPY", "calendar", "omitted", 201, "collection_method_depth"),
        ("COPY", "calendar", "0", 201, "collection_method_depth"),
        ("COPY", "calendar", "infinity", 201, "collection_method_depth"),
        ("COPY", "calendar", "1", 400, "collection_method_depth"),
        ("COPY", "calendar", "duplicate", 400, "collection_method_depth"),
        # MOVE on collections (§9.9.2) and reserved targets (§9.9/§9.9.4 403 Forbidden).
        ("MOVE", "root", "omitted", 403, "collection_method_depth"),
        ("MOVE", "principals", "omitted", 403, "collection_method_depth"),
        ("MOVE", "principal", "omitted", 403, "collection_method_depth"),
        ("MOVE", "ordinary", "omitted", 201, "collection_method_depth"),
        ("MOVE", "ordinary", "infinity", 201, "collection_method_depth"),
        ("MOVE", "ordinary", "0", 400, "collection_method_depth"),
        ("MOVE", "ordinary", "1", 400, "collection_method_depth"),
        ("MOVE", "ordinary", "bogus", 400, "collection_method_depth"),
        ("MOVE", "calendar", "omitted", 201, "collection_method_depth"),
        ("MOVE", "calendar", "infinity", 201, "collection_method_depth"),
        ("MOVE", "calendar", "0", 400, "collection_method_depth"),
        ("MOVE", "calendar", "1", 400, "collection_method_depth"),
        ("MOVE", "calendar", "duplicate", 400, "collection_method_depth"),
        # LOCK create on collections, principals, and leaf (§9.10.3 overrides §10.2).
        ("LOCK", "root", "omitted", 200, "lock_depth"),
        ("LOCK", "root", "0", 200, "lock_depth"),
        ("LOCK", "root", "infinity", 200, "lock_depth"),
        ("LOCK", "root", "1", 400, "lock_depth"),
        ("LOCK", "principals", "0", 404, "lock_depth"),
        ("LOCK", "principals", "1", 400, "lock_depth"),
        ("LOCK", "principal", "infinity", 200, "lock_depth"),
        ("LOCK", "principal", "1", 400, "lock_depth"),
        ("LOCK", "ordinary", "omitted", 200, "lock_depth"),
        ("LOCK", "ordinary", "0", 200, "lock_depth"),
        ("LOCK", "ordinary", "infinity", 200, "lock_depth"),
        ("LOCK", "ordinary", "1", 400, "lock_depth"),
        ("LOCK", "ordinary", "bogus", 400, "lock_depth"),
        ("LOCK", "calendar", "omitted", 200, "lock_depth"),
        ("LOCK", "calendar", "0", 200, "lock_depth"),
        ("LOCK", "calendar", "infinity", 200, "lock_depth"),
        ("LOCK", "calendar", "1", 400, "lock_depth"),
        ("LOCK", "calendar", "duplicate", 400, "lock_depth"),
        ("LOCK", "leaf", "omitted", 200, "lock_depth"),
        ("LOCK", "leaf", "0", 200, "lock_depth"),
        ("LOCK", "leaf", "infinity", 200, "lock_depth"),
        ("LOCK", "leaf", "1", 400, "lock_depth"),
        ("LOCK", "leaf", "2", 400, "lock_depth"),
        ("LOCK", "leaf", "bogus", 400, "lock_depth"),
        ("LOCK", "leaf", "duplicate", 400, "lock_depth"),
    ],
)
async def test_i_depth_002_webdav_collection_and_lock_depth_matrix(
    bridge: CalDavWireBridge,
    method: str,
    target_kind: str,
    depth_key: str,
    expected_status: int,
    op_kind: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-DEPTH-002: DELETE, COPY, MOVE, and LOCK create enforce RFC 4918 Depth rules."""
    await _seed_hierarchy(bridge)
    headers = [
        *_DEPTH_HEADER_SETS[depth_key],
        *_EXTRA_COLLECTION_HEADERS.get(method, ()),
    ]
    target_path = _METHOD_TARGET_OVERRIDES.get(
        (method, target_kind), _TARGET_PATHS[target_kind]
    )
    resp = await bridge.request(
        method,
        target_path,
        headers=headers,
        body=_EXTRA_COLLECTION_BODIES.get(method, b""),
    )
    assert (
        evaluate_raw(
            "webdav_method_depth",
            policy=spec_policy,
            operation={
                "kind": op_kind,
                "method": method,
                "target_kind": target_kind,
                "depth": depth_key,
                "expected_status": expected_status,
            },
            response={"status": resp.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-DEPTH-002")
@pytest.mark.parametrize("target_kind", ["ordinary", "calendar", "leaf"])
@pytest.mark.parametrize(
    "depth_key", ["omitted", "0", "1", "infinity", "2", "bogus", "duplicate"]
)
async def test_i_depth_002_lock_refresh_ignores_depth(
    bridge: CalDavWireBridge,
    target_kind: str,
    depth_key: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-DEPTH-002 / RFC 4918 §9.10.2: LOCK refresh ignores Depth on every target kind."""
    await _seed_hierarchy(bridge)
    target = _TARGET_PATHS[target_kind]
    created = await bridge.request(
        "LOCK", target, headers=_xml_headers("0"), body=_EXCLUSIVE_LOCK
    )
    assert created.status == 200
    token = created.header("Lock-Token")
    assert token is not None
    refreshed = await bridge.request(
        "LOCK",
        target,
        headers=[("If", f"({token})"), *_DEPTH_HEADER_SETS[depth_key]],
    )
    assert (
        evaluate_raw(
            "webdav_method_depth",
            policy=spec_policy,
            operation={
                "kind": "lock_depth",
                "method": "LOCK-refresh",
                "target_kind": target_kind,
                "depth": depth_key,
                "expected_status": 200,
            },
            response={"status": refreshed.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-DEPTH-002")
@pytest.mark.parametrize(
    ("depth_key", "expected_member_status"),
    [("0", 404), ("omitted", 200), ("infinity", 200)],
)
async def test_i_depth_002_collection_copy_depth_semantics(
    bridge: CalDavWireBridge,
    depth_key: str,
    expected_member_status: int,
) -> None:
    """COPY Depth: 0 omits internal members; omitted and infinity copy them."""
    await _seed_hierarchy(bridge)
    resp = await bridge.request(
        "COPY",
        "/cal/",
        headers=[("Destination", "/dest/"), *_DEPTH_HEADER_SETS[depth_key]],
    )
    assert resp.status == 201
    assert (
        await bridge.request("GET", "/dest/ev.ics")
    ).status == expected_member_status


type _CalDavCase = tuple[str, str, str, dict[str, Any], str | None, list[str] | None]


def _build_caldav_case(
    report_name: str,
    target: str,
    depth: str,
    kind: str,
    expected_status: int,
    error_tag: str | None,
    expected_hrefs: list[str] | None,
) -> _CalDavCase:
    op: dict[str, Any] = {
        "kind": kind,
        "method": f"REPORT:{report_name}",
        "target_kind": target,
        "depth": depth,
        "expected_status": expected_status,
    }
    if error_tag is not None:
        op["error_tag"] = error_tag
    if expected_hrefs is not None:
        op["expected_hrefs"] = expected_hrefs
    return (report_name, target, depth, op, error_tag, expected_hrefs)


def _caldav_report_cases() -> list[_CalDavCase]:
    cases: list[_CalDavCase] = []
    collection_targets = ("root", "principals", "principal", "ordinary", "calendar")
    for target in collection_targets:
        for depth in ("omitted", "0", "1", "infinity", "bogus"):
            if depth == "bogus":
                cases.append(
                    _build_caldav_case(
                        "calendar-query",
                        target,
                        depth,
                        "caldav_depth_default_zero",
                        400,
                        None,
                        None,
                    )
                )
            elif target == "calendar":
                hrefs = [] if depth in ("omitted", "0") else ["/cal/ev.ics"]
                cases.append(
                    _build_caldav_case(
                        "calendar-query",
                        target,
                        depth,
                        "caldav_depth_default_zero",
                        207,
                        None,
                        hrefs,
                    )
                )
            else:
                cases.append(
                    _build_caldav_case(
                        "calendar-query",
                        target,
                        depth,
                        "caldav_depth_default_zero",
                        403,
                        "{DAV:}supported-report",
                        None,
                    )
                )

            if target == "calendar":
                cases.append(
                    _build_caldav_case(
                        "calendar-multiget",
                        target,
                        depth,
                        "caldav_multiget_ignore_depth",
                        207,
                        None,
                        ["/cal/ev.ics"],
                    )
                )
            else:
                cases.append(
                    _build_caldav_case(
                        "calendar-multiget",
                        target,
                        depth,
                        "caldav_multiget_ignore_depth",
                        403,
                        "{DAV:}supported-report",
                        None,
                    )
                )

            if depth == "bogus":
                cases.append(
                    _build_caldav_case(
                        "free-busy-query",
                        target,
                        depth,
                        "caldav_depth_default_zero",
                        400,
                        None,
                        None,
                    )
                )
            elif target == "principal":
                cases.append(
                    _build_caldav_case(
                        "free-busy-query",
                        target,
                        depth,
                        "caldav_depth_default_zero",
                        403,
                        "{DAV:}supported-report",
                        None,
                    )
                )
            else:
                cases.append(
                    _build_caldav_case(
                        "free-busy-query",
                        target,
                        depth,
                        "caldav_depth_default_zero",
                        200,
                        None,
                        None,
                    )
                )
    return cases


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.spec_invariant("I-DEPTH-003")
@pytest.mark.parametrize(
    ("report_name", "target_kind", "depth_key", "op", "error_tag", "expected_hrefs"),
    _caldav_report_cases(),
)
async def test_i_depth_003_caldav_report_depth_matrix(
    seeded_bridge: CalDavWireBridge,
    report_name: str,
    target_kind: str,
    depth_key: str,
    op: dict[str, Any],
    error_tag: str | None,
    expected_hrefs: list[str] | None,
    spec_policy: PolicyConfig,
) -> None:
    """I-DEPTH-003: CalDAV calendar-query, calendar-multiget, and free-busy-query Depth matrix."""
    resp = await seeded_bridge.request(
        "REPORT",
        _TARGET_PATHS[target_kind],
        headers=_xml_headers(depth_key),
        body=_REPORT_BODIES[report_name],
    )
    assert (
        evaluate_raw(
            "caldav_report_depth",
            policy=spec_policy,
            operation=op,
            response=_report_obs(
                resp, error_tag=error_tag, expected_hrefs=expected_hrefs
            ),
        )
        == []
    )


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.spec_invariant("I-DEPTH-003")
@pytest.mark.parametrize("target_path", ["/", "/ord/"])
@pytest.mark.parametrize(
    ("depth_key", "expect_busy"),
    [("omitted", False), ("0", False), ("1", False), ("infinity", True)],
)
async def test_i_depth_003_free_busy_depth_semantics(
    seeded_bridge: CalDavWireBridge,
    target_path: str,
    depth_key: str,
    expect_busy: bool,
) -> None:
    """free-busy-query returns busy periods only when Depth reaches descendant calendars."""
    resp = await seeded_bridge.request(
        "REPORT", target_path, headers=_xml_headers(depth_key), body=_FREE_BUSY_QUERY
    )
    assert resp.status == 200
    assert (
        any(line.startswith(b"FREEBUSY") for line in resp.body.splitlines())
        is expect_busy
    )


type _DepthZeroCase = tuple[str, str, str, dict[str, Any], str | None]


def _build_depth_zero_case(
    report_name: str,
    target: str,
    depth: str,
    expected_status: int,
    error_tag: str | None,
) -> _DepthZeroCase:
    op: dict[str, Any] = {
        "kind": "depth_zero_only_report",
        "method": f"REPORT:{report_name}",
        "target_kind": target,
        "depth": depth,
        "expected_status": expected_status,
    }
    if error_tag is not None:
        op["error_tag"] = error_tag
    return (report_name, target, depth, op, error_tag)


def _sync_collection_case(target: str, depth: str) -> _DepthZeroCase:
    if target == "leaf":
        return _build_depth_zero_case("sync-collection", target, depth, 405, None)
    if depth not in ("omitted", "0"):
        return _build_depth_zero_case("sync-collection", target, depth, 400, None)
    if target == "calendar":
        return _build_depth_zero_case("sync-collection", target, depth, 207, None)
    return _build_depth_zero_case(
        "sync-collection", target, depth, 403, "{DAV:}supported-report"
    )


def _principal_report_cases(target: str, depth: str) -> list[_DepthZeroCase]:
    cases: list[_DepthZeroCase] = []
    for report_name, ok_status, unsupported in (
        ("acl-principal-prop-set", 207, ()),
        ("principal-match", 207, ("principal", "leaf")),
        ("principal-property-search", 207, ("leaf",)),
        ("principal-search-property-set", 200, ("principal", "leaf")),
    ):
        if depth not in ("omitted", "0"):
            cases.append(_build_depth_zero_case(report_name, target, depth, 400, None))
        elif target in unsupported:
            cases.append(
                _build_depth_zero_case(
                    report_name, target, depth, 403, "{DAV:}supported-report"
                )
            )
        else:
            cases.append(
                _build_depth_zero_case(report_name, target, depth, ok_status, None)
            )
    return cases


def _depth_zero_report_cases() -> list[_DepthZeroCase]:
    all_targets = ("root", "principals", "principal", "ordinary", "calendar", "leaf")
    return [
        case
        for target in all_targets
        for depth in ("omitted", "0", "1", "infinity", "bogus")
        for case in (
            _sync_collection_case(target, depth),
            *_principal_report_cases(target, depth),
        )
    ]


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.spec_invariant("I-DEPTH-004")
@pytest.mark.parametrize(
    ("report_name", "target_kind", "depth_key", "op", "error_tag"),
    _depth_zero_report_cases(),
)
async def test_i_depth_004_depth_zero_only_reports_matrix(
    seeded_bridge: CalDavWireBridge,
    report_name: str,
    target_kind: str,
    depth_key: str,
    op: dict[str, Any],
    error_tag: str | None,
    spec_policy: PolicyConfig,
) -> None:
    """I-DEPTH-004: sync-collection and RFC 3744 principal REPORTs enforce Depth: 0."""
    resp = await seeded_bridge.request(
        "REPORT",
        _TARGET_PATHS[target_kind],
        headers=_xml_headers(depth_key),
        body=_REPORT_BODIES[report_name],
    )
    assert (
        evaluate_raw(
            "depth_zero_only_report",
            policy=spec_policy,
            operation=op,
            response=_report_obs(resp, error_tag=error_tag, expected_hrefs=None),
        )
        == []
    )


@pytest.mark.asyncio(loop_scope="module")
@pytest.mark.parametrize(
    "target_kind", ["root", "principals", "principal", "ordinary", "calendar"]
)
@pytest.mark.parametrize(
    ("depth_key", "expected_status"),
    [("omitted", 207), ("0", 207), ("1", 207), ("infinity", 207), ("bogus", 400)],
)
@pytest.mark.spec_invariant("I-QUERY-005")
async def test_expand_property_collection_depth_matrix(
    seeded_bridge: CalDavWireBridge,
    target_kind: str,
    depth_key: str,
    expected_status: int,
) -> None:
    """RFC 3253 §3.8 expand-property accepts Depth 0/1/infinity and rejects invalid Depth on collections."""
    resp = await seeded_bridge.request(
        "REPORT",
        _TARGET_PATHS[target_kind],
        headers=_xml_headers(depth_key),
        body=_EXPAND_PROPERTY,
    )
    assert resp.status == expected_status
