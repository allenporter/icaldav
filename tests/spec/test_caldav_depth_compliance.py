"""Live cross-method Depth compliance matrix and PROPFIND infinity/Multi-Status specs.

Covers:
- `I-PROPFIND-004` (RFC 4918 §9.1, §9.1.1, §10.2): PROPFIND `Depth: infinity`
  (on collections and unmapped collection URLs), omitted `Depth`, ACL precedence,
  and leaf ignore.
- `I-DEPTH-001` (RFC 4918 §9.6.1, §9.8.3, §9.9.2, §9.10.2, §9.10.3, §10.2;
  RFC 4791 §7.8–§7.10; RFC 3744 §9.2–§9.5; RFC 6578 §3.2): declarative matrix
  across methods, reports, resource kinds, and `Depth` values.
- `I-MULTISTATUS-001` (RFC 4918 §13, §14.24): Multi-Status root/formats, grouped
  `<DAV:propstat>` status codes, and unique `<DAV:href>` enforcement.

Notes:
- Principals carry `<DAV:collection/>` in `DAV:resourcetype` and are not RFC 4918 §10.2 leaves.
- `DAV:expand-property` currently clamps `Depth: infinity` to `1` (deferred until
  RFC 3253 is mirrored under `docs/rfcs/`).
- `LOCK /principals/` with `Depth: 0` returns `404` because `LockHandler._target_exists`
  only checks `get_principal_by_path` (pinned by `tests/server/handlers/test_lock.py:175`).
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

import pytest

from .caldav_bridge import CalDavWireBridge, WireResponse, parse_multistatus_verbatim
from .invariant_registry import evaluate_raw
from .oracle_policy import PolicyConfig
from .wire_helpers import ICS_HEADERS, XML_HEADERS, user_headers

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
_PROPPATCH_CUSTOM = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example:depth">'
    b"<D:set><D:prop><X:note>ok</X:note><D:getetag>nope</D:getetag></D:prop></D:set>"
    b"</D:propertyupdate>"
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
    ],
    "/principals/": ["/principals/"],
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


def _extract_multistatus_shape(raw_xml: bytes) -> tuple[str, list[dict[str, Any]]]:
    root = ET.fromstring(raw_xml)
    entries: list[dict[str, Any]] = []
    for resp in root.findall(f"{{{_DAV_NS}}}response"):
        hrefs = [el.text or "" for el in resp.findall(f"{{{_DAV_NS}}}href")]
        statuses = [el.text or "" for el in resp.findall(f"{{{_DAV_NS}}}status")]
        propstats = [
            {
                "prop_count": len(ps.findall(f"{{{_DAV_NS}}}prop")),
                "statuses": [
                    el.text or "" for el in ps.findall(f"{{{_DAV_NS}}}status")
                ],
            }
            for ps in resp.findall(f"{{{_DAV_NS}}}propstat")
        ]
        entries.append({"hrefs": hrefs, "statuses": statuses, "propstats": propstats})
    return root.tag, entries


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


@pytest.mark.spec_invariant("I-PROPFIND-004")
@pytest.mark.parametrize(
    "target_path",
    ["/", "/principals/", "/principals/user/", "/ord/", "/cal/", "/missing/"],
)
@pytest.mark.parametrize("depth_key", ["infinity", "INFINITY"])
async def test_i_propfind_004_collection_infinity_rejected(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
    target_path: str,
    depth_key: str,
) -> None:
    """I-PROPFIND-004: PROPFIND Depth: infinity on collections/unmapped returns 403 propfind-finite-depth."""
    await _seed_hierarchy(bridge)
    resp = await bridge.request(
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


@pytest.mark.spec_invariant("I-PROPFIND-004")
@pytest.mark.parametrize(
    ("target_path", "depth0", "depth1"),
    [
        ("/", ["/"], ["/", "/cal/", "/cal2/", "/flat/", "/ord/", "/principals/"]),
        ("/principals/", ["/principals/"], ["/principals/"]),
        ("/principals/user/", ["/principals/user/"], ["/principals/user/"]),
        ("/ord/", ["/ord/"], ["/ord/", "/ord/sub/"]),
        ("/cal/", ["/cal/"], ["/cal/", "/cal/ev.ics"]),
    ],
)
async def test_i_propfind_004_collection_omitted_depth(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
    target_path: str,
    depth0: list[str],
    depth1: list[str],
) -> None:
    """I-PROPFIND-004: omitted Depth on PROPFIND complies with PropfindOmittedDepthMode."""
    await _seed_hierarchy(bridge)
    resp = await bridge.request(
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
@pytest.mark.parametrize(
    "depth_key",
    ["omitted", "0", "1", "infinity", "INFINITY", "2", "bogus", "duplicate"],
)
async def test_i_propfind_004_leaf_ignores_depth(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
    depth_key: str,
) -> None:
    """I-PROPFIND-004 / RFC 4918 §10.2: leaf PROPFIND ignores all Depth values."""
    await _seed_hierarchy(bridge)
    resp = await bridge.request(
        "PROPFIND", "/cal/ev.ics", headers=_xml_headers(depth_key), body=_PROPFIND_RT
    )
    assert (
        evaluate_raw(
            "propfind_depth_infinity_and_omitted",
            policy=spec_policy,
            operation={"kind": "leaf_ignores_depth", "expected_href": "/cal/ev.ics"},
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


@pytest.mark.spec_invariant("I-DEPTH-001")
@pytest.mark.parametrize(
    ("method", "target_kind", "depth_key", "expected_status"),
    [
        # DELETE on collections (§9.6.1) and non-deletable system targets.
        ("DELETE", "root", "omitted", 405),
        ("DELETE", "root", "infinity", 405),
        ("DELETE", "principals", "omitted", 405),
        ("DELETE", "principal", "omitted", 405),
        ("DELETE", "ordinary", "omitted", 204),
        ("DELETE", "ordinary", "infinity", 204),
        ("DELETE", "ordinary", "0", 400),
        ("DELETE", "ordinary", "1", 400),
        ("DELETE", "ordinary", "bogus", 400),
        ("DELETE", "ordinary", "duplicate", 400),
        ("DELETE", "calendar", "omitted", 204),
        ("DELETE", "calendar", "infinity", 204),
        ("DELETE", "calendar", "0", 400),
        ("DELETE", "calendar", "1", 400),
        ("DELETE", "calendar", "2", 400),
        # COPY on collections (§9.8.3) and reserved targets.
        ("COPY", "root", "omitted", 405),
        ("COPY", "principals", "omitted", 405),
        ("COPY", "principal", "omitted", 405),
        ("COPY", "ordinary", "omitted", 201),
        ("COPY", "ordinary", "0", 201),
        ("COPY", "ordinary", "infinity", 201),
        ("COPY", "ordinary", "1", 400),
        ("COPY", "ordinary", "bogus", 400),
        ("COPY", "calendar", "omitted", 201),
        ("COPY", "calendar", "0", 201),
        ("COPY", "calendar", "infinity", 201),
        ("COPY", "calendar", "1", 400),
        ("COPY", "calendar", "duplicate", 400),
        # MOVE on collections (§9.9.2) and reserved targets.
        ("MOVE", "root", "omitted", 405),
        ("MOVE", "principals", "omitted", 405),
        ("MOVE", "principal", "omitted", 405),
        ("MOVE", "ordinary", "omitted", 201),
        ("MOVE", "ordinary", "infinity", 201),
        ("MOVE", "ordinary", "0", 400),
        ("MOVE", "ordinary", "1", 400),
        ("MOVE", "ordinary", "bogus", 400),
        ("MOVE", "calendar", "omitted", 201),
        ("MOVE", "calendar", "infinity", 201),
        ("MOVE", "calendar", "0", 400),
        ("MOVE", "calendar", "1", 400),
        ("MOVE", "calendar", "duplicate", 400),
        # LOCK create on collections and principals (§9.10.3).
        ("LOCK", "root", "omitted", 200),
        ("LOCK", "root", "0", 200),
        ("LOCK", "root", "infinity", 200),
        ("LOCK", "root", "1", 400),
        ("LOCK", "principals", "0", 404),
        ("LOCK", "principals", "1", 400),
        ("LOCK", "principal", "infinity", 200),
        ("LOCK", "principal", "1", 400),
        ("LOCK", "ordinary", "omitted", 200),
        ("LOCK", "ordinary", "0", 200),
        ("LOCK", "ordinary", "infinity", 200),
        ("LOCK", "ordinary", "1", 400),
        ("LOCK", "ordinary", "bogus", 400),
        ("LOCK", "calendar", "omitted", 200),
        ("LOCK", "calendar", "0", 200),
        ("LOCK", "calendar", "infinity", 200),
        ("LOCK", "calendar", "1", 400),
        ("LOCK", "calendar", "duplicate", 400),
    ],
)
async def test_i_depth_001_collection_methods_depth_matrix(
    bridge: CalDavWireBridge,
    method: str,
    target_kind: str,
    depth_key: str,
    expected_status: int,
    spec_policy: PolicyConfig,
) -> None:
    """I-DEPTH-001: DELETE, COPY, MOVE, and LOCK create enforce RFC 4918 Depth rules."""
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
            "cross_method_depth",
            policy=spec_policy,
            operation={
                "kind": "method_depth",
                "method": method,
                "target_kind": target_kind,
                "depth": depth_key,
                "expected_status": expected_status,
            },
            response={"status": resp.status},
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
async def test_i_depth_001_leaf_ignores_depth_on_delete_copy_move(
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
            "cross_method_depth",
            policy=spec_policy,
            operation={
                "kind": "leaf_ignore",
                "method": method,
                "target_kind": "leaf",
                "depth": depth_key,
                "baseline_status": baseline_status,
            },
            response={"status": resp.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-DEPTH-001")
@pytest.mark.parametrize("target_kind", ["ordinary", "calendar", "leaf"])
@pytest.mark.parametrize(
    "depth_key", ["omitted", "0", "1", "infinity", "2", "bogus", "duplicate"]
)
async def test_i_depth_001_lock_refresh_ignores_depth(
    bridge: CalDavWireBridge,
    target_kind: str,
    depth_key: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-DEPTH-001 / RFC 4918 §9.10.2: LOCK refresh ignores Depth on every target kind."""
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
            "cross_method_depth",
            policy=spec_policy,
            operation={
                "kind": "method_depth",
                "method": "LOCK-refresh",
                "target_kind": target_kind,
                "depth": depth_key,
                "expected_status": 200,
            },
            response={"status": refreshed.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-DEPTH-001")
@pytest.mark.parametrize(
    ("depth_key", "expected_status"),
    [
        ("omitted", 200),
        ("0", 200),
        ("infinity", 200),
        ("1", 400),
        ("2", 400),
        ("bogus", 400),
        ("duplicate", 400),
    ],
)
async def test_i_depth_001_lock_create_on_leaf_enforces_9_10_3(
    bridge: CalDavWireBridge,
    depth_key: str,
    expected_status: int,
    spec_policy: PolicyConfig,
) -> None:
    """I-DEPTH-001 / RFC 4918 §9.10.3: LOCK creation overrides §10.2 and rejects Depth != 0/infinity."""
    await _seed_hierarchy(bridge)
    resp = await bridge.request(
        "LOCK", "/cal/ev.ics", headers=_xml_headers(depth_key), body=_EXCLUSIVE_LOCK
    )
    assert (
        evaluate_raw(
            "cross_method_depth",
            policy=spec_policy,
            operation={
                "kind": "method_depth",
                "method": "LOCK",
                "target_kind": "leaf",
                "depth": depth_key,
                "expected_status": expected_status,
            },
            response={"status": resp.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-DEPTH-001")
@pytest.mark.parametrize("target_path", ["/", "/ord/"])
@pytest.mark.parametrize(
    ("depth_key", "expect_busy"),
    [("omitted", False), ("0", False), ("1", False), ("infinity", True)],
)
async def test_i_depth_001_free_busy_depth_semantics(
    bridge: CalDavWireBridge,
    target_path: str,
    depth_key: str,
    expect_busy: bool,
) -> None:
    """free-busy-query returns busy periods only when Depth reaches descendant calendars."""
    await _seed_hierarchy(bridge)
    resp = await bridge.request(
        "REPORT", target_path, headers=_xml_headers(depth_key), body=_FREE_BUSY_QUERY
    )
    assert resp.status == 200
    assert (
        any(line.startswith(b"FREEBUSY") for line in resp.body.splitlines())
        is expect_busy
    )


@pytest.mark.spec_invariant("I-DEPTH-001")
@pytest.mark.parametrize(
    ("depth_key", "expected_member_status"),
    [("0", 404), ("omitted", 200), ("infinity", 200)],
)
async def test_i_depth_001_collection_copy_depth_semantics(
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


type _ReportCase = tuple[str, str, str, dict[str, Any], str | None, list[str] | None]


def _make_report_op(
    report_name: str,
    target: str,
    depth: str,
    op_kind: str,
    expected_status: int,
    error_tag: str | None,
    expected_hrefs: list[str] | None,
) -> dict[str, Any]:
    op: dict[str, Any] = {
        "kind": op_kind,
        "method": f"REPORT:{report_name}",
        "target_kind": target,
        "depth": depth,
    }
    if op_kind == "leaf_ignore":
        op["baseline_status"] = expected_status
        if expected_hrefs is not None:
            op["baseline_hrefs"] = expected_hrefs
    else:
        op["expected_status"] = expected_status
        if error_tag is not None:
            op["error_tag"] = error_tag
        if expected_hrefs is not None:
            op["expected_hrefs"] = expected_hrefs
    return op


def _report_case(
    report_name: str,
    target: str,
    depth: str,
    expected_status: int,
    error_tag: str | None,
    expected_hrefs: list[str] | None,
    op_kind: str,
) -> _ReportCase:
    op = _make_report_op(
        report_name, target, depth, op_kind, expected_status, error_tag, expected_hrefs
    )
    return (report_name, target, depth, op, error_tag, expected_hrefs)


def _calendar_report_cases(target: str, depth: str) -> list[_ReportCase]:
    if target == "leaf":
        cq = _report_case(
            "calendar-query", target, depth, 207, None, ["/cal/ev.ics"], "leaf_ignore"
        )
    elif depth == "bogus":
        cq = _report_case(
            "calendar-query", target, depth, 400, None, None, "method_depth"
        )
    elif target == "calendar":
        hrefs = [] if depth in ("omitted", "0") else ["/cal/ev.ics"]
        cq = _report_case(
            "calendar-query", target, depth, 207, None, hrefs, "method_depth"
        )
    else:
        cq = _report_case(
            "calendar-query",
            target,
            depth,
            403,
            "{DAV:}supported-report",
            None,
            "method_depth",
        )

    mg_kind = "leaf_ignore" if target == "leaf" else "method_depth"
    mg = (
        _report_case(
            "calendar-multiget", target, depth, 207, None, ["/cal/ev.ics"], mg_kind
        )
        if target in ("calendar", "leaf")
        else _report_case(
            "calendar-multiget",
            target,
            depth,
            403,
            "{DAV:}supported-report",
            None,
            mg_kind,
        )
    )

    if target == "leaf":
        fb = _report_case(
            "free-busy-query", target, depth, 403, None, None, "leaf_ignore"
        )
    elif depth == "bogus":
        fb = _report_case(
            "free-busy-query", target, depth, 400, None, None, "method_depth"
        )
    elif target == "principal":
        fb = _report_case(
            "free-busy-query",
            target,
            depth,
            403,
            "{DAV:}supported-report",
            None,
            "method_depth",
        )
    else:
        fb = _report_case(
            "free-busy-query", target, depth, 200, None, None, "method_depth"
        )
    return [cq, mg, fb]


def _webdav_and_principal_report_cases(target: str, depth: str) -> list[_ReportCase]:
    cases: list[_ReportCase] = []
    if target == "leaf":
        cases.append(
            _report_case(
                "sync-collection", target, depth, 405, None, None, "method_depth"
            )
        )
    elif depth not in ("omitted", "0"):
        cases.append(
            _report_case(
                "sync-collection", target, depth, 400, None, None, "method_depth"
            )
        )
    elif target == "calendar":
        cases.append(
            _report_case(
                "sync-collection", target, depth, 207, None, None, "method_depth"
            )
        )
    else:
        cases.append(
            _report_case(
                "sync-collection",
                target,
                depth,
                403,
                "{DAV:}supported-report",
                None,
                "method_depth",
            )
        )

    ep_status = 400 if (target != "leaf" and depth == "bogus") else 207
    ep_kind = "leaf_ignore" if target == "leaf" else "method_depth"
    cases.append(
        _report_case("expand-property", target, depth, ep_status, None, None, ep_kind)
    )

    for report_name, ok_status, unsupported_targets in (
        ("acl-principal-prop-set", 207, ()),
        ("principal-match", 207, ("principal", "leaf")),
        ("principal-property-search", 207, ("leaf",)),
        ("principal-search-property-set", 200, ("principal", "leaf")),
    ):
        if depth not in ("omitted", "0"):
            cases.append(
                _report_case(
                    report_name, target, depth, 400, None, None, "method_depth"
                )
            )
        elif target in unsupported_targets:
            cases.append(
                _report_case(
                    report_name,
                    target,
                    depth,
                    403,
                    "{DAV:}supported-report",
                    None,
                    "method_depth",
                )
            )
        else:
            cases.append(
                _report_case(
                    report_name, target, depth, ok_status, None, None, "method_depth"
                )
            )
    return cases


def _report_matrix_cases() -> list[_ReportCase]:
    all_targets = ("root", "principals", "principal", "ordinary", "calendar", "leaf")
    depths = ("omitted", "0", "1", "infinity", "bogus")
    return [
        case
        for target in all_targets
        for depth in depths
        for case in (
            *_calendar_report_cases(target, depth),
            *_webdav_and_principal_report_cases(target, depth),
        )
    ]


@pytest.mark.spec_invariant("I-DEPTH-001")
@pytest.mark.parametrize(
    ("report_name", "target_kind", "depth_key", "op", "error_tag", "expected_hrefs"),
    _report_matrix_cases(),
)
async def test_i_depth_001_report_depth_matrix(
    bridge: CalDavWireBridge,
    report_name: str,
    target_kind: str,
    depth_key: str,
    op: dict[str, Any],
    error_tag: str | None,
    expected_hrefs: list[str] | None,
    spec_policy: PolicyConfig,
) -> None:
    """I-DEPTH-001: REPORT Depth matrix across all 9 report types, 6 target kinds, and 5 depths."""
    await _seed_hierarchy(bridge)
    resp = await bridge.request(
        "REPORT",
        _TARGET_PATHS[target_kind],
        headers=_xml_headers(depth_key),
        body=_REPORT_BODIES[report_name],
    )
    assert (
        evaluate_raw(
            "cross_method_depth",
            policy=spec_policy,
            operation=op,
            response=_report_obs(
                resp, error_tag=error_tag, expected_hrefs=expected_hrefs
            ),
        )
        == []
    )


@pytest.mark.spec_invariant("I-MULTISTATUS-001")
async def test_i_multistatus_001_unique_hrefs_and_formats(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-MULTISTATUS-001: 207 responses enforce valid §13 root/formats, grouped propstats, unique hrefs."""
    await _seed_hierarchy(bridge)
    pf_root = await bridge.request(
        "PROPFIND", "/", headers=_xml_headers("1"), body=_PROPFIND_RT
    )
    pf_cal = await bridge.request(
        "PROPFIND", "/cal/", headers=_xml_headers("1"), body=_PROPFIND_RT
    )
    pp_cal = await bridge.request(
        "PROPPATCH", "/cal/", headers=XML_HEADERS, body=_PROPPATCH_CUSTOM
    )
    cq = await bridge.request(
        "REPORT", "/cal/", headers=_xml_headers("1"), body=_CALENDAR_QUERY
    )
    mg_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><D:getetag/></D:prop>"
        b"<D:href>/cal/ev.ics</D:href>"
        b"<D:href>/cal/%65v.ics</D:href>"
        b"<D:href>/cal/missing.ics</D:href>"
        b"<D:href>/cal/missing.ics</D:href>"
        b"</C:calendar-multiget>"
    )
    mg = await bridge.request(
        "REPORT", "/cal/", headers=_xml_headers("0"), body=mg_body
    )
    # Seed a descendant lock inside /ord/ to exercise the status-format 207 conflict body.
    assert (
        await bridge.request(
            "LOCK", "/ord/sub/ev.ics", headers=_xml_headers("0"), body=_EXCLUSIVE_LOCK
        )
    ).status == 200
    lock_conflict = await bridge.request(
        "LOCK", "/ord/", headers=_xml_headers("infinity"), body=_EXCLUSIVE_LOCK
    )

    for resp, expected_hrefs in (
        (pf_root, ["/", "/cal/", "/cal2/", "/flat/", "/ord/", "/principals/"]),
        (pf_cal, ["/cal/", "/cal/ev.ics"]),
        (pp_cal, ["/cal/"]),
        (cq, ["/cal/ev.ics"]),
        (mg, ["/cal/ev.ics", "/cal/missing.ics"]),
        (lock_conflict, ["/ord/sub/ev.ics", "/ord/"]),
    ):
        root_tag, entries = _extract_multistatus_shape(resp.body)
        assert (
            evaluate_raw(
                "multistatus_unique_hrefs",
                policy=spec_policy,
                operation={
                    "kind": "multistatus_shape",
                    "expected_hrefs": expected_hrefs,
                },
                response={
                    "status": resp.status,
                    "content_type": resp.header("Content-Type"),
                    "root_tag": root_tag,
                    "entries": entries,
                },
            )
            == []
        )
