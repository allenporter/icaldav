"""Live wire compliance suite for `I-PROPPATCH-001` .. `I-PROPPATCH-002` (RFC 4918 §9.2, §4.3, §8.6, §14.23, §14.26).

Runs clean-room RFC 4918 PROPPATCH invariants against `CalDavRouter` over real HTTP
via the zero-fixup `CalDavWireBridge` on both `memory` and `sqlite` backends.
"""

from __future__ import annotations

import base64
import gzip
import xml.etree.ElementTree as ET

import pytest

from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.types import PrincipalInfo
from icaldav.webdav.server.auth import dict_basic_verifier

from ..caldav_bridge import CalDavWireBridge, parse_multistatus_verbatim
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import (
    DAV_GETETAG,
    DAV_SYNC_TOKEN,
    ICS_HEADERS,
    NS_X,
    XML_HEADERS,
    user_headers,
)
from ..wire_helpers import extract_prop_statuses as _extract_prop_statuses
from ..wire_helpers import get_dead_prop_statuses as _propfind_dead_prop_statuses
from ..wire_helpers import get_dead_props as _propfind_dead_props
from ..wire_helpers import get_sync_token as _get_sync_token
from ..wire_helpers import make_ics as _make_ics
from ..wire_helpers import require_http_status_code as _parse_status_code

DAV_CANNOT_MODIFY = "{DAV:}cannot-modify-protected-property"


async def _sync_collection_hrefs(
    bridge: CalDavWireBridge, collection: str, token: str
) -> tuple[int, list[str]]:
    body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:sync-collection xmlns:D="DAV:">'
        f"<D:sync-token>{token}</D:sync-token>"
        "<D:sync-level>1</D:sync-level>"
        "<D:prop><D:getetag/></D:prop>"
        "</D:sync-collection>"
    ).encode()
    resp = await bridge.request(
        "REPORT", collection, headers={"Depth": "0", **XML_HEADERS}, body=body
    )
    if resp.status != 207:
        return resp.status, []
    ms = parse_multistatus_verbatim(resp.body)
    hrefs = [e.href for e in ms.entries if e.href is not None]
    return resp.status, hrefs


@pytest.mark.spec_invariant("I-PROPPATCH-001")
@pytest.mark.parametrize(
    "target", ["/work/", "/work/ev.ics"], ids=["collection", "member"]
)
async def test_i_proppatch_001_set_empty_and_remove_nonexistent(
    bridge: CalDavWireBridge,
    target: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPPATCH-001 (passing control): set dead prop, set empty prop, and remove non-existent prop (200 OK)."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-1", "One")
        )
    ).status == 201

    # 1. Set a text property and an empty property
    set_body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:set><D:prop><X:color>blue</X:color><X:empty/></D:prop></D:set>"
        f"</D:propertyupdate>"
    ).encode()
    res = await bridge.request("PROPPATCH", target, headers=XML_HEADERS, body=set_body)
    dead_after, pf_statuses = await _propfind_dead_prop_statuses(
        bridge, target, ["color", "empty", "never-set"]
    )
    # RFC 4918 §4.3: empty property exists (200 OK, "") distinct from absent property (404)
    assert pf_statuses[f"{{{NS_X}}}empty"] == 200
    assert pf_statuses[f"{{{NS_X}}}never-set"] == 404
    assert (
        evaluate_raw(
            "proppatch_atomicity_and_ordering",
            policy=spec_policy,
            operation={
                "kind": "success_state",
                "expected_props": [f"{{{NS_X}}}color", f"{{{NS_X}}}empty"],
                "expected_dead_props": {
                    f"{{{NS_X}}}color": "blue",
                    f"{{{NS_X}}}empty": "",
                },
            },
            response={
                "status": res.status,
                "prop_statuses": _extract_prop_statuses(res.body)
                if res.status == 207
                else {},
            },
            after={"dead_props": dead_after},
        )
        == []
    )

    # 2. Removing a non-existent dead property MUST succeed (200 OK, not 404),
    # and removing an existing property makes it 404 on subsequent PROPFIND.
    rem_body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:remove><D:prop><X:does-not-exist/><X:color/></D:prop></D:remove>"
        f"</D:propertyupdate>"
    ).encode()
    res_rem = await bridge.request(
        "PROPPATCH", target, headers=XML_HEADERS, body=rem_body
    )
    dead_after_rem, pf_statuses_rem = await _propfind_dead_prop_statuses(
        bridge, target, ["color", "empty"]
    )
    assert pf_statuses_rem[f"{{{NS_X}}}color"] == 404
    assert pf_statuses_rem[f"{{{NS_X}}}empty"] == 200
    assert (
        evaluate_raw(
            "proppatch_atomicity_and_ordering",
            policy=spec_policy,
            operation={
                "kind": "success_state",
                "expected_props": [
                    f"{{{NS_X}}}does-not-exist",
                    f"{{{NS_X}}}color",
                ],
                "expected_dead_props": {
                    f"{{{NS_X}}}empty": "",
                },
            },
            response={
                "status": res_rem.status,
                "prop_statuses": _extract_prop_statuses(res_rem.body)
                if res_rem.status == 207
                else {},
            },
            after={"dead_props": dead_after_rem},
        )
        == []
    )


@pytest.mark.spec_invariant("I-PROPPATCH-001")
@pytest.mark.parametrize(
    ("target", "protected_xml", "protected_tag"),
    [
        ("/work/ev.ics", "<D:getetag>fake</D:getetag>", DAV_GETETAG),
        ("/work/", "<D:sync-token>urn:fake</D:sync-token>", DAV_SYNC_TOKEN),
    ],
    ids=["member-getetag", "collection-sync-token"],
)
async def test_i_proppatch_001_atomic_rollback_on_protected_property(
    bridge: CalDavWireBridge,
    target: str,
    protected_xml: str,
    protected_tag: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPPATCH-001 (passing control): protected prop gets 403, sibling gets 424, state unchanged."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-1", "One")
        )
    ).status == 201

    seed_body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:set><D:prop><X:label>initial</X:label></D:prop></D:set>"
        f"</D:propertyupdate>"
    ).encode()
    assert (
        await bridge.request("PROPPATCH", target, headers=XML_HEADERS, body=seed_body)
    ).status == 207
    before_props = await _propfind_dead_props(bridge, target, ["label"])

    fail_body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:set><D:prop><X:label>mutated</X:label>{protected_xml}</D:prop></D:set>"
        f"</D:propertyupdate>"
    ).encode()
    res = await bridge.request("PROPPATCH", target, headers=XML_HEADERS, body=fail_body)
    after_props = await _propfind_dead_props(bridge, target, ["label"])
    assert (
        evaluate_raw(
            "proppatch_atomicity_and_ordering",
            policy=spec_policy,
            before={"dead_props": before_props},
            operation={
                "kind": "atomic_failure",
                "failed_props": [protected_tag],
                "sibling_props": [f"{{{NS_X}}}label"],
            },
            response={
                "status": res.status,
                "prop_statuses": _extract_prop_statuses(res.body)
                if res.status == 207
                else {},
            },
            after={"dead_props": after_props},
        )
        == []
    )


@pytest.mark.spec_invariant("I-PROPPATCH-001")
async def test_i_proppatch_001_protected_property_error_precondition_element(
    bridge: CalDavWireBridge,
) -> None:
    """RFC 4918 §9.2.1 & §16: 403 propstat SHOULD include <D:error><D:cannot-modify-protected-property/>."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-1", "One")
        )
    ).status == 201
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:">'
        b"<D:set><D:prop><D:getetag>fake</D:getetag></D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    res = await bridge.request(
        "PROPPATCH", "/work/ev.ics", headers=XML_HEADERS, body=body
    )
    assert res.status == 207
    ms = parse_multistatus_verbatim(res.body)
    ps_403 = [
        ps for ps in ms.entries[0].propstats if _parse_status_code(ps.status) == 403
    ]
    assert len(ps_403) == 1
    error_child_tags = {
        child.tag for err_xml in ps_403[0].errors for child in ET.fromstring(err_xml)
    }
    assert DAV_CANNOT_MODIFY in error_child_tags


@pytest.mark.spec_invariant("I-PROPPATCH-001")
async def test_i_proppatch_001_document_order_set_then_set_and_set_then_remove(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPPATCH-001 (passing control): <D:set>v1 then <D:set>v2 leaves v2; <D:set> then <D:remove> leaves absent."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-1", "One")
        )
    ).status == 201

    ordered = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:set><D:prop><X:seq>v1</X:seq><X:ephemeral>temp</X:ephemeral></D:prop></D:set>"
        f"<D:set><D:prop><X:seq>v2</X:seq></D:prop></D:set>"
        f"<D:remove><D:prop><X:ephemeral/></D:prop></D:remove>"
        f"</D:propertyupdate>"
    ).encode()
    res = await bridge.request(
        "PROPPATCH", "/work/ev.ics", headers=XML_HEADERS, body=ordered
    )
    after_props, statuses = await _propfind_dead_prop_statuses(
        bridge, "/work/ev.ics", ["seq", "ephemeral"]
    )
    assert statuses[f"{{{NS_X}}}ephemeral"] == 404
    assert (
        evaluate_raw(
            "proppatch_atomicity_and_ordering",
            policy=spec_policy,
            operation={
                "kind": "success_state",
                "expected_props": [f"{{{NS_X}}}seq", f"{{{NS_X}}}ephemeral"],
                "expected_dead_props": {f"{{{NS_X}}}seq": "v2"},
            },
            response={
                "status": res.status,
                "prop_statuses": _extract_prop_statuses(res.body)
                if res.status == 207
                else {},
            },
            after={"dead_props": after_props},
        )
        == []
    )


@pytest.mark.spec_invariant("I-PROPPATCH-001")
async def test_i_proppatch_001_document_order_remove_then_set(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPPATCH-001: <D:remove> followed by <D:set> for the same property MUST leave the set value."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-1", "One")
        )
    ).status == 201

    seed = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:set><D:prop><X:step>v1</X:step></D:prop></D:set>"
        f"</D:propertyupdate>"
    ).encode()
    assert (
        await bridge.request(
            "PROPPATCH", "/work/ev.ics", headers=XML_HEADERS, body=seed
        )
    ).status == 207

    ordered = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:remove><D:prop><X:step/></D:prop></D:remove>"
        f"<D:set><D:prop><X:step>v2</X:step></D:prop></D:set>"
        f"</D:propertyupdate>"
    ).encode()
    res = await bridge.request(
        "PROPPATCH", "/work/ev.ics", headers=XML_HEADERS, body=ordered
    )
    after_props = await _propfind_dead_props(bridge, "/work/ev.ics", ["step"])
    assert (
        evaluate_raw(
            "proppatch_atomicity_and_ordering",
            policy=spec_policy,
            operation={
                "kind": "success_state",
                "expected_props": [f"{{{NS_X}}}step"],
                "expected_dead_props": {f"{{{NS_X}}}step": "v2"},
            },
            response={
                "status": res.status,
                "prop_statuses": _extract_prop_statuses(res.body)
                if res.status == 207
                else {},
            },
            after={"dead_props": after_props},
        )
        == []
    )


@pytest.mark.spec_invariant("I-PROPPATCH-002")
async def test_i_proppatch_002_dead_property_xml_infoset_and_xml_lang(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPPATCH-002: structured XML children and xml:lang MUST survive PROPPATCH -> PROPFIND."""
    expected_prop_xml = (
        f'<X:author xmlns:X="{NS_X}" xml:lang="en">'
        f'<X:name role="primary">Alice</X:name>'
        f"</X:author>"
    )
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    patch_body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:set><D:prop>{expected_prop_xml}</D:prop></D:set>"
        f"</D:propertyupdate>"
    ).encode()
    assert (
        await bridge.request(
            "PROPPATCH", "/work/", headers=XML_HEADERS, body=patch_body
        )
    ).status == 207

    pf_body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propfind xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:prop><X:author/></D:prop>"
        f"</D:propfind>"
    ).encode()
    pf = await bridge.request(
        "PROPFIND", "/work/", headers={"Depth": "0", **XML_HEADERS}, body=pf_body
    )
    assert pf.status == 207
    ms = parse_multistatus_verbatim(pf.body)
    actual_status = 404
    actual_xml = ""
    for ps in ms.entries[0].propstats:
        matches = ps.props_by_tag(f"{{{NS_X}}}author")
        if matches:
            actual_status = _parse_status_code(ps.status)
            actual_xml = matches[0].xml
    assert (
        evaluate_raw(
            "proppatch_persistence_and_etag_sync",
            policy=spec_policy,
            operation={
                "kind": "infoset_roundtrip",
                "expected_xml": expected_prop_xml,
            },
            response={"status": actual_status, "actual_xml": actual_xml},
        )
        == []
    )


@pytest.mark.spec_invariant("I-PROPPATCH-002")
async def test_i_proppatch_002_member_etag_and_collection_sync_delta(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-PROPPATCH-002 (passing control): member PROPPATCH obeys ETag policy; collection PROPPATCH emits empty member delta."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    put = await bridge.request(
        "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-1", "One")
    )
    assert put.status == 201
    etag_before = put.header("ETag")
    token_before = await _get_sync_token(bridge, "/work/")

    # Member dead-property PROPPATCH
    patch_member = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:set><D:prop><X:note>hello</X:note></D:prop></D:set>"
        f"</D:propertyupdate>"
    ).encode()
    assert (
        await bridge.request(
            "PROPPATCH", "/work/ev.ics", headers=XML_HEADERS, body=patch_member
        )
    ).status == 207

    get_after = await bridge.request("GET", "/work/ev.ics")
    assert get_after.status == 200
    sync_status_member, reported_after_member = await _sync_collection_hrefs(
        bridge, "/work/", token_before
    )
    assert sync_status_member == 207
    assert (
        evaluate_raw(
            "proppatch_persistence_and_etag_sync",
            policy=spec_policy,
            before={"etag": etag_before},
            operation={"kind": "member_etag_sync", "member_href": "/work/ev.ics"},
            after={
                "etag": get_after.header("ETag"),
                "sync_reported_hrefs": reported_after_member,
            },
        )
        == []
    )

    # Collection-level PROPPATCH must not emit spurious member changes/tombstones
    token_before_col = await _get_sync_token(bridge, "/work/")
    patch_col = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:">'
        b"<D:set><D:prop><D:displayname>Renamed Work</D:displayname></D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    assert (
        await bridge.request("PROPPATCH", "/work/", headers=XML_HEADERS, body=patch_col)
    ).status == 207
    sync_status, reported_after_col = await _sync_collection_hrefs(
        bridge, "/work/", token_before_col
    )
    assert (
        evaluate_raw(
            "proppatch_persistence_and_etag_sync",
            policy=spec_policy,
            operation={"kind": "collection_sync_delta"},
            after={
                "sync_status": sync_status,
                "sync_reported_hrefs": reported_after_col,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-PROPPATCH-001")
@pytest.mark.parametrize(
    ("target", "expected_href"),
    [
        ("/work/", "/work/"),
        ("/work", "/work/"),
        ("/work/ev.ics", "/work/ev.ics"),
    ],
    ids=["collection-slash", "collection-noslash", "member"],
)
async def test_i_proppatch_001_href_trailing_slash_and_no_cache(
    bridge: CalDavWireBridge,
    target: str,
    expected_href: str,
) -> None:
    """RFC 4918 §5.2 & §9.2: collection PROPPATCH emits trailing-slash <D:href> and no-cache on 207."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-1", "One")
        )
    ).status == 201

    ok_body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:set><D:prop><X:color>blue</X:color></D:prop></D:set>"
        f"</D:propertyupdate>"
    ).encode()
    ok_resp = await bridge.request(
        "PROPPATCH", target, headers=XML_HEADERS, body=ok_body
    )
    assert ok_resp.status == 207
    assert ok_resp.header("Cache-Control") == "no-cache"
    assert parse_multistatus_verbatim(ok_resp.body).entries[0].href == expected_href

    fail_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:">'
        b"<D:set><D:prop><D:getetag>fake</D:getetag></D:prop></D:set>"
        b"</D:propertyupdate>"
    )
    fail_resp = await bridge.request(
        "PROPPATCH", target, headers=XML_HEADERS, body=fail_body
    )
    assert fail_resp.status == 207
    assert fail_resp.header("Cache-Control") == "no-cache"
    assert parse_multistatus_verbatim(fail_resp.body).entries[0].href == expected_href


@pytest.mark.spec_invariant("I-PROPPATCH-001")
@pytest.mark.parametrize(
    ("target", "missing_target"),
    [("/work/", "/missing/"), ("/work/ev.ics", "/work/missing.ics")],
    ids=["collection", "member"],
)
async def test_i_proppatch_001_cache_control_error_statuses(
    multi_user_bridge: CalDavWireBridge,
    target: str,
    missing_target: str,
) -> None:
    """RFC 4918 §9.2: PROPPATCH error responses (400, 403, 404, 412, 415, 423) send Cache-Control: no-cache."""
    alice_hdrs = user_headers("alice", xml=True)
    bob_hdrs = user_headers("bob", xml=True)
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/work/", headers=alice_hdrs)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/work/ev.ics",
            headers={**user_headers("alice"), **ICS_HEADERS},
            body=_make_ics("u-1", "One"),
        )
    ).status == 201

    valid_body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:set><D:prop><X:note>v</X:note></D:prop></D:set>"
        f"</D:propertyupdate>"
    ).encode()
    empty_body = (
        b'<?xml version="1.0" encoding="utf-8"?>' b'<D:propertyupdate xmlns:D="DAV:"/>'
    )
    cases = [
        (target, alice_hdrs, b"<broken", 400),
        (target, alice_hdrs, empty_body, 400),
        (target, bob_hdrs, valid_body, 403),
        (missing_target, alice_hdrs, valid_body, 404),
        (target, {**alice_hdrs, "If-Match": '"stale"'}, valid_body, 412),
        (
            target,
            {**alice_hdrs, "Content-Encoding": "gzip"},
            gzip.compress(valid_body),
            415,
        ),
    ]
    for path, headers, body, expected_status in cases:
        resp = await multi_user_bridge.request(
            "PROPPATCH", path, headers=headers, body=body
        )
        assert resp.status == expected_status
        assert resp.header("Cache-Control") == "no-cache"

    lock_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:lockinfo xmlns:D="DAV:">'
        b"<D:lockscope><D:exclusive/></D:lockscope>"
        b"<D:locktype><D:write/></D:locktype>"
        b"<D:owner><D:href>mailto:alice@example.com</D:href></D:owner>"
        b"</D:lockinfo>"
    )
    assert (
        await multi_user_bridge.request(
            "LOCK", target, headers={**alice_hdrs, "Depth": "0"}, body=lock_body
        )
    ).status == 200
    locked = await multi_user_bridge.request(
        "PROPPATCH", target, headers=alice_hdrs, body=valid_body
    )
    assert locked.status == 423
    assert locked.header("Cache-Control") == "no-cache"


@pytest.mark.spec_invariant("I-PROPPATCH-001")
@pytest.mark.parametrize(
    ("path", "expected_status"),
    [
        ("/work%20/", 400),
        ("/", 405),
        ("/principals/alice/", 405),
        ("/.well-known/caldav", 405),
    ],
)
async def test_i_proppatch_001_cache_control_rejected_paths(
    multi_user_bridge: CalDavWireBridge,
    path: str,
    expected_status: int,
) -> None:
    """RFC 4918 §9.2: rejected PROPPATCH targets (400/405) send Cache-Control: no-cache."""
    resp = await multi_user_bridge.request(
        "PROPPATCH",
        path,
        headers=user_headers("alice", xml=True),
        body=(
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propertyupdate xmlns:D="DAV:"/>'
        ),
    )
    assert resp.status == expected_status
    assert resp.header("Cache-Control") == "no-cache"


@pytest.mark.spec_invariant("I-PROPPATCH-001")
@pytest.mark.parametrize(
    "target", ["/work/", "/work/ev.ics"], ids=["collection", "member"]
)
async def test_i_proppatch_001_cache_control_401_and_413(target: str) -> None:
    """RFC 4918 §9.2: 401 PROPPATCH preserves Cache-Control: no-store and 413 sets no-cache."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/",
        email="mailto:alice@example.com",
        display_name="Alice",
    )
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret"}),
        require_tls_for_basic=False,
    )
    token = base64.b64encode(b"alice:secret").decode("ascii")
    alice_hdrs = {"Authorization": f"Basic {token}"}
    app = create_app(
        MemoryStore(),
        principal_store=InMemoryPrincipalStore(principals=[alice]),
        auth=auth,
        owner_href=alice.principal_path,
        client_max_size=64,
    )
    async with CalDavWireBridge(app=app) as wire:
        assert (
            await wire.request("MKCALENDAR", "/work/", headers=alice_hdrs)
        ).status == 201
        assert (
            await wire.request(
                "PUT",
                "/work/ev.ics",
                headers={**alice_hdrs, **ICS_HEADERS},
                body=_make_ics("u-1", "One"),
            )
        ).status == 201

        unauth = await wire.request("PROPPATCH", target, headers=XML_HEADERS, body=b"x")
        assert unauth.status == 401
        assert unauth.header("Cache-Control") == "no-store"

        oversized = await wire.request(
            "PROPPATCH",
            target,
            headers={**alice_hdrs, **XML_HEADERS},
            body=b"x" * 128,
        )
        assert oversized.status == 413
        assert oversized.header("Cache-Control") == "no-cache"


@pytest.mark.spec_invariant("I-PROPPATCH-002")
@pytest.mark.parametrize(
    "target", ["/work/", "/work/ev.ics"], ids=["collection", "member"]
)
async def test_i_proppatch_002_rejects_mixed_text_in_prop_and_preserves_mixed_value(
    bridge: CalDavWireBridge,
    target: str,
    spec_policy: PolicyConfig,
) -> None:
    """RFC 4918 §4.3 & §14.18: reject text/tail directly inside <DAV:prop> while preserving mixed dead-property values."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-mix", "Mix")
        )
    ).status == 201

    for prop_inner in (
        "<X:label>should-not-save</X:label>stray",
        "stray<X:label>should-not-save</X:label>",
    ):
        bad_body = (
            f'<?xml version="1.0" encoding="utf-8"?>'
            f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
            f"<D:set><D:prop>{prop_inner}</D:prop></D:set>"
            f"</D:propertyupdate>"
        ).encode()
        bad_resp = await bridge.request(
            "PROPPATCH", target, headers=XML_HEADERS, body=bad_body
        )
        assert bad_resp.status == 400
        assert bad_resp.header("Cache-Control") == "no-cache"
    assert await _propfind_dead_props(bridge, target, ["label"]) == {}

    expected_author_xml = (
        f'<X:author xmlns:X="{NS_X}" xml:lang="en">Jane <X:em>Doe</X:em>!</X:author>'
    )
    good_body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">\n'
        f"  <D:set>\n"
        f"    <D:prop>\n"
        f"      {expected_author_xml}\n"
        f"    </D:prop>\n"
        f"  </D:set>\n"
        f"</D:propertyupdate>"
    ).encode()
    good_resp = await bridge.request(
        "PROPPATCH", target, headers=XML_HEADERS, body=good_body
    )
    assert good_resp.status == 207
    pf_body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propfind xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:prop><X:author/></D:prop>"
        f"</D:propfind>"
    ).encode()
    pf = await bridge.request(
        "PROPFIND", target, headers={"Depth": "0", **XML_HEADERS}, body=pf_body
    )
    assert pf.status == 207
    ms = parse_multistatus_verbatim(pf.body)
    actual_status = 404
    actual_xml = ""
    for ps in ms.entries[0].propstats:
        matches = ps.props_by_tag(f"{{{NS_X}}}author")
        if matches:
            actual_status = _parse_status_code(ps.status)
            actual_xml = matches[0].xml
    assert (
        evaluate_raw(
            "proppatch_persistence_and_etag_sync",
            policy=spec_policy,
            operation={
                "kind": "infoset_roundtrip",
                "expected_xml": expected_author_xml,
            },
            response={"status": actual_status, "actual_xml": actual_xml},
        )
        == []
    )


@pytest.mark.spec_invariant("I-PROPPATCH-002")
async def test_i_proppatch_002_mkcalendar_rejects_mixed_text_in_prop(
    bridge: CalDavWireBridge,
) -> None:
    """RFC 4918 §14.18: MKCALENDAR rejects character data directly inside <DAV:prop> without creating the collection."""
    bad_mkcal = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop>stray<D:displayname>Bad</D:displayname></D:prop></D:set>"
        b"</C:mkcalendar>"
    )
    mk_resp = await bridge.request(
        "MKCALENDAR", "/bad-cal/", headers=XML_HEADERS, body=bad_mkcal
    )
    assert mk_resp.status == 400
    assert (
        await bridge.request("PROPFIND", "/bad-cal/", headers={"Depth": "0"})
    ).status == 404


@pytest.mark.spec_invariant("I-PROPPATCH-001")
@pytest.mark.parametrize(
    "target", ["/work/", "/work/ev.ics"], ids=["collection", "member"]
)
async def test_i_proppatch_001_remove_xml_whitespace_handling(
    bridge: CalDavWireBridge,
    target: str,
) -> None:
    """DAV:remove treats XML 1.0 S whitespace as empty (matching PROPFIND) and rejects U+00A0."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/ev.ics", headers=ICS_HEADERS, body=_make_ics("u-ws", "WS")
        )
    ).status == 201
    seed = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:set><D:prop><X:note>hello</X:note></D:prop></D:set>"
        f"</D:propertyupdate>"
    ).encode()
    assert (
        await bridge.request("PROPPATCH", target, headers=XML_HEADERS, body=seed)
    ).status == 207

    nbsp_remove = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:remove><D:prop><X:note>\u00a0</X:note></D:prop></D:remove>"
        f"</D:propertyupdate>"
    ).encode()
    nbsp_resp = await bridge.request(
        "PROPPATCH", target, headers=XML_HEADERS, body=nbsp_remove
    )
    assert nbsp_resp.status == 400
    assert await _propfind_dead_props(bridge, target, ["note"]) == {
        f"{{{NS_X}}}note": "hello"
    }

    ws_remove = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:remove><D:prop><X:note> \t\r\n </X:note></D:prop></D:remove>"
        f"</D:propertyupdate>"
    ).encode()
    ws_resp = await bridge.request(
        "PROPPATCH", target, headers=XML_HEADERS, body=ws_remove
    )
    assert ws_resp.status == 207
    assert _extract_prop_statuses(ws_resp.body) == {f"{{{NS_X}}}note": 200}
    assert await _propfind_dead_props(bridge, target, ["note"]) == {}
