"""Live wire compliance suite for `I-COPYMOVE-001` .. `I-COPYMOVE-003` (RFC 4918 §9.8–§9.9, RFC 4791 §5.3.2.1, RFC 6578).

Runs clean-room COPY/MOVE invariants against `CalDavRouter` over real HTTP via
the zero-fixup `CalDavWireBridge` on both `memory` and `sqlite` backends.
"""

from __future__ import annotations

import pytest

from .caldav_bridge import CalDavWireBridge, parse_multistatus_verbatim
from .invariant_registry import evaluate_raw
from .oracle_policy import ICALDAV_SERVER_POLICY
from .wire_helpers import (
    ICS_HEADERS,
    NS_X,
    XML_HEADERS,
)
from .wire_helpers import get_dead_props as _get_dead_props
from .wire_helpers import get_sync_token as _get_sync_token
from .wire_helpers import make_ics as _make_ics
from .wire_helpers import sync_delta as _sync_delta


async def _set_dead_prop(
    bridge: CalDavWireBridge, path: str, name: str, value: str
) -> None:
    body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:set><D:prop><X:{name}>{value}</X:{name}></D:prop></D:set>"
        f"</D:propertyupdate>"
    ).encode()
    resp = await bridge.request("PROPPATCH", path, headers=XML_HEADERS, body=body)
    assert resp.status == 207


async def _collection_members(
    bridge: CalDavWireBridge, collection: str
) -> dict[str, bytes]:
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>'
    )
    resp = await bridge.request(
        "PROPFIND", collection, headers={"Depth": "1", **XML_HEADERS}, body=body
    )
    assert resp.status == 207
    ms = parse_multistatus_verbatim(resp.body)
    members: dict[str, bytes] = {}
    for entry in ms.entries:
        if entry.href and entry.href.rstrip("/") != collection.rstrip("/"):
            g = await bridge.request("GET", entry.href)
            assert g.status == 200, f"GET {entry.href!r} returned {g.status}"
            members[entry.href] = g.body
    return members


@pytest.mark.spec_invariant("I-COPYMOVE-001")
@pytest.mark.parametrize("method", ["COPY", "MOVE"])
@pytest.mark.parametrize(
    ("src_path", "headers", "expected_status"),
    [
        ("/a/1.ics", {}, 400),
        ("/a/1.ics", {"Destination": "http://remote.example.com/b/1.ics"}, 502),
        ("/a/1.ics", {"Destination": "/a/1.ics"}, 403),
        ("/a/1.ics", {"Destination": "/missing-col/1.ics"}, 409),
        ("/a/missing.ics", {"Destination": "/b/1.ics"}, 404),
    ],
    ids=[
        "missing-destination",
        "cross-host-502",
        "same-src-dest-403",
        "missing-parent-409",
        "missing-source-404",
    ],
)
async def test_i_copymove_001_destination_error_codes(
    bridge: CalDavWireBridge,
    method: str,
    src_path: str,
    headers: dict[str, str],
    expected_status: int,
) -> None:
    """I-COPYMOVE-001 (passing control): Destination header & missing source error codes."""
    assert (await bridge.request("MKCALENDAR", "/a/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/b/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/a/1.ics", headers=ICS_HEADERS, body=_make_ics("u-1", "One")
        )
    ).status == 201

    res = await bridge.request(method, src_path, headers=headers)
    op: dict[str, object] = {"expected_status": expected_status}
    after: dict[str, object] = {}
    if expected_status == 409:
        # RFC 4918 §9.8.5: missing parent MUST NOT be auto-created, so MKCALENDAR
        # must still succeed with 201 Created (not 405 Method Not Allowed).
        mk = await bridge.request("MKCALENDAR", "/missing-col/")
        op["must_not_create_parent"] = True
        after["parent_exists"] = mk.status != 201
    assert (
        evaluate_raw(
            "copymove_destination_and_overwrite",
            policy=ICALDAV_SERVER_POLICY,
            operation=op,
            response={"status": res.status},
            after=after,
        )
        == []
    )


@pytest.mark.spec_invariant("I-COPYMOVE-001")
@pytest.mark.parametrize(
    ("dest_header", "expected_status"),
    [
        ("../b/1.ics", 400),
        ("not-a-uri", 400),
        ("http://127.0.0.1:1/b/1.ics", 502),
    ],
    ids=["dot-segment-400", "relative-malformed-400", "cross-port-502"],
)
async def test_i_copymove_001_invalid_destination_and_cross_port(
    bridge: CalDavWireBridge, dest_header: str, expected_status: int
) -> None:
    """I-COPYMOVE-001: RFC 4918 §8.3/§10.3 dot-segments/malformed -> 400, cross-port -> 502."""
    assert (await bridge.request("MKCALENDAR", "/a/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/b/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/a/1.ics", headers=ICS_HEADERS, body=_make_ics("u-1", "One")
        )
    ).status == 201
    res = await bridge.request("COPY", "/a/1.ics", headers={"Destination": dest_header})
    assert (
        evaluate_raw(
            "copymove_destination_and_overwrite",
            policy=ICALDAV_SERVER_POLICY,
            operation={"expected_status": expected_status},
            response={"status": res.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-COPYMOVE-001")
@pytest.mark.parametrize("method", ["COPY", "MOVE"])
async def test_i_copymove_001_overwrite_f_returns_412_and_preserves_state(
    bridge: CalDavWireBridge, method: str
) -> None:
    """I-COPYMOVE-001 (passing control): Overwrite: F on existing destination returns 412 and preserves state."""
    old_body = _make_ics("u-1", "OldDest")
    new_body = _make_ics("u-1", "NewSrc")
    assert (await bridge.request("MKCALENDAR", "/a/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/b/")).status == 201
    assert (
        await bridge.request("PUT", "/a/1.ics", headers=ICS_HEADERS, body=new_body)
    ).status == 201
    assert (
        await bridge.request("PUT", "/b/1.ics", headers=ICS_HEADERS, body=old_body)
    ).status == 201

    res = await bridge.request(
        method,
        "/a/1.ics",
        headers={"Destination": "/b/1.ics", "Overwrite": "F"},
    )
    src_after = await bridge.request("GET", "/a/1.ics")
    dest_after = await bridge.request("GET", "/b/1.ics")
    assert src_after.status == 200
    assert dest_after.status == 200
    assert (
        evaluate_raw(
            "copymove_destination_and_overwrite",
            policy=ICALDAV_SERVER_POLICY,
            before={"src_body": new_body, "dest_body": old_body},
            operation={
                "expected_status": 412,
                "preserve_src": True,
                "preserve_dest": True,
            },
            response={"status": res.status},
            after={"src_body": src_after.body, "dest_body": dest_after.body},
        )
        == []
    )


@pytest.mark.spec_invariant("I-COPYMOVE-001", "I-COPYMOVE-002")
@pytest.mark.parametrize("overwrite_header", [None, "T"], ids=["omitted", "T"])
async def test_i_copymove_002_copy_overwrite_same_uid_returns_204(
    bridge: CalDavWireBridge, overwrite_header: str | None
) -> None:
    """I-COPYMOVE-001/002 (passing control): COPY Overwrite:T (or omitted) onto same-UID dest returns 204."""
    old_body = _make_ics("u-1", "OldDest")
    new_body = _make_ics("u-1", "NewSrc")
    assert (await bridge.request("MKCALENDAR", "/a/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/b/")).status == 201
    assert (
        await bridge.request("PUT", "/a/1.ics", headers=ICS_HEADERS, body=new_body)
    ).status == 201
    await _set_dead_prop(bridge, "/a/1.ics", "tag", "updated")
    put_dest = await bridge.request(
        "PUT", "/b/1.ics", headers=ICS_HEADERS, body=old_body
    )
    assert put_dest.status == 201
    old_etag = put_dest.header("ETag")

    tok_a = await _get_sync_token(bridge, "/a/")
    tok_b = await _get_sync_token(bridge, "/b/")

    headers = {"Destination": "/b/1.ics"}
    if overwrite_header is not None:
        headers["Overwrite"] = overwrite_header
    res = await bridge.request("COPY", "/a/1.ics", headers=headers)
    assert (
        evaluate_raw(
            "copymove_destination_and_overwrite",
            policy=ICALDAV_SERVER_POLICY,
            operation={"expected_status": 204},
            response={"status": res.status},
        )
        == []
    )

    src_get = await bridge.request("GET", "/a/1.ics")
    dest_get = await bridge.request("GET", "/b/1.ics")
    dest_props = await _get_dead_props(bridge, "/b/1.ics", ["tag"])
    a_changed, a_removed = await _sync_delta(bridge, "/a/", tok_a)
    b_changed, b_removed = await _sync_delta(bridge, "/b/", tok_b)
    assert (
        evaluate_raw(
            "copymove_state_props_and_sync",
            policy=ICALDAV_SERVER_POLICY,
            before={
                "src_body": new_body,
                "src_dead_props": {f"{{{NS_X}}}tag": "updated"},
                "dest_body": old_body,
                "dest_etag": old_etag,
            },
            operation={
                "method": "COPY",
                "overwrote": True,
                "src_href": "/a/1.ics",
                "dest_href": "/b/1.ics",
            },
            after={
                "src_exists": src_get.status == 200,
                "src_body": src_get.body,
                "dest_exists": dest_get.status == 200,
                "dest_body": dest_get.body,
                "dest_etag": dest_get.header("ETag"),
                "dest_dead_props": dest_props,
                "src_sync_changed": a_changed,
                "src_sync_removed": a_removed,
                "dest_sync_changed": b_changed,
                "dest_sync_removed": b_removed,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-COPYMOVE-002")
@pytest.mark.parametrize("method", ["COPY", "MOVE"])
async def test_i_copymove_002_cross_collection_state_props_and_sync(
    bridge: CalDavWireBridge, method: str
) -> None:
    """I-COPYMOVE-002 (passing control): cross-collection COPY/MOVE state, dead props, ETag, and sync deltas."""
    src_body = _make_ics("u-1", "EventOne")
    assert (await bridge.request("MKCALENDAR", "/a/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/b/")).status == 201
    assert (
        await bridge.request("PUT", "/a/1.ics", headers=ICS_HEADERS, body=src_body)
    ).status == 201
    await _set_dead_prop(bridge, "/a/1.ics", "tag", "work")

    tok_a = await _get_sync_token(bridge, "/a/")
    tok_b = await _get_sync_token(bridge, "/b/")

    res = await bridge.request(method, "/a/1.ics", headers={"Destination": "/b/1.ics"})
    assert res.status == 201

    src_get = await bridge.request("GET", "/a/1.ics")
    dest_get = await bridge.request("GET", "/b/1.ics")
    dest_props = await _get_dead_props(bridge, "/b/1.ics", ["tag"])
    a_changed, a_removed = await _sync_delta(bridge, "/a/", tok_a)
    b_changed, b_removed = await _sync_delta(bridge, "/b/", tok_b)

    assert (
        evaluate_raw(
            "copymove_state_props_and_sync",
            policy=ICALDAV_SERVER_POLICY,
            before={
                "src_body": src_body,
                "src_dead_props": {f"{{{NS_X}}}tag": "work"},
            },
            operation={
                "method": method,
                "overwrote": False,
                "src_href": "/a/1.ics",
                "dest_href": "/b/1.ics",
            },
            after={
                "src_exists": src_get.status == 200,
                "src_body": src_get.body if src_get.status == 200 else None,
                "dest_exists": dest_get.status == 200,
                "dest_body": dest_get.body if dest_get.status == 200 else None,
                "dest_etag": dest_get.header("ETag"),
                "dest_dead_props": dest_props,
                "src_sync_changed": a_changed,
                "src_sync_removed": a_removed,
                "dest_sync_changed": b_changed,
                "dest_sync_removed": b_removed,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-COPYMOVE-002")
async def test_i_copymove_002_same_collection_move_rename(
    bridge: CalDavWireBridge,
) -> None:
    """I-COPYMOVE-002 (passing control): same-collection MOVE rename emits tombstone + changed href."""
    src_body = _make_ics("u-rename", "RenameMe")
    assert (await bridge.request("MKCALENDAR", "/a/")).status == 201
    assert (
        await bridge.request("PUT", "/a/old.ics", headers=ICS_HEADERS, body=src_body)
    ).status == 201
    await _set_dead_prop(bridge, "/a/old.ics", "tag", "moved")
    tok = await _get_sync_token(bridge, "/a/")

    res = await bridge.request(
        "MOVE", "/a/old.ics", headers={"Destination": "/a/new.ics"}
    )
    assert res.status == 201

    src_get = await bridge.request("GET", "/a/old.ics")
    dest_get = await bridge.request("GET", "/a/new.ics")
    dest_props = await _get_dead_props(bridge, "/a/new.ics", ["tag"])
    changed, removed = await _sync_delta(bridge, "/a/", tok)
    assert (
        evaluate_raw(
            "copymove_state_props_and_sync",
            policy=ICALDAV_SERVER_POLICY,
            before={
                "src_body": src_body,
                "src_dead_props": {f"{{{NS_X}}}tag": "moved"},
            },
            operation={
                "method": "MOVE",
                "overwrote": False,
                "src_href": "/a/old.ics",
                "dest_href": "/a/new.ics",
            },
            after={
                "src_exists": src_get.status == 200,
                "dest_exists": dest_get.status == 200,
                "dest_body": dest_get.body,
                "dest_etag": dest_get.header("ETag"),
                "dest_dead_props": dest_props,
                "src_sync_changed": changed,
                "src_sync_removed": removed,
                "dest_sync_changed": changed,
                "dest_sync_removed": removed,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-COPYMOVE-002")
async def test_i_copymove_002_move_overwrite_clears_stale_dest_dead_props(
    bridge: CalDavWireBridge,
) -> None:
    """I-COPYMOVE-002: MOVE Overwrite:T MUST wipe stale destination dead properties (RFC 4918 §9.9.3)."""
    old_body = _make_ics("u-1", "OldDest")
    new_body = _make_ics("u-1", "NewSrc")
    assert (await bridge.request("MKCALENDAR", "/a/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/b/")).status == 201
    assert (
        await bridge.request("PUT", "/a/1.ics", headers=ICS_HEADERS, body=new_body)
    ).status == 201
    put_dest = await bridge.request(
        "PUT", "/b/1.ics", headers=ICS_HEADERS, body=old_body
    )
    assert put_dest.status == 201
    old_etag = put_dest.header("ETag")
    await _set_dead_prop(bridge, "/b/1.ics", "stale", "must-not-survive")

    tok_a = await _get_sync_token(bridge, "/a/")
    tok_b = await _get_sync_token(bridge, "/b/")

    # Omitted Overwrite defaults to T -> 204 No Content
    res = await bridge.request("MOVE", "/a/1.ics", headers={"Destination": "/b/1.ics"})
    assert res.status == 204

    src_get = await bridge.request("GET", "/a/1.ics")
    dest_get = await bridge.request("GET", "/b/1.ics")
    dest_props = await _get_dead_props(bridge, "/b/1.ics", ["stale"])
    a_changed, a_removed = await _sync_delta(bridge, "/a/", tok_a)
    b_changed, b_removed = await _sync_delta(bridge, "/b/", tok_b)

    assert (
        evaluate_raw(
            "copymove_state_props_and_sync",
            policy=ICALDAV_SERVER_POLICY,
            before={
                "src_body": new_body,
                "src_dead_props": {},
                "dest_body": old_body,
                "dest_etag": old_etag,
            },
            operation={
                "method": "MOVE",
                "overwrote": True,
                "src_href": "/a/1.ics",
                "dest_href": "/b/1.ics",
            },
            after={
                "src_exists": src_get.status == 200,
                "dest_exists": dest_get.status == 200,
                "dest_body": dest_get.body,
                "dest_etag": dest_get.header("ETag"),
                "dest_dead_props": dest_props,
                "src_sync_changed": a_changed,
                "src_sync_removed": a_removed,
                "dest_sync_changed": b_changed,
                "dest_sync_removed": b_removed,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-COPYMOVE-003")
@pytest.mark.parametrize(
    ("case", "method", "dest_path"),
    [
        ("same-collection-copy", "COPY", "/a/dup.ics"),
        ("cross-collection-dup-uid-copy", "COPY", "/b/new.ics"),
        ("cross-collection-dup-uid-move", "MOVE", "/b/new.ics"),
        ("overwrite-different-uid-copy", "COPY", "/b/diff.ics"),
        ("overwrite-different-uid-move", "MOVE", "/b/diff.ics"),
    ],
)
async def test_i_copymove_003_no_uid_conflict_rejected(
    bridge: CalDavWireBridge, case: str, method: str, dest_path: str
) -> None:
    """I-COPYMOVE-003: COPY/MOVE creating duplicate UID or overwriting different UID MUST fail with CALDAV:no-uid-conflict."""
    assert (await bridge.request("MKCALENDAR", "/a/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/b/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/a/1.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-shared", "One"),
        )
    ).status == 201
    if "dup-uid" in case:
        assert (
            await bridge.request(
                "PUT",
                "/b/existing.ics",
                headers=ICS_HEADERS,
                body=_make_ics("u-shared", "Existing"),
            )
        ).status == 201
    if "different-uid" in case:
        assert (
            await bridge.request(
                "PUT",
                "/b/diff.ics",
                headers=ICS_HEADERS,
                body=_make_ics("u-other", "Other"),
            )
        ).status == 201

    dest_col = "/a/" if dest_path.startswith("/a/") else "/b/"
    src_before = await _collection_members(bridge, "/a/")
    dest_before = await _collection_members(bridge, dest_col)

    res = await bridge.request(
        method, "/a/1.ics", headers={"Destination": dest_path, "Overwrite": "T"}
    )
    src_after = await _collection_members(bridge, "/a/")
    dest_after = await _collection_members(bridge, dest_col)

    assert (
        evaluate_raw(
            "copymove_caldav_uid_precondition",
            policy=ICALDAV_SERVER_POLICY,
            before={"src_members": src_before, "dest_members": dest_before},
            operation={"method": method},
            response={"status": res.status, "body": res.body},
            after={"src_members": src_after, "dest_members": dest_after},
        )
        == []
    )
