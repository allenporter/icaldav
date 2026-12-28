"""Live wire compliance suite for `I-COPYMOVE-001` .. `I-COPYMOVE-005` (RFC 4918 §9.8–§9.9, RFC 4791 §5.3.2.1, RFC 3744 §7.3–§7.4, RFC 6578).

Runs clean-room COPY/MOVE invariants against `CalDavRouter` over real HTTP via
the zero-fixup `CalDavWireBridge`.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence

import pytest

from ..caldav_bridge import CalDavWireBridge, parse_multistatus_verbatim
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import (
    ICS_HEADERS,
    NS_X,
    XML_HEADERS,
    build_sync_collection_xml,
    fetch_acl_aces,
    require_http_status_code,
    user_headers,
)
from ..wire_helpers import extract_dav_error_tag as _extract_dav_error_tag
from ..wire_helpers import get_dead_props as _get_dead_props
from ..wire_helpers import get_sync_token as _get_sync_token
from ..wire_helpers import make_ics as _make_ics
from ..wire_helpers import sync_delta as _sync_delta


async def _set_dead_prop(
    bridge: CalDavWireBridge,
    path: str,
    name: str,
    value: str,
    *,
    headers: dict[str, str] | None = None,
) -> None:
    body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:set><D:prop><X:{name}>{value}</X:{name}></D:prop></D:set>"
        f"</D:propertyupdate>"
    ).encode()
    resp = await bridge.request(
        "PROPPATCH", path, headers={**XML_HEADERS, **(headers or {})}, body=body
    )
    assert resp.status == 207


async def _collection_members(
    bridge: CalDavWireBridge,
    collection: str,
    *,
    headers: dict[str, str] | None = None,
) -> dict[str, bytes]:
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>'
    )
    resp = await bridge.request(
        "PROPFIND",
        collection,
        headers={"Depth": "1", **XML_HEADERS, **(headers or {})},
        body=body,
    )
    assert resp.status == 207
    ms = parse_multistatus_verbatim(resp.body)
    members: dict[str, bytes] = {}
    for entry in ms.entries:
        if entry.href and entry.href.rstrip("/") != collection.rstrip("/"):
            g = await bridge.request("GET", entry.href, headers=headers)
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
    spec_policy: PolicyConfig,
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
            policy=spec_policy,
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
    bridge: CalDavWireBridge,
    dest_header: str,
    expected_status: int,
    spec_policy: PolicyConfig,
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
            policy=spec_policy,
            operation={"expected_status": expected_status},
            response={"status": res.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-COPYMOVE-001")
@pytest.mark.parametrize("method", ["COPY", "MOVE"])
async def test_i_copymove_001_overwrite_f_returns_412_and_preserves_state(
    bridge: CalDavWireBridge,
    method: str,
    spec_policy: PolicyConfig,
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
            policy=spec_policy,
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
    bridge: CalDavWireBridge,
    overwrite_header: str | None,
    spec_policy: PolicyConfig,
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
            policy=spec_policy,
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
            policy=spec_policy,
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
    bridge: CalDavWireBridge,
    method: str,
    spec_policy: PolicyConfig,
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
            policy=spec_policy,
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
    spec_policy: PolicyConfig,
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
            policy=spec_policy,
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
    spec_policy: PolicyConfig,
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
            policy=spec_policy,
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
    bridge: CalDavWireBridge,
    case: str,
    method: str,
    dest_path: str,
    spec_policy: PolicyConfig,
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
            policy=spec_policy,
            before={"src_members": src_before, "dest_members": dest_before},
            response={"status": res.status, "body": res.body},
            after={"src_members": src_after, "dest_members": dest_after},
        )
        == []
    )


_EXCLUSIVE_LOCK_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:lockinfo xmlns:D="DAV:">'
    b"<D:lockscope><D:exclusive/></D:lockscope>"
    b"<D:locktype><D:write/></D:locktype>"
    b"</D:lockinfo>"
)


def _acl_xml(aces: Sequence[tuple[str, str, Sequence[str]]]) -> bytes:
    """Build `<DAV:acl>` from `(principal_href, 'grant'|'deny', priv_local_names)` tuples."""
    parts = ['<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:">']
    for principal, action, privs in aces:
        priv_xml = "".join(f"<D:privilege><D:{p}/></D:privilege>" for p in privs)
        parts.append(
            f"<D:ace><D:principal><D:href>{principal}</D:href></D:principal>"
            f"<D:{action}>{priv_xml}</D:{action}></D:ace>"
        )
    parts.append("</D:acl>")
    return "".join(parts).encode()


async def _set_acl(
    bridge: CalDavWireBridge,
    path: str,
    aces: Sequence[tuple[str, str, Sequence[str]]],
    *,
    headers: dict[str, str],
) -> None:
    resp = await bridge.request(
        "ACL", path, headers={**XML_HEADERS, **headers}, body=_acl_xml(aces)
    )
    assert resp.status == 200, f"ACL {path} failed with {resp.status}"


async def _lock_path(
    bridge: CalDavWireBridge,
    path: str,
    *,
    depth: str = "0",
    headers: dict[str, str] | None = None,
) -> str:
    req_headers = {"Depth": depth, **XML_HEADERS, **(headers or {})}
    resp = await bridge.request(
        "LOCK", path, headers=req_headers, body=_EXCLUSIVE_LOCK_BODY
    )
    assert resp.status == 200, f"LOCK {path} failed with {resp.status}"
    token = resp.header("Lock-Token")
    assert token is not None
    return token


async def _collection_exists(
    bridge: CalDavWireBridge,
    collection: str,
    *,
    headers: dict[str, str] | None = None,
) -> bool:
    resp = await bridge.request(
        "PROPFIND", collection, headers={"Depth": "0", **(headers or {})}
    )
    assert resp.status in (207, 404), f"Unexpected PROPFIND {collection}: {resp.status}"
    return resp.status == 207


async def _collection_kind(
    bridge: CalDavWireBridge,
    collection: str,
    *,
    headers: dict[str, str] | None = None,
) -> str:
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/></D:prop></D:propfind>'
    )
    resp = await bridge.request(
        "PROPFIND",
        collection,
        headers={"Depth": "0", **XML_HEADERS, **(headers or {})},
        body=body,
    )
    assert resp.status == 207
    ms = parse_multistatus_verbatim(resp.body)
    assert len(ms.entries) == 1
    for ps in ms.entries[0].propstats:
        if require_http_status_code(ps.status) != 200:
            continue
        for prop in ps.props_by_tag("{DAV:}resourcetype"):
            if "{urn:ietf:params:xml:ns:caldav}calendar" in prop.child_tags:
                return "calendar"
            if "{DAV:}collection" in prop.child_tags:
                return "collection"
    raise AssertionError(f"Missing 200 resourcetype on {collection}")


async def _member_map(
    bridge: CalDavWireBridge,
    collection: str,
    *,
    headers: dict[str, str] | None = None,
) -> dict[str, bytes]:
    raw = await _collection_members(bridge, collection, headers=headers)
    out: dict[str, bytes] = {}
    for href, body in raw.items():
        name = href.rsplit("/", 1)[-1]
        assert name not in out, f"Duplicate member basename {name!r} in {collection}"
        out[name] = body
    return out


def _error_entries_from_207(
    body: bytes,
) -> tuple[dict[str, int], dict[str, str | None]]:
    ms = parse_multistatus_verbatim(body)
    statuses: dict[str, int] = {}
    error_tags: dict[str, str | None] = {}
    for entry in ms.entries:
        assert entry.href is not None
        assert not entry.propstats, f"Unexpected propstat in error 207: {entry.href}"
        assert len(entry.statuses) == 1
        assert entry.href not in statuses
        statuses[entry.href] = require_http_status_code(entry.statuses[0])
        error_tags[entry.href] = (
            _extract_dav_error_tag(entry.errors[0].encode("utf-8"))
            if entry.errors
            else None
        )
    return statuses, error_tags


async def _active_locks_on(
    bridge: CalDavWireBridge, path: str, *, headers: dict[str, str] | None = None
) -> list[tuple[str, str]]:
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:lockdiscovery/></D:prop></D:propfind>'
    )
    resp = await bridge.request(
        "PROPFIND",
        path,
        headers={"Depth": "0", **XML_HEADERS, **(headers or {})},
        body=body,
    )
    assert resp.status == 207
    ms = parse_multistatus_verbatim(resp.body)
    assert len(ms.entries) == 1
    found: list[tuple[str, str]] = []
    for ps in ms.entries[0].propstats:
        if require_http_status_code(ps.status) != 200:
            continue
        for prop in ps.props_by_tag("{DAV:}lockdiscovery"):
            disc = ET.fromstring(prop.xml)
            for al in disc.findall("{DAV:}activelock"):
                tok = al.findtext("{DAV:}locktoken/{DAV:}href")
                root = al.findtext("{DAV:}lockroot/{DAV:}href")
                assert tok is not None and root is not None
                found.append((tok, root))
    return found


@pytest.mark.spec_invariant("I-COPYMOVE-004")
async def test_i_copymove_004_options_allow_advertises_copy_and_move(
    bridge: CalDavWireBridge,
) -> None:
    """I-COPYMOVE-004/005: OPTIONS Allow header advertises COPY and MOVE on collections."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    resp = await bridge.request("OPTIONS", "/cal/")
    assert resp.status == 200
    allow = {m.strip() for m in (resp.header("Allow") or "").split(",") if m.strip()}
    assert {"COPY", "MOVE"}.issubset(allow)


@pytest.mark.spec_invariant("I-COPYMOVE-004")
@pytest.mark.parametrize(
    ("depth_header", "effective_depth"),
    [(None, "infinity"), ("infinity", "infinity"), ("0", "0")],
    ids=["omitted-depth", "depth-infinity", "depth-0"],
)
async def test_i_copymove_004_collection_copy_unmapped_depths_acl_and_locks(
    multi_user_bridge: CalDavWireBridge,
    depth_header: str | None,
    effective_depth: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-COPYMOVE-004: COPY Depth omitted/infinity/0 ignores source lock, resets ACL, copies dead props."""
    alice = user_headers("alice")
    bob = user_headers("bob")
    ev1 = _make_ics("u-col-1", "One")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/src/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT", "/src/1.ics", headers={**ICS_HEADERS, **alice}, body=ev1
        )
    ).status == 201
    await _set_dead_prop(multi_user_bridge, "/src/", "label", "alpha", headers=alice)
    await _set_dead_prop(multi_user_bridge, "/src/1.ics", "item", "v1", headers=alice)
    bob_read_aces = [
        ("/principals/alice/", "grant", ("all",)),
        ("/principals/bob/", "grant", ("read",)),
    ]
    await _set_acl(multi_user_bridge, "/src/", bob_read_aces, headers=alice)
    await _set_acl(multi_user_bridge, "/src/1.ics", bob_read_aces, headers=alice)
    src_tok = (
        await _lock_path(multi_user_bridge, "/src/", depth="infinity", headers=alice)
    ).strip("<>")

    copy_headers = {"Destination": "/dst/", **alice}
    copy_headers.update({"Depth": depth_header} if depth_header else {})
    # RFC 4918 §7.5.1: COPY MUST succeed without submitting the source lock token.
    res = await multi_user_bridge.request("COPY", "/src/", headers=copy_headers)
    assert res.status == 201

    src_acl, _ = await fetch_acl_aces(multi_user_bridge, "/src/", headers=alice)
    assert len(src_acl) == 2
    dst_acl, _ = await fetch_acl_aces(multi_user_bridge, "/dst/", headers=alice)
    expected_default_acl = [
        {
            "principal": "/principals/alice/",
            "invert": False,
            "action": "grant",
            "privileges": ["{DAV:}all"],
        }
    ]
    bob_dst = await multi_user_bridge.request(
        "PROPFIND", "/dst/", headers={"Depth": "0", **XML_HEADERS, **bob}
    )
    assert bob_dst.status == 403
    assert _extract_dav_error_tag(bob_dst.body) == "{DAV:}need-privileges"
    dst_locks = await _active_locks_on(multi_user_bridge, "/dst/", headers=alice)
    assert (
        evaluate_raw(
            "collection_copy_semantics",
            policy=spec_policy,
            before={
                "src_kind": "calendar",
                "src_members": {"1.ics": ev1},
                "src_dead_props": {f"{{{NS_X}}}label": "alpha"},
            },
            operation={
                "depth": effective_depth,
                "overwrote": False,
                "expected_status": 201,
            },
            response={
                "status": res.status,
                "cache_control": res.header("Cache-Control"),
            },
            after={
                "src_exists": await _collection_exists(
                    multi_user_bridge, "/src/", headers=alice
                ),
                "src_members": await _member_map(
                    multi_user_bridge, "/src/", headers=alice
                ),
                "dest_exists": await _collection_exists(
                    multi_user_bridge, "/dst/", headers=alice
                ),
                "dest_kind": await _collection_kind(
                    multi_user_bridge, "/dst/", headers=alice
                ),
                "dest_members": await _member_map(
                    multi_user_bridge, "/dst/", headers=alice
                ),
                "dest_dead_props": await _get_dead_props(
                    multi_user_bridge, "/dst/", ["label"], headers=alice
                ),
                "dest_acl_copied": dst_acl != expected_default_acl,
                "dest_locks_duplicated": any(tok == src_tok for tok, _ in dst_locks),
            },
        )
        == []
    )
    if effective_depth == "infinity":
        assert await _get_dead_props(
            multi_user_bridge, "/dst/1.ics", ["item"], headers=alice
        ) == {f"{{{NS_X}}}item": "v1"}
        dst_item_acl, _ = await fetch_acl_aces(
            multi_user_bridge, "/dst/1.ics", headers=alice
        )
        assert dst_item_acl == expected_default_acl


@pytest.mark.spec_invariant("I-COPYMOVE-004")
async def test_i_copymove_004_ordinary_collection_copy(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-COPYMOVE-004: ordinary MKCOL COPY preserves kind and dead props without copying ACLs or locks."""
    alice = user_headers("alice")
    assert (
        await multi_user_bridge.request("MKCOL", "/ord/", headers=alice)
    ).status == 201
    await _set_dead_prop(multi_user_bridge, "/ord/", "kind", "plain", headers=alice)
    res = await multi_user_bridge.request(
        "COPY", "/ord/", headers={"Destination": "/ord-copy/", **alice}
    )
    assert (
        evaluate_raw(
            "collection_copy_semantics",
            policy=spec_policy,
            before={
                "src_kind": "collection",
                "src_members": {},
                "src_dead_props": {f"{{{NS_X}}}kind": "plain"},
            },
            operation={"depth": "infinity", "overwrote": False, "expected_status": 201},
            response={
                "status": res.status,
                "cache_control": res.header("Cache-Control"),
            },
            after={
                "src_exists": await _collection_exists(
                    multi_user_bridge, "/ord/", headers=alice
                ),
                "src_members": await _member_map(
                    multi_user_bridge, "/ord/", headers=alice
                ),
                "dest_exists": await _collection_exists(
                    multi_user_bridge, "/ord-copy/", headers=alice
                ),
                "dest_kind": await _collection_kind(
                    multi_user_bridge, "/ord-copy/", headers=alice
                ),
                "dest_members": await _member_map(
                    multi_user_bridge, "/ord-copy/", headers=alice
                ),
                "dest_dead_props": await _get_dead_props(
                    multi_user_bridge, "/ord-copy/", ["kind"], headers=alice
                ),
                "dest_acl_copied": False,
                "dest_locks_duplicated": bool(
                    await _active_locks_on(
                        multi_user_bridge, "/ord-copy/", headers=alice
                    )
                ),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-COPYMOVE-004")
async def test_i_copymove_004_depth_zero_copy_skips_unreadable_members(
    multi_user_bridge: CalDavWireBridge,
) -> None:
    """I-COPYMOVE-004: Depth:0 COPY succeeds when a source member denies DAV:read."""
    alice = user_headers("alice")
    bob = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/src/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/src/secret.ics",
            headers={**ICS_HEADERS, **alice},
            body=_make_ics("u-d0-sec", "Secret"),
        )
    ).status == 201
    await _set_acl(
        multi_user_bridge,
        "/",
        [
            ("/principals/alice/", "grant", ("all",)),
            ("/principals/bob/", "grant", ("bind",)),
        ],
        headers=alice,
    )
    await _set_acl(
        multi_user_bridge,
        "/src/",
        [
            ("/principals/alice/", "grant", ("all",)),
            ("/principals/bob/", "grant", ("read",)),
        ],
        headers=alice,
    )
    await _set_acl(
        multi_user_bridge,
        "/src/secret.ics",
        [
            ("/principals/alice/", "grant", ("all",)),
            ("/principals/bob/", "deny", ("read",)),
        ],
        headers=alice,
    )
    d0 = await multi_user_bridge.request(
        "COPY", "/src/", headers={"Destination": "/bob-d0/", "Depth": "0", **bob}
    )
    assert d0.status == 201
    assert d0.header("Cache-Control") == "no-store"
    assert await _member_map(multi_user_bridge, "/bob-d0/", headers=alice) == {}


@pytest.mark.spec_invariant("I-COPYMOVE-004")
@pytest.mark.parametrize("depth", ["infinity", "0"])
async def test_i_copymove_004_collection_copy_overwrite_props_sync_and_no_merge(
    bridge: CalDavWireBridge,
    depth: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-COPYMOVE-004: COPY Overwrite:T replaces membership/props without merging and updates calendar sync."""
    src_ev = _make_ics("u-src", "Source")
    dst_ev = _make_ics("u-dst", "OldDest")
    assert (await bridge.request("MKCALENDAR", "/src/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/dst/")).status == 201
    assert (
        await bridge.request("PUT", "/src/s.ics", headers=ICS_HEADERS, body=src_ev)
    ).status == 201
    assert (
        await bridge.request("PUT", "/dst/d.ics", headers=ICS_HEADERS, body=dst_ev)
    ).status == 201
    await _set_dead_prop(bridge, "/src/", "tag", "fresh")
    await _set_dead_prop(bridge, "/dst/", "stale", "gone")
    tok_dst = await _get_sync_token(bridge, "/dst/")

    ow_f = await bridge.request(
        "COPY",
        "/src/",
        headers={"Destination": "/dst/", "Overwrite": "F", "Depth": depth},
    )
    assert ow_f.status == 412
    assert ow_f.header("Cache-Control") == "no-store"
    assert await _member_map(bridge, "/dst/") == {"d.ics": dst_ev}

    res = await bridge.request(
        "COPY",
        "/src/",
        headers={"Destination": "/dst/", "Overwrite": "T", "Depth": depth},
    )
    dst_changed, dst_removed = await _sync_delta(bridge, "/dst/", tok_dst)
    assert dst_removed == ["/dst/d.ics"]
    assert dst_changed == (["/dst/s.ics"] if depth == "infinity" else [])
    assert (
        evaluate_raw(
            "collection_copy_semantics",
            policy=spec_policy,
            before={
                "src_kind": "calendar",
                "src_members": {"s.ics": src_ev},
                "src_dead_props": {f"{{{NS_X}}}tag": "fresh"},
                "dest_members": {"d.ics": dst_ev},
            },
            operation={"depth": depth, "overwrote": True, "expected_status": 204},
            response={
                "status": res.status,
                "cache_control": res.header("Cache-Control"),
            },
            after={
                "src_exists": await _collection_exists(bridge, "/src/"),
                "src_members": await _member_map(bridge, "/src/"),
                "dest_exists": await _collection_exists(bridge, "/dst/"),
                "dest_kind": await _collection_kind(bridge, "/dst/"),
                "dest_members": await _member_map(bridge, "/dst/"),
                "dest_dead_props": await _get_dead_props(
                    bridge, "/dst/", ["tag", "stale"]
                ),
                "dest_acl_copied": False,
                "dest_locks_duplicated": bool(await _active_locks_on(bridge, "/dst/")),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-COPYMOVE-004")
async def test_i_copymove_004_collection_copy_unreadable_member_207_rollback(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-COPYMOVE-004: unreadable source member returns 207 <D:need-privileges> with atomic rollback."""
    alice = user_headers("alice")
    bob = user_headers("bob")
    pub_ev = _make_ics("u-pub", "Public")
    secret_ev = _make_ics("u-sec", "Secret")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/src/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT", "/src/pub.ics", headers={**ICS_HEADERS, **alice}, body=pub_ev
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT", "/src/secret.ics", headers={**ICS_HEADERS, **alice}, body=secret_ev
        )
    ).status == 201
    await _set_acl(
        multi_user_bridge,
        "/",
        [
            ("/principals/alice/", "grant", ("all",)),
            ("/principals/bob/", "grant", ("bind",)),
        ],
        headers=alice,
    )
    for path in ("/src/", "/src/pub.ics"):
        await _set_acl(
            multi_user_bridge,
            path,
            [
                ("/principals/alice/", "grant", ("all",)),
                ("/principals/bob/", "grant", ("read",)),
            ],
            headers=alice,
        )
    await _set_acl(
        multi_user_bridge,
        "/src/secret.ics",
        [
            ("/principals/alice/", "grant", ("all",)),
            ("/principals/bob/", "deny", ("read",)),
        ],
        headers=alice,
    )

    acl_res = await multi_user_bridge.request(
        "COPY", "/src/", headers={"Destination": "/bob-copy/", **bob}
    )
    acl_statuses, acl_errors = _error_entries_from_207(acl_res.body)
    assert acl_statuses == {"/src/secret.ics": 403}
    assert acl_errors == {"/src/secret.ics": "{DAV:}need-privileges"}
    assert (
        evaluate_raw(
            "collection_copy_semantics",
            policy=spec_policy,
            before={
                "src_members": {"pub.ics": pub_ev, "secret.ics": secret_ev},
                "dest_exists": False,
                "dest_members": {},
            },
            operation={
                "descendant_error": True,
                "error_kind": "forbidden",
                "error_side": "source",
                "error_href": "/src/secret.ics",
            },
            response={
                "status": acl_res.status,
                "cache_control": acl_res.header("Cache-Control"),
                "error_statuses": acl_statuses,
            },
            after={
                "src_exists": await _collection_exists(
                    multi_user_bridge, "/src/", headers=alice
                ),
                "src_members": await _member_map(
                    multi_user_bridge, "/src/", headers=alice
                ),
                "dest_exists": await _collection_exists(
                    multi_user_bridge, "/bob-copy/", headers=alice
                ),
                "dest_members": {},
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-COPYMOVE-004")
async def test_i_copymove_004_collection_copy_locked_dest_descendant_207(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-COPYMOVE-004: locked dest descendant returns 207 <D:lock-token-submitted> with atomic rollback."""
    src_ev = _make_ics("u-c-src", "Source")
    dst_ev = _make_ics("u-c-lock", "Locked")
    assert (await bridge.request("MKCALENDAR", "/src/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/dst/")).status == 201
    assert (
        await bridge.request("PUT", "/src/a.ics", headers=ICS_HEADERS, body=src_ev)
    ).status == 201
    assert (
        await bridge.request("PUT", "/dst/locked.ics", headers=ICS_HEADERS, body=dst_ev)
    ).status == 201
    await _lock_path(bridge, "/dst/locked.ics")

    lock_res = await bridge.request(
        "COPY", "/src/", headers={"Destination": "/dst/", "Overwrite": "T"}
    )
    lock_statuses, lock_errors = _error_entries_from_207(lock_res.body)
    assert lock_statuses == {"/dst/locked.ics": 423}
    assert lock_errors == {"/dst/locked.ics": "{DAV:}lock-token-submitted"}
    assert (
        evaluate_raw(
            "collection_copy_semantics",
            policy=spec_policy,
            before={
                "src_members": {"a.ics": src_ev},
                "dest_exists": True,
                "dest_members": {"locked.ics": dst_ev},
            },
            operation={
                "descendant_error": True,
                "error_kind": "locked_descendant",
                "error_side": "destination",
                "error_href": "/dst/locked.ics",
            },
            response={
                "status": lock_res.status,
                "cache_control": lock_res.header("Cache-Control"),
                "error_statuses": lock_statuses,
            },
            after={
                "src_exists": await _collection_exists(bridge, "/src/"),
                "src_members": await _member_map(bridge, "/src/"),
                "dest_exists": await _collection_exists(bridge, "/dst/"),
                "dest_members": await _member_map(bridge, "/dst/"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-COPYMOVE-005")
async def test_i_copymove_005_collection_move_unmapped_preserves_custom_acl_and_drops_lock(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-COPYMOVE-005: MOVE preserves non-default collection & member ACLs and dead props, drops source lock."""
    alice = user_headers("alice")
    bob = user_headers("bob")
    ev_same = _make_ics("u-same", "Updated")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/src/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT", "/src/same.ics", headers={**ICS_HEADERS, **alice}, body=ev_same
        )
    ).status == 201
    await _set_dead_prop(multi_user_bridge, "/src/", "tag", "moved", headers=alice)
    custom_aces = [
        ("/principals/alice/", "grant", ("all",)),
        ("/principals/bob/", "grant", ("read",)),
    ]
    await _set_acl(multi_user_bridge, "/src/", custom_aces, headers=alice)
    await _set_acl(multi_user_bridge, "/src/same.ics", custom_aces, headers=alice)
    src_acl_before, _ = await fetch_acl_aces(multi_user_bridge, "/src/", headers=alice)
    member_acl_before, _ = await fetch_acl_aces(
        multi_user_bridge, "/src/same.ics", headers=alice
    )
    src_tok = await _lock_path(multi_user_bridge, "/src/", headers=alice)

    res_new = await multi_user_bridge.request(
        "MOVE",
        "/src/",
        headers={
            "Destination": "/renamed/",
            "Depth": "infinity",
            "If": f"({src_tok})",
            **alice,
        },
    )
    renamed_acl, _ = await fetch_acl_aces(multi_user_bridge, "/renamed/", headers=alice)
    member_acl_after, _ = await fetch_acl_aces(
        multi_user_bridge, "/renamed/same.ics", headers=alice
    )
    assert member_acl_after == member_acl_before
    assert (
        await multi_user_bridge.request(
            "PROPFIND", "/renamed/", headers={"Depth": "0", **bob}
        )
    ).status == 207
    renamed_locks = await _active_locks_on(
        multi_user_bridge, "/renamed/", headers=alice
    )
    assert (
        evaluate_raw(
            "collection_move_semantics",
            policy=spec_policy,
            before={
                "src_kind": "calendar",
                "src_members": {"same.ics": ev_same},
                "src_dead_props": {f"{{{NS_X}}}tag": "moved"},
                "src_acl": src_acl_before,
            },
            operation={"overwrote": False, "expected_status": 201},
            response={
                "status": res_new.status,
                "cache_control": res_new.header("Cache-Control"),
            },
            after={
                "src_exists": await _collection_exists(
                    multi_user_bridge, "/src/", headers=alice
                ),
                "dest_exists": await _collection_exists(
                    multi_user_bridge, "/renamed/", headers=alice
                ),
                "dest_kind": await _collection_kind(
                    multi_user_bridge, "/renamed/", headers=alice
                ),
                "dest_members": await _member_map(
                    multi_user_bridge, "/renamed/", headers=alice
                ),
                "dest_dead_props": await _get_dead_props(
                    multi_user_bridge, "/renamed/", ["tag"], headers=alice
                ),
                "dest_acl": renamed_acl,
                "src_lock_moved": any(
                    tok == src_tok.strip("<>") for tok, _ in renamed_locks
                ),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-COPYMOVE-005")
async def test_i_copymove_005_collection_move_overwrite_acl_dest_lock_and_sync(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-COPYMOVE-005: MOVE Overwrite:F returns 412; Overwrite:T wipes stale props/ACL, keeps Depth:infinity dest lock, emits sync deltas."""
    alice = user_headers("alice")
    bob = user_headers("bob")
    ev_same = _make_ics("u-same", "Updated")
    ev_old = _make_ics("u-old", "Old")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/src/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT", "/src/same.ics", headers={**ICS_HEADERS, **alice}, body=ev_same
        )
    ).status == 201
    await _set_dead_prop(multi_user_bridge, "/src/", "tag", "new", headers=alice)
    src_aces = [
        ("/principals/alice/", "grant", ("all",)),
        ("/principals/bob/", "grant", ("read",)),
    ]
    await _set_acl(multi_user_bridge, "/src/", src_aces, headers=alice)
    src_acl_before, _ = await fetch_acl_aces(multi_user_bridge, "/src/", headers=alice)
    src_tok = await _lock_path(multi_user_bridge, "/src/", headers=alice)

    assert (
        await multi_user_bridge.request("MKCALENDAR", "/dst/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/dst/same.ics",
            headers={**ICS_HEADERS, **alice},
            body=_make_ics("u-same", "Prior"),
        )
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT", "/dst/old.ics", headers={**ICS_HEADERS, **alice}, body=ev_old
        )
    ).status == 201
    await _set_dead_prop(multi_user_bridge, "/dst/", "stale", "gone", headers=alice)
    await _set_acl(
        multi_user_bridge,
        "/dst/",
        [
            ("/principals/alice/", "grant", ("all",)),
            ("/principals/bob/", "deny", ("read",)),
        ],
        headers=alice,
    )
    tok_dst = await _get_sync_token(multi_user_bridge, "/dst/", headers=alice)
    dst_tok = await _lock_path(
        multi_user_bridge, "/dst/", depth="infinity", headers=alice
    )

    ow_f = await multi_user_bridge.request(
        "MOVE",
        "/src/",
        headers={
            "Destination": "/dst/",
            "Overwrite": "F",
            "If": f"</src/> ({src_tok}) </dst/> ({dst_tok})",
            **alice,
        },
    )
    assert ow_f.status == 412
    assert ow_f.header("Cache-Control") == "no-store"

    res_ow = await multi_user_bridge.request(
        "MOVE",
        "/src/",
        headers={
            "Destination": "/dst/",
            "Overwrite": "T",
            "If": f"</src/> ({src_tok}) </dst/> ({dst_tok})",
            **alice,
        },
    )
    dst_acl_after, _ = await fetch_acl_aces(multi_user_bridge, "/dst/", headers=alice)
    assert (
        await multi_user_bridge.request(
            "PROPFIND", "/dst/", headers={"Depth": "0", **bob}
        )
    ).status == 207
    dst_locks_after = await _active_locks_on(multi_user_bridge, "/dst/", headers=alice)
    moved_member_locks = await _active_locks_on(
        multi_user_bridge, "/dst/same.ics", headers=alice
    )
    assert any(
        tok == dst_tok.strip("<>") and root == "/dst/"
        for tok, root in moved_member_locks
    )
    blocked_delete = await multi_user_bridge.request(
        "DELETE", "/dst/same.ics", headers=alice
    )
    assert blocked_delete.status == 423
    assert _extract_dav_error_tag(blocked_delete.body) == "{DAV:}lock-token-submitted"
    dst_changed, dst_removed = await _sync_delta(
        multi_user_bridge, "/dst/", tok_dst, headers=alice
    )
    assert (
        evaluate_raw(
            "collection_move_semantics",
            policy=spec_policy,
            before={
                "src_kind": "calendar",
                "src_members": {"same.ics": ev_same},
                "src_dead_props": {f"{{{NS_X}}}tag": "new"},
                "src_acl": src_acl_before,
                "dest_kind": "calendar",
                "dest_had_lock": True,
            },
            operation={
                "overwrote": True,
                "expected_status": 204,
                "expected_sync_removed": ["/dst/old.ics"],
                "expected_sync_changed": ["/dst/same.ics"],
            },
            response={
                "status": res_ow.status,
                "cache_control": res_ow.header("Cache-Control"),
            },
            after={
                "src_exists": await _collection_exists(
                    multi_user_bridge, "/src/", headers=alice
                ),
                "dest_exists": await _collection_exists(
                    multi_user_bridge, "/dst/", headers=alice
                ),
                "dest_kind": await _collection_kind(
                    multi_user_bridge, "/dst/", headers=alice
                ),
                "dest_members": await _member_map(
                    multi_user_bridge, "/dst/", headers=alice
                ),
                "dest_dead_props": await _get_dead_props(
                    multi_user_bridge, "/dst/", ["tag", "stale"], headers=alice
                ),
                "dest_acl": dst_acl_after,
                "src_lock_moved": any(
                    tok == src_tok.strip("<>") for tok, _ in dst_locks_after
                ),
                "dest_lock_active": any(
                    tok == dst_tok.strip("<>") for tok, _ in dst_locks_after
                ),
                "dest_sync_removed": dst_removed,
                "dest_sync_changed": dst_changed,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-COPYMOVE-005")
@pytest.mark.parametrize("depth", ["0", "1"])
async def test_i_copymove_005_collection_move_rejects_non_infinity_depth(
    bridge: CalDavWireBridge,
    depth: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-COPYMOVE-005: MOVE rejects Depth: 0 and Depth: 1 leaving source intact and destination absent."""
    ev = _make_ics("u-m-depth", "Stay")
    assert (await bridge.request("MKCALENDAR", "/src/")).status == 201
    assert (
        await bridge.request("PUT", "/src/e.ics", headers=ICS_HEADERS, body=ev)
    ).status == 201

    res = await bridge.request(
        "MOVE", "/src/", headers={"Destination": "/dst/", "Depth": depth}
    )
    dst_exists = await _collection_exists(bridge, "/dst/")
    assert not dst_exists
    assert (
        evaluate_raw(
            "collection_move_semantics",
            policy=spec_policy,
            before={"src_members": {"e.ics": ev}, "dest_members": {}},
            operation={"rejected": True, "expected_statuses": [400, 403]},
            response={
                "status": res.status,
                "cache_control": res.header("Cache-Control"),
            },
            after={
                "src_members": await _member_map(bridge, "/src/"),
                "dest_members": await _member_map(bridge, "/dst/")
                if dst_exists
                else {},
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-COPYMOVE-005")
async def test_i_copymove_005_collection_move_locked_source_descendant_207(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-COPYMOVE-005: locked source descendant yields 207 (423 missing / 403 non-creator) with rollback."""
    alice = user_headers("alice")
    bob = user_headers("bob")
    ev = _make_ics("u-lock-m", "Locked")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/src/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request(
            "PUT", "/src/l.ics", headers={**ICS_HEADERS, **alice}, body=ev
        )
    ).status == 201
    child_tok = await _lock_path(multi_user_bridge, "/src/l.ics", headers=alice)

    missing_res = await multi_user_bridge.request(
        "MOVE", "/src/", headers={"Destination": "/moved/", **alice}
    )
    missing_statuses, missing_errors = _error_entries_from_207(missing_res.body)
    assert missing_statuses == {"/src/l.ics": 423}
    assert missing_errors == {"/src/l.ics": "{DAV:}lock-token-submitted"}
    assert (
        evaluate_raw(
            "collection_move_semantics",
            policy=spec_policy,
            before={
                "src_members": {"l.ics": ev},
                "dest_exists": False,
                "dest_members": {},
            },
            operation={
                "descendant_error": True,
                "error_kind": "locked_descendant",
                "error_side": "source",
                "error_href": "/src/l.ics",
            },
            response={
                "status": missing_res.status,
                "cache_control": missing_res.header("Cache-Control"),
                "error_statuses": missing_statuses,
            },
            after={
                "src_exists": await _collection_exists(
                    multi_user_bridge, "/src/", headers=alice
                ),
                "src_members": await _member_map(
                    multi_user_bridge, "/src/", headers=alice
                ),
                "dest_exists": await _collection_exists(
                    multi_user_bridge, "/moved/", headers=alice
                ),
                "dest_members": {},
            },
        )
        == []
    )

    await _set_acl(
        multi_user_bridge,
        "/",
        [
            ("/principals/alice/", "grant", ("all",)),
            ("/principals/bob/", "grant", ("bind", "unbind")),
        ],
        headers=alice,
    )
    await _set_acl(
        multi_user_bridge,
        "/src/l.ics",
        [
            ("/principals/alice/", "grant", ("all",)),
            ("/principals/bob/", "grant", ("read",)),
        ],
        headers={**alice, "If": f"({child_tok})"},
    )
    bob_res = await multi_user_bridge.request(
        "MOVE",
        "/src/",
        headers={"Destination": "/moved/", "If": f"</src/l.ics> ({child_tok})", **bob},
    )
    bob_statuses, _ = _error_entries_from_207(bob_res.body)
    assert bob_statuses == {"/src/l.ics": 403}
    assert (
        evaluate_raw(
            "collection_move_semantics",
            policy=spec_policy,
            before={
                "src_members": {"l.ics": ev},
                "dest_exists": False,
                "dest_members": {},
            },
            operation={
                "descendant_error": True,
                "error_kind": "forbidden",
                "error_side": "source",
                "error_href": "/src/l.ics",
            },
            response={
                "status": bob_res.status,
                "cache_control": bob_res.header("Cache-Control"),
                "error_statuses": bob_statuses,
            },
            after={
                "src_exists": await _collection_exists(
                    multi_user_bridge, "/src/", headers=alice
                ),
                "src_members": await _member_map(
                    multi_user_bridge, "/src/", headers=alice
                ),
                "dest_exists": await _collection_exists(
                    multi_user_bridge, "/moved/", headers=alice
                ),
                "dest_members": {},
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-COPYMOVE-005")
async def test_i_copymove_005_ordinary_move_overwrite_resets_calendar_sync_token(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-COPYMOVE-005: MOVE of an ordinary collection over a calendar invalidates prior sync tokens."""
    assert (await bridge.request("MKCALENDAR", "/dst/")).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/dst/a.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-reset", "Reset"),
        )
    ).status == 201
    old_tok = await _get_sync_token(bridge, "/dst/")

    assert (await bridge.request("MKCOL", "/ord/")).status == 201
    await _set_dead_prop(bridge, "/ord/", "note", "plain")
    res = await bridge.request("MOVE", "/ord/", headers={"Destination": "/dst/"})
    assert (
        evaluate_raw(
            "collection_move_semantics",
            policy=spec_policy,
            before={
                "src_kind": "collection",
                "src_members": {},
                "src_dead_props": {f"{{{NS_X}}}note": "plain"},
                "dest_kind": "calendar",
            },
            operation={"overwrote": True, "expected_status": 204},
            response={
                "status": res.status,
                "cache_control": res.header("Cache-Control"),
            },
            after={
                "src_exists": await _collection_exists(bridge, "/ord/"),
                "dest_exists": await _collection_exists(bridge, "/dst/"),
                "dest_kind": await _collection_kind(bridge, "/dst/"),
                "dest_members": await _member_map(bridge, "/dst/"),
                "dest_dead_props": await _get_dead_props(bridge, "/dst/", ["note"]),
                "src_lock_moved": False,
            },
        )
        == []
    )

    assert (await bridge.request("MKCALENDAR", "/cal2/")).status == 201
    assert (
        await bridge.request("MOVE", "/cal2/", headers={"Destination": "/dst/"})
    ).status == 204
    stale = await bridge.request(
        "REPORT",
        "/dst/",
        headers={"Depth": "0", **XML_HEADERS},
        body=build_sync_collection_xml(old_tok),
    )
    assert stale.status == 403
    assert _extract_dav_error_tag(stale.body) == "{DAV:}valid-sync-token"


@pytest.mark.spec_invariant("I-COPYMOVE-004")
@pytest.mark.spec_invariant("I-COPYMOVE-005")
@pytest.mark.parametrize("method", ["COPY", "MOVE"])
@pytest.mark.parametrize(
    ("src_path", "headers", "expected_status"),
    [
        ("/src/", {}, 400),
        ("/src/", {"Destination": "http://remote.example/dst/"}, 502),
        ("/src/", {"Destination": "../dst/"}, 400),
        ("/src/", {"Destination": "/src/"}, 403),
        ("/src/", {"Destination": "/dst/", "Overwrite": "INVALID"}, 400),
        ("/missing/", {"Destination": "/dst/"}, 404),
    ],
    ids=[
        "missing-dest",
        "cross-origin",
        "dot-segment",
        "self",
        "bad-overwrite",
        "missing-src",
    ],
)
async def test_i_copymove_004_005_collection_errors_and_no_store(
    bridge: CalDavWireBridge,
    method: str,
    src_path: str,
    headers: dict[str, str],
    expected_status: int,
) -> None:
    """I-COPYMOVE-004/005: collection COPY/MOVE return exact error statuses with Cache-Control: no-store."""
    assert (await bridge.request("MKCALENDAR", "/src/")).status == 201
    resp = await bridge.request(method, src_path, headers=headers)
    assert resp.status == expected_status
    assert resp.header("Cache-Control") == "no-store"


@pytest.mark.spec_invariant("I-COPYMOVE-004")
@pytest.mark.spec_invariant("I-COPYMOVE-005")
@pytest.mark.parametrize("method", ["COPY", "MOVE"])
async def test_i_copymove_004_005_anonymous_and_unprivileged_non_owner_denied(
    multi_user_bridge: CalDavWireBridge, method: str
) -> None:
    """I-COPYMOVE-004/005: anonymous and unprivileged non-owners fail closed with 403 <D:need-privileges>."""
    alice = user_headers("alice")
    bob = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/src/", headers=alice)
    ).status == 201
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/dst/", headers=alice)
    ).status == 201

    anon = await multi_user_bridge.request(
        method, "/src/", headers={"Destination": "/out/"}
    )
    assert anon.status == 403
    assert anon.header("Cache-Control") == "no-store"
    assert _extract_dav_error_tag(anon.body) == "{DAV:}need-privileges"

    bob_resp = await multi_user_bridge.request(
        method, "/src/", headers={"Destination": "/dst/", **bob}
    )
    bob_miss = await multi_user_bridge.request(
        method, "/src/", headers={"Destination": "/no-such/", **bob}
    )
    assert bob_resp.status == bob_miss.status == 403
    assert bob_resp.body == bob_miss.body
    assert bob_resp.header("Cache-Control") == "no-store"
