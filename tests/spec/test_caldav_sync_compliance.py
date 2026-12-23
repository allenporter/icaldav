"""Live wire compliance suite for `I-SYNC-001` .. `I-SYNC-005` (RFC 6578).

Runs clean-room RFC 6578 invariants against `CalDavRouter` over real HTTP via
the zero-fixup `CalDavWireBridge` on both `memory` and `sqlite` backends.
"""

from __future__ import annotations

import pytest

from .caldav_bridge import (
    CalDavWireBridge,
    VerbatimMultiStatusEntry,
    parse_http_status_code,
    parse_multistatus_verbatim,
)
from .invariant_registry import evaluate_raw
from .oracle_policy import ICALDAV_SERVER_POLICY
from .wire_helpers import ICS_HEADERS
from .wire_helpers import get_sync_token as _propfind_sync_token
from .wire_helpers import make_ics as _make_ics


def _build_sync_body(
    sync_token: str = "",
    *,
    sync_level: str | None = "1",
    limit: int | None = None,
) -> bytes:
    token_xml = (
        f"<D:sync-token>{sync_token}</D:sync-token>"
        if sync_token
        else "<D:sync-token/>"
    )
    level_xml = (
        f"<D:sync-level>{sync_level}</D:sync-level>" if sync_level is not None else ""
    )
    limit_xml = (
        f"<D:limit><D:nresults>{limit}</D:nresults></D:limit>"
        if limit is not None
        else ""
    )
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:sync-collection xmlns:D="DAV:">'
        f"{token_xml}{level_xml}{limit_xml}"
        "<D:prop><D:getetag/></D:prop>"
        "</D:sync-collection>"
    ).encode()


def _entry_to_dict(entry: VerbatimMultiStatusEntry) -> dict[str, object]:
    propstat_statuses: list[str | None] = []
    for ps in entry.propstats:
        assert len(ps.statuses) == 1, f"Expected 1 status per propstat: {ps.statuses!r}"
        propstat_statuses.append(ps.statuses[0])
    return {
        "href": entry.href,
        "propstat_count": len(entry.propstats),
        "propstat_statuses": propstat_statuses,
        "direct_statuses": list(entry.statuses),
    }


async def test_i_sync_001_token_uri_and_propfind_consistency(
    bridge: CalDavWireBridge,
) -> None:
    """I-SYNC-001: sync-collection returns 207 with single valid URI token matching PROPFIND."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=_make_ics("u-a", "A")
        )
    ).status == 201

    pf_tok = await _propfind_sync_token(bridge, "/work/")
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_sync_body(),
    )
    assert rep.status == 207
    ms = parse_multistatus_verbatim(rep.body)

    assert (
        evaluate_raw(
            "sync_token_uri_and_property_consistency",
            policy=ICALDAV_SERVER_POLICY,
            response={
                "status": rep.status,
                "report_sync_tokens": list(ms.sync_tokens),
                "propfind_sync_token": pf_tok,
            },
        )
        == []
    )


async def test_i_sync_002_initial_sync_complete_unique_no_tombstones(
    bridge: CalDavWireBridge,
) -> None:
    """I-SYNC-002: initial sync returns every live member once and zero tombstones."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=_make_ics("u-a", "A")
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/b.ics", headers=ICS_HEADERS, body=_make_ics("u-b", "B")
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/work/old.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-old", "Old"),
        )
    ).status == 201
    assert (await bridge.request("DELETE", "/work/old.ics")).status in (200, 204)

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_sync_body(),
    )
    assert rep.status == 207
    ms = parse_multistatus_verbatim(rep.body)
    changed: list[str] = []
    removed: list[str] = []
    for entry in ms.entries:
        assert entry.href is not None
        if entry.propstats:
            if entry.statuses:
                raise AssertionError(
                    f"Changed entry {entry.href!r} MUST NOT have direct status: {entry.statuses!r}"
                )
            for ps in entry.propstats:
                assert (
                    len(ps.statuses) == 1
                    and parse_http_status_code(ps.statuses[0]) is not None
                )
            changed.append(entry.href)
        elif (
            len(entry.statuses) == 1
            and parse_http_status_code(entry.statuses[0]) == 404
        ):
            removed.append(entry.href)
        else:
            raise AssertionError(f"Malformed sync-collection entry: {entry!r}")

    assert (
        evaluate_raw(
            "sync_initial_complete_unique_no_tombstones",
            policy=ICALDAV_SERVER_POLICY,
            before={
                "live_hrefs": ["/work/a.ics", "/work/b.ics"],
                "deleted_hrefs": ["/work/old.ics"],
            },
            response={
                "status": rep.status,
                "changed_hrefs": changed,
                "removed_hrefs": removed,
            },
        )
        == []
    )


async def test_i_sync_003_incremental_delta_wire_shape_and_collapse(
    bridge: CalDavWireBridge,
) -> None:
    """I-SYNC-003: incremental delta uses direct 404 status (no propstat) and collapses multi-changes."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    for name, uid in (
        ("keep.ics", "u-keep"),
        ("mod.ics", "u-mod"),
        ("del.ics", "u-del"),
        ("re.ics", "u-re"),
    ):
        assert (
            await bridge.request(
                "PUT",
                f"/work/{name}",
                headers=ICS_HEADERS,
                body=_make_ics(uid, name),
            )
        ).status == 201

    init_rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_sync_body(),
    )
    assert init_rep.status == 207
    tok1 = parse_multistatus_verbatim(init_rep.body).sync_token
    assert tok1 is not None

    # Mutations after tok1:
    # 1. new.ics created
    assert (
        await bridge.request(
            "PUT",
            "/work/new.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-new", "New"),
        )
    ).status == 201
    # 2. mod.ics modified in place
    assert (
        await bridge.request(
            "PUT",
            "/work/mod.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-mod", "Modified"),
        )
    ).status in (200, 204)
    # 3. del.ics deleted
    assert (await bridge.request("DELETE", "/work/del.ics")).status in (200, 204)
    # 4. re.ics deleted then recreated -> MUST report as changed only (§3.5.1)
    assert (await bridge.request("DELETE", "/work/re.ics")).status in (200, 204)
    assert (
        await bridge.request(
            "PUT",
            "/work/re.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-re", "Recreated"),
        )
    ).status == 201
    # 5. eph.ics created then deleted -> MUST report as removed (§3.5.2)
    assert (
        await bridge.request(
            "PUT",
            "/work/eph.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-eph", "Ephemeral"),
        )
    ).status == 201
    assert (await bridge.request("DELETE", "/work/eph.ics")).status in (200, 204)

    delta_rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_sync_body(tok1),
    )
    assert delta_rep.status == 207
    ms = parse_multistatus_verbatim(delta_rep.body)

    assert (
        evaluate_raw(
            "sync_incremental_delta_wire_shape_and_collapse",
            policy=ICALDAV_SERVER_POLICY,
            before={
                "expected_changed": [
                    "/work/new.ics",
                    "/work/mod.ics",
                    "/work/re.ics",
                ],
                "expected_removed": ["/work/del.ics", "/work/eph.ics"],
            },
            response={
                "status": delta_rep.status,
                "entries": [_entry_to_dict(e) for e in ms.entries],
            },
        )
        == []
    )


@pytest.mark.parametrize(
    "bad_token",
    ["https://example.com/bogus-token", "data:,999999"],
    ids=["unrecognized-uri", "future-unissued-token"],
)
async def test_i_sync_004_invalid_sync_token_rejected(
    bridge: CalDavWireBridge, bad_token: str
) -> None:
    """I-SYNC-004: invalid/unissued sync-token MUST fail 403/409 with <DAV:valid-sync-token/>."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_sync_body(bad_token),
    )
    assert (
        evaluate_raw(
            "sync_token_validity_and_marshalling",
            policy=ICALDAV_SERVER_POLICY,
            operation={"kind": "invalid_token"},
            response={"status": rep.status, "body": rep.body},
        )
        == []
    )


async def test_i_sync_004_foreign_collection_sync_token_rejected(
    bridge: CalDavWireBridge,
) -> None:
    """I-SYNC-004: valid sync-token from /other/ sent to /work/ MUST fail with DAV:valid-sync-token."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/other/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=_make_ics("u-a", "A")
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT", "/other/x.ics", headers=ICS_HEADERS, body=_make_ics("u-x", "X")
        )
    ).status == 201

    other_rep = await bridge.request(
        "REPORT",
        "/other/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_sync_body(),
    )
    assert other_rep.status == 207
    other_token = parse_multistatus_verbatim(other_rep.body).sync_token
    assert other_token is not None

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_sync_body(other_token),
    )
    assert (
        evaluate_raw(
            "sync_token_validity_and_marshalling",
            policy=ICALDAV_SERVER_POLICY,
            operation={"kind": "invalid_token"},
            response={"status": rep.status, "body": rep.body},
        )
        == []
    )


async def test_i_sync_004_absent_depth_defaults_to_zero(
    bridge: CalDavWireBridge,
) -> None:
    """I-SYNC-004: omitted Depth header defaults to Depth: 0 and succeeds (207) with sync-level=1."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Content-Type": "application/xml"},
        body=_build_sync_body(sync_level="1"),
    )
    assert (
        evaluate_raw(
            "sync_token_validity_and_marshalling",
            policy=ICALDAV_SERVER_POLICY,
            operation={"kind": "marshalling", "sync_level": "1", "depth": None},
            response={"status": rep.status},
        )
        == []
    )


@pytest.mark.parametrize(
    ("sync_level", "depth"),
    [(None, "1"), ("1", "1"), ("infinity", "0")],
    ids=[
        "missing-sync-level",
        "depth-1-with-sync-level",
        "invalid-sync-level-infinity",
    ],
)
async def test_i_sync_004_invalid_marshalling_rejected_400(
    bridge: CalDavWireBridge, sync_level: str | None, depth: str
) -> None:
    """I-SYNC-004: invalid Depth or missing/invalid DAV:sync-level returns 400 under STRICT_REQUIRED."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": depth, "Content-Type": "application/xml"},
        body=_build_sync_body(sync_level=sync_level),
    )
    assert (
        evaluate_raw(
            "sync_token_validity_and_marshalling",
            policy=ICALDAV_SERVER_POLICY,
            operation={
                "kind": "marshalling",
                "sync_level": sync_level,
                "depth": depth,
            },
            response={"status": rep.status},
        )
        == []
    )


async def test_i_sync_005_exact_limit_boundary_not_truncated(
    bridge: CalDavWireBridge,
) -> None:
    """I-SYNC-005: when len(changes) == limit, response is NOT truncated (no 507)."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    expected = ["/work/a.ics", "/work/b.ics"]
    for idx, href in enumerate(expected):
        assert (
            await bridge.request(
                "PUT",
                href,
                headers=ICS_HEADERS,
                body=_make_ics(f"u-{idx}", f"E{idx}"),
            )
        ).status == 201

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_sync_body(limit=2),
    )
    assert rep.status == 207
    ms = parse_multistatus_verbatim(rep.body)
    collection_entries = [e for e in ms.entries if e.href == "/work/"]
    if collection_entries:
        raise AssertionError(
            f"Un-truncated exact-limit response must not contain collection entry: {collection_entries!r}"
        )
    members = [e.href for e in ms.entries]
    assert (
        evaluate_raw(
            "sync_limit_truncation_and_convergence",
            policy=ICALDAV_SERVER_POLICY,
            before={"collection_href": "/work/", "expected_hrefs": expected},
            operation={"limit": 2},
            response={
                "pages": [
                    {
                        "status": rep.status,
                        "member_hrefs": members,
                        "has_collection_507": False,
                        "sync_token": ms.sync_token,
                    }
                ]
            },
        )
        == []
    )


async def test_i_sync_005_limit_truncation_507_and_convergence(
    bridge: CalDavWireBridge,
) -> None:
    """I-SYNC-005: <DAV:limit><DAV:nresults> pagination signals 507 on truncated pages and converges."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    expected = ["/work/a.ics", "/work/b.ics", "/work/c.ics"]
    for idx, href in enumerate(expected):
        assert (
            await bridge.request(
                "PUT",
                href,
                headers=ICS_HEADERS,
                body=_make_ics(f"u-{idx}", f"E{idx}"),
            )
        ).status == 201

    pages: list[dict[str, object]] = []
    token = ""
    for _ in range(5):
        rep = await bridge.request(
            "REPORT",
            "/work/",
            headers={"Depth": "0", "Content-Type": "application/xml"},
            body=_build_sync_body(token, limit=2),
        )
        if rep.status != 207 and not pages:
            assert (
                evaluate_raw(
                    "sync_limit_truncation_and_convergence",
                    policy=ICALDAV_SERVER_POLICY,
                    before={
                        "collection_href": "/work/",
                        "expected_hrefs": expected,
                    },
                    operation={"limit": 2},
                    response={
                        "top_level_error": {"status": rep.status, "body": rep.body}
                    },
                )
                == []
            )
            return

        assert rep.status == 207
        ms = parse_multistatus_verbatim(rep.body)
        collection_entries = [e for e in ms.entries if e.href == "/work/"]
        has_507 = False
        for ce in collection_entries:
            if ce.propstats:
                raise AssertionError(
                    f"Collection 507 entry must not contain propstats: {ce!r}"
                )
            assert (
                len(ce.statuses) == 1 and parse_http_status_code(ce.statuses[0]) == 507
            )
            has_507 = True
        members = [e.href for e in ms.entries if e.href != "/work/"]
        pages.append(
            {
                "status": rep.status,
                "member_hrefs": members,
                "has_collection_507": has_507,
                "sync_token": ms.sync_token,
            }
        )
        if not has_507 or ms.sync_token is None or ms.sync_token == token:
            break
        token = ms.sync_token

    assert (
        evaluate_raw(
            "sync_limit_truncation_and_convergence",
            policy=ICALDAV_SERVER_POLICY,
            before={"collection_href": "/work/", "expected_hrefs": expected},
            operation={"limit": 2},
            response={"pages": pages},
        )
        == []
    )


def _assert_collection_507(entry: VerbatimMultiStatusEntry, has_507: bool) -> None:
    """Assert a unique, propstat-free direct 507 entry for the collection request-URI."""
    if has_507:
        raise AssertionError(f"Duplicate collection 507 entry: {entry!r}")
    if entry.propstats:
        raise AssertionError(
            f"Collection 507 entry must not contain propstats: {entry!r}"
        )
    assert len(entry.statuses) == 1 and parse_http_status_code(entry.statuses[0]) == 507


def _assert_changed_entry(entry: VerbatimMultiStatusEntry) -> None:
    """Assert a changed member entry has no direct status and valid propstat statuses."""
    if entry.statuses:
        raise AssertionError(
            f"Changed entry {entry.href!r} must not have direct status: {entry!r}"
        )
    for ps in entry.propstats:
        assert (
            len(ps.statuses) == 1 and parse_http_status_code(ps.statuses[0]) is not None
        )


def _classify_sync_page(
    body: bytes, collection_href: str
) -> tuple[list[str], list[str], bool, str | None]:
    """Extract changed hrefs, removed 404 hrefs, 507 flag, and sync_token strictly."""
    ms = parse_multistatus_verbatim(body)
    changed: list[str] = []
    removed: list[str] = []
    has_507 = False
    for entry in ms.entries:
        assert entry.href is not None
        if entry.href == collection_href:
            _assert_collection_507(entry, has_507)
            has_507 = True
        elif entry.propstats:
            _assert_changed_entry(entry)
            changed.append(entry.href)
        elif (
            len(entry.statuses) == 1
            and parse_http_status_code(entry.statuses[0]) == 404
        ):
            removed.append(entry.href)
        else:
            raise AssertionError(f"Malformed sync-collection entry: {entry!r}")
    return changed, removed, has_507, ms.sync_token


async def test_i_sync_005_delta_pagination_mixed_entries_non_alpha_order(
    bridge: CalDavWireBridge,
) -> None:
    """I-SYNC-005: paginated delta sync with non-alphabetical changed and deleted entries converges."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    for name, uid in (("z.ics", "u-z"), ("m.ics", "u-m"), ("a.ics", "u-a")):
        assert (
            await bridge.request(
                "PUT",
                f"/work/{name}",
                headers=ICS_HEADERS,
                body=_make_ics(uid, name),
            )
        ).status == 201

    init_rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=_build_sync_body(),
    )
    assert init_rep.status == 207
    token = parse_multistatus_verbatim(init_rep.body).sync_token
    assert token is not None

    # Non-alphabetical delta: modify z, delete m, create b
    assert (
        await bridge.request(
            "PUT",
            "/work/z.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-z", "updated"),
        )
    ).status in (200, 204)
    assert (await bridge.request("DELETE", "/work/m.ics")).status in (200, 204)
    assert (
        await bridge.request(
            "PUT",
            "/work/b.ics",
            headers=ICS_HEADERS,
            body=_make_ics("u-b", "new"),
        )
    ).status == 201

    pages: list[dict[str, object]] = []
    all_changed: list[str] = []
    all_removed: list[str] = []
    for _ in range(5):
        rep = await bridge.request(
            "REPORT",
            "/work/",
            headers={"Depth": "0", "Content-Type": "application/xml"},
            body=_build_sync_body(token, limit=2),
        )
        assert rep.status == 207
        changed, removed, has_507, next_token = _classify_sync_page(rep.body, "/work/")
        all_changed.extend(changed)
        all_removed.extend(removed)
        pages.append(
            {
                "status": rep.status,
                "member_hrefs": [*changed, *removed],
                "has_collection_507": has_507,
                "sync_token": next_token,
            }
        )
        if not has_507 or next_token is None or next_token == token:
            break
        token = next_token

    expected = ["/work/z.ics", "/work/m.ics", "/work/b.ics"]
    assert (
        evaluate_raw(
            "sync_limit_truncation_and_convergence",
            policy=ICALDAV_SERVER_POLICY,
            before={"collection_href": "/work/", "expected_hrefs": expected},
            operation={"limit": 2},
            response={"pages": pages},
        )
        == []
    )
    assert set(all_changed) == {"/work/z.ics", "/work/b.ics"}
    assert set(all_removed) == {"/work/m.ics"}
