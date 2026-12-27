"""Live wire compliance suite for core RFC 6578 `sync-collection` (`I-SYNC-001`..`005`, `009`)."""

from __future__ import annotations

import pytest

from .caldav_bridge import (
    CalDavWireBridge,
    VerbatimMultiStatusEntry,
    parse_http_status_code,
    parse_multistatus_verbatim,
)
from .invariant_registry import evaluate_raw
from .oracle_policy import PolicyConfig
from .wire_helpers import (
    ICS_HEADERS,
    XML_HEADERS,
    build_sync_body,
    get_sync_token,
    grant_bob_acl,
    make_ics,
    user_headers,
)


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


@pytest.mark.spec_invariant("I-SYNC-001")
async def test_i_sync_001_token_uri_and_propfind_consistency(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-001: sync-collection returns 207 with single valid URI token matching PROPFIND."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=make_ics("u-a", "A")
        )
    ).status == 201

    pf_tok = await get_sync_token(bridge, "/work/")
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=build_sync_body(),
    )
    assert rep.status == 207
    ms = parse_multistatus_verbatim(rep.body)

    assert (
        evaluate_raw(
            "sync_token_uri_and_property_consistency",
            policy=spec_policy,
            response={
                "status": rep.status,
                "report_sync_tokens": list(ms.sync_tokens),
                "propfind_sync_token": pf_tok,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-002")
async def test_i_sync_002_initial_sync_complete_unique_no_tombstones(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-002: initial sync returns every live member once and zero tombstones."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=make_ics("u-a", "A")
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/b.ics", headers=ICS_HEADERS, body=make_ics("u-b", "B")
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT",
            "/work/old.ics",
            headers=ICS_HEADERS,
            body=make_ics("u-old", "Old"),
        )
    ).status == 201
    assert (await bridge.request("DELETE", "/work/old.ics")).status in (200, 204)

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=build_sync_body(),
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
            policy=spec_policy,
            before={
                "live_hrefs": ["/work/a.ics", "/work/b.ics"],
            },
            response={
                "status": rep.status,
                "changed_hrefs": changed,
                "removed_hrefs": removed,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-003")
async def test_i_sync_003_incremental_delta_wire_shape_and_collapse(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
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
                body=make_ics(uid, name),
            )
        ).status == 201

    init_rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=build_sync_body(),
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
            body=make_ics("u-new", "New"),
        )
    ).status == 201
    # 2. mod.ics modified in place
    assert (
        await bridge.request(
            "PUT",
            "/work/mod.ics",
            headers=ICS_HEADERS,
            body=make_ics("u-mod", "Modified"),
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
            body=make_ics("u-re", "Recreated"),
        )
    ).status == 201
    # 5. eph.ics created then deleted -> MUST report as removed (§3.5.2)
    assert (
        await bridge.request(
            "PUT",
            "/work/eph.ics",
            headers=ICS_HEADERS,
            body=make_ics("u-eph", "Ephemeral"),
        )
    ).status == 201
    assert (await bridge.request("DELETE", "/work/eph.ics")).status in (200, 204)

    delta_rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=build_sync_body(tok1),
    )
    assert delta_rep.status == 207
    ms = parse_multistatus_verbatim(delta_rep.body)

    assert (
        evaluate_raw(
            "sync_incremental_delta_wire_shape_and_collapse",
            policy=spec_policy,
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


@pytest.mark.spec_invariant("I-SYNC-004")
@pytest.mark.parametrize(
    "bad_token",
    ["https://example.com/bogus-token", "data:,999999"],
    ids=["unrecognized-uri", "future-unissued-token"],
)
async def test_i_sync_004_invalid_sync_token_rejected(
    bridge: CalDavWireBridge,
    bad_token: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-004: invalid/unissued sync-token MUST fail 403/409 with <DAV:valid-sync-token/>."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=build_sync_body(bad_token),
    )
    assert (
        evaluate_raw(
            "sync_token_validity_and_marshalling",
            policy=spec_policy,
            operation={"kind": "invalid_token"},
            response={"status": rep.status, "body": rep.body},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-004")
async def test_i_sync_004_foreign_collection_sync_token_rejected(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-004: valid sync-token from /other/ sent to /work/ MUST fail with DAV:valid-sync-token."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    assert (await bridge.request("MKCALENDAR", "/other/")).status == 201
    assert (
        await bridge.request(
            "PUT", "/work/a.ics", headers=ICS_HEADERS, body=make_ics("u-a", "A")
        )
    ).status == 201
    assert (
        await bridge.request(
            "PUT", "/other/x.ics", headers=ICS_HEADERS, body=make_ics("u-x", "X")
        )
    ).status == 201

    other_rep = await bridge.request(
        "REPORT",
        "/other/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=build_sync_body(),
    )
    assert other_rep.status == 207
    other_token = parse_multistatus_verbatim(other_rep.body).sync_token
    assert other_token is not None

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=build_sync_body(other_token),
    )
    assert (
        evaluate_raw(
            "sync_token_validity_and_marshalling",
            policy=spec_policy,
            operation={"kind": "invalid_token"},
            response={"status": rep.status, "body": rep.body},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-004")
async def test_i_sync_004_absent_depth_defaults_to_zero(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-004: omitted Depth header defaults to Depth: 0 and succeeds (207) with sync-level=1."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Content-Type": "application/xml"},
        body=build_sync_body(sync_level="1"),
    )
    assert (
        evaluate_raw(
            "sync_token_validity_and_marshalling",
            policy=spec_policy,
            operation={"kind": "marshalling", "sync_level": "1", "depth": None},
            response={"status": rep.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-004")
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
    bridge: CalDavWireBridge,
    sync_level: str | None,
    depth: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-004: invalid Depth or missing/invalid DAV:sync-level returns 400 under STRICT_REQUIRED."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": depth, "Content-Type": "application/xml"},
        body=build_sync_body(sync_level=sync_level),
    )
    assert (
        evaluate_raw(
            "sync_token_validity_and_marshalling",
            policy=spec_policy,
            operation={
                "kind": "marshalling",
                "sync_level": sync_level,
                "depth": depth,
            },
            response={"status": rep.status},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-005")
async def test_i_sync_005_exact_limit_boundary_not_truncated(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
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
                body=make_ics(f"u-{idx}", f"E{idx}"),
            )
        ).status == 201

    rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=build_sync_body(limit=2),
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
            policy=spec_policy,
            before={"expected_hrefs": expected},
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


@pytest.mark.spec_invariant("I-SYNC-005")
async def test_i_sync_005_limit_truncation_507_and_convergence(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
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
                body=make_ics(f"u-{idx}", f"E{idx}"),
            )
        ).status == 201

    pages: list[dict[str, object]] = []
    token = ""
    for _ in range(5):
        rep = await bridge.request(
            "REPORT",
            "/work/",
            headers={"Depth": "0", "Content-Type": "application/xml"},
            body=build_sync_body(token, limit=2),
        )
        if rep.status != 207 and not pages:
            assert (
                evaluate_raw(
                    "sync_limit_truncation_and_convergence",
                    policy=spec_policy,
                    before={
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
            policy=spec_policy,
            before={"expected_hrefs": expected},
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


@pytest.mark.spec_invariant("I-SYNC-005")
async def test_i_sync_005_delta_pagination_mixed_entries_non_alpha_order(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-005: paginated delta sync with non-alphabetical changed and deleted entries converges."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    for name, uid in (("z.ics", "u-z"), ("m.ics", "u-m"), ("a.ics", "u-a")):
        assert (
            await bridge.request(
                "PUT",
                f"/work/{name}",
                headers=ICS_HEADERS,
                body=make_ics(uid, name),
            )
        ).status == 201

    init_rep = await bridge.request(
        "REPORT",
        "/work/",
        headers={"Depth": "0", "Content-Type": "application/xml"},
        body=build_sync_body(),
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
            body=make_ics("u-z", "updated"),
        )
    ).status in (200, 204)
    assert (await bridge.request("DELETE", "/work/m.ics")).status in (200, 204)
    assert (
        await bridge.request(
            "PUT",
            "/work/b.ics",
            headers=ICS_HEADERS,
            body=make_ics("u-b", "new"),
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
            body=build_sync_body(token, limit=2),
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
            policy=spec_policy,
            before={"expected_hrefs": expected},
            operation={"limit": 2},
            response={"pages": pages},
        )
        == []
    )
    assert set(all_changed) == {"/work/z.ics", "/work/b.ics"}
    assert set(all_removed) == {"/work/m.ics"}


def _sync_propstat_entries(body: bytes) -> list[dict[str, object]]:
    ms = parse_multistatus_verbatim(body)
    entries: list[dict[str, object]] = []
    for entry in ms.entries:
        ok_props: dict[str, str] = {}
        duplicate_ok_props: list[str] = []
        forbidden_props: list[str] = []
        not_found_props: list[str] = []
        other_statuses: list[int | None] = []
        for ps in entry.propstats:
            code = parse_http_status_code(ps.status)
            if code == 200:
                for prop in ps.props:
                    if prop.tag in ok_props:
                        duplicate_ok_props.append(prop.tag)
                    else:
                        ok_props[prop.tag] = prop.text
            elif code == 403:
                forbidden_props.extend(prop.tag for prop in ps.props)
            elif code == 404:
                not_found_props.extend(prop.tag for prop in ps.props)
            else:
                other_statuses.append(code)
        entries.append(
            {
                "href": entry.href,
                "propstat_count": len(entry.propstats),
                "ok_props": ok_props,
                "duplicate_ok_props": duplicate_ok_props,
                "forbidden_props": forbidden_props,
                "not_found_props": not_found_props,
                "other_propstat_statuses": other_statuses,
                "direct_statuses": list(entry.statuses),
            }
        )
    return entries


@pytest.mark.spec_invariant("I-SYNC-009")
async def test_i_sync_009_requested_props_selection_live_dead_missing_and_empty(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-009: sync-collection honors requested props, 404 propstats, partial calendar-data, and empty prop."""
    assert (await bridge.request("MKCALENDAR", "/work/")).status == 201
    ev_ics = make_ics("u-ev", "EventProp")
    del_ics = make_ics("u-del", "GoneProp")
    assert (
        await bridge.request("PUT", "/work/ev.ics", headers=ICS_HEADERS, body=ev_ics)
    ).status == 201
    assert (
        await bridge.request("PUT", "/work/del.ics", headers=ICS_HEADERS, body=del_ics)
    ).status == 201
    get_ev = await bridge.request("GET", "/work/ev.ics")
    assert get_ev.status == 200
    ev_etag = get_ev.header("ETag")
    assert ev_etag is not None
    assert (
        await bridge.request(
            "PROPPATCH",
            "/work/ev.ics",
            headers=XML_HEADERS,
            body=(
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example">'
                b"<D:set><D:prop><X:note>blue</X:note></D:prop></D:set>"
                b"</D:propertyupdate>"
            ),
        )
    ).status == 207

    # 1. DAV:getetag only -> MUST NOT emit unsolicited CALDAV:calendar-data
    etag_only = await bridge.request(
        "REPORT",
        "/work/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=build_sync_body(props_xml="<D:getetag/>"),
    )
    assert etag_only.status == 207
    tok1 = parse_multistatus_verbatim(etag_only.body).sync_token
    assert tok1 is not None
    assert (
        evaluate_raw(
            "sync_collection_requested_props",
            policy=spec_policy,
            operation={
                "expected_changed": [
                    {
                        "href": "/work/ev.ics",
                        "expected_200_props": {"{DAV:}getetag": ev_etag},
                        "expected_403_props": [],
                        "expected_404_props": [],
                    },
                    {
                        "href": "/work/del.ics",
                        "expected_200_props": {
                            "{DAV:}getetag": (
                                await bridge.request("GET", "/work/del.ics")
                            ).header("ETag")
                        },
                        "expected_403_props": [],
                        "expected_404_props": [],
                    },
                ],
                "expected_removed": [],
            },
            response={
                "status": etag_only.status,
                "sync_token": tok1,
                "entries": _sync_propstat_entries(etag_only.body),
            },
        )
        == []
    )

    assert (await bridge.request("DELETE", "/work/del.ics")).status in (200, 204)

    # 2. CALDAV:calendar-data only (with partial retrieval) -> MUST NOT emit DAV:getetag
    cal_only = await bridge.request(
        "REPORT",
        "/work/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=build_sync_body(
            props_xml=(
                '<C:calendar-data><C:comp name="VCALENDAR">'
                '<C:comp name="VEVENT"><C:prop name="UID"/></C:comp>'
                "</C:comp></C:calendar-data>"
            )
        ),
    )
    assert cal_only.status == 207
    cal_entries = _sync_propstat_entries(cal_only.body)
    assert len(cal_entries) == 1
    cal_ok = cal_entries[0]["ok_props"]
    assert isinstance(cal_ok, dict)
    cal_text = cal_ok.get("{urn:ietf:params:xml:ns:caldav}calendar-data", "")
    assert "UID:u-ev" in cal_text and "SUMMARY:" not in cal_text
    assert (
        evaluate_raw(
            "sync_collection_requested_props",
            policy=spec_policy,
            operation={
                "expected_changed": [
                    {
                        "href": "/work/ev.ics",
                        "expected_200_props": {
                            "{urn:ietf:params:xml:ns:caldav}calendar-data": cal_text
                        },
                        "expected_403_props": [],
                        "expected_404_props": [],
                    }
                ],
                "expected_removed": [],
            },
            response={
                "status": cal_only.status,
                "sync_token": parse_multistatus_verbatim(cal_only.body).sync_token,
                "entries": cal_entries,
            },
        )
        == []
    )

    # 3. Delta sync with duplicate + dead + missing props alongside direct 404 tombstone
    assert (
        await bridge.request(
            "PUT",
            "/work/ev.ics",
            headers=ICS_HEADERS,
            body=make_ics("u-ev", "EventPropV2"),
        )
    ).status in (200, 204)
    ev2_etag = (await bridge.request("GET", "/work/ev.ics")).header("ETag")
    assert ev2_etag is not None
    mixed_delta = await bridge.request(
        "REPORT",
        "/work/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=build_sync_body(
            tok1,
            props_xml="<D:getetag/><D:getetag/><X:note/><D:displayname/><X:missing/>",
        ),
    )
    assert mixed_delta.status == 207
    assert (
        evaluate_raw(
            "sync_collection_requested_props",
            policy=spec_policy,
            operation={
                "expected_changed": [
                    {
                        "href": "/work/ev.ics",
                        "expected_200_props": {
                            "{DAV:}getetag": ev2_etag,
                            "{urn:example}note": "blue",
                        },
                        "expected_403_props": [],
                        "expected_404_props": [
                            "{DAV:}displayname",
                            "{urn:example}missing",
                        ],
                    }
                ],
                "expected_removed": ["/work/del.ics"],
            },
            response={
                "status": mixed_delta.status,
                "sync_token": parse_multistatus_verbatim(mixed_delta.body).sync_token,
                "entries": _sync_propstat_entries(mixed_delta.body),
            },
        )
        == []
    )

    # 4. Missing-only props and empty <D:prop/> both emit >=1 propstat and zero unsolicited props
    missing_only = await bridge.request(
        "REPORT",
        "/work/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=build_sync_body(props_xml="<X:missing/>"),
    )
    empty_prop = await bridge.request(
        "REPORT",
        "/work/",
        headers={**XML_HEADERS, "Depth": "0"},
        body=build_sync_body(props_xml=""),
    )
    assert (
        evaluate_raw(
            "sync_collection_requested_props",
            policy=spec_policy,
            operation={
                "expected_changed": [
                    {
                        "href": "/work/ev.ics",
                        "expected_200_props": {},
                        "expected_403_props": [],
                        "expected_404_props": ["{urn:example}missing"],
                    }
                ],
                "expected_removed": [],
            },
            response={
                "status": missing_only.status,
                "sync_token": parse_multistatus_verbatim(missing_only.body).sync_token,
                "entries": _sync_propstat_entries(missing_only.body),
            },
        )
        == []
    )
    assert (
        evaluate_raw(
            "sync_collection_requested_props",
            policy=spec_policy,
            operation={
                "expected_changed": [
                    {
                        "href": "/work/ev.ics",
                        "expected_200_props": {},
                        "expected_403_props": [],
                        "expected_404_props": [],
                    }
                ],
                "expected_removed": [],
            },
            response={
                "status": empty_prop.status,
                "sync_token": parse_multistatus_verbatim(empty_prop.body).sync_token,
                "entries": _sync_propstat_entries(empty_prop.body),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-009")
async def test_i_sync_009_restricted_prop_403_propstat_and_malformed_prop_400(
    multi_user_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-009: unauthorized DAV:acl emits 403 propstat without hiding member sync; invalid prop returns 400."""
    alice_hdr = user_headers("alice")
    bob_hdr = user_headers("bob")
    assert (
        await multi_user_bridge.request("MKCALENDAR", "/work/", headers=alice_hdr)
    ).status == 201
    for href, uid in (("/work/pub.ics", "u-pub"), ("/work/priv.ics", "u-priv")):
        assert (
            await multi_user_bridge.request(
                "PUT",
                href,
                headers={**alice_hdr, **ICS_HEADERS},
                body=make_ics(uid, uid),
            )
        ).status == 201
    assert (
        await multi_user_bridge.request(
            "ACL", "/work/", headers=alice_hdr, body=grant_bob_acl("read", "read-acl")
        )
    ).status == 200
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/work/pub.ics",
            headers=alice_hdr,
            body=grant_bob_acl("read", "read-acl"),
        )
    ).status == 200
    assert (
        await multi_user_bridge.request(
            "ACL", "/work/priv.ics", headers=alice_hdr, body=grant_bob_acl("read")
        )
    ).status == 200

    rep = await multi_user_bridge.request(
        "REPORT",
        "/work/",
        headers={**bob_hdr, **XML_HEADERS, "Depth": "0"},
        body=build_sync_body(props_xml="<D:getetag/><D:acl/>"),
    )
    assert rep.status == 207
    entries = _sync_propstat_entries(rep.body)
    by_href = {e["href"]: e for e in entries}
    pub_acl = by_href["/work/pub.ics"]["ok_props"]
    assert isinstance(pub_acl, dict) and "{DAV:}acl" in pub_acl
    pub_etag = (
        await multi_user_bridge.request("GET", "/work/pub.ics", headers=bob_hdr)
    ).header("ETag")
    priv_etag = (
        await multi_user_bridge.request("GET", "/work/priv.ics", headers=bob_hdr)
    ).header("ETag")
    assert (
        evaluate_raw(
            "sync_collection_requested_props",
            policy=spec_policy,
            operation={
                "expected_changed": [
                    {
                        "href": "/work/pub.ics",
                        "expected_200_props": {
                            "{DAV:}getetag": pub_etag,
                            "{DAV:}acl": pub_acl["{DAV:}acl"],
                        },
                        "expected_403_props": [],
                        "expected_404_props": [],
                    },
                    {
                        "href": "/work/priv.ics",
                        "expected_200_props": {"{DAV:}getetag": priv_etag},
                        "expected_403_props": ["{DAV:}acl"],
                        "expected_404_props": [],
                    },
                ],
                "expected_removed": [],
            },
            response={
                "status": rep.status,
                "sync_token": parse_multistatus_verbatim(rep.body).sync_token,
                "entries": entries,
            },
        )
        == []
    )

    for bad_props in ("text<D:getetag/>", "<D:getetag>unexpected</D:getetag>"):
        bad_rep = await multi_user_bridge.request(
            "REPORT",
            "/work/",
            headers={**alice_hdr, **XML_HEADERS, "Depth": "0"},
            body=build_sync_body(props_xml=bad_props),
        )
        assert bad_rep.status == 400
