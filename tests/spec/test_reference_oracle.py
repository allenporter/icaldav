"""Self-verification and property-based fuzz tests for `ReferenceCalDavOracle`.

Proves that `ReferenceCalDavOracle` itself satisfies all 17 applicable clean-room
RFC invariants in `INVARIANT_REGISTRY` across multiple `PolicyConfig` modes,
pagination + concurrent writes, edge cases, and randomized multi-step histories.
"""

from __future__ import annotations

import random

import pytest

from .invariant_registry import evaluate_raw
from .oracle_policy import (
    CopyDeadPropertiesMode,
    DeleteMissingIfMatchMode,
    IdenticalPutEtagMode,
    MemberProppatchEtagMode,
    MultigetOutOfScopeMode,
    PolicyConfig,
    PutEtagMode,
    policy_from_modes,
)
from .reference_oracle import OracleAce, ReferenceCalDavOracle


def _ics(uid: str, rev: int) -> bytes:
    return (
        f"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n"
        f"UID:{uid}\r\nSUMMARY:Rev-{rev}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    ).encode()


def _dav_error_xml(tag: str | None) -> str:
    if not tag:
        return ""
    ns, local = tag[1:].split("}", 1)
    return f'<D:error xmlns:D="DAV:" xmlns:E="{ns}"><E:{local}/></D:error>'


def _live_map(
    oracle: ReferenceCalDavOracle, col: str, slots: list[str]
) -> dict[str, str]:
    return {
        f"{col}{s}": g.etag
        for s in slots
        if (g := oracle.get(col, f"{col}{s}")).status == 200 and g.etag is not None
    }


def _replay_sync_to_convergence(
    oracle: ReferenceCalDavOracle,
    col: str,
    start_token: str | None,
    start_state: dict[str, str],
    limit: int | None,
) -> tuple[dict[str, str], str]:
    state = dict(start_state)
    cur_tok = start_token
    for _ in range(30):
        page = oracle.sync_collection(col, cur_tok, limit=limit)
        assert page.status == 207 and page.sync_token is not None
        for entry in page.entries:
            if entry.status == 200:
                assert entry.etag is not None
                state[entry.href] = entry.etag
            else:
                state.pop(entry.href, None)
        cur_tok = page.sync_token
        if not page.truncated:
            return state, cur_tok
    raise AssertionError("Paginated sync did not terminate")


def test_oracle_satisfies_all_precond_invariants_across_policies() -> None:
    """Oracle obeys I-PRECOND-001..005 under both default and alternative policies."""
    for pol in [
        PolicyConfig(),
        policy_from_modes(
            {
                "identical_put_etag_mode": IdenticalPutEtagMode.MAY_ROTATE.value,
                "put_etag_mode": PutEtagMode.OMIT_ALLOWED.value,
                "delete_missing_if_match_mode": DeleteMissingIfMatchMode.RETURN_404.value,
            }
        ),
    ]:
        oracle = ReferenceCalDavOracle(policy=pol)
        assert oracle.mkcalendar("/w/").status == 201
        b1, b2 = _ics("u1", 1), _ics("u1", 2)
        r1 = oracle.put("/w/", "/w/a.ics", b1, uid="u1")
        g1 = oracle.get("/w/", "/w/a.ics")

        # I-PRECOND-001 & I-PRECOND-003
        assert (
            evaluate_raw(
                "precond_strong_etag_and_getetag_consistency",
                policy=pol,
                response={"get_etag": g1.etag, "propfind_getetag": g1.etag},
            )
            == []
        )
        assert (
            evaluate_raw(
                "precond_put_etag_octet_equality",
                policy=pol,
                operation={"method": "PUT", "request_body": b1},
                response={"status": r1.status, "put_etag": r1.etag},
                after={"body": g1.body, "etag": g1.etag},
            )
            == []
        )

        # I-PRECOND-002: identical-body PUT and different-body PUT
        assert oracle.put("/w/", "/w/a.ics", b1, uid="u1").status == 204
        g_same = oracle.get("/w/", "/w/a.ics")
        assert (
            evaluate_raw(
                "precond_etag_not_reused_for_different_body",
                policy=pol,
                before={"body": b1, "etag": g1.etag},
                operation={"in_place": True},
                after={"body": g_same.body, "etag": g_same.etag},
            )
            == []
        )
        assert oracle.put("/w/", "/w/a.ics", b2, uid="u1").status == 204
        g_diff = oracle.get("/w/", "/w/a.ics")
        assert (
            evaluate_raw(
                "precond_etag_not_reused_for_different_body",
                policy=pol,
                before={"body": b1, "etag": g_same.etag},
                operation={"in_place": True},
                after={"body": g_diff.body, "etag": g_diff.etag},
            )
            == []
        )

        # I-PRECOND-004: If-None-Match: "<etag>" (RFC 9110 §13.1.2), stale If-Match, and missing DELETE
        tok_before = oracle.current_sync_token("/w/")
        r_inm = oracle.put("/w/", "/w/a.ics", b1, uid="u1", if_none_match=g_diff.etag)
        assert (
            evaluate_raw(
                "precond_failed_condition_returns_412_and_preserves_state",
                policy=pol,
                before={
                    "exists": True,
                    "body": b2,
                    "etag": g_diff.etag,
                    "sync_token": tok_before,
                },
                operation={"method": "PUT", "header": "If-None-Match"},
                response={"status": r_inm.status},
                after={
                    "exists": True,
                    "body": oracle.get("/w/", "/w/a.ics").body,
                    "etag": oracle.get("/w/", "/w/a.ics").etag,
                    "sync_token": oracle.current_sync_token("/w/"),
                },
            )
            == []
        )
        r_del_miss = oracle.delete("/w/", "/w/missing.ics", if_match='"stale"')
        assert (
            evaluate_raw(
                "precond_failed_condition_returns_412_and_preserves_state",
                policy=pol,
                before={"exists": False, "body": None, "etag": None},
                operation={"method": "DELETE", "header": "If-Match"},
                response={"status": r_del_miss.status},
                after={"exists": False, "body": None, "etag": None},
            )
            == []
        )

        # I-PRECOND-005: CALDAV:no-uid-conflict on PUT preserves collection
        r_uid = oracle.put("/w/", "/w/dup.ics", _ics("u1", 9), uid="u1")
        g_after_uid = oracle.get("/w/", "/w/a.ics")
        assert (
            evaluate_raw(
                "precond_caldav_domain_rejection_preserves_collection",
                policy=pol,
                before={
                    "resources": {"/w/a.ics": [g_diff.etag, b2]},
                    "sync_token": tok_before,
                },
                operation={
                    "expected_error_tag": "{urn:ietf:params:xml:ns:caldav}no-uid-conflict"
                },
                response={
                    "status": r_uid.status,
                    "body": _dav_error_xml(r_uid.error_tag),
                },
                after={
                    "resources": {"/w/a.ics": [g_after_uid.etag, g_after_uid.body]},
                    "sync_token": oracle.current_sync_token("/w/"),
                },
            )
            == []
        )


def test_oracle_satisfies_all_sync_and_multiget_invariants() -> None:
    """Oracle obeys I-SYNC-001..005 and I-QUERY-001..002."""
    pol = PolicyConfig()
    oracle = ReferenceCalDavOracle(policy=pol)
    assert oracle.mkcalendar("/a/").status == 201
    assert oracle.mkcalendar("/b/").status == 201
    assert oracle.put("/a/", "/a/1.ics", _ics("u1", 1), uid="u1").status == 201
    assert oracle.put("/a/", "/a/2.ics", _ics("u2", 1), uid="u2").status == 201
    assert oracle.put("/a/", "/a/3.ics", _ics("u3", 1), uid="u3").status == 201

    # I-SYNC-001 & I-SYNC-002: initial sync
    init = oracle.sync_collection("/a/", "")
    assert (
        evaluate_raw(
            "sync_token_uri_and_property_consistency",
            policy=pol,
            response={
                "status": init.status,
                "propfind_sync_token": oracle.current_sync_token("/a/"),
                "report_sync_tokens": [init.sync_token],
            },
        )
        == []
    )
    assert (
        evaluate_raw(
            "sync_initial_complete_unique_no_tombstones",
            policy=pol,
            before={"live_hrefs": ["/a/1.ics", "/a/2.ics", "/a/3.ics"]},
            response={
                "status": init.status,
                "changed_hrefs": [e.href for e in init.entries if e.status == 200],
                "removed_hrefs": [e.href for e in init.entries if e.status == 404],
            },
        )
        == []
    )

    # I-SYNC-003: incremental collapse (update + delete)
    assert oracle.put("/a/", "/a/1.ics", _ics("u1", 2), uid="u1").status == 204
    assert oracle.delete("/a/", "/a/2.ics").status == 204
    inc = oracle.sync_collection("/a/", init.sync_token)
    assert (
        evaluate_raw(
            "sync_incremental_delta_wire_shape_and_collapse",
            policy=pol,
            before={
                "expected_changed": ["/a/1.ics"],
                "expected_removed": ["/a/2.ics"],
            },
            response={
                "status": inc.status,
                "entries": [
                    {
                        "href": e.href,
                        "propstat_count": 1 if e.status == 200 else 0,
                        "direct_statuses": (
                            [] if e.status == 200 else ["HTTP/1.1 404 Not Found"]
                        ),
                    }
                    for e in inc.entries
                ],
            },
        )
        == []
    )

    # I-SYNC-004: invalid / foreign / forged tokens rejected with 403 + DAV:valid-sync-token
    for bad_tok in [
        "not-a-token",
        oracle.current_sync_token("/b/"),
        "urn:oracle:sync:c1:r9999",
        "urn:oracle:sync:c1:p9999",
    ]:
        bad = oracle.sync_collection("/a/", bad_tok)
        assert (
            evaluate_raw(
                "sync_token_validity_and_marshalling",
                policy=pol,
                operation={"kind": "invalid_token"},
                response={"status": bad.status, "body": _dav_error_xml(bad.error_tag)},
            )
            == []
        )

    # I-SYNC-005: paginated initial sync converges with limit=1
    pages = []
    cur: str | None = None
    for _ in range(5):
        pg = oracle.sync_collection("/a/", cur, limit=1)
        pages.append(
            {
                "status": pg.status,
                "sync_token": pg.sync_token,
                "member_hrefs": [e.href for e in pg.entries],
                "has_collection_507": pg.truncated,
            }
        )
        cur = pg.sync_token
        if not pg.truncated:
            break
    assert (
        evaluate_raw(
            "sync_limit_truncation_and_convergence",
            policy=pol,
            before={
                "collection_href": "/a/",
                "expected_hrefs": ["/a/1.ics", "/a/3.ics"],
            },
            operation={"limit": 1},
            response={"pages": pages},
        )
        == []
    )

    # I-QUERY-001 & I-QUERY-002: multiget deduplication & out-of-scope policy
    for mode in (MultigetOutOfScopeMode.RETURN_404, MultigetOutOfScopeMode.RETURN_403):
        p_mg = policy_from_modes({"multiget_out_of_scope_mode": mode.value})
        o_mg = ReferenceCalDavOracle(policy=p_mg)
        assert o_mg.mkcalendar("/a/").status == 201
        assert o_mg.put("/a/", "/a/1.ics", _ics("u1", 1), uid="u1").status == 201
        mg = o_mg.multiget(
            "/a/", ["/a/1.ics", "/a/1.ics", "/a/missing.ics", "/b/other.ics"]
        )
        assert mg is not None
        assert (
            evaluate_raw(
                "query_multiget_scoping_and_error_format",
                policy=p_mg,
                operation={
                    "valid_hrefs": ["/a/1.ics"],
                    "missing_hrefs": ["/a/missing.ics"],
                    "out_of_scope_hrefs": ["/b/other.ics"],
                },
                response={
                    "status": 207,
                    "entries": [
                        {
                            "href": e.href,
                            "propstat_count": 1 if e.status == 200 else 0,
                            "direct_statuses": (
                                []
                                if e.status == 200
                                else [
                                    f"HTTP/1.1 {e.status} "
                                    f"{'Not Found' if e.status == 404 else 'Forbidden'}"
                                ]
                            ),
                        }
                        for e in mg
                    ],
                },
            )
            == []
        )
        assert (
            evaluate_raw(
                "query_multiget_depth_and_prop_projection",
                policy=p_mg,
                operation={
                    "requested_hrefs": ["/a/1.ics"],
                    "requested_props": ["{DAV:}getetag"],
                },
                response={
                    "status": 207,
                    "entries": [
                        {
                            "href": mg[0].href,
                            "ok_props": {"{DAV:}getetag": mg[0].etag},
                            "non_200_propstat_count": 0,
                            "direct_statuses": [],
                        }
                    ],
                },
            )
            == []
        )


def test_oracle_satisfies_proppatch_and_copymove_invariants_across_policies() -> None:
    """Oracle obeys I-PROPPATCH-001..002 and I-COPYMOVE-001..003 across policies."""
    for pol in [
        PolicyConfig(),
        policy_from_modes(
            {
                "member_proppatch_etag_mode": MemberProppatchEtagMode.MAY_CHANGE.value,
                "copy_dead_properties_mode": CopyDeadPropertiesMode.MAY_OMIT.value,
            }
        ),
    ]:
        oracle = ReferenceCalDavOracle(policy=pol)
        assert oracle.mkcalendar("/a/").status == 201
        assert oracle.mkcalendar("/b/").status == 201
        b1 = _ics("u1", 1)
        assert oracle.put("/a/", "/a/1.ics", b1, uid="u1").status == 201
        etag_before = oracle.get("/a/", "/a/1.ics").etag
        tok_a = oracle.current_sync_token("/a/")

        # Collection PROPPATCH -> empty member sync delta (I-PROPPATCH-002)
        assert oracle.proppatch("/a/", None, [("set", "{urn:x}c", "v")]).status == 207
        col_sync = oracle.sync_collection("/a/", tok_a)
        assert (
            evaluate_raw(
                "proppatch_persistence_and_etag_sync",
                policy=pol,
                operation={"kind": "collection_sync_delta"},
                after={
                    "sync_status": col_sync.status,
                    "sync_reported_hrefs": [e.href for e in col_sync.entries],
                },
            )
            == []
        )

        # Document-order PROPPATCH + atomic rollback (I-PROPPATCH-001) + ETag/sync (I-PROPPATCH-002)
        pp = oracle.proppatch(
            "/a/",
            "/a/1.ics",
            [
                ("set", "{urn:x}k", "v1"),
                ("remove", "{urn:x}k", ""),
                ("set", "{urn:x}k", "v2"),
            ],
        )
        assert (
            evaluate_raw(
                "proppatch_atomicity_and_ordering",
                policy=pol,
                operation={
                    "kind": "success_state",
                    "expected_props": ["{urn:x}k"],
                    "expected_dead_props": {"{urn:x}k": "v2"},
                },
                response={"status": pp.status, "prop_statuses": pp.prop_statuses},
                after={"dead_props": oracle.dead_props("/a/", "/a/1.ics")},
            )
            == []
        )
        pp_fail = oracle.proppatch(
            "/a/",
            "/a/1.ics",
            [("set", "{urn:x}k", "mutated"), ("set", "{DAV:}getetag", "bad")],
        )
        assert (
            evaluate_raw(
                "proppatch_atomicity_and_ordering",
                policy=pol,
                before={"dead_props": {"{urn:x}k": "v2"}},
                operation={
                    "kind": "atomic_failure",
                    "failed_props": ["{DAV:}getetag"],
                    "sibling_props": ["{urn:x}k"],
                },
                response={
                    "status": pp_fail.status,
                    "prop_statuses": pp_fail.prop_statuses,
                },
                after={"dead_props": oracle.dead_props("/a/", "/a/1.ics")},
            )
            == []
        )
        sync_after_pp = oracle.sync_collection("/a/", tok_a)
        assert (
            evaluate_raw(
                "proppatch_persistence_and_etag_sync",
                policy=pol,
                before={"etag": etag_before},
                operation={"kind": "member_etag_sync", "member_href": "/a/1.ics"},
                after={
                    "etag": oracle.get("/a/", "/a/1.ics").etag,
                    "sync_reported_hrefs": [e.href for e in sync_after_pp.entries],
                },
            )
            == []
        )

        # I-COPYMOVE-001 (Overwrite:F -> 412), I-COPYMOVE-002 (COPY & MOVE), I-COPYMOVE-003 (no-uid-conflict)
        tok_a2 = oracle.current_sync_token("/a/")
        tok_b = oracle.current_sync_token("/b/")
        assert oracle.copy("/a/", "/a/1.ics", "/b/", "/b/1.ics").status == 201
        sa = oracle.sync_collection("/a/", tok_a2)
        sb = oracle.sync_collection("/b/", tok_b)
        assert (
            evaluate_raw(
                "copymove_state_props_and_sync",
                policy=pol,
                before={"src_body": b1, "src_dead_props": {"{urn:x}k": "v2"}},
                operation={
                    "method": "COPY",
                    "overwrote": False,
                    "src_href": "/a/1.ics",
                    "dest_href": "/b/1.ics",
                },
                after={
                    "src_exists": oracle.get("/a/", "/a/1.ics").status == 200,
                    "src_body": oracle.get("/a/", "/a/1.ics").body,
                    "dest_exists": oracle.get("/b/", "/b/1.ics").status == 200,
                    "dest_body": oracle.get("/b/", "/b/1.ics").body,
                    "dest_etag": oracle.get("/b/", "/b/1.ics").etag,
                    "dest_dead_props": oracle.dead_props("/b/", "/b/1.ics"),
                    "src_sync_changed": [e.href for e in sa.entries if e.status == 200],
                    "src_sync_removed": [e.href for e in sa.entries if e.status == 404],
                    "dest_sync_changed": [
                        e.href for e in sb.entries if e.status == 200
                    ],
                    "dest_sync_removed": [
                        e.href for e in sb.entries if e.status == 404
                    ],
                },
            )
            == []
        )
        r_412 = oracle.copy("/a/", "/a/1.ics", "/b/", "/b/1.ics", overwrite=False)
        assert (
            evaluate_raw(
                "copymove_destination_and_overwrite",
                policy=pol,
                before={"src_body": b1, "dest_body": b1},
                operation={
                    "expected_status": 412,
                    "preserve_src": True,
                    "preserve_dest": True,
                },
                response={"status": r_412.status},
                after={
                    "src_body": oracle.get("/a/", "/a/1.ics").body,
                    "dest_body": oracle.get("/b/", "/b/1.ics").body,
                },
            )
            == []
        )
        r_uid_cm = oracle.copy("/a/", "/a/1.ics", "/a/", "/a/dup.ics")
        assert (
            evaluate_raw(
                "copymove_caldav_uid_precondition",
                policy=pol,
                before={
                    "src_members": {"/a/1.ics": b1},
                    "dest_members": {"/a/1.ics": b1},
                },
                operation={"method": "COPY"},
                response={
                    "status": r_uid_cm.status,
                    "body": _dav_error_xml(r_uid_cm.error_tag),
                },
                after={
                    "src_members": {"/a/1.ics": oracle.get("/a/", "/a/1.ics").body},
                    "dest_members": {"/a/1.ics": oracle.get("/a/", "/a/1.ics").body},
                },
            )
            == []
        )


def test_oracle_move_overwrite_and_concurrent_pagination() -> None:
    """MOVE overwrite wipes stale dead props; paginated initial & incremental sync never lose concurrent writes."""
    oracle = ReferenceCalDavOracle()
    assert oracle.mkcalendar("/a/").status == 201
    assert oracle.mkcalendar("/b/").status == 201
    assert oracle.put("/a/", "/a/0.ics", _ics("u0", 1), uid="u0").status == 201
    assert oracle.delete("/a/", "/a/0.ics").status == 204
    for i in range(1, 5):
        assert (
            oracle.put("/a/", f"/a/{i}.ics", _ics(f"u{i}", 1), uid=f"u{i}").status
            == 201
        )
    assert oracle.put("/b/", "/b/1.ics", _ics("u1", 0), uid="u1").status == 201
    assert (
        oracle.proppatch("/b/", "/b/1.ics", [("set", "{urn:x}stale", "old")]).status
        == 207
    )

    # MOVE Overwrite:T wipes stale dest dead props (RFC 4918 §9.9.3)
    assert (
        oracle.move("/a/", "/a/1.ics", "/b/", "/b/1.ics", overwrite=True).status == 204
    )
    assert oracle.dead_props("/b/", "/b/1.ics") == {}
    assert oracle.put("/a/", "/a/1.ics", _ics("u1", 1), uid="u1").status == 201

    # Paginated initial sync with concurrent writes during pagination
    p1 = oracle.sync_collection("/a/", "", limit=2)
    assert p1.status == 207 and p1.truncated and len(p1.entries) == 2
    assert all(e.status == 200 for e in p1.entries)
    assert oracle.put("/a/", "/a/0.ics", _ics("u0", 2), uid="u0").status == 201
    assert oracle.put("/a/", "/a/1.ics", _ics("u1", 2), uid="u1").status == 204
    state = {e.href: e.etag for e in p1.entries if e.etag is not None}
    state, tok = _replay_sync_to_convergence(
        oracle, "/a/", p1.sync_token, state, limit=2
    )
    state, _ = _replay_sync_to_convergence(oracle, "/a/", tok, state, limit=2)
    slots = [f"{i}.ics" for i in range(5)]
    assert state == _live_map(oracle, "/a/", slots)
    assert oracle.sync_collection("/a/", None, limit=0).status == 400


def _apply_random_step(
    oracle: ReferenceCalDavOracle,
    rng: random.Random,
    slots: list[str],
    step: int,
    seen_etags_by_href: dict[str, dict[str, bytes]],
) -> None:
    op = rng.choice(["put", "put", "delete", "copy", "move", "proppatch", "col_pp"])
    col = rng.choice(["/a/", "/b/"])
    slot = rng.choice(slots)
    href = f"{col}{slot}"
    uid = f"uid-{slot}"

    if op == "put":
        res = oracle.put(col, href, _ics(uid, step), uid=uid)
        if res.status in (201, 204):
            g = oracle.get(col, href)
            assert g.etag is not None and g.body is not None
            prev = seen_etags_by_href.setdefault(href, {}).get(g.etag)
            assert prev is None or prev == g.body
            seen_etags_by_href[href][g.etag] = g.body
    elif op == "delete":
        oracle.delete(col, href)
    elif op == "copy":
        other = "/b/" if col == "/a/" else "/a/"
        oracle.copy(
            col, href, other, f"{other}{slot}", overwrite=rng.choice([True, False])
        )
    elif op == "move":
        other = "/b/" if col == "/a/" else "/a/"
        oracle.move(
            col, href, other, f"{other}{slot}", overwrite=rng.choice([True, False])
        )
    elif op == "proppatch":
        oracle.proppatch(col, href, [("set", "{urn:x}s", str(step))])
    else:
        oracle.proppatch(col, None, [("set", "{urn:x}c", str(step))])


@pytest.mark.parametrize("seed", [1, 7, 42])
@pytest.mark.parametrize(
    "policy",
    [
        PolicyConfig(),
        policy_from_modes(
            {
                "member_proppatch_etag_mode": MemberProppatchEtagMode.MAY_CHANGE.value,
                "identical_put_etag_mode": IdenticalPutEtagMode.MAY_ROTATE.value,
                "copy_dead_properties_mode": CopyDeadPropertiesMode.MAY_OMIT.value,
            }
        ),
    ],
    ids=["default-policy", "alt-policy"],
)
def test_oracle_randomized_sync_convergence_and_etag_uniqueness(
    seed: int, policy: PolicyConfig
) -> None:
    """50-step random trace across policies: sync from initial OR any historical token converges."""
    rng = random.Random(seed)
    oracle = ReferenceCalDavOracle(policy=policy)
    oracle.mkcalendar("/a/")
    oracle.mkcalendar("/b/")

    slots = [f"{i}.ics" for i in range(5)]
    history_a: list[tuple[str | None, dict[str, str]]] = [
        (None, {}),
        (oracle.current_sync_token("/a/"), {}),
    ]
    seen_etags_by_href: dict[str, dict[str, bytes]] = {}

    for step in range(1, 51):
        _apply_random_step(oracle, rng, slots, step, seen_etags_by_href)
        history_a.append(
            (oracle.current_sync_token("/a/"), _live_map(oracle, "/a/", slots))
        )

    final_live_a = history_a[-1][1]
    for token, snap in history_a:
        for limit in (None, 2):
            converged, _ = _replay_sync_to_convergence(
                oracle, "/a/", token, snap, limit
            )
            assert converged == final_live_a


def test_oracle_query_zero_duration_valarm_and_acl_aggregate_deny() -> None:
    """Oracle handles zero-duration VEVENT boundary, nested VALARM, and deny-leaf vs aggregate ACLs."""
    oracle = ReferenceCalDavOracle()
    oracle.mkcalendar("/q/")
    zero_dur_with_alarm = (
        b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
        b"BEGIN:VEVENT\r\nUID:u-zero\r\nSUMMARY:Boundary\r\n"
        b"DTSTART:20260715T100000Z\r\n"
        b"BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    assert (
        oracle.put("/q/", "/q/z.ics", zero_dur_with_alarm, uid="u-zero").status == 201
    )
    # RFC 4791 §9.9 row 4: start <= DTSTART AND end > DTSTART
    assert oracle.calendar_query(
        "/q/", start_utc="20260715T100000Z", end_utc="20260715T110000Z"
    ) == ["/q/z.ics"]
    assert (
        oracle.calendar_query(
            "/q/", start_utc="20260715T090000Z", end_utc="20260715T100000Z"
        )
        == []
    )
    assert oracle.calendar_query("/q/", summary_contains="boundary") == ["/q/z.ics"]

    # RFC 3744 §6: denying a child leaf privilege must prevent granting its parent aggregate
    oracle.set_acl(
        "/q/z.ics",
        (
            OracleAce("/principals/bob/", "deny", ("{DAV:}unbind",)),
            OracleAce("/principals/bob/", "grant", ("{DAV:}write",)),
        ),
    )
    bob_privs = oracle.effective_privileges("/q/z.ics", "/principals/bob/")
    assert "{DAV:}write-content" in bob_privs
    assert "{DAV:}unbind" not in bob_privs
    assert "{DAV:}write" not in bob_privs

    # RFC 4791 §6.1.1: granting only read-free-busy MUST NOT escalate to DAV:read
    oracle.set_acl(
        "/q/z.ics",
        (
            OracleAce(
                "/principals/bob/",
                "grant",
                ("{urn:ietf:params:xml:ns:caldav}read-free-busy",),
            ),
        ),
    )
    assert oracle.effective_privileges("/q/z.ics", "/principals/bob/") == frozenset(
        {"{urn:ietf:params:xml:ns:caldav}read-free-busy"}
    )
