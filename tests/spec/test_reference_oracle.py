"""Self-verification and property-based fuzz tests for `ReferenceCalDavOracle`.

Proves that `ReferenceCalDavOracle` itself satisfies the clean-room RFC invariants
across multiple `PolicyConfig` modes, pagination + concurrent writes, edge cases,
and randomized multi-step histories before it is used as a differential oracle
against `CalDavRouter`.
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
from .reference_oracle import ReferenceCalDavOracle


def _ics(uid: str, rev: int) -> bytes:
    return (
        f"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n"
        f"UID:{uid}\r\nSUMMARY:Rev-{rev}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    ).encode("utf-8")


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


def test_oracle_satisfies_precond_invariants_across_policies() -> None:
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
        body1 = _ics("u1", 1)
        r1 = oracle.put("/w/", "/w/a.ics", body1, uid="u1")
        g1 = oracle.get("/w/", "/w/a.ics")
        assert (
            evaluate_raw(
                "precond_put_etag_octet_equality",
                policy=pol,
                operation={"method": "PUT", "request_body": body1},
                response={"status": r1.status, "put_etag": r1.etag},
                after={"body": g1.body, "etag": g1.etag},
            )
            == []
        )

        # Identical in-place PUT
        r2 = oracle.put("/w/", "/w/a.ics", body1, uid="u1")
        g2 = oracle.get("/w/", "/w/a.ics")
        assert (
            evaluate_raw(
                "precond_etag_not_reused_for_different_body",
                policy=pol,
                before={"body": body1, "etag": g1.etag},
                operation={"in_place": True},
                after={"body": g2.body, "etag": g2.etag},
            )
            == []
        )
        assert r2.status == 204

        # Failed DELETE on missing resource with If-Match
        r_del = oracle.delete("/w/", "/w/missing.ics", if_match='"stale"')
        assert (
            evaluate_raw(
                "precond_failed_condition_returns_412_and_preserves_state",
                policy=pol,
                before={"exists": False, "body": None, "etag": None},
                operation={"method": "DELETE", "header": "If-Match"},
                response={"status": r_del.status},
                after={"exists": False, "body": None, "etag": None},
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
                "multiget_out_of_scope_mode": MultigetOutOfScopeMode.RETURN_403.value,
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

        # Empty PROPPATCH must not rotate ETag even under MAY_CHANGE
        assert oracle.proppatch("/a/", "/a/1.ics", []).status == 207
        assert oracle.get("/a/", "/a/1.ics").etag == etag_before

        # Document-order PROPPATCH: set -> remove -> set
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

        # Atomic rollback on protected property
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

        # Member ETag + RFC 6578 §3.5.1 coupling
        etag_after = oracle.get("/a/", "/a/1.ics").etag
        sync_after_pp = oracle.sync_collection("/a/", tok_a)
        assert (
            evaluate_raw(
                "proppatch_persistence_and_etag_sync",
                policy=pol,
                before={"etag": etag_before},
                operation={"kind": "member_etag_sync", "member_href": "/a/1.ics"},
                after={
                    "etag": etag_after,
                    "sync_reported_hrefs": [e.href for e in sync_after_pp.entries],
                },
            )
            == []
        )

        # COPY respects CopyDeadPropertiesMode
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

        # Multiget deduplicates hrefs and respects MultigetOutOfScopeMode
        mg = oracle.multiget("/a/", ["/a/1.ics", "/a/1.ics", "/b/1.ics"])
        assert mg is not None and len(mg) == 2
        expected_out = (
            404
            if pol.multiget_out_of_scope_mode == MultigetOutOfScopeMode.RETURN_404
            else 403
        )
        assert mg[0].status == 200 and mg[1].status == expected_out
        assert oracle.multiget("/missing/", ["/missing/1.ics"]) is None


def test_oracle_move_overwrite_uid_conflict_and_invalid_tokens() -> None:
    """Oracle enforces MOVE overwrite dead-prop cleanup, CALDAV:no-uid-conflict, and token validation."""
    oracle = ReferenceCalDavOracle()
    assert oracle.mkcalendar("/a/").status == 201
    assert oracle.mkcalendar("/b/").status == 201
    assert oracle.put("/a/", "/a/1.ics", _ics("u1", 1), uid="u1").status == 201
    assert oracle.put("/b/", "/b/1.ics", _ics("u1", 0), uid="u1").status == 201
    assert oracle.put("/b/", "/b/other.ics", _ics("u2", 1), uid="u2").status == 201
    assert (
        oracle.proppatch("/b/", "/b/1.ics", [("set", "{urn:x}stale", "old")]).status
        == 207
    )

    # CALDAV:no-uid-conflict on PUT, COPY (same-col), and MOVE (different UID overwrite)
    dup_put = oracle.put("/a/", "/a/2.ics", _ics("u1", 2), uid="u1")
    assert (
        dup_put.status == 403
        and dup_put.error_tag == "{urn:ietf:params:xml:ns:caldav}no-uid-conflict"
    )
    same_copy = oracle.copy("/a/", "/a/1.ics", "/a/", "/a/2.ics")
    assert (
        same_copy.status == 403
        and same_copy.error_tag == "{urn:ietf:params:xml:ns:caldav}no-uid-conflict"
    )
    diff_move = oracle.move("/a/", "/a/1.ics", "/b/", "/b/other.ics", overwrite=True)
    assert (
        diff_move.status == 403
        and diff_move.error_tag == "{urn:ietf:params:xml:ns:caldav}no-uid-conflict"
    )

    # MOVE overwrite with same UID wipes stale destination dead props
    assert (
        oracle.move("/a/", "/a/1.ics", "/b/", "/b/1.ics", overwrite=True).status == 204
    )
    assert oracle.get("/a/", "/a/1.ics").status == 404
    assert oracle.dead_props("/b/", "/b/1.ics") == {}

    # Same-collection MOVE rename bumps rev once and succeeds
    assert oracle.move("/b/", "/b/1.ics", "/b/", "/b/renamed.ics").status == 201
    assert oracle.get("/b/", "/b/1.ics").status == 404
    assert oracle.get("/b/", "/b/renamed.ics").status == 200

    # Invalid / foreign / future / unicode-digit sync tokens -> 403 {DAV:}valid-sync-token
    for bad_tok in [
        "not-a-token",
        oracle.current_sync_token("/a/"),
        "urn:oracle:sync:/b/:9999",
        "urn:oracle:sync:/b/:²",
        "urn:oracle:sync:/b/:1:",
    ]:
        res = oracle.sync_collection("/b/", bad_tok)
        assert res.status == 403 and res.error_tag == "{DAV:}valid-sync-token"

    # Invalid limit <= 0 -> 400
    assert oracle.sync_collection("/b/", None, limit=0).status == 400
    assert oracle.sync_collection("/b/", None, limit=-1).status == 400


def test_oracle_initial_and_incremental_pagination_with_concurrent_writes() -> None:
    """Paginated initial & incremental sync never drops pages or loses concurrent writes."""
    oracle = ReferenceCalDavOracle()
    assert oracle.mkcalendar("/a/").status == 201
    # Create & delete a resource first so c.log contains a historical tombstone
    assert oracle.put("/a/", "/a/0.ics", _ics("u0", 1), uid="u0").status == 201
    assert oracle.delete("/a/", "/a/0.ics").status == 204
    for i in range(1, 5):
        assert (
            oracle.put("/a/", f"/a/{i}.ics", _ics(f"u{i}", 1), uid=f"u{i}").status
            == 201
        )

    # Initial sync paginated (limit=2): page 1 -> concurrent write to /a/1.ics & /a/0.ics -> page 2 -> follow-up sync
    p1 = oracle.sync_collection("/a/", "", limit=2)
    assert p1.status == 207 and p1.truncated and len(p1.entries) == 2
    assert all(e.status == 200 for e in p1.entries)

    # Concurrent writes at href <= cursor while initial pagination is in flight
    assert oracle.put("/a/", "/a/0.ics", _ics("u0", 2), uid="u0").status == 201
    assert oracle.put("/a/", "/a/1.ics", _ics("u1", 2), uid="u1").status == 204

    state: dict[str, str] = {e.href: e.etag for e in p1.entries if e.etag is not None}
    state, tok_after_init = _replay_sync_to_convergence(
        oracle, "/a/", p1.sync_token, state, limit=2
    )
    # Follow-up sync from tok_after_init MUST pick up the concurrent writes
    state, _ = _replay_sync_to_convergence(
        oracle, "/a/", tok_after_init, state, limit=2
    )
    slots = [f"{i}.ics" for i in range(5)]
    assert state == _live_map(oracle, "/a/", slots)

    # Incremental paginated sync with concurrent write at href <= cursor
    base_tok = oracle.current_sync_token("/a/")
    base_state = dict(state)
    for i in range(1, 5):
        assert (
            oracle.put("/a/", f"/a/{i}.ics", _ics(f"u{i}", 3), uid=f"u{i}").status
            == 204
        )
    inc1 = oracle.sync_collection("/a/", base_tok, limit=2)
    assert inc1.status == 207 and inc1.truncated and len(inc1.entries) == 2
    # Concurrent write to /a/1.ics (already passed by cursor)
    assert oracle.put("/a/", "/a/1.ics", _ics("u1", 4), uid="u1").status == 204
    inc_state = dict(base_state)
    for e in inc1.entries:
        assert e.etag is not None
        inc_state[e.href] = e.etag
    inc_state, tok_after_inc = _replay_sync_to_convergence(
        oracle, "/a/", inc1.sync_token, inc_state, limit=2
    )
    inc_state, _ = _replay_sync_to_convergence(
        oracle, "/a/", tok_after_inc, inc_state, limit=2
    )
    assert inc_state == _live_map(oracle, "/a/", slots)


def _apply_random_step(
    oracle: ReferenceCalDavOracle,
    rng: random.Random,
    slots: list[str],
    step: int,
    seen_etags_by_href: dict[str, dict[str, bytes]],
) -> None:
    op = rng.choice(["put", "put", "delete", "copy", "move", "proppatch"])
    col = rng.choice(["/a/", "/b/"])
    slot = rng.choice(slots)
    href = f"{col}{slot}"
    uid = f"uid-{slot}"

    if op == "put":
        res = oracle.put(col, href, _ics(uid, step), uid=uid)
        if res.status in (201, 204):
            g = oracle.get(col, href)
            assert g.etag is not None and g.body is not None
            prev_body = seen_etags_by_href.setdefault(href, {}).get(g.etag)
            assert prev_body is None or prev_body == g.body
            seen_etags_by_href[href][g.etag] = g.body
    elif op == "delete":
        oracle.delete(col, href)
    elif op == "copy":
        other = "/b/" if col == "/a/" else "/a/"
        oracle.copy(col, href, other, f"{other}{slot}", overwrite=True)
    elif op == "move":
        other = "/b/" if col == "/a/" else "/a/"
        oracle.move(col, href, other, f"{other}{slot}", overwrite=True)
    else:
        oracle.proppatch(col, href, [("set", "{urn:x}s", str(step))])


@pytest.mark.parametrize("seed", [1, 7, 42, 99])
def test_oracle_randomized_sync_convergence_and_etag_uniqueness(seed: int) -> None:
    """50-step random trace: sync from initial OR any historical token (unpaginated & limit=2) converges."""
    rng = random.Random(seed)
    oracle = ReferenceCalDavOracle()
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
