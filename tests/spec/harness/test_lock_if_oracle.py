"""Self-verification tests for `LockIfOracle` against clean-room RFC invariants."""

from __future__ import annotations

from ..invariant_registry import evaluate_raw
from ..lock_if_oracle import IfClause, IfCond, IfSpec, LockIfOracle
from ..oracle_policy import (
    CollectionLockConflictMode,
    LockUnmappedUrlMode,
    MoveOverwriteDestLockMode,
    NestedSharedLockMode,
    PolicyConfig,
    policy_from_modes,
)


def test_lock_if_oracle_sync_token_in_if_header_and_disjunction() -> None:
    """LockIfOracle satisfies I-SYNC-006 for matching, stale, and disjunction sync-tokens."""
    policy = PolicyConfig()
    oracle = LockIfOracle(policy)
    oracle.add_collection("/work/", is_calendar=True)
    oracle.add_collection("/plain/", is_calendar=False)
    t0 = oracle.current_sync_token("/work/")
    assert t0 is not None

    r_ok = oracle.put(
        "/work/a.ics",
        b"v1",
        uid="u1",
        creator="alice",
        if_spec=IfSpec((IfClause("/work/", ((IfCond(False, "sync", t0),),)),)),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=policy,
            before={"resources": {"/work/": {"exists": True, "sync_token": t0}}},
            operation={"request_uri": "/work/a.ics", "if_header": f"</work/> (<{t0}>)"},
            response={"status": r_ok.status},
        )
        == []
    )
    t1 = oracle.current_sync_token("/work/")
    assert t1 is not None and t1 != t0

    r_stale = oracle.put(
        "/work/b.ics",
        b"v1",
        uid="u2",
        creator="alice",
        if_spec=IfSpec((IfClause("/work/", ((IfCond(False, "sync", t0),),)),)),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=policy,
            before={
                "sync_token": t1,
                "resources": {"/work/": {"exists": True, "sync_token": t1}},
            },
            operation={"request_uri": "/work/b.ics", "if_header": f"</work/> (<{t0}>)"},
            response={"status": r_stale.status},
            after={"sync_token": oracle.current_sync_token("/work/")},
        )
        == []
    )

    lk = oracle.lock_create("/work/", depth="0", scope="exclusive", creator="alice")
    assert lk.status == 200 and lk.lock_token is not None
    r_disj = oracle.proppatch(
        "/work/",
        [("set", "{urn:x}k", "v")],
        creator="alice",
        if_spec=IfSpec(
            (
                IfClause(
                    "/work/",
                    (
                        (
                            IfCond(False, "lock", lk.lock_token),
                            IfCond(False, "sync", t0),
                        ),
                        (IfCond(False, "sync", t1),),
                    ),
                ),
            )
        ),
    )
    assert (
        evaluate_raw(
            "sync_token_in_if_header",
            policy=policy,
            before={
                "resources": {
                    "/work/": {
                        "exists": True,
                        "sync_token": t1,
                        "tokens": [lk.lock_token],
                    }
                }
            },
            operation={
                "request_uri": "/work/",
                "if_header": f"</work/> (<{lk.lock_token}> <{t0}>) (<{t1}>)",
                "expected_submitted_tokens": [lk.lock_token, t0, t1],
            },
            response={"status": 200 if r_disj.status == 207 else r_disj.status},
        )
        == []
    )
    assert (
        oracle.proppatch(
            "/plain/",
            [("set", "{urn:x}k", "v")],
            creator="alice",
            if_spec=IfSpec((IfClause(None, ((IfCond(False, "sync", t1),),)),)),
        ).status
        == 412
    )


def test_lock_if_oracle_policies_for_conflicts_shared_move_and_lock_null() -> None:
    """LockIfOracle honors DIRECT_423, MAY_USE_DIRECT_SHARED_LOCK, MAY_DELETE_DEST_LOCK, and LOCK_NULL_RESOURCE."""
    default_policy = PolicyConfig()
    oracle = LockIfOracle(default_policy)
    oracle.add_collection("/cal/", is_calendar=True)
    assert oracle.put("/cal/a.ics", b"a", uid="ua", creator="alice").status == 201
    lk_a = oracle.lock_create(
        "/cal/a.ics", depth="0", scope="exclusive", creator="alice"
    )
    assert lk_a.status == 200
    conflict = oracle.lock_create(
        "/cal/", depth="infinity", scope="exclusive", creator="alice"
    )
    assert (
        evaluate_raw(
            "lock_collection_depth_and_copymove_lifecycle",
            policy=default_policy,
            operation={
                "kind": "collection_lock_conflict",
                "request_uri": "/cal/",
                "conflicting_descendant": "/cal/a.ics",
            },
            response={
                "status": conflict.status,
                "multistatus_entries": conflict.multistatus_statuses,
            },
            after={"collection_locked": len(oracle.active_locks()) > 1},
        )
        == []
    )

    alt = policy_from_modes(
        {
            "collection_lock_conflict_mode": CollectionLockConflictMode.DIRECT_423.value,
            "nested_shared_lock_mode": NestedSharedLockMode.MAY_USE_DIRECT_SHARED_LOCK.value,
            "move_overwrite_dest_lock_mode": MoveOverwriteDestLockMode.MAY_DELETE_DEST_LOCK.value,
            "lock_unmapped_url_mode": LockUnmappedUrlMode.LOCK_NULL_RESOURCE.value,
        }
    )
    o_alt = LockIfOracle(alt)
    o_alt.add_collection("/cal/", is_calendar=True)
    o_alt.add_collection("/plain/", is_calendar=False)
    assert o_alt.put("/cal/a.ics", b"a", uid="ua", creator="alice").status == 201
    assert o_alt.put("/cal/b.ics", b"b", uid="ub", creator="alice").status == 201

    # LOCK_NULL_RESOURCE returns 200 and disappears on UNLOCK.
    null_lk = o_alt.lock_create(
        "/plain/ghost.txt", depth="0", scope="exclusive", creator="alice"
    )
    assert null_lk.status == 200 and null_lk.lock_token is not None
    assert "/plain/ghost.txt" in o_alt.resources()
    assert o_alt.unlock("/plain/ghost.txt", null_lk.lock_token).status == 204
    assert "/plain/ghost.txt" not in o_alt.resources()

    # MAY_USE_DIRECT_SHARED_LOCK permits in-place PUT, still blocks DELETE.
    s_col = o_alt.lock_create(
        "/cal/", depth="infinity", scope="shared", creator="alice"
    )
    s_mem = o_alt.lock_create("/cal/a.ics", depth="0", scope="shared", creator="bob")
    assert (
        s_col.status == 200
        and s_col.lock_token is not None
        and s_mem.status == 200
        and s_mem.lock_token is not None
    )
    bob_if = IfSpec((IfClause(None, ((IfCond(False, "lock", s_mem.lock_token),),)),))
    assert (
        o_alt.put("/cal/a.ics", b"a2", uid="ua", creator="bob", if_spec=bob_if).status
        == 204
    )
    assert o_alt.delete("/cal/a.ics", creator="bob", if_spec=bob_if).status == 423

    # DIRECT_423 on a collection with only a conflicting descendant lock.
    assert o_alt.unlock("/cal/", s_col.lock_token).status == 204
    assert o_alt.unlock("/cal/a.ics", s_mem.lock_token).status == 204
    ex_a = o_alt.lock_create(
        "/cal/a.ics", depth="0", scope="exclusive", creator="alice"
    )
    assert ex_a.status == 200 and ex_a.lock_token is not None
    dir_423 = o_alt.lock_create(
        "/cal/", depth="infinity", scope="exclusive", creator="alice"
    )
    assert dir_423.status == 423 and dir_423.error_tag == "{DAV:}no-conflicting-lock"

    # MAY_DELETE_DEST_LOCK deletes the destination direct lock on MOVE Overwrite:T.
    assert o_alt.put("/plain/a.txt", b"a", uid=None, creator="alice").status == 201
    assert o_alt.put("/plain/b.txt", b"b", uid=None, creator="alice").status == 201
    ex_p1 = o_alt.lock_create(
        "/plain/a.txt", depth="0", scope="exclusive", creator="alice"
    )
    ex_p2 = o_alt.lock_create(
        "/plain/b.txt", depth="0", scope="exclusive", creator="alice"
    )
    assert ex_p1.status == 200 and ex_p1.lock_token is not None
    assert ex_p2.status == 200 and ex_p2.lock_token is not None
    mv = o_alt.move(
        "/plain/a.txt",
        "/plain/b.txt",
        overwrite=True,
        creator="alice",
        if_spec=IfSpec(
            (
                IfClause("/plain/a.txt", ((IfCond(False, "lock", ex_p1.lock_token),),)),
                IfClause("/plain/b.txt", ((IfCond(False, "lock", ex_p2.lock_token),),)),
            )
        ),
    )
    assert mv.status == 204
    assert ex_p1.lock_token not in o_alt.active_locks()
    assert ex_p2.lock_token not in o_alt.active_locks()
