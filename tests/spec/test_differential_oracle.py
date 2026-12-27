"""2-way lockstep differential tests (`ReferenceCalDavOracle` vs `icaldav`).

Runs:
1. Passing 2-way lockstep adversarial sequences (round-trip rename, failed-op
   world-state invariance, multiget, multi-step sync collapse).
2. Passing 30-step deterministic randomized 2-way lockstep traces across
   `Oracle == icaldav` at every step.
3. A shrinker canary proving `shrink_trace` automatically minimizes a noisy
   failing trace to a 1-minimal reproducer.
4. Regression tests for the two real `icaldav` bugs discovered by this
   differential oracle (ghost dead properties on `DELETE` -> `PUT` and
   RFC 6578 §3.5.2 `data:,0` ephemeral create+delete tombstones).
"""

from __future__ import annotations

import dataclasses
import os
from collections.abc import AsyncIterator

import pytest

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.types import SyncChanges
from icaldav.webdav.store.types import CollectionPath, ResourceMeta, ResourcePath

from .acl_diff_runner import run_acl_groups_differential
from .caldav_bridge import CalDavWireBridge, parse_multistatus_verbatim
from .lock_if_runner import (
    ClauseTemplate,
    CondTemplate,
    IfTemplate,
    LockCopyStep,
    LockCreateStep,
    LockDeleteStep,
    LockIfStep,
    LockMoveStep,
    LockProppatchStep,
    LockPutStep,
    LockRefreshStep,
    UnlockStep,
    generate_lock_if_trace,
    run_lock_if_trace,
)
from .reference_oracle import OracleAce, ReferenceCalDavOracle
from .scenario_runner import (
    CalendarQueryStep,
    CopyStep,
    DeleteStep,
    DifferentialFailure,
    MoveStep,
    MultigetStep,
    ProppatchStep,
    PutStep,
    Step,
    SyncStep,
    run_differential_trace,
)
from .trace_generator import generate_random_trace, shrink_trace
from .wire_helpers import (
    ICS_HEADERS,
    NS_X,
    XML_HEADERS,
    make_ics,
    parse_current_user_privileges,
    user_headers,
)

_DEFAULT_SEEDS = (2, 7, 11, 19, 23, 31, 42, 57, 73, 99)


def _fuzz_seeds() -> list[int]:
    count = int(os.environ.get("ICALDAV_FUZZ_SEEDS", "0"))
    if count > 0:
        return list(range(1, count + 1))
    return list(_DEFAULT_SEEDS)


def _fuzz_steps() -> int:
    return int(os.environ.get("ICALDAV_FUZZ_STEPS", "30"))


async def test_differential_roundtrip_rename_and_failed_op_invariance() -> None:
    """2-way lockstep: round-trip MOVE rename, sync collapse, and failed-op world-state invariance."""
    steps: list[Step] = [
        PutStep("/a/", "1.ics", 1, "uid-1"),
        PutStep("/b/", "1.ics", 1, "uid-1"),
        # Round-trip same-collection rename: 1.ics -> 2.ics -> 1.ics
        MoveStep("/a/", "1.ics", "/a/", "2.ics", overwrite=False),
        MoveStep("/a/", "2.ics", "/a/", "1.ics", overwrite=False),
        SyncStep("/a/", 1),
        # Failed ops (412, 403, atomic PROPPATCH rollback) must preserve entire world state
        PutStep("/a/", "1.ics", 3, "uid-1", if_none_match="star"),
        PutStep("/a/", "1.ics", 3, "uid-1", if_match="stale"),
        CopyStep("/a/", "1.ics", "/a/", "1.ics"),
        ProppatchStep(
            "/a/",
            "1.ics",
            (
                ("set", f"{{{NS_X}}}tag", "should-rollback"),
                ("set", "{DAV:}getetag", "x"),
            ),
        ),
        MultigetStep("/a/", ("/a/1.ics", "/a/2.ics", "/b/1.ics")),
        CalendarQueryStep("/a/", summary_contains="Rev-1"),
        CalendarQueryStep(
            "/a/", start_utc="20260715T090000Z", end_utc="20260715T120000Z"
        ),
        CalendarQueryStep(
            "/a/", start_utc="20260715T120000Z", end_utc="20260715T130000Z"
        ),
    ]
    await run_differential_trace(steps)


async def test_differential_delete_recreate_wipes_dead_props() -> None:
    """2-way lockstep: DELETE then PUT at same URL MUST wipe dead properties (no ghost props)."""
    steps: list[Step] = [
        PutStep("/a/", "1.ics", 1, "uid-1"),
        ProppatchStep("/a/", "1.ics", (("set", f"{{{NS_X}}}tag", "v1"),)),
        DeleteStep("/a/", "1.ics"),
        PutStep("/a/", "1.ics", 2, "uid-1"),
    ]
    await run_differential_trace(steps)


async def test_differential_ephemeral_create_delete_from_empty_collection_token() -> (
    None
):
    """2-way lockstep: minimal 2-step reproducer auto-shrunk by shrink_trace."""
    steps: list[Step] = [
        PutStep("/a/", "3.ics", 1, "uid-3"),
        DeleteStep("/a/", "3.ics"),
    ]
    await run_differential_trace(steps)


@pytest.mark.spec_invariant(
    "I-PRECOND-001",
    "I-PRECOND-002",
    "I-PRECOND-003",
    "I-PRECOND-004",
    "I-SYNC-001",
    "I-SYNC-002",
    "I-SYNC-003",
    "I-COPYMOVE-001",
    "I-COPYMOVE-002",
    "I-PROPPATCH-001",
    "I-QUERY-002",
    "I-DELETE-001",
    "I-PUT-001",
)
@pytest.mark.parametrize("seed", _fuzz_seeds())
async def test_differential_3way_randomized_traces(seed: int) -> None:
    """Randomized 2-way lockstep traces with automatic delta-debugging shrinking on failure."""
    length = _fuzz_steps()
    steps = generate_random_trace(seed=seed, length=length)
    try:
        await run_differential_trace(steps)
    except DifferentialFailure as err:

        async def _reproduces(candidate: list[Step]) -> bool:
            try:
                await run_differential_trace(candidate)
            except DifferentialFailure:
                return True
            return False

        minimal = await shrink_trace(steps, _reproduces)
        raise DifferentialFailure(
            f"{err}\nShrunk seed={seed} ({len(steps)} -> {len(minimal)} steps):\n"
            + "\n".join(f"  {i}: {s!r}" for i, s in enumerate(minimal))
        ) from err


@pytest.mark.spec_invariant("I-SYNC-004", "I-SYNC-005")
async def test_differential_paginated_sync_and_foreign_token_across_copymove() -> None:
    """2-way lockstep: limit=1 paginated sync converges identically across PUT, COPY, MOVE, DELETE."""
    steps: list[Step] = [
        PutStep("/a/", "1.ics", 1, "uid-1"),
        PutStep("/a/", "2.ics", 1, "uid-2"),
        MoveStep("/a/", "1.ics", "/a/", "3.ics", overwrite=False),
        CopyStep("/a/", "2.ics", "/b/", "2.ics", overwrite=False),
        DeleteStep("/a/", "2.ics"),
        SyncStep("/a/", 0, limit=1),
        SyncStep("/a/", None, limit=1),
        SyncStep("/a/", 1, foreign_token_col="/b/"),
    ]
    await run_differential_trace(steps)


async def test_shrink_trace_reduces_failing_trace_to_1_minimal_reproducer() -> None:
    """Canary: shrink_trace deterministically reduces a noisy trace to a 1-minimal reproducer."""
    noisy_trace: list[Step] = [
        PutStep("/a/", "2.ics", 1, "uid-2"),
        ProppatchStep("/a/", None, (("set", f"{{{NS_X}}}note", "noise"),)),
        PutStep("/a/", "1.ics", 1, "uid-1"),
        PutStep("/b/", "1.ics", 2, "uid-1"),
        ProppatchStep("/b/", "1.ics", (("set", f"{{{NS_X}}}tag", "stale"),)),
        PutStep("/a/", "3.ics", 1, "uid-3"),
        MoveStep("/a/", "1.ics", "/b/", "1.ics", overwrite=True),
        DeleteStep("/a/", "3.ics"),
    ]

    # Deterministic synthetic failure predicate (decoupled from unfixed server bugs so it
    # stays valid after Phase 3 burndowns): fails iff trace contains Put(/a/3) followed by Delete(/a/3).
    async def _synthetic_fails(candidate: list[Step]) -> bool:
        saw_put = False
        for s in candidate:
            if isinstance(s, PutStep) and s.col == "/a/" and s.slot == "3.ics":
                saw_put = True
            elif (
                saw_put
                and isinstance(s, DeleteStep)
                and s.col == "/a/"
                and s.slot == "3.ics"
            ):
                return True
        return False

    minimal = await shrink_trace(noisy_trace, _synthetic_fails)
    assert minimal == [
        PutStep("/a/", "3.ics", 1, "uid-3"),
        DeleteStep("/a/", "3.ics"),
    ]
    # Verify 1-minimality: removing any single step no longer fails
    for i in range(len(minimal)):
        assert not await _synthetic_fails(minimal[:i] + minimal[i + 1 :])


class _FaultyEtagReuseStore(MemoryStore):
    """Fault-injection canary: reuses the previous ETag when updating a resource."""

    async def write_resource(
        self,
        path: ResourcePath | str,
        stream: AsyncIterator[bytes],
        *,
        content_type: str,
        expected_length: int | None = None,
    ) -> ResourceMeta:
        res_path = ResourcePath.parse(path)
        existing = await self.get_resource(res_path)
        meta = await super().write_resource(
            res_path,
            stream,
            content_type=content_type,
            expected_length=expected_length,
        )
        if existing is not None:
            async with self._acquire(write=True) as conn:
                await conn.execute(
                    "UPDATE resources SET etag = ? WHERE path = ?",
                    (existing.etag, res_path.canonical),
                )
            return dataclasses.replace(meta, etag=existing.etag)
        return meta


class _FaultyDropMoveDeadPropsStore(MemoryStore):
    """Fault-injection canary: drops dead properties on MOVE."""

    async def move_resource(
        self,
        source: ResourcePath | str,
        destination: ResourcePath | str,
        overwrite: bool = True,
    ) -> bool:
        overwritten = await super().move_resource(
            source, destination, overwrite=overwrite
        )
        props = await self.get_properties(destination)
        if props:
            await self.set_properties(
                destination, set_props={}, remove_props=list(props.keys())
            )
        return overwritten


class _FaultyOmitTombstoneStore(MemoryStore):
    """Fault-injection canary: silently drops 404 tombstones from sync-collection."""

    async def get_changes_since(
        self,
        collection: CollectionPath | str,
        sync_token: str | None = None,
        limit: int | None = None,
    ) -> SyncChanges:
        changes = await super().get_changes_since(
            collection, sync_token=sync_token, limit=limit
        )
        return dataclasses.replace(changes, deleted_hrefs=[])


@pytest.mark.parametrize(
    ("store_cls", "steps", "expected_match"),
    [
        (
            _FaultyEtagReuseStore,
            [
                PutStep("/a/", "1.ics", 1, "uid-1"),
                PutStep("/a/", "1.ics", 2, "uid-1"),
            ],
            "reused ETag",
        ),
        (
            _FaultyDropMoveDeadPropsStore,
            [
                PutStep("/a/", "1.ics", 1, "uid-1"),
                ProppatchStep("/a/", "1.ics", (("set", f"{{{NS_X}}}tag", "keep"),)),
                MoveStep("/a/", "1.ics", "/a/", "2.ics", overwrite=False),
            ],
            "dead_props",
        ),
        (
            _FaultyOmitTombstoneStore,
            [
                PutStep("/a/", "1.ics", 1, "uid-1"),
                DeleteStep("/a/", "1.ics"),
            ],
            "sync convergence mismatch",
        ),
    ],
    ids=["etag-reuse", "drop-move-dead-props", "omit-sync-tombstone"],
)
async def test_differential_harness_catches_injected_store_faults(
    store_cls: type[MemoryStore],
    steps: list[Step],
    expected_match: str,
) -> None:
    """Mutation canary: deliberate protocol bugs in a store MUST trip run_differential_trace."""
    faulty_store = store_cls()
    try:
        app = create_app(faulty_store, default_user="user")
        with pytest.raises(DifferentialFailure, match=expected_match):
            await run_differential_trace(
                steps,
                bridge_factory=lambda: CalDavWireBridge(app=app),
            )
    finally:
        await faulty_store.close()


@pytest.mark.spec_invariant("I-ACL-004")
async def test_differential_acl_oracle_matches_live_enforcement(
    multi_user_bridge: CalDavWireBridge,
) -> None:
    """Differential check: ReferenceCalDavOracle ACL evaluation matches live server privileges and enforcement."""
    oracle = ReferenceCalDavOracle()
    assert oracle.mkcalendar("/shared/").status == 201
    assert (
        await multi_user_bridge.request(
            "MKCALENDAR", "/shared/", headers=user_headers("alice")
        )
    ).status == 201

    ics = make_ics("uid-acl-1", "ACL Event")
    assert oracle.put("/shared/", "/shared/e1.ics", ics, uid="uid-acl-1").status == 201
    assert (
        await multi_user_bridge.request(
            "PUT",
            "/shared/e1.ics",
            headers={**ICS_HEADERS, **user_headers("alice")},
            body=ics,
        )
    ).status == 201

    # Grant alice all and bob read + read-current-user-privilege-set on /shared/e1.ics
    oracle.set_acl(
        "/shared/e1.ics",
        (
            OracleAce(
                principal="/principals/alice/",
                action="grant",
                privileges=("{DAV:}all",),
            ),
            OracleAce(
                principal="/principals/bob/",
                action="grant",
                privileges=(
                    "{DAV:}read",
                    "{DAV:}read-current-user-privilege-set",
                ),
            ),
        ),
    )
    acl_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace>"
        b"<D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant>"
        b"</D:ace>"
        b"<D:ace>"
        b"<D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant>"
        b"<D:privilege><D:read/></D:privilege>"
        b"<D:privilege><D:read-current-user-privilege-set/></D:privilege>"
        b"</D:grant>"
        b"</D:ace>"
        b"</D:acl>"
    )
    assert (
        await multi_user_bridge.request(
            "ACL",
            "/shared/e1.ics",
            headers=user_headers("alice", xml=True),
            body=acl_body,
        )
    ).status == 200

    # Compare oracle effective privileges vs live current-user-privilege-set for alice & bob
    cups_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:current-user-privilege-set/></D:prop></D:propfind>'
    )
    for user, principal in (
        ("alice", "/principals/alice/"),
        ("bob", "/principals/bob/"),
    ):
        resp = await multi_user_bridge.request(
            "PROPFIND",
            "/shared/e1.ics",
            headers={"Depth": "0", **user_headers(user, xml=True)},
            body=cups_body,
        )
        assert resp.status == 207
        wire_privs = parse_current_user_privileges(resp.body)
        oracle_privs = oracle.effective_privileges("/shared/e1.ics", principal)
        assert wire_privs == oracle_privs

        # Verify GET and DELETE enforcement matches oracle.has_privilege
        get_resp = await multi_user_bridge.request(
            "GET", "/shared/e1.ics", headers=user_headers(user)
        )
        expected_get = (
            200
            if oracle.has_privilege("/shared/e1.ics", principal, "{DAV:}read")
            else 403
        )
        assert get_resp.status == expected_get

    del_bob = await multi_user_bridge.request(
        "DELETE", "/shared/e1.ics", headers=user_headers("bob")
    )
    assert del_bob.status == (
        204
        if oracle.has_privilege("/shared/e1.ics", "/principals/bob/", "{DAV:}unbind")
        else 403
    )


_LOCK_FUZZ_SEEDS = (3, 9, 17, 29, 41, 53, 67, 83)
_ACL_GROUP_FUZZ_SEEDS = (5, 13, 27, 44, 61, 88)


@pytest.mark.spec_invariant("I-LOCK-002", "I-LOCK-003", "I-LOCK-004", "I-SYNC-006")
async def test_differential_lock_if_disjunction_and_nested_shared_locks() -> None:
    """2-way lockstep: unmapped LOCK, If disjunction token submission, nested shared locks, MOVE/COPY lock lifecycle."""
    steps: list[LockIfStep] = [
        # Unmapped URL LOCK rejected under REJECT_UNMAPPED; collection LOCK create/refresh/unlock on /plain/ (I-LOCK-002)
        LockCreateStep("/plain/doc.txt", "0", "exclusive", "alice"),
        LockCreateStep("/plain/", "0", "exclusive", "alice"),
        LockRefreshStep("/plain/", 0, "alice"),
        LockRefreshStep("/plain/", 0, "bob"),
        UnlockStep("/plain/", 0, "alice"),
        # Seed /a/1.ics and /b/1.ics (same UID allowed in separate collections)
        LockPutStep("/a/1.ics", 1, "uid-1", "alice"),
        LockPutStep("/b/1.ics", 1, "uid-1", "alice"),
        # Depth:0 lock on /a/ allows member PUT on existing 1.ics, blocks new member 2.ics and collection PROPPATCH
        LockCreateStep("/a/", "0", "exclusive", "alice"),
        LockPutStep("/a/1.ics", 3, "uid-1", "bob"),
        LockPutStep("/a/2.ics", 2, "uid-2", "bob"),
        LockProppatchStep("/a/", (("set", f"{{{NS_X}}}tag", "blocked"),), "alice"),
        # Disjunction: false branch carries lock[1] with stale sync-token; second branch matches current sync-token
        LockProppatchStep(
            "/a/",
            (("set", f"{{{NS_X}}}tag", "via-disjunction"),),
            "alice",
            if_tpl=IfTemplate(
                (
                    ClauseTemplate(
                        "/a/",
                        (
                            (
                                CondTemplate(False, "lock_at", "/a/", 1),
                                CondTemplate(False, "sync_stale", "/a/", 0),
                            ),
                            (CondTemplate(False, "sync_current", "/a/", 0),),
                        ),
                    ),
                )
            ),
        ),
        UnlockStep("/a/", 1, "alice"),
        LockPutStep("/a/2.ics", 2, "uid-2", "alice"),
        # Nested shared locks: alice Depth:infinity on /a/, bob Depth:0 on /a/1.ics
        LockCreateStep("/a/", "infinity", "shared", "alice"),
        LockCreateStep("/a/1.ics", "0", "shared", "bob"),
        LockPutStep(
            "/a/1.ics",
            4,
            "uid-1",
            "bob",
            if_tpl=IfTemplate(
                (
                    ClauseTemplate(
                        None, ((CondTemplate(False, "lock_at", "/a/1.ics", 3),),)
                    ),
                )
            ),
        ),
        LockPutStep(
            "/a/1.ics",
            4,
            "uid-1",
            "alice",
            if_tpl=IfTemplate(
                (ClauseTemplate(None, ((CondTemplate(False, "lock_at", "/a/", 2),),)),)
            ),
        ),
        # MOVE overwrite preserves dest direct lock and drops source direct lock
        UnlockStep("/a/", 2, "alice"),
        UnlockStep("/a/1.ics", 3, "bob"),
        LockCreateStep("/a/1.ics", "0", "exclusive", "alice"),
        LockCreateStep("/b/1.ics", "0", "exclusive", "alice"),
        LockMoveStep(
            "/a/1.ics",
            "/b/1.ics",
            True,
            "alice",
            if_tpl=IfTemplate(
                (
                    ClauseTemplate(
                        "/a/1.ics", ((CondTemplate(False, "lock_at", "/a/1.ics", 4),),)
                    ),
                    ClauseTemplate(
                        "/b/1.ics", ((CondTemplate(False, "lock_at", "/b/1.ics", 5),),)
                    ),
                )
            ),
        ),
        # COPY from locked source succeeds without source token; DELETE lock-root clears lock
        LockCreateStep("/a/2.ics", "0", "exclusive", "alice"),
        LockCopyStep("/a/2.ics", "/b/2.ics", False, "bob"),
        LockDeleteStep(
            "/a/2.ics",
            "alice",
            if_tpl=IfTemplate(
                (
                    ClauseTemplate(
                        None, ((CondTemplate(False, "lock_at", "/a/2.ics", 6),),)
                    ),
                )
            ),
        ),
    ]
    await run_lock_if_trace(steps)


@pytest.mark.spec_invariant("I-LOCK-002", "I-LOCK-003", "I-LOCK-004", "I-SYNC-006")
@pytest.mark.parametrize("seed", _LOCK_FUZZ_SEEDS)
async def test_differential_lock_if_sync_token_randomized_traces(seed: int) -> None:
    """Randomized 2-way lockstep traces for LOCK/UNLOCK, `If` headers, and `DAV:sync-token`."""
    steps = generate_lock_if_trace(seed=seed, length=20)
    try:
        await run_lock_if_trace(steps)
    except DifferentialFailure as err:

        async def _reproduces(candidate: list[LockIfStep]) -> bool:
            try:
                await run_lock_if_trace(candidate)
            except DifferentialFailure:
                return True
            return False

        minimal = await shrink_trace(steps, _reproduces)
        raise DifferentialFailure(
            f"{err}\nShrunk seed={seed} ({len(steps)} -> {len(minimal)} steps):\n"
            + "\n".join(f"  {i}: {s!r}" for i, s in enumerate(minimal))
        ) from err


@pytest.mark.spec_invariant(
    "I-ACL-001",
    "I-ACL-004",
    "I-ACL-006",
    "I-ACL-009",
    "I-ACL-010",
    "I-ACL-012",
    "I-ACL-015",
    "I-ACL-019",
)
@pytest.mark.parametrize("seed", _ACL_GROUP_FUZZ_SEEDS)
async def test_differential_acl_groups_and_principal_reports_randomized(
    seed: int,
) -> None:
    """Randomized differential check for nested/cyclic ACL groups, enforcement, free-busy, and principal REPORTs."""
    await run_acl_groups_differential(seed=seed, rounds=4)


@pytest.mark.spec_invariant("I-QUERY-003")
async def test_differential_calendar_query_depth_and_is_not_defined() -> None:
    """Differential check: Depth:0 returns empty and comp-filter is-not-defined/text-match agree."""
    steps = [
        PutStep(col="/a/", slot="1.ics", uid="q-ev", body_rev=1),
        CalendarQueryStep(col="/a/", comp_name="VEVENT", summary_contains="Rev-1"),
    ]
    await run_differential_trace(steps)
    async with CalDavWireBridge(backend="memory") as bridge:
        assert (await bridge.request("MKCALENDAR", "/q/")).status == 201
        ev = (
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
            b"BEGIN:VEVENT\r\nUID:q1\r\nDTSTAMP:20260715T000000Z\r\n"
            b"DTSTART:20260715T100000Z\r\nSUMMARY:Alpha\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
        td = (
            b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
            b"BEGIN:VTODO\r\nUID:q2\r\nDTSTAMP:20260715T000000Z\r\n"
            b"SUMMARY:Task\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
        )
        assert (
            await bridge.request("PUT", "/q/ev.ics", headers=ICS_HEADERS, body=ev)
        ).status == 201
        assert (
            await bridge.request("PUT", "/q/td.ics", headers=ICS_HEADERS, body=td)
        ).status == 201
        d0 = await bridge.request(
            "REPORT",
            "/q/",
            headers={"Depth": "0", **XML_HEADERS},
            body=(
                b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b'<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
                b"</C:calendar-query>"
            ),
        )
        assert d0.status == 207 and not parse_multistatus_verbatim(d0.body).entries
        ind = await bridge.request(
            "REPORT",
            "/q/",
            headers={"Depth": "1", **XML_HEADERS},
            body=(
                b'<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b'<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR">'
                b'<C:comp-filter name="VTODO"><C:is-not-defined/></C:comp-filter>'
                b"</C:comp-filter></C:filter></C:calendar-query>"
            ),
        )
        assert [e.href for e in parse_multistatus_verbatim(ind.body).entries] == [
            "/q/ev.ics"
        ]
