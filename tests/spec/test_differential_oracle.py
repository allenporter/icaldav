"""3-way lockstep differential tests (`ReferenceCalDavOracle` vs `MemoryStore` vs `SQLiteStore`).

Runs:
1. Passing 3-way lockstep adversarial sequences (round-trip rename, failed-op
   world-state invariance, multiget, multi-step sync collapse).
2. Passing 30-step deterministic randomized 3-way lockstep traces across
   `Oracle == MemoryStore == SQLiteStore` at every step.
3. A shrinker canary proving `shrink_trace` automatically minimizes a noisy
   failing trace to a 1-minimal reproducer.
4. Regression tests for the two real `icaldav` bugs discovered by this
   differential oracle (ghost dead properties on `DELETE` -> `PUT` and
   RFC 6578 §3.5.2 `data:,0` ephemeral create+delete tombstones).
"""

from __future__ import annotations

import pytest

from .scenario_runner import (
    CopyStep,
    DeleteStep,
    MoveStep,
    MultigetStep,
    ProppatchStep,
    PutStep,
    Step,
    SyncStep,
    run_differential_trace,
)
from .trace_generator import generate_random_trace, shrink_trace
from .wire_helpers import NS_X


async def test_differential_roundtrip_rename_and_failed_op_invariance() -> None:
    """3-way lockstep: round-trip MOVE rename, sync collapse, and failed-op world-state invariance."""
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
    ]
    await run_differential_trace(steps)


async def test_differential_delete_recreate_wipes_dead_props() -> None:
    """3-way lockstep: DELETE then PUT at same URL MUST wipe dead properties (no ghost props)."""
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
    """3-way lockstep: minimal 2-step reproducer auto-shrunk by shrink_trace."""
    steps: list[Step] = [
        PutStep("/a/", "3.ics", 1, "uid-3"),
        DeleteStep("/a/", "3.ics"),
    ]
    await run_differential_trace(steps)


@pytest.mark.parametrize("seed", [2, 7, 11, 19, 23, 31, 42, 57, 73, 99])
async def test_differential_3way_randomized_traces(seed: int) -> None:
    """30-step full-axis randomized 3-way lockstep traces: Oracle == MemoryStore == SQLiteStore."""
    steps = generate_random_trace(seed=seed, length=30)
    await run_differential_trace(steps)


async def test_differential_paginated_sync_and_foreign_token_across_copymove() -> None:
    """3-way lockstep: limit=1 paginated sync converges identically across PUT, COPY, MOVE, DELETE."""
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
