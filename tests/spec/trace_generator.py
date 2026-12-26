"""Deterministic randomized trace generator and delta-debugging shrinker for differential tests."""

from __future__ import annotations

import random
from collections.abc import Awaitable, Callable
from typing import Literal, TypeVar

from .scenario_runner import (
    DEAD_PROP_NAMES,
    CalendarQueryStep,
    CopyStep,
    DeleteStep,
    MoveStep,
    MultigetStep,
    ProppatchStep,
    PutStep,
    Step,
    SyncStep,
)
from .wire_helpers import NS_X

_StepT = TypeVar("_StepT")


def _random_proppatch_step(
    rng: random.Random,
    col: str,
    slot: str,
    step_num: int,
) -> ProppatchStep:
    target_slot = rng.choice([None, slot])
    prop_name = rng.choice(DEAD_PROP_NAMES)
    roll = rng.random()
    if roll < 0.25:
        instrs: tuple[tuple[Literal["set", "remove"], str, str], ...] = (
            ("set", f"{{{NS_X}}}{prop_name}", f"v{step_num}"),
            ("set", "{DAV:}getetag", "bad"),
        )
    elif roll < 0.5:
        instrs = (
            ("remove", f"{{{NS_X}}}{prop_name}", ""),
            ("set", f"{{{NS_X}}}{prop_name}", f"v{step_num}"),
        )
    elif roll < 0.7:
        instrs = (
            ("set", f"{{{NS_X}}}{prop_name}", f"tmp{step_num}"),
            ("remove", f"{{{NS_X}}}{prop_name}", ""),
        )
    else:
        instrs = (("set", f"{{{NS_X}}}{prop_name}", f"v{step_num}"),)
    return ProppatchStep(col, target_slot, instrs)


def _random_query_step(
    rng: random.Random, col: str, step_num: int
) -> CalendarQueryStep:
    q_roll = rng.random()
    if q_roll < 0.35:
        return CalendarQueryStep(
            col, summary_contains=f"Rev-{rng.randint(1, max(1, step_num))}"
        )
    if q_roll < 0.7:
        return CalendarQueryStep(
            col,
            start_utc="20260715T090000Z",
            end_utc="20260715T120000Z",
        )
    return CalendarQueryStep(
        col,
        start_utc="20260715T120000Z",
        end_utc="20260715T130000Z",
    )


def _random_sync_step(
    rng: random.Random, col: str, other: str, num_existing_steps: int
) -> SyncStep:
    if rng.random() < 0.15:
        return SyncStep(
            col, rng.randint(0, num_existing_steps), foreign_token_col=other
        )
    t_idx = None if rng.random() < 0.3 else rng.randint(0, num_existing_steps)
    limit = rng.choice([None, None, 1, 2])
    return SyncStep(col, t_idx, limit=limit)


def _generate_one_step(
    rng: random.Random,
    i: int,
    num_existing_steps: int,
    cols: tuple[str, ...],
    slots: tuple[str, ...],
) -> Step:
    op_pool = [
        "put",
        "put",
        "delete",
        "proppatch",
        "copy",
        "move",
        "multiget",
        "query",
        "sync",
    ]
    op = rng.choice(op_pool)
    col = rng.choice(cols)
    other = cols[1] if col == cols[0] else cols[0]
    slot = rng.choice(slots)
    dst_col = rng.choice(cols)
    dst_slot = rng.choice(slots)
    uid = f"uid-{rng.choice(slots)}"

    if op == "put":
        im: Literal["none", "current", "stale", "star"] = rng.choice(
            ["none", "none", "current", "stale", "star"]
        )
        inm: Literal["none", "star"] = rng.choice(["none", "none", "star"])
        return PutStep(col, slot, i, uid, if_match=im, if_none_match=inm)
    if op == "delete":
        im_del: Literal["none", "current", "stale", "star"] = rng.choice(
            ["none", "current", "stale", "star"]
        )
        return DeleteStep(col, slot, if_match=im_del)
    if op == "proppatch":
        return _random_proppatch_step(rng, col, slot, i)
    if op == "copy":
        return CopyStep(
            col, slot, dst_col, dst_slot, overwrite=rng.choice([True, False])
        )
    if op == "move":
        return MoveStep(
            col, slot, dst_col, dst_slot, overwrite=rng.choice([True, False])
        )
    if op == "multiget":
        return MultigetStep(
            col, (f"{col}{slot}", f"{col}missing.ics", f"{other}{dst_slot}")
        )
    if op == "query":
        return _random_query_step(rng, col, i)
    return _random_sync_step(rng, col, other, num_existing_steps)


def generate_random_trace(
    seed: int,
    length: int = 20,
    *,
    cols: tuple[str, ...] = ("/a/", "/b/"),
    slots: tuple[str, ...] = ("1.ics", "2.ics", "3.ics"),
) -> list[Step]:
    """Generate a deterministic randomized trace exercising all CalDAV/WebDAV operations."""
    rng = random.Random(seed)
    steps: list[Step] = []
    for i in range(1, length + 1):
        steps.append(_generate_one_step(rng, i, len(steps), cols, slots))
    return steps


async def shrink_trace(
    steps: list[_StepT],
    fails: Callable[[list[_StepT]], Awaitable[bool]],
) -> list[_StepT]:
    """Delta-debugging shrinker: reduce a failing trace to a minimal failing subsequence."""
    current = list(steps)
    granularity = 2
    while len(current) >= 2:
        chunk_size = max(1, len(current) // granularity)
        shrank = False
        for start in range(0, len(current), chunk_size):
            candidate = current[:start] + current[start + chunk_size :]
            if candidate and await fails(candidate):
                current = candidate
                granularity = max(2, granularity - 1)
                shrank = True
                break
        if not shrank:
            if chunk_size == 1:
                break
            granularity = min(len(current), granularity * 2)
    return current
