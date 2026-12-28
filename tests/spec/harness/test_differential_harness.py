"""Self-tests and fault-injection canaries for the differential trace runner and shrinker."""

from __future__ import annotations

import dataclasses
from collections.abc import AsyncIterator

import pytest

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.types import SyncChanges
from icaldav.webdav.store.types import (
    CollectionPath,
    ResourceMeta,
    ResourcePath,
)

from ..caldav_bridge import CalDavWireBridge
from ..scenario_runner import (
    DeleteStep,
    DifferentialFailure,
    MoveStep,
    ProppatchStep,
    PutStep,
    Step,
    run_differential_trace,
)
from ..trace_generator import shrink_trace
from ..wire_helpers import NS_X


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
