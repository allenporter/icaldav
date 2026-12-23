"""Storage contract tests for WebDAV Level 2 lock persistence across MemoryStore and SQLiteStore."""

import time
from collections.abc import AsyncGenerator

import pytest

from icaldav.store.memory import MemoryStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import LocalStore, LockConflictError, LockRecord


async def _create(
    store: LocalStore,
    token: str,
    lock_root: str,
    *,
    lock_root_href: str | None = None,
    scope: str = "exclusive",
    depth: str = "0",
    timeout_seconds: int | None = 3600,
    creator_user_id: str | None = "alice",
) -> LockRecord:
    return await store.create_lock(
        token=token,
        lock_root=lock_root,
        lock_root_href=lock_root_href if lock_root_href is not None else lock_root,
        scope=scope,
        lock_type="write",
        depth=depth,
        owner_xml=None,
        creator_user_id=creator_user_id,
        timeout_seconds=timeout_seconds,
    )


@pytest.fixture(params=["memory", "sqlite"])
async def store(request: pytest.FixtureRequest) -> AsyncGenerator[LocalStore]:
    backend: LocalStore = (
        MemoryStore() if request.param == "memory" else SQLiteStore(":memory:")
    )
    try:
        yield backend
    finally:
        await backend.close()


async def test_lock_crud_and_trailing_slash_normalization(store: LocalStore) -> None:
    created = await _create(
        store, "urn:uuid:1", "/cal/", lock_root_href="/cal/", depth="infinity"
    )
    assert created.lock_root == "/cal"
    assert created.lock_root_href == "/cal/"
    assert (await store.get_lock("urn:uuid:1")) == created
    assert await store.get_locks_in_scope("/cal") == [created]
    assert await store.get_locks_in_scope("/cal/") == [created]
    assert await store.get_locks_in_scope("/cal/ev.ics") == [created]
    assert await store.get_locks_in_scope("/cal2/ev.ics") == []

    assert await store.delete_lock("urn:uuid:1", "/other/ev.ics") is False
    assert await store.delete_lock("urn:uuid:1", "/cal/ev.ics") is True
    assert await store.get_lock("urn:uuid:1") is None


async def test_lock_conflict_matrix_and_ancestor_descendant(store: LocalStore) -> None:
    # Shared locks coexist
    s1 = await _create(store, "urn:uuid:s1", "/cal/a.ics", scope="shared")
    s2 = await _create(store, "urn:uuid:s2", "/cal/a.ics", scope="shared")
    assert len(await store.get_locks_in_scope("/cal/a.ics")) == 2

    # Exclusive on same resource conflicts with shared locks
    with pytest.raises(LockConflictError) as exc_info:
        await _create(store, "urn:uuid:e1", "/cal/a.ics", scope="exclusive")
    assert {lk.token for lk in exc_info.value.conflicting_locks} == {s1.token, s2.token}

    # Depth:infinity exclusive on parent conflicts with locked descendant
    with pytest.raises(LockConflictError) as exc_desc:
        await _create(
            store, "urn:uuid:col", "/cal/", scope="exclusive", depth="infinity"
        )
    assert {lk.token for lk in exc_desc.value.conflicting_locks} == {s1.token, s2.token}

    # Depth:0 exclusive on / does NOT conflict with Depth:infinity exclusive on /cal2
    await _create(store, "urn:uuid:root0", "/", depth="0")
    await _create(store, "urn:uuid:c2", "/cal2/", depth="infinity")

    # Sibling prefix /cal20 is isolated from /cal2 Depth:infinity lock
    await _create(store, "urn:uuid:c20", "/cal20/ev.ics", depth="0")


async def test_lock_root_infinity_covers_all_descendants(store: LocalStore) -> None:
    root_lock = await _create(store, "urn:uuid:r", "/", depth="infinity")
    assert await store.get_locks_in_scope("/cal/ev.ics") == [root_lock]
    with pytest.raises(LockConflictError):
        await _create(store, "urn:uuid:child", "/cal/ev.ics")


async def test_lock_percent_and_underscore_paths_match_literally(
    store: LocalStore,
) -> None:
    await _create(store, "urn:uuid:lit", "/a_b/", depth="infinity")
    assert await store.get_locks_in_scope("/axb/ev.ics") == []
    assert len(await store.get_locks_in_scope("/a_b/ev.ics")) == 1


async def test_lock_refresh_preserves_timeout_and_enforces_scope(
    store: LocalStore,
) -> None:
    created = await _create(store, "urn:uuid:ref", "/cal/ev.ics", timeout_seconds=120)
    assert await store.refresh_lock("urn:uuid:ref", "/other/ev.ics", 600) is None
    kept = await store.refresh_lock("urn:uuid:ref", "/cal/ev.ics", None)
    assert kept is not None
    assert kept.timeout_seconds == 120
    assert kept.expires_at is not None and created.expires_at is not None
    assert kept.expires_at >= created.expires_at

    updated = await store.refresh_lock("urn:uuid:ref", "/cal/ev.ics", 600)
    assert updated is not None
    assert updated.timeout_seconds == 600


async def test_lock_lazy_expiration_on_read_and_write() -> None:
    store = SQLiteStore(":memory:")
    try:
        await _create(store, "urn:uuid:exp", "/cal/ev.ics", timeout_seconds=10)
        past = time.time() - 5.0
        async with store._acquire(write=True) as conn:
            await conn.execute(
                "UPDATE locks SET expires_at = ? WHERE token = ?",
                (past, "urn:uuid:exp"),
            )

        assert await store.get_lock("urn:uuid:exp") is None
        assert await store.get_locks_in_scope("/cal/ev.ics") == []
        # New exclusive lock succeeds and prunes expired row
        fresh = await _create(
            store, "urn:uuid:fresh", "/cal/ev.ics", timeout_seconds=60
        )
        assert fresh.token == "urn:uuid:fresh"
    finally:
        await store.close()
