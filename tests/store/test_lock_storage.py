"""Storage contract tests for WebDAV Level 2 lock persistence across MemoryStore and SQLiteStore."""

import time
from collections.abc import AsyncGenerator

import pytest

from icaldav.store.memory import MemoryStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarResource, CalendarStore, CollectionKind
from icaldav.webdav.protocol import Depth, LockScope
from icaldav.webdav.store.types import (
    CollectionPath,
    LockConflictError,
    NewLock,
    ResourcePath,
)


@pytest.fixture(params=["memory", "sqlite"])
async def store(request: pytest.FixtureRequest) -> AsyncGenerator[CalendarStore]:
    backend: CalendarStore = (
        MemoryStore() if request.param == "memory" else SQLiteStore(":memory:")
    )
    try:
        yield backend
    finally:
        await backend.close()


async def test_lock_crud_and_trailing_slash_normalization(store: CalendarStore) -> None:
    created = await store.create_lock(
        NewLock(
            token="urn:uuid:1",
            lock_root="/cal/",
            lock_root_href="/cal/",
            scope=LockScope.EXCLUSIVE,
            depth=Depth.INFINITY,
            timeout_seconds=3600,
            creator_user_id="alice",
        )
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


async def test_lock_conflict_matrix_and_ancestor_descendant(
    store: CalendarStore,
) -> None:
    # Shared locks coexist
    s1 = await store.create_lock(
        NewLock("urn:uuid:s1", "/cal/a.ics", LockScope.SHARED, Depth.ZERO, 3600)
    )
    s2 = await store.create_lock(
        NewLock("urn:uuid:s2", "/cal/a.ics", LockScope.SHARED, Depth.ZERO, 3600)
    )
    assert len(await store.get_locks_in_scope("/cal/a.ics")) == 2

    # Exclusive on same resource conflicts with shared locks
    with pytest.raises(LockConflictError) as exc_info:
        await store.create_lock(
            NewLock("urn:uuid:e1", "/cal/a.ics", LockScope.EXCLUSIVE, Depth.ZERO, 3600)
        )
    assert {lk.token for lk in exc_info.value.conflicting_locks} == {s1.token, s2.token}

    # Depth:infinity exclusive on parent conflicts with locked descendant
    with pytest.raises(LockConflictError) as exc_desc:
        await store.create_lock(
            NewLock("urn:uuid:col", "/cal/", LockScope.EXCLUSIVE, Depth.INFINITY, 3600)
        )
    assert {lk.token for lk in exc_desc.value.conflicting_locks} == {s1.token, s2.token}

    # Depth:0 exclusive on / does NOT conflict with Depth:infinity exclusive on /cal2
    await store.create_lock(
        NewLock("urn:uuid:root0", "/", LockScope.EXCLUSIVE, Depth.ZERO, 3600)
    )
    await store.create_lock(
        NewLock("urn:uuid:c2", "/cal2/", LockScope.EXCLUSIVE, Depth.INFINITY, 3600)
    )

    # Sibling prefix /cal20 is isolated from /cal2 Depth:infinity lock
    await store.create_lock(
        NewLock("urn:uuid:c20", "/cal20/ev.ics", LockScope.EXCLUSIVE, Depth.ZERO, 3600)
    )


async def test_lock_root_infinity_covers_all_descendants(store: CalendarStore) -> None:
    root_lock = await store.create_lock(
        NewLock("urn:uuid:r", "/", LockScope.EXCLUSIVE, Depth.INFINITY, 3600)
    )
    assert await store.get_locks_in_scope("/cal/ev.ics") == [root_lock]
    with pytest.raises(LockConflictError):
        await store.create_lock(
            NewLock(
                "urn:uuid:child", "/cal/ev.ics", LockScope.EXCLUSIVE, Depth.ZERO, 3600
            )
        )


async def test_lock_percent_and_underscore_paths_match_literally(
    store: CalendarStore,
) -> None:
    await store.create_lock(
        NewLock("urn:uuid:lit", "/a_b/", LockScope.EXCLUSIVE, Depth.INFINITY, 3600)
    )
    assert await store.get_locks_in_scope("/axb/ev.ics") == []
    assert len(await store.get_locks_in_scope("/a_b/ev.ics")) == 1


async def test_lock_refresh_preserves_timeout_and_enforces_scope(
    store: CalendarStore,
) -> None:
    created = await store.create_lock(
        NewLock("urn:uuid:ref", "/cal/ev.ics", LockScope.EXCLUSIVE, Depth.ZERO, 120)
    )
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
        await store.create_lock(
            NewLock("urn:uuid:exp", "/cal/ev.ics", LockScope.EXCLUSIVE, Depth.ZERO, 10)
        )
        past = time.time() - 5.0
        async with store._acquire(write=True) as conn:
            await conn.execute(
                "UPDATE locks SET expires_at = ? WHERE token = ?",
                (past, "urn:uuid:exp"),
            )

        assert await store.get_lock("urn:uuid:exp") is None
        assert await store.get_locks_in_scope("/cal/ev.ics") == []
        # New exclusive lock succeeds and prunes expired row
        fresh = await store.create_lock(
            NewLock(
                "urn:uuid:fresh", "/cal/ev.ics", LockScope.EXCLUSIVE, Depth.ZERO, 60
            )
        )
        assert fresh.token == "urn:uuid:fresh"
    finally:
        await store.close()


async def test_get_locks_in_subtree_root_isolation_and_expiry() -> None:
    store = SQLiteStore(":memory:")
    try:
        r_lock = await store.create_lock(
            NewLock("urn:uuid:r0", "/", LockScope.EXCLUSIVE, Depth.ZERO, 60)
        )
        c1_lock = await store.create_lock(
            NewLock("urn:uuid:c1", "/cal/ev.ics", LockScope.EXCLUSIVE, Depth.ZERO, 60)
        )
        c2_lock = await store.create_lock(
            NewLock("urn:uuid:c2", "/cal2/ev.ics", LockScope.EXCLUSIVE, Depth.ZERO, 60)
        )
        await store.create_lock(
            NewLock("urn:uuid:exp", "/cal/old.ics", LockScope.EXCLUSIVE, Depth.ZERO, 10)
        )
        async with store._acquire(write=True) as conn:
            await conn.execute(
                "UPDATE locks SET expires_at = ? WHERE token = ?",
                (time.time() - 5.0, "urn:uuid:exp"),
            )

        assert {lk.token for lk in await store.get_locks_in_subtree("/")} == {
            r_lock.token,
            c1_lock.token,
            c2_lock.token,
        }
        assert [lk.token for lk in await store.get_locks_in_subtree("/cal")] == [
            c1_lock.token
        ]
    finally:
        await store.close()


async def test_delete_copy_move_lock_cleanup(store: CalendarStore) -> None:
    cal = CollectionPath.parse("/cal")
    cal2 = CollectionPath.parse("/cal2")
    await store.create_collection(cal, kind=CollectionKind.CALENDAR)
    await store.create_collection(cal2, kind=CollectionKind.CALENDAR)
    a = ResourcePath.parse("/cal/a.ics")
    b = ResourcePath.parse("/cal/b.ics")
    c = ResourcePath.parse("/cal2/c.ics")
    await store.save_resource(CalendarResource(a, "e1", "ics-a", "u1"))
    await store.save_resource(CalendarResource(b, "e2", "ics-b", "u2"))
    await store.save_resource(CalendarResource(c, "e3", "ics-c", "u3"))

    await store.create_lock(
        NewLock("urn:uuid:col0", "/cal", LockScope.EXCLUSIVE, Depth.ZERO, 60)
    )
    await store.create_lock(
        NewLock("urn:uuid:a", "/cal/a.ics", LockScope.EXCLUSIVE, Depth.ZERO, 60)
    )
    await store.create_lock(
        NewLock("urn:uuid:b", "/cal/b.ics", LockScope.EXCLUSIVE, Depth.ZERO, 60)
    )
    await store.create_lock(
        NewLock("urn:uuid:c", "/cal2/c.ics", LockScope.EXCLUSIVE, Depth.ZERO, 60)
    )
    await store.create_lock(
        NewLock(
            "urn:uuid:other", "/cal2/other.ics", LockScope.EXCLUSIVE, Depth.ZERO, 60
        )
    )
    await store.create_lock(
        NewLock("urn:uuid:root0", "/", LockScope.EXCLUSIVE, Depth.ZERO, 60)
    )

    # COPY preserves destination lock and does not duplicate source lock
    assert await store.copy_resource(a, c, overwrite=True) is True
    assert [lk.token for lk in await store.get_locks_in_scope(c)] == ["urn:uuid:c"]

    # MOVE drops source lock and preserves destination lock
    assert await store.move_resource(a, c, overwrite=True) is True
    assert await store.get_lock("urn:uuid:a") is None
    assert [lk.token for lk in await store.get_locks_in_scope(c)] == ["urn:uuid:c"]

    # Deleting resource removes its direct lock while keeping parent collection lock
    assert await store.delete_resource(b) is True
    assert await store.get_lock("urn:uuid:b") is None
    assert await store.get_lock("urn:uuid:col0") is not None

    # Deleting collection removes collection and descendant locks without touching / or /cal2
    await store.create_lock(
        NewLock("urn:uuid:d", "/cal/d.ics", LockScope.EXCLUSIVE, Depth.ZERO, 60)
    )
    assert await store.delete_collection(cal) is True
    assert await store.get_lock("urn:uuid:col0") is None
    assert await store.get_lock("urn:uuid:d") is None
    assert await store.get_lock("urn:uuid:other") is not None
    assert await store.get_lock("urn:uuid:root0") is not None
