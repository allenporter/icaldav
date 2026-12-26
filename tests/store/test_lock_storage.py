"""SQLite-specific lock expiration and subtree query tests.

Portable `CalendarStore` lock contract tests live in `tests/store/conformance.py`.
"""

import time

from icaldav.store.sqlite import SQLiteStore
from icaldav.webdav.protocol import Depth, LockScope
from icaldav.webdav.store.types import NewLock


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
