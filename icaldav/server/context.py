"""Shared immutable server context passed to all CalDAV HTTP handlers."""

import asyncio
import weakref
from collections.abc import AsyncGenerator
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field

from icaldav.engine.freebusy import MAX_FREE_BUSY_INSTANCES
from icaldav.store.principal import PrincipalStore
from icaldav.store.types import CollectionPath, LocalStore
from icaldav.xml.report import DEFAULT_MAX_MULTIGET_HREFS

DEFAULT_MAX_RESOURCE_SIZE = 10 * 1024 * 1024  # 10 MiB (RFC 4791 §5.2.5)


class CollectionLockManager:
    """Deadlock-free per-collection asyncio lock manager.

    Acquires collection locks in canonical sorted order so cross-collection
    operations (such as concurrent COPY/MOVE in opposite directions) cannot
    deadlock. Uses weak references so idle locks for ephemeral collections are
    reclaimed automatically.
    """

    def __init__(self) -> None:
        self._locks: weakref.WeakValueDictionary[str, asyncio.Lock] = (
            weakref.WeakValueDictionary()
        )

    @asynccontextmanager
    async def lock(self, *collections: CollectionPath | str) -> AsyncGenerator[None]:
        """Acquire exclusive locks on all given collections in canonical order."""
        keys = sorted(
            {
                c.canonical if isinstance(c, CollectionPath) else (c.rstrip("/") or "/")
                for c in collections
            }
        )
        # Keep strong references for the duration of acquisition and hold
        acquired_locks: list[asyncio.Lock] = []
        for key in keys:
            lock = self._locks.get(key)
            if lock is None:
                lock = asyncio.Lock()
                self._locks[key] = lock
            acquired_locks.append(lock)
        async with AsyncExitStack() as stack:
            for lock in acquired_locks:
                await stack.enter_async_context(lock)
            yield


@dataclass(frozen=True)
class ServerContext:
    """Shared dependencies constructed once per CalDavRouter instance."""

    store: LocalStore
    principal_store: PrincipalStore
    max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE
    max_multiget_hrefs: int | None = DEFAULT_MAX_MULTIGET_HREFS
    max_free_busy_instances: int = MAX_FREE_BUSY_INSTANCES
    owner_href: str | None = None
    default_user: str | None = None
    locks: CollectionLockManager = field(default_factory=CollectionLockManager)
