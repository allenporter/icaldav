"""In-memory implementations of the optional WebDAV capability sidecars.

Each class subclasses its SQLite counterpart on `":memory:"` so tests and
ephemeral deployments exercise the exact same SQL queries and constraints
as disk-backed sidecars.
"""

from __future__ import annotations

from datetime import timedelta

from icaldav.webdav.store.sqlite_sidecars import (
    SQLiteAclStore,
    SQLiteLockStore,
    SQLitePropertyStore,
)
from icaldav.webdav.store.sqlite_sync_sidecar import SQLiteSyncStore
from icaldav.webdav.store.types import (
    DEFAULT_TOMBSTONE_MAX_AGE,
    DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
)


class MemoryPropertyStore(SQLitePropertyStore):
    """In-memory `PropertyStore` sidecar backed by SQLite `:memory:`."""

    def __init__(self) -> None:
        super().__init__(":memory:")


class MemoryAclStore(SQLiteAclStore):
    """In-memory `AclStore` sidecar backed by SQLite `:memory:`."""

    def __init__(self) -> None:
        super().__init__(":memory:")


class MemoryLockStore(SQLiteLockStore):
    """In-memory `LockStore` sidecar backed by SQLite `:memory:`."""

    def __init__(self) -> None:
        super().__init__(":memory:")


class MemorySyncStore(SQLiteSyncStore):
    """In-memory `SyncStore` sidecar backed by SQLite `:memory:`."""

    def __init__(
        self,
        *,
        tombstone_max_age: timedelta | None = DEFAULT_TOMBSTONE_MAX_AGE,
        tombstone_max_per_collection: int | None = DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    ) -> None:
        super().__init__(
            ":memory:",
            tombstone_max_age=tombstone_max_age,
            tombstone_max_per_collection=tombstone_max_per_collection,
        )
