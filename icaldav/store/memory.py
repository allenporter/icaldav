"""In-memory implementation of the CalendarStore protocol backed by SQLite :memory:.

Provides fast, transient server-side storage for testing and development.
"""

from __future__ import annotations

from datetime import timedelta

from icaldav.store.sqlite import SQLiteStore
from icaldav.webdav.store.types import (
    DEFAULT_TOMBSTONE_MAX_AGE,
    DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
)


class MemoryStore(SQLiteStore):
    """In-memory store backed by an inline SQLite `:memory:` database.

    RFC Reference:
        - RFC 4918 / RFC 4791: Transient server-side storage implementation.
        - RFC 6578: In-memory tombstone and sync token tracking.
    """

    def __init__(
        self,
        *,
        tombstone_max_age: timedelta | None = DEFAULT_TOMBSTONE_MAX_AGE,
        tombstone_max_per_collection: int | None = DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    ) -> None:
        """Initialize an empty in-memory store with optional tombstone retention bounds."""
        super().__init__(
            ":memory:",
            tombstone_max_age=tombstone_max_age,
            tombstone_max_per_collection=tombstone_max_per_collection,
        )
