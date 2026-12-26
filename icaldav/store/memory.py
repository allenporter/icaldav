"""In-memory implementation of the CalendarStore protocol backed by SQLite :memory:.

Provides fast, transient server-side storage for testing and development.
"""

from __future__ import annotations

from icaldav.store.sqlite import SQLiteStore


class MemoryStore(SQLiteStore):
    """In-memory store backed by an inline SQLite `:memory:` database.

    RFC Reference:
        - RFC 4918 / RFC 4791: Transient server-side storage implementation.
        - RFC 6578: In-memory tombstone and sync token tracking.
    """

    def __init__(self) -> None:
        """Initialize an empty in-memory store."""
        super().__init__(":memory:")
