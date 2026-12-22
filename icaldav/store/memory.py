"""In-memory implementation of the LocalStore protocol backed by SQLite :memory:.

Provides fast, transient storage for testing and in-memory calendar caching.
"""

from __future__ import annotations

from icaldav.store.sqlite import SQLiteStore


class MemoryStore(SQLiteStore):
    """In-memory store backed by an inline SQLite ``:memory:`` database.

    RFC Reference:
        - RFC 4918 / RFC 4791: Transient local storage implementation.
        - RFC 6578: In-memory tombstone and sync token tracking.
    """

    def __init__(self) -> None:
        """Initialize an empty in-memory store."""
        super().__init__(":memory:")
