"""CalendarStore conformance runs against MemoryStore and file-backed SQLiteStore."""

from collections.abc import AsyncGenerator
from pathlib import Path

import pytest

from icaldav.store.memory import MemoryStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarStore
from tests.store.conformance import CalendarStoreConformance


class TestMemoryStoreConformance(CalendarStoreConformance):
    """Run the reusable CalendarStore conformance suite against MemoryStore."""

    @pytest.fixture
    async def store(self) -> AsyncGenerator[CalendarStore]:
        """Yield a fresh MemoryStore instance."""
        backend = MemoryStore()
        try:
            yield backend
        finally:
            await backend.close()


class TestSQLiteStoreConformance(CalendarStoreConformance):
    """Run the reusable CalendarStore conformance suite against file-backed SQLiteStore."""

    @pytest.fixture
    async def store(self, tmp_path: Path) -> AsyncGenerator[CalendarStore]:
        """Yield a fresh file-backed SQLiteStore instance."""
        backend = SQLiteStore(tmp_path / "contract.db")
        try:
            yield backend
        finally:
            await backend.close()
