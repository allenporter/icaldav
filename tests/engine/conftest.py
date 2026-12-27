"""Shared fixtures for engine unit tests."""

from collections.abc import AsyncGenerator

import pytest

from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore


@pytest.fixture
async def store() -> AsyncGenerator[MemoryStore]:
    """Yield a fresh in-memory calendar store closed on teardown."""
    mem = MemoryStore()
    try:
        yield mem
    finally:
        await mem.close()


@pytest.fixture
async def p_store() -> AsyncGenerator[InMemoryPrincipalStore]:
    """Yield a fresh default in-memory principal store closed on teardown."""
    principals = InMemoryPrincipalStore()
    try:
        yield principals
    finally:
        await principals.close()
