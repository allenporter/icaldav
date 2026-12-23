"""Shared pytest fixtures for storage tests."""

from __future__ import annotations

from collections.abc import AsyncGenerator

import pytest

from icaldav.store.principal import (
    InMemoryPrincipalStore,
    PrincipalInfo,
    PrincipalStore,
)
from icaldav.store.sqlite_principal import SQLitePrincipalStore


@pytest.fixture(params=["memory", "sqlite"])
async def principal_store(
    request: pytest.FixtureRequest,
) -> AsyncGenerator[PrincipalStore]:
    """Yield a parameterized ``PrincipalStore`` populated with alice, bob, and carol."""
    principals = [
        PrincipalInfo(
            user_id="alice",
            principal_path="/principals/alice/",
            calendar_home_path="/alice/",
            email="mailto:alice@example.com",
            display_name="Alice Adams",
        ),
        PrincipalInfo(
            user_id="bob",
            principal_path="/principals/bob/",
            calendar_home_path="/bob/",
            email="mailto:bob@test.com",
            display_name="Bob Barker",
        ),
        PrincipalInfo(
            user_id="carol",
            principal_path="/principals/carol/",
            calendar_home_path="/carol/",
            email="mailto:carol@domain.org",
            display_name="Carol Clark",
        ),
    ]
    if request.param == "memory":
        backend: PrincipalStore = InMemoryPrincipalStore(
            principals=principals,
            default_user_id="alice",
        )
    elif request.param == "sqlite":
        backend = SQLitePrincipalStore(
            db_path=":memory:",
            default_user_id="alice",
            initial_principals=principals,
        )
    else:
        raise ValueError(f"Unknown principal store backend: {request.param}")

    try:
        yield backend
    finally:
        await backend.close()
