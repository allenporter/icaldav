"""Pytest fixtures for swappable CalDAV client interoperability tests."""

from __future__ import annotations

import os
from collections.abc import AsyncGenerator

import pytest

from .target import (
    CalDavTarget,
    ExternalCalDavTarget,
    InProcessCalDavTarget,
    load_live_server_config,
)


def _target_params() -> list[str]:
    live_config = load_live_server_config()
    if os.environ.get("ICALDAV_LIVE_ONLY", "").strip().lower() in ("1", "true", "yes"):
        if live_config is None:
            raise pytest.UsageError(
                "ICALDAV_LIVE_ONLY is set but ICALDAV_LIVE_URL is not set"
            )
        return ["live"]
    params = ["memory", "sqlite"]
    if live_config is not None:
        params.append("live")
    return params


@pytest.fixture(params=_target_params())
async def caldav_target(
    request: pytest.FixtureRequest,
) -> AsyncGenerator[CalDavTarget]:
    """Yield a `CalDavTarget` for in-process `icaldav` and (optionally) a live server."""
    mode: str = request.param
    if mode == "memory":
        async with InProcessCalDavTarget(backend="memory") as target:
            yield target
        return
    if mode == "sqlite":
        async with InProcessCalDavTarget(backend="sqlite") as target:
            yield target
        return

    if mode == "live":
        config = load_live_server_config()
        assert config is not None
        async with ExternalCalDavTarget(config) as target:
            yield target
        return

    raise ValueError(f"Unknown target mode: {mode!r}")
