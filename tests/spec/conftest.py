"""Shared pytest fixtures for `tests/spec/` live wire compliance suites."""

from __future__ import annotations

import base64
import contextlib
import os
import uuid
from collections.abc import AsyncGenerator, Generator, Sequence

import pytest
from aiohttp import web
from aiohttp.typedefs import Handler

from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarStore, PrincipalInfo
from icaldav.webdav.server.access import USER_REQUEST_KEY
from icaldav.webdav.server.auth import dict_basic_verifier

from .caldav_bridge import CalDavWireBridge, StoreBackend
from .invariant_registry import record_live_op_kinds, reset_live_evaluated_op_kinds
from .oracle_policy import (
    ICALDAV_SERVER_POLICY,
    PolicyConfig,
    parse_policy_modes_csv,
    resolve_policy_profile,
)
from .wire_helpers import BACKENDS

_ALICE = PrincipalInfo(
    user_id="alice",
    principal_path="/principals/alice/",
    calendar_home_path="/",
    email="mailto:alice@example.com",
    display_name="Alice",
)
_BOB = PrincipalInfo(
    user_id="bob",
    principal_path="/principals/bob/",
    calendar_home_path="/",
    email="mailto:bob@example.com",
    display_name="Bob",
)
ANON_AUTH = HttpAuthConfig(
    basic_verifier=dict_basic_verifier({}),
    allow_anonymous=True,
    require_tls_for_basic=False,
)


@web.middleware
async def user_header_middleware(
    request: web.Request, handler: Handler
) -> web.StreamResponse:
    """Populate `request['user']` from `X-Test-User` header for multi-principal tests."""
    user = request.headers.get("X-Test-User")
    if user:
        request[USER_REQUEST_KEY] = user
    return await handler(request)


def bridge_params() -> list[str]:
    live_url = os.environ.get("ICALDAV_SPEC_LIVE_URL", "").strip()
    if os.environ.get("ICALDAV_SPEC_LIVE_ONLY", "").strip().lower() in (
        "1",
        "true",
        "yes",
    ):
        if not live_url:
            raise pytest.UsageError(
                "ICALDAV_SPEC_LIVE_ONLY is set but ICALDAV_SPEC_LIVE_URL is not set"
            )
        return ["live"]
    params: list[str] = list(BACKENDS)
    if live_url:
        params.append("live")
    return params


@contextlib.asynccontextmanager
async def open_wire_bridge(param: str) -> AsyncGenerator[CalDavWireBridge]:
    """Open a zero-fixup `CalDavWireBridge` for an in-process backend or live URL."""
    if param == "memory":
        async with CalDavWireBridge(backend="memory") as wire_bridge:
            yield wire_bridge
        return
    if param == "sqlite":
        async with CalDavWireBridge(backend="sqlite") as wire_bridge:
            yield wire_bridge
        return
    if param == "live":
        live_url = os.environ["ICALDAV_SPEC_LIVE_URL"].strip()
        user = f"spec-{uuid.uuid4().hex[:8]}"
        password = os.environ.get("ICALDAV_SPEC_LIVE_PASSWORD", "testpass")
        username = os.environ.get("ICALDAV_SPEC_LIVE_USERNAME") or user
        token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
        prefix = os.environ.get("ICALDAV_SPEC_LIVE_PREFIX") or f"/{username}"
        async with CalDavWireBridge(
            base_url=live_url,
            path_prefix=prefix,
            default_headers={"Authorization": f"Basic {token}"},
        ) as wire_bridge:
            yield wire_bridge
        return
    raise ValueError(f"Unsupported bridge param: {param!r}")


@pytest.fixture(params=bridge_params())
async def bridge(request: pytest.FixtureRequest) -> AsyncGenerator[CalDavWireBridge]:
    """Yield a zero-fixup `CalDavWireBridge` for in-process backends or a live URL."""
    async with open_wire_bridge(request.param) as wire_bridge:
        yield wire_bridge


@contextlib.asynccontextmanager
async def open_multi_user_bridge(
    backend: StoreBackend,
    principals: Sequence[PrincipalInfo],
    *,
    owner_href: str,
) -> AsyncGenerator[CalDavWireBridge]:
    """Open a `CalDavWireBridge` seeded with `principals` and `X-Test-User` middleware."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    principal_store = InMemoryPrincipalStore(principals=list(principals))
    app = create_app(
        store,
        principal_store=principal_store,
        auth=ANON_AUTH,
        owner_href=owner_href,
    )
    app.middlewares.insert(0, user_header_middleware)
    try:
        async with CalDavWireBridge(app=app) as wire_bridge:
            yield wire_bridge
    finally:
        await principal_store.close()
        await store.close()


@pytest.fixture(params=BACKENDS)
async def multi_user_bridge(
    request: pytest.FixtureRequest,
) -> AsyncGenerator[CalDavWireBridge]:
    """Yield a `CalDavWireBridge` with `alice` and `bob` principals and user middleware."""
    async with open_multi_user_bridge(
        request.param, (_ALICE, _BOB), owner_href=_ALICE.principal_path
    ) as wire_bridge:
        yield wire_bridge


def _resolve_live_spec_policy() -> PolicyConfig:
    profile = os.environ.get("ICALDAV_SPEC_LIVE_POLICY", "").strip() or None
    raw_modes = os.environ.get("ICALDAV_SPEC_LIVE_POLICY_MODES", "").strip()
    try:
        modes = parse_policy_modes_csv(raw_modes) if raw_modes else None
        return resolve_policy_profile(profile, modes)
    except ValueError as err:
        raise pytest.UsageError(str(err)) from err


def pytest_configure() -> None:
    """Fail fast on invalid live spec policy env vars before running tests."""
    if (
        os.environ.get("ICALDAV_SPEC_LIVE_POLICY", "").strip()
        or os.environ.get("ICALDAV_SPEC_LIVE_POLICY_MODES", "").strip()
    ):
        _resolve_live_spec_policy()


def _spec_policy_for_node(node: object) -> PolicyConfig:
    callspec = getattr(node, "callspec", None)
    if callspec is not None and (
        callspec.params.get("bridge") == "live"
        or callspec.params.get("seeded_bridge") == "live"
    ):
        return _resolve_live_spec_policy()
    return ICALDAV_SERVER_POLICY


@pytest.fixture
def spec_policy(request: pytest.FixtureRequest) -> PolicyConfig:
    """Return `ICALDAV_SERVER_POLICY` for in-process targets or the live server policy."""
    return _spec_policy_for_node(request.node)


def _is_live_compliance_file(path: object) -> bool:
    parent = getattr(path, "parent", None)
    name = getattr(path, "name", "")
    return (
        getattr(parent, "name", "") == "compliance"
        and isinstance(name, str)
        and name.endswith("_compliance.py")
    )


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Reset recorded live op kinds and run the live coverage gate after compliance suites."""
    reset_live_evaluated_op_kinds()
    gate_items = [
        item
        for item in items
        if item.name == "test_live_compliance_exercises_every_invariant_op_kind"
    ]
    if not gate_items:
        return
    items[:] = [item for item in items if item not in gate_items] + gate_items


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item: pytest.Item) -> Generator[None]:
    """Record live `(check_name, operation['kind'])` calls from compliance tests only."""
    if _is_live_compliance_file(item.path):
        with record_live_op_kinds():
            yield
        return
    yield
