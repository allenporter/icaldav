"""Unit tests for per-server `spec_policy` resolution in `tests/spec/conftest.py`."""

from __future__ import annotations

import os
from collections.abc import Generator
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from ..conftest import _spec_policy_for_node, pytest_configure
from ..oracle_policy import (
    ICALDAV_SERVER_POLICY,
    SERVER_POLICY_PROFILES,
    PutEtagMode,
)


@pytest.fixture
def clean_policy_env() -> Generator[None]:
    """Clear live spec policy env vars for the duration of a test."""
    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("ICALDAV_SPEC_LIVE_POLICY", None)
        os.environ.pop("ICALDAV_SPEC_LIVE_POLICY_MODES", None)
        yield


@pytest.mark.parametrize(
    "node",
    [
        SimpleNamespace(),
        SimpleNamespace(callspec=SimpleNamespace(params={"bridge": "memory"})),
        SimpleNamespace(callspec=SimpleNamespace(params={"bridge": "sqlite"})),
    ],
)
def test_spec_policy_returns_icaldav_for_in_process_targets(node: object) -> None:
    """In-process and unparameterized tests ignore live policy env vars."""
    with patch.dict(
        os.environ,
        {
            "ICALDAV_SPEC_LIVE_POLICY": "radicale",
            "ICALDAV_SPEC_LIVE_POLICY_MODES": "put_etag_mode=OMIT_ALLOWED",
        },
        clear=False,
    ):
        assert _spec_policy_for_node(node) == ICALDAV_SERVER_POLICY


def test_spec_policy_live_defaults_to_icaldav(clean_policy_env: None) -> None:
    """Live bridge defaults to `ICALDAV_SERVER_POLICY` when env vars are unset."""
    live_node = SimpleNamespace(callspec=SimpleNamespace(params={"bridge": "live"}))
    assert _spec_policy_for_node(live_node) == ICALDAV_SERVER_POLICY


def test_spec_policy_live_uses_named_profile_and_mode_overrides(
    clean_policy_env: None,
) -> None:
    """Live bridge selects the named profile and applies `MODE=OPTION` overrides."""
    live_node = SimpleNamespace(callspec=SimpleNamespace(params={"bridge": "live"}))
    with patch.dict(
        os.environ,
        {
            "ICALDAV_SPEC_LIVE_POLICY": "radicale",
            "ICALDAV_SPEC_LIVE_POLICY_MODES": "put_etag_mode=OMIT_ALLOWED",
        },
        clear=False,
    ):
        policy = _spec_policy_for_node(live_node)
    assert (
        policy.sync_level_missing_mode
        == SERVER_POLICY_PROFILES["radicale"].sync_level_missing_mode
    )
    assert (
        policy.non_standard_filter_support_mode
        == SERVER_POLICY_PROFILES["radicale"].non_standard_filter_support_mode
    )
    assert policy.put_etag_mode == PutEtagMode.OMIT_ALLOWED


@pytest.mark.parametrize(
    "env_update",
    [
        {"ICALDAV_SPEC_LIVE_POLICY": "nonexistent"},
        {"ICALDAV_SPEC_LIVE_POLICY_MODES": "bad_entry"},
        {"ICALDAV_SPEC_LIVE_POLICY_MODES": ",,,"},
        {"ICALDAV_SPEC_LIVE_POLICY_MODES": "put_etag_mode=BOGUS"},
    ],
    ids=["unknown-profile", "malformed-override", "empty-csv", "invalid-option"],
)
def test_pytest_configure_rejects_invalid_live_policy_env(
    clean_policy_env: None,
    env_update: dict[str, str],
) -> None:
    """Invalid live policy env vars raise `pytest.UsageError` at startup."""
    with (
        patch.dict(os.environ, env_update, clear=False),
        pytest.raises(pytest.UsageError),
    ):
        pytest_configure()
