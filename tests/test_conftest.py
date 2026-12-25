"""Tests for shared pytest configuration and Hypothesis CI profile."""

from __future__ import annotations

import os
from collections.abc import Generator
from unittest.mock import patch

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from .conftest import register_hypothesis_profile


@pytest.fixture
def restore_hypothesis_profile() -> Generator[None]:
    """Restore the active Hypothesis profile after tests that modify it."""
    previous_profile = settings.get_current_profile_name()
    previous_settings = settings.get_profile(previous_profile)
    yield
    settings.register_profile(previous_profile, parent=previous_settings)
    settings.load_profile(previous_profile)


def test_ci_profile_active_by_default() -> None:
    """The deterministic CI Hypothesis profile is loaded by default."""
    active = settings()
    assert settings.get_current_profile_name() == "ci"
    assert active.derandomize is True
    assert active.deadline is None


def test_ci_profile_default_max_examples(
    restore_hypothesis_profile: None,
) -> None:
    """The CI profile defaults to 100 examples when exhaustive mode is unset."""
    with patch.dict(os.environ):
        os.environ.pop("ICALDAV_EXHAUSTIVE_SPEC", None)
        os.environ.pop("HYPOTHESIS_PROFILE", None)
        register_hypothesis_profile()
    active = settings()
    assert settings.get_current_profile_name() == "ci"
    assert active.derandomize is True
    assert active.deadline is None
    assert active.max_examples == 100


def test_ci_profile_exhaustive_max_examples(
    restore_hypothesis_profile: None,
) -> None:
    """The CI profile uses 500 examples when ICALDAV_EXHAUSTIVE_SPEC=1."""
    with patch.dict(os.environ, {"ICALDAV_EXHAUSTIVE_SPEC": "1"}):
        os.environ.pop("HYPOTHESIS_PROFILE", None)
        register_hypothesis_profile()
    active = settings()
    assert settings.get_current_profile_name() == "ci"
    assert active.derandomize is True
    assert active.deadline is None
    assert active.max_examples == 500


def test_hypothesis_profile_env_override(
    restore_hypothesis_profile: None,
) -> None:
    """HYPOTHESIS_PROFILE overrides the default 'ci' profile."""
    with patch.dict(os.environ, {"HYPOTHESIS_PROFILE": "default"}):
        register_hypothesis_profile()
    assert settings.get_current_profile_name() == "default"


@given(value=st.integers())
def test_hypothesis_smoke(value: int) -> None:
    """Verify Hypothesis executes cleanly under the loaded CI profile."""
    assert value + 0 == value
