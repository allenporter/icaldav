"""Shared pytest configuration and deterministic Hypothesis CI profile."""

from __future__ import annotations

import os

from hypothesis import settings


def register_hypothesis_profile() -> None:
    """Register the deterministic CI Hypothesis profile and load it by default.

    Respects an explicit ``HYPOTHESIS_PROFILE`` environment variable so callers
    can switch profiles without modifying test configuration.
    """
    max_examples = 500 if os.environ.get("ICALDAV_EXHAUSTIVE_SPEC") == "1" else 100
    settings.register_profile(
        "ci",
        derandomize=True,
        deadline=None,
        max_examples=max_examples,
    )
    settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE") or "ci")


register_hypothesis_profile()
