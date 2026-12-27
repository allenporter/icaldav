"""Shared pytest configuration, Hypothesis CI profile, and xdist coverage aggregation."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from hypothesis import settings

from tests.spec.invariant_registry import get_live_evaluated_op_kinds
from tests.spec.test_rfc_coverage import (
    INVARIANTS_DIR,
    SPEC_DIR,
    find_missing_live_op_kinds,
    is_filtered_run,
    load_expected_invariant_op_kinds,
)


@dataclass
class _XdistCoverageState:
    live_op_kinds: set[tuple[str, str]] = field(default_factory=set)
    collected_compliance_files: set[str] = field(default_factory=set)
    had_workers: bool = False


_XDIST_STATE_KEY = pytest.StashKey[_XdistCoverageState]()


def _get_xdist_state(config: pytest.Config) -> _XdistCoverageState:
    state = config.stash.get(_XDIST_STATE_KEY, None)
    if state is None:
        state = _XdistCoverageState()
        config.stash[_XDIST_STATE_KEY] = state
    return state


def register_hypothesis_profile() -> None:
    """Register the deterministic CI Hypothesis profile and load it by default.

    Respects an explicit `HYPOTHESIS_PROFILE` environment variable so callers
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

_REPO_ROOT = Path(__file__).resolve().parent.parent


def load_script_module(script_name: str) -> ModuleType:
    """Load an executable Python script under `script/<script_name>` as a module."""
    module_name = script_name.replace("-", "_")
    if module_name in sys.modules:
        return sys.modules[module_name]
    script_path = _REPO_ROOT / "script" / script_name
    loader = importlib.machinery.SourceFileLoader(module_name, str(script_path))
    spec = importlib.util.spec_from_loader(module_name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    loader.exec_module(module)
    return module


def _is_compliance_filename(name: str) -> bool:
    return name.startswith("test_caldav_") and name.endswith("_compliance.py")


@pytest.hookimpl(optionalhook=True)
def pytest_testnodedown(node: Any, error: object) -> None:
    """Aggregate live invariant op-kinds and collected compliance files from xdist workers."""
    state = _get_xdist_state(node.config)
    state.had_workers = True
    workeroutput: dict[str, Any] = getattr(node, "workeroutput", {})
    for pair in workeroutput.get("live_op_kinds", ()):
        state.live_op_kinds.add((pair[0], pair[1]))
    state.collected_compliance_files.update(
        workeroutput.get("live_compliance_files", ())
    )


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """Publish worker live op-kinds under xdist and verify full coverage on the controller."""
    config = session.config
    if hasattr(config, "workerinput"):
        workeroutput: dict[str, Any] = config.workeroutput
        workeroutput["live_op_kinds"] = sorted(get_live_evaluated_op_kinds())
        workeroutput["live_compliance_files"] = sorted(
            {
                item.path.name
                for item in session.items
                if _is_compliance_filename(item.path.name)
            }
        )
        return

    state = config.stash.get(_XDIST_STATE_KEY, None)
    if state is None or not state.had_workers or exitstatus != 0:
        return

    if is_filtered_run(config):
        return

    required_files = {p.name for p in SPEC_DIR.glob("test_caldav_*_compliance.py")}
    if not required_files or not required_files.issubset(
        state.collected_compliance_files
    ):
        return

    expected = load_expected_invariant_op_kinds(INVARIANTS_DIR)
    if not expected:
        print(
            "\nExpected at least one invariant with operation['kind'] branches.",
            file=sys.stderr,
        )
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
        return

    violations = find_missing_live_op_kinds(expected, frozenset(state.live_op_kinds))
    if violations:
        print(
            "\nLive compliance operation-kind coverage violations (xdist aggregated):\n"
            + "\n".join(violations),
            file=sys.stderr,
        )
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
