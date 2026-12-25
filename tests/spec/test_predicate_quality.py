"""Unit tests for `script/check-predicate-quality`."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from .invariant_schema import InvariantExample, SpecInvariant

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPT_PATH = REPO_ROOT / "script" / "check-predicate-quality"


def _load_audit_module() -> types.ModuleType:
    """Load `script/check-predicate-quality` as a Python module."""
    name = "check_predicate_quality"
    if name in sys.modules:
        return sys.modules[name]
    loader = importlib.machinery.SourceFileLoader(name, str(SCRIPT_PATH))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


AUDIT = _load_audit_module()


def test_find_violation_sites_detects_append_and_nonempty_return() -> None:
    """`find_violation_sites` matches violation appends and non-empty list returns only."""
    source = """
def check(ex, policy):
    items = []
    items.append("not a violation")
    violations = []
    if not ex.response:
        return ["missing response"]
    if ex.response.get("bad"):
        violations.append("bad response")
    return []
"""
    sites = AUDIT.find_violation_sites(source, "<test>")
    assert [(s.lineno, s.kind) for s in sites] == [
        (7, "return_list"),
        (9, "append"),
    ]


def test_audit_module_classifies_killed_uncovered_and_masked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`audit_module` separates killed, uncovered, and masked violation sites."""
    pred_file = tmp_path / "_synthetic_pred.py"
    pred_file.write_text(
        """
def _check_synth(ex, _policy):
    violations = []
    resp = ex.response or {}
    if resp.get("killed_bug"):
        violations.append("killed bug")
    if resp.get("uncovered_bug"):
        violations.append("uncovered bug")
    if resp.get("masked_bug"):
        violations.append("masked bug A")
        violations.append("masked bug B")
    return violations

SYNTH_PREDICATES = {"synth_check": _check_synth}
""",
        encoding="utf-8",
    )

    mod_name = "tests.spec.predicates._synthetic_pred"
    ns: dict[str, Any] = {
        "__name__": mod_name,
        "__package__": "tests.spec.predicates",
        "__file__": str(pred_file),
    }
    exec(compile(pred_file.read_text(encoding="utf-8"), str(pred_file), "exec"), ns)
    fake_mod = types.ModuleType(mod_name)
    fake_mod.__dict__.update(ns)
    monkeypatch.setitem(sys.modules, mod_name, fake_mod)
    monkeypatch.setitem(
        AUDIT.INVARIANT_REGISTRY, "synth_check", ns["SYNTH_PREDICATES"]["synth_check"]
    )

    fake_inv = SpecInvariant.model_construct(
        id="I-SYNTH-001",
        check="synth_check",
        negative_examples=[
            InvariantExample(name="kills-one", response={"killed_bug": True}),
            InvariantExample(name="masks-two", response={"masked_bug": True}),
        ],
    )
    res = AUDIT.audit_module(pred_file, {"synth_check": [fake_inv]})

    assert res.total_sites == 4
    assert [s.lineno for s in res.killed_sites] == [6]
    assert [s.lineno for s in res.uncovered_sites] == [8]
    assert [s.lineno for s in res.masked_sites] == [10, 11]
    assert res.kill_rate == 25.0


def test_main_threshold_and_ratchet_flags_enforce_exit_codes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`--min-kill-rate`, `--max-uncovered`, and `--ratchet` enforce thresholds on a synthetic module."""
    pred_file = tmp_path / "synth_mod.py"
    pred_file.write_text(
        """
def _check_synth(ex, _policy):
    violations = []
    resp = ex.response or {}
    if resp.get("a"):
        violations.append("a failed")
    if resp.get("b"):
        violations.append("b failed")
    return violations

SYNTH_PREDICATES = {"synth_mod_check": _check_synth}
""",
        encoding="utf-8",
    )
    mod_name = "tests.spec.predicates.synth_mod"
    ns: dict[str, Any] = {
        "__name__": mod_name,
        "__package__": "tests.spec.predicates",
        "__file__": str(pred_file),
    }
    exec(compile(pred_file.read_text(encoding="utf-8"), str(pred_file), "exec"), ns)
    fake_mod = types.ModuleType(mod_name)
    fake_mod.__dict__.update(ns)
    monkeypatch.setitem(sys.modules, mod_name, fake_mod)
    monkeypatch.setitem(
        AUDIT.INVARIANT_REGISTRY,
        "synth_mod_check",
        ns["SYNTH_PREDICATES"]["synth_mod_check"],
    )
    fake_inv = SpecInvariant.model_construct(
        id="I-SYNTH-002",
        check="synth_mod_check",
        negative_examples=[InvariantExample(name="kills-a", response={"a": True})],
    )
    monkeypatch.setattr(AUDIT, "PREDICATES_DIR", tmp_path)
    monkeypatch.setattr(AUDIT, "load_all_invariants", lambda: [fake_inv])

    assert AUDIT.main(["--module", "synth_mod", "--min-kill-rate", "50"]) == 0
    assert AUDIT.main(["--module", "synth_mod", "--min-kill-rate", "75"]) == 1
    assert AUDIT.main(["--module", "synth_mod", "--max-uncovered", "1"]) == 0
    assert AUDIT.main(["--module", "synth_mod", "--max-uncovered", "0"]) == 1
    # Unlisted new modules default to a ratchet cap of 0 uncovered sites.
    assert AUDIT.main(["--module", "synth_mod", "--ratchet"]) == 1


def test_audit_live_input_keys_detects_unused_key_in_evaluate_raw(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`audit_live_input_keys` flags literal dict keys never read by the predicate."""
    compliance_file = tmp_path / "test_caldav_fake_compliance.py"
    compliance_file.write_text(
        """
def test_fake():
    evaluate_raw(
        "fake_check",
        policy=POLICY,
        response={"used_key": 1, "typo_key": 2},
    )
""",
        encoding="utf-8",
    )

    def _fake_pred(ex: InvariantExample, _policy: Any) -> list[str]:
        resp = ex.response or {}
        return [] if resp.get("used_key") == 1 else ["bad"]

    monkeypatch.setitem(AUDIT.INVARIANT_REGISTRY, "fake_check", _fake_pred)
    fake_inv = SpecInvariant.model_construct(
        id="I-FAKE-001",
        check="fake_check",
        positive_examples=[InvariantExample(name="ok", response={"used_key": 1})],
        negative_examples=[InvariantExample(name="bad", response={"used_key": 0})],
    )

    findings = AUDIT.audit_live_input_keys(
        [fake_inv], compliance_files=[compliance_file]
    )
    assert len(findings) == 1
    assert findings[0].file == "test_caldav_fake_compliance.py"
    assert findings[0].check == "fake_check"
    assert findings[0].section == "response"
    assert findings[0].key == "typo_key"
