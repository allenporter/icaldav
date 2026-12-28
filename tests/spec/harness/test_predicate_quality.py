"""Unit tests for `script/check-predicate-quality`."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import sys
import types
from pathlib import Path
from typing import Any
from unittest.mock import patch

from ..invariant_schema import InvariantExample, SpecInvariant

REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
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


def test_audit_module_classifies_killed_uncovered_and_masked(tmp_path: Path) -> None:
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

    fake_inv = SpecInvariant.model_construct(
        id="I-SYNTH-001",
        check="synth_check",
        negative_examples=[
            InvariantExample(name="kills-one", response={"killed_bug": True}),
            InvariantExample(name="masks-two", response={"masked_bug": True}),
        ],
    )
    with (
        patch.dict(sys.modules, {mod_name: fake_mod}),
        patch.dict(
            AUDIT.INVARIANT_REGISTRY,
            {"synth_check": ns["SYNTH_PREDICATES"]["synth_check"]},
        ),
    ):
        res = AUDIT.audit_module(pred_file, {"synth_check": [fake_inv]})

    assert res.total_sites == 4
    assert [s.lineno for s in res.killed_sites] == [6]
    assert [s.lineno for s in res.uncovered_sites] == [8]
    assert [s.lineno for s in res.masked_sites] == [10, 11]
    assert res.kill_rate == 25.0


def _write_synth_predicate_module(
    tmp_path: Path, stem: str, source: str, check_name: str, dict_name: str
) -> tuple[str, types.ModuleType, Any]:
    pred_file = tmp_path / f"{stem}.py"
    pred_file.write_text(source, encoding="utf-8")
    mod_name = f"tests.spec.predicates.{stem}"
    ns: dict[str, Any] = {
        "__name__": mod_name,
        "__package__": "tests.spec.predicates",
        "__file__": str(pred_file),
    }
    exec(compile(source, str(pred_file), "exec"), ns)
    fake_mod = types.ModuleType(mod_name)
    fake_mod.__dict__.update(ns)
    return mod_name, fake_mod, ns[dict_name][check_name]


def test_main_threshold_and_ratchet_flags_enforce_exit_codes(tmp_path: Path) -> None:
    """`--min-kill-rate`, `--max-uncovered`, and `--ratchet` enforce thresholds on a synthetic module."""
    source = """
def _check_synth(ex, _policy):
    violations = []
    resp = ex.response or {}
    if resp.get("a"):
        violations.append("a failed")
    if resp.get("b"):
        violations.append("b failed")
    return violations

SYNTH_PREDICATES = {"synth_mod_check": _check_synth}
"""
    mod_name, fake_mod, check_fn = _write_synth_predicate_module(
        tmp_path, "synth_mod", source, "synth_mod_check", "SYNTH_PREDICATES"
    )
    fake_inv = SpecInvariant.model_construct(
        id="I-SYNTH-002",
        check="synth_mod_check",
        negative_examples=[InvariantExample(name="kills-a", response={"a": True})],
    )
    with (
        patch.dict(sys.modules, {mod_name: fake_mod}),
        patch.dict(AUDIT.INVARIANT_REGISTRY, {"synth_mod_check": check_fn}),
        patch.object(AUDIT, "PREDICATES_DIR", tmp_path),
        patch.object(AUDIT, "load_all_invariants", lambda: [fake_inv]),
    ):
        assert AUDIT.main(["--module", "synth_mod", "--min-kill-rate", "50"]) == 0
        assert AUDIT.main(["--module", "synth_mod", "--min-kill-rate", "75"]) == 1
        assert AUDIT.main(["--module", "synth_mod", "--max-uncovered", "1"]) == 0
        assert AUDIT.main(["--module", "synth_mod", "--max-uncovered", "0"]) == 1
        # Unlisted new modules default to a ratchet cap of 0 uncovered sites.
        assert AUDIT.main(["--module", "synth_mod", "--ratchet"]) == 1


def test_masked_ratchet_enforces_cap_on_masked_sites(tmp_path: Path) -> None:
    """`--ratchet` fails when masked violation sites exceed `_MASKED_RATCHET`."""
    source = """
def _check_masked(ex, _policy):
    violations = []
    if (ex.response or {}).get("both"):
        violations.append("masked A")
        violations.append("masked B")
    return violations

MASKED_PREDICATES = {"synth_masked_check": _check_masked}
"""
    mod_name, fake_mod, check_fn = _write_synth_predicate_module(
        tmp_path, "synth_masked", source, "synth_masked_check", "MASKED_PREDICATES"
    )
    fake_inv = SpecInvariant.model_construct(
        id="I-SYNTH-004",
        check="synth_masked_check",
        negative_examples=[InvariantExample(name="both", response={"both": True})],
    )
    with (
        patch.dict(sys.modules, {mod_name: fake_mod}),
        patch.dict(AUDIT.INVARIANT_REGISTRY, {"synth_masked_check": check_fn}),
        patch.object(AUDIT, "PREDICATES_DIR", tmp_path),
        patch.object(AUDIT, "load_all_invariants", lambda: [fake_inv]),
    ):
        assert AUDIT.main(["--module", "synth_masked", "--ratchet"]) == 1
        with patch.dict(AUDIT._MASKED_RATCHET, {"synth_masked.py": 2}):
            assert AUDIT.main(["--module", "synth_masked", "--ratchet"]) == 0


def test_audit_live_input_keys_detects_unused_key_in_evaluate_raw(
    tmp_path: Path,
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

    fake_inv = SpecInvariant.model_construct(
        id="I-FAKE-001",
        check="fake_check",
        positive_examples=[InvariantExample(name="ok", response={"used_key": 1})],
        negative_examples=[InvariantExample(name="bad", response={"used_key": 0})],
    )

    with patch.dict(AUDIT.INVARIANT_REGISTRY, {"fake_check": _fake_pred}):
        findings = AUDIT.audit_live_input_keys(
            [fake_inv], compliance_files=[compliance_file]
        )
    assert len(findings) == 1
    assert findings[0].file == "test_caldav_fake_compliance.py"
    assert findings[0].check == "fake_check"
    assert findings[0].section == "response"
    assert findings[0].key == "typo_key"


def test_audit_module_audits_helper_via_consumer_and_restores_sys_modules(
    tmp_path: Path,
) -> None:
    """`audit_module` mutates a helper module through its direct consumer and restores `sys.modules`."""
    helper_file = tmp_path / "synth_helper.py"
    helper_file.write_text(
        """
def check_helper(resp):
    violations = []
    if resp.get("killed_bug"):
        violations.append("helper killed")
    if resp.get("uncovered_bug"):
        violations.append("helper uncovered")
    return violations
""",
        encoding="utf-8",
    )
    consumer_file = tmp_path / "synth_consumer.py"
    consumer_file.write_text(
        """
from .synth_helper import check_helper

def _check_consumer(ex, _policy):
    return check_helper(ex.response or {})

CONSUMER_PREDICATES = {"consumer_check": _check_consumer}
""",
        encoding="utf-8",
    )

    def _load(mod_name: str, path: Path) -> types.ModuleType:
        mod = types.ModuleType(mod_name)
        mod.__package__ = "tests.spec.predicates"
        mod.__file__ = str(path)
        exec(compile(path.read_text(encoding="utf-8"), str(path), "exec"), mod.__dict__)
        return mod

    helper_mod_name = "tests.spec.predicates.synth_helper"
    consumer_mod_name = "tests.spec.predicates.synth_consumer"
    helper_mod = _load(helper_mod_name, helper_file)
    with patch.dict(sys.modules, {helper_mod_name: helper_mod}):
        consumer_mod = _load(consumer_mod_name, consumer_file)
    fake_inv = SpecInvariant.model_construct(
        id="I-SYNTH-003",
        check="consumer_check",
        negative_examples=[
            InvariantExample(name="kills-helper", response={"killed_bug": True})
        ],
    )
    with (
        patch.dict(
            sys.modules,
            {helper_mod_name: helper_mod, consumer_mod_name: consumer_mod},
        ),
        patch.dict(
            AUDIT.INVARIANT_REGISTRY,
            {"consumer_check": consumer_mod.CONSUMER_PREDICATES["consumer_check"]},
        ),
    ):
        res = AUDIT.audit_module(helper_file, {"consumer_check": [fake_inv]})
        assert sys.modules[helper_mod_name] is helper_mod

    assert res.total_sites == 2
    assert [s.lineno for s in res.killed_sites] == [5]
    assert [s.lineno for s in res.uncovered_sites] == [7]
    assert res.kill_rate == 50.0


def test_collect_predicate_read_keys_skips_schema_validation_polling() -> None:
    """`collect_predicate_read_keys` does not mark unread declared schema fields as read."""
    mkcol_inv = SpecInvariant.model_construct(
        id="I-MKCOL-999",
        check="mkcol_creation_and_access",
        positive_examples=[
            InvariantExample(
                name="already-mapped",
                operation={"kind": "already_mapped"},
                response={"status": 405, "cache_control": "no-store"},
            )
        ],
        negative_examples=[],
    )
    read_keys = AUDIT.collect_predicate_read_keys([mkcol_inv])
    assert "error_tag" not in read_keys[("mkcol_creation_and_access", "response")]
    assert (
        "expect_ordinary_collection"
        not in read_keys[("mkcol_creation_and_access", "operation")]
    )
