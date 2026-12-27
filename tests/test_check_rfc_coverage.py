"""Tests for `script/check-rfc-coverage` requirement, invariant, and compliance checks."""

from __future__ import annotations

import contextlib
import importlib.machinery
import importlib.util
import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Protocol, cast

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "script" / "check-rfc-coverage"


class _CoverageModule(Protocol):
    def main(
        self, argv: list[str] | None = None, *, repo_root: Path | None = None
    ) -> int: ...


def _load_checker() -> _CoverageModule:
    loader = importlib.machinery.SourceFileLoader(
        "check_rfc_coverage", str(SCRIPT_PATH)
    )
    spec = importlib.util.spec_from_loader("check_rfc_coverage", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    loader.exec_module(module)
    return cast(_CoverageModule, module)


CHECKER = _load_checker()


def _write_repo(
    root: Path,
    *,
    rfcs: list[dict[str, Any]],
    invariants: dict[str, dict[str, Any]],
    compliance_files: dict[str, str],
    planned_rfcs: Any = None,
) -> Path:
    script_copy = root / "script" / "check-rfc-coverage"
    script_copy.parent.mkdir(parents=True, exist_ok=True)

    status_dir = root / "docs" / "rfcs" / "status"
    status_dir.mkdir(parents=True, exist_ok=True)
    index_entries = []
    for rfc_data in rfcs:
        rfc_num = rfc_data["rfc"]
        yaml_rel = f"docs/rfcs/status/rfc{rfc_num}.yaml"
        txt_rel = f"docs/rfcs/rfc{rfc_num}.txt"
        (root / yaml_rel).write_text(yaml.safe_dump(rfc_data), encoding="utf-8")
        (root / txt_rel).write_text(f"RFC {rfc_num}\n", encoding="utf-8")
        index_entries.append(
            {
                "file": yaml_rel,
                "local_txt": txt_rel,
                "rfc": rfc_num,
                "title": f"RFC {rfc_num}",
            }
        )
    index_payload: dict[str, Any] = {"groundtruth_rfcs": index_entries}
    if planned_rfcs is not None:
        index_payload["planned_rfcs"] = planned_rfcs
    (status_dir / "index.yaml").write_text(
        yaml.safe_dump(index_payload), encoding="utf-8"
    )

    inv_dir = root / "tests" / "spec" / "invariants"
    inv_dir.mkdir(parents=True, exist_ok=True)
    for stem, payload in invariants.items():
        (inv_dir / f"{stem}.json").write_text(json.dumps(payload), encoding="utf-8")

    spec_dir = root / "tests" / "spec"
    spec_dir.mkdir(parents=True, exist_ok=True)
    for name, content in compliance_files.items():
        (spec_dir / name).write_text(content, encoding="utf-8")

    return script_copy


def _run(script_path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = CHECKER.main(list(args), repo_root=script_path.parent.parent)
    return subprocess.CompletedProcess(
        args=[str(script_path), *args],
        returncode=rc,
        stdout=out.getvalue(),
        stderr=err.getvalue(),
    )


def _req(
    req_id: str,
    *,
    status: str = "implemented",
    maturity: str = "production_grade",
    summary: str = "Sample requirement.",
    **extra: Any,
) -> dict[str, Any]:
    return {
        "id": req_id,
        "summary": summary,
        "status": status,
        "maturity": maturity,
        **extra,
    }


def _rfc(rfc_num: int, requirements: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "rfc": rfc_num,
        "sections": [{"id": "1", "requirements": requirements}],
    }


def _inv(
    inv_id: str,
    check: str,
    rfcs: list[int],
    *,
    authority: str = "MUST",
) -> dict[str, Any]:
    return {
        "id": inv_id,
        "check": check,
        "authority": authority,
        "citations": [{"rfc": rfc} for rfc in rfcs],
    }


def test_current_repo_passes_with_spec_column_and_details() -> None:
    """The repository passes all checks and `--details` prints the unbacked section."""
    res = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--details"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert "Spec " in res.stdout
    assert "Spec %" in res.stdout
    assert "Normative sections accounted:" in res.stdout
    assert "implemented REQs backed by specs" in res.stdout
    assert "Unbacked implemented/production_grade requirements (" in res.stdout


def test_spec_pct_and_details_exclude_partial_and_handle_zero_implemented(
    tmp_path: Path,
) -> None:
    """`Spec %` counts only `status: implemented` and renders `N/A` when zero are implemented."""
    script = _write_repo(
        tmp_path,
        rfcs=[
            _rfc(
                4918,
                [
                    _req("REQ-4918-1-1", invariants=["I-A-001"]),
                    _req("REQ-4918-1-2", summary="Missing spec."),
                    _req(
                        "REQ-4918-1-3",
                        status="partially_implemented",
                        maturity="prototype",
                        invariants=["I-A-001"],
                    ),
                ],
            ),
            _rfc(
                6578,
                [
                    _req(
                        "REQ-6578-1-1",
                        status="not_implemented",
                        maturity="not_implemented",
                    )
                ],
            ),
        ],
        invariants={"I-A-001": _inv("I-A-001", "check_a", [4918])},
        compliance_files={
            "test_caldav_a_compliance.py": 'def test_a(): evaluate_raw("check_a")\n'
        },
    )
    res = _run(script, "--details")
    assert res.returncode == 1
    assert "REQ-4918-1-2" in res.stderr
    assert "has no linked spec invariant (100% Spec % required)" in res.stderr
    rows = {
        line.split("|")[0].strip(): [cell.strip() for cell in line.split("|")]
        for line in res.stdout.splitlines()
        if line.startswith(("RFC 4918", "RFC 6578"))
    }
    assert rows["RFC 4918"][7] == "1/2"
    assert rows["RFC 4918"][8] == "50.0%"
    assert rows["RFC 6578"][7] == "0/0"
    assert rows["RFC 6578"][8] == "N/A"
    assert "[SUCCESS]" not in res.stdout
    assert "Validation failed with 1 error(s)." in res.stderr
    assert "Unbacked implemented/production_grade requirements (1):" in res.stdout
    assert "REQ-4918-1-2" in res.stdout
    assert "REQ-4918-1-3" not in res.stdout


def test_prod_quality_warning_reports_direct_and_helper_modules_without_failing(
    tmp_path: Path,
) -> None:
    """`production_grade` REQs warn on dirty direct and 1-hop helper modules; prototypes do not."""
    script = _write_repo(
        tmp_path,
        rfcs=[
            _rfc(
                4918,
                [
                    _req("REQ-4918-1-1", invariants=["I-DIRTY-001"]),
                    _req("REQ-4918-1-2", invariants=["I-CLEAN-001"]),
                    _req(
                        "REQ-4918-1-3",
                        status="partially_implemented",
                        maturity="prototype",
                        invariants=["I-DIRTY-001"],
                    ),
                ],
            )
        ],
        invariants={
            "I-DIRTY-001": _inv("I-DIRTY-001", "dirty_check", [4918]),
            "I-CLEAN-001": _inv("I-CLEAN-001", "clean_check", [4918]),
        },
        compliance_files={
            "test_caldav_a_compliance.py": (
                'def test_a():\n    evaluate_raw("dirty_check")\n    evaluate_raw("clean_check")\n'
            )
        },
    )
    pred_dir = tmp_path / "tests" / "spec" / "predicates"
    pred_dir.mkdir(parents=True)
    (pred_dir / "dirty.py").write_text(
        'DIRTY_PREDICATES = {"dirty_check": lambda ex, p: []}\n', encoding="utf-8"
    )
    (pred_dir / "helper.py").write_text("def check(): return []\n", encoding="utf-8")
    (pred_dir / "clean.py").write_text(
        "from .helper import check\n"
        'CLEAN_PREDICATES = {"clean_check": lambda ex, p: check()}\n',
        encoding="utf-8",
    )
    (tmp_path / "script" / "check-predicate-quality").write_text(
        '_UNCOVERED_RATCHET: dict[str, int] = {"dirty.py": 3, "helper.py": 2}\n'
        '_MASKED_RATCHET: dict[str, int] = {"dirty.py": 1}\n',
        encoding="utf-8",
    )

    res = _run(script)
    assert res.returncode == 0, res.stderr
    assert "WARNING: 2 predicate module(s) with uncovered/masked checks" in res.stdout
    assert "dirty.py (uncovered=3, masked=1): REQ-4918-1-1" in res.stdout
    assert "helper.py (uncovered=2, masked=0): REQ-4918-1-2" in res.stdout
    assert "clean.py" not in res.stdout
    assert "REQ-4918-1-3" not in res.stdout


def test_details_reports_none_when_all_backed(tmp_path: Path) -> None:
    """`--details` prints `(none)` when every implemented requirement is backed."""
    script = _write_repo(
        tmp_path,
        rfcs=[_rfc(4918, [_req("REQ-4918-1-1", invariants=["I-A-001"])])],
        invariants={"I-A-001": _inv("I-A-001", "check_a", [4918])},
        compliance_files={
            "test_caldav_a_compliance.py": 'def test_a(): evaluate_raw("check_a")\n'
        },
    )
    res = _run(script, "--details")
    assert res.returncode == 0, res.stderr
    assert "Unbacked implemented/production_grade requirements (0):" in res.stdout
    assert "(none)" in res.stdout


def test_cross_rfc_link_requires_rationale_and_accepts_documented(
    tmp_path: Path,
) -> None:
    """Cross-RFC links fail without `cross_rfc_invariants` and pass with a non-empty rationale."""
    missing = _write_repo(
        tmp_path / "missing",
        rfcs=[_rfc(4791, [_req("REQ-4791-1-1", invariants=["I-A-001"])])],
        invariants={"I-A-001": _inv("I-A-001", "check_a", [4918])},
        compliance_files={
            "test_caldav_a_compliance.py": 'def test_a(): evaluate_raw("check_a")\n'
        },
    )
    res_missing = _run(missing)
    assert res_missing.returncode == 1
    assert "cites RFC [4918], not RFC 4791" in res_missing.stderr

    documented = _write_repo(
        tmp_path / "documented",
        rfcs=[
            _rfc(
                4791,
                [
                    _req(
                        "REQ-4791-1-1",
                        invariants=["I-A-001"],
                        cross_rfc_invariants={"I-A-001": "Builds on RFC 4918."},
                    )
                ],
            )
        ],
        invariants={"I-A-001": _inv("I-A-001", "check_a", [4918])},
        compliance_files={
            "test_caldav_a_compliance.py": 'def test_a(): evaluate_raw("check_a")\n'
        },
    )
    res_doc = _run(documented)
    assert res_doc.returncode == 0, res_doc.stderr


@pytest.mark.parametrize(
    ("cross_rfc", "inv_rfcs", "expected_error"),
    [
        (None, [4791], "must be a mapping"),
        ({"I-A-001": "   "}, [4918], "non-empty rationale"),
        ({"I-OTHER-001": "Not linked."}, [4791], "is not listed in 'invariants'"),
        ({"I-A-001": "Already cites 4791."}, [4791], "is redundant"),
    ],
)
def test_invalid_cross_rfc_invariants_rejected(
    tmp_path: Path,
    cross_rfc: Any,
    inv_rfcs: list[int],
    expected_error: str,
) -> None:
    """Malformed, dangling, empty, or redundant `cross_rfc_invariants` entries fail."""
    script = _write_repo(
        tmp_path,
        rfcs=[
            _rfc(
                4791,
                [
                    _req(
                        "REQ-4791-1-1",
                        invariants=["I-A-001"],
                        cross_rfc_invariants=cross_rfc,
                    )
                ],
            )
        ],
        invariants={"I-A-001": _inv("I-A-001", "check_a", inv_rfcs)},
        compliance_files={
            "test_caldav_a_compliance.py": 'def test_a(): evaluate_raw("check_a")\n'
        },
    )
    res = _run(script)
    assert res.returncode == 1
    assert expected_error in res.stderr
    assert "add rationale in cross_rfc_invariants" not in res.stderr


def test_uncited_policy_invariant_exempt_from_rfc_match(tmp_path: Path) -> None:
    """An uncited `POLICY` invariant links without requiring `cross_rfc_invariants`."""
    script = _write_repo(
        tmp_path,
        rfcs=[_rfc(4791, [_req("REQ-4791-1-1", invariants=["I-POL-001"])])],
        invariants={
            "I-POL-001": {
                "id": "I-POL-001",
                "check": "check_pol",
                "authority": "POLICY",
                "citations": [],
            }
        },
        compliance_files={
            "test_caldav_pol_compliance.py": 'def test_p(): evaluate_raw("check_pol")\n'
        },
    )
    res = _run(script)
    assert res.returncode == 0, res.stderr


@pytest.mark.parametrize(
    "compliance_source",
    [
        'def test_a(): evaluate_raw("check_a")\n',
        'def test_a(): evaluate_raw(check_name="check_a")\n',
        'def test_a(): evaluate_invariant("check_a")\n',
        'def _helper(): evaluate_raw("check_a")\ndef test_a(): _helper()\n',
        'class TestSuite:\n    def _h(self): evaluate_raw("check_a")\n    def test_a(self): self._h()\n',
    ],
)
def test_live_compliance_suite_linkage_passes(
    tmp_path: Path, compliance_source: str
) -> None:
    """Reachable `evaluate_raw` and `evaluate_invariant` calls satisfy live compliance linkage."""
    script = _write_repo(
        tmp_path,
        rfcs=[_rfc(4918, [_req("REQ-4918-1-1", invariants=["I-A-001"])])],
        invariants={"I-A-001": _inv("I-A-001", "check_a", [4918])},
        compliance_files={"test_caldav_a_compliance.py": compliance_source},
    )
    res = _run(script)
    assert res.returncode == 0, res.stderr


@pytest.mark.parametrize(
    "compliance_source",
    [
        'def test_a():\n    # evaluate_raw("check_a")\n    pass\n',
        'def test_a():\n    """evaluate_raw("check_a")"""\n',
        'def _dead_helper(): evaluate_raw("check_a")\ndef test_a(): pass\n',
        'def test_a():\n    def _dead(): evaluate_raw("check_a")\n    pass\n',
        'class TestSuite:\n    def _h(self): evaluate_raw("check_a")\n    def test_a(self): _h()\n',
    ],
)
def test_live_compliance_suite_linkage_fails(
    tmp_path: Path, compliance_source: str
) -> None:
    """Comments, docstrings, dead helpers, and shadowed class methods do not satisfy linkage."""
    script = _write_repo(
        tmp_path,
        rfcs=[_rfc(4918, [_req("REQ-4918-1-1", invariants=["I-A-001"])])],
        invariants={"I-A-001": _inv("I-A-001", "check_a", [4918])},
        compliance_files={"test_caldav_a_compliance.py": compliance_source},
    )
    res = _run(script)
    assert res.returncode == 1
    assert "not referenced in any live compliance test" in res.stderr


def test_non_literal_eval_call_is_rejected(tmp_path: Path) -> None:
    """Dynamic check names passed to `evaluate_raw` fail loudly instead of silently passing."""
    script = _write_repo(
        tmp_path,
        rfcs=[_rfc(4918, [_req("REQ-4918-1-1", invariants=["I-A-001"])])],
        invariants={"I-A-001": _inv("I-A-001", "check_a", [4918])},
        compliance_files={
            "test_caldav_a_compliance.py": (
                'NAME = "check_a"\ndef test_a(): evaluate_raw(NAME)\n'
            )
        },
    )
    res = _run(script)
    assert res.returncode == 1
    assert "non-literal check_name" in res.stderr


@pytest.mark.parametrize(
    "xfail_source",
    [
        'import pytest\n@pytest.mark.xfail\ndef test_a(): evaluate_raw("check_a")\n',
        'import pytest\n@pytest.mark.xfail(strict=True, reason="bug")\ndef test_a(): evaluate_raw("check_a")\n',
        'from pytest import mark\n@mark.xfail(strict=True)\ndef test_a(): evaluate_raw("check_a")\n',
        'import pytest\n_NOT_IMPL = pytest.mark.xfail(strict=True)\n@_NOT_IMPL\ndef test_a(): evaluate_raw("check_a")\n',
        'import pytest\npytestmark = pytest.mark.xfail(strict=True)\ndef test_a(): evaluate_raw("check_a")\n',
        'import pytest\n@pytest.mark.parametrize("x", [pytest.param(1, marks=pytest.mark.xfail)])\ndef test_a(x): evaluate_raw("check_a")\n',
        'import pytest\ndef _cases():\n    return [pytest.param(1, marks=pytest.mark.xfail)]\n@pytest.mark.parametrize("x", _cases())\ndef test_a(x): evaluate_raw("check_a")\n',
        'import pytest\ndef _cases():\n    items = []\n    items.append(pytest.param(1, marks=pytest.mark.xfail))\n    return items\n@pytest.mark.parametrize("x", _cases())\ndef test_a(x): evaluate_raw("check_a")\n',
        'import pytest\n@pytest.mark.xfail\nclass TestA:\n    def test_a(self): evaluate_raw("check_a")\n',
        'import pytest\nclass TestA:\n    pytestmark = pytest.mark.xfail\n    def test_a(self): evaluate_raw("check_a")\n',
        'import pytest\ndef test_a():\n    pytest.xfail("bug")\n    evaluate_raw("check_a")\n',
        'import pytest\ndef _h():\n    pytest.xfail("bug")\n    evaluate_raw("check_a")\ndef test_a(): _h()\n',
    ],
)
def test_production_grade_rejects_xfail_live_compliance_test(
    tmp_path: Path, xfail_source: str
) -> None:
    """A `production_grade` requirement fails if any linked live compliance test carries `xfail`."""
    script = _write_repo(
        tmp_path,
        rfcs=[_rfc(4918, [_req("REQ-4918-1-1", invariants=["I-A-001"])])],
        invariants={"I-A-001": _inv("I-A-001", "check_a", [4918])},
        compliance_files={"test_caldav_a_compliance.py": xfail_source},
    )
    res = _run(script)
    assert res.returncode == 1
    assert "carries xfail" in res.stderr


def test_prototype_allows_xfail_and_sibling_production_test_stays_clean(
    tmp_path: Path,
) -> None:
    """An `xfail` on a `prototype` invariant does not taint a passing `production_grade` sibling in the same file."""
    script = _write_repo(
        tmp_path,
        rfcs=[
            _rfc(
                4918,
                [
                    _req("REQ-4918-1-1", invariants=["I-A-001"]),
                    _req(
                        "REQ-4918-1-2",
                        maturity="prototype",
                        invariants=["I-B-001"],
                    ),
                ],
            )
        ],
        invariants={
            "I-A-001": _inv("I-A-001", "check_a", [4918]),
            "I-B-001": _inv("I-B-001", "check_b", [4918]),
        },
        compliance_files={
            "test_caldav_shared_compliance.py": (
                "import pytest\n"
                'def test_a(): evaluate_raw("check_a")\n'
                "@pytest.mark.xfail(strict=True)\n"
                'def test_b(): evaluate_raw("check_b")\n'
            )
        },
    )
    res = _run(script)
    assert res.returncode == 0, res.stderr


def test_duplicate_invariant_check_rejected(tmp_path: Path) -> None:
    """Two invariant JSON files sharing the same `check` predicate fail loudly."""
    script = _write_repo(
        tmp_path,
        rfcs=[_rfc(4918, [_req("REQ-4918-1-1", invariants=["I-A-001"])])],
        invariants={
            "I-A-001": _inv("I-A-001", "check_a", [4918]),
            "I-A-002": _inv("I-A-002", "check_a", [4918]),
        },
        compliance_files={
            "test_caldav_a_compliance.py": 'def test_a(): evaluate_raw("check_a")\n'
        },
    )
    res = _run(script)
    assert res.returncode == 1
    assert "duplicate check predicate 'check_a'" in res.stderr


def test_invariant_id_filename_mismatch_rejected(tmp_path: Path) -> None:
    """An invariant whose `id` does not match its filename stem fails loudly."""
    script = _write_repo(
        tmp_path,
        rfcs=[_rfc(4918, [_req("REQ-4918-1-1", invariants=["I-A-001"])])],
        invariants={
            "I-A-001": _inv("I-A-001", "check_a", [4918]),
            "I-A-003": _inv("I-WRONG-003", "check_c", [4918]),
        },
        compliance_files={
            "test_caldav_a_compliance.py": 'def test_a(): evaluate_raw("check_a")\n'
        },
    )
    res = _run(script)
    assert res.returncode == 1
    assert "must match filename stem 'I-A-003'" in res.stderr


def test_production_grade_requires_implemented_status(tmp_path: Path) -> None:
    """`production_grade` maturity without `implemented` status fails loudly."""
    script = _write_repo(
        tmp_path,
        rfcs=[
            _rfc(
                4918,
                [
                    _req(
                        "REQ-4918-1-1",
                        status="partially_implemented",
                        maturity="production_grade",
                    )
                ],
            )
        ],
        invariants={},
        compliance_files={},
    )
    res = _run(script)
    assert res.returncode == 1
    assert "maturity 'production_grade' requires status 'implemented'" in res.stderr


def test_rfc_number_mismatch_with_index_rejected(tmp_path: Path) -> None:
    """A status YAML whose top-level `rfc` disagrees with `index.yaml` fails loudly."""
    script = _write_repo(
        tmp_path,
        rfcs=[_rfc(4791, [_req("REQ-4791-1-1")])],
        invariants={},
        compliance_files={},
    )
    (tmp_path / "docs" / "rfcs" / "status" / "index.yaml").write_text(
        yaml.safe_dump(
            {
                "groundtruth_rfcs": [
                    {
                        "file": "docs/rfcs/status/rfc4791.yaml",
                        "local_txt": "docs/rfcs/rfc4791.txt",
                        "rfc": 4918,
                        "title": "Mismatch",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    res = _run(script)
    assert res.returncode == 1
    assert "does not match index.yaml (4918)" in res.stderr


_SAMPLE_RFC_TXT = (
    "1.  Conventions\n\n"
    "The key words MUST and MUST NOT are defined in RFC 2119.\n\n"
    "2.  Core Behavior\n\n"
    "Servers MUST validate requests.\n\n"
    "2.1.  Sub-Requirement\n\n"
    "Servers MUST return 400 on malformed input.\n\n"
    "3.  Informational Notes\n\n"
    "This section has no normative keywords.\n"
)


def test_normative_sections_accounted_by_sections_covers_and_non_applicable(
    tmp_path: Path,
) -> None:
    """Normative RFC sections pass when covered by `sections`, `covers`, and `non_applicable_sections`."""
    script = _write_repo(
        tmp_path,
        rfcs=[
            {
                "rfc": 4918,
                "non_applicable_sections": [
                    {"id": "1", "reason": "RFC 2119 boilerplate."}
                ],
                "sections": [
                    {
                        "id": "2",
                        "covers": ["2.1"],
                        "requirements": [
                            _req(
                                "REQ-4918-2-1",
                                status="partially_implemented",
                                maturity="prototype",
                            )
                        ],
                    }
                ],
            }
        ],
        invariants={},
        compliance_files={},
    )
    (tmp_path / "docs" / "rfcs" / "rfc4918.txt").write_text(
        _SAMPLE_RFC_TXT, encoding="utf-8"
    )
    res = _run(script)
    assert res.returncode == 0, res.stderr


def test_unaccounted_normative_section_fails(tmp_path: Path) -> None:
    """A normative RFC section missing from both `sections`/`covers` and `non_applicable_sections` fails."""
    script = _write_repo(
        tmp_path,
        rfcs=[
            {
                "rfc": 4918,
                "non_applicable_sections": [
                    {"id": "1", "reason": "RFC 2119 boilerplate."}
                ],
                "sections": [{"id": "2", "requirements": [_req("REQ-4918-2-1")]}],
            }
        ],
        invariants={},
        compliance_files={},
    )
    (tmp_path / "docs" / "rfcs" / "rfc4918.txt").write_text(
        _SAMPLE_RFC_TXT, encoding="utf-8"
    )
    res = _run(script)
    assert res.returncode == 1
    assert "§2.1 (Sub-Requirement)" in res.stderr


@pytest.mark.parametrize(
    ("extra_rfc_fields", "extra_sec_fields", "expected_error"),
    [
        (
            {"non_applicable_sections": [{"id": "2", "reason": "Duplicate."}]},
            {"covers": ["2.1"]},
            "appears in both 'sections' and 'non_applicable_sections'",
        ),
        (
            {"non_applicable_sections": [{"id": "1", "reason": "   "}]},
            {"covers": ["2.1"]},
            "missing 'id' or 'reason'",
        ),
        (
            {"non_applicable_sections": [{"id": "1", "reason": "Boilerplate."}]},
            {"covers": "2.1"},
            "'covers' must be a list",
        ),
    ],
    ids=["duplicate-section", "empty-na-reason", "non-list-covers"],
)
def test_invalid_normative_section_metadata_rejected(
    tmp_path: Path,
    extra_rfc_fields: dict[str, Any],
    extra_sec_fields: dict[str, Any],
    expected_error: str,
) -> None:
    """Malformed or overlapping `covers` and `non_applicable_sections` entries fail loudly."""
    script = _write_repo(
        tmp_path,
        rfcs=[
            {
                "rfc": 4918,
                **extra_rfc_fields,
                "sections": [
                    {
                        "id": "2",
                        **extra_sec_fields,
                        "requirements": [_req("REQ-4918-2-1")],
                    }
                ],
            }
        ],
        invariants={},
        compliance_files={},
    )
    (tmp_path / "docs" / "rfcs" / "rfc4918.txt").write_text(
        _SAMPLE_RFC_TXT, encoding="utf-8"
    )
    res = _run(script)
    assert res.returncode == 1
    assert expected_error in res.stderr


def test_planned_rfcs_rendered_without_affecting_coverage(tmp_path: Path) -> None:
    """Valid `planned_rfcs` entries print in the roadmap table without altering coverage math."""
    script = _write_repo(
        tmp_path,
        rfcs=[_rfc(4918, [_req("REQ-4918-1-1", invariants=["I-A-001"])])],
        invariants={"I-A-001": _inv("I-A-001", "check_a", [4918])},
        compliance_files={
            "test_caldav_a_compliance.py": 'def test_a(): evaluate_raw("check_a")\n'
        },
        planned_rfcs=[
            {
                "spec": "RFC 8620",
                "title": "JMAP Core",
                "track": "jmap",
                "priority": "p1",
                "state": "ready",
                "blocked_by": [],
            },
            {
                "spec": "RFC 7265",
                "title": "jCal",
                "track": "caldav",
                "priority": "p3",
                "state": "blocked",
                "blocked_by": ["ical: jCal codec"],
            },
        ],
    )
    res = _run(script)
    assert res.returncode == 0, res.stderr
    assert "Planned / Blocked RFCs (Roadmap)" in res.stdout
    assert "RFC 8620" in res.stdout
    assert "ical: jCal codec" in res.stdout
    assert (
        "(1/1 implemented REQs backed by specs, 0/1 with Diff/PBT, 1/1 spec invariants linked)"
        in res.stdout
    )


@pytest.mark.parametrize(
    ("planned_rfcs", "expected_error"),
    [
        ("not-a-list", "'planned_rfcs' must be a list"),
        (
            [
                {
                    "spec": "rfc4918",
                    "title": "Duplicate Active",
                    "track": "caldav",
                    "priority": "p1",
                    "state": "ready",
                }
            ],
            "already in groundtruth_rfcs",
        ),
        (
            [
                {
                    "spec": "RFC 8620",
                    "title": "JMAP Core",
                    "track": "jmap",
                    "priority": "p1",
                    "state": "ready",
                },
                {
                    "spec": "rfc 8620",
                    "title": "JMAP Core Duplicate",
                    "track": "jmap",
                    "priority": "p1",
                    "state": "ready",
                },
            ],
            "duplicate planned_rfcs spec 'rfc 8620'",
        ),
        (
            [
                {
                    "spec": "RFC 8984",
                    "title": "JSCalendar",
                    "track": "jmap",
                    "priority": "p2",
                    "state": "blocked",
                    "blocked_by": [],
                }
            ],
            "has state 'blocked' without 'blocked_by'",
        ),
        (
            [
                {
                    "spec": "RFC 8620",
                    "title": "JMAP Core",
                    "track": "jmap",
                    "priority": "p1",
                    "state": "ready",
                    "blocked_by": ["ical: something"],
                }
            ],
            "has state 'ready' with non-empty 'blocked_by'",
        ),
        (
            [
                {
                    "spec": "RFC 6638",
                    "title": "CalDAV Scheduling",
                    "track": "caldav",
                    "priority": "p1",
                    "state": "out_of_scope",
                }
            ],
            "priority 'p1' conflicts with state 'out_of_scope'",
        ),
        (
            [
                {
                    "spec": "RFC 8620",
                    "title": "JMAP Core",
                    "track": "smtp",
                    "priority": "p1",
                    "state": "ready",
                }
            ],
            "invalid track 'smtp'",
        ),
    ],
    ids=[
        "non-list",
        "overlaps-groundtruth",
        "duplicate-spec",
        "blocked-without-blockers",
        "ready-with-blockers",
        "out-of-scope-mismatch",
        "invalid-track",
    ],
)
def test_invalid_planned_rfcs_rejected(
    tmp_path: Path,
    planned_rfcs: Any,
    expected_error: str,
) -> None:
    """Malformed, duplicate, or inconsistent `planned_rfcs` entries fail validation."""
    script = _write_repo(
        tmp_path,
        rfcs=[_rfc(4918, [_req("REQ-4918-1-1")])],
        invariants={},
        compliance_files={},
        planned_rfcs=planned_rfcs,
    )
    res = _run(script)
    assert res.returncode == 1
    assert expected_error in res.stderr


def test_duplicate_req_id_within_rfc_rejected(tmp_path: Path) -> None:
    """Duplicate `REQ-*` IDs within the same RFC status YAML fail loudly."""
    script = _write_repo(
        tmp_path,
        rfcs=[
            _rfc(
                4918,
                [
                    _req("REQ-4918-1-1"),
                    _req("REQ-4918-1-1", summary="Duplicate requirement."),
                ],
            )
        ],
        invariants={},
        compliance_files={},
    )
    res = _run(script)
    assert res.returncode == 1
    assert "duplicate requirement id 'REQ-4918-1-1'" in res.stderr


def test_duplicate_req_id_across_rfcs_rejected(tmp_path: Path) -> None:
    """Duplicate `REQ-*` IDs across different RFC status YAMLs fail loudly."""
    script = _write_repo(
        tmp_path,
        rfcs=[
            _rfc(4918, [_req("REQ-SHARED-1")]),
            _rfc(6578, [_req("REQ-SHARED-1")]),
        ],
        invariants={},
        compliance_files={},
    )
    res = _run(script)
    assert res.returncode == 1
    assert "duplicate requirement id 'REQ-SHARED-1'" in res.stderr
    assert "already defined in rfc4918.yaml" in res.stderr


@pytest.mark.parametrize(
    ("rfc_payload", "expected_error"),
    [
        (
            {
                "rfc": 4918,
                "sections": [
                    {"id": "2", "requirements": [_req("REQ-4918-2-1")]},
                    {"id": "2", "requirements": [_req("REQ-4918-2-2")]},
                ],
            },
            "duplicate section/covers id '2'",
        ),
        (
            {
                "rfc": 4918,
                "sections": [
                    {
                        "id": "2",
                        "covers": ["2.1", "2.1"],
                        "requirements": [_req("REQ-4918-2-1")],
                    }
                ],
            },
            "duplicate section/covers id '2.1'",
        ),
        (
            {
                "rfc": 4918,
                "sections": [
                    {
                        "id": "2",
                        "covers": ["3"],
                        "requirements": [_req("REQ-4918-2-1")],
                    },
                    {"id": "3", "requirements": [_req("REQ-4918-3-1")]},
                ],
            },
            "duplicate section/covers id '3'",
        ),
        (
            {
                "rfc": 4918,
                "non_applicable_sections": [
                    {"id": "1", "reason": "Boilerplate."},
                    {"id": "1", "reason": "Duplicate boilerplate."},
                ],
                "sections": [{"id": "2", "requirements": [_req("REQ-4918-2-1")]}],
            },
            "duplicate non_applicable_sections id '1'",
        ),
    ],
    ids=[
        "duplicate-section-id",
        "duplicate-covers-id",
        "covers-overlaps-section-id",
        "duplicate-non-applicable-id",
    ],
)
def test_duplicate_section_and_non_applicable_ids_rejected(
    tmp_path: Path,
    rfc_payload: dict[str, Any],
    expected_error: str,
) -> None:
    """Duplicate `sections`, `covers`, and `non_applicable_sections` IDs fail loudly."""
    script = _write_repo(
        tmp_path,
        rfcs=[rfc_payload],
        invariants={},
        compliance_files={},
    )
    res = _run(script)
    assert res.returncode == 1
    assert expected_error in res.stderr


_SAMPLE_RFC_WITH_APPENDICES_TXT = (
    "1.  Conventions\n\n"
    "The key words MUST and MUST NOT are defined in RFC 2119.\n\n"
    "2.  Core Behavior\n\n"
    "Servers MUST validate requests.\n\n"
    "Appendix A.  Informative Notes\n\n"
    "No normative keywords here.\n\n"
    "Appendix B. Method Privilege Table (Normative)\n\n"
    "Denied privileges MUST cause access to be denied.\n\n"
    "B.1.  Extra Rule\n\n"
    "Servers SHALL enforce this rule.\n"
)


def test_normative_appendices_detected_and_accounted(tmp_path: Path) -> None:
    """Normative appendices (single or double space) and subsections must be accounted for."""
    unaccounted = _write_repo(
        tmp_path / "missing",
        rfcs=[
            {
                "rfc": 4918,
                "non_applicable_sections": [
                    {"id": "1", "reason": "RFC 2119 boilerplate."}
                ],
                "sections": [{"id": "2", "requirements": [_req("REQ-4918-2-1")]}],
            }
        ],
        invariants={},
        compliance_files={},
    )
    (tmp_path / "missing" / "docs" / "rfcs" / "rfc4918.txt").write_text(
        _SAMPLE_RFC_WITH_APPENDICES_TXT, encoding="utf-8"
    )
    res_missing = _run(unaccounted)
    assert res_missing.returncode == 1
    assert "§B (Method Privilege Table (Normative))" in res_missing.stderr
    assert "§B.1 (Extra Rule)" in res_missing.stderr
    assert "§A " not in res_missing.stderr

    accounted = _write_repo(
        tmp_path / "covered",
        rfcs=[
            {
                "rfc": 4918,
                "non_applicable_sections": [
                    {"id": "1", "reason": "RFC 2119 boilerplate."},
                    {"id": "B.1", "reason": "Not applicable."},
                ],
                "sections": [
                    {
                        "id": "2",
                        "covers": ["B"],
                        "requirements": [
                            _req(
                                "REQ-4918-2-1",
                                status="partially_implemented",
                                maturity="prototype",
                            )
                        ],
                    }
                ],
            }
        ],
        invariants={},
        compliance_files={},
    )
    (tmp_path / "covered" / "docs" / "rfcs" / "rfc4918.txt").write_text(
        _SAMPLE_RFC_WITH_APPENDICES_TXT, encoding="utf-8"
    )
    res_covered = _run(accounted)
    assert res_covered.returncode == 0, res_covered.stderr


@pytest.mark.parametrize(
    ("status", "maturity", "expected_error"),
    [
        (
            "not_implemented",
            "prototype",
            "status 'not_implemented' requires maturity 'not_implemented'",
        ),
        (
            "implemented",
            "not_implemented",
            "status 'implemented' cannot have maturity 'not_implemented'",
        ),
        (
            "partially_implemented",
            "not_implemented",
            "status 'partially_implemented' cannot have maturity 'not_implemented'",
        ),
    ],
)
def test_cross_field_status_maturity_validation(
    tmp_path: Path, status: str, maturity: str, expected_error: str
) -> None:
    """Reject contradictory status/maturity pairs in RFC status YAMLs."""
    script = _write_repo(
        tmp_path,
        rfcs=[
            _rfc(
                4918,
                [_req("REQ-4918-1-1", status=status, maturity=maturity)],
            )
        ],
        invariants={},
        compliance_files={},
    )
    res = _run(script)
    assert res.returncode == 1
    assert expected_error in res.stderr


def test_missing_maturity_field_rejected(tmp_path: Path) -> None:
    """Omitting `maturity` fails instead of silently defaulting to `production_grade`."""
    req = _req("REQ-4918-1-1")
    del req["maturity"]
    script = _write_repo(
        tmp_path,
        rfcs=[_rfc(4918, [req])],
        invariants={},
        compliance_files={},
    )
    res = _run(script)
    assert res.returncode == 1
    assert "invalid maturity 'None'" in res.stderr


@pytest.mark.parametrize(
    ("req_id", "summary", "expected_error"),
    [
        ("BAD-4918-1-1", "Valid summary.", "must start with 'REQ-'"),
        ("REQ-", "Valid summary.", "must start with 'REQ-'"),
        ("REQ-4918-1-1 ", "Valid summary.", "must start with 'REQ-'"),
        ("REQ-4918-1-1", "   ", "missing fields in requirement"),
    ],
    ids=[
        "missing-req-prefix",
        "bare-req-prefix",
        "trailing-whitespace-id",
        "whitespace-summary",
    ],
)
def test_invalid_req_id_prefix_and_blank_summary_rejected(
    tmp_path: Path, req_id: str, summary: str, expected_error: str
) -> None:
    """Requirement IDs must start with `REQ-` and summaries must be non-blank."""
    script = _write_repo(
        tmp_path,
        rfcs=[_rfc(4918, [_req(req_id, summary=summary)])],
        invariants={},
        compliance_files={},
    )
    res = _run(script)
    assert res.returncode == 1
    assert expected_error in res.stderr


def test_invalid_status_reports_missing_maturity_and_still_validates_invariants(
    tmp_path: Path,
) -> None:
    """Invalid `status` does not skip `maturity` or invariant checks or inflate `Pending`."""
    req = _req("REQ-4918-1-1", status="bogus", invariants=["I-A-001"])
    del req["maturity"]
    script = _write_repo(
        tmp_path,
        rfcs=[_rfc(4918, [req])],
        invariants={"I-A-001": _inv("I-A-001", "check_a", [4918])},
        compliance_files={
            "test_caldav_a_compliance.py": 'def test_a(): evaluate_raw("check_a")\n'
        },
    )
    res = _run(script)
    assert res.returncode == 1
    assert "invalid status 'bogus'" in res.stderr
    assert "invalid maturity 'None'" in res.stderr
    assert "not linked to any RFC requirement" not in res.stderr
    row = next(
        [cell.strip() for cell in line.split("|")]
        for line in res.stdout.splitlines()
        if line.startswith("RFC 4918")
    )
    assert row[1] == "0"
    assert row[4] == "0"


def test_normative_sections_accounted_count_printed(tmp_path: Path) -> None:
    """Report prints exact accounted/total normative section count."""
    script = _write_repo(
        tmp_path,
        rfcs=[
            {
                "rfc": 4918,
                "non_applicable_sections": [
                    {"id": "1", "reason": "RFC 2119 boilerplate."}
                ],
                "sections": [
                    {
                        "id": "2",
                        "covers": ["2.1"],
                        "requirements": [
                            _req(
                                "REQ-4918-2-1",
                                status="partially_implemented",
                                maturity="prototype",
                            )
                        ],
                    }
                ],
            }
        ],
        invariants={},
        compliance_files={},
    )
    (tmp_path / "docs" / "rfcs" / "rfc4918.txt").write_text(
        _SAMPLE_RFC_TXT, encoding="utf-8"
    )
    res = _run(script)
    assert res.returncode == 0, res.stderr
    assert "Normative sections accounted: 3/3" in res.stdout


def test_diff_pbt_not_applicable_excludes_static_req_from_denominator(
    tmp_path: Path,
) -> None:
    """`diff_pbt_not_applicable` removes static REQs from the Diff/PBT denominator and --details."""
    req = _req("REQ-4918-1-1", invariants=["I-TEST-001"])
    req["diff_pbt_not_applicable"] = "Static header advertisement."
    script = _write_repo(
        tmp_path,
        rfcs=[{"rfc": 4918, "sections": [{"id": "1", "requirements": [req]}]}],
        invariants={"I-TEST-001": _inv("I-TEST-001", "test_check", [4918])},
        compliance_files={
            "test_caldav_t_compliance.py": (
                "def test_live():\n    evaluate_raw('test_check')\n"
            )
        },
    )
    res = _run(script, "--details")
    assert res.returncode == 0, res.stderr
    assert "0/0 with Diff/PBT" in res.stdout
    assert "without Diff/PBT coverage (0):" in res.stdout


@pytest.mark.parametrize("bad_value", ["", "   ", True, 42])
def test_diff_pbt_not_applicable_rejects_empty_or_non_string(
    tmp_path: Path, bad_value: object
) -> None:
    """`diff_pbt_not_applicable` must be a non-empty reason string."""
    req = _req("REQ-4918-1-1", invariants=["I-TEST-001"])
    req["diff_pbt_not_applicable"] = bad_value
    script = _write_repo(
        tmp_path,
        rfcs=[{"rfc": 4918, "sections": [{"id": "1", "requirements": [req]}]}],
        invariants={"I-TEST-001": _inv("I-TEST-001", "test_check", [4918])},
        compliance_files={
            "test_caldav_t_compliance.py": (
                "def test_live():\n    evaluate_raw('test_check')\n"
            )
        },
    )
    res = _run(script)
    assert res.returncode == 1
    assert "'diff_pbt_not_applicable' must be a non-empty reason string" in res.stderr


def test_diff_pbt_not_applicable_rejects_req_with_existing_pbt_coverage(
    tmp_path: Path,
) -> None:
    """Marking a REQ `diff_pbt_not_applicable` fails if it already has Diff/PBT coverage."""
    req = _req("REQ-4918-1-1", invariants=["I-TEST-001"])
    req["diff_pbt_not_applicable"] = "Claimed static."
    script = _write_repo(
        tmp_path,
        rfcs=[{"rfc": 4918, "sections": [{"id": "1", "requirements": [req]}]}],
        invariants={"I-TEST-001": _inv("I-TEST-001", "test_check", [4918])},
        compliance_files={
            "test_caldav_t_compliance.py": (
                "def test_live():\n    evaluate_raw('test_check')\n"
            ),
            "test_hypothesis_pbt.py": (
                "import pytest\n"
                "@pytest.mark.spec_invariant('I-TEST-001')\n"
                "def test_pbt():\n    pass\n"
            ),
        },
    )
    res = _run(script)
    assert res.returncode == 1
    assert (
        "marked 'diff_pbt_not_applicable' but already has Diff/PBT coverage"
        in res.stderr
    )
