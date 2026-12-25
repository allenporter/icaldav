"""Offline unit tests for `script/check-litmus`."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

_SCRIPT_PATH = Path(__file__).resolve().parent.parent / "script" / "check-litmus"


def _load_checker() -> ModuleType:
    loader = importlib.machinery.SourceFileLoader("check_litmus", str(_SCRIPT_PATH))
    spec = importlib.util.spec_from_loader("check_litmus", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    loader.exec_module(mod)
    return mod


_CHECKER = _load_checker()


def test_parse_suite_output_passing() -> None:
    output = (
        "-> running `http':\n"
        "\r 0. init.................. \r 0. init.................. pass\n"
        "\r 1. begin................. \r 1. begin................. pass\n"
        "\r 2. expect100............. \r 2. expect100............. pass\n"
        "\r 3. finish................ \r 3. finish................ pass\n"
        "<- summary for `http': of 4 tests run: 4 passed, 0 failed. 100.0%\n"
    )
    res = _CHECKER.parse_suite_output("http", output)
    assert res == _CHECKER.SuiteResult(
        run=4, passed=4, failed=0, skipped=0, warnings=0, failed_tests=[]
    )


def test_parse_suite_output_failures_skips_warnings_and_redraws() -> None:
    output = (
        "-> running `locks':\n"
        "\r 5. put................... \r 5. put................... "
        "FAIL (PUT of `\x0b\x0c\ufffd\ufffd': 403 Forbidden)\n"
        "\r18. cond_put_corrupt_token \r18. cond_put_corrupt_token SKIPPED\n"
        "\r34. notowner_modify....... WARNING: MOVE failed with 404 not 423\n"
        "    ...................... FAIL (with 4 warnings)\n"
        "    ...................... \r35. refresh............... pass\n"
        "\r36. indirect_refresh...... \r36. indirect_refresh...... "
        "FAIL (indirect refresh LOCK: 412 Precondition Failed)\n"
        "-> 1 test was skipped.\n"
        "<- summary for `locks': of 4 tests run: 1 passed, 3 failed. 25.0%\n"
        "-> 4 warnings were issued.\n"
    )
    res = _CHECKER.parse_suite_output("locks", output)
    assert res == _CHECKER.SuiteResult(
        run=4,
        passed=1,
        failed=3,
        skipped=1,
        warnings=4,
        failed_tests=["5. put", "34. notowner_modify", "36. indirect_refresh"],
    )


def test_format_output_collapses_carriage_return_redraws() -> None:
    raw = (
        "-> running `http':\n"
        "\r 0. init.................. \r 0. init.................. pass\n"
        "\n"
        "    ...................... \r 1. begin................. pass\n"
    )
    assert _CHECKER._format_output(raw) == (
        "-> running `http':\n"
        " 0. init.................. pass\n"
        " 1. begin................. pass"
    )


@pytest.mark.parametrize(
    ("expected_suite", "output"),
    [
        ("http", "no summary here\n"),
        (
            "basic",
            "<- summary for `http': of 1 tests run: 1 passed, 0 failed. 100.0%\n",
        ),
        (
            "basic",
            "<- summary for `basic': of 2 tests run: 1 passed, 1 failed. 50.0%\n",
        ),
        (
            "basic",
            "<- summary for `basic': of 3 tests run: 1 passed, 0 failed. 100.0%\n",
        ),
        (
            "basic",
            "<- summary for `basic': of 0 tests run: 0 passed, 0 failed. 100.0%\n"
            "<- summary for `basic': of 0 tests run: 0 passed, 0 failed. 100.0%\n",
        ),
    ],
)
def test_parse_suite_output_errors(expected_suite: str, output: str) -> None:
    with pytest.raises(_CHECKER.LitmusError):
        _CHECKER.parse_suite_output(expected_suite, output)


@pytest.mark.parametrize(
    ("returncode", "failed", "failed_tests"),
    [
        (2, 0, []),
        (-11, 0, []),
        (0, 1, ["1. foo"]),
        (1, 0, []),
    ],
)
def test_validate_exit_code_rejects_mismatch(
    returncode: int, failed: int, failed_tests: list[str]
) -> None:
    res = _CHECKER.SuiteResult(
        run=1,
        passed=1 - failed,
        failed=failed,
        skipped=0,
        warnings=0,
        failed_tests=failed_tests,
    )
    with pytest.raises(_CHECKER.LitmusError):
        _CHECKER.validate_exit_code("basic", returncode, res)


@pytest.mark.parametrize(
    ("returncode", "failed", "failed_tests"),
    [
        (0, 0, []),
        (1, 1, ["1. foo"]),
    ],
)
def test_validate_exit_code_accepts_matching_code(
    returncode: int, failed: int, failed_tests: list[str]
) -> None:
    res = _CHECKER.SuiteResult(
        run=1,
        passed=1 - failed,
        failed=failed,
        skipped=0,
        warnings=0,
        failed_tests=failed_tests,
    )
    _CHECKER.validate_exit_code("basic", returncode, res)


def test_compare_with_baseline_exact_match() -> None:
    baseline = {
        "litmus_version": "litmus 0.13",
        "suites": {
            "basic": {
                "run": 14,
                "passed": 12,
                "failed": 2,
                "skipped": 2,
                "warnings": 0,
                "failed_tests": ["3. put_get", "4. put_get_utf8_segment"],
            }
        },
    }
    results = {
        "basic": _CHECKER.SuiteResult(
            run=14,
            passed=12,
            failed=2,
            skipped=2,
            warnings=0,
            failed_tests=["3. put_get", "4. put_get_utf8_segment"],
        )
    }
    errors, improved = _CHECKER.compare_with_baseline(
        baseline, results, "litmus 0.13", require_all_suites=True
    )
    assert errors == []
    assert improved == []


def test_compare_with_baseline_reports_improvement() -> None:
    baseline = {
        "litmus_version": "litmus 0.13",
        "suites": {
            "locks": {
                "run": 2,
                "passed": 1,
                "failed": 1,
                "skipped": 0,
                "warnings": 0,
                "failed_tests": ["36. indirect_refresh"],
            }
        },
    }
    results = {
        "locks": _CHECKER.SuiteResult(
            run=2,
            passed=2,
            failed=0,
            skipped=0,
            warnings=1,
            failed_tests=[],
        )
    }
    errors, improved = _CHECKER.compare_with_baseline(
        baseline, results, "litmus 0.13", require_all_suites=True
    )
    assert errors == []
    assert improved == ["locks"]


@pytest.mark.parametrize(
    ("version", "actual", "expected_fragment"),
    [
        (
            "litmus 0.14",
            _CHECKER.SuiteResult(2, 1, 1, 0, 0, ["1. a"]),
            "version mismatch",
        ),
        (
            "litmus 0.13",
            _CHECKER.SuiteResult(1, 0, 1, 0, 0, ["1. a"]),
            "passed decreased",
        ),
        (
            "litmus 0.13",
            _CHECKER.SuiteResult(3, 1, 2, 0, 0, ["1. a", "2. b"]),
            "failed increased",
        ),
        (
            "litmus 0.13",
            _CHECKER.SuiteResult(2, 1, 1, 1, 0, ["1. a"]),
            "skipped increased",
        ),
        (
            "litmus 0.13",
            _CHECKER.SuiteResult(2, 1, 1, 0, 0, ["2. b"]),
            "new failure(s): 2. b",
        ),
        (
            "litmus 0.13",
            _CHECKER.SuiteResult(2, 1, 1, 0, 1, ["1. a"]),
            "warnings increased",
        ),
    ],
)
def test_compare_with_baseline_detects_regressions(
    version: str, actual: object, expected_fragment: str
) -> None:
    baseline = {
        "litmus_version": "litmus 0.13",
        "suites": {
            "basic": {
                "run": 2,
                "passed": 1,
                "failed": 1,
                "skipped": 0,
                "warnings": 0,
                "failed_tests": ["1. a"],
            }
        },
    }
    errors, _ = _CHECKER.compare_with_baseline(
        baseline, {"basic": actual}, version, require_all_suites=True
    )
    assert any(expected_fragment in err for err in errors)


def test_compare_with_baseline_missing_suite() -> None:
    baseline = {
        "litmus_version": "litmus 0.13",
        "suites": {
            "basic": {
                "run": 1,
                "passed": 1,
                "failed": 0,
                "skipped": 0,
                "warnings": 0,
                "failed_tests": [],
            }
        },
    }
    errors, _ = _CHECKER.compare_with_baseline(
        baseline, {}, "litmus 0.13", require_all_suites=True
    )
    assert errors == ["basic: missing from current run"]


def test_compare_with_baseline_subset_ignores_omitted_suites() -> None:
    baseline = {
        "litmus_version": "litmus 0.13",
        "suites": {
            "basic": {
                "run": 1,
                "passed": 1,
                "failed": 0,
                "skipped": 0,
                "warnings": 0,
                "failed_tests": [],
            },
            "http": {
                "run": 1,
                "passed": 1,
                "failed": 0,
                "skipped": 0,
                "warnings": 0,
                "failed_tests": [],
            },
        },
    }
    errors, improved = _CHECKER.compare_with_baseline(
        baseline,
        {"http": _CHECKER.SuiteResult(1, 1, 0, 0, 0, [])},
        "litmus 0.13",
        require_all_suites=False,
    )
    assert errors == []
    assert improved == []


def test_compare_with_baseline_rejects_non_dict_root() -> None:
    errors, improved = _CHECKER.compare_with_baseline(
        [], {}, "litmus 0.13", require_all_suites=True
    )
    assert errors == ["baseline JSON must be an object"]
    assert improved == []


@pytest.mark.parametrize(
    "bad_entry",
    [
        "not-a-dict",
        {
            "run": 1,
            "passed": True,
            "failed": 0,
            "skipped": 0,
            "warnings": 0,
            "failed_tests": [],
        },
        {
            "run": 1,
            "passed": -1,
            "failed": 2,
            "skipped": 0,
            "warnings": 0,
            "failed_tests": ["1. a", "2. b"],
        },
        {
            "run": 2,
            "passed": 1,
            "failed": 0,
            "skipped": 0,
            "warnings": 0,
            "failed_tests": [],
        },
        {
            "run": 1,
            "passed": 1,
            "failed": 0,
            "skipped": 0,
            "warnings": 0,
            "failed_tests": "not-a-list",
        },
    ],
)
def test_compare_with_baseline_rejects_malformed_entry(bad_entry: object) -> None:
    baseline = {"litmus_version": "litmus 0.13", "suites": {"basic": bad_entry}}
    res = _CHECKER.SuiteResult(1, 1, 0, 0, 0, [])
    with pytest.raises(_CHECKER.LitmusError):
        _CHECKER.compare_with_baseline(
            baseline, {"basic": res}, "litmus 0.13", require_all_suites=True
        )


@pytest.mark.parametrize(
    "argv",
    [
        ["--check-baseline", "--update-baseline"],
        ["--update-baseline", "basic"],
        ["nonexistent"],
    ],
)
def test_parse_args_rejects_invalid_combinations(argv: list[str]) -> None:
    with pytest.raises(SystemExit):
        _CHECKER._parse_args(argv)


def test_main_missing_litmus_binary(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(_CHECKER.shutil, "which", lambda _name: None)
    assert _CHECKER.main([]) == 2
    assert "not found on PATH" in capsys.readouterr().err
