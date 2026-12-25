"""Offline unit tests for `script/check-caldav-server-tester`."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import shutil
import sys
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "script" / "check-caldav-server-tester"
BASELINE_PATH = REPO_ROOT / "tests" / "caldav_server_tester_baseline.json"


def _load_runner() -> ModuleType:
    loader = importlib.machinery.SourceFileLoader(
        "check_caldav_server_tester", str(SCRIPT_PATH)
    )
    spec = importlib.util.spec_from_loader("check_caldav_server_tester", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    loader.exec_module(module)
    return module


RUNNER = _load_runner()


def test_baseline_matches_pinned_versions() -> None:
    """Keep `tests/caldav_server_tester_baseline.json` aligned with runner pins."""
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    assert baseline["caldav_server_tester_version"] == RUNNER.PINNED_TESTER_VERSION
    assert baseline["caldav_version"] == RUNNER.PINNED_CALDAV_VERSION
    assert RUNNER.compare_baseline(baseline["features"], baseline) == ([], [])


def test_parse_hints_output_and_normalize_strips_volatile_metadata() -> None:
    """Parse Python dict literal safely and drop timestamped `behaviour` notes."""
    raw = (
        "{\n"
        "    'save-load.event.timezone': {'support': 'unsupported', "
        "'behaviour': 'csc_tz_12345.ics rejected'},\n"
        "    'get-current-user-principal.has-calendar': {'value': True},\n"
        "    'create-calendar': {'support': 'full', 'description': 'desc'},\n"
        "}\n"
    )
    parsed = RUNNER.parse_hints_output(raw)
    assert RUNNER.normalize_features(parsed) == {
        "create-calendar": {"support": "full"},
        "get-current-user-principal.has-calendar": {"value": True},
        "save-load.event.timezone": {"support": "unsupported"},
    }


@pytest.mark.parametrize(
    "raw_stdout",
    [
        "",
        "not python",
        "[]",
        "{}",
        "{1: {'support': 'full'}}",
        "{'feat': 'full'}",
        "{'feat': {1: 'full'}}",
        "__import__('os').system('echo pwned')",
    ],
)
def test_parse_hints_output_rejects_invalid_output(raw_stdout: str) -> None:
    """Reject empty, malformed, non-dict, or executable hints payloads."""
    with pytest.raises(RUNNER.TesterError):
        RUNNER.parse_hints_output(raw_stdout)


@pytest.mark.parametrize(
    "raw_features",
    [
        {"feat": {}},
        {"feat": {"support": "nonexistent"}},
        {"feat": {"support": True}},
        {"feat": {"value": ["not-scalar"]}},
    ],
)
def test_normalize_features_rejects_invalid_entries(
    raw_features: dict[str, dict[str, object]],
) -> None:
    """Fail loudly when a feature entry lacks a valid support level or scalar value."""
    with pytest.raises(RUNNER.TesterError):
        RUNNER.normalize_features(raw_features)


@pytest.mark.parametrize(
    ("baseline_overrides", "observed", "expected_fragment"),
    [
        (
            {"caldav_server_tester_version": "0.0.1"},
            {"a": {"support": "full"}},
            "caldav-server-tester version mismatch",
        ),
        (
            {"caldav_version": "0.0.1"},
            {"a": {"support": "full"}},
            "caldav version mismatch",
        ),
        ({}, {}, "a: missing from run"),
        (
            {},
            {"a": {"support": "quirk"}, "obs": {"value": True}},
            "a: support regressed full -> quirk",
        ),
        (
            {},
            {"a": {"support": "unknown"}, "obs": {"value": True}},
            "a: support regressed full -> unknown",
        ),
        (
            {},
            {"a": {"support": "full"}, "obs": {"value": False}},
            "obs: observation changed True -> {'value': False}",
        ),
        (
            {},
            {"a": {"support": "full"}, "obs": {"value": 1}},
            "obs: observation changed True -> {'value': 1}",
        ),
        (
            {},
            {"a": {"value": True}, "obs": {"value": True}},
            "a: expected support 'full'",
        ),
    ],
)
def test_compare_baseline_detects_regressions(
    baseline_overrides: dict[str, object],
    observed: dict[str, dict[str, object]],
    expected_fragment: str,
) -> None:
    """Flag version mismatches, missing features, support drops, and value shifts."""
    baseline = RUNNER.build_baseline_payload(
        {"a": {"support": "full"}, "obs": {"value": True}}
    )
    baseline.update(baseline_overrides)
    regressions, _ = RUNNER.compare_baseline(observed, baseline)
    assert any(expected_fragment in line for line in regressions)


@pytest.mark.parametrize(
    "features_override",
    [
        {},
        {1: {"support": "full"}},
        {"a": {"support": "invalid"}},
    ],
)
def test_compare_baseline_rejects_malformed_features_mapping(
    features_override: object,
) -> None:
    """Return a clear error list for invalid `features` mappings."""
    baseline = RUNNER.build_baseline_payload({"a": {"support": "full"}})
    baseline["features"] = features_override
    regressions, improvements = RUNNER.compare_baseline({}, baseline)
    assert len(regressions) == 1
    assert improvements == []


def test_compare_baseline_rejects_missing_features_and_non_dict_root() -> None:
    """Return clear error lists when the baseline root or `features` key is invalid."""
    baseline = RUNNER.build_baseline_payload({"a": {"support": "full"}})
    baseline.pop("features")
    assert len(RUNNER.compare_baseline({}, baseline)[0]) == 1
    assert RUNNER.compare_baseline({}, []) == (["baseline JSON must be an object"], [])


def test_compare_baseline_reports_improvement_and_new_feature() -> None:
    """Pass and report ratchet hints when support improves or a new feature appears."""
    baseline = RUNNER.build_baseline_payload(
        {"delete.missing.if-match": {"support": "unsupported"}}
    )
    observed: dict[str, dict[str, object]] = {
        "delete.missing.if-match": {"support": "full"},
        "new.feature": {"support": "full"},
    }
    regressions, improvements = RUNNER.compare_baseline(observed, baseline)
    assert regressions == []
    assert improvements == [
        "delete.missing.if-match: support improved unsupported -> full",
        "new.feature: newly observed ({'support': 'full'})",
    ]


def test_main_missing_uvx_returns_2(capsys: pytest.CaptureFixture[str]) -> None:
    """Exit 2 with a helpful message when `uvx` is absent."""
    with patch.object(shutil, "which", return_value=None):
        assert RUNNER.main([]) == 2
    assert "uvx" in capsys.readouterr().err


def test_cli_smoke_update_check_and_regression(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify end-to-end router startup, auth, baseline update, check, and regression."""
    fake_uvx = tmp_path / "uvx"
    payload_file = tmp_path / "hints.txt"
    payload_file.write_text(
        "{\n"
        "    'propfind': {'support': 'full'},\n"
        "    'delete.missing.if-match': {'support': 'unsupported'},\n"
        "}\n",
        encoding="utf-8",
    )
    # Probe the live in-process CalDavRouter with Basic Auth before emitting hints.
    fake_uvx.write_text(
        f"#!{sys.executable}\n"
        "import base64, pathlib, sys, urllib.request\n"
        "args = sys.argv[1:]\n"
        "url = args[args.index('--caldav-url') + 1]\n"
        "user = args[args.index('--caldav-username') + 1]\n"
        "pwd = args[args.index('--caldav-password') + 1]\n"
        "token = base64.b64encode(f'{user}:{pwd}'.encode()).decode()\n"
        "req = urllib.request.Request(url, method='OPTIONS', headers={'Authorization': f'Basic {token}'})\n"
        "opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))\n"
        "with opener.open(req, timeout=5) as resp:\n"
        "    assert resp.status == 200\n"
        f"print(pathlib.Path({str(payload_file)!r}).read_text(encoding='utf-8'))\n",
        encoding="utf-8",
    )
    fake_uvx.chmod(0o755)
    baseline_path = tmp_path / "baseline.json"

    with patch.object(shutil, "which", return_value=str(fake_uvx)):
        assert RUNNER.main(["--baseline", str(baseline_path), "--update-baseline"]) == 0
        capsys.readouterr()

        assert RUNNER.main(["--baseline", str(baseline_path), "--check-baseline"]) == 0
        assert "[OK]" in capsys.readouterr().out

        payload_file.write_text(
            "{\n"
            "    'propfind': {'support': 'broken'},\n"
            "    'delete.missing.if-match': {'support': 'unsupported'},\n"
            "}\n",
            encoding="utf-8",
        )
        assert RUNNER.main(["--baseline", str(baseline_path), "--check-baseline"]) == 1
        assert "propfind: support regressed full -> broken" in capsys.readouterr().err
