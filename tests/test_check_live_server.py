"""Offline unit tests for policy profile flags in `script/check-live-server`."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import sys
from collections.abc import Generator
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

import pytest

_SCRIPT_PATH = Path(__file__).resolve().parent.parent / "script" / "check-live-server"


def _load_script() -> ModuleType:
    loader = importlib.machinery.SourceFileLoader(
        "check_live_server", str(_SCRIPT_PATH)
    )
    spec = importlib.util.spec_from_loader("check_live_server", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    loader.exec_module(mod)
    return mod


_SCRIPT = _load_script()


@pytest.fixture
def clean_policy_env() -> Generator[None]:
    """Clear live spec policy env vars for the duration of a test."""
    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("ICALDAV_SPEC_LIVE_POLICY", None)
        os.environ.pop("ICALDAV_SPEC_LIVE_POLICY_MODES", None)
        yield


def test_managed_radicale_defaults_policy_to_radicale(
    clean_policy_env: None,
) -> None:
    args, _ = _SCRIPT._parse_args(["--suite", "spec"])
    env = _SCRIPT._build_env(args, "http://127.0.0.1:5232")
    assert env["ICALDAV_SPEC_LIVE_POLICY"] == "radicale"
    assert "ICALDAV_SPEC_LIVE_POLICY_MODES" not in env


def test_managed_radicale_honors_explicit_policy_flag(
    clean_policy_env: None,
) -> None:
    args, _ = _SCRIPT._parse_args(["--suite", "spec", "--policy", "icaldav"])
    with patch.dict(os.environ, {"ICALDAV_SPEC_LIVE_POLICY": "radicale"}, clear=False):
        env = _SCRIPT._build_env(args, "http://127.0.0.1:5232")
    assert env["ICALDAV_SPEC_LIVE_POLICY"] == "icaldav"


def test_managed_radicale_honors_policy_env(clean_policy_env: None) -> None:
    args, _ = _SCRIPT._parse_args(["--suite", "spec"])
    with patch.dict(os.environ, {"ICALDAV_SPEC_LIVE_POLICY": "icaldav"}, clear=False):
        env = _SCRIPT._build_env(args, "http://127.0.0.1:5232")
    assert env["ICALDAV_SPEC_LIVE_POLICY"] == "icaldav"


def test_explicit_policy_clears_stale_policy_modes_env(
    clean_policy_env: None,
) -> None:
    args, _ = _SCRIPT._parse_args(["--suite", "spec", "--policy", "icaldav"])
    with patch.dict(
        os.environ,
        {"ICALDAV_SPEC_LIVE_POLICY_MODES": "put_etag_mode=OMIT_ALLOWED"},
        clear=False,
    ):
        env = _SCRIPT._build_env(args, "http://127.0.0.1:5232")
    assert env["ICALDAV_SPEC_LIVE_POLICY"] == "icaldav"
    assert "ICALDAV_SPEC_LIVE_POLICY_MODES" not in env


def test_external_url_leaves_policy_unset_unless_configured(
    clean_policy_env: None,
) -> None:
    args, _ = _SCRIPT._parse_args(["--url", "http://127.0.0.1:8080", "--suite", "spec"])
    env = _SCRIPT._build_env(args, "http://127.0.0.1:8080")
    assert "ICALDAV_SPEC_LIVE_POLICY" not in env


def test_external_url_inherits_policy_env_when_flags_omitted(
    clean_policy_env: None,
) -> None:
    args, _ = _SCRIPT._parse_args(["--url", "http://127.0.0.1:8080", "--suite", "spec"])
    with patch.dict(
        os.environ,
        {
            "ICALDAV_SPEC_LIVE_POLICY": "radicale",
            "ICALDAV_SPEC_LIVE_POLICY_MODES": "put_etag_mode=OMIT_ALLOWED",
        },
        clear=False,
    ):
        env = _SCRIPT._build_env(args, "http://127.0.0.1:8080")
    assert env["ICALDAV_SPEC_LIVE_POLICY"] == "radicale"
    assert env["ICALDAV_SPEC_LIVE_POLICY_MODES"] == "put_etag_mode=OMIT_ALLOWED"


def test_policy_and_repeated_policy_mode_forwarded_to_env(
    clean_policy_env: None,
) -> None:
    args, _ = _SCRIPT._parse_args(
        [
            "--url",
            "http://127.0.0.1:8080",
            "--suite",
            "spec",
            "--policy",
            "radicale",
            "--policy-mode",
            "put_etag_mode=OMIT_ALLOWED",
            "--policy-mode",
            "sync_level_missing_mode=STRICT_REQUIRED",
        ]
    )
    env = _SCRIPT._build_env(args, "http://127.0.0.1:8080")
    assert env["ICALDAV_SPEC_LIVE_POLICY"] == "radicale"
    assert (
        env["ICALDAV_SPEC_LIVE_POLICY_MODES"]
        == "put_etag_mode=OMIT_ALLOWED,sync_level_missing_mode=STRICT_REQUIRED"
    )


def test_invalid_policy_flag_rejected_by_argparse() -> None:
    with pytest.raises(SystemExit) as exc_info:
        _SCRIPT._parse_args(["--suite", "spec", "--policy", "unknown-server"])
    assert exc_info.value.code == 2


def test_invalid_policy_mode_fails_before_launching_server(
    clean_policy_env: None,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with patch.object(_SCRIPT, "_start_radicale") as start_mock:
        code = _SCRIPT.main(["--suite", "spec", "--policy-mode", "put_etag_mode=BOGUS"])
    assert code == 2
    assert not start_mock.called
    assert "Invalid option" in capsys.readouterr().err


def test_comma_in_policy_mode_flag_rejected(
    clean_policy_env: None,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with patch.object(_SCRIPT, "_start_radicale") as start_mock:
        code = _SCRIPT.main(
            [
                "--suite",
                "spec",
                "--policy-mode",
                "put_etag_mode=OMIT_ALLOWED,sync_level_missing_mode=STRICT_REQUIRED",
            ]
        )
    assert code == 2
    assert not start_mock.called
    assert "one 'MODE=OPTION' per item" in capsys.readouterr().err
