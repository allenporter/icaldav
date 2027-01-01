"""Offline unit tests for policy profile flags in `script/check-live-server`."""

from __future__ import annotations

import os
from collections.abc import Generator
from unittest.mock import patch

import pytest

from tests.conftest import load_script_module

_SCRIPT = load_script_module("check-live-server")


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


def test_managed_xandikos_defaults_home_path_and_leaves_policy_unset(
    clean_policy_env: None,
) -> None:
    args, _ = _SCRIPT._parse_args(["--server", "xandikos", "--suite", "interop"])
    env = _SCRIPT._build_env(args, "http://127.0.0.1:8080")
    assert env["ICALDAV_LIVE_HOME_PATH"] == "/user/calendars/"
    assert env["ICALDAV_SPEC_LIVE_PREFIX"] == "/user/calendars/"
    assert "ICALDAV_SPEC_LIVE_POLICY" not in env


def test_managed_xandikos_honors_explicit_home_path(
    clean_policy_env: None,
) -> None:
    args, _ = _SCRIPT._parse_args(
        ["--server", "xandikos", "--home-path", "/custom/calendars/"]
    )
    env = _SCRIPT._build_env(args, "http://127.0.0.1:8080")
    assert env["ICALDAV_LIVE_HOME_PATH"] == "/custom/calendars/"
    assert env["ICALDAV_SPEC_LIVE_PREFIX"] == "/custom/calendars/"


def test_managed_baikal_defaults_home_path_and_namespace(
    clean_policy_env: None,
) -> None:
    args, _ = _SCRIPT._parse_args(["--server", "baikal", "--username", "alice"])
    assert args.k8s_namespace == "caldav-test"
    env = _SCRIPT._build_env(args, "http://10.0.0.5/dav.php")
    assert env["ICALDAV_LIVE_HOME_PATH"] == "/calendars/alice/"
    assert env["ICALDAV_SPEC_LIVE_USERNAME"] == "alice"
    assert env["ICALDAV_SPEC_LIVE_PREFIX"] == "/calendars/alice/"
    assert "ICALDAV_SPEC_LIVE_POLICY" not in env


def test_baikal_pod_spec_has_guardrails_and_provisioning() -> None:
    spec = _SCRIPT._baikal_pod_spec("icaldav-baikal-1234", "alice", "secret")
    assert spec["metadata"]["name"] == "icaldav-baikal-1234"
    pod_spec = spec["spec"]
    assert pod_spec["restartPolicy"] == "Never"
    assert pod_spec["activeDeadlineSeconds"] == 1800
    assert len(pod_spec["initContainers"]) == 1
    assert pod_spec["initContainers"][0]["name"] == "provision"
    assert pod_spec["containers"][0]["name"] == "baikal"
    assert pod_spec["containers"][0]["ports"] == [{"containerPort": 80}]


def test_managed_davis_and_stalwart_env_defaults(clean_policy_env: None) -> None:
    davis_args, _ = _SCRIPT._parse_args(["--server", "davis", "--username", "alice"])
    davis_env = _SCRIPT._build_env(davis_args, "http://10.0.0.5:9000/dav")
    assert davis_env["ICALDAV_LIVE_HOME_PATH"] == "/calendars/alice/"
    assert davis_env["ICALDAV_SPEC_LIVE_USERNAME"] == "alice"

    stalwart_args, _ = _SCRIPT._parse_args(
        ["--server", "stalwart", "--username", "admin@example.org"]
    )
    stalwart_env = _SCRIPT._build_env(stalwart_args, "http://10.0.0.6:8080")
    assert stalwart_env["ICALDAV_LIVE_HOME_PATH"] == "/dav/cal/admin%40example.org/"
    assert stalwart_env["ICALDAV_SPEC_LIVE_USERNAME"] == "admin@example.org"


def test_davis_and_stalwart_pod_specs_have_guardrails() -> None:
    davis_spec = _SCRIPT._davis_pod_spec("icaldav-davis-1234", "alice", "secret")
    assert davis_spec["spec"]["restartPolicy"] == "Never"
    assert davis_spec["spec"]["activeDeadlineSeconds"] == 1800
    assert davis_spec["spec"]["containers"][0]["ports"] == [{"containerPort": 9000}]

    stalwart_spec = _SCRIPT._stalwart_pod_spec("icaldav-stalwart-1234")
    assert stalwart_spec["spec"]["restartPolicy"] == "Never"
    assert stalwart_spec["spec"]["activeDeadlineSeconds"] == 1800
    assert stalwart_spec["spec"]["initContainers"][0]["name"] == "bootstrap"
    assert stalwart_spec["spec"]["containers"][0]["ports"] == [{"containerPort": 8080}]
    assert "affinity" not in stalwart_spec["spec"]


def test_stalwart_connection_details_parses_bootstrap_and_rejects_malformed() -> None:
    args, _ = _SCRIPT._parse_args(["--server", "stalwart"])

    class _FakeLauncher:
        def __init__(self, log: str) -> None:
            self._log = log

        def pod_logs(self, pod_name: str, *, container: str | None = None) -> str:
            assert container == "bootstrap"
            return self._log

    good_log = (
        'info line\nBOOTSTRAP_JSON={"methodResponses":[["x:Bootstrap/set",'
        '{"updated":{"singleton":{"username":"admin@example.org","secret":"s3cr3t"}}},"b1"]]}\n'
    )
    url, updated = _SCRIPT._k8s_connection_details(
        args, _FakeLauncher(good_log), "pod-1", "10.0.0.9"
    )
    assert url == "http://10.0.0.9:8080"
    assert updated.username == "admin@example.org"
    assert updated.password == "s3cr3t"

    with pytest.raises(RuntimeError, match="Malformed Stalwart bootstrap JSON"):
        _SCRIPT._k8s_connection_details(
            args, _FakeLauncher("BOOTSTRAP_JSON={not-json"), "pod-1", "10.0.0.9"
        )

    with pytest.raises(RuntimeError, match="Failed to parse Stalwart bootstrap"):
        _SCRIPT._k8s_connection_details(
            args, _FakeLauncher("no marker here"), "pod-1", "10.0.0.9"
        )
