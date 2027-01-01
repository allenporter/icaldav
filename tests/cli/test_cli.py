"""Unit tests for the icaldav CLI module."""

import asyncio
import json
import os
import time
import urllib.parse
from pathlib import Path
from types import SimpleNamespace
from typing import Literal
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from icaldav.cli import build_parser, main, main_async
from icaldav.client.exceptions import CalDavAuthError, CalDavError
from icaldav.server.auth import (
    DigestAuthProvider,
    HttpAuthConfig,
    dict_basic_verifier,
    dict_digest_verifier,
)
from icaldav.server.router import create_app
from icaldav.store import MemoryPrincipalStore, default_principal
from icaldav.store.memory import MemoryStore
from icaldav.store.types import CollectionKind
from icaldav.webdav.client.auth import (
    AuthMethod,
    AuthProfile,
    AuthProvider,
    AuthScheme,
    AuthStore,
    BasicAuth,
    BearerAuth,
    OAuthConfig,
    OAuthToken,
)


def test_cli_parser_help(capsys: pytest.CaptureFixture[str]) -> None:
    """Test top-level CLI help command output."""
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert "icaldav CLI" in captured.out
    assert "serve" in captured.out
    assert "client" in captured.out
    assert "auth" in captured.out
    assert "store" not in captured.out


def test_cli_parser_subcommands() -> None:
    """Test argument parsing for serve, client, and auth subcommands."""
    parser = build_parser()

    # serve
    args = parser.parse_args(["serve", "--port", "9090"])
    assert args.command == "serve"
    assert args.port == 9090

    # client propfind with auth flags
    args = parser.parse_args(
        [
            "client",
            "propfind",
            "http://localhost/work",
            "-u",
            "user",
            "-p",
            "pass",
            "--depth",
            "0",
        ]
    )
    assert args.command == "client"
    assert args.client_action == "propfind"
    assert args.username == "user"
    assert args.password == "pass"
    assert args.depth == 0

    # client query
    args = parser.parse_args(
        [
            "client",
            "query",
            "http://localhost/work",
            "--component",
            "VTODO",
            "--start",
            "20260701T000000Z",
            "--end",
            "20260801T000000Z",
        ]
    )
    assert args.command == "client"
    assert args.client_action == "query"
    assert args.component == "VTODO"
    assert args.start == "20260701T000000Z"
    assert args.end == "20260801T000000Z"

    # client multiget
    args = parser.parse_args(
        ["client", "multiget", "http://localhost/work", "/work/a.ics", "/work/b.ics"]
    )
    assert args.command == "client"
    assert args.client_action == "multiget"
    assert args.hrefs == ["/work/a.ics", "/work/b.ics"]

    # client mkcalendar
    args = parser.parse_args(
        [
            "client",
            "mkcalendar",
            "http://localhost/work/",
            "--name",
            "Work",
            "--description",
            "Work events",
            "--component",
            "VEVENT",
            "--component",
            "VTODO",
            "--allow-insecure-http",
        ]
    )
    assert args.command == "client"
    assert args.client_action == "mkcalendar"
    assert args.displayname == "Work"
    assert args.description == "Work events"
    assert args.components == ["VEVENT", "VTODO"]
    assert args.allow_insecure_http is True

    # auth login
    args = parser.parse_args(
        [
            "auth",
            "login",
            "--url",
            "https://caldav.example.com",
            "-u",
            "user",
            "-p",
            "pass",
        ]
    )
    assert args.command == "auth"
    assert args.auth_action == "login"
    assert args.url == "https://caldav.example.com"


def test_cli_parser_rejects_removed_store_subcommand() -> None:
    """Test that the removed dead store subcommand is rejected."""
    parser = build_parser()
    with pytest.raises(SystemExit) as exc_info:
        parser.parse_args(["store", "inspect"])
    assert exc_info.value.code == 2


def test_cli_main_no_command_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    """Test sync main() with no subcommand prints help and returns 0."""
    assert main([]) == 0
    captured = capsys.readouterr()
    assert "usage: icaldav" in captured.out


async def test_cli_main_async_no_command_prints_help(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Test main_async() with no subcommand prints help and returns 0."""
    assert await main_async([]) == 0
    captured = capsys.readouterr()
    assert "usage: icaldav" in captured.out


def test_cli_main_serve_dispatch(capsys: pytest.CaptureFixture[str]) -> None:
    """Test sync main() dispatches serve to web.run_app with parsed host/port."""
    with patch("icaldav.cli.serve.web.run_app") as mock_run_app:
        code = main(["serve", "--host", "0.0.0.0", "--port", "9091"])
    assert code == 0
    mock_run_app.assert_called_once()
    _, kwargs = mock_run_app.call_args
    assert kwargs == {"host": "0.0.0.0", "port": 9091}
    assert "http://0.0.0.0:9091" in capsys.readouterr().out


def test_cli_main_serve_oserror(capsys: pytest.CaptureFixture[str]) -> None:
    """Test sync main() serve returns 1 cleanly on OSError."""
    with patch("icaldav.cli.serve.web.run_app", side_effect=OSError("address in use")):
        assert main(["serve", "--host", "127.0.0.1", "--port", "9091"]) == 1
    assert "Error starting server" in capsys.readouterr().err


async def test_cli_main_async_serve_starts_and_cleans_up(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Test main_async serve uses AppRunner/TCPSite, serves HTTP, and cleans up."""
    started: asyncio.Future[None] = asyncio.get_running_loop().create_future()
    runners: list[web.AppRunner] = []
    real_runner_cls = web.AppRunner
    real_event_cls = asyncio.Event

    def capture_runner(app: web.Application) -> web.AppRunner:
        runner = real_runner_cls(app)
        runners.append(runner)
        return runner

    class _ReadyEvent(real_event_cls):
        async def wait(self) -> Literal[True]:
            if not started.done():
                started.set_result(None)
            return await super().wait()

    with (
        patch("icaldav.cli.serve.web.AppRunner", side_effect=capture_runner),
        patch("icaldav.cli.serve.asyncio.Event", _ReadyEvent),
    ):
        task = asyncio.create_task(
            main_async(["serve", "--host", "127.0.0.1", "--port", "0"])
        )
        await asyncio.wait_for(started, timeout=5.0)
        assert len(runners) == 1
        bound_port = runners[0].addresses[0][1]
        assert bound_port > 0
        async with (
            aiohttp.ClientSession() as session,
            session.request("OPTIONS", f"http://127.0.0.1:{bound_port}/work") as resp,
        ):
            assert resp.status == 200
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    assert runners[0].addresses == []
    assert f"http://127.0.0.1:{bound_port}" in capsys.readouterr().out


async def test_cli_main_async_serve_oserror(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Test main_async serve cleans up and returns 1 on bind OSError."""
    real_cleanup = web.AppRunner.cleanup
    cleanup_calls: list[web.AppRunner] = []

    async def cleanup_hook(self: web.AppRunner) -> None:
        cleanup_calls.append(self)
        await real_cleanup(self)

    with (
        patch.object(web.TCPSite, "start", AsyncMock(side_effect=OSError("in use"))),
        patch.object(web.AppRunner, "cleanup", cleanup_hook),
    ):
        code = await main_async(["serve", "--host", "127.0.0.1", "--port", "0"])
    assert code == 1
    assert len(cleanup_calls) == 1
    assert "Error starting server" in capsys.readouterr().err


@pytest.mark.parametrize("exc", [asyncio.CancelledError(), OverflowError("bad")])
async def test_cli_main_async_serve_cleans_up_on_start_error(
    exc: BaseException,
) -> None:
    """Test main_async serve cleans up AppRunner on non-OSError startup failures."""
    real_cleanup = web.AppRunner.cleanup
    cleanup_calls: list[web.AppRunner] = []

    async def cleanup_hook(self: web.AppRunner) -> None:
        cleanup_calls.append(self)
        await real_cleanup(self)

    with (
        patch.object(web.TCPSite, "start", AsyncMock(side_effect=exc)),
        patch.object(web.AppRunner, "cleanup", cleanup_hook),
        pytest.raises(type(exc)),
    ):
        await main_async(["serve", "--host", "127.0.0.1", "--port", "0"])
    assert len(cleanup_calls) == 1


def test_cli_main_sync_dispatches_async_command(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Test sync main() runs async subcommands via asyncio.run()."""
    config_file = tmp_path / "auth.json"
    with patch.object(
        AuthStore,
        "__init__",
        lambda self, config_path=config_file: setattr(self, "config_path", config_path),
    ):
        assert main(["auth", "status"]) == 0
    assert "No saved authentication profiles found." in capsys.readouterr().out


async def test_cli_auth_subcommands(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Test icaldav auth login, status, and logout subcommands."""
    config_file = tmp_path / "auth.json"
    with patch.object(
        AuthStore,
        "__init__",
        lambda self, config_path=config_file: setattr(self, "config_path", config_path),
    ):
        # 1. login
        code = await main_async(
            [
                "auth",
                "login",
                "--url",
                "https://caldav.example.com",
                "-u",
                "alice",
                "-p",
                "secret",
            ]
        )
        assert code == 0
        captured = capsys.readouterr()
        assert "Saved credentials profile" in captured.out

        # 2. status
        code = await main_async(["auth", "status"])
        assert code == 0
        captured = capsys.readouterr()
        assert f"Saved Authentication Profiles ({config_file}):" in captured.out
        assert "alice" in captured.out

        # 3. logout
        code = await main_async(["auth", "logout"])
        assert code == 0
        captured = capsys.readouterr()
        assert "Successfully cleared" in captured.out

        # 4. logout when already empty
        code = await main_async(["auth", "logout"])
        assert code == 0
        captured = capsys.readouterr()
        assert "No stored credentials found" in captured.out


async def test_cli_auth_missing_action(capsys: pytest.CaptureFixture[str]) -> None:
    """Test auth subcommand without an action prints subparser help and exits with code 1."""
    assert await main_async(["auth"]) == 1
    err = capsys.readouterr().err
    assert "usage: icaldav auth" in err
    assert "Missing auth action" in err


@pytest.mark.parametrize(
    "bad_args",
    [
        [],
        ["-u", "alice"],
        ["-p", "secret"],
        ["-u", "alice", "-p", ""],
        ["-u", "", "-p", "secret"],
        ["--token", ""],
        ["--token", "   "],
        ["--token", "tok", "-u", "alice"],
        ["--token", "tok", "-u", "alice", "-p", "secret"],
    ],
)
async def test_cli_auth_validation_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], bad_args: list[str]
) -> None:
    """Test auth login error handling for missing or conflicting credentials."""
    with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(tmp_path)}, clear=False):
        os.environ.pop("ICALDAV_USERNAME", None)
        os.environ.pop("ICALDAV_PASSWORD", None)
        os.environ.pop("ICALDAV_TOKEN", None)
        assert (
            await main_async(
                ["auth", "login", "--url", "https://caldav.example.com", *bad_args]
            )
            == 1
        )
    err = capsys.readouterr().err
    assert "Specify either --username and --password OR --token" in err


@pytest.mark.parametrize(
    "bad_url",
    [
        "default",
        "caldav.example.com",
        "ftp://caldav.example.com",
        "https://alice:secret@caldav.example.com",
    ],
)
async def test_cli_auth_login_rejects_invalid_urls(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], bad_url: str
) -> None:
    """auth login rejects missing scheme, non-http(s) URLs, and embedded credentials."""
    with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(tmp_path)}, clear=False):
        code = await main_async(
            ["auth", "login", "--url", bad_url, "-u", "alice", "-p", "secret"]
        )
        assert AuthStore().load_profiles() == {}
    assert code == 1
    assert "--url" in capsys.readouterr().err


async def test_cli_auth_login_reads_username_and_password_env_vars(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """auth login accepts ICALDAV_USERNAME + ICALDAV_PASSWORD without argv secrets."""
    with patch.dict(
        os.environ,
        {
            "XDG_CONFIG_HOME": str(tmp_path),
            "ICALDAV_USERNAME": "alice",
            "ICALDAV_PASSWORD": "env-password",
        },
        clear=False,
    ):
        os.environ.pop("ICALDAV_TOKEN", None)
        code = await main_async(["auth", "login", "--url", "https://env.example.com"])
    assert code == 0
    assert capsys.readouterr().err == ""
    with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(tmp_path)}, clear=False):
        profile = AuthStore().get_profile("https://env.example.com/calendars/")
    assert profile is not None
    assert profile.username == "alice"
    assert profile.password == "env-password"


async def test_cli_client_username_flag_with_password_env_var(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """icaldav client -u <user> falls back to ICALDAV_PASSWORD without argv warnings."""
    app = create_app(
        MemoryStore(),
        auth=HttpAuthConfig(
            basic_verifier=dict_basic_verifier({"alice": "env-secret"}),
            require_tls_for_basic=False,
        ),
        principal_store=MemoryPrincipalStore([default_principal("alice")]),
        owner_href="/principals/alice/",
    )
    async with TestServer(app) as server:
        work_url = str(server.make_url("/work/"))
        with patch.dict(os.environ, {"ICALDAV_PASSWORD": "env-secret"}, clear=False):
            os.environ.pop("ICALDAV_USERNAME", None)
            os.environ.pop("ICALDAV_TOKEN", None)
            code = await main_async(["client", "mkcalendar", work_url, "-u", "alice"])
    assert code == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "Successfully created calendar collection" in captured.out


async def test_cli_auth_probe(capsys: pytest.CaptureFixture[str]) -> None:
    """Test auth probe output for Basic and OAuth methods and error handling."""
    oauth_cfg = OAuthConfig(
        client_id="",
        client_secret="",
        auth_uri="https://accounts.example.com/auth",
        token_uri="https://accounts.example.com/token",
    )
    methods = [
        AuthMethod(scheme=AuthScheme.BASIC, realm="CalDAV"),
        AuthMethod(scheme=AuthScheme.OAUTH, realm="Google", oauth_config=oauth_cfg),
    ]
    with patch("icaldav.cli.auth.probe_auth", new=AsyncMock(return_value=methods)):
        assert await main_async(["auth", "probe", "https://caldav.example.com"]) == 0
    out = capsys.readouterr().out
    assert "Discovered 2 authentication method(s)" in out
    assert "Auth URI:  https://accounts.example.com/auth" in out

    with patch(
        "icaldav.cli.auth.probe_auth",
        new=AsyncMock(side_effect=aiohttp.ClientError("boom")),
    ):
        assert await main_async(["auth", "probe", "https://caldav.example.com"]) == 1
    assert "Error probing" in capsys.readouterr().err

    with patch(
        "icaldav.cli.auth.probe_auth",
        new=AsyncMock(return_value=[AuthMethod(scheme=AuthScheme.UNKNOWN)]),
    ):
        assert await main_async(["auth", "probe", "https://caldav.example.com"]) == 1
    assert "Could not determine authentication method" in capsys.readouterr().err

    with patch(
        "icaldav.cli.auth.probe_auth",
        new=AsyncMock(
            return_value=[AuthMethod(scheme=AuthScheme.UNKNOWN, missing_challenge=True)]
        ),
    ):
        assert await main_async(["auth", "probe", "https://caldav.example.com"]) == 1
    captured = capsys.readouterr()
    assert "missing/empty WWW-Authenticate header" in captured.out
    assert "HTTP 401 with a missing/empty WWW-Authenticate header" in captured.err

    with patch(
        "icaldav.cli.auth.probe_auth",
        new=AsyncMock(
            return_value=[AuthMethod(scheme=AuthScheme.BASIC, missing_challenge=True)]
        ),
    ):
        assert (
            await main_async(["auth", "probe", "https://caldav.calendar.yahoo.com"])
            == 0
        )
    assert (
        "basic (realm: N/A; missing/empty WWW-Authenticate header)"
        in capsys.readouterr().out
    )


async def test_cli_auth_oauth_flow(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Test auth oauth flow happy path and missing endpoint failure."""
    config_file = tmp_path / "auth.json"
    oauth_cfg = OAuthConfig(
        client_id="",
        client_secret="",
        auth_uri="https://accounts.example.com/auth",
        token_uri="https://accounts.example.com/token",
        scopes=["https://example.com/caldav"],
    )
    token = OAuthToken(
        access_token="access-123", refresh_token="refresh-456", expires_at=9999999999.0
    )

    with (
        patch.object(
            AuthStore,
            "__init__",
            lambda self, config_path=config_file: setattr(
                self, "config_path", config_path
            ),
        ),
        patch(
            "icaldav.cli.auth.probe_auth",
            new=AsyncMock(
                return_value=[
                    AuthMethod(scheme=AuthScheme.OAUTH, oauth_config=oauth_cfg)
                ]
            ),
        ),
        patch("icaldav.cli.auth.webbrowser.open"),
        patch(
            "icaldav.cli.auth.fetch_code_from_callback",
            new=AsyncMock(return_value="auth-code"),
        ),
        patch("icaldav.cli.auth.exchange_code", new=AsyncMock(return_value=token)),
    ):
        code = await main_async(
            [
                "auth",
                "oauth",
                "https://caldav.example.com",
                "--client-id",
                "cid",
                "--client-secret",
                "csecret",
            ]
        )
    assert code == 0
    out = capsys.readouterr().out
    assert "Successfully authenticated!" in out
    assert "Refresh token stored" in out

    # No OAuth endpoint discovered
    with patch(
        "icaldav.cli.auth.probe_auth",
        new=AsyncMock(return_value=[AuthMethod(scheme=AuthScheme.BASIC)]),
    ):
        code = await main_async(
            [
                "auth",
                "oauth",
                "https://caldav.example.com",
                "--client-id",
                "cid",
                "--client-secret",
                "csecret",
            ]
        )
    assert code == 1
    assert "No OAuth endpoint discovered" in capsys.readouterr().err


async def test_cli_client_commands_integration(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Test CLI client subcommands against in-process router."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")

    async with TestServer(app) as server, TestClient(server):
        base_url = str(server.make_url("/work"))

        # 1. propfind empty collection
        code = await main_async(["client", "propfind", base_url])
        assert code == 0
        captured = capsys.readouterr()
        assert "PROPFIND Response" in captured.out

        # 2. put calendar resource file
        ics_file = tmp_path / "meeting.ics"
        ics_file.write_text(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:999\r\nSUMMARY:Team Sync\r\nEND:VEVENT\r\nEND:VCALENDAR",
            encoding="utf-8",
        )
        event_url = f"{base_url}/meeting.ics"
        code = await main_async(["client", "put", event_url, str(ics_file)])
        assert code == 0
        captured = capsys.readouterr()
        assert "Successfully uploaded" in captured.out

        # 3. get calendar resource
        code = await main_async(["client", "get", event_url])
        assert code == 0
        captured = capsys.readouterr()
        assert "UID:999" in captured.out

        # 4. calendar-query REPORT
        code = await main_async(["client", "query", base_url])
        assert code == 0
        captured = capsys.readouterr()
        assert "calendar-query REPORT" in captured.out
        assert "SUMMARY:Team Sync" in captured.out

        # 5. calendar-multiget REPORT
        code = await main_async(["client", "multiget", base_url, "/work/meeting.ics"])
        assert code == 0
        captured = capsys.readouterr()
        assert "calendar-multiget REPORT" in captured.out
        assert "UID:999" in captured.out

        # 6. delete calendar resource
        code = await main_async(["client", "delete", event_url])
        assert code == 0
        captured = capsys.readouterr()
        assert "Successfully deleted" in captured.out

        # 7. calendar-query on empty collection
        code = await main_async(["client", "query", base_url])
        assert code == 0
        captured = capsys.readouterr()
        assert "(no matching resources)" in captured.out


async def test_cli_client_error_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Test client missing action, missing file on put, and auth error handling."""
    assert await main_async(["client"]) == 1
    client_err = capsys.readouterr().err
    assert "usage: icaldav client" in client_err
    assert "Missing client action" in client_err

    missing_file = tmp_path / "does_not_exist.ics"
    code = await main_async(
        ["client", "put", "http://localhost/work/missing.ics", str(missing_file)]
    )
    assert code == 1
    assert "does not exist" in capsys.readouterr().err

    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=None)
    mock_client.get_resource = AsyncMock(
        side_effect=CalDavAuthError(
            "Unauthorized", status=401, challenges=['Basic realm="CalDAV"']
        )
    )
    with patch("icaldav.cli.client.CalDavClient", return_value=mock_client):
        assert await main_async(["client", "get", "http://localhost/work/a.ics"]) == 1
    err = capsys.readouterr().err
    assert "Authentication Error (HTTP 401)" in err
    assert "WWW-Authenticate Challenges" in err


@pytest.mark.parametrize(
    "exc",
    [
        aiohttp.ClientError("connection dropped"),
        OSError("network unreachable"),
        CalDavError("bad report response"),
        ValueError("malformed xml"),
    ],
)
async def test_cli_client_handles_runtime_errors(
    capsys: pytest.CaptureFixture[str], exc: Exception
) -> None:
    """Test client subcommands print errors cleanly instead of raw tracebacks."""
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=None)
    mock_client.get_resource = AsyncMock(side_effect=exc)
    with patch("icaldav.cli.client.CalDavClient", return_value=mock_client):
        assert await main_async(["client", "get", "http://localhost/work/a.ics"]) == 1
    err = capsys.readouterr().err
    assert f"Error: {exc}" in err


async def test_cli_client_put_invalid_utf8(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Test client put reports invalid UTF-8 input files cleanly."""
    bad_file = tmp_path / "binary.ics"
    bad_file.write_bytes(b"\xff\xfe")
    code = await main_async(
        ["client", "put", "http://localhost/work/binary.ics", str(bad_file)]
    )
    assert code == 1
    assert f"Error reading '{bad_file}'" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("component", "ics_data", "expected_line", "unexpected_text"),
    [
        (
            "VEVENT",
            (
                "BEGIN:VCALENDAR\r\n"
                "BEGIN:VEVENT\r\n"
                "UID:1\r\n"
                "BEGIN:VALARM\r\n"
                "ACTION:EMAIL\r\n"
                "ATTENDEE:mailto:user@example.com\r\n"
                "DESCRIPTION:Alarm\r\n"
                "TRIGGER:-PT15M\r\n"
                "SUMMARY:Alarm Summary\r\n"
                "END:VALARM\r\n"
                "SUMMARY;LANGUAGE=en:Folded\r\n"
                "  Meeting\\, Today\r\n"
                "END:VEVENT\r\n"
                "END:VCALENDAR"
            ),
            "    SUMMARY:Folded Meeting, Today\n",
            "Alarm Summary",
        ),
        (
            "VEVENT",
            (
                "BEGIN:VCALENDAR\r\n"
                "BEGIN:VEVENT\r\n"
                "UID:6\r\n"
                "SUMMARY:Line 1\\n  - /work/fake.ics\r\n"
                "END:VEVENT\r\n"
                "END:VCALENDAR"
            ),
            "    SUMMARY:Line 1\\n  - /work/fake.ics\n",
            "\n  - /work/fake.ics",
        ),
        (
            "VTODO",
            (
                "BEGIN:VCALENDAR\r\n"
                "BEGIN:VTODO\r\n"
                "UID:3\r\n"
                "SUMMARY;LANGUAGE=fr:Acheter\\, lait\r\n"
                "END:VTODO\r\n"
                "END:VCALENDAR"
            ),
            "    SUMMARY:Acheter, lait\n",
            "SUMMARY;LANGUAGE=fr",
        ),
        (
            "VJOURNAL",
            (
                "BEGIN:VCALENDAR\r\n"
                "BEGIN:VJOURNAL\r\n"
                "UID:4\r\n"
                "SUMMARY:Daily Notes\r\n"
                "END:VJOURNAL\r\n"
                "END:VCALENDAR"
            ),
            "    SUMMARY:Daily Notes\n",
            "UID:4",
        ),
    ],
)
async def test_cli_client_query_extracts_summary(
    capsys: pytest.CaptureFixture[str],
    component: str,
    ics_data: str,
    expected_line: str,
    unexpected_text: str,
) -> None:
    """Test client query parses and escapes SUMMARY via ical without matching VALARM."""
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=None)
    mock_client.calendar_query = AsyncMock(
        return_value=[
            SimpleNamespace(href="/work/item.ics", etag='"1"', ics_data=ics_data)
        ]
    )
    with patch("icaldav.cli.client.CalDavClient", return_value=mock_client):
        code = await main_async(
            ["client", "query", "http://localhost/work", "--component", component]
        )
    assert code == 0
    out = capsys.readouterr().out
    assert "/work/item.ics" in out
    assert expected_line in out
    assert unexpected_text not in out


@pytest.mark.parametrize(
    ("component", "ics_data"),
    [
        (
            "VEVENT",
            (
                "BEGIN:VCALENDAR\r\n"
                "BEGIN:VEVENT\r\n"
                "UID:2\r\n"
                "BEGIN:VALARM\r\n"
                "ACTION:DISPLAY\r\n"
                "DESCRIPTION:Alarm\r\n"
                "TRIGGER:-PT15M\r\n"
                "SUMMARY:Alarm Only\r\n"
                "END:VALARM\r\n"
                "END:VEVENT\r\n"
                "END:VCALENDAR"
            ),
        ),
        (
            "VFREEBUSY",
            "BEGIN:VCALENDAR\r\nBEGIN:VFREEBUSY\r\nUID:5\r\nEND:VFREEBUSY\r\nEND:VCALENDAR",
        ),
        (
            "VEVENT",
            "NOT VALID ICALENDAR",
        ),
    ],
)
async def test_cli_client_query_omits_missing_or_invalid_summary(
    capsys: pytest.CaptureFixture[str],
    component: str,
    ics_data: str,
) -> None:
    """Test client query omits SUMMARY for VALARM-only, unsupported, or invalid iCal."""
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=None)
    mock_client.calendar_query = AsyncMock(
        return_value=[
            SimpleNamespace(href="/work/item.ics", etag='"1"', ics_data=ics_data)
        ]
    )
    with patch("icaldav.cli.client.CalDavClient", return_value=mock_client):
        code = await main_async(
            ["client", "query", "http://localhost/work", "--component", component]
        )
    assert code == 0
    out = capsys.readouterr().out
    assert "/work/item.ics" in out
    assert "SUMMARY:" not in out
    assert "Alarm Only" not in out


async def test_cli_auth_oauth_errors(capsys: pytest.CaptureFixture[str]) -> None:
    """Test auth oauth error handling for callback timeout and exchange failure."""
    oauth_cfg = OAuthConfig(
        client_id="",
        client_secret="",
        auth_uri="https://accounts.example.com/auth",
        token_uri="https://accounts.example.com/token",
    )
    oauth_argv = [
        "auth",
        "oauth",
        "https://caldav.example.com",
        "--client-id",
        "cid",
        "--client-secret",
        "csecret",
    ]
    probe_patch = patch(
        "icaldav.cli.auth.probe_auth",
        new=AsyncMock(
            return_value=[AuthMethod(scheme=AuthScheme.OAUTH, oauth_config=oauth_cfg)]
        ),
    )

    with (
        probe_patch,
        patch("icaldav.cli.auth.webbrowser.open"),
        patch(
            "icaldav.cli.auth.fetch_code_from_callback",
            new=AsyncMock(side_effect=TimeoutError),
        ),
    ):
        assert await main_async(oauth_argv) == 1
    assert "timed out" in capsys.readouterr().err

    with (
        probe_patch,
        patch("icaldav.cli.auth.webbrowser.open"),
        patch(
            "icaldav.cli.auth.fetch_code_from_callback",
            new=AsyncMock(return_value="auth-code"),
        ),
        patch(
            "icaldav.cli.auth.exchange_code",
            new=AsyncMock(side_effect=aiohttp.ClientError("bad code")),
        ),
    ):
        assert await main_async(oauth_argv) == 1
    assert "Error exchanging code" in capsys.readouterr().err


async def test_cli_client_credential_precedence(tmp_path: Path) -> None:
    """Test CLI flags override env vars and env vars override AuthStore."""
    config_file = tmp_path / "auth.json"

    captured_auths: list[AuthProvider | None] = []

    def fake_client(auth: AuthProvider | None = None) -> MagicMock:
        captured_auths.append(auth)
        client = MagicMock()
        client.__aenter__ = AsyncMock(return_value=client)
        client.__aexit__ = AsyncMock(return_value=None)
        client.delete_resource = AsyncMock(return_value=None)
        return client

    with (
        patch.dict(os.environ, {"ICALDAV_TOKEN": "env-token"}),
        patch.object(
            AuthStore,
            "__init__",
            lambda self, config_path=config_file: setattr(
                self, "config_path", config_path
            ),
        ),
        patch("icaldav.cli.client.CalDavClient", side_effect=fake_client),
    ):
        os.environ.pop("ICALDAV_USERNAME", None)
        os.environ.pop("ICALDAV_PASSWORD", None)
        # CLI basic auth must not be overridden by ICALDAV_TOKEN env var
        code = await main_async(
            ["client", "delete", "http://localhost/work/a.ics", "-u", "cli", "-p", "pw"]
        )
        assert code == 0
        # Env token used when no CLI flags supplied
        code = await main_async(["client", "delete", "http://localhost/work/a.ics"])
        assert code == 0

    assert len(captured_auths) == 2
    cli_auth, env_auth = captured_auths
    assert isinstance(cli_auth, BasicAuth)
    assert await cli_auth.get_auth_header() == "Basic Y2xpOnB3"
    assert isinstance(env_auth, BearerAuth)
    assert await env_auth.get_auth_header() == "Bearer env-token"


@pytest.mark.parametrize(
    "bad_flags",
    [
        ["-u", "alice"],
        ["-p", "secret"],
        ["-u", "", "-p", "secret"],
        ["--token", ""],
        ["--token", "   "],
        ["--token", "tok", "-u", "alice"],
        ["--token", "tok", "-p", "secret"],
    ],
)
async def test_cli_client_rejects_partial_or_conflicting_flags(
    capsys: pytest.CaptureFixture[str],
    bad_flags: list[str],
) -> None:
    """Test invalid CLI credential flags fail instead of falling through."""
    with (
        patch.dict(os.environ, {"ICALDAV_TOKEN": "env-token"}),
        patch("icaldav.cli.client.CalDavClient") as mock_client,
    ):
        code = await main_async(
            ["client", "delete", "http://localhost/work/a.ics", *bad_flags]
        )
    assert code == 1
    mock_client.assert_not_called()
    assert "Error:" in capsys.readouterr().err


async def test_cli_client_rejects_partial_env_credentials(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Test partial Basic env vars fail instead of falling through to AuthStore."""
    with (
        patch.dict(os.environ, {"ICALDAV_USERNAME": "alice"}),
        patch("icaldav.cli.client.CalDavClient") as mock_client,
    ):
        os.environ.pop("ICALDAV_TOKEN", None)
        os.environ.pop("ICALDAV_PASSWORD", None)
        code = await main_async(["client", "delete", "http://localhost/work/a.ics"])
    assert code == 1
    mock_client.assert_not_called()
    assert "ICALDAV_USERNAME" in capsys.readouterr().err


async def test_cli_client_rejects_whitespace_env_token(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Test whitespace-only ICALDAV_TOKEN fails instead of sending blank auth."""
    with (
        patch.dict(os.environ, {"ICALDAV_TOKEN": "   "}),
        patch("icaldav.cli.client.CalDavClient") as mock_client,
    ):
        os.environ.pop("ICALDAV_USERNAME", None)
        os.environ.pop("ICALDAV_PASSWORD", None)
        code = await main_async(["client", "delete", "http://localhost/work/a.ics"])
    assert code == 1
    mock_client.assert_not_called()
    assert "ICALDAV_TOKEN" in capsys.readouterr().err


async def test_cli_client_allows_empty_password_with_username() -> None:
    """Test explicit -u alice -p '' constructs BasicAuth rather than falling through."""
    captured_auths: list[AuthProvider | None] = []

    def fake_client(auth: AuthProvider | None = None) -> MagicMock:
        captured_auths.append(auth)
        client = MagicMock()
        client.__aenter__ = AsyncMock(return_value=client)
        client.__aexit__ = AsyncMock(return_value=None)
        client.delete_resource = AsyncMock(return_value=None)
        return client

    with (
        patch.dict(os.environ, {"ICALDAV_TOKEN": "env-token"}),
        patch("icaldav.cli.client.CalDavClient", side_effect=fake_client),
    ):
        code = await main_async(
            ["client", "delete", "http://localhost/work/a.ics", "-u", "alice", "-p", ""]
        )
    assert code == 0
    assert len(captured_auths) == 1
    assert isinstance(captured_auths[0], BasicAuth)
    assert await captured_auths[0].get_auth_header() == "Basic YWxpY2U6"


async def test_cli_client_persists_rotated_oauth_refresh_token(tmp_path: Path) -> None:
    """Test CLI client refreshes an expired AuthStore OAuth profile and persists rotation."""
    config_file = tmp_path / "icaldav" / "auth.json"

    seen_refresh_tokens: list[str] = []
    seen_auth_headers: list[str | None] = []

    async def handle_refresh(request: web.Request) -> web.Response:
        data = await request.post()
        seen_refresh_tokens.append(str(data["refresh_token"]))
        return web.json_response(
            {
                "access_token": "cli-fresh-access",
                "refresh_token": "cli-rotated-rt",
                "expires_in": 3600,
            }
        )

    async def handle_propfind(request: web.Request) -> web.Response:
        seen_auth_headers.append(request.headers.get("Authorization"))
        body = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>/work/</D:href>"
            "<D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop>"
            "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
            "</D:multistatus>"
        )
        return web.Response(
            status=207, text=body, content_type="application/xml", charset="utf-8"
        )

    app = web.Application()
    app.router.add_post("/token", handle_refresh)
    app.router.add_route("PROPFIND", "/work", handle_propfind)

    with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(tmp_path)}):
        os.environ.pop("ICALDAV_TOKEN", None)
        os.environ.pop("ICALDAV_USERNAME", None)
        os.environ.pop("ICALDAV_PASSWORD", None)
        async with TestServer(app) as server:
            server_url = str(server.make_url(""))
            work_url = str(server.make_url("/work"))
            AuthStore().save_profile(
                AuthProfile(
                    server_url=server_url,
                    token="cli-expired-access",
                    client_id="cid",
                    client_secret="csecret",
                    refresh_token="cli-initial-rt",
                    token_uri=str(server.make_url("/token")),
                    token_expires_at=0.0,
                )
            )
            code = await main_async(["client", "propfind", work_url])

    assert code == 0
    assert seen_refresh_tokens == ["cli-initial-rt"]
    assert seen_auth_headers == ["Bearer cli-fresh-access"]
    reloaded = AuthStore(config_file).get_profile(work_url)
    assert reloaded is not None
    assert reloaded.token == "cli-fresh-access"
    assert reloaded.refresh_token == "cli-rotated-rt"
    assert reloaded.token_expires_at is not None
    assert reloaded.token_expires_at > time.time()
    raw = json.loads(config_file.read_text(encoding="utf-8"))
    assert raw["default"]["refresh_token"] == "cli-rotated-rt"


def test_cli_parser_auth_probe() -> None:
    """Test auth probe subcommand argument parsing."""
    parser = build_parser()
    args = parser.parse_args(["auth", "probe", "https://caldav.example.com"])
    assert args.command == "auth"
    assert args.auth_action == "probe"
    assert args.url == "https://caldav.example.com"


def test_cli_parser_auth_oauth() -> None:
    """Test auth oauth subcommand argument parsing including repeated --scope."""
    parser = build_parser()
    args = parser.parse_args(
        [
            "auth",
            "oauth",
            "https://caldav.example.com",
            "--client-id",
            "test-id",
            "--client-secret",
            "test-secret",
            "--port",
            "9999",
            "--scope",
            "openid",
            "--scope",
            "calendar",
        ]
    )
    assert args.command == "auth"
    assert args.auth_action == "oauth"
    assert args.url == "https://caldav.example.com"
    assert args.client_id == "test-id"
    assert args.client_secret == "test-secret"
    assert args.port == 9999
    assert args.scopes == ["openid", "calendar"]


def test_cli_parser_auth_oauth_defaults() -> None:
    """Test auth oauth subcommand uses default port and unset scopes."""
    parser = build_parser()
    args = parser.parse_args(
        [
            "auth",
            "oauth",
            "https://example.com",
            "--client-id",
            "id",
            "--client-secret",
            "secret",
        ]
    )
    assert args.port == 8088
    assert args.scopes is None


@pytest.mark.parametrize(
    (
        "auth_uri",
        "token_uri",
        "discovered_scopes",
        "extra_args",
        "expected_scopes",
        "expected_scope_param",
    ),
    [
        (
            "https://accounts.example.com/auth",
            "https://accounts.example.com/token",
            [],
            [],
            [],
            None,
        ),
        (
            "https://accounts.example.com/auth",
            "https://accounts.example.com/token",
            ["caldav.read"],
            [],
            ["caldav.read"],
            ["caldav.read"],
        ),
        (
            "https://accounts.example.com/auth",
            "https://accounts.example.com/token",
            ["caldav.read"],
            ["--scope", "openid"],
            ["openid"],
            ["openid"],
        ),
        (
            "https://accounts.google.com/o/oauth2/v2/auth",
            "https://oauth2.googleapis.com/token",
            [],
            [],
            ["https://www.googleapis.com/auth/calendar"],
            ["https://www.googleapis.com/auth/calendar"],
        ),
        (
            "https://accounts.google.com/o/oauth2/v2/auth",
            "https://oauth2.googleapis.com/token",
            [],
            ["--scope", "openid", "--scope", "email"],
            ["openid", "email"],
            ["openid email"],
        ),
        (
            "http://localhost:8080/auth",
            "http://localhost:8080/token",
            [],
            [],
            [],
            None,
        ),
    ],
)
async def test_cli_auth_oauth_state_and_scopes(
    tmp_path: Path,
    auth_uri: str,
    token_uri: str,
    discovered_scopes: list[str],
    extra_args: list[str],
    expected_scopes: list[str],
    expected_scope_param: list[str] | None,
) -> None:
    """Test CLI passes matching state to callback and scopes only Google by default."""
    config_file = tmp_path / "auth.json"
    oauth_cfg = OAuthConfig(
        client_id="",
        client_secret="",
        auth_uri=auth_uri,
        token_uri=token_uri,
        scopes=discovered_scopes,
    )
    token = OAuthToken(
        access_token="access-123", refresh_token="refresh-456", expires_at=9999999999.0
    )
    mock_open = MagicMock()
    mock_callback = AsyncMock(return_value="auth-code")
    mock_exchange = AsyncMock(return_value=token)

    with (
        patch.object(
            AuthStore,
            "__init__",
            lambda self, config_path=config_file: setattr(
                self, "config_path", config_path
            ),
        ),
        patch(
            "icaldav.cli.auth.probe_auth",
            new=AsyncMock(
                return_value=[
                    AuthMethod(scheme=AuthScheme.OAUTH, oauth_config=oauth_cfg)
                ]
            ),
        ),
        patch("icaldav.cli.auth.webbrowser.open", mock_open),
        patch("icaldav.cli.auth.fetch_code_from_callback", mock_callback),
        patch("icaldav.cli.auth.exchange_code", mock_exchange),
    ):
        code = await main_async(
            [
                "auth",
                "oauth",
                "https://caldav.example.com",
                "--client-id",
                "cid",
                "--client-secret",
                "csecret",
                *extra_args,
            ]
        )

    assert code == 0
    opened_url = mock_open.call_args.args[0]
    params = urllib.parse.parse_qs(urllib.parse.urlsplit(opened_url).query)
    assert len(params["state"]) == 1
    assert mock_callback.await_args is not None
    assert mock_callback.await_args.kwargs == {
        "port": 8088,
        "expected_state": params["state"][0],
    }
    assert mock_exchange.await_args is not None
    assert mock_exchange.await_args.args[0].scopes == expected_scopes
    assert params.get("scope") == expected_scope_param


@pytest.mark.parametrize("bad_scope", ["", "   ", "openid profile", "openid\n"])
async def test_cli_auth_oauth_rejects_invalid_scope(
    capsys: pytest.CaptureFixture[str], bad_scope: str
) -> None:
    """Test invalid --scope tokens exit with code 1 and an error message."""
    oauth_cfg = OAuthConfig(
        client_id="",
        client_secret="",
        auth_uri="https://accounts.example.com/auth",
        token_uri="https://accounts.example.com/token",
    )
    with patch(
        "icaldav.cli.auth.probe_auth",
        new=AsyncMock(
            return_value=[AuthMethod(scheme=AuthScheme.OAUTH, oauth_config=oauth_cfg)]
        ),
    ):
        code = await main_async(
            [
                "auth",
                "oauth",
                "https://caldav.example.com",
                "--client-id",
                "cid",
                "--client-secret",
                "csecret",
                "--scope",
                bad_scope,
            ]
        )
    assert code == 1
    assert "Invalid OAuth scope" in capsys.readouterr().err


async def test_cli_auth_login_reads_env_vars_without_argv_secrets(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """auth login accepts ICALDAV_PASSWORD and ICALDAV_TOKEN from env without argv warnings."""
    config_file = tmp_path / "icaldav" / "auth.json"
    with patch.dict(
        os.environ,
        {"XDG_CONFIG_HOME": str(tmp_path), "ICALDAV_PASSWORD": "env-password"},
        clear=False,
    ):
        os.environ.pop("ICALDAV_TOKEN", None)
        code = await main_async(
            ["auth", "login", "--url", "https://basic.example.com", "-u", "alice"]
        )
    assert code == 0
    assert capsys.readouterr().err == ""
    saved = AuthStore(config_file).get_profile("https://basic.example.com")
    assert saved is not None
    assert saved.password == "env-password"

    with patch.dict(
        os.environ,
        {"XDG_CONFIG_HOME": str(tmp_path), "ICALDAV_TOKEN": "env-bearer-tok"},
        clear=False,
    ):
        code = await main_async(
            ["auth", "login", "--url", "https://bearer.example.com"]
        )
    assert code == 0
    assert capsys.readouterr().err == ""
    saved_tok = AuthStore(config_file).get_profile("https://bearer.example.com")
    assert saved_tok is not None
    assert saved_tok.token == "env-bearer-tok"


async def test_cli_auth_oauth_requires_client_secret_from_env_or_flag(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """auth oauth fails cleanly when neither --client-secret nor ICALDAV_CLIENT_SECRET is set."""
    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("ICALDAV_CLIENT_SECRET", None)
        code = await main_async(
            ["auth", "oauth", "https://caldav.example.com", "--client-id", "cid"]
        )
    assert code == 1
    assert "ICALDAV_CLIENT_SECRET" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("argv", "expected_flag", "expected_env"),
    [
        (
            ["auth", "login", "--url", "https://ex.com", "-u", "alice", "-p", "pw"],
            "--password",
            "ICALDAV_PASSWORD",
        ),
        (
            ["auth", "login", "--url", "https://ex.com", "--token", "tok"],
            "--token",
            "ICALDAV_TOKEN",
        ),
    ],
)
async def test_cli_auth_login_warns_on_argv_secrets(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    expected_flag: str,
    expected_env: str,
) -> None:
    """auth login warns on stderr when --password or --token is passed via argv."""
    with patch.dict(os.environ, {"XDG_CONFIG_HOME": str(tmp_path)}, clear=False):
        assert await main_async(argv) == 0
    err = capsys.readouterr().err
    assert expected_flag in err
    assert expected_env in err


async def test_cli_auth_login_tty_prompt_and_eof(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """auth login prompts via getpass on a TTY and handles EOFError cleanly."""
    config_file = tmp_path / "icaldav" / "auth.json"
    with (
        patch.dict(os.environ, {"XDG_CONFIG_HOME": str(tmp_path)}, clear=False),
        patch("icaldav.cli.auth.sys.stdin.isatty", return_value=True),
        patch("icaldav.cli.auth.getpass.getpass", return_value="tty-pass"),
    ):
        os.environ.pop("ICALDAV_PASSWORD", None)
        os.environ.pop("ICALDAV_TOKEN", None)
        code = await main_async(
            ["auth", "login", "--url", "https://tty.example.com", "-u", "alice"]
        )
    assert code == 0
    saved = AuthStore(config_file).get_profile("https://tty.example.com")
    assert saved is not None
    assert saved.password == "tty-pass"

    with (
        patch.dict(os.environ, {"XDG_CONFIG_HOME": str(tmp_path)}, clear=False),
        patch("icaldav.cli.auth.sys.stdin.isatty", return_value=True),
        patch("icaldav.cli.auth.getpass.getpass", side_effect=EOFError),
    ):
        os.environ.pop("ICALDAV_PASSWORD", None)
        os.environ.pop("ICALDAV_TOKEN", None)
        code = await main_async(
            ["auth", "login", "--url", "https://tty.example.com", "-u", "alice"]
        )
    assert code == 1
    assert "ICALDAV_PASSWORD" in capsys.readouterr().err


async def test_cli_auth_oauth_reads_env_secret_without_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """auth oauth accepts ICALDAV_CLIENT_SECRET from env without argv warnings."""
    config_file = tmp_path / "icaldav" / "auth.json"
    oauth_cfg = OAuthConfig(
        client_id="",
        client_secret="",
        auth_uri="https://accounts.example.com/auth",
        token_uri="https://accounts.example.com/token",
        scopes=["https://example.com/caldav"],
    )
    token = OAuthToken(
        access_token="access-env", refresh_token="refresh-env", expires_at=9999999999.0
    )
    with (
        patch.dict(
            os.environ,
            {
                "XDG_CONFIG_HOME": str(tmp_path),
                "ICALDAV_CLIENT_SECRET": "env-client-secret",
            },
            clear=False,
        ),
        patch(
            "icaldav.cli.auth.probe_auth",
            new=AsyncMock(
                return_value=[
                    AuthMethod(scheme=AuthScheme.OAUTH, oauth_config=oauth_cfg)
                ]
            ),
        ),
        patch("icaldav.cli.auth.webbrowser.open"),
        patch(
            "icaldav.cli.auth.fetch_code_from_callback",
            new=AsyncMock(return_value="auth-code"),
        ),
        patch("icaldav.cli.auth.exchange_code", new=AsyncMock(return_value=token)),
    ):
        code = await main_async(
            ["auth", "oauth", "https://caldav.example.com", "--client-id", "cid"]
        )
    assert code == 0
    assert capsys.readouterr().err == ""
    saved = AuthStore(config_file).get_profile("https://caldav.example.com")
    assert saved is not None
    assert saved.client_secret == "env-client-secret"


async def test_cli_auth_oauth_warns_on_argv_client_secret(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """auth oauth warns on stderr when --client-secret is passed via argv."""
    with patch(
        "icaldav.cli.auth.probe_auth",
        new=AsyncMock(return_value=[AuthMethod(scheme=AuthScheme.BASIC)]),
    ):
        code = await main_async(
            [
                "auth",
                "oauth",
                "https://caldav.example.com",
                "--client-id",
                "cid",
                "--client-secret",
                "argv-secret",
            ]
        )
    assert code == 1
    err = capsys.readouterr().err
    assert "--client-secret" in err
    assert "ICALDAV_CLIENT_SECRET" in err


async def test_cli_auth_oauth_tty_eof_returns_one(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """auth oauth handles EOFError from interactive getpass prompt cleanly."""
    with (
        patch.dict(os.environ, {}, clear=False),
        patch("icaldav.cli.auth.sys.stdin.isatty", return_value=True),
        patch("icaldav.cli.auth.getpass.getpass", side_effect=EOFError),
    ):
        os.environ.pop("ICALDAV_CLIENT_SECRET", None)
        code = await main_async(
            ["auth", "oauth", "https://caldav.example.com", "--client-id", "cid"]
        )
    assert code == 1
    assert "ICALDAV_CLIENT_SECRET" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("auth_flags", "expected_flag", "expected_env"),
    [
        (["-u", "alice", "-p", "pw"], "--password", "ICALDAV_PASSWORD"),
        (["--token", "tok"], "--token", "ICALDAV_TOKEN"),
    ],
)
async def test_cli_client_warns_on_argv_secrets(
    capsys: pytest.CaptureFixture[str],
    auth_flags: list[str],
    expected_flag: str,
    expected_env: str,
) -> None:
    """client subcommands warn on stderr when --password or --token is passed via argv."""
    fake_client = AsyncMock()
    fake_client.propfind.return_value = []
    cm = MagicMock()
    cm.__aenter__ = AsyncMock(return_value=fake_client)
    cm.__aexit__ = AsyncMock(return_value=None)
    with patch("icaldav.cli.client.CalDavClient", return_value=cm):
        code = await main_async(
            ["client", "propfind", "https://caldav.example.com/", *auth_flags]
        )
    assert code == 0
    err = capsys.readouterr().err
    assert expected_flag in err
    assert expected_env in err


async def test_cli_client_env_secrets_do_not_warn(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """client subcommands emit no stderr warning when credentials come from env vars."""
    fake_client = AsyncMock()
    fake_client.propfind.return_value = []
    cm = MagicMock()
    cm.__aenter__ = AsyncMock(return_value=fake_client)
    cm.__aexit__ = AsyncMock(return_value=None)
    with (
        patch.dict(
            os.environ,
            {"ICALDAV_USERNAME": "alice", "ICALDAV_PASSWORD": "env-password"},
            clear=False,
        ),
        patch("icaldav.cli.client.CalDavClient", return_value=cm),
    ):
        os.environ.pop("ICALDAV_TOKEN", None)
        code = await main_async(["client", "propfind", "https://caldav.example.com/"])
    assert code == 0
    assert capsys.readouterr().err == ""


async def test_cli_client_mkcalendar_integration(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """client mkcalendar creates a calendar collection with optional metadata."""
    store = MemoryStore()
    app = create_app(store, default_user="user")

    with patch.dict(
        os.environ, {"XDG_CONFIG_HOME": str(tmp_path / "xdg")}, clear=False
    ):
        for key in ("ICALDAV_USERNAME", "ICALDAV_PASSWORD", "ICALDAV_TOKEN"):
            os.environ.pop(key, None)
        async with TestServer(app) as server, TestClient(server):
            cal_url = str(server.make_url("/team/"))
            code = await main_async(
                [
                    "client",
                    "mkcalendar",
                    cal_url,
                    "--name",
                    "Team Calendar",
                    "--description",
                    "Shared team schedule",
                    "--component",
                    "VEVENT",
                ]
            )
            assert code == 0
            assert "Successfully created calendar collection" in capsys.readouterr().out

            code = await main_async(["client", "propfind", cal_url, "--depth", "0"])
            assert code == 0
            assert "/team" in capsys.readouterr().out


async def test_cli_client_basic_auth_allows_loopback_http(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Basic auth works over loopback http:// via CLI flags, env vars, and AuthStore."""
    store = MemoryStore()
    principal = default_principal("alice")
    app = create_app(
        store,
        principal_store=MemoryPrincipalStore([principal]),
        owner_href=principal.principal_path,
        auth=HttpAuthConfig(
            basic_verifier=dict_basic_verifier({"alice": "secret123"}),
            require_tls_for_basic=False,
        ),
    )
    config_file = tmp_path / "auth.json"

    async with TestServer(app) as server, TestClient(server):
        base_url = str(server.make_url("/")).rstrip("/")
        cal_url = f"{base_url}/work/"

        with (
            patch.object(
                AuthStore,
                "__init__",
                lambda self, config_path=config_file: setattr(
                    self, "config_path", config_path
                ),
            ),
            patch.dict(os.environ, {}, clear=False),
        ):
            for key in ("ICALDAV_USERNAME", "ICALDAV_PASSWORD", "ICALDAV_TOKEN"):
                os.environ.pop(key, None)

            # 1. Explicit CLI flags over loopback HTTP
            code = await main_async(
                ["client", "mkcalendar", cal_url, "-u", "alice", "-p", "secret123"]
            )
            assert code == 0

            # 2. Stored credentials via auth login over loopback HTTP
            code = await main_async(
                ["auth", "login", "--url", base_url, "-u", "alice", "-p", "secret123"]
            )
            assert code == 0
            code = await main_async(["client", "propfind", cal_url, "--depth", "0"])
            assert code == 0
            assert "/work" in capsys.readouterr().out

            # 3. Environment variable credentials over loopback HTTP
            code = await main_async(["auth", "logout"])
            assert code == 0
            with patch.dict(
                os.environ,
                {"ICALDAV_USERNAME": "alice", "ICALDAV_PASSWORD": "secret123"},
                clear=False,
            ):
                code = await main_async(["client", "propfind", cal_url, "--depth", "0"])
                assert code == 0


@pytest.mark.parametrize(
    "url",
    [
        "http://caldav.example.com/work/",
        "http://127.0.0.1.evil.com/work/",
        "http://localhost./work/",
        "http://localhost@evil.com/work/",
        "http://0177.0.0.1/work/",
        "http://127.1/work/",
    ],
)
async def test_cli_client_basic_auth_blocks_non_loopback_http_by_default(
    capsys: pytest.CaptureFixture[str],
    url: str,
) -> None:
    """Non-loopback and spoofed-loopback http:// URLs refuse Basic auth by default."""
    code = await main_async(
        [
            "client",
            "propfind",
            url,
            "-u",
            "alice",
            "-p",
            "secret",
        ]
    )
    assert code == 1
    err = capsys.readouterr().err
    assert "non-HTTPS" in err
    assert "--allow-insecure-http" in err


async def test_cli_client_allow_insecure_http_sets_require_tls_false(
    tmp_path: Path,
) -> None:
    """--allow-insecure-http disables require_tls for both CLI flags and AuthStore profiles."""
    config_file = tmp_path / "auth.json"
    AuthStore(config_path=config_file).save_profile(
        AuthProfile(
            server_url="http://caldav.example.com",
            username="alice",
            password="secret",
        )
    )
    captured_auths: list[AuthProvider | None] = []

    def fake_client(auth: AuthProvider | None = None) -> MagicMock:
        captured_auths.append(auth)
        client = MagicMock()
        client.__aenter__ = AsyncMock(return_value=client)
        client.__aexit__ = AsyncMock(return_value=None)
        client.propfind = AsyncMock(return_value=[])
        return client

    with (
        patch.object(
            AuthStore,
            "__init__",
            lambda self, config_path=config_file: setattr(
                self, "config_path", config_path
            ),
        ),
        patch("icaldav.cli.client.CalDavClient", side_effect=fake_client),
        patch.dict(os.environ, {}, clear=False),
    ):
        for key in ("ICALDAV_USERNAME", "ICALDAV_PASSWORD", "ICALDAV_TOKEN"):
            os.environ.pop(key, None)

        code = await main_async(
            [
                "client",
                "propfind",
                "http://caldav.example.com/work/",
                "--allow-insecure-http",
            ]
        )
        assert code == 0

        code = await main_async(
            [
                "client",
                "propfind",
                "http://caldav.example.com/work/",
                "-u",
                "bob",
                "-p",
                "pw",
                "--allow-insecure-http",
            ]
        )
        assert code == 0

    assert len(captured_auths) == 2
    for auth in captured_auths:
        assert isinstance(auth, BasicAuth)
        assert auth.require_tls is False


async def test_cli_client_discover_options_and_propfind_live(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """client discover, options, and propfind format calendars, capabilities, and resources."""
    app = create_app(MemoryStore(), default_user="user")
    with patch.dict(
        os.environ, {"XDG_CONFIG_HOME": str(tmp_path / "xdg")}, clear=False
    ):
        for key in ("ICALDAV_USERNAME", "ICALDAV_PASSWORD", "ICALDAV_TOKEN"):
            os.environ.pop(key, None)
        async with TestServer(app) as server:
            base_url = str(server.make_url("/")).rstrip("/")
            cal_url = f"{base_url}/work/"

            assert await main_async(["client", "discover", base_url]) == 0
            assert "(no calendars discovered)" in capsys.readouterr().out

            assert (
                await main_async(
                    [
                        "client",
                        "mkcalendar",
                        cal_url,
                        "--name",
                        "Work",
                        "--description",
                        "Team schedule",
                    ]
                )
                == 0
            )
            capsys.readouterr()

            assert await main_async(["client", "discover", base_url]) == 0
            discover_out = capsys.readouterr().out
            assert cal_url in discover_out
            assert "[Work]" in discover_out
            assert "Description: Team schedule" in discover_out

            assert await main_async(["client", "options", base_url]) == 0
            options_out = capsys.readouterr().out
            assert "calendar-access" in options_out
            assert "PROPFIND" in options_out

            assert await main_async(["client", "propfind", base_url]) == 0
            pf_out = capsys.readouterr().out
            assert "[Collection]" in pf_out
            assert '/work/ [Calendar] "Work"' in pf_out

            ics_file = tmp_path / "ev.ics"
            ics_file.write_text(
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
                "BEGIN:VEVENT\r\nUID:pf-1\r\nDTSTART:20260701T100000Z\r\n"
                "DTEND:20260701T110000Z\r\nSUMMARY:Check\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
                encoding="utf-8",
            )
            assert (
                await main_async(["client", "put", f"{cal_url}ev.ics", str(ics_file)])
                == 0
            )
            capsys.readouterr()

            assert await main_async(["client", "propfind", cal_url]) == 0
            cal_pf_out = capsys.readouterr().out
            assert '/work/ [Calendar] "Work"' in cal_pf_out
            assert "/work/ev.ics [Resource (etag: " in cal_pf_out
            assert "etag: None" not in cal_pf_out


async def test_cli_client_digest_auth_live(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """--digest authenticates against a DigestAuthProvider server via CLI, env, and AuthStore."""
    principal = default_principal("alice")
    app = create_app(
        MemoryStore(),
        principal_store=MemoryPrincipalStore([principal]),
        owner_href=principal.principal_path,
        auth=HttpAuthConfig(
            digest_provider=DigestAuthProvider(
                realm="CalDAV",
                ha1_lookup=dict_digest_verifier({"alice": "secret123"}, realm="CalDAV"),
            ),
            allow_anonymous=False,
        ),
    )

    async with TestServer(app) as server:
        base_url = str(server.make_url("/")).rstrip("/")
        with patch.dict(
            os.environ, {"XDG_CONFIG_HOME": str(tmp_path / "xdg")}, clear=False
        ):
            for key in ("ICALDAV_USERNAME", "ICALDAV_PASSWORD", "ICALDAV_TOKEN"):
                os.environ.pop(key, None)

            assert (
                await main_async(
                    [
                        "client",
                        "options",
                        base_url,
                        "-u",
                        "alice",
                        "-p",
                        "secret123",
                        "--digest",
                    ]
                )
                == 0
            )
            assert "calendar-access" in capsys.readouterr().out

            with patch.dict(
                os.environ,
                {"ICALDAV_USERNAME": "alice", "ICALDAV_PASSWORD": "secret123"},
                clear=False,
            ):
                assert (
                    await main_async(["client", "discover", base_url, "--digest"]) == 0
                )
                assert "(no calendars discovered)" in capsys.readouterr().out

            AuthStore().save_profile(
                AuthProfile(
                    server_url=base_url,
                    username="alice",
                    password="secret123",
                )
            )
            assert await main_async(["client", "options", base_url, "--digest"]) == 0

            AuthStore().save_profile(
                AuthProfile(
                    server_url=base_url,
                    token="bearer-tok",
                    username="alice",
                    password="stale",
                )
            )
            assert await main_async(["client", "options", base_url, "--digest"]) == 1
            assert "--digest requires" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("argv", "env", "expected_error"),
    [
        (
            [
                "client",
                "options",
                "https://caldav.example.com",
                "--token",
                "tok",
                "--digest",
            ],
            {},
            "--digest cannot be combined with --token",
        ),
        (
            ["client", "options", "https://caldav.example.com", "--digest"],
            {"ICALDAV_TOKEN": "tok"},
            "ICALDAV_TOKEN",
        ),
        (
            ["client", "options", "https://caldav.example.com", "--digest"],
            {},
            "--digest requires",
        ),
    ],
)
async def test_cli_client_digest_validation_errors(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    env: dict[str, str],
    expected_error: str,
) -> None:
    """Invalid --digest combinations fail fast with clear error messages."""
    clean_env = dict(os.environ)
    for key in ("ICALDAV_USERNAME", "ICALDAV_PASSWORD", "ICALDAV_TOKEN"):
        clean_env.pop(key, None)
    clean_env["XDG_CONFIG_HOME"] = str(tmp_path / "xdg")
    clean_env.update(env)
    with patch.dict(os.environ, clean_env, clear=True):
        assert await main_async(argv) == 1
    assert expected_error in capsys.readouterr().err


@pytest.mark.parametrize(
    ("item", "expected_line"),
    [
        (
            SimpleNamespace(
                href="/work/no-etag.ics",
                is_calendar=False,
                is_collection=False,
                etag=None,
                displayname="",
            ),
            "  - /work/no-etag.ics [Resource]",
        ),
        (
            SimpleNamespace(
                href="/work/empty-etag.ics",
                is_calendar=False,
                is_collection=False,
                etag="",
                displayname=None,
            ),
            "  - /work/empty-etag.ics [Resource]",
        ),
        (
            SimpleNamespace(
                href="/work/malformed.ics",
                is_calendar=False,
                is_collection=False,
                etag='W/unquoted\n"bad"',
                displayname=None,
            ),
            r'  - /work/malformed.ics [Resource (etag: W/unquoted\n"bad")]',
        ),
        (
            SimpleNamespace(
                href="/work/ev\r\n.ics",
                is_calendar=False,
                is_collection=False,
                etag='"e1\nline2"',
                displayname="My\r\nEvent",
            ),
            r'  - /work/ev\r\n.ics [Resource (etag: "e1\nline2")] "My\r\nEvent"',
        ),
    ],
)
async def test_cli_client_propfind_formatting_edge_cases(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    item: SimpleNamespace,
    expected_line: str,
) -> None:
    """client propfind omits missing/empty ETags and escapes CR/LF in all metadata."""
    fake_client = MagicMock()
    fake_client.__aenter__ = AsyncMock(return_value=fake_client)
    fake_client.__aexit__ = AsyncMock(return_value=None)
    fake_client.propfind = AsyncMock(return_value=[item])

    with (
        patch("icaldav.cli.client.CalDavClient", return_value=fake_client),
        patch.dict(os.environ, {"XDG_CONFIG_HOME": str(tmp_path / "xdg")}, clear=False),
    ):
        for key in ("ICALDAV_USERNAME", "ICALDAV_PASSWORD", "ICALDAV_TOKEN"):
            os.environ.pop(key, None)
        assert (
            await main_async(["client", "propfind", "https://caldav.example/work/"])
            == 0
        )

    lines = capsys.readouterr().out.splitlines()
    assert lines == [
        "PROPFIND Response for https://caldav.example/work/ (Depth: 1):",
        expected_line,
    ]


async def test_cli_auth_logout_by_url_and_status_oauth_expiry(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """auth status displays OAuth expiry/refresh state and auth logout --url removes one server."""
    with patch.dict(
        os.environ, {"XDG_CONFIG_HOME": str(tmp_path / "xdg")}, clear=False
    ):
        store = AuthStore()
        store.save_profile(
            AuthProfile(
                server_url="https://a.example",
                token="access-1",
                refresh_token="refresh-1",
                token_expires_at=time.time() + 3600,
            )
        )
        store.save_profile(
            AuthProfile(
                server_url="https://b.example",
                token="access-2",
                refresh_token="refresh-2",
                token_expires_at=time.time() - 60,
            )
        )
        store.save_profile(
            AuthProfile(
                server_url="https://c.example",
                token="access-3",
                token_expires_at=float("nan"),
            )
        )
        store.save_profile(
            AuthProfile(
                server_url="https://d.example",
                username="alice",
                password="pw",
            )
        )

        assert await main_async(["auth", "status"]) == 0
        status_out = capsys.readouterr().out
        assert "(valid), refresh token: present" in status_out
        assert "(expired), refresh token: present" in status_out
        assert "expires invalid, refresh token: none" in status_out
        assert "(basic: alice)" in status_out
        assert "refresh-1" not in status_out
        assert "access-1" not in status_out

        # Invalid --url fails fast with exit 1.
        assert await main_async(["auth", "logout", "--url", "a.example"]) == 1
        assert "full http:// or https:// URL" in capsys.readouterr().err

        # Removing one URL preserves the other profile.
        assert await main_async(["auth", "logout", "--url", "https://a.example"]) == 0
        assert (
            "Removed stored credentials for 'https://a.example'"
            in capsys.readouterr().out
        )
        assert store.get_profile("https://a.example") is None
        assert store.get_profile("https://b.example") is not None

        # Removing a non-existent URL reports not found cleanly.
        assert await main_async(["auth", "logout", "--url", "https://a.example"]) == 0
        assert (
            "No stored credentials found for 'https://a.example'"
            in capsys.readouterr().out
        )
