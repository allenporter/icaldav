"""Unit tests for the icaldav CLI module."""

import json
import time
import urllib.parse
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from icaldav.cli import build_parser, main, main_async
from icaldav.client.auth import (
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
from icaldav.client.exceptions import CalDavAuthError
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore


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

    # auth login
    args = parser.parse_args(["auth", "login", "-u", "user", "-p", "pass"])
    assert args.command == "auth"
    assert args.auth_action == "login"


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


@pytest.mark.asyncio
async def test_cli_main_async_no_command_prints_help(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Test main_async() with no subcommand prints help and returns 0."""
    assert await main_async([]) == 0
    captured = capsys.readouterr()
    assert "usage: icaldav" in captured.out


def test_cli_main_serve_dispatch(capsys: pytest.CaptureFixture[str]) -> None:
    """Test sync main() dispatches serve to web.run_app with parsed host/port."""
    with patch("icaldav.cli.web.run_app") as mock_run_app:
        code = main(["serve", "--host", "0.0.0.0", "--port", "9091"])
    assert code == 0
    mock_run_app.assert_called_once()
    _, kwargs = mock_run_app.call_args
    assert kwargs == {"host": "0.0.0.0", "port": 9091}
    assert "http://0.0.0.0:9091" in capsys.readouterr().out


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


@pytest.mark.asyncio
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
        assert "Saved Authentication Profiles" in captured.out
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


@pytest.mark.asyncio
async def test_cli_auth_validation_errors(capsys: pytest.CaptureFixture[str]) -> None:
    """Test auth subcommand error handling for missing action or credentials."""
    assert await main_async(["auth"]) == 1
    assert "Missing auth action" in capsys.readouterr().err

    assert await main_async(["auth", "login"]) == 1
    err = capsys.readouterr().err
    assert "Specify either --username and --password OR --token" in err


@pytest.mark.asyncio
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
    with patch("icaldav.cli.probe_auth", new=AsyncMock(return_value=methods)):
        assert await main_async(["auth", "probe", "https://caldav.example.com"]) == 0
    out = capsys.readouterr().out
    assert "Discovered 2 authentication method(s)" in out
    assert "Auth URI:  https://accounts.example.com/auth" in out

    with patch(
        "icaldav.cli.probe_auth", new=AsyncMock(side_effect=RuntimeError("boom"))
    ):
        assert await main_async(["auth", "probe", "https://caldav.example.com"]) == 1
    assert "Error probing" in capsys.readouterr().err


@pytest.mark.asyncio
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
            "icaldav.cli.probe_auth",
            new=AsyncMock(
                return_value=[
                    AuthMethod(scheme=AuthScheme.OAUTH, oauth_config=oauth_cfg)
                ]
            ),
        ),
        patch("icaldav.cli.webbrowser.open"),
        patch(
            "icaldav.cli.fetch_code_from_callback",
            new=AsyncMock(return_value="auth-code"),
        ),
        patch("icaldav.cli.exchange_code", new=AsyncMock(return_value=token)),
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
        "icaldav.cli.probe_auth",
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


@pytest.mark.asyncio
async def test_cli_client_commands_integration(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Test CLI client subcommands against in-process router."""
    store = MemoryStore()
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
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:999\r\nSUMMARY:Team Sync\r\nEND:VEVENT\r\nEND:VCALENDAR",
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


@pytest.mark.asyncio
async def test_cli_client_error_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Test client missing action, missing file on put, and auth error handling."""
    assert await main_async(["client"]) == 1
    assert "Missing client action" in capsys.readouterr().err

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
    with patch("icaldav.cli.CalDavClient", return_value=mock_client):
        assert await main_async(["client", "get", "http://localhost/work/a.ics"]) == 1
    err = capsys.readouterr().err
    assert "Authentication Error (HTTP 401)" in err
    assert "WWW-Authenticate Challenges" in err


@pytest.mark.asyncio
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
        "icaldav.cli.probe_auth",
        new=AsyncMock(
            return_value=[AuthMethod(scheme=AuthScheme.OAUTH, oauth_config=oauth_cfg)]
        ),
    )

    with (
        probe_patch,
        patch("icaldav.cli.webbrowser.open"),
        patch(
            "icaldav.cli.fetch_code_from_callback",
            new=AsyncMock(side_effect=TimeoutError),
        ),
    ):
        assert await main_async(oauth_argv) == 1
    assert "timed out" in capsys.readouterr().err

    with (
        probe_patch,
        patch("icaldav.cli.webbrowser.open"),
        patch(
            "icaldav.cli.fetch_code_from_callback",
            new=AsyncMock(return_value="auth-code"),
        ),
        patch(
            "icaldav.cli.exchange_code",
            new=AsyncMock(side_effect=RuntimeError("bad code")),
        ),
    ):
        assert await main_async(oauth_argv) == 1
    assert "Error exchanging code" in capsys.readouterr().err


@pytest.mark.asyncio
async def test_cli_client_credential_precedence(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Test CLI flags override env vars and env vars override AuthStore."""
    config_file = tmp_path / "auth.json"
    monkeypatch.setenv("ICALDAV_TOKEN", "env-token")
    monkeypatch.delenv("ICALDAV_USERNAME", raising=False)
    monkeypatch.delenv("ICALDAV_PASSWORD", raising=False)

    captured_auths: list[AuthProvider | None] = []

    def fake_client(auth: AuthProvider | None = None) -> MagicMock:
        captured_auths.append(auth)
        client = MagicMock()
        client.__aenter__ = AsyncMock(return_value=client)
        client.__aexit__ = AsyncMock(return_value=None)
        client.delete_resource = AsyncMock(return_value=None)
        return client

    with (
        patch.object(
            AuthStore,
            "__init__",
            lambda self, config_path=config_file: setattr(
                self, "config_path", config_path
            ),
        ),
        patch("icaldav.cli.CalDavClient", side_effect=fake_client),
    ):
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


@pytest.mark.asyncio
async def test_cli_client_persists_rotated_oauth_refresh_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test CLI client refreshes an expired AuthStore OAuth profile and persists rotation."""
    config_file = tmp_path / "icaldav" / "auth.json"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.delenv("ICALDAV_TOKEN", raising=False)
    monkeypatch.delenv("ICALDAV_USERNAME", raising=False)
    monkeypatch.delenv("ICALDAV_PASSWORD", raising=False)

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


@pytest.mark.asyncio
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
            "icaldav.cli.probe_auth",
            new=AsyncMock(
                return_value=[
                    AuthMethod(scheme=AuthScheme.OAUTH, oauth_config=oauth_cfg)
                ]
            ),
        ),
        patch("icaldav.cli.webbrowser.open", mock_open),
        patch("icaldav.cli.fetch_code_from_callback", mock_callback),
        patch("icaldav.cli.exchange_code", mock_exchange),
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


@pytest.mark.asyncio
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
        "icaldav.cli.probe_auth",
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
