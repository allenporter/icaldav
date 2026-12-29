"""Unit tests for the `icaldav serve` CLI subcommand."""

import asyncio
import contextlib
import os
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Literal
from unittest.mock import patch

import aiohttp
import pytest
from aiohttp import web

from icaldav.cli import build_parser, main, main_async
from icaldav.cli.serve import _prepare_serve
from icaldav.server.router import create_app
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.sqlite_principal import SQLitePrincipalStore
from icaldav.store.types import CollectionKind, CollectionPath, PrincipalInfo

_SAMPLE_ICS = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:serve-test-1\r\n"
    "SUMMARY:Persistent Event\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR\r\n"
)

_CURRENT_PRINCIPAL_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:">'
    b"<D:prop><D:current-user-principal/></D:prop>"
    b"</D:propfind>"
)


@contextlib.asynccontextmanager
async def _running_serve(argv: list[str]) -> AsyncGenerator[str]:
    """Start `icaldav serve` on an ephemeral port and cancel/clean it up on exit."""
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
            main_async(["serve", "--host", "127.0.0.1", "--port", "0", *argv])
        )
        try:
            await asyncio.wait_for(started, timeout=5.0)
            bound_port = runners[0].addresses[0][1]
            yield f"http://127.0.0.1:{bound_port}"
        finally:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task


def test_serve_parser_defaults_and_flags() -> None:
    """Serve parser defaults to memory dev mode and parses storage, mount, calendar, and auth flags."""
    parser = build_parser()
    defaults = parser.parse_args(["serve"])
    assert defaults.host == "127.0.0.1"
    assert defaults.port == 8080
    assert defaults.store == "memory"
    assert defaults.db is None
    assert defaults.dir is None
    assert defaults.base_path == ""
    assert defaults.calendar is None
    assert defaults.user is None
    assert defaults.password is None

    configured = parser.parse_args(
        [
            "serve",
            "--store",
            "sqlite",
            "--db",
            "/tmp/cal.db",
            "--base-path",
            "/dav",
            "--calendar",
            "work",
            "--calendar",
            "personal",
            "--user",
            "alice",
            "--password",
            "secret",
        ]
    )
    assert configured.store == "sqlite"
    assert configured.db == "/tmp/cal.db"
    assert configured.base_path == "/dav"
    assert configured.calendar == ["work", "personal"]
    assert configured.user == "alice"
    assert configured.password == "secret"

    aliased = parser.parse_args(
        [
            "serve",
            "--store",
            "filesystem",
            "--dir",
            "/tmp/cals",
            "-u",
            "bob",
            "-p",
            "pw",
        ]
    )
    assert aliased.store == "filesystem"
    assert aliased.dir == "/tmp/cals"
    assert aliased.user == "bob"
    assert aliased.password == "pw"

    long_alias = parser.parse_args(["serve", "--username", "carol"])
    assert long_alias.user == "carol"


@pytest.mark.parametrize(
    ("argv", "expected_error"),
    [
        (["--store", "sqlite"], "--store sqlite requires --db"),
        (["--store", "sqlite", "--db", ""], "--store sqlite requires --db"),
        (["--store", "sqlite", "--db", "   "], "--store sqlite requires --db"),
        (["--store", "sqlite", "--db", ":memory:"], "use --store memory"),
        (["--store", "sqlite", "--db", " :memory: "], "use --store memory"),
        (["--db", "/tmp/cal.db"], "--db can only be used with --store sqlite"),
        (
            ["--store", "filesystem", "--db", "/tmp/cal.db"],
            "--db can only be used with --store sqlite",
        ),
        (["--store", "filesystem"], "--store filesystem requires --dir"),
        (["--store", "filesystem", "--dir", ""], "--store filesystem requires --dir"),
        (
            ["--store", "filesystem", "--dir", "   "],
            "--store filesystem requires --dir",
        ),
        (["--dir", "/tmp/cals"], "--dir can only be used with --store filesystem"),
        (
            ["--store", "sqlite", "--db", "/tmp/cal.db", "--dir", "/tmp/cals"],
            "--dir can only be used with --store filesystem",
        ),
        (["--base-path", "dav"], "base_path"),
        (["--base-path", "/dav//sub"], "base_path"),
        (["--base-path", "/../dav"], "base_path"),
        (["--calendar", ""], "--calendar must be"),
        (["--calendar", "   "], "--calendar must be"),
        (["--calendar", "work/sub"], "--calendar must be"),
        (["--calendar", ".."], "--calendar must be"),
        (["--calendar", "work#1"], "--calendar must be"),
        (
            [
                "--store",
                "filesystem",
                "--dir",
                "/tmp/cals",
                "--calendar",
                ".icaldav",
            ],
            "reserved for filesystem store metadata",
        ),
        (["--password", "secret"], "--password requires --user"),
        (["--user", "alice"], "ICALDAV_PASSWORD"),
        (["--user", "alice", "--password", ""], "non-empty password"),
        (["--user", "", "--password", "secret"], "--user must be"),
        (["--user", "   ", "--password", "secret"], "--user must be"),
        (["--user", " alice", "--password", "secret"], "--user must be"),
        (["--user", "alice ", "--password", "secret"], "--user must be"),
        (["--user", "a:b", "--password", "secret"], "--user must be"),
        (["--user", "../alice", "--password", "secret"], "--user must be"),
        (["--user", "alice/bob", "--password", "secret"], "--user must be"),
        (["--user", "..", "--password", "secret"], "--user must be"),
        (["--user", "alice#1", "--password", "secret"], "--user must be"),
        (["--user", "alice\tbob", "--password", "secret"], "--user must be"),
        (["--user", "alice\nbob", "--password", "secret"], "--user must be"),
        (["--user", "alice\x00bob", "--password", "secret"], "--user must be"),
        (["--user", "alice\x7fbob", "--password", "secret"], "--user must be"),
        (["--user", "alice\x1bbob", "--password", "secret"], "--user must be"),
    ],
)
def test_serve_validation_errors(
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    expected_error: str,
) -> None:
    """Invalid storage and auth flag combinations fail fast with exit code 1."""
    env = dict(os.environ)
    env.pop("ICALDAV_USERNAME", None)
    env.pop("ICALDAV_PASSWORD", None)
    with (
        patch.dict(os.environ, env, clear=True),
        patch("icaldav.cli.serve.web.run_app") as mock_run_app,
    ):
        assert main(["serve", *argv]) == 1
    mock_run_app.assert_not_called()
    assert expected_error in capsys.readouterr().err


async def test_serve_memory_mode_default_serves_requests(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Default serve command starts in-memory single-user dev mode."""
    async with (
        _running_serve([]) as base_url,
        aiohttp.ClientSession() as session,
    ):
        async with session.request("MKCALENDAR", f"{base_url}/work/") as resp:
            assert resp.status == 201
        async with session.request("PROPFIND", f"{base_url}/work/") as resp:
            assert resp.status == 207
    out = capsys.readouterr().out
    assert "store: memory" in out
    assert "unauthenticated single-user dev mode" in out


async def test_serve_sqlite_persists_across_restarts_and_closes_cleanly(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """SQLite mode persists calendars across restarts and closes both stores on shutdown."""
    db_path = tmp_path / "cal.db"
    stores: list[SQLiteStore] = []
    principal_stores: list[SQLitePrincipalStore] = []
    real_store = SQLiteStore
    real_principal_store = SQLitePrincipalStore

    def capture_store(path: str | Path = ":memory:") -> SQLiteStore:
        store = real_store(path)
        stores.append(store)
        return store

    def capture_principal_store(path: str | Path = ":memory:") -> SQLitePrincipalStore:
        store = real_principal_store(path)
        principal_stores.append(store)
        return store

    with (
        patch("icaldav.cli.serve.SQLiteStore", side_effect=capture_store),
        patch(
            "icaldav.cli.serve.SQLitePrincipalStore",
            side_effect=capture_principal_store,
        ),
    ):
        argv = ["--store", "sqlite", "--db", str(db_path)]
        async with _running_serve(argv) as base_url, aiohttp.ClientSession() as session:
            async with session.request("MKCALENDAR", f"{base_url}/work/") as resp:
                assert resp.status == 201
            async with session.put(
                f"{base_url}/work/event.ics",
                data=_SAMPLE_ICS,
                headers={"Content-Type": "text/calendar; charset=utf-8"},
            ) as resp:
                assert resp.status == 201

        assert len(stores) == 1
        assert len(principal_stores) == 1
        assert not stores[0].has_active_connection
        assert not principal_stores[0].has_active_connection

        async with _running_serve(argv) as base_url, aiohttp.ClientSession() as session:
            async with session.get(f"{base_url}/work/event.ics") as resp:
                assert resp.status == 200
                assert "UID:serve-test-1" in await resp.text()

        assert len(stores) == 2
        assert len(principal_stores) == 2
        assert not stores[1].has_active_connection
        assert not principal_stores[1].has_active_connection

    out = capsys.readouterr().out
    assert f"store: sqlite ({db_path})" in out
    assert "unauthenticated single-user dev mode" in out


async def test_serve_sqlite_basic_auth_from_env(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Basic auth via ICALDAV_PASSWORD omits default_user, rejects 401, and authorizes owner."""
    db_path = tmp_path / "auth.db"
    secret = "s3cr3t-value"
    with (
        patch.dict(os.environ, {"ICALDAV_PASSWORD": secret}),
        patch("icaldav.cli.serve.create_app", wraps=create_app) as mock_create_app,
    ):
        async with (
            _running_serve(
                ["--store", "sqlite", "--db", str(db_path), "--user", "alice"]
            ) as base_url,
            aiohttp.ClientSession() as session,
        ):
            async with session.request(
                "PROPFIND", f"{base_url}/", data=_CURRENT_PRINCIPAL_PROPFIND
            ) as resp:
                assert resp.status == 401
                assert "Basic" in resp.headers["WWW-Authenticate"]
            async with session.request(
                "PROPFIND",
                f"{base_url}/",
                data=_CURRENT_PRINCIPAL_PROPFIND,
                headers={"Authorization": aiohttp.encode_basic_auth("alice", "wrong")},
            ) as resp:
                assert resp.status == 401
            async with session.request(
                "PROPFIND",
                f"{base_url}/",
                data=_CURRENT_PRINCIPAL_PROPFIND,
                headers={"Authorization": aiohttp.encode_basic_auth("bob", secret)},
            ) as resp:
                assert resp.status == 401
            auth_headers = {"Authorization": aiohttp.encode_basic_auth("alice", secret)}
            async with session.request(
                "PROPFIND",
                f"{base_url}/",
                data=_CURRENT_PRINCIPAL_PROPFIND,
                headers=auth_headers,
            ) as resp:
                assert resp.status == 207
                assert "/principals/alice/" in await resp.text()
            async with session.request(
                "MKCALENDAR", f"{base_url}/work/", headers=auth_headers
            ) as resp:
                assert resp.status == 201
            async with session.put(
                f"{base_url}/work/event.ics",
                data=_SAMPLE_ICS,
                headers={
                    **auth_headers,
                    "Content-Type": "text/calendar; charset=utf-8",
                },
            ) as resp:
                assert resp.status == 201
            async with session.get(
                f"{base_url}/work/event.ics", headers=auth_headers
            ) as resp:
                assert resp.status == 200
                assert "UID:serve-test-1" in await resp.text()

    assert mock_create_app.call_count == 1
    assert "default_user" not in mock_create_app.call_args.kwargs
    captured = capsys.readouterr()
    assert "HTTP Basic Auth enabled for user 'alice'" in captured.out
    assert "dev mode" not in captured.out
    assert secret not in captured.out
    assert secret not in captured.err


async def test_serve_memory_basic_auth_cli_password_warns_and_overrides_env(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Explicit --password warns to prefer ICALDAV_PASSWORD and overrides env credentials."""
    with patch.dict(os.environ, {"ICALDAV_PASSWORD": "env-password"}):
        async with (
            _running_serve(
                ["--user", "alice", "--password", "cli-password"]
            ) as base_url,
            aiohttp.ClientSession() as session,
        ):
            async with session.request(
                "PROPFIND",
                f"{base_url}/",
                data=_CURRENT_PRINCIPAL_PROPFIND,
                headers={
                    "Authorization": aiohttp.encode_basic_auth("alice", "env-password")
                },
            ) as resp:
                assert resp.status == 401
            async with session.request(
                "PROPFIND",
                f"{base_url}/",
                data=_CURRENT_PRINCIPAL_PROPFIND,
                headers={
                    "Authorization": aiohttp.encode_basic_auth("alice", "cli-password")
                },
            ) as resp:
                assert resp.status == 207

    err = capsys.readouterr().err
    assert "ICALDAV_PASSWORD" in err
    assert "cli-password" not in err


async def test_serve_ambient_env_password_without_user_stays_dev_mode() -> None:
    """ICALDAV_PASSWORD alone without --user keeps unauthenticated dev mode."""
    with patch.dict(os.environ, {"ICALDAV_PASSWORD": "env-password"}):
        async with _running_serve([]) as base_url, aiohttp.ClientSession() as session:
            async with session.request(
                "PROPFIND", f"{base_url}/", data=_CURRENT_PRINCIPAL_PROPFIND
            ) as resp:
                assert resp.status == 207


def test_serve_empty_cli_password_does_not_fall_back_to_env(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Explicit --password '' fails fast instead of falling back to ICALDAV_PASSWORD."""
    with (
        patch.dict(os.environ, {"ICALDAV_PASSWORD": "env-password"}),
        patch("icaldav.cli.serve.web.run_app") as mock_run_app,
    ):
        assert main(["serve", "--user", "alice", "--password", ""]) == 1
    mock_run_app.assert_not_called()
    assert "non-empty password" in capsys.readouterr().err


async def test_serve_email_username_round_trip() -> None:
    """Email-style usernames work as HTTP Basic Auth and principal URL segments."""
    username = "alice@example.com"
    with patch.dict(os.environ, {"ICALDAV_PASSWORD": "secret"}):
        async with (
            _running_serve(["--user", username]) as base_url,
            aiohttp.ClientSession() as session,
        ):
            async with session.request(
                "PROPFIND",
                f"{base_url}/",
                data=_CURRENT_PRINCIPAL_PROPFIND,
                headers={
                    "Authorization": aiohttp.encode_basic_auth(username, "secret")
                },
            ) as resp:
                assert resp.status == 207
                assert "/principals/alice%40example.com/" in await resp.text()


async def test_serve_sqlite_preserves_existing_principal_metadata(
    tmp_path: Path,
) -> None:
    """SQLite startup preserves custom principal metadata and authorizes its principal_path."""
    db_path = tmp_path / "principals.db"
    custom = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/team/alice/",
        calendar_home_path="/calendars/alice/",
        email="mailto:alice@example.com",
        display_name="Alice Example",
    )
    seed_store = SQLitePrincipalStore(db_path)
    await seed_store.add_principal(custom)
    await seed_store.close()

    with patch.dict(os.environ, {"ICALDAV_PASSWORD": "secret"}):
        async with _running_serve(
            ["--store", "sqlite", "--db", str(db_path), "--user", "alice"]
        ) as base_url:
            auth_headers = {
                "Authorization": aiohttp.encode_basic_auth("alice", "secret")
            }
            async with aiohttp.ClientSession() as session:
                async with session.request(
                    "PROPFIND",
                    f"{base_url}/",
                    data=_CURRENT_PRINCIPAL_PROPFIND,
                    headers=auth_headers,
                ) as resp:
                    assert resp.status == 207
                    assert "/principals/team/alice/" in await resp.text()
                async with session.request(
                    "MKCALENDAR", f"{base_url}/work/", headers=auth_headers
                ) as resp:
                    assert resp.status == 201

    verify_store = SQLitePrincipalStore(db_path)
    try:
        stored = await verify_store.get_principal("alice")
        assert stored == custom
    finally:
        await verify_store.close()


async def test_serve_sqlite_seed_collision_closes_principal_store(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Startup closes SQLitePrincipalStore and returns 1 when principal seeding fails."""
    db_path = tmp_path / "collision.db"
    seed_store = SQLitePrincipalStore(db_path)
    await seed_store.add_principal(
        PrincipalInfo(
            user_id="existing",
            principal_path="/principals/alice/",
            calendar_home_path="/",
            email="mailto:existing@example.com",
        )
    )
    await seed_store.close()

    principal_stores: list[SQLitePrincipalStore] = []
    real_principal_store = SQLitePrincipalStore

    def capture_principal_store(path: str | Path = ":memory:") -> SQLitePrincipalStore:
        store = real_principal_store(path)
        principal_stores.append(store)
        return store

    with (
        patch.dict(os.environ, {"ICALDAV_PASSWORD": "secret"}),
        patch(
            "icaldav.cli.serve.SQLitePrincipalStore",
            side_effect=capture_principal_store,
        ),
    ):
        code = await main_async(
            [
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                "0",
                "--store",
                "sqlite",
                "--db",
                str(db_path),
                "--user",
                "alice",
            ]
        )
    assert code == 1
    assert len(principal_stores) == 1
    assert not principal_stores[0].has_active_connection
    assert "Error starting server" in capsys.readouterr().err


async def test_serve_sqlite_unopenable_db_returns_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Startup returns exit code 1 with a clear error when the SQLite file cannot be opened."""
    bad_db = tmp_path / "missing-dir" / "cal.db"
    code = await main_async(
        [
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--store",
            "sqlite",
            "--db",
            str(bad_db),
        ]
    )
    assert code == 1
    assert "Error starting server" in capsys.readouterr().err


def test_serve_sqlite_sync_unopenable_db_returns_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Sync main() returns exit code 1 cleanly when the SQLite file cannot be opened."""
    bad_db = tmp_path / "missing-dir" / "cal.db"
    code = main(
        [
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--store",
            "sqlite",
            "--db",
            str(bad_db),
        ]
    )
    assert code == 1
    assert "Error starting server" in capsys.readouterr().err


@pytest.mark.parametrize("host", ["0.0.0.0", "192.0.2.10", "::"])
def test_serve_warns_on_unauthenticated_non_loopback_host(
    capsys: pytest.CaptureFixture[str], host: str
) -> None:
    """_prepare_serve warns on stderr when running unauthenticated dev mode on non-loopback."""
    parser = build_parser()
    cfg = _prepare_serve(parser.parse_args(["serve", "--host", host]))
    assert cfg is not None
    assert "non-loopback" in capsys.readouterr().err


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1", "[::1]"])
def test_serve_loopback_hosts_do_not_warn(
    capsys: pytest.CaptureFixture[str], host: str
) -> None:
    """_prepare_serve does not warn for loopback hosts in unauthenticated dev mode."""
    parser = build_parser()
    cfg = _prepare_serve(parser.parse_args(["serve", "--host", host]))
    assert cfg is not None
    assert "non-loopback" not in capsys.readouterr().err


def test_serve_authenticated_non_loopback_warns_plaintext_http(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """_prepare_serve warns on stderr when Basic Auth runs over plaintext HTTP on non-loopback."""
    parser = build_parser()
    with patch.dict(os.environ, {"ICALDAV_PASSWORD": "secret"}, clear=False):
        cfg = _prepare_serve(
            parser.parse_args(["serve", "--host", "0.0.0.0", "--user", "alice"])
        )
    assert cfg is not None
    err = capsys.readouterr().err
    assert "plaintext HTTP" in err
    assert "reverse proxy" in err


async def test_serve_filesystem_persists_ics_files_and_seeds_calendars(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Filesystem mode writes plain .ics files on disk and seeds --calendar idempotently."""
    cal_dir = tmp_path / "cals"
    argv = ["--store", "filesystem", "--dir", str(cal_dir), "--calendar", "work"]

    async with _running_serve(argv) as base_url, aiohttp.ClientSession() as session:
        async with session.put(
            f"{base_url}/work/event.ics",
            data=_SAMPLE_ICS,
            headers={"Content-Type": "text/calendar; charset=utf-8"},
        ) as resp:
            assert resp.status == 201

    assert (cal_dir / "work" / "event.ics").is_file()
    first_out = capsys.readouterr().out
    assert f"store: filesystem ({cal_dir})" in first_out
    assert "No calendars exist yet" not in first_out

    async with _running_serve(argv) as base_url, aiohttp.ClientSession() as session:
        async with session.get(f"{base_url}/work/event.ics") as resp:
            assert resp.status == 200
            assert "UID:serve-test-1" in await resp.text()


async def test_serve_base_path_and_empty_calendar_hint(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """--base-path normalizes trailing slashes, mounts routes, and prints an empty-store hint."""
    async with (
        _running_serve(["--base-path", "/dav/"]) as base_url,
        aiohttp.ClientSession() as session,
    ):
        async with session.request("MKCALENDAR", f"{base_url}/dav/work/") as resp:
            assert resp.status == 201
        async with session.request("PROPFIND", f"{base_url}/dav/work/") as resp:
            assert resp.status == 207

    out = capsys.readouterr().out
    assert f"{base_url}/dav " in out
    assert "No calendars exist yet" in out
    assert f"{base_url}/dav/work/" in out


async def test_serve_calendar_seeding_under_custom_home_and_conflict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """--calendar seeds under a custom principal home and fails fast on non-calendar conflicts."""
    db_path = tmp_path / "custom.db"
    seed_principals = SQLitePrincipalStore(db_path)
    await seed_principals.add_principal(
        PrincipalInfo(
            user_id="alice",
            principal_path="/principals/alice/",
            calendar_home_path="/calendars/alice/",
            email="mailto:alice@example.com",
        )
    )
    await seed_principals.close()

    with patch.dict(
        os.environ, {"ICALDAV_USERNAME": "alice", "ICALDAV_PASSWORD": "secret"}
    ):
        async with (
            _running_serve(
                [
                    "--store",
                    "sqlite",
                    "--db",
                    str(db_path),
                    "--calendar",
                    "work",
                    "--calendar",
                    "work",
                ]
            ) as base_url,
            aiohttp.ClientSession() as session,
        ):
            auth_headers = {
                "Authorization": aiohttp.encode_basic_auth("alice", "secret")
            }
            async with session.put(
                f"{base_url}/calendars/alice/work/event.ics",
                data=_SAMPLE_ICS,
                headers={
                    **auth_headers,
                    "Content-Type": "text/calendar; charset=utf-8",
                },
            ) as resp:
                assert resp.status == 201
            async with session.request(
                "MKCOL", f"{base_url}/calendars/alice/notes/", headers=auth_headers
            ) as resp:
                assert resp.status == 201

        code = await main_async(
            [
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                "0",
                "--store",
                "sqlite",
                "--db",
                str(db_path),
                "--calendar",
                "notes",
            ]
        )
    assert code == 1
    assert "not a calendar" in capsys.readouterr().err


async def test_serve_calendar_seeding_rejects_calendar_ancestor(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """--calendar refuses to seed nested calendars inside an existing calendar home (RFC 4791 §4.2)."""
    db_path = tmp_path / "nested.db"
    seed_principals = SQLitePrincipalStore(db_path)
    await seed_principals.add_principal(
        PrincipalInfo(
            user_id="alice",
            principal_path="/principals/alice/",
            calendar_home_path="/existing-cal/",
            email="mailto:alice@example.com",
        )
    )
    await seed_principals.close()
    seed_store = SQLiteStore(db_path)
    await seed_store.create_collection(
        CollectionPath("/existing-cal"), kind=CollectionKind.CALENDAR
    )
    await seed_store.close()

    with patch.dict(
        os.environ, {"ICALDAV_USERNAME": "alice", "ICALDAV_PASSWORD": "secret"}
    ):
        code = await main_async(
            [
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                "0",
                "--store",
                "sqlite",
                "--db",
                str(db_path),
                "--calendar",
                "nested",
            ]
        )
    assert code == 1
    assert "calendar collection '/existing-cal'" in capsys.readouterr().err


async def test_serve_filesystem_rejects_symlink_dir(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """--store filesystem rejects a symlinked root directory with exit code 1."""
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    link_dir = tmp_path / "link"
    link_dir.symlink_to(real_dir)

    code = await main_async(
        [
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--store",
            "filesystem",
            "--dir",
            str(link_dir),
        ]
    )
    assert code == 1
    assert "symlink" in capsys.readouterr().err.lower()
