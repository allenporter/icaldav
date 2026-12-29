"""Server subcommand for the `icaldav` CLI."""

import argparse
import asyncio
import os
import sqlite3
import sys
from collections.abc import Awaitable
from dataclasses import dataclass

from aiohttp import web

from icaldav.cli.auth import is_loopback_host
from icaldav.server.auth import HttpAuthConfig, dict_basic_verifier
from icaldav.server.http import (
    collection_ancestors,
    is_valid_collection_segment,
    normalize_base_path,
)
from icaldav.server.router import create_app
from icaldav.store import (
    FilesystemStore,
    MemoryPrincipalStore,
    MemoryStore,
    SQLitePrincipalStore,
    SQLiteStore,
    default_principal,
)
from icaldav.store.types import CalendarStore, CollectionKind, CollectionPath
from icaldav.webdav.protocol import is_valid_path_segment

_DEFAULT_USER = "user"
_USERNAME_ENV_VAR = "ICALDAV_USERNAME"
_PASSWORD_ENV_VAR = "ICALDAV_PASSWORD"


@dataclass(frozen=True)
class _ServeConfig:
    host: str
    port: int
    store: str
    db_path: str | None
    dir_path: str | None
    base_path: str
    calendars: tuple[str, ...]
    username: str | None
    auth: HttpAuthConfig | None
    warn_cli_password: bool


def configure_serve_parser(serve_parser: argparse.ArgumentParser) -> None:
    """Configure the `serve` subcommand flags on its parser."""
    serve_parser.add_argument(
        "--host", default="127.0.0.1", help="Bind host IP address (default: 127.0.0.1)"
    )
    serve_parser.add_argument(
        "--port", type=int, default=8080, help="Bind port number (default: 8080)"
    )
    serve_parser.add_argument(
        "--store",
        choices=["memory", "sqlite", "filesystem"],
        default="memory",
        help="Storage backend implementation (default: memory)",
    )
    serve_parser.add_argument(
        "--db",
        default=None,
        help="SQLite database file path (required when --store sqlite)",
    )
    serve_parser.add_argument(
        "--dir",
        default=None,
        help="Directory path for filesystem storage (required when --store filesystem)",
    )
    serve_parser.add_argument(
        "--base-path",
        default="",
        help="URL path prefix to mount the server under (e.g. /dav)",
    )
    serve_parser.add_argument(
        "--calendar",
        action="append",
        default=None,
        metavar="NAME",
        help="Create calendar collection(s) under the user's calendar home on startup (repeatable)",
    )
    serve_parser.add_argument(
        "--user",
        "-u",
        "--username",
        dest="user",
        default=None,
        help=(
            "Username for HTTP Basic Auth (enables auth and disables dev-mode "
            f"default user; also read from {_USERNAME_ENV_VAR})"
        ),
    )
    serve_parser.add_argument(
        "--password",
        "-p",
        dest="password",
        default=None,
        help=f"Password for HTTP Basic Auth (prefer {_PASSWORD_ENV_VAR} env var)",
    )


def _resolve_db_path(store: str, raw_db: str | None) -> str | None:
    """Validate `--db` against `--store` and return the SQLite file path or None."""
    if store != "sqlite":
        if raw_db is not None:
            raise ValueError("--db can only be used with --store sqlite.")
        return None
    if raw_db is None or not raw_db.strip():
        raise ValueError("--store sqlite requires --db <path>.")
    if raw_db.strip() == ":memory:":
        raise ValueError(
            "--store sqlite requires a file path; use --store memory for an in-memory server."
        )
    return raw_db


def _resolve_dir_path(store: str, raw_dir: str | None) -> str | None:
    """Validate `--dir` against `--store` and return the filesystem directory path or None."""
    if store != "filesystem":
        if raw_dir is not None:
            raise ValueError("--dir can only be used with --store filesystem.")
        return None
    if raw_dir is None or not raw_dir.strip():
        raise ValueError("--store filesystem requires --dir <path>.")
    return raw_dir


def _resolve_calendars(store: str, raw_calendars: list[str] | None) -> tuple[str, ...]:
    """Validate and deduplicate `--calendar` collection names."""
    if not raw_calendars:
        return ()
    for name in raw_calendars:
        if not is_valid_path_segment(name) or not is_valid_collection_segment(name):
            raise ValueError(
                "--calendar must be a non-empty single path segment without "
                "leading/trailing whitespace, control characters, '/', '\\', '#', '?', or '%'."
            )
        if store == "filesystem" and name == ".icaldav":
            raise ValueError(
                "--calendar '.icaldav' is reserved for filesystem store metadata."
            )
    return tuple(dict.fromkeys(raw_calendars))


def _resolve_serve_config(args: argparse.Namespace) -> _ServeConfig:
    """Validate CLI flags and resolve storage, mount prefix, calendars, and auth settings."""
    db_path = _resolve_db_path(args.store, args.db)
    dir_path = _resolve_dir_path(args.store, args.dir)
    base_path = normalize_base_path(args.base_path)
    calendars = _resolve_calendars(args.store, args.calendar)

    username: str | None = (
        args.user
        if args.user is not None
        else (os.environ.get(_USERNAME_ENV_VAR) or None)
    )
    cli_password: str | None = args.password
    if username is None:
        if cli_password is not None:
            raise ValueError(f"--password requires --user (or {_USERNAME_ENV_VAR}).")
        return _ServeConfig(
            host=args.host,
            port=args.port,
            store=args.store,
            db_path=db_path,
            dir_path=dir_path,
            base_path=base_path,
            calendars=calendars,
            username=None,
            auth=None,
            warn_cli_password=False,
        )

    if (
        not is_valid_path_segment(username)
        or not is_valid_collection_segment(username)
        or ":" in username
    ):
        raise ValueError(
            "--user must be a non-empty single path segment without leading/trailing "
            "whitespace, control characters, ':', '/', '\\', '#', '?', or '%'."
        )

    password = (
        cli_password if cli_password is not None else os.environ.get(_PASSWORD_ENV_VAR)
    )
    if not password:
        raise ValueError(
            f"--user requires a non-empty password via {_PASSWORD_ENV_VAR} or --password."
        )

    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({username: password}),
        allow_anonymous=False,
        # Local dev server binds plaintext HTTP (TLS is terminated by a reverse proxy if used).
        require_tls_for_basic=False,
    )
    return _ServeConfig(
        host=args.host,
        port=args.port,
        store=args.store,
        db_path=db_path,
        dir_path=dir_path,
        base_path=base_path,
        calendars=calendars,
        username=username,
        auth=auth,
        warn_cli_password=(cli_password is not None),
    )


def _build_app(
    config: _ServeConfig,
    store: MemoryStore | SQLiteStore | FilesystemStore,
    principal_store: MemoryPrincipalStore | SQLitePrincipalStore,
    owner_href: str,
) -> web.Application:
    """Create the `CalDavRouter` app (router `on_cleanup` closes both stores)."""
    if config.auth is not None:
        return create_app(
            store,
            principal_store=principal_store,
            auth=config.auth,
            owner_href=owner_href,
            base_path=config.base_path,
        )
    return create_app(
        store,
        principal_store=principal_store,
        default_user=_DEFAULT_USER,
        base_path=config.base_path,
    )


async def _ensure_calendar_home(store: CalendarStore, home: CollectionPath) -> None:
    """Create missing non-calendar ancestor collections up to `home` (RFC 4791 §4.2)."""
    if home.canonical == "/":
        return
    for ancestor in (*collection_ancestors(home), home):
        ancestor_kind = await store.get_collection_kind(ancestor)
        if ancestor_kind is CollectionKind.CALENDAR:
            raise ValueError(
                f"Cannot seed calendar under calendar collection '{ancestor.canonical}'."
            )
        if ancestor_kind is None:
            await store.create_collection(ancestor, kind=CollectionKind.COLLECTION)


async def _seed_calendars(
    store: CalendarStore, calendar_home_path: str, calendars: tuple[str, ...]
) -> None:
    """Idempotently create requested calendar collections under `calendar_home_path`."""
    if not calendars:
        return
    home = CollectionPath.parse(calendar_home_path)
    await _ensure_calendar_home(store, home)
    for name in calendars:
        raw_path = f"/{name}" if home.canonical == "/" else f"{home.canonical}/{name}"
        cal_path = CollectionPath(path=raw_path)
        existing_kind = await store.get_collection_kind(cal_path)
        if existing_kind is CollectionKind.CALENDAR:
            continue
        if existing_kind is not None:
            raise ValueError(
                f"Collection '{cal_path.canonical}' already exists and is not a calendar."
            )
        await store.create_collection(cal_path, kind=CollectionKind.CALENDAR)


def _create_memory_app(config: _ServeConfig) -> web.Application:
    """Construct the `CalDavRouter` app backed by in-memory stores without seeded calendars."""
    principal_user = config.username if config.username is not None else _DEFAULT_USER
    principal = default_principal(principal_user)
    return _build_app(
        config,
        MemoryStore(),
        MemoryPrincipalStore([principal]),
        principal.principal_path,
    )


async def _create_app_for_config(
    config: _ServeConfig,
) -> tuple[web.Application, bool]:
    """Build the configured store, principal store, seeded calendars, and aiohttp app."""
    principal_user = config.username if config.username is not None else _DEFAULT_USER
    store: MemoryStore | SQLiteStore | FilesystemStore | None = None
    sqlite_principal_store: SQLitePrincipalStore | None = None
    try:
        if config.store == "sqlite":
            assert config.db_path is not None
            sqlite_principal_store = SQLitePrincipalStore(config.db_path)
            active_principal = await sqlite_principal_store.ensure_principal(
                default_principal(principal_user)
            )
            principal_store: MemoryPrincipalStore | SQLitePrincipalStore = (
                sqlite_principal_store
            )
            store = SQLiteStore(config.db_path)
        elif config.store == "filesystem":
            assert config.dir_path is not None
            active_principal = default_principal(principal_user)
            principal_store = MemoryPrincipalStore([active_principal])
            store = FilesystemStore(config.dir_path)
        else:
            active_principal = default_principal(principal_user)
            principal_store = MemoryPrincipalStore([active_principal])
            store = MemoryStore()

        await _seed_calendars(
            store, active_principal.calendar_home_path, config.calendars
        )
        has_calendars = bool(await store.list_collections())
        app = _build_app(
            config, store, principal_store, active_principal.principal_path
        )
        return app, has_calendars
    except BaseException:
        # Close directly because aiohttp skips on_cleanup when startup fails before freeze().
        try:
            if store is not None:
                await store.close()
        finally:
            if sqlite_principal_store is not None:
                await sqlite_principal_store.close()
        raise


def _print_startup_banner(
    config: _ServeConfig, port: int, *, has_calendars: bool
) -> None:
    """Print the HTTP server startup banner describing storage, auth, and calendar status."""
    if config.store == "sqlite":
        store_desc = f"sqlite ({config.db_path})"
    elif config.store == "filesystem":
        store_desc = f"filesystem ({config.dir_path})"
    else:
        store_desc = config.store
    if config.auth is not None:
        mode = f"HTTP Basic Auth enabled for user '{config.username}'"
    else:
        mode = "unauthenticated single-user dev mode"
    base_url = f"http://{config.host}:{port}{config.base_path}"
    print(
        f"Starting icaldav CalDavRouter server on {base_url} "
        f"(store: {store_desc}, {mode})..."
    )
    if not has_calendars:
        print(
            f"Hint: No calendars exist yet; pass --calendar <name> or run: "
            f"icaldav client mkcalendar {base_url}/work/"
        )


def _prepare_serve(args: argparse.Namespace) -> _ServeConfig | None:
    """Validate arguments and emit startup warnings; return None on CLI error."""
    try:
        config = _resolve_serve_config(args)
    except ValueError as err:
        print(f"Error: {err}", file=sys.stderr)
        return None
    if config.warn_cli_password:
        print(
            f"Warning: Passing --password exposes secrets in process listings; "
            f"prefer {_PASSWORD_ENV_VAR}.",
            file=sys.stderr,
        )
    if not is_loopback_host(config.host):
        if config.auth is None:
            print(
                f"Warning: Running unauthenticated single-user dev mode on non-loopback "
                f"host '{config.host}'; pass --user and {_PASSWORD_ENV_VAR} to enable HTTP Basic Auth.",
                file=sys.stderr,
            )
        else:
            print(
                f"Warning: HTTP Basic Auth is enabled over plaintext HTTP on non-loopback "
                f"host '{config.host}'; terminate TLS at a reverse proxy.",
                file=sys.stderr,
            )
    return config


def _print_startup_error(config: _ServeConfig, err: Exception) -> int:
    print(
        f"Error starting server on http://{config.host}:{config.port}{config.base_path}: {err}",
        file=sys.stderr,
    )
    return 1


def run_serve(args: argparse.Namespace) -> int:
    """Launch the `CalDavRouter` server synchronously via `aiohttp.web.run_app`.

    Args:
        args: Parsed command-line arguments.

    Returns:
        Exit code integer.
    """
    config = _prepare_serve(args)
    if config is None:
        return 1

    if config.store == "memory" and not config.calendars:
        app: web.Application | Awaitable[web.Application] = _create_memory_app(config)
        _print_startup_banner(config, config.port, has_calendars=False)
    else:

        async def _make_app() -> web.Application:
            built_app, has_calendars = await _create_app_for_config(config)
            _print_startup_banner(config, config.port, has_calendars=has_calendars)
            return built_app

        app = _make_app()

    try:
        web.run_app(app, host=config.host, port=config.port)
    except (OSError, sqlite3.Error, RuntimeError, ValueError) as err:
        return _print_startup_error(config, err)
    return 0


async def run_serve_async(args: argparse.Namespace) -> int:
    """Launch the `CalDavRouter` server inside an already-running event loop.

    Uses `AppRunner` and `TCPSite` so callers such as `main_async()` do not
    trigger `asyncio.run()` inside an active loop. Cancellation cleans up the
    runner before propagating `asyncio.CancelledError`.

    Args:
        args: Parsed command-line arguments.

    Returns:
        Exit code integer (1 on validation, database, or bind failure; blocks until cancelled otherwise).
    """
    config = _prepare_serve(args)
    if config is None:
        return 1
    try:
        app, has_calendars = await _create_app_for_config(config)
    except (OSError, sqlite3.Error, RuntimeError, ValueError) as err:
        return _print_startup_error(config, err)
    runner = web.AppRunner(app)
    try:
        try:
            await runner.setup()
            site = web.TCPSite(runner, config.host, config.port)
            await site.start()
        except OSError as err:
            return _print_startup_error(config, err)
        bound_port = runner.addresses[0][1] if runner.addresses else config.port
        _print_startup_banner(config, bound_port, has_calendars=has_calendars)
        await asyncio.Event().wait()
    finally:
        await runner.cleanup()
    return 0
