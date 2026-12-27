"""Server subcommand for the `icaldav` CLI."""

import argparse
import asyncio
import ipaddress
import os
import sqlite3
import sys
from collections.abc import Awaitable
from dataclasses import dataclass

from aiohttp import web

from icaldav.server.auth import HttpAuthConfig
from icaldav.server.http import is_valid_collection_segment
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.sqlite_principal import SQLitePrincipalStore
from icaldav.store.types import PrincipalInfo
from icaldav.webdav.protocol import is_valid_path_segment
from icaldav.webdav.server.auth import dict_basic_verifier

_DEFAULT_USER = "user"
_PASSWORD_ENV_VAR = "ICALDAV_PASSWORD"


@dataclass(frozen=True)
class _ServeConfig:
    host: str
    port: int
    store: str
    db_path: str | None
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
        choices=["memory", "sqlite"],
        default="memory",
        help="Storage backend implementation (default: memory)",
    )
    serve_parser.add_argument(
        "--db",
        default=None,
        help="SQLite database file path (required when --store sqlite)",
    )
    serve_parser.add_argument(
        "--user",
        default=None,
        help="Username for HTTP Basic Auth (enables auth and disables dev-mode default user)",
    )
    serve_parser.add_argument(
        "--password",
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


def _resolve_serve_config(args: argparse.Namespace) -> _ServeConfig:
    """Validate CLI flags and resolve storage and HTTP Basic Auth settings."""
    db_path = _resolve_db_path(args.store, args.db)

    username: str | None = args.user
    cli_password: str | None = args.password
    if username is None:
        if cli_password is not None:
            raise ValueError("--password requires --user.")
        return _ServeConfig(
            host=args.host,
            port=args.port,
            store=args.store,
            db_path=db_path,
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
        username=username,
        auth=auth,
        warn_cli_password=(cli_password is not None),
    )


def _build_principal(user_id: str) -> PrincipalInfo:
    """Build a default principal record with root calendar home for `user_id`."""
    email = user_id if "@" in user_id else f"{user_id}@localhost"
    return PrincipalInfo(
        user_id=user_id,
        principal_path=f"/principals/{user_id}/",
        calendar_home_path="/",
        email=f"mailto:{email}",
        display_name=user_id,
    )


def _build_app(
    config: _ServeConfig,
    store: MemoryStore | SQLiteStore,
    principal_store: InMemoryPrincipalStore | SQLitePrincipalStore,
    owner_href: str,
) -> web.Application:
    """Create the `CalDavRouter` app (router `on_cleanup` closes both stores)."""
    if config.auth is not None:
        return create_app(
            store,
            principal_store=principal_store,
            auth=config.auth,
            owner_href=owner_href,
        )
    return create_app(
        store,
        principal_store=principal_store,
        default_user=_DEFAULT_USER,
    )


def _create_memory_app(config: _ServeConfig) -> web.Application:
    """Construct the `CalDavRouter` app backed by in-memory stores."""
    principal_user = config.username if config.username is not None else _DEFAULT_USER
    principal = _build_principal(principal_user)
    store = MemoryStore()
    principal_store = InMemoryPrincipalStore([principal])
    return _build_app(config, store, principal_store, principal.principal_path)


async def _create_sqlite_app(config: _ServeConfig) -> web.Application:
    """Load or seed the SQLite principal before building the app so `owner_href` matches."""
    assert config.db_path is not None
    principal_user = config.username if config.username is not None else _DEFAULT_USER
    default_principal = _build_principal(principal_user)
    principal_store = SQLitePrincipalStore(config.db_path)
    store: SQLiteStore | None = None
    try:
        try:
            active_principal = await principal_store.get_principal(
                default_principal.user_id
            )
        except KeyError:
            await principal_store.add_principal(default_principal)
            active_principal = default_principal
        store = SQLiteStore(config.db_path)
        return _build_app(
            config, store, principal_store, active_principal.principal_path
        )
    except BaseException:
        # Close directly because aiohttp skips on_cleanup when startup fails before freeze().
        try:
            if store is not None:
                await store.close()
        finally:
            await principal_store.close()
        raise


def _print_startup_banner(config: _ServeConfig, port: int) -> None:
    """Print the HTTP server startup banner describing storage and auth mode."""
    store_desc = (
        f"sqlite ({config.db_path})" if config.store == "sqlite" else config.store
    )
    if config.auth is not None:
        mode = f"HTTP Basic Auth enabled for user '{config.username}'"
    else:
        mode = "unauthenticated single-user dev mode"
    print(
        f"Starting icaldav CalDavRouter server on http://{config.host}:{port} "
        f"(store: {store_desc}, {mode})..."
    )


def _is_loopback_host(host: str) -> bool:
    """Return True when `host` resolves syntactically to a loopback interface."""
    normalized = host.strip().lower().strip("[]")
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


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
    if config.auth is None and not _is_loopback_host(config.host):
        print(
            f"Warning: Running unauthenticated single-user dev mode on non-loopback "
            f"host '{config.host}'; pass --user and {_PASSWORD_ENV_VAR} to enable HTTP Basic Auth.",
            file=sys.stderr,
        )
    return config


def _print_startup_error(config: _ServeConfig, err: Exception) -> int:
    print(
        f"Error starting server on http://{config.host}:{config.port}: {err}",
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
    app: web.Application | Awaitable[web.Application] = (
        _create_sqlite_app(config)
        if config.store == "sqlite"
        else _create_memory_app(config)
    )
    _print_startup_banner(config, config.port)
    try:
        web.run_app(app, host=config.host, port=config.port)
    except (OSError, sqlite3.Error, RuntimeError) as err:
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
        app = (
            await _create_sqlite_app(config)
            if config.store == "sqlite"
            else _create_memory_app(config)
        )
    except (OSError, sqlite3.Error, RuntimeError) as err:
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
        _print_startup_banner(config, bound_port)
        await asyncio.Event().wait()
    finally:
        await runner.cleanup()
    return 0
