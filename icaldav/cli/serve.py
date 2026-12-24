"""Server subcommand for the `icaldav` CLI."""

import argparse
import asyncio
import sys

from aiohttp import web

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore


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
        choices=["memory"],
        default="memory",
        help="Storage backend implementation (default: memory)",
    )


def _create_serve_app() -> web.Application:
    """Construct the dev-mode `CalDavRouter` app backed by an in-memory store."""
    store = MemoryStore()
    return create_app(store, default_user="user")


def _print_startup_banner(host: str, port: int, store: str) -> None:
    """Print the dev-mode HTTP server startup line."""
    print(
        f"Starting icaldav CalDavRouter server on http://{host}:{port} "
        f"(store: {store}, unauthenticated single-user dev mode)..."
    )


def run_serve(args: argparse.Namespace) -> int:
    """Launch the `CalDavRouter` server synchronously via `aiohttp.web.run_app`.

    Args:
        args: Parsed command-line arguments.

    Returns:
        Exit code integer.
    """
    app = _create_serve_app()
    _print_startup_banner(args.host, args.port, args.store)
    try:
        web.run_app(app, host=args.host, port=args.port)
    except OSError as err:
        print(
            f"Error starting server on http://{args.host}:{args.port}: {err}",
            file=sys.stderr,
        )
        return 1
    return 0


async def run_serve_async(args: argparse.Namespace) -> int:
    """Launch the `CalDavRouter` server inside an already-running event loop.

    Uses `AppRunner` and `TCPSite` so callers such as `main_async()` do not
    trigger `asyncio.run()` inside an active loop. Cancellation cleans up the
    runner before propagating `asyncio.CancelledError`.

    Args:
        args: Parsed command-line arguments.

    Returns:
        Exit code integer (1 on bind failure; blocks until cancelled otherwise).
    """
    app = _create_serve_app()
    runner = web.AppRunner(app)
    try:
        try:
            await runner.setup()
            site = web.TCPSite(runner, args.host, args.port)
            await site.start()
        except OSError as err:
            print(
                f"Error starting server on http://{args.host}:{args.port}: {err}",
                file=sys.stderr,
            )
            return 1
        bound_port = runner.addresses[0][1] if runner.addresses else args.port
        _print_startup_banner(args.host, bound_port, args.store)
        await asyncio.Event().wait()
    finally:
        await runner.cleanup()
    return 0
