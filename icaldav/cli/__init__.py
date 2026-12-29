"""Command-Line Interface (CLI) for `icaldav`.

Provides interactive tooling for running the live `CalDavRouter` HTTP web server,
executing `CalDavClient` WebDAV/CalDAV operations, and managing authentication
credentials.

CLI Command Reference & Usage Examples:

1. Authentication Commands (`auth`):
   Manages stored credentials in `$XDG_CONFIG_HOME/icaldav/auth.json`
   (defaulting to `~/.config/icaldav/auth.json`, `0o600` permissions).
   - Save credentials:
     $ icaldav auth login --url https://caldav.example.com -u myuser -p mypass
     $ icaldav auth login --url https://caldav.example.com --token mytoken
   - Display auth status:
     $ icaldav auth status
   - Probe server authentication methods:
     $ icaldav auth probe URL
   - Authenticate via OAuth 2.0 browser flow:
     $ icaldav auth oauth URL --client-id ID --client-secret SECRET [--scope SCOPE]
   - Clear credentials:
     $ icaldav auth logout

2. Server Command (`serve`):
   Launches the embeddable `CalDavRouter` web application live over HTTP.
   $ icaldav serve [--host HOST] [--port PORT] [--store {memory,sqlite}]
   Example:
     $ icaldav serve --host 127.0.0.1 --port 8080

3. Client Query Commands (`client`):
   Executes HTTP/WebDAV operations against any CalDAV server (local or remote).
   All subcommands accept `-u/--username`, `-p/--password`, `--digest`, `--token`,
   and `--allow-insecure-http`.
   - DISCOVER (RFC 6764/5397/4791 CalDAV Autodiscovery):
     $ icaldav client discover URL [-u USER] [-p PASS] [--digest] [--token TOKEN]
   - OPTIONS (Server DAV Capabilities & Allowed Methods):
     $ icaldav client options URL [-u USER] [-p PASS] [--digest] [--token TOKEN]
   - PROPFIND (Collection Discovery & Stat):
     $ icaldav client propfind URL [-u USER] [-p PASS] [--digest] [--token TOKEN] [--depth {0,1}]
   - MKCALENDAR (Create Calendar Collection):
     $ icaldav client mkcalendar URL [--name NAME] [--description DESC] [--component VEVENT]
   - GET (Fetch Calendar Object Resource):
     $ icaldav client get URL [-u USER] [-p PASS] [--token TOKEN]
   - PUT (Upload Raw Calendar Object Resource File As-Is; does not validate or
     add UID/DTSTAMP — use `icaldav calendar add-event/add-todo/add-journal` for store-style writes):
     $ icaldav client put URL FILE.ics [-u USER] [-p PASS] [--token TOKEN]
   - DELETE (Delete Calendar Resource):
     $ icaldav client delete URL [-u USER] [-p PASS] [--token TOKEN]
   - QUERY (calendar-query REPORT):
     $ icaldav client query URL [--component VEVENT] [--start UTC] [--end UTC]
   - MULTIGET (calendar-multiget REPORT):
     $ icaldav client multiget URL HREF [HREF ...]

4. Calendar Commands (`calendar`):
   Executes high-level `CalDavCalendar` event, to-do, and journal operations
   with typed `ical` models (populating `UID`, UTC `DTSTAMP`, and conditional ETags).
   - Events: `list-events`, `add-event` (`--summary`/`--start` or `--file`),
     `edit-event`, `delete-event`
   - To-dos: `list-todos`, `add-todo` (`--summary` or `--file`),
     `edit-todo`, `delete-todo`
   - Journals: `list-journals`, `add-journal` (`--summary` or `--file`),
     `edit-journal`, `delete-journal`

RFC References:
  - RFC 4918 Section 9.1: PROPFIND Method.
  - RFC 4918 Section 9.7: DELETE Method.
  - RFC 4918 Section 9.10: OPTIONS Method.
  - RFC 4791 Section 5.2: Calendar Object Resources (GET / PUT).
  - RFC 7617: HTTP Basic Authentication.
  - RFC 6750: OAuth 2.0 Bearer Tokens.
"""

import argparse
import asyncio
from collections.abc import Callable, Coroutine, Sequence
from typing import Any

from icaldav.cli.auth import configure_auth_parser, run_auth_async
from icaldav.cli.calendar import configure_calendar_parser, run_calendar_async
from icaldav.cli.client import configure_client_parser, run_client_async
from icaldav.cli.serve import configure_serve_parser, run_serve, run_serve_async

__all__ = ["build_parser", "main", "main_async"]

_ASYNC_COMMANDS: dict[str, Callable[[argparse.Namespace], Coroutine[Any, Any, int]]] = {
    "auth": run_auth_async,
    "calendar": run_calendar_async,
    "client": run_client_async,
}


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level ArgumentParser for the `icaldav` CLI.

    Returns:
        Configured ArgumentParser with subcommands for `auth`, `serve`, `client`,
        and `calendar`.
    """
    parser = argparse.ArgumentParser(
        prog="icaldav",
        description="icaldav CLI — CalDAV server, client transport, and auth tools.",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")
    auth_parser = subparsers.add_parser(
        "auth", help="Manage CalDAV server authentication credentials"
    )
    auth_parser.set_defaults(_subparser=auth_parser)
    configure_auth_parser(auth_parser)

    configure_serve_parser(
        subparsers.add_parser(
            "serve", help="Run the embeddable CalDavRouter HTTP web server"
        )
    )

    client_parser = subparsers.add_parser(
        "client", help="Execute low-level CalDavClient WebDAV and CalDAV operations"
    )
    client_parser.set_defaults(_subparser=client_parser)
    configure_client_parser(client_parser)

    calendar_parser = subparsers.add_parser(
        "calendar",
        help="Create, list, edit, and delete typed events, todos, and journals via CalDavCalendar",
    )
    calendar_parser.set_defaults(_subparser=calendar_parser)
    configure_calendar_parser(calendar_parser)
    return parser


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace | None:
    """Parse CLI arguments, printing help and returning None when no command is given."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return None
    return args


async def main_async(argv: Sequence[str] | None = None) -> int:
    """Async main entry point for the `icaldav` CLI executable.

    Args:
        argv: Optional sequence of command-line argument strings (defaults to `sys.argv[1:]`).

    Returns:
        Exit code integer.
    """
    args = _parse_args(argv)
    if args is None:
        return 0
    if args.command == "serve":
        return await run_serve_async(args)
    handler = _ASYNC_COMMANDS.get(args.command)
    return await handler(args) if handler else 0


def main(argv: Sequence[str] | None = None) -> int:
    """Main CLI entry point for the `icaldav` executable.

    Args:
        argv: Optional sequence of command-line argument strings (defaults to `sys.argv[1:]`).

    Returns:
        Exit code integer.
    """
    args = _parse_args(argv)
    if args is None:
        return 0
    if args.command == "serve":
        return run_serve(args)
    handler = _ASYNC_COMMANDS.get(args.command)
    return asyncio.run(handler(args)) if handler else 0
