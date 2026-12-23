"""Command-Line Interface (CLI) for icaldav.

Provides interactive developer and AI agent tooling for running the live CalDavRouter
HTTP web server, executing CalDavClient WebDAV/CalDAV operations, and managing
authentication credentials.

CLI Command Reference & Usage Examples:

1. Authentication Commands (`auth`):
   Manages stored credentials in ~/.config/icaldav/auth.json (0o600 permissions).
   - Save credentials:
     $ icaldav auth login --url https://caldav.example.com -u myuser -p mypass
     $ icaldav auth login --url https://caldav.example.com --token mytoken
   - Display auth status:
     $ icaldav auth status
   - Clear credentials:
     $ icaldav auth logout

2. Server Command (`serve`):
   Launches the embeddable CalDavRouter web application live over HTTP.
   $ icaldav serve [--host HOST] [--port PORT] [--store {memory}]
   Example:
     $ icaldav serve --host 127.0.0.1 --port 8080

3. Client Query Commands (`client`):
   Executes HTTP/WebDAV operations against any CalDAV server (local or remote).
   - PROPFIND (Collection Discovery & Stat):
     $ icaldav client propfind URL [-u USER] [-p PASS] [--token TOKEN] [--depth {0,1}]
     Example:
       $ icaldav client propfind http://127.0.0.1:8080/work --depth 1
   - GET (Fetch Calendar Object Resource):
     $ icaldav client get URL [-u USER] [-p PASS] [--token TOKEN]
   - PUT (Upload Calendar Object Resource File):
     $ icaldav client put URL FILE.ics [-u USER] [-p PASS] [--token TOKEN]
   - DELETE (Delete Calendar Resource):
     $ icaldav client delete URL [-u USER] [-p PASS] [--token TOKEN]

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
import os
import secrets
import sys
import urllib.parse
import webbrowser
from collections.abc import Awaitable, Callable, Coroutine, Sequence
from pathlib import Path
from typing import Any

from aiohttp import web

from icaldav.client.auth import (
    AuthProfile,
    AuthProvider,
    AuthStore,
    BasicAuth,
    BearerAuth,
    OAuthConfig,
    auth_from_profile,
    authorize_url,
    exchange_code,
    fetch_code_from_callback,
    probe_auth,
)
from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import CalDavAuthError
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.xml.codec import format_etag

_GOOGLE_CALENDAR_SCOPE = "https://www.googleapis.com/auth/calendar"
_GOOGLE_TOKEN_HOSTS = frozenset(
    {"oauth2.googleapis.com", "www.googleapis.com", "accounts.google.com"}
)


def _add_auth_flags(parser: argparse.ArgumentParser) -> None:
    """Add shared HTTP Basic and Bearer credential flags to a subparser."""
    parser.add_argument("-u", "--username", help="HTTP Basic Auth username")
    parser.add_argument("-p", "--password", help="HTTP Basic Auth password")
    parser.add_argument("--token", help="OAuth 2.0 Bearer token")


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level ArgumentParser for the icaldav CLI.

    Returns:
        Configured ArgumentParser with subcommands for auth, serve, and client.
    """
    parser = argparse.ArgumentParser(
        prog="icaldav",
        description="icaldav CLI — CalDAV server, client transport, and auth tools.",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # 1. auth
    auth_parser = subparsers.add_parser(
        "auth", help="Manage CalDAV server authentication credentials"
    )
    auth_subparsers = auth_parser.add_subparsers(dest="auth_action", help="Auth action")

    login_parser = auth_subparsers.add_parser(
        "login", help="Save server credentials to ~/.config/icaldav/auth.json"
    )
    login_parser.add_argument(
        "--url", default="default", help="Server base URL or host"
    )
    _add_auth_flags(login_parser)

    auth_subparsers.add_parser("status", help="Display saved authentication profiles")
    auth_subparsers.add_parser("logout", help="Clear all stored credentials")

    probe_parser = auth_subparsers.add_parser(
        "probe",
        help="Probe a CalDAV server URL and discover supported authentication methods",
    )
    probe_parser.add_argument("url", help="CalDAV server URL to probe")

    oauth_parser = auth_subparsers.add_parser(
        "oauth", help="Authenticate with a CalDAV server using OAuth 2.0 browser flow"
    )
    oauth_parser.add_argument("url", help="CalDAV server URL to authenticate against")
    oauth_parser.add_argument("--client-id", required=True, help="OAuth 2.0 client ID")
    oauth_parser.add_argument(
        "--client-secret", required=True, help="OAuth 2.0 client secret"
    )
    oauth_parser.add_argument(
        "--port", type=int, default=8088, help="Local callback port (default: 8088)"
    )
    oauth_parser.add_argument(
        "--scope",
        action="append",
        dest="scopes",
        default=None,
        help="OAuth 2.0 scope token to request (may be repeated)",
    )

    # 2. serve
    serve_parser = subparsers.add_parser(
        "serve", help="Run the embeddable CalDavRouter HTTP web server"
    )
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

    # 3. client
    client_parser = subparsers.add_parser(
        "client", help="Execute CalDavClient WebDAV and CalDAV operations"
    )
    client_subparsers = client_parser.add_subparsers(
        dest="client_action", help="Client action"
    )

    # client propfind
    pf_parser = client_subparsers.add_parser(
        "propfind", help="Execute WebDAV PROPFIND query"
    )
    pf_parser.add_argument("url", help="Target collection or resource URL")
    pf_parser.add_argument(
        "--depth", type=int, choices=[0, 1], default=1, help="Depth header (0 or 1)"
    )
    _add_auth_flags(pf_parser)

    # client get
    get_parser = client_subparsers.add_parser(
        "get", help="Fetch raw .ics calendar resource"
    )
    get_parser.add_argument("url", help="Target calendar resource URL")
    _add_auth_flags(get_parser)

    # client put
    put_parser = client_subparsers.add_parser(
        "put", help="Upload raw .ics calendar resource file"
    )
    put_parser.add_argument("url", help="Target calendar resource URL")
    put_parser.add_argument("file", type=Path, help="Path to local .ics file to upload")
    _add_auth_flags(put_parser)

    # client delete
    del_parser = client_subparsers.add_parser(
        "delete", help="Delete a calendar resource"
    )
    del_parser.add_argument("url", help="Target calendar resource URL")
    _add_auth_flags(del_parser)

    # client query (calendar-query REPORT)
    query_parser = client_subparsers.add_parser(
        "query", help="Execute CalDAV calendar-query REPORT"
    )
    query_parser.add_argument("url", help="Target collection URL")
    query_parser.add_argument(
        "--component",
        default="VEVENT",
        help="Component type filter (default: VEVENT)",
    )
    query_parser.add_argument("--start", help="UTC start time (e.g. 20260701T000000Z)")
    query_parser.add_argument("--end", help="UTC end time (e.g. 20260801T000000Z)")
    _add_auth_flags(query_parser)

    # client multiget (calendar-multiget REPORT)
    multiget_parser = client_subparsers.add_parser(
        "multiget", help="Execute CalDAV calendar-multiget REPORT"
    )
    multiget_parser.add_argument("url", help="Target collection URL")
    multiget_parser.add_argument(
        "hrefs", nargs="+", help="Resource href paths to fetch"
    )
    _add_auth_flags(multiget_parser)

    return parser


async def _auth_login(args: argparse.Namespace) -> int:
    """Save Basic or Bearer credentials to the local auth store."""
    if not (args.token or (args.username and args.password)):
        print(
            "Error: Specify either --username and --password OR --token.",
            file=sys.stderr,
        )
        return 1
    profile = AuthProfile(
        server_url=args.url,
        username=args.username,
        password=args.password,
        token=args.token,
    )
    saved = AuthStore().save_profile(profile)
    print(
        f"Saved credentials profile for '{saved.server_url}' ({saved.auth_type} auth)."
    )
    return 0


async def _auth_status(_args: argparse.Namespace) -> int:
    """Display saved authentication profiles."""
    profiles = AuthStore().load_profiles()
    if not profiles:
        print("No saved authentication profiles found.")
        return 0
    print("Saved Authentication Profiles (~/.config/icaldav/auth.json):")
    for host, profile in profiles.items():
        ident = profile.username or "Bearer Token"
        print(f"  - [{host}] {profile.server_url} ({profile.auth_type}: {ident})")
    return 0


async def _auth_logout(_args: argparse.Namespace) -> int:
    """Clear all stored credentials."""
    if AuthStore().clear_credentials():
        print("Successfully cleared all stored credentials.")
    else:
        print("No stored credentials found to clear.")
    return 0


async def _auth_probe(args: argparse.Namespace) -> int:
    """Probe a CalDAV server URL and print discovered authentication methods."""
    print(f"Probing {args.url} ...")
    try:
        methods = await probe_auth(args.url)
    except Exception as err:
        print(f"Error probing {args.url}: {err}", file=sys.stderr)
        return 1
    print(f"Discovered {len(methods)} authentication method(s):")
    for method in methods:
        print(f"  - {method.scheme} (realm: {method.realm or 'N/A'})")
        if method.oauth_config:
            print(f"    Auth URI:  {method.oauth_config.auth_uri}")
            print(f"    Token URI: {method.oauth_config.token_uri}")
    return 0


def _validate_cli_scopes(raw_scopes: Sequence[str]) -> list[str]:
    """Validate CLI --scope values are non-empty single scope tokens."""
    validated: list[str] = []
    for scope in raw_scopes:
        if not scope or any(ch.isspace() for ch in scope):
            raise ValueError(
                f"Invalid OAuth scope {scope!r}. Pass a single scope token per --scope flag."
            )
        validated.append(scope)
    return validated


def _is_google_oauth_endpoint(auth_uri: str, token_uri: str) -> bool:
    """Return True when both OAuth endpoints are HTTPS Google endpoints."""
    auth_parsed = urllib.parse.urlsplit(auth_uri)
    token_parsed = urllib.parse.urlsplit(token_uri)
    return (
        auth_parsed.scheme.lower() == "https"
        and token_parsed.scheme.lower() == "https"
        and (auth_parsed.hostname or "").lower() == "accounts.google.com"
        and (token_parsed.hostname or "").lower() in _GOOGLE_TOKEN_HOSTS
    )


def _resolve_oauth_scopes(
    cli_scopes: Sequence[str] | None,
    discovered_scopes: Sequence[str],
    auth_uri: str,
    token_uri: str,
) -> list[str]:
    """Select OAuth scopes: explicit --scope > discovered > Google default > empty."""
    if cli_scopes is not None:
        return _validate_cli_scopes(cli_scopes)
    if discovered_scopes:
        return list(discovered_scopes)
    if _is_google_oauth_endpoint(auth_uri, token_uri):
        return [_GOOGLE_CALENDAR_SCOPE]
    return []


async def _discover_oauth_config(args: argparse.Namespace) -> OAuthConfig | None:
    """Probe the target server and construct an OAuthConfig from discovered endpoints."""
    print(f"Probing {args.url} for OAuth endpoints...")
    try:
        methods = await probe_auth(args.url)
    except Exception as err:
        print(f"Error probing {args.url}: {err}", file=sys.stderr)
        return None

    oauth_method = next(
        (m for m in methods if m.scheme == "oauth" and m.oauth_config), None
    )
    if not oauth_method or not oauth_method.oauth_config:
        discovered = ", ".join(m.scheme for m in methods)
        print("Error: No OAuth endpoint discovered for this server.", file=sys.stderr)
        print(f"Discovered methods: {discovered}", file=sys.stderr)
        return None

    try:
        scopes = _resolve_oauth_scopes(
            args.scopes,
            oauth_method.oauth_config.scopes,
            oauth_method.oauth_config.auth_uri,
            oauth_method.oauth_config.token_uri,
        )
        return OAuthConfig(
            client_id=args.client_id,
            client_secret=args.client_secret,
            auth_uri=oauth_method.oauth_config.auth_uri,
            token_uri=oauth_method.oauth_config.token_uri,
            redirect_uri=f"http://localhost:{args.port}",
            scopes=scopes,
        )
    except ValueError as err:
        print(f"Error: Invalid OAuth configuration: {err}", file=sys.stderr)
        return None


async def _auth_oauth(args: argparse.Namespace) -> int:
    """Run the OAuth 2.0 browser PKCE flow and persist the resulting token."""
    config = await _discover_oauth_config(args)
    if config is None:
        return 1

    state = secrets.token_urlsafe(32)
    auth_url, code_verifier = authorize_url(config, state=state)

    print("\nOpening browser for authorization...")
    print(f"If the browser doesn't open, visit:\n  {auth_url}\n")
    webbrowser.open(auth_url)

    print(f"Waiting for OAuth callback on http://localhost:{args.port} ...")
    try:
        code = await fetch_code_from_callback(port=args.port, expected_state=state)
    except TimeoutError:
        print("Error: OAuth callback timed out after 5 minutes.", file=sys.stderr)
        return 1
    except Exception as err:
        print(f"Error receiving authorization code: {err}", file=sys.stderr)
        return 1

    print("Exchanging authorization code for tokens...")
    try:
        token = await exchange_code(config, code, code_verifier)
    except Exception as err:
        print(f"Error exchanging code: {err}", file=sys.stderr)
        return 1

    profile = AuthProfile(
        server_url=args.url,
        token=token.access_token,
        client_id=args.client_id,
        client_secret=args.client_secret,
        refresh_token=token.refresh_token,
        token_uri=config.token_uri,
        token_expires_at=token.expires_at,
    )
    AuthStore().save_profile(profile)
    print(f"\nSuccessfully authenticated! OAuth credentials saved for '{args.url}'.")
    if token.refresh_token:
        print("Refresh token stored \u2014 access token will auto-refresh.")
    return 0


_AUTH_HANDLERS: dict[str, Callable[[argparse.Namespace], Awaitable[int]]] = {
    "login": _auth_login,
    "status": _auth_status,
    "logout": _auth_logout,
    "probe": _auth_probe,
    "oauth": _auth_oauth,
}


async def run_auth_async(args: argparse.Namespace) -> int:
    """Async handler executing auth CLI subcommands.

    Args:
        args: Parsed command-line arguments.

    Returns:
        Exit code integer.
    """
    handler = _AUTH_HANDLERS.get(args.auth_action)
    if handler is None:
        print("Error: Missing auth action. Use --help for usage.", file=sys.stderr)
        return 1
    return await handler(args)


def run_serve(args: argparse.Namespace) -> int:
    """Execute the serve CLI action to launch CalDavRouter server.

    Args:
        args: Parsed command-line arguments.

    Returns:
        Exit code integer.
    """
    store = MemoryStore()
    app = create_app(store, default_user="user")
    print(
        f"Starting icaldav CalDavRouter server on http://{args.host}:{args.port} (store: {args.store}, unauthenticated single-user dev mode)..."
    )
    web.run_app(app, host=args.host, port=args.port)
    return 0


def _resolve_client_auth(args: argparse.Namespace) -> AuthProvider | None:
    """Resolve client credentials with precedence: CLI flags > env vars > AuthStore."""
    cli_user = getattr(args, "username", None)
    cli_pass = getattr(args, "password", None)
    cli_token = getattr(args, "token", None)
    if cli_token:
        return BearerAuth(cli_token)
    if cli_user and cli_pass:
        return BasicAuth(cli_user, cli_pass)

    env_user = os.environ.get("ICALDAV_USERNAME")
    env_pass = os.environ.get("ICALDAV_PASSWORD")
    env_token = os.environ.get("ICALDAV_TOKEN")
    if env_token:
        return BearerAuth(env_token)
    if env_user and env_pass:
        return BasicAuth(env_user, env_pass)

    store = AuthStore()
    profile = store.get_profile(args.url)
    return auth_from_profile(profile, store=store) if profile is not None else None


async def _client_propfind(client: CalDavClient, args: argparse.Namespace) -> int:
    """Execute a WebDAV PROPFIND request and print discovered resources."""
    items = await client.propfind(args.url, depth=args.depth)
    print(f"PROPFIND Response for {args.url} (Depth: {args.depth}):")
    for item in items:
        res_type = (
            "Collection" if item.is_collection else f"Resource (etag: {item.etag})"
        )
        print(f"  - {item.href} [{res_type}]")
    return 0


async def _client_get(client: CalDavClient, args: argparse.Namespace) -> int:
    """Fetch a calendar resource and print its ETag and body."""
    ics_text, etag = await client.get_resource(args.url)
    print(f"ETag: {format_etag(etag)}\nContent:\n{ics_text}")
    return 0


async def _client_put(client: CalDavClient, args: argparse.Namespace) -> int:
    """Upload a local .ics file to the target calendar resource URL."""
    if not args.file.exists():
        print(f"Error: File '{args.file}' does not exist.", file=sys.stderr)
        return 1
    ics_content = args.file.read_text(encoding="utf-8")
    etag = await client.put_resource(args.url, ics_content)
    print(
        f"Successfully uploaded '{args.file}' to {args.url} (ETag: {format_etag(etag)})"
    )
    return 0


async def _client_delete(client: CalDavClient, args: argparse.Namespace) -> int:
    """Delete a calendar resource."""
    await client.delete_resource(args.url)
    print(f"Successfully deleted {args.url}")
    return 0


async def _client_query(client: CalDavClient, args: argparse.Namespace) -> int:
    """Execute a CalDAV calendar-query REPORT and print matching resources."""
    resources = await client.calendar_query(
        args.url,
        component=args.component,
        time_start=args.start,
        time_end=args.end,
    )
    print(f"calendar-query REPORT for {args.url} (component={args.component}):")
    if not resources:
        print("  (no matching resources)")
    for res in resources:
        print(f"  - {res.href} [etag: {res.etag}]")
        if res.ics_data:
            for line in res.ics_data.splitlines():
                if line.startswith("SUMMARY:"):
                    print(f"    {line}")
                    break
    return 0


async def _client_multiget(client: CalDavClient, args: argparse.Namespace) -> int:
    """Execute a CalDAV calendar-multiget REPORT and print fetched resources."""
    resources = await client.calendar_multiget(args.url, hrefs=args.hrefs)
    print(f"calendar-multiget REPORT for {args.url}:")
    for res in resources:
        print(f"  - {res.href} [etag: {res.etag}]")
        if res.ics_data:
            print(f"    Content:\n{res.ics_data}")
    return 0


_CLIENT_HANDLERS: dict[
    str, Callable[[CalDavClient, argparse.Namespace], Awaitable[int]]
] = {
    "propfind": _client_propfind,
    "get": _client_get,
    "put": _client_put,
    "delete": _client_delete,
    "query": _client_query,
    "multiget": _client_multiget,
}


async def run_client_async(args: argparse.Namespace) -> int:
    """Async handler executing client subcommands with credential resolution.

    Args:
        args: Parsed command-line arguments.

    Returns:
        Exit code integer.
    """
    handler = _CLIENT_HANDLERS.get(args.client_action)
    if handler is None:
        print("Error: Missing client action. Use --help for usage.", file=sys.stderr)
        return 1

    auth = _resolve_client_auth(args)
    try:
        async with CalDavClient(auth=auth) as client:
            return await handler(client, args)
    except CalDavAuthError as err:
        print(f"Authentication Error (HTTP {err.status}): {err}", file=sys.stderr)
        if err.challenges:
            print(
                f"Server WWW-Authenticate Challenges: {err.challenges}", file=sys.stderr
            )
        print(
            "Use 'icaldav auth login' or supply -u/--username, -p/--password, or --token.",
            file=sys.stderr,
        )
        return 1


_ASYNC_COMMANDS: dict[str, Callable[[argparse.Namespace], Coroutine[Any, Any, int]]] = {
    "auth": run_auth_async,
    "client": run_client_async,
}


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace | None:
    """Parse CLI arguments, printing help and returning None when no command is given."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return None
    return args


async def main_async(argv: Sequence[str] | None = None) -> int:
    """Async main entry point for the icaldav CLI executable.

    Args:
        argv: Optional sequence of command-line argument strings (defaults to sys.argv[1:]).

    Returns:
        Exit code integer.
    """
    args = _parse_args(argv)
    if args is None:
        return 0
    if args.command == "serve":
        return run_serve(args)
    handler = _ASYNC_COMMANDS.get(args.command)
    return await handler(args) if handler else 0


def main(argv: Sequence[str] | None = None) -> int:
    """Main CLI entry point for the icaldav executable.

    Args:
        argv: Optional sequence of command-line argument strings (defaults to sys.argv[1:]).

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


if __name__ == "__main__":
    sys.exit(main())
