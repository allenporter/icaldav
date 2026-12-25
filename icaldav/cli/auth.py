"""Authentication subcommands for the `icaldav` CLI."""

import argparse
import sys
import urllib.parse
import webbrowser
from collections.abc import Awaitable, Callable, Sequence

import aiohttp

from icaldav.client.auth import (
    AuthProfile,
    AuthScheme,
    AuthStore,
    OAuthConfig,
    authorize_url,
    exchange_code,
    fetch_code_from_callback,
    probe_auth,
)
from icaldav.client.exceptions import CalDavAuthError

_GOOGLE_CALENDAR_SCOPE = "https://www.googleapis.com/auth/calendar"
_GOOGLE_TOKEN_HOSTS = frozenset(
    {"oauth2.googleapis.com", "www.googleapis.com", "accounts.google.com"}
)


def add_auth_flags(parser: argparse.ArgumentParser) -> None:
    """Add shared HTTP Basic and Bearer credential flags to a subparser."""
    parser.add_argument("-u", "--username", help="HTTP Basic Auth username")
    parser.add_argument("-p", "--password", help="HTTP Basic Auth password")
    parser.add_argument("--token", help="OAuth 2.0 Bearer token")


def configure_auth_parser(auth_parser: argparse.ArgumentParser) -> None:
    """Configure the `auth` subcommand group on its parser."""
    auth_subparsers = auth_parser.add_subparsers(dest="auth_action", help="Auth action")

    login_parser = auth_subparsers.add_parser(
        "login", help="Save server credentials to the local auth store"
    )
    login_parser.add_argument(
        "--url", default="default", help="Server base URL or host"
    )
    add_auth_flags(login_parser)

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


def _has_valid_login_credentials(args: argparse.Namespace) -> bool:
    """Validate that login received either a non-empty token or non-empty Basic fields."""
    has_basic = args.username is not None or args.password is not None
    if args.token is not None:
        if has_basic or not args.token.strip():
            return False
        return True
    # Match auth_from_profile(), which requires non-empty username and password.
    return bool(args.username and args.password)


async def _auth_login(args: argparse.Namespace) -> int:
    """Save Basic or Bearer credentials to the local auth store."""
    if not _has_valid_login_credentials(args):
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
    store = AuthStore()
    profiles = store.load_profiles()
    if not profiles:
        print("No saved authentication profiles found.")
        return 0
    print(f"Saved Authentication Profiles ({store.config_path}):")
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
    except (aiohttp.ClientError, OSError, ValueError) as err:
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
    """Validate CLI `--scope` values are non-empty single scope tokens."""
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
    """Select OAuth scopes: explicit `--scope` > discovered > Google default > empty."""
    if cli_scopes is not None:
        return _validate_cli_scopes(cli_scopes)
    if discovered_scopes:
        return list(discovered_scopes)
    if _is_google_oauth_endpoint(auth_uri, token_uri):
        return [_GOOGLE_CALENDAR_SCOPE]
    return []


async def _discover_oauth_config(args: argparse.Namespace) -> OAuthConfig | None:
    """Probe the target server and construct an `OAuthConfig` from discovered endpoints."""
    print(f"Probing {args.url} for OAuth endpoints...")
    try:
        methods = await probe_auth(args.url)
    except (aiohttp.ClientError, OSError, ValueError) as err:
        print(f"Error probing {args.url}: {err}", file=sys.stderr)
        return None

    oauth_method = next(
        (m for m in methods if m.scheme == AuthScheme.OAUTH and m.oauth_config), None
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

    auth_url, code_verifier, state = authorize_url(config)

    print("\nOpening browser for authorization...")
    print(f"If the browser doesn't open, visit:\n  {auth_url}\n")
    webbrowser.open(auth_url)

    print(f"Waiting for OAuth callback on http://localhost:{args.port} ...")
    try:
        code = await fetch_code_from_callback(port=args.port, expected_state=state)
    except TimeoutError:
        print("Error: OAuth callback timed out after 5 minutes.", file=sys.stderr)
        return 1
    except (CalDavAuthError, OSError, ValueError) as err:
        print(f"Error receiving authorization code: {err}", file=sys.stderr)
        return 1

    print("Exchanging authorization code for tokens...")
    try:
        token = await exchange_code(config, code, code_verifier)
    except (aiohttp.ClientError, OSError, ValueError) as err:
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
    """Async handler executing `auth` CLI subcommands.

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
