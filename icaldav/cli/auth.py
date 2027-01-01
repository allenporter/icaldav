"""Authentication subcommands for the `icaldav` CLI."""

import argparse
import getpass
import ipaddress
import os
import sys
import urllib.parse
import webbrowser
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime

import aiohttp

from icaldav.client.exceptions import CalDavAuthError
from icaldav.webdav.client.auth import (
    AuthProfile,
    AuthScheme,
    AuthStore,
    OAuthConfig,
    authorize_url,
    exchange_code,
    fetch_code_from_callback,
    probe_auth,
)
from icaldav.webdav.client.exceptions import WebDavError

_GOOGLE_CALENDAR_SCOPE = "https://www.googleapis.com/auth/calendar"
_GOOGLE_TOKEN_HOSTS = frozenset(
    {"oauth2.googleapis.com", "www.googleapis.com", "accounts.google.com"}
)
_USERNAME_ENV_VAR = "ICALDAV_USERNAME"
_PASSWORD_ENV_VAR = "ICALDAV_PASSWORD"
_TOKEN_ENV_VAR = "ICALDAV_TOKEN"
_CLIENT_SECRET_ENV_VAR = "ICALDAV_CLIENT_SECRET"


def is_loopback_host(host: str) -> bool:
    """Return True when `host` resolves syntactically to a loopback interface."""
    normalized = host.strip().lower().strip("[]")
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def add_auth_flags(parser: argparse.ArgumentParser) -> None:
    """Add shared HTTP Basic and Bearer credential flags to a subparser."""
    parser.add_argument("-u", "--username", help="HTTP Basic Auth username")
    parser.add_argument(
        "-p",
        "--password",
        help=f"HTTP Basic Auth password (prefer {_PASSWORD_ENV_VAR} env var)",
    )
    parser.add_argument(
        "--token",
        help=f"OAuth 2.0 Bearer token (prefer {_TOKEN_ENV_VAR} env var)",
    )


def configure_auth_parser(auth_parser: argparse.ArgumentParser) -> None:
    """Configure the `auth` subcommand group on its parser."""
    auth_subparsers = auth_parser.add_subparsers(dest="auth_action", help="Auth action")

    login_parser = auth_subparsers.add_parser(
        "login", help="Save server credentials to the local auth store"
    )
    login_parser.add_argument(
        "--url",
        required=True,
        help="Server base URL (e.g. https://caldav.example.com)",
    )
    add_auth_flags(login_parser)

    auth_subparsers.add_parser("status", help="Display saved authentication profiles")
    logout_parser = auth_subparsers.add_parser(
        "logout", help="Clear stored credentials (all profiles or a single --url)"
    )
    logout_parser.add_argument(
        "--url",
        default=None,
        help="Remove credentials only for this server URL instead of clearing all profiles",
    )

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
        "--client-secret",
        default=None,
        help=f"OAuth 2.0 client secret (prefer {_CLIENT_SECRET_ENV_VAR} env var)",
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


def warn_argv_secret(flag: str, env_var: str) -> None:
    """Warn on stderr when a secret is passed directly via CLI argv."""
    print(
        f"Warning: Passing {flag} exposes secrets in process listings; "
        f"prefer {env_var}.",
        file=sys.stderr,
    )


def prompt_secret(prompt: str) -> str | None:
    """Prompt for a secret on an interactive TTY, returning None on non-TTY or EOF."""
    if not sys.stdin.isatty():
        return None
    try:
        return getpass.getpass(prompt) or None
    except EOFError:
        return None


def _validate_login_url(url: str) -> str | None:
    """Return an error message if `url` is not a valid http(s) server URL without credentials."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return (
            f"Error: --url must be a full http:// or https:// URL (got {url!r}). "
            "Example: --url https://caldav.example.com"
        )
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        return "Error: --url must not include embedded credentials."
    return None


def _resolve_login_credentials(
    args: argparse.Namespace,
) -> tuple[str | None, str | None, str | None]:
    """Resolve Basic or Bearer login credentials from flags, env vars, or TTY prompt."""
    username: str | None = args.username
    password: str | None = args.password
    token: str | None = args.token
    if password is not None:
        warn_argv_secret("--password", _PASSWORD_ENV_VAR)
    if token is not None:
        warn_argv_secret("--token", _TOKEN_ENV_VAR)
    if username is None and password is None and token is None:
        token = os.environ.get(_TOKEN_ENV_VAR) or None
    if username is None and token is None:
        username = os.environ.get(_USERNAME_ENV_VAR) or None
    if username and password is None and token is None:
        password = os.environ.get(_PASSWORD_ENV_VAR) or prompt_secret("Password: ")
    return username, password, token


def _has_valid_login_credentials(
    username: str | None, password: str | None, token: str | None
) -> bool:
    """Validate that login received either a non-empty token or non-empty Basic fields."""
    has_basic = username is not None or password is not None
    if token is not None:
        if has_basic or not token.strip():
            return False
        return True
    # Match auth_from_profile(), which requires non-empty username and password.
    return bool(username and password)


async def _auth_login(args: argparse.Namespace) -> int:
    """Save Basic or Bearer credentials to the local auth store."""
    url_error = _validate_login_url(args.url)
    if url_error is not None:
        print(url_error, file=sys.stderr)
        return 1
    username, password, token = _resolve_login_credentials(args)
    if not _has_valid_login_credentials(username, password, token):
        print(
            "Error: Specify either --username and --password OR --token "
            f"(or set {_PASSWORD_ENV_VAR} / {_TOKEN_ENV_VAR}).",
            file=sys.stderr,
        )
        return 1
    profile = AuthProfile(
        server_url=args.url,
        username=username,
        password=password,
        token=token,
    )
    saved = AuthStore().save_profile(profile)
    print(
        f"Saved credentials profile for '{saved.server_url}' ({saved.auth_type} auth)."
    )
    return 0


def _format_oauth_status(profile: AuthProfile) -> str | None:
    """Return a concise OAuth token expiry and refresh-token status line, or None."""
    if profile.token_expires_at is None and not profile.refresh_token:
        return None
    parts: list[str] = []
    if profile.token_expires_at is not None:
        try:
            exp_utc = datetime.fromtimestamp(profile.token_expires_at, tz=UTC).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        except (OverflowError, OSError, TypeError, ValueError):
            parts.append("expires invalid")
        else:
            state = "expired" if profile.is_token_expired else "valid"
            parts.append(f"expires {exp_utc} ({state})")
    refresh_state = "present" if profile.refresh_token else "none"
    parts.append(f"refresh token: {refresh_state}")
    return ", ".join(parts)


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
        oauth_status = _format_oauth_status(profile)
        if oauth_status is not None:
            print(f"    Token: {oauth_status}")
    return 0


async def _auth_logout(args: argparse.Namespace) -> int:
    """Clear all stored credentials or remove a single profile matching `--url`."""
    store = AuthStore()
    if args.url is not None:
        url_error = _validate_login_url(args.url)
        if url_error is not None:
            print(url_error, file=sys.stderr)
            return 1
        if store.remove_profile(args.url):
            print(f"Removed stored credentials for '{args.url}'.")
        else:
            print(f"No stored credentials found for '{args.url}'.")
        return 0
    if store.clear_credentials():
        print("Successfully cleared all stored credentials.")
    else:
        print("No stored credentials found to clear.")
    return 0


async def _auth_probe(args: argparse.Namespace) -> int:
    """Probe a CalDAV server URL and print discovered authentication methods."""
    print(f"Probing {args.url} ...")
    try:
        methods = await probe_auth(args.url)
    except (aiohttp.ClientError, OSError, ValueError, WebDavError) as err:
        print(f"Error probing {args.url}: {err}", file=sys.stderr)
        return 1
    print(f"Discovered {len(methods)} authentication method(s):")
    for method in methods:
        note = (
            "; missing/empty WWW-Authenticate header"
            if method.missing_challenge
            else ""
        )
        print(f"  - {method.scheme} (realm: {method.realm or 'N/A'}{note})")
        if method.oauth_config:
            print(f"    Auth URI:  {method.oauth_config.auth_uri}")
            print(f"    Token URI: {method.oauth_config.token_uri}")
    if all(method.scheme == AuthScheme.UNKNOWN for method in methods):
        if all(method.missing_challenge for method in methods):
            print(
                "Error: Server returned HTTP 401 with a missing/empty WWW-Authenticate "
                "header (RFC 9110 §15.5.2). Configure credentials explicitly with "
                "`icaldav auth login` if the server accepts Basic or Bearer auth.",
                file=sys.stderr,
            )
        else:
            print(
                "Error: Could not determine authentication method "
                "(server did not return a recognized WWW-Authenticate challenge).",
                file=sys.stderr,
            )
        return 1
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


async def _discover_oauth_config(
    args: argparse.Namespace, client_secret: str
) -> OAuthConfig | None:
    """Probe the target server and construct an `OAuthConfig` from discovered endpoints."""
    print(f"Probing {args.url} for OAuth endpoints...")
    try:
        methods = await probe_auth(args.url)
    except (aiohttp.ClientError, OSError, ValueError, WebDavError) as err:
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
            client_secret=client_secret,
            auth_uri=oauth_method.oauth_config.auth_uri,
            token_uri=oauth_method.oauth_config.token_uri,
            redirect_uri=f"http://localhost:{args.port}",
            scopes=scopes,
        )
    except ValueError as err:
        print(f"Error: Invalid OAuth configuration: {err}", file=sys.stderr)
        return None


def _resolve_oauth_client_secret(args: argparse.Namespace) -> str | None:
    """Resolve OAuth client secret from flag, ICALDAV_CLIENT_SECRET env var, or TTY prompt."""
    secret: str | None = args.client_secret
    if secret is not None:
        warn_argv_secret("--client-secret", _CLIENT_SECRET_ENV_VAR)
        return secret or None
    return os.environ.get(_CLIENT_SECRET_ENV_VAR) or prompt_secret(
        "OAuth client secret: "
    )


async def _auth_oauth(args: argparse.Namespace) -> int:
    """Run the OAuth 2.0 browser PKCE flow and persist the resulting token."""
    client_secret = _resolve_oauth_client_secret(args)
    if not client_secret:
        print(
            f"Error: OAuth requires a client secret via {_CLIENT_SECRET_ENV_VAR} "
            "or --client-secret.",
            file=sys.stderr,
        )
        return 1
    config = await _discover_oauth_config(args, client_secret)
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
        client_secret=client_secret,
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
        subparser = getattr(args, "_subparser", None)
        if isinstance(subparser, argparse.ArgumentParser):
            subparser.print_help(sys.stderr)
        print("Error: Missing auth action. Use --help for usage.", file=sys.stderr)
        return 1
    return await handler(args)
