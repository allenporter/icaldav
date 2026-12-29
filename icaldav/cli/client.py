"""Client subcommands for the `icaldav` CLI."""

import argparse
import os
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from urllib.parse import urlsplit

import aiohttp
from ical.calendar_stream import IcsCalendarStream
from ical.exceptions import CalendarError

from icaldav.cli.auth import (
    add_auth_flags,
    is_loopback_host,
    prompt_secret,
    warn_argv_secret,
)
from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import CalDavAuthError, CalDavError
from icaldav.protocol import ICalComponent
from icaldav.webdav.client.auth import (
    AuthProvider,
    AuthScheme,
    AuthStore,
    BasicAuth,
    BearerAuth,
    DigestAuth,
    auth_from_profile,
)
from icaldav.webdav.protocol import format_etag


def add_client_auth_flags(parser: argparse.ArgumentParser) -> None:
    """Add shared client auth flags, Digest selection, and plaintext HTTP opt-in."""
    add_auth_flags(parser)
    parser.add_argument(
        "--digest",
        action="store_true",
        help="Use HTTP Digest Auth (RFC 7616) instead of Basic Auth for username/password credentials",
    )
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help=(
            "Allow sending HTTP Basic credentials over non-loopback plaintext HTTP "
            "(loopback http://localhost and 127.0.0.1 are allowed automatically)"
        ),
    )


def configure_client_parser(client_parser: argparse.ArgumentParser) -> None:
    """Configure the `client` subcommand group on its parser."""
    client_subparsers = client_parser.add_subparsers(
        dest="client_action", help="Client action"
    )

    discover_parser = client_subparsers.add_parser(
        "discover",
        help="Run RFC 6764/5397/4791 CalDAV autodiscovery to list calendar URLs",
    )
    discover_parser.add_argument(
        "url", help="Server base URL (e.g. https://caldav.example.com)"
    )
    add_client_auth_flags(discover_parser)

    options_parser = client_subparsers.add_parser(
        "options",
        help="Query server DAV capabilities and allowed HTTP methods via OPTIONS",
    )
    options_parser.add_argument("url", help="Target server or collection URL")
    add_client_auth_flags(options_parser)

    pf_parser = client_subparsers.add_parser(
        "propfind", help="Execute WebDAV PROPFIND query"
    )
    pf_parser.add_argument("url", help="Target collection or resource URL")
    pf_parser.add_argument(
        "--depth", type=int, choices=[0, 1], default=1, help="Depth header (0 or 1)"
    )
    add_client_auth_flags(pf_parser)

    mkcal_parser = client_subparsers.add_parser(
        "mkcalendar", help="Create a new calendar collection via MKCALENDAR"
    )
    mkcal_parser.add_argument("url", help="Target calendar collection URL")
    mkcal_parser.add_argument(
        "--name", dest="displayname", help="Calendar display name"
    )
    mkcal_parser.add_argument("--description", help="Calendar description")
    mkcal_parser.add_argument(
        "--component",
        action="append",
        dest="components",
        help="Supported iCalendar component type (repeatable, e.g. VEVENT, VTODO)",
    )
    add_client_auth_flags(mkcal_parser)

    get_parser = client_subparsers.add_parser(
        "get", help="Fetch raw .ics calendar resource"
    )
    get_parser.add_argument("url", help="Target calendar resource URL")
    add_client_auth_flags(get_parser)

    put_parser = client_subparsers.add_parser(
        "put",
        help="Upload raw .ics bytes as-is (no validation or DTSTAMP synthesis)",
        description=(
            "Upload a local .ics file verbatim via HTTP PUT without validating "
            "or populating RFC 5545 fields (such as UID, DTSTAMP, CREATED, or "
            "SEQUENCE). The uploaded file may not be valid iCalendar; use "
            "'icaldav calendar add-event --file', 'add-todo --file', or "
            "'add-journal --file' for store-style mutations."
        ),
    )
    put_parser.add_argument("url", help="Target calendar resource URL")
    put_parser.add_argument("file", type=Path, help="Path to local .ics file to upload")
    add_client_auth_flags(put_parser)

    del_parser = client_subparsers.add_parser(
        "delete", help="Delete a calendar resource"
    )
    del_parser.add_argument("url", help="Target calendar resource URL")
    add_client_auth_flags(del_parser)

    query_parser = client_subparsers.add_parser(
        "query", help="Execute CalDAV calendar-query REPORT"
    )
    query_parser.add_argument("url", help="Target collection URL")
    query_parser.add_argument(
        "--component",
        default=ICalComponent.VEVENT,
        help="Component type filter (default: VEVENT)",
    )
    query_parser.add_argument("--start", help="UTC start time (e.g. 20260701T000000Z)")
    query_parser.add_argument("--end", help="UTC end time (e.g. 20260801T000000Z)")
    add_client_auth_flags(query_parser)

    multiget_parser = client_subparsers.add_parser(
        "multiget", help="Execute CalDAV calendar-multiget REPORT"
    )
    multiget_parser.add_argument("url", help="Target collection URL")
    multiget_parser.add_argument(
        "hrefs", nargs="+", help="Resource href paths to fetch"
    )
    add_client_auth_flags(multiget_parser)


def _require_tls_for_url(url: str, *, allow_insecure_http: bool) -> bool:
    """Return whether TLS should be enforced for client credentials on `url`."""
    if allow_insecure_http:
        return False
    parsed = urlsplit(url)
    if (
        parsed.scheme.lower() == "http"
        and parsed.hostname
        and is_loopback_host(parsed.hostname)
    ):
        return False
    return True


def _build_password_auth(
    username: str, password: str, *, require_tls: bool, digest: bool
) -> BasicAuth | DigestAuth:
    """Construct `DigestAuth` or `BasicAuth` for resolved username/password credentials."""
    if digest:
        return DigestAuth(username, password)
    return BasicAuth(username, password, require_tls=require_tls)


def _resolve_password_cli_auth(
    cli_user: str | None,
    cli_pass: str | None,
    *,
    require_tls: bool,
    digest: bool,
) -> BasicAuth | DigestAuth:
    """Resolve explicit username/password flags, falling back to env vars or TTY prompt."""
    if cli_user is not None and cli_pass is None:
        cli_pass = os.environ.get("ICALDAV_PASSWORD") or prompt_secret("Password: ")
    if cli_pass is not None and cli_user is None:
        cli_user = os.environ.get("ICALDAV_USERNAME") or None
    if cli_user is None or cli_pass is None:
        scheme = "Digest" if digest else "Basic"
        raise ValueError(
            "Both --username and --password (or ICALDAV_USERNAME / ICALDAV_PASSWORD) "
            f"are required for {scheme} authentication."
        )
    if not cli_user:
        raise ValueError("--username must not be empty.")
    return _build_password_auth(
        cli_user, cli_pass, require_tls=require_tls, digest=digest
    )


def _resolve_cli_auth(
    args: argparse.Namespace, *, require_tls: bool, digest: bool
) -> AuthProvider | None:
    """Resolve explicit CLI auth flags, rejecting partial or conflicting options."""
    cli_user = args.username
    cli_pass = args.password
    cli_token = args.token
    if cli_pass is not None:
        warn_argv_secret("--password", "ICALDAV_PASSWORD")
    if cli_token is not None:
        warn_argv_secret("--token", "ICALDAV_TOKEN")
        if digest:
            raise ValueError("--digest cannot be combined with --token.")
        if cli_user is not None or cli_pass is not None:
            raise ValueError("Specify either --username and --password OR --token.")
        if not cli_token.strip():
            raise ValueError("--token must not be empty.")
        return BearerAuth(cli_token, require_tls=require_tls)
    if cli_user is not None or cli_pass is not None:
        return _resolve_password_cli_auth(
            cli_user, cli_pass, require_tls=require_tls, digest=digest
        )
    return None


def _resolve_env_auth(*, require_tls: bool, digest: bool) -> AuthProvider | None:
    """Resolve credentials from environment variables, rejecting partial pairs."""
    env_token = os.environ.get("ICALDAV_TOKEN")
    if env_token:
        if digest:
            raise ValueError(
                "--digest requires username/password credentials and cannot be combined with ICALDAV_TOKEN."
            )
        # Ambient ICALDAV_TOKEN takes precedence over Basic env vars.
        if not env_token.strip():
            raise ValueError("ICALDAV_TOKEN must not be empty.")
        return BearerAuth(env_token, require_tls=require_tls)
    env_user = os.environ.get("ICALDAV_USERNAME") or None
    env_pass = os.environ.get("ICALDAV_PASSWORD") or None
    if bool(env_user) != bool(env_pass):
        scheme = "Digest" if digest else "Basic"
        raise ValueError(
            f"Both ICALDAV_USERNAME and ICALDAV_PASSWORD must be set for {scheme} authentication."
        )
    if env_user is not None and env_pass is not None:
        return _build_password_auth(
            env_user, env_pass, require_tls=require_tls, digest=digest
        )
    return None


def resolve_client_auth(args: argparse.Namespace) -> AuthProvider | None:
    """Resolve client credentials with precedence: CLI flags > env vars > AuthStore."""
    digest = bool(args.digest)
    require_tls = _require_tls_for_url(
        args.url, allow_insecure_http=args.allow_insecure_http
    )
    explicit = _resolve_cli_auth(
        args, require_tls=require_tls, digest=digest
    ) or _resolve_env_auth(require_tls=require_tls, digest=digest)
    if explicit is not None:
        return explicit
    store = AuthStore()
    profile = store.get_profile(args.url)
    if digest:
        if (
            profile is not None
            and profile.auth_type == AuthScheme.BASIC
            and profile.username
            and profile.password is not None
        ):
            return DigestAuth(profile.username, profile.password)
        raise ValueError(
            "--digest requires --username/--password, ICALDAV_USERNAME/ICALDAV_PASSWORD, "
            "or a saved username/password profile."
        )
    return (
        auth_from_profile(profile, store=store, require_tls=require_tls)
        if profile is not None
        else None
    )


def _extract_summary(ics_data: str, component: str) -> str | None:
    """Return the first non-empty SUMMARY for the requested component type, if parseable."""
    try:
        calendar = IcsCalendarStream.calendar_from_ics(ics_data)
    except (CalendarError, ValueError):
        return None
    components = {
        ICalComponent.VEVENT: calendar.events,
        ICalComponent.VTODO: calendar.todos,
        ICalComponent.VJOURNAL: calendar.journal,
    }.get(component.upper(), ())
    for item in components:
        if item.summary:
            return item.summary
    return None


def _sanitize_line(text: str) -> str:
    """Escape CR/LF so untrusted server metadata stays on a single terminal line."""
    return text.replace("\r", r"\r").replace("\n", r"\n")


async def _client_discover(client: CalDavClient, args: argparse.Namespace) -> int:
    """Run CalDAV autodiscovery and print discovered calendar URLs and metadata."""
    calendars = await client.discover_calendars(args.url)
    print(f"Discovered calendars for {args.url}:")
    if not calendars:
        print("  (no calendars discovered)")
    for cal in calendars:
        label = (
            f" [{_sanitize_line(cal.displayname)}]"
            if cal.displayname is not None
            else ""
        )
        print(f"  - {cal.url}{label}")
        if cal.description is not None:
            print(f"    Description: {_sanitize_line(cal.description)}")
    return 0


async def _client_options(client: CalDavClient, args: argparse.Namespace) -> int:
    """Query server DAV capabilities and allowed HTTP methods via OPTIONS."""
    result = await client.options(args.url)
    dav = ", ".join(sorted(result.dav)) or "(none)"
    allow = ", ".join(sorted(result.allow)) or "(none)"
    print(f"OPTIONS for {args.url}:\n  DAV: {dav}\n  Allow: {allow}")
    return 0


def _safe_format_etag(etag: str) -> str:
    """Format a server ETag onto a single line, falling back to raw text if malformed."""
    try:
        formatted = format_etag(etag)
    except ValueError:
        formatted = etag
    return _sanitize_line(formatted)


async def _client_propfind(client: CalDavClient, args: argparse.Namespace) -> int:
    """Execute a WebDAV PROPFIND request and print discovered resources."""
    items = await client.propfind(args.url, depth=args.depth)
    print(f"PROPFIND Response for {args.url} (Depth: {args.depth}):")
    for item in items:
        if item.is_calendar:
            res_type = "Calendar"
        elif item.is_collection:
            res_type = "Collection"
        elif item.etag:
            res_type = f"Resource (etag: {_safe_format_etag(item.etag)})"
        else:
            res_type = "Resource"
        name = f' "{_sanitize_line(item.displayname)}"' if item.displayname else ""
        print(f"  - {_sanitize_line(item.href)} [{res_type}]{name}")
    return 0


async def _client_mkcalendar(client: CalDavClient, args: argparse.Namespace) -> int:
    """Create a calendar collection via MKCALENDAR."""
    await client.mkcalendar(
        args.url,
        displayname=args.displayname,
        description=args.description,
        supported_components=args.components,
    )
    print(f"Successfully created calendar collection {args.url}")
    return 0


async def _client_get(client: CalDavClient, args: argparse.Namespace) -> int:
    """Fetch a calendar resource and print its ETag and body."""
    ics_text, etag = await client.get_resource(args.url)
    print(f"ETag: {format_etag(etag)}\nContent:\n{ics_text}")
    return 0


async def _client_put(client: CalDavClient, args: argparse.Namespace) -> int:
    """Upload a local `.ics` file to the target calendar resource URL."""
    try:
        ics_content = args.file.read_text(encoding="utf-8")
    except FileNotFoundError:
        print(f"Error: File '{args.file}' does not exist.", file=sys.stderr)
        return 1
    except (OSError, UnicodeDecodeError) as err:
        print(f"Error reading '{args.file}': {err}", file=sys.stderr)
        return 1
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
    """Execute a CalDAV `calendar-query` REPORT and print matching resources."""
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
            summary = _extract_summary(res.ics_data, args.component)
            if summary is not None:
                print(f"    SUMMARY:{_sanitize_line(summary)}")
    return 0


async def _client_multiget(client: CalDavClient, args: argparse.Namespace) -> int:
    """Execute a CalDAV `calendar-multiget` REPORT and print fetched resources."""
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
    "discover": _client_discover,
    "options": _client_options,
    "propfind": _client_propfind,
    "mkcalendar": _client_mkcalendar,
    "get": _client_get,
    "put": _client_put,
    "delete": _client_delete,
    "query": _client_query,
    "multiget": _client_multiget,
}


def print_client_auth_error(err: CalDavAuthError) -> None:
    """Print a user-friendly authentication error message to stderr."""
    print(f"Authentication Error (HTTP {err.status}): {err}", file=sys.stderr)
    if err.challenges:
        print(f"Server WWW-Authenticate Challenges: {err.challenges}", file=sys.stderr)
    if err.status == 0 and "non-HTTPS" in str(err):
        print(
            "Pass --allow-insecure-http to allow HTTP Basic Auth over plaintext HTTP.",
            file=sys.stderr,
        )
    else:
        print(
            "Use 'icaldav auth login' or supply -u/--username, -p/--password, --digest, or --token.",
            file=sys.stderr,
        )


async def run_client_async(args: argparse.Namespace) -> int:
    """Async handler executing `client` subcommands with credential resolution.

    Args:
        args: Parsed command-line arguments.

    Returns:
        Exit code integer.
    """
    handler = _CLIENT_HANDLERS.get(args.client_action)
    if handler is None:
        subparser = getattr(args, "_subparser", None)
        if isinstance(subparser, argparse.ArgumentParser):
            subparser.print_help(sys.stderr)
        print("Error: Missing client action. Use --help for usage.", file=sys.stderr)
        return 1

    try:
        auth = resolve_client_auth(args)
        async with CalDavClient(auth=auth) as client:
            return await handler(client, args)
    except CalDavAuthError as err:
        print_client_auth_error(err)
        return 1
    except (CalDavError, aiohttp.ClientError, OSError, ValueError) as err:
        print(f"Error: {err}", file=sys.stderr)
        return 1
