"""Authentication negotiation for WebDAV server discovery (RFC 9110 §11.6.1)."""

from __future__ import annotations

import logging
import ssl as ssl_module
from contextlib import AsyncExitStack
from typing import Any
from urllib.parse import urlsplit

import aiohttp

from icaldav.webdav.auth import parse_www_authenticate
from icaldav.webdav.client.auth.models import AuthMethod, AuthScheme
from icaldav.webdav.client.auth.oauth.config import discover_oauth_config
from icaldav.webdav.client.cookies import isolate_cookies
from icaldav.webdav.client.exceptions import WebDavRedirectError
from icaldav.webdav.client.redirects import resolve_http_location
from icaldav.webdav.engine.paths import format_origin
from icaldav.webdav.protocol import (
    DAV,
    DavProp,
    Depth,
    HttpHeader,
    HttpMethod,
    MediaType,
)
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.propfind import build_propfind_xml

_LOGGER = logging.getLogger(__name__)
_PROBE_TIMEOUT = aiohttp.ClientTimeout(total=30.0)
_REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_MAX_REDIRECTS = 10

# Known provider mapping (hostname -> OpenID issuer URL)
KNOWN_OAUTH_ISSUERS: dict[str, str] = {
    "apidata.googleusercontent.com": "https://accounts.google.com",
    "www.googleapis.com": "https://accounts.google.com",
    "outlook.office365.com": "https://login.microsoftonline.com/common/v2.0",
    "caldav.fastmail.com": "",
    "caldav.icloud.com": "",
    "p01-caldav.icloud.com": "",
    "p02-caldav.icloud.com": "",
    "p03-caldav.icloud.com": "",
}

# Known providers that omit WWW-Authenticate on 401 yet accept HTTP Basic auth
KNOWN_BASIC_HOSTS: frozenset[str] = frozenset(
    {
        "caldav.calendar.yahoo.com",
    }
)


def _validate_probe_url(url: str) -> tuple[str, str, int | None, str]:
    """Validate probe URL scheme, host, and absence of userinfo; return `(scheme, host, port, path)`."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Probe URL must use http:// or https:// with a host: {url!r}")
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        raise ValueError("Probe URL must not include userinfo credentials")
    return scheme, parsed.hostname.lower(), parsed.port, parsed.path


async def _send_probe_with_redirects(
    session: aiohttp.ClientSession,
    url: str,
    initial_origin: tuple[str, str, int | None],
    *,
    body: bytes,
    headers: dict[str, str],
    req_kwargs: dict[str, Any],
    allow_redirects: bool,
) -> tuple[int, list[str], tuple[str, str, int | None]]:
    """Execute unauthenticated PROPFIND probe, following safe redirects when enabled."""
    cur_url = url
    cur_origin = initial_origin
    cur_method: str = HttpMethod.PROPFIND
    cur_body: bytes | None = body
    cur_headers = headers
    require_https = initial_origin[0] == "https"
    for hop in range(_MAX_REDIRECTS + 1):
        async with session.request(
            cur_method,
            cur_url,
            data=cur_body,
            headers=cur_headers,
            **req_kwargs,
        ) as resp:
            location = (resp.headers.get(HttpHeader.LOCATION) or "").strip()
            if (
                not allow_redirects
                or resp.status not in _REDIRECT_STATUSES
                or not location
            ):
                return (
                    resp.status,
                    list(resp.headers.getall(HttpHeader.WWW_AUTHENTICATE, [])),
                    cur_origin,
                )
            if hop == _MAX_REDIRECTS:
                raise WebDavRedirectError(
                    f"Too many redirects (exceeded {_MAX_REDIRECTS})"
                )
            next_url, next_origin = resolve_http_location(
                cur_url, location, require_https=require_https
            )
            if resp.status == 303:
                cur_method = HttpMethod.GET
                cur_body = None
                cur_headers = {}
            cur_url = next_url
            cur_origin = next_origin
            require_https = require_https or next_origin[0] == "https"
    raise AssertionError("Unreachable redirect loop exit")


async def probe_auth(
    url: str,
    *,
    session: aiohttp.ClientSession | None = None,
    ssl: ssl_module.SSLContext | bool | aiohttp.Fingerprint | None = None,
    timeout: aiohttp.ClientTimeout | None = None,
    allow_redirects: bool = True,
) -> list[AuthMethod]:
    """Probe a WebDAV URL with an unauthenticated PROPFIND and return `AuthMethod` entries.

    Follows safe HTTP redirects (e.g. `/.well-known/caldav` or trailing-slash
    redirects) when `allow_redirects=True`, enforcing sticky HTTPS and rejecting
    embedded userinfo credentials. Pass `session`, `ssl`, or `timeout` to reuse
    caller connection pools or trust custom TLS certificates.

    On a bare HTTP 401 without `WWW-Authenticate` (RFC 9110 §15.5.2), known
    providers in `KNOWN_OAUTH_ISSUERS` or `KNOWN_BASIC_HOSTS` fall back to
    `Bearer`/`OAuth` or `Basic` respectively; unknown hosts return
    `AuthScheme.UNKNOWN` with `missing_challenge=True` instead of guessing
    credentials.
    """
    scheme, hostname, port, path = _validate_probe_url(url)
    safe_origin = format_origin(scheme, hostname, port)
    body = build_propfind_xml([PropertyTag(DAV, DavProp.RESOURCETYPE)])
    headers: dict[str, str] = {
        HttpHeader.DEPTH: Depth.ZERO,
        HttpHeader.CONTENT_TYPE: MediaType.XML_UTF8,
    }
    req_kwargs: dict[str, Any] = {
        "allow_redirects": False,
        "middlewares": isolate_cookies(session) if session is not None else None,
    }
    if ssl is not None:
        req_kwargs["ssl"] = ssl
    if timeout is not None:
        req_kwargs["timeout"] = timeout

    try:
        async with AsyncExitStack() as stack:
            active_session = (
                session
                if session is not None
                else await stack.enter_async_context(
                    aiohttp.ClientSession(timeout=timeout or _PROBE_TIMEOUT)
                )
            )
            status, www_auth_headers, final_origin = await _send_probe_with_redirects(
                active_session,
                url,
                (scheme, hostname, port),
                body=body,
                headers=headers,
                req_kwargs=req_kwargs,
                allow_redirects=allow_redirects,
            )
            if 200 <= status < 300:
                return [AuthMethod(scheme=AuthScheme.NONE)]
            if status != 401:
                _LOGGER.debug(
                    "Auth probe returned unexpected HTTP %d for %s", status, safe_origin
                )
                return [AuthMethod(scheme=AuthScheme.UNKNOWN)]

            final_hostname = final_origin[1]
            final_origin_url = format_origin(
                final_origin[0], final_origin[1], final_origin[2]
            )
            challenges, missing_challenge = _extract_challenges(
                www_auth_headers, final_hostname
            )
            if not challenges:
                if missing_challenge:
                    _LOGGER.debug(
                        "Auth probe returned HTTP 401 with missing/empty WWW-Authenticate for %s",
                        final_origin_url,
                    )
                return [
                    AuthMethod(
                        scheme=AuthScheme.UNKNOWN,
                        missing_challenge=missing_challenge,
                    )
                ]

            return [
                await _resolve_scheme(
                    chal_scheme,
                    realm,
                    final_hostname,
                    final_origin_url,
                    missing_challenge=missing_challenge,
                    session=active_session,
                    ssl=ssl,
                    timeout=timeout,
                )
                for chal_scheme, realm in challenges
            ]
    except aiohttp.ClientError:
        _LOGGER.exception("Connection error probing %s%s", safe_origin, path)
        raise


def _extract_challenges(
    www_auth_headers: list[str], final_hostname: str
) -> tuple[list[tuple[str, str | None]], bool]:
    """Parse WWW-Authenticate headers and apply known bare-401 provider fallbacks."""
    # Match parse_www_authenticate()'s RFC 9110 §5.6.1.2 handling of OWS and empty list elements.
    missing_challenge = not any(header.strip(" \t,") for header in www_auth_headers)
    challenges = [
        (challenge.scheme, challenge.params.get("realm"))
        for challenge in parse_www_authenticate(www_auth_headers)
    ]
    if not challenges and final_hostname in KNOWN_OAUTH_ISSUERS:
        return [("Bearer", None)], missing_challenge
    if missing_challenge and final_hostname in KNOWN_BASIC_HOSTS:
        return [("Basic", None)], True
    return challenges, missing_challenge


async def _resolve_scheme(
    scheme: str,
    realm: str | None,
    hostname: str,
    issuer_origin: str,
    *,
    missing_challenge: bool,
    session: aiohttp.ClientSession,
    ssl: ssl_module.SSLContext | bool | aiohttp.Fingerprint | None,
    timeout: aiohttp.ClientTimeout | None,
) -> AuthMethod:
    """Resolve a challenge scheme into an AuthMethod with optional OAuth config."""
    try:
        scheme_enum = AuthScheme(scheme.lower())
    except ValueError:
        scheme_enum = AuthScheme.UNKNOWN

    if scheme_enum != AuthScheme.BEARER:
        return AuthMethod(
            scheme=scheme_enum, realm=realm, missing_challenge=missing_challenge
        )

    issuer_url = KNOWN_OAUTH_ISSUERS.get(hostname)
    if issuer_url == "":
        return AuthMethod(
            scheme=AuthScheme.BEARER, realm=realm, missing_challenge=missing_challenge
        )

    if not issuer_url:
        issuer_url = issuer_origin

    try:
        config = await discover_oauth_config(
            issuer_url, session=session, ssl=ssl, timeout=timeout
        )
        return AuthMethod(
            scheme=AuthScheme.OAUTH,
            realm=realm,
            oauth_config=config,
            missing_challenge=missing_challenge,
        )
    except Exception:
        _LOGGER.debug("OIDC discovery failed for %s", issuer_url, exc_info=True)
        return AuthMethod(
            scheme=AuthScheme.BEARER, realm=realm, missing_challenge=missing_challenge
        )
