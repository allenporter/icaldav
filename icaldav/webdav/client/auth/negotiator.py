"""Authentication negotiation for WebDAV server discovery (RFC 9110 §11.6.1)."""

from __future__ import annotations

import logging
from urllib.parse import urlsplit

import aiohttp

from icaldav.webdav.client.auth.models import AuthMethod, AuthScheme
from icaldav.webdav.client.auth.oauth.config import discover_oauth_config
from icaldav.webdav.client.exceptions import parse_www_authenticate
from icaldav.webdav.protocol import Depth, HttpHeader, HttpMethod, MediaType
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.namespaces import DAV, DavProp
from icaldav.webdav.xml.propfind import build_propfind_xml

_LOGGER = logging.getLogger(__name__)
_PROBE_TIMEOUT = aiohttp.ClientTimeout(total=30.0)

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


def _format_issuer_origin(scheme: str, hostname: str, port: int | None) -> str:
    """Format `scheme://host[:port]`, bracketing IPv6 and omitting default ports."""
    host_part = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    port_part = "" if port is None or port == default_port else f":{port}"
    return f"{scheme}://{host_part}{port_part}"


async def probe_auth(url: str) -> list[AuthMethod]:
    """Probe WebDAV URL with unauthenticated PROPFIND and return AuthMethods."""
    parsed_url = urlsplit(url)
    scheme = parsed_url.scheme.lower()
    if scheme not in ("http", "https") or not parsed_url.hostname:
        raise ValueError(f"Probe URL must use http:// or https:// with a host: {url!r}")
    if (
        parsed_url.username is not None
        or parsed_url.password is not None
        or "@" in parsed_url.netloc
    ):
        raise ValueError("Probe URL must not include userinfo credentials")
    hostname = parsed_url.hostname.lower()
    port = parsed_url.port
    safe_origin = _format_issuer_origin(scheme, hostname, port)
    body = build_propfind_xml([PropertyTag(DAV, DavProp.RESOURCETYPE)])
    headers: dict[str, str] = {
        HttpHeader.DEPTH: Depth.ZERO,
        HttpHeader.CONTENT_TYPE: MediaType.XML_UTF8,
    }

    try:
        async with (
            aiohttp.ClientSession(timeout=_PROBE_TIMEOUT) as session,
            session.request(
                HttpMethod.PROPFIND,
                url,
                data=body,
                headers=headers,
                allow_redirects=False,
            ) as resp,
        ):
            if 200 <= resp.status < 300:
                return [AuthMethod(scheme=AuthScheme.NONE)]

            if resp.status != 401:
                return [AuthMethod(scheme=AuthScheme.UNKNOWN)]

            parsed_challenges = parse_www_authenticate(
                resp.headers.getall(HttpHeader.WWW_AUTHENTICATE, [])
            )
            challenges = [
                (challenge.scheme, challenge.params.get("realm"))
                for challenge in parsed_challenges
            ]
            if not challenges and hostname in KNOWN_OAUTH_ISSUERS:
                challenges = [("Bearer", None)]

            if not challenges:
                return [AuthMethod(scheme=AuthScheme.UNKNOWN)]

            return [
                await _resolve_scheme(chal_scheme, realm, hostname, safe_origin)
                for chal_scheme, realm in challenges
            ]
    except aiohttp.ClientError:
        _LOGGER.exception("Connection error probing %s%s", safe_origin, parsed_url.path)
        raise


async def _resolve_scheme(
    scheme: str, realm: str | None, hostname: str, issuer_origin: str
) -> AuthMethod:
    """Resolve a challenge scheme into an AuthMethod with optional OAuth config."""
    try:
        scheme_enum = AuthScheme(scheme.lower())
    except ValueError:
        scheme_enum = AuthScheme.UNKNOWN

    if scheme_enum != AuthScheme.BEARER:
        return AuthMethod(scheme=scheme_enum, realm=realm)

    issuer_url = KNOWN_OAUTH_ISSUERS.get(hostname)
    if issuer_url == "":
        return AuthMethod(scheme=AuthScheme.BEARER, realm=realm)

    if not issuer_url:
        issuer_url = issuer_origin

    try:
        config = await discover_oauth_config(issuer_url)
        return AuthMethod(scheme=AuthScheme.OAUTH, realm=realm, oauth_config=config)
    except Exception:
        _LOGGER.debug("OIDC discovery failed for %s", issuer_url, exc_info=True)
        return AuthMethod(scheme=AuthScheme.BEARER, realm=realm)
