"""Opt-in HTTP Basic and Bearer authentication middleware for `WebDavRouter`.

RFC References:
    - RFC 9110 Section 11.6: HTTP Authentication (Authorization, WWW-Authenticate, 401).
    - RFC 7617: The 'Basic' HTTP Authentication Scheme.
    - RFC 6750: The OAuth 2.0 Authorization Framework: Bearer Token Usage.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass

from aiohttp import web
from aiohttp.typedefs import Handler, Middleware
from multidict import CIMultiDict

from icaldav.webdav.engine.models import PropfindMode
from icaldav.webdav.engine.paths import strip_base_path_segments
from icaldav.webdav.protocol import (
    DAV,
    DavProp,
    HttpHeader,
    HttpMethod,
    decode_wire_path_segments,
)
from icaldav.webdav.server.access import USER_REQUEST_KEY, current_user
from icaldav.webdav.server.http import (
    REQUEST_PROPFIND_KEY,
    DavHttpError,
)
from icaldav.webdav.server.streams import read_xml_request_body
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.propfind import parse_propfind_request

type BasicVerifier = Callable[[str, str], Awaitable[str | None]]
type BearerVerifier = Callable[[str], Awaitable[str | None]]

_DUMMY_DIGEST = hashlib.sha256(b"").digest()
_CURRENT_USER_PRINCIPAL_TAG = PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL)


def _digest(value: str) -> bytes:
    """Return a fixed-length SHA-256 digest of a UTF-8 string for constant-time compare."""
    return hashlib.sha256(value.encode("utf-8")).digest()


def _is_printable_ascii(value: str) -> bool:
    """Return True iff every character in `value` is printable ASCII (0x21..0x7E)."""
    return bool(value) and all(0x21 <= ord(ch) <= 0x7E for ch in value)


def _validate_realm(realm: str) -> None:
    """Reject non-ASCII or HTTP control characters in a WWW-Authenticate realm (RFC 9110 §5.6.4)."""
    if any(ord(ch) < 0x20 or ord(ch) >= 0x7F for ch in realm):
        raise ValueError("realm must contain only printable ASCII characters")


def _escape_quoted_string(value: str) -> str:
    """Escape backslashes and double quotes for an RFC 9110 §5.6.4 quoted-string."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def dict_basic_verifier(users: Mapping[str, str]) -> BasicVerifier:
    """Build a constant-time Basic verifier from a `{username: password}` mapping."""
    snapshot: dict[str, bytes] = {}
    for user, password in users.items():
        if not user or not user.strip() or ":" in user:
            raise ValueError(
                "Basic usernames must be non-empty and must not contain ':'"
            )
        snapshot[user] = _digest(password)

    async def _verify(username: str, password: str) -> str | None:
        expected = snapshot.get(username)
        candidate = _digest(password)
        matched = hmac.compare_digest(
            expected if expected is not None else _DUMMY_DIGEST,
            candidate,
        )
        return username if expected is not None and matched else None

    return _verify


def dict_bearer_verifier(tokens: Mapping[str, str]) -> BearerVerifier:
    """Build a constant-time Bearer verifier from a `{token: user_id}` mapping."""
    entries: list[tuple[bytes, str]] = []
    for token, user_id in tokens.items():
        if not _is_printable_ascii(token):
            raise ValueError("Bearer token keys must be non-empty printable ASCII")
        if not user_id or not user_id.strip():
            raise ValueError("Bearer token user_id values must be non-empty")
        entries.append((_digest(token), user_id))

    async def _verify(token: str) -> str | None:
        candidate = _digest(token)
        matched_user: str | None = None
        for expected_digest, user_id in entries:
            if hmac.compare_digest(expected_digest, candidate):
                matched_user = user_id
        return matched_user

    return _verify


@dataclass(frozen=True)
class HttpAuthConfig:
    """Configuration for opt-in HTTP Basic/Bearer authentication middleware.

    When `allow_anonymous` is True, requests without an `Authorization` header
    proceed unauthenticated (`current_user(request) is None`), except that
    unauthenticated `PROPFIND` requests retrieving `DAV:current-user-principal`
    still return `401 Unauthorized` per RFC 6764 §7. Present but invalid
    `Authorization` headers always return `401 Unauthorized`.
    """

    basic_verifier: BasicVerifier | None = None
    bearer_verifier: BearerVerifier | None = None
    realm: str = "WebDAV"
    allow_anonymous: bool = False
    exempt_paths: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if self.basic_verifier is None and self.bearer_verifier is None:
            raise ValueError(
                "HttpAuthConfig requires at least one of basic_verifier or bearer_verifier"
            )
        _validate_realm(self.realm)


def _unauthorized_error(
    config: HttpAuthConfig, *, bearer_invalid_token: bool = False
) -> DavHttpError:
    """Build a 401 Unauthorized error with RFC-compliant WWW-Authenticate headers."""
    escaped_realm = _escape_quoted_string(config.realm)
    headers: CIMultiDict[str] = CIMultiDict()
    if config.basic_verifier is not None:
        headers.add(
            HttpHeader.WWW_AUTHENTICATE,
            f'Basic realm="{escaped_realm}", charset="UTF-8"',
        )
    if config.bearer_verifier is not None:
        bearer_challenge = f'Bearer realm="{escaped_realm}"'
        if bearer_invalid_token:
            bearer_challenge += ', error="invalid_token"'
        headers.add(HttpHeader.WWW_AUTHENTICATE, bearer_challenge)
    headers.add(HttpHeader.CACHE_CONTROL, "no-store")
    return DavHttpError(401, "Unauthorized", headers=headers)


def _parse_authorization_header(header: str) -> tuple[str, str] | None:
    """Parse `<scheme> <credentials>` using RFC 9110 §11.4 ASCII space separation."""
    trimmed = header.strip(" ")
    if not trimmed:
        return None
    scheme, sep, rest = trimmed.partition(" ")
    if not sep:
        return None
    credentials = rest.lstrip(" ")
    if not credentials:
        return None
    return scheme.lower(), credentials


async def _authenticate_basic(config: HttpAuthConfig, credentials: str) -> str | None:
    """Validate RFC 7617 Basic credentials and return authenticated user_id or None."""
    if config.basic_verifier is None or not _is_printable_ascii(credentials):
        return None
    try:
        decoded_bytes = base64.b64decode(credentials, validate=True)
        decoded = decoded_bytes.decode("utf-8", errors="strict")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    username, sep, password = decoded.partition(":")
    if not sep:
        return None
    user_id = await config.basic_verifier(username, password)
    return user_id if user_id and user_id.strip() else None


async def _authenticate_bearer(config: HttpAuthConfig, credentials: str) -> str | None:
    """Validate RFC 6750 Bearer credentials and return authenticated user_id or None."""
    if config.bearer_verifier is None or not _is_printable_ascii(credentials):
        return None
    user_id = await config.bearer_verifier(credentials)
    return user_id if user_id and user_id.strip() else None


async def _authenticate_header(config: HttpAuthConfig, header: str) -> str:
    """Authenticate a single `Authorization` header, returning user_id or raising 401."""
    parsed = _parse_authorization_header(header)
    if parsed is None:
        raise _unauthorized_error(config)

    scheme, credentials = parsed
    if scheme == "basic":
        user_id = await _authenticate_basic(config, credentials)
        if user_id is not None:
            return user_id
        raise _unauthorized_error(config)
    if scheme == "bearer":
        user_id = await _authenticate_bearer(config, credentials)
        if user_id is not None:
            return user_id
        raise _unauthorized_error(
            config, bearer_invalid_token=config.bearer_verifier is not None
        )
    raise _unauthorized_error(config)


async def _requires_auth_for_anonymous_propfind(request: web.Request) -> bool:
    """Return True when an unauthenticated PROPFIND retrieves DAV:current-user-principal."""
    if request.method != HttpMethod.PROPFIND:
        return False
    try:
        body_bytes = await read_xml_request_body(request)
    except (DavHttpError, web.HTTPRequestEntityTooLarge):
        # Defer 413/415 to PropfindHandler so ACL checks run first (RFC 4918 §8.1).
        return False
    try:
        propfind_req = parse_propfind_request(body_bytes)
    except ValueError:
        return False
    request[REQUEST_PROPFIND_KEY] = propfind_req
    return (
        propfind_req.mode in (PropfindMode.PROP, PropfindMode.ALLPROP)
        and _CURRENT_USER_PRINCIPAL_TAG in propfind_req.props
    )


def _is_exempt_request(
    request: web.Request, config: HttpAuthConfig, base_path: str
) -> bool:
    if not config.exempt_paths or request.method not in (
        HttpMethod.GET,
        HttpMethod.HEAD,
    ):
        return False
    decoded = decode_wire_path_segments(request.raw_path)
    if decoded is None:
        return False
    stripped = strip_base_path_segments(decoded, base_path)
    if stripped is None:
        return False
    trailing = (
        "/" if stripped and request.raw_path.split("?", 1)[0].endswith("/") else ""
    )
    local_path = f"/{'/'.join(stripped)}{trailing}" if stripped else "/"
    return local_path in config.exempt_paths


def create_auth_middleware(
    config: HttpAuthConfig, *, base_path: str = ""
) -> Middleware:
    """Create an aiohttp middleware enforcing HTTP Basic/Bearer authentication."""

    @web.middleware
    async def _auth_middleware(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        if _is_exempt_request(request, config, base_path):
            return await handler(request)

        auth_headers = request.headers.getall(HttpHeader.AUTHORIZATION, [])
        if not auth_headers:
            if (
                config.allow_anonymous
                and not await _requires_auth_for_anonymous_propfind(request)
            ):
                return await handler(request)
            return _unauthorized_error(config).to_response()
        if len(auth_headers) > 1:
            return _unauthorized_error(config).to_response()

        try:
            request[USER_REQUEST_KEY] = await _authenticate_header(
                config, auth_headers[0]
            )
        except DavHttpError as err:
            return err.to_response()
        return await handler(request)

    return _auth_middleware


def create_default_user_middleware(default_user: str) -> Middleware:
    """Create a middleware assigning `default_user` when no upstream user is set."""

    @web.middleware
    async def _default_user_middleware(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        if current_user(request) is None:
            request[USER_REQUEST_KEY] = default_user
        return await handler(request)

    return _default_user_middleware
