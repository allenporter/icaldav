"""Opt-in HTTP Digest, Basic, and Bearer authentication middleware for `WebDavRouter`.

RFC References:
    - RFC 9110 Section 11.6: HTTP Authentication (Authorization, WWW-Authenticate, 401).
    - RFC 7616: HTTP Digest Access Authentication.
    - RFC 7617: The 'Basic' HTTP Authentication Scheme.
    - RFC 6750: The OAuth 2.0 Authorization Framework: Bearer Token Usage.
    - RFC 4918 Section 20.1: Authentication of Clients (Digest & Basic-over-TLS).
"""

import base64
import binascii
import hashlib
import hmac
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass

from aiohttp import web
from aiohttp.typedefs import Handler, Middleware
from multidict import CIMultiDict

from icaldav.webdav.auth import (
    DigestAlgorithm,
    escape_quoted_string,
    validate_realm,
)
from icaldav.webdav.engine.models import PropfindMode
from icaldav.webdav.engine.paths import resolve_local_wire_segments
from icaldav.webdav.protocol import (
    DAV,
    DavProp,
    HttpHeader,
    HttpMethod,
)
from icaldav.webdav.server.access import USER_REQUEST_KEY, current_user
from icaldav.webdav.server.digest_auth import (
    DigestAuthProvider,
    DigestHa1Lookup,
    DigestUserhashLookup,
    DigestUserhashResolver,
    dict_digest_verifier,
)
from icaldav.webdav.server.http import (
    REQUEST_PROPFIND_KEY,
    DavHttpError,
    request_has_trailing_slash,
)
from icaldav.webdav.server.streams import read_xml_request_body
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.propfind import parse_propfind_request

__all__ = [
    "BasicVerifier",
    "BearerVerifier",
    "DigestAlgorithm",
    "DigestAuthProvider",
    "DigestHa1Lookup",
    "DigestUserhashLookup",
    "DigestUserhashResolver",
    "HttpAuthConfig",
    "attach_auth_info_header",
    "create_auth_middleware",
    "create_default_user_middleware",
    "dict_basic_verifier",
    "dict_bearer_verifier",
    "dict_digest_verifier",
]

type BasicVerifier = Callable[[str, str], Awaitable[str | None]]
type BearerVerifier = Callable[[str], Awaitable[str | None]]

_DUMMY_DIGEST = hashlib.sha256(b"").digest()
_CURRENT_USER_PRINCIPAL_TAG = PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL)
AUTH_INFO_REQUEST_KEY: web.RequestKey[str] = web.RequestKey("icaldav.auth_info", str)


async def attach_auth_info_header(
    request: web.Request, response: web.StreamResponse
) -> None:
    """`on_response_prepare` hook attaching `Authentication-Info` before headers flush."""
    auth_info = request.get(AUTH_INFO_REQUEST_KEY)
    if auth_info is not None and 200 <= response.status < 300:
        response.headers[HttpHeader.AUTHENTICATION_INFO] = auth_info


async def _attach_unprepared_auth_info(
    request: web.Request, response: web.StreamResponse
) -> None:
    if not response.prepared:
        await attach_auth_info_header(request, response)


def _digest(value: str) -> bytes:
    """Return a fixed-length SHA-256 digest of a UTF-8 string for constant-time compare."""
    return hashlib.sha256(value.encode("utf-8")).digest()


def _is_printable_ascii(value: str) -> bool:
    """Return True iff every character in `value` is printable ASCII (0x21..0x7E)."""
    return bool(value) and all(0x21 <= ord(ch) <= 0x7E for ch in value)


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
    """Configuration for opt-in HTTP Digest/Basic/Bearer authentication middleware.

    When `allow_anonymous` is True, requests without an `Authorization` header
    proceed unauthenticated (`current_user(request) is None`), except that
    unauthenticated `PROPFIND` requests retrieving `DAV:current-user-principal`
    still return `401 Unauthorized` per RFC 6764 §7 (or `403 Forbidden` when only
    Basic auth is configured with `require_tls_for_basic=True` on an insecure
    channel). Present but invalid `Authorization` headers never downgrade.

    `require_tls_for_basic` defaults to `True` per RFC 4918 §20.1 so HTTP Basic
    challenges and credentials are never emitted or accepted over insecure
    channels; pass `require_tls_for_basic=False` explicitly only for local
    loopback development or behind a TLS-terminating proxy without
    `trust_forwarded_proto=True`. When `trust_forwarded_proto` is `True`, only
    enable it behind a reverse proxy that unconditionally strips and overwrites
    client-supplied `X-Forwarded-Proto`.
    """

    basic_verifier: BasicVerifier | None = None
    bearer_verifier: BearerVerifier | None = None
    digest_provider: DigestAuthProvider | None = None
    realm: str = "WebDAV"
    allow_anonymous: bool = False
    exempt_paths: frozenset[str] = frozenset()
    require_tls_for_basic: bool = True
    trust_forwarded_proto: bool = False

    def __post_init__(self) -> None:
        if (
            self.basic_verifier is None
            and self.bearer_verifier is None
            and self.digest_provider is None
        ):
            raise ValueError(
                "HttpAuthConfig requires at least one of basic_verifier, "
                "bearer_verifier, or digest_provider"
            )
        validate_realm(self.realm)
        if (
            self.digest_provider is not None
            and self.digest_provider.realm != self.realm
        ):
            raise ValueError(
                "digest_provider.realm must match HttpAuthConfig.realm "
                f"({self.digest_provider.realm!r} != {self.realm!r})"
            )


def _is_secure_request(request: web.Request, config: HttpAuthConfig) -> bool:
    """Return True if the request arrived over TLS (or trusted single `X-Forwarded-Proto: https`)."""
    if request.secure:
        return True
    if not config.trust_forwarded_proto:
        return False
    forwarded = request.headers.getall(HttpHeader.X_FORWARDED_PROTO, [])
    return len(forwarded) == 1 and forwarded[0].strip().lower() == "https"


def _auth_error(
    request: web.Request,
    config: HttpAuthConfig,
    *,
    bearer_invalid_token: bool = False,
    digest_stale: bool = False,
    digest_stale_algorithm: DigestAlgorithm | None = None,
) -> DavHttpError:
    """Build a 401 (with challenges) or 403 (when only Basic is configured over insecure HTTP)."""
    escaped_realm = escape_quoted_string(config.realm)
    headers: CIMultiDict[str] = CIMultiDict()
    allow_basic = config.basic_verifier is not None and (
        not config.require_tls_for_basic or _is_secure_request(request, config)
    )
    if config.digest_provider is not None:
        for challenge in config.digest_provider.build_challenges(
            stale=digest_stale, stale_algorithm=digest_stale_algorithm
        ):
            headers.add(HttpHeader.WWW_AUTHENTICATE, challenge)
    if config.bearer_verifier is not None:
        bearer_challenge = f'Bearer realm="{escaped_realm}"'
        if bearer_invalid_token:
            bearer_challenge += ', error="invalid_token"'
        headers.add(HttpHeader.WWW_AUTHENTICATE, bearer_challenge)
    if allow_basic:
        headers.add(
            HttpHeader.WWW_AUTHENTICATE,
            f'Basic realm="{escaped_realm}", charset="UTF-8"',
        )
    headers.add(HttpHeader.CACHE_CONTROL, "no-store")
    if HttpHeader.WWW_AUTHENTICATE not in headers:
        # RFC 9110 §15.5.2 requires 401 to carry at least one challenge; avoid emitting Basic over HTTP.
        return DavHttpError(
            403, "TLS required for Basic authentication", headers=headers
        )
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


async def _authenticate_basic(
    request: web.Request, config: HttpAuthConfig, credentials: str
) -> str | None:
    """Validate RFC 7617 Basic credentials when permitted on this channel."""
    if config.basic_verifier is None or not _is_printable_ascii(credentials):
        return None
    if config.require_tls_for_basic and not _is_secure_request(request, config):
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


async def _authenticate_digest(
    request: web.Request, config: HttpAuthConfig, credentials: str
) -> tuple[str, str | None]:
    """Validate RFC 7616 Digest credentials, returning `(user_id, authentication_info)` or raising 400/401."""
    assert config.digest_provider is not None
    result = await config.digest_provider.authenticate(
        request.method, request.raw_path, credentials
    )
    if result.user_id is not None:
        return result.user_id, result.authentication_info
    if result.bad_request:
        raise DavHttpError(400, "Bad Request")
    raise _auth_error(
        request,
        config,
        digest_stale=result.stale,
        digest_stale_algorithm=result.algorithm,
    )


async def _authenticate_header(
    request: web.Request, config: HttpAuthConfig, header: str
) -> tuple[str, str | None]:
    """Authenticate a single `Authorization` header, returning `(user_id, authentication_info)` or raising 400/401/403."""
    parsed = _parse_authorization_header(header)
    if parsed is None:
        raise _auth_error(request, config)

    scheme, credentials = parsed
    if scheme == "digest" and config.digest_provider is not None:
        return await _authenticate_digest(request, config, credentials)
    if scheme == "basic":
        user_id = await _authenticate_basic(request, config, credentials)
        if user_id is not None:
            return user_id, None
        raise _auth_error(request, config)
    if scheme == "bearer":
        user_id = await _authenticate_bearer(config, credentials)
        if user_id is not None:
            return user_id, None
        raise _auth_error(
            request,
            config,
            bearer_invalid_token=config.bearer_verifier is not None,
        )
    raise _auth_error(request, config)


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
    stripped = resolve_local_wire_segments(request.raw_path, base_path)
    if stripped is None:
        return False
    trailing = "/" if stripped and request_has_trailing_slash(request) else ""
    local_path = f"/{'/'.join(stripped)}{trailing}" if stripped else "/"
    return local_path in config.exempt_paths


def create_auth_middleware(
    config: HttpAuthConfig, *, base_path: str = ""
) -> Middleware:
    """Create an aiohttp middleware enforcing HTTP Digest/Basic/Bearer authentication."""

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
            return _auth_error(request, config).to_response()
        if len(auth_headers) > 1:
            return _auth_error(request, config).to_response()

        try:
            user_id, auth_info = await _authenticate_header(
                request, config, auth_headers[0]
            )
        except DavHttpError as err:
            return err.to_response()
        request[USER_REQUEST_KEY] = user_id
        if auth_info is not None:
            request[AUTH_INFO_REQUEST_KEY] = auth_info
        response = await handler(request)
        await _attach_unprepared_auth_info(request, response)
        return response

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
