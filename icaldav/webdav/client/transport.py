"""Low-level HTTP transport, retries/backoff, TLS/timeouts, auth, and response validation."""

from __future__ import annotations

import asyncio
import math
import random
import re
import ssl as _ssl
from collections.abc import AsyncGenerator, AsyncIterable, Mapping
from collections.abc import Set as AbstractSet
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, Self

import aiohttp
from yarl import URL

from icaldav.webdav.client.auth import AuthProvider
from icaldav.webdav.client.auth.providers import (
    BasicAuth,
    BearerAuth,
    OAuthAuth,
    RequestAuthHandler,
)
from icaldav.webdav.client.cookies import isolate_cookies
from icaldav.webdav.client.exceptions import (
    WebDavAuthError,
    WebDavPreconditionError,
    WebDavResponseTooLargeError,
    classify_error_body,
)
from icaldav.webdav.client.redirects import (
    effective_request_url,
    send_with_safe_redirects,
    set_header,
    url_origin,
)
from icaldav.webdav.protocol import HttpHeader, HttpMethod, MediaType, format_etag
from icaldav.webdav.store.types import PropertyTag

DEFAULT_MAX_XML_RESPONSE_BYTES = 32 * 1024 * 1024
"""Default maximum allowed XML response body size in bytes (32 MiB)."""

DEFAULT_HTTP_TIMEOUT = aiohttp.ClientTimeout(total=30.0)
"""Default per-attempt timeout applied when the transport creates its own ClientSession."""

DEFAULT_RETRY_STATUSES: frozenset[int] = frozenset({429, 502, 503, 504})
"""HTTP statuses eligible for retry when `RetryPolicy.max_retries > 0`."""

DEFAULT_RETRY_METHODS: frozenset[str] = frozenset(
    {
        HttpMethod.GET,
        HttpMethod.HEAD,
        HttpMethod.OPTIONS,
        HttpMethod.PROPFIND,
        HttpMethod.REPORT,
        HttpMethod.PUT,
        HttpMethod.DELETE,
    }
)
"""HTTP methods eligible for retries on transient statuses and connection/timeout errors."""

READ_CHUNK_SIZE = 65536
"""Default chunk size in bytes for bounded reads and streaming GET responses."""

_MAX_ERROR_BODY_BYTES = 64 * 1024
"""Upper bound on error response bodies inspected for `<DAV:error>` preconditions."""

_PRECONDITION_STATUSES: frozenset[int] = frozenset(
    {400, 403, 409, 412, 415, 422, 423, 507}
)
_DELAY_SECONDS_RE = re.compile(r"[0-9]+")


def _validate_non_negative_float(name: str, value: float) -> None:
    if isinstance(value, bool) or not math.isfinite(value) or value < 0:
        raise ValueError(f"{name} must be a non-negative finite number, got {value!r}")


@dataclass(frozen=True)
class RetryPolicy:
    """Retry and exponential backoff policy for transient HTTP failures.

    HTTP 429 is retried for any replayable request when 429 is in `retry_statuses`;
    other `retry_statuses` and connection/timeout errors are retried only for methods
    in `retry_methods`. Conditional `PUT`/`DELETE` requests can yield 412/404 on retry
    if the first attempt succeeded before a dropped connection or 502/504 response.
    Non-replayable streaming request bodies and TLS/certificate errors are never retried.
    """

    max_retries: int = 3
    backoff_factor: float = 0.5
    max_backoff: float = 30.0
    retry_statuses: AbstractSet[int] = DEFAULT_RETRY_STATUSES
    retry_methods: AbstractSet[str] = DEFAULT_RETRY_METHODS
    retry_after_max_wait: float = 60.0
    jitter: float = 0.1

    def __post_init__(self) -> None:
        if (
            not isinstance(self.max_retries, int)
            or isinstance(self.max_retries, bool)
            or self.max_retries < 0
        ):
            raise ValueError(
                f"max_retries must be a non-negative integer, got {self.max_retries!r}"
            )
        _validate_non_negative_float("backoff_factor", self.backoff_factor)
        _validate_non_negative_float("max_backoff", self.max_backoff)
        _validate_non_negative_float("retry_after_max_wait", self.retry_after_max_wait)
        _validate_non_negative_float("jitter", self.jitter)
        if self.jitter > 1.0:
            raise ValueError(f"jitter must be <= 1.0, got {self.jitter!r}")
        object.__setattr__(self, "retry_statuses", frozenset(self.retry_statuses))
        object.__setattr__(
            self,
            "retry_methods",
            frozenset(method.upper() for method in self.retry_methods),
        )


def parse_retry_after(
    header_value: str | None, *, now: datetime | None = None
) -> float | None:
    """Parse an RFC 9110 §10.2.3 `Retry-After` header into non-negative wait seconds.

    Supports ASCII `delay-seconds` (returning `inf` on float overflow) and
    timezone-aware `HTTP-date` values (clamping past dates to `0.0`). Returns `None`
    when absent, empty, or malformed.
    """
    if header_value is None:
        return None
    cleaned = header_value.strip()
    if not cleaned:
        return None
    if _DELAY_SECONDS_RE.fullmatch(cleaned):
        return float(cleaned)
    try:
        target = parsedate_to_datetime(cleaned)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if target.tzinfo is None:
        return None
    reference = datetime.now(UTC) if now is None else now
    return max(
        0.0, (target.astimezone(UTC) - reference.astimezone(UTC)).total_seconds()
    )


def _backoff_delay(policy: RetryPolicy, attempt: int) -> float:
    base = min(policy.max_backoff, policy.backoff_factor * (2**attempt))
    if policy.jitter > 0 and base > 0:
        return min(policy.max_backoff, base + random.uniform(0.0, base * policy.jitter))
    return base


def _retry_delay(
    policy: RetryPolicy, attempt: int, retry_after_header: str | None
) -> float | None:
    """Return sleep duration for `attempt`, or `None` if `Retry-After` exceeds max wait."""
    parsed = parse_retry_after(retry_after_header)
    if parsed is not None:
        return parsed if parsed <= policy.retry_after_max_wait else None
    return _backoff_delay(policy, attempt)


def _resolve_timeout(
    timeout: aiohttp.ClientTimeout | float | None,
) -> aiohttp.ClientTimeout | None:
    if timeout is None or isinstance(timeout, aiohttp.ClientTimeout):
        return timeout
    if isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(
            f"timeout must be a positive finite number, ClientTimeout, or None, got {timeout!r}"
        )
    return aiohttp.ClientTimeout(total=float(timeout))


def _format_if_etag_value(etag: str) -> str:
    """Normalize `*` or a single strong/weak ETag for `If-Match`/`If-None-Match`."""
    cleaned = etag.strip()
    if not cleaned:
        raise ValueError("ETag must not be whitespace-only")
    return "*" if cleaned == "*" else format_etag(cleaned)


def add_if_match(headers: dict[str, str], etag: str | None) -> None:
    """Set `If-Match` for `*` or a single ETag (strong or weak preserved verbatim).

    Weak ETags are never stripped to strong form so RFC 9110 §13.1.1 strong
    comparison is not silently weakened (compliant servers reject weak ETags
    in `If-Match` with HTTP 412).
    """
    if not etag:
        return
    set_header(headers, HttpHeader.IF_MATCH, _format_if_etag_value(etag))


def add_if_none_match(headers: dict[str, str], etag: str | None) -> None:
    """Set `If-None-Match` for `*` or a single strong/weak ETag (RFC 9110 §13.1.2).

    `If-None-Match` uses weak comparison, so both strong and weak ETags are valid.
    Comma-separated entity-tag lists are not accepted by this helper; pass raw
    `headers=` on `request`/`put_stream` if needed.
    """
    if not etag:
        return
    set_header(headers, HttpHeader.IF_NONE_MATCH, _format_if_etag_value(etag))


def apply_precondition_headers(
    headers: dict[str, str],
    *,
    etag: str | None = None,
    if_none_match: str | None = None,
    if_header: str | None = None,
) -> None:
    """Apply optional `If-Match`, `If-None-Match`, and `If` precondition headers."""
    add_if_match(headers, etag)
    add_if_none_match(headers, if_none_match)
    if if_header is not None:
        set_header(headers, HttpHeader.IF, if_header)


def _status_matches(status: int, expected: int | AbstractSet[int]) -> bool:
    """Return True when `status` matches the required status code or code set."""
    return status == expected if isinstance(expected, int) else status in expected


def _format_expected_status(expected: int | AbstractSet[int]) -> str:
    """Format an expected HTTP status code or set for error messages."""
    if isinstance(expected, int):
        return str(expected)
    return ", ".join(str(code) for code in sorted(expected))


async def read_bounded_body(resp: aiohttp.ClientResponse, limit: int) -> bytes:
    """Read up to `limit` bytes from `resp`, raising `WebDavResponseTooLargeError` if exceeded."""
    content_encoding = resp.headers.get(HttpHeader.CONTENT_ENCODING, "").strip().lower()
    # Skip Content-Length when compressed so gzip/deflate bodies are checked after decoding.
    if (
        content_encoding in ("", "identity")
        and resp.content_length is not None
        and resp.content_length > limit
    ):
        raise WebDavResponseTooLargeError(
            f"Response body exceeds maximum allowed size of {limit} bytes"
        )
    chunks: list[bytes] = []
    total = 0
    while chunk := await resp.content.read(min(READ_CHUNK_SIZE, limit + 1 - total)):
        total += len(chunk)
        if total > limit:
            raise WebDavResponseTooLargeError(
                f"Response body exceeds maximum allowed size of {limit} bytes"
            )
        chunks.append(chunk)
    return b"".join(chunks)


async def _check_precondition_error(
    resp: aiohttp.ClientResponse,
    error_classes: Mapping[PropertyTag, type[WebDavPreconditionError]] | None,
) -> None:
    """Raise on `<DAV:error>` (precondition statuses) or `<DAV:mkcol-response>` (MKCOL)."""
    # RFC 6750 insufficient_scope returns 403 with WWW-Authenticate; treat as auth.
    if resp.status == 403 and HttpHeader.WWW_AUTHENTICATE in resp.headers:
        return
    try:
        body = await read_bounded_body(resp, _MAX_ERROR_BODY_BYTES)
    except (aiohttp.ClientError, WebDavResponseTooLargeError):
        return
    if not body:
        return
    exc = classify_error_body(
        resp.method,
        str(resp.url),
        resp.status,
        body,
        is_precondition_status=(resp.status in _PRECONDITION_STATUSES),
        error_classes=error_classes,
    )
    if exc is not None:
        raise exc


class WebDavTransport:
    """Base aiohttp session lifecycle, TLS/timeouts, retries, auth, and response validation."""

    def __init__(
        self,
        session: aiohttp.ClientSession | None = None,
        auth: AuthProvider | None = None,
        *,
        max_xml_response_bytes: int | None = DEFAULT_MAX_XML_RESPONSE_BYTES,
        timeout: aiohttp.ClientTimeout | float | None = None,
        ssl: _ssl.SSLContext | bool | None = None,
        retry_policy: RetryPolicy | None = None,
        error_classes: Mapping[PropertyTag, type[WebDavPreconditionError]]
        | None = None,
    ) -> None:
        """Initialize transport with optional session, auth, timeouts, TLS, retries, and error classes.

        Args:
            session: Optional existing aiohttp.ClientSession. If None, an internal session
                is created and owned by this client. Caller-owned sessions are never closed
                or replaced by this client. With `auth`, the client keeps its own cookies
                instead of sharing the session's, and a `Cookie` header passed to a single
                request is ignored.
            auth: Optional AuthProvider supplying per-request `Authorization` headers
                (e.g., `BasicAuth`, `BearerAuth`, `OAuthAuth`, or a custom provider).
                Callers must not combine `auth` with `ClientSession(auth=...)`,
                `trust_env=True` `.netrc` credentials, or credentials embedded in URLs.
            max_xml_response_bytes: Maximum allowed size in bytes (after content
                decompression) for XML responses. Defaults to 32 MiB; pass `None` to
                disable the limit.
            timeout: Per-attempt timeout as seconds or `aiohttp.ClientTimeout` (note that
                `total` bounds streaming downloads such as `open_get` too). When `None`,
                owned sessions use `DEFAULT_HTTP_TIMEOUT` (30s total) and caller-owned
                sessions keep their own timeout; pass `aiohttp.ClientTimeout(total=None)`
                to disable timeouts explicitly.
            ssl: Optional TLS setting (`ssl.SSLContext` or `bool`). Applied on the owned
                session's `TCPConnector` (shared with `OAuthAuth` token refreshes), or per
                request on caller-owned sessions (passing `ssl=True` forces default
                verification even if the caller's connector had `ssl=False`). When passing
                a caller-owned session with `OAuthAuth`, configure `ssl` and `timeout` on
                the session itself if token refreshes must inherit them.
            retry_policy: Optional `RetryPolicy` controlling retries, exponential backoff,
                and `429`/`Retry-After` handling. Defaults to `None` (no retries).
            error_classes: Optional mapping extending or overriding `WEBDAV_ERROR_CLASSES`
                for `<DAV:error>` precondition classification.

        Raises:
            ValueError: If `max_xml_response_bytes` or `timeout` is invalid.
        """
        if max_xml_response_bytes is not None and (
            not isinstance(max_xml_response_bytes, int)
            or isinstance(max_xml_response_bytes, bool)
            or max_xml_response_bytes <= 0
        ):
            raise ValueError(
                f"max_xml_response_bytes must be a positive integer or None, got {max_xml_response_bytes!r}"
            )
        self._session = session
        self._owned_session = session is None
        self.auth = auth
        self._max_xml_response_bytes = max_xml_response_bytes
        self._cookie_middlewares: tuple[aiohttp.ClientMiddlewareType, ...] | None = None
        self.timeout = _resolve_timeout(timeout)
        self.ssl = ssl
        # Build the default SSLContext once rather than reloading CA bundles per request
        # when overriding a caller-owned TCPConnector(ssl=False) with explicit ssl=True.
        self._request_ssl: _ssl.SSLContext | bool | None = (
            _ssl.create_default_context()
            if not self._owned_session and ssl is True
            else ssl
        )
        self.retry_policy = retry_policy
        self._error_classes = dict(error_classes) if error_classes is not None else None

    def resolve_url(self, url: str) -> str:
        """Resolve a relative `url` against the configured session `base_url`, if any."""
        if self._session is None:
            return url
        return str(effective_request_url(self._session, url))

    async def read_xml_body(self, resp: aiohttp.ClientResponse) -> bytes:
        """Read an XML response body enforcing `max_xml_response_bytes` when set."""
        if self._max_xml_response_bytes is None:
            return await resp.read()
        return await read_bounded_body(resp, self._max_xml_response_bytes)

    async def _get_session(self) -> aiohttp.ClientSession:
        """Retrieve the active ClientSession without closing or replacing caller-owned sessions."""
        if self._session is None or self._session.closed:
            if not self._owned_session:
                raise RuntimeError("Client session is closed.")
            kwargs: dict[str, Any] = {
                "timeout": self.timeout
                if self.timeout is not None
                else DEFAULT_HTTP_TIMEOUT
            }
            if self.ssl is not None:
                kwargs["connector"] = aiohttp.TCPConnector(ssl=self.ssl)
            self._session = aiohttp.ClientSession(**kwargs)
        return self._session

    def _build_request_kwargs(
        self,
        data: bytes | str | AsyncIterable[bytes] | None,
        allow_redirects: bool,
    ) -> dict[str, Any]:
        req_kwargs: dict[str, Any] = {
            "data": data,
            "allow_redirects": allow_redirects,
        }
        if self.timeout is not None:
            req_kwargs["timeout"] = self.timeout
        if not self._owned_session and self._request_ssl is not None:
            req_kwargs["ssl"] = self._request_ssl
        if not self._owned_session and self._session is not None and self.auth:
            # Nextcloud trusts its login cookie over the Authorization header.
            if self._cookie_middlewares is None:
                self._cookie_middlewares = isolate_cookies(self._session)
            req_kwargs["middlewares"] = self._cookie_middlewares
        return req_kwargs

    async def _send_attempt(
        self,
        session: aiohttp.ClientSession,
        method: str,
        url: str | URL,
        *,
        headers: Mapping[str, str] | None,
        data: bytes | str | AsyncIterable[bytes] | None,
        allow_redirects: bool,
        send_auth: bool,
        replayable: bool,
    ) -> tuple[aiohttp.ClientResponse, AsyncExitStack]:
        resolved_url = effective_request_url(session, url)
        if send_auth and isinstance(self.auth, RequestAuthHandler):
            return await self.auth.send_request(
                session,
                method,
                resolved_url,
                headers=headers,
                data=data,
                allow_redirects=allow_redirects,
                replayable=replayable,
                build_kwargs=self._build_request_kwargs,
            )
        req_headers = dict(headers) if headers else {}
        if send_auth and self.auth is not None:
            if (
                isinstance(self.auth, (BasicAuth, BearerAuth, OAuthAuth))
                and self.auth.require_tls
            ):
                origin = url_origin(resolved_url)
                if origin is None or origin[0] != "https":
                    raise WebDavAuthError(
                        url=str(resolved_url),
                        status=0,
                        message=(
                            f"Refusing to send {type(self.auth).__name__} credentials "
                            "over non-HTTPS URL; pass require_tls=False for local HTTP development"
                        ),
                    )
            auth_header = await self.auth.get_auth_header(session=session)
            if auth_header:
                set_header(req_headers, HttpHeader.AUTHORIZATION, auth_header)
        return await send_with_safe_redirects(
            session,
            method,
            resolved_url,
            headers=req_headers,
            data=data,
            allow_redirects=allow_redirects,
            build_kwargs=self._build_request_kwargs,
        )

    def _status_retry_delay(
        self,
        resp: aiohttp.ClientResponse,
        *,
        attempt: int,
        method_upper: str,
        replayable: bool,
    ) -> float | None:
        policy = self.retry_policy
        if (
            policy is None
            or not replayable
            or attempt >= policy.max_retries
            or resp.status not in policy.retry_statuses
            or (resp.status != 429 and method_upper not in policy.retry_methods)
        ):
            return None
        return _retry_delay(policy, attempt, resp.headers.get("Retry-After"))

    async def _acquire_response(
        self,
        session: aiohttp.ClientSession,
        method: str,
        url: str | URL,
        *,
        headers: Mapping[str, str] | None,
        data: bytes | str | AsyncIterable[bytes] | None,
        allow_redirects: bool,
        send_auth: bool,
    ) -> tuple[aiohttp.ClientResponse, AsyncExitStack]:
        policy = self.retry_policy
        max_retries = policy.max_retries if policy is not None else 0
        replayable = data is None or isinstance(
            data, (bytes, bytearray, memoryview, str)
        )
        method_upper = method.upper()
        can_retry_conn = (
            policy is not None and replayable and method_upper in policy.retry_methods
        )

        for attempt in range(max_retries + 1):
            try:
                resp, attempt_stack = await self._send_attempt(
                    session,
                    method,
                    url,
                    headers=headers,
                    data=data,
                    allow_redirects=allow_redirects,
                    send_auth=send_auth,
                    replayable=replayable,
                )
            except aiohttp.ClientSSLError:
                raise
            except (aiohttp.ClientConnectionError, TimeoutError):
                if policy is None or not can_retry_conn or attempt == max_retries:
                    raise
                await asyncio.sleep(_backoff_delay(policy, attempt))
                continue
            delay = self._status_retry_delay(
                resp, attempt=attempt, method_upper=method_upper, replayable=replayable
            )
            if delay is not None:
                await attempt_stack.aclose()
                await asyncio.sleep(delay)
                continue
            return resp, attempt_stack.pop_all()

        raise AssertionError("Unreachable retry loop exit")

    @asynccontextmanager
    async def request(
        self,
        method: str,
        url: str | URL,
        *,
        headers: Mapping[str, str] | None = None,
        data: bytes | str | AsyncIterable[bytes] | None = None,
        expected_status: int | AbstractSet[int] | None = None,
        allow_redirects: bool = True,
        send_auth: bool = True,
    ) -> AsyncGenerator[aiohttp.ClientResponse]:
        """Execute an HTTP request with auth headers, optional retries, and status checks."""
        # Obtain session before asking auth for a header so a closed caller session
        # fails fast without spending a refresh token, and so OAuth can reuse its connector.
        session = await self._get_session()
        resp, resp_stack = await self._acquire_response(
            session,
            method,
            url,
            headers=headers,
            data=data,
            allow_redirects=allow_redirects,
            send_auth=send_auth,
        )
        async with resp_stack:
            await self.check_response(resp, expected_status=expected_status)
            yield resp

    async def xml_request(
        self,
        method: str,
        url: str,
        body: bytes,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> tuple[bytes, str]:
        """Send an XML request expecting 207 Multi-Status and return `(body, final_url)`."""
        req_headers = {
            **(headers or {}),
            HttpHeader.CONTENT_TYPE: MediaType.XML_UTF8,
        }
        async with self.request(
            method,
            url,
            data=body,
            headers=req_headers,
            expected_status=207,
        ) as resp:
            return await self.read_xml_body(resp), str(resp.url)

    async def check_response(
        self,
        resp: aiohttp.ClientResponse,
        *,
        expected_status: int | AbstractSet[int] | None = None,
    ) -> None:
        """Inspect HTTP response status and classify `<DAV:error>` and auth errors.

        Raises:
            WebDavNeedPrivilegesError: On HTTP 403 carrying `<DAV:need-privileges>`
                (subclass of `WebDavAuthError`).
            WebDavMkcolError: On non-401 `MKCOL` error responses (HTTP >= 400)
                carrying a valid `<DAV:mkcol-response>` body.
            WebDavPreconditionError: On HTTP 412 (with or without a `<DAV:error>` body),
                and on HTTP 400/403/409/415/422/423/507 carrying a matching `<DAV:error>`
                body (unrecognized 403 bodies stay `WebDavAuthError`).
            WebDavAuthError: If HTTP status is 401 or any remaining 403.
            aiohttp.ClientResponseError: For other 4xx/5xx or mismatched status codes.
        """
        if resp.status in _PRECONDITION_STATUSES or (
            resp.status >= 400
            and resp.status != 401
            and resp.method == HttpMethod.MKCOL
        ):
            await _check_precondition_error(resp, self._error_classes)
        if resp.status == 412:
            url = str(resp.url)
            message = (
                f"Precondition failed for {url} (HTTP 412): {resp.reason}"
                if resp.reason
                else f"Precondition failed for {url} (HTTP 412)"
            )
            raise WebDavPreconditionError(url=url, status=412, message=message)
        if resp.status in (401, 403):
            challenges: list[str] = []
            if HttpHeader.WWW_AUTHENTICATE in resp.headers:
                challenges = resp.headers.getall(HttpHeader.WWW_AUTHENTICATE)
            raise WebDavAuthError(
                url=str(resp.url),
                status=resp.status,
                challenges=challenges,
            )
        resp.raise_for_status()
        if expected_status is not None and not _status_matches(
            resp.status, expected_status
        ):
            exp_label = _format_expected_status(expected_status)
            raise aiohttp.ClientResponseError(
                resp.request_info,
                resp.history,
                status=resp.status,
                message=f"Expected HTTP {exp_label}, got {resp.status}",
                headers=resp.headers,
            )

    async def close(self) -> None:
        """Close the underlying ClientSession if owned by this client instance."""
        if self._owned_session and self._session and not self._session.closed:
            await self._session.close()
            self._session = None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        await self.close()
