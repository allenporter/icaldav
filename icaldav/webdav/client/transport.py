"""Low-level HTTP transport, auth header injection, and WebDAV response validation."""

from __future__ import annotations

from collections.abc import AsyncGenerator, AsyncIterable, Mapping
from collections.abc import Set as AbstractSet
from contextlib import asynccontextmanager
from typing import Self

import aiohttp
from yarl import URL

from icaldav.webdav.client.auth import AuthProvider
from icaldav.webdav.client.exceptions import (
    WebDavAuthError,
    WebDavPreconditionError,
    WebDavResponseTooLargeError,
)
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import format_etag
from icaldav.webdav.xml.error import DAV_VALID_SYNC_TOKEN, parse_dav_error_conditions
from icaldav.webdav.xml.namespaces import DAV

DEFAULT_MAX_XML_RESPONSE_BYTES = 32 * 1024 * 1024
"""Default maximum allowed XML response body size in bytes (32 MiB)."""

READ_CHUNK_SIZE = 65536
"""Default chunk size in bytes for bounded reads and streaming GET responses."""

_MAX_ERROR_BODY_BYTES = 64 * 1024
"""Upper bound on 403/409/412 error bodies inspected for `<DAV:error>` preconditions."""

_DAV_NEED_PRIVILEGES = PropertyTag(DAV, "need-privileges")
_SYNC_PRECONDITION_TAGS = frozenset(
    {
        DAV_VALID_SYNC_TOKEN,
        PropertyTag(DAV, "supported-report"),
    }
)


def add_if_match(headers: dict[str, str], etag: str | None) -> None:
    """Set an If-Match header, preserving `*` and valid weak or strong ETags."""
    if not etag:
        return
    cleaned = etag.strip()
    if not cleaned:
        raise ValueError("ETag must not be whitespace-only")
    headers["If-Match"] = "*" if cleaned == "*" else format_etag(cleaned)


def apply_precondition_headers(
    headers: dict[str, str],
    *,
    etag: str | None = None,
    if_header: str | None = None,
) -> None:
    """Apply optional `If-Match` and `If` precondition headers."""
    add_if_match(headers, etag)
    if if_header is not None:
        headers["If"] = if_header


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
    content_encoding = resp.headers.get("Content-Encoding", "").strip().lower()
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


async def _check_sync_precondition(resp: aiohttp.ClientResponse) -> None:
    """Raise WebDavPreconditionError for non-auth sync/report `<DAV:error>` bodies."""
    # RFC 6750 insufficient_scope returns 403 with WWW-Authenticate; treat as auth.
    if resp.status == 403 and "WWW-Authenticate" in resp.headers:
        return
    try:
        body = await read_bounded_body(resp, _MAX_ERROR_BODY_BYTES)
    except (aiohttp.ClientError, WebDavResponseTooLargeError):
        return
    if not body:
        return
    conditions = parse_dav_error_conditions(body)
    if _DAV_NEED_PRIVILEGES not in conditions and any(
        tag in _SYNC_PRECONDITION_TAGS for tag in conditions
    ):
        raise WebDavPreconditionError(
            url=str(resp.url), status=resp.status, conditions=conditions
        )


class WebDavTransport:
    """Base aiohttp session lifecycle, auth injection, and WebDAV response validation."""

    def __init__(
        self,
        session: aiohttp.ClientSession | None = None,
        auth: AuthProvider | None = None,
        *,
        max_xml_response_bytes: int | None = DEFAULT_MAX_XML_RESPONSE_BYTES,
    ) -> None:
        """Initialize transport with optional session, auth provider, and XML size cap.

        Args:
            session: Optional existing aiohttp.ClientSession. If None, an internal session
                is created and owned by this client. Caller-owned sessions are never closed
                or replaced by this client.
            auth: Optional AuthProvider supplying per-request `Authorization` headers
                (e.g., `BasicAuth`, `BearerAuth`, `OAuthAuth`, or a custom provider).
                Callers must not combine `auth` with `ClientSession(auth=...)`,
                `trust_env=True` `.netrc` credentials, or credentials embedded in URLs.
            max_xml_response_bytes: Maximum allowed size in bytes (after content
                decompression) for XML responses. Defaults to 32 MiB; pass `None` to
                disable the limit.

        Raises:
            ValueError: If `max_xml_response_bytes` is not a positive integer when provided.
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
            self._session = aiohttp.ClientSession()
        return self._session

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
        check_sync_precondition: bool = False,
    ) -> AsyncGenerator[aiohttp.ClientResponse]:
        """Execute an HTTP request with per-request auth headers and status checks."""
        # Obtain session before asking auth for a header so a closed caller session
        # fails fast without spending a refresh token, and so OAuth can reuse its connector.
        session = await self._get_session()
        req_headers = dict(headers) if headers else {}
        auth_header = (
            await self.auth.get_auth_header(session=session)
            if send_auth and self.auth is not None
            else None
        )
        if auth_header:
            req_headers["Authorization"] = auth_header
        async with session.request(
            method,
            url,
            data=data,
            headers=req_headers,
            allow_redirects=allow_redirects,
        ) as resp:
            await self.check_response(
                resp,
                expected_status=expected_status,
                check_sync_precondition=check_sync_precondition,
            )
            yield resp

    async def xml_request(
        self,
        method: str,
        url: str,
        body: bytes,
        *,
        headers: Mapping[str, str] | None = None,
        check_sync_precondition: bool = False,
    ) -> tuple[bytes, str]:
        """Send an XML request expecting 207 Multi-Status and return `(body, final_url)`."""
        req_headers = {
            **(headers or {}),
            "Content-Type": "application/xml; charset=utf-8",
        }
        async with self.request(
            method,
            url,
            data=body,
            headers=req_headers,
            expected_status=207,
            check_sync_precondition=check_sync_precondition,
        ) as resp:
            return await self.read_xml_body(resp), str(resp.url)

    async def check_response(
        self,
        resp: aiohttp.ClientResponse,
        *,
        expected_status: int | AbstractSet[int] | None = None,
        check_sync_precondition: bool = False,
    ) -> None:
        """Inspect HTTP response status and classify auth and sync precondition errors.

        Raises:
            WebDavPreconditionError: If `check_sync_precondition` is True and HTTP
                403/409/412 carries a non-auth `DAV:valid-sync-token` or
                `DAV:supported-report` `<DAV:error>` body (and no `WWW-Authenticate`
                header on 403).
            WebDavAuthError: If HTTP status is 401 or any other 403.
            aiohttp.ClientResponseError: For other 4xx/5xx or mismatched status codes.
        """
        if check_sync_precondition and resp.status in (403, 409, 412):
            await _check_sync_precondition(resp)
        if resp.status in (401, 403):
            challenges: list[str] = []
            if "WWW-Authenticate" in resp.headers:
                challenges = resp.headers.getall("WWW-Authenticate")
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
