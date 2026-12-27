"""RFC 4918 §9.10–§9.11 WebDAV LOCK, refresh, and UNLOCK client operations."""

from __future__ import annotations

import re
from dataclasses import dataclass

from icaldav.webdav.client.exceptions import WebDavError
from icaldav.webdav.client.transport import WebDavTransport
from icaldav.webdav.engine.lock import (
    MAX_RFC4918_TIMEOUT_SECONDS,
    is_valid_absolute_uri,
    parse_lock_token_header,
)
from icaldav.webdav.protocol import (
    LOCK_TIMEOUT_INFINITE,
    Depth,
    HttpHeader,
    HttpMethod,
    LockScope,
    MediaType,
)
from icaldav.webdav.xml.lock import (
    ActiveLock,
    build_lock_request_xml,
    parse_lock_response_xml,
)

_LOCK_SUCCESS_STATUSES = frozenset({200, 201})
_VALID_LOCK_DEPTHS = frozenset({Depth.ZERO, Depth.INFINITY})
_SECOND_TIMEOUT_RE = re.compile(r"^Second-([1-9][0-9]{0,9})\Z")


@dataclass(frozen=True)
class LockResult:
    """Result of a successful WebDAV LOCK creation or refresh request."""

    token: str
    locks: tuple[ActiveLock, ...]
    status: int

    @property
    def active_lock(self) -> ActiveLock | None:
        """Return the active lock entry matching `self.token`, or None if absent."""
        for lock in self.locks:
            if lock.token == self.token:
                return lock
        return None


def validate_lock_token(token: str) -> str:
    """Validate that `token` is an RFC 3986 §4.3 absolute-URI lock token."""
    if not is_valid_absolute_uri(token):
        raise ValueError(f"Invalid lock token URI: {token!r}")
    return token


def validate_lock_timeout(timeout: str) -> str:
    """Validate an RFC 4918 §10.7 `Timeout` header value (`Infinite` or `Second-N`)."""
    parts = [part.strip() for part in timeout.split(",")]
    if not parts or any(not part for part in parts):
        raise ValueError(f"Invalid Timeout header value: {timeout!r}")
    for part in parts:
        if part == LOCK_TIMEOUT_INFINITE:
            continue
        match = _SECOND_TIMEOUT_RE.fullmatch(part)
        if match is None or int(match.group(1)) > MAX_RFC4918_TIMEOUT_SECONDS:
            raise ValueError(f"Invalid Timeout header value: {timeout!r}")
    return ", ".join(parts)


def _parse_discovery_or_raise(xml_bytes: bytes) -> tuple[ActiveLock, ...]:
    """Parse a non-empty LOCK response `<DAV:prop><DAV:lockdiscovery>` body or raise `WebDavError`."""
    try:
        locks = tuple(parse_lock_response_xml(xml_bytes))
    except ValueError as err:
        raise WebDavError(f"Invalid LOCK response XML: {err}") from err
    if not locks:
        raise WebDavError("LOCK response returned empty DAV:lockdiscovery")
    return locks


async def lock_resource(
    transport: WebDavTransport,
    url: str,
    *,
    scope: LockScope = LockScope.EXCLUSIVE,
    depth: Depth = Depth.INFINITY,
    timeout: str | None = None,
    owner: str | None = None,
    if_header: str | None = None,
) -> LockResult:
    """Create a WebDAV write lock on `url` via RFC 4918 §9.10 `LOCK`."""
    if depth not in _VALID_LOCK_DEPTHS:
        raise ValueError(f"LOCK Depth must be '0' or 'infinity', got {depth!r}")
    body = build_lock_request_xml(scope=scope, owner=owner)
    headers: dict[str, str] = {
        HttpHeader.CONTENT_TYPE: MediaType.XML_UTF8,
        HttpHeader.DEPTH: depth,
    }
    if timeout is not None:
        headers[HttpHeader.TIMEOUT] = validate_lock_timeout(timeout)
    if if_header is not None:
        headers[HttpHeader.IF] = if_header

    async with transport.request(
        HttpMethod.LOCK,
        url,
        data=body,
        headers=headers,
        expected_status=_LOCK_SUCCESS_STATUSES,
    ) as resp:
        try:
            token = parse_lock_token_header(
                resp.headers.getall(HttpHeader.LOCK_TOKEN, [])
            )
        except ValueError as err:
            raise WebDavError(
                f"LOCK response missing valid Lock-Token header: {err}"
            ) from err
        xml_bytes = await transport.read_xml_body(resp)
        return LockResult(
            token=token,
            locks=_parse_discovery_or_raise(xml_bytes),
            status=resp.status,
        )


async def refresh_lock_resource(
    transport: WebDavTransport,
    url: str,
    lock_token: str,
    *,
    timeout: str | None = None,
) -> LockResult:
    """Refresh an existing WebDAV write lock via bodyless RFC 4918 §9.10.2 `LOCK`."""
    token = validate_lock_token(lock_token)
    # RFC 4918 §9.10.2: refresh sends no body and omits Depth.
    headers: dict[str, str] = {HttpHeader.IF: f"(<{token}>)"}
    if timeout is not None:
        headers[HttpHeader.TIMEOUT] = validate_lock_timeout(timeout)

    async with transport.request(
        HttpMethod.LOCK,
        url,
        headers=headers,
        expected_status=200,
    ) as resp:
        xml_bytes = await transport.read_xml_body(resp)
        return LockResult(
            token=token,
            locks=_parse_discovery_or_raise(xml_bytes),
            status=resp.status,
        )


async def unlock_resource(
    transport: WebDavTransport,
    url: str,
    lock_token: str,
) -> None:
    """Release an existing WebDAV lock via RFC 4918 §9.11 `UNLOCK`."""
    token = validate_lock_token(lock_token)
    async with transport.request(
        HttpMethod.UNLOCK,
        url,
        headers={HttpHeader.LOCK_TOKEN: f"<{token}>"},
        expected_status=204,
    ):
        pass
