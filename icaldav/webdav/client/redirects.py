"""Safe HTTP redirect validation and execution for `WebDavTransport`."""

from __future__ import annotations

import re
from collections.abc import AsyncIterable, Callable, Mapping
from collections.abc import Set as AbstractSet
from contextlib import AsyncExitStack
from typing import Any
from urllib.parse import urljoin, urlsplit

import aiohttp
from yarl import URL

from icaldav.webdav.client.exceptions import WebDavRedirectError
from icaldav.webdav.engine.paths import normalized_origin
from icaldav.webdav.protocol import HttpHeader, HttpMethod

type BuildRequestKwargs = Callable[
    [bytes | str | AsyncIterable[bytes] | None, bool], dict[str, Any]
]

_REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_MAX_REDIRECTS = 10
_CROSS_ORIGIN_STRIP_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "cookie",
        "proxy-authorization",
        "lock-token",
        "if",
        "destination",
    }
)
_PARTITION_STRIP_HEADERS: frozenset[str] = _CROSS_ORIGIN_STRIP_HEADERS - {
    "authorization"
}
_BODY_HEADERS: frozenset[str] = frozenset({"content-length", "content-type"})
_ICLOUD_CANONICAL_HOST = "caldav.icloud.com"
_ICLOUD_PARTITION_HOST_RE = re.compile(r"p[0-9]+-caldav\.icloud\.com")


def _is_icloud_caldav_origin(origin: tuple[str, str, int]) -> bool:
    """Return True if `origin` is Apple iCloud's HTTPS CalDAV front door or partition."""
    scheme, host, port = origin
    if scheme.lower() != "https" or port != 443:
        return False
    norm_host = host.lower()
    return (
        norm_host == _ICLOUD_CANONICAL_HOST
        or _ICLOUD_PARTITION_HOST_RE.fullmatch(norm_host) is not None
    )


def is_trusted_partition_origin(
    source: tuple[str, str, int],
    target: tuple[str, str, int],
) -> bool:
    """Return True when `source` and `target` are distinct hosts in the same HTTPS partition group.

    Allows Apple iCloud's CalDAV front door (`caldav.icloud.com`) and partition
    hosts (`pNN-caldav.icloud.com`) to interoperate over HTTPS on port 443 without
    weakening cross-origin checks for arbitrary hosts, other ports, or plain HTTP.
    """
    norm_source = (source[0].lower(), source[1].lower(), source[2])
    norm_target = (target[0].lower(), target[1].lower(), target[2])
    return (
        norm_source != norm_target
        and _is_icloud_caldav_origin(norm_source)
        and _is_icloud_caldav_origin(norm_target)
    )


def _is_digest_auth(name: str, value: str) -> bool:
    if name.lower() != "authorization":
        return False
    parts = value.lstrip().lower().split(None, 1)
    return bool(parts and parts[0] == "digest")


def has_header(headers: Mapping[str, str], name: str) -> bool:
    """Return True if `headers` contains `name` (case-insensitive)."""
    target = name.lower()
    return any(key.lower() == target for key in headers)


def set_header(headers: dict[str, str], name: str, value: str) -> None:
    """Set `name` on `headers`, removing any existing case-insensitive duplicate."""
    target = name.lower()
    for existing in [key for key in headers if key.lower() == target]:
        del headers[existing]
    headers[name] = value


def drop_headers(headers: Mapping[str, str], names: AbstractSet[str]) -> dict[str, str]:
    """Return a copy of `headers` excluding any keys in `names` (case-insensitive)."""
    lowered = {name.lower() for name in names}
    return {k: v for k, v in headers.items() if k.lower() not in lowered}


def url_origin(raw_url: str | URL) -> tuple[str, str, int] | None:
    """Return normalized `(scheme, host, port)` origin tuple, or None if invalid."""
    parsed = urlsplit(str(raw_url))
    try:
        port = parsed.port
    except ValueError:
        return None
    return normalized_origin(parsed.scheme, parsed.hostname, port)


def resolve_http_location(
    current_url: str | URL,
    location: str,
    *,
    require_https: bool,
    label: str = "redirect",
) -> tuple[str, tuple[str, str, int]]:
    """Resolve `location` against `current_url`, rejecting credentials, non-HTTP(S), and HTTPS downgrades."""
    next_url = urljoin(str(current_url), location.strip())
    parsed = urlsplit(next_url)
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        raise WebDavRedirectError(
            f"Refusing {label} URL containing userinfo credentials"
        )
    origin = url_origin(next_url)
    if origin is None or origin[0] not in ("http", "https"):
        raise WebDavRedirectError(f"Refusing {label} to unsupported URL: {next_url!r}")
    if require_https and origin[0] != "https":
        raise WebDavRedirectError(
            f"Refusing HTTPS-to-HTTP {label} downgrade to {next_url!r}"
        )
    return next_url, origin


def _prepare_redirect_hop(
    status: int,
    method: str,
    headers: dict[str, str],
    data: bytes | str | AsyncIterable[bytes] | None,
    *,
    cross_origin: bool,
    trusted_partition: bool,
) -> tuple[str, dict[str, str], bytes | str | AsyncIterable[bytes] | None]:
    next_headers = (
        drop_headers(
            headers,
            _PARTITION_STRIP_HEADERS
            if trusted_partition
            else _CROSS_ORIGIN_STRIP_HEADERS,
        )
        if cross_origin
        else headers
    )
    # Drop URI/method-bound Digest headers when forwarding auth so the target re-challenges cleanly.
    next_headers = {k: v for k, v in next_headers.items() if not _is_digest_auth(k, v)}
    if status == 303 or (status in (301, 302) and method.upper() == "POST"):
        return HttpMethod.GET, drop_headers(next_headers, _BODY_HEADERS), None
    if cross_origin and not trusted_partition and data is not None:
        raise WebDavRedirectError(
            f"Refusing to replay request body across cross-origin {status} redirect"
        )
    if data is not None and not isinstance(data, (bytes, bytearray, memoryview, str)):
        raise WebDavRedirectError(
            f"Refusing to follow {status} redirect with non-replayable streaming body"
        )
    return method, next_headers, data


def effective_request_url(session: aiohttp.ClientSession, url: str | URL) -> str | URL:
    """Resolve `url` against `session._base_url` when `url` is relative, preserving encoding."""
    if isinstance(url, URL):
        if url.is_absolute():
            return url
    elif urlsplit(url).scheme:
        return url
    # aiohttp.ClientSession exposes no public base_url property; mirror _build_url().
    base_url = session._base_url
    if base_url is not None:
        return urljoin(str(base_url), str(url))
    return url


async def send_with_safe_redirects(
    session: aiohttp.ClientSession,
    method: str,
    url: str | URL,
    *,
    headers: dict[str, str],
    data: bytes | str | AsyncIterable[bytes] | None,
    allow_redirects: bool,
    build_kwargs: BuildRequestKwargs,
) -> tuple[aiohttp.ClientResponse, AsyncExitStack]:
    """Execute an HTTP request while enforcing sticky HTTPS and cross-origin redirect safety."""
    cur_method, cur_headers, cur_data = method, headers, data
    cur_url: str | URL = effective_request_url(session, url)
    cur_origin = url_origin(cur_url)
    require_https = cur_origin is not None and cur_origin[0] == "https"
    for hop in range(_MAX_REDIRECTS + 1):
        req_kwargs = build_kwargs(cur_data, False)
        hop_stack = AsyncExitStack()
        try:
            resp = await hop_stack.enter_async_context(
                session.request(cur_method, cur_url, headers=cur_headers, **req_kwargs)
            )
            location = (resp.headers.get(HttpHeader.LOCATION) or "").strip()
            if (
                not allow_redirects
                or resp.status not in _REDIRECT_STATUSES
                or not location
            ):
                return resp, hop_stack.pop_all()
            if hop == _MAX_REDIRECTS:
                raise WebDavRedirectError(
                    f"Too many redirects (exceeded {_MAX_REDIRECTS})"
                )
            next_url, next_origin = resolve_http_location(
                cur_url, location, require_https=require_https
            )
            cross_origin = cur_origin is None or next_origin != cur_origin
            trusted_partition = (
                cur_origin is not None
                and cross_origin
                and is_trusted_partition_origin(cur_origin, next_origin)
            )
            cur_method, cur_headers, cur_data = _prepare_redirect_hop(
                resp.status,
                cur_method,
                cur_headers,
                cur_data,
                cross_origin=cross_origin,
                trusted_partition=trusted_partition,
            )
            cur_url = next_url
            cur_origin = next_origin
            require_https = require_https or next_origin[0] == "https"
        finally:
            await hop_stack.aclose()
    raise AssertionError("Unreachable redirect loop exit")
