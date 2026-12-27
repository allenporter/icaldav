"""Safe HTTP redirect validation and execution for `WebDavTransport`."""

from __future__ import annotations

from collections.abc import AsyncIterable, Callable
from contextlib import AsyncExitStack
from typing import Any
from urllib.parse import urljoin, urlsplit

import aiohttp
from yarl import URL

from icaldav.webdav.client.exceptions import WebDavError
from icaldav.webdav.engine.acl import normalized_origin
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
_BODY_HEADERS: frozenset[str] = frozenset({"content-length", "content-type"})


def url_origin(raw_url: str | URL) -> tuple[str, str, int] | None:
    """Return normalized `(scheme, host, port)` origin tuple, or None if invalid."""
    parsed = urlsplit(str(raw_url))
    try:
        port = parsed.port
    except ValueError:
        return None
    return normalized_origin(parsed.scheme, parsed.hostname, port)


def _resolve_redirect(
    current_url: str | URL,
    location: str,
    *,
    require_https: bool,
) -> tuple[str, tuple[str, str, int]]:
    next_url = urljoin(str(current_url), location.strip())
    parsed = urlsplit(next_url)
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        raise WebDavError("Refusing redirect URL containing userinfo credentials")
    origin = url_origin(next_url)
    if origin is None or origin[0] not in ("http", "https"):
        raise WebDavError(f"Refusing redirect to unsupported URL: {next_url!r}")
    if require_https and origin[0] != "https":
        raise WebDavError(f"Refusing HTTPS-to-HTTP redirect downgrade to {next_url!r}")
    return next_url, origin


def _prepare_redirect_hop(
    status: int,
    method: str,
    headers: dict[str, str],
    data: bytes | str | AsyncIterable[bytes] | None,
    *,
    cross_origin: bool,
) -> tuple[str, dict[str, str], bytes | str | AsyncIterable[bytes] | None]:
    next_headers = (
        {
            k: v
            for k, v in headers.items()
            if k.lower() not in _CROSS_ORIGIN_STRIP_HEADERS
        }
        if cross_origin
        else {
            # Drop URI/method-bound Digest headers on same-origin hops so the target re-challenges cleanly.
            k: v
            for k, v in headers.items()
            if not (
                k.lower() == "authorization"
                and v.lstrip().lower().startswith("digest ")
            )
        }
    )
    if status == 303 or (status in (301, 302) and method.upper() == "POST"):
        next_headers = {
            k: v for k, v in next_headers.items() if k.lower() not in _BODY_HEADERS
        }
        return HttpMethod.GET, next_headers, None
    if cross_origin and data is not None:
        raise WebDavError(
            f"Refusing to replay request body across cross-origin {status} redirect"
        )
    if data is not None and not isinstance(data, (bytes, bytearray, memoryview, str)):
        raise WebDavError(
            f"Refusing to follow {status} redirect with non-replayable streaming body"
        )
    return method, next_headers, data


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
    cur_method, cur_url, cur_headers, cur_data = method, url, headers, data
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
                raise WebDavError(f"Too many redirects (exceeded {_MAX_REDIRECTS})")
            next_url, next_origin = _resolve_redirect(
                cur_url, location, require_https=require_https
            )
            cross_origin = cur_origin is None or next_origin != cur_origin
            cur_method, cur_headers, cur_data = _prepare_redirect_hop(
                resp.status,
                cur_method,
                cur_headers,
                cur_data,
                cross_origin=cross_origin,
            )
            cur_url = next_url
            cur_origin = next_origin
            require_https = require_https or next_origin[0] == "https"
        finally:
            await hop_stack.aclose()
    raise AssertionError("Unreachable redirect loop exit")
