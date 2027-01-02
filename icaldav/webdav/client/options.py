"""HTTP `OPTIONS` capability discovery client helper (RFC 9110 §9.3.7, RFC 4918 §10.1)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from icaldav.webdav.client.transport import WebDavTransport
from icaldav.webdav.protocol import HttpHeader, HttpMethod

__all__ = ["OptionsResult", "fetch_options"]

_OPTIONS_OK_STATUSES = frozenset({200, 204})


@dataclass(frozen=True)
class OptionsResult:
    """Parsed HTTP `OPTIONS` capability discovery response (RFC 9110 §9.3.7, RFC 4918 §10.1)."""

    allow: frozenset[str]
    dav: frozenset[str]
    status: int


def _split_dav_tokens(value: str) -> list[str]:
    """Split a `DAV` header line on commas outside well-formed `<...>` Coded-URLs."""
    parts: list[str] = []
    idx = 0
    start = 0
    length = len(value)
    while idx < length:
        ch = value[idx]
        if ch == "<":
            close = value.find(">", idx + 1)
            if close != -1 and not any(c in " \t<" for c in value[idx + 1 : close]):
                idx = close + 1
                continue
        elif ch == ",":
            parts.append(value[start:idx])
            start = idx + 1
        idx += 1
    parts.append(value[start:])
    return parts


def _parse_header_tokens(
    values: Sequence[str], *, allow_coded_urls: bool = False
) -> frozenset[str]:
    """Split comma-separated header values into case-preserved tokens.

    When `allow_coded_urls` is True (RFC 4918 §10.1 `DAV` header), commas inside
    well-formed `<...>` URIs (no whitespace or nested `<`) do not split tokens.
    """
    tokens: set[str] = set()
    for value in values:
        parts = _split_dav_tokens(value) if allow_coded_urls else value.split(",")
        tokens.update(t for part in parts if (t := part.strip(" \t")))
    return frozenset(tokens)


async def fetch_options(transport: WebDavTransport, url: str) -> OptionsResult:
    """Query server-advertised HTTP methods and WebDAV compliance classes via OPTIONS."""
    async with transport.request(
        HttpMethod.OPTIONS, url, expected_status=_OPTIONS_OK_STATUSES
    ) as resp:
        return OptionsResult(
            allow=_parse_header_tokens(resp.headers.getall(HttpHeader.ALLOW, ())),
            dav=_parse_header_tokens(
                resp.headers.getall(HttpHeader.DAV, ()), allow_coded_urls=True
            ),
            status=resp.status,
        )
