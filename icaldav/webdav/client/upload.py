"""Shared upload header preparation and RFC 5995 `POST` add-member client helper."""

from __future__ import annotations

from collections.abc import AsyncIterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from icaldav.webdav.client.exceptions import WebDavError
from icaldav.webdav.client.redirects import (
    has_header,
    resolve_http_location,
    set_header,
    url_origin,
)
from icaldav.webdav.client.transport import apply_precondition_headers
from icaldav.webdav.protocol import HttpHeader, HttpMethod, MediaType, unquote_etag

if TYPE_CHECKING:
    from icaldav.webdav.client.client import WebDavClient

__all__ = ["AddMemberResult", "add_member_resource", "prepare_upload_headers"]


@dataclass(frozen=True)
class AddMemberResult:
    """Result of an RFC 5995 `POST` add-member creation (`201 Created`).

    `location` is resolved against the request URL to an absolute HTTP(S) URI.
    Note: RFC 9110 §10.2.2 allows cross-origin `Location` values, so callers
    using an `AuthProvider` should verify origin before following `location`.
    `etag` is unquoted when returned by the server, or `""` when omitted.
    """

    location: str
    etag: str


def prepare_upload_headers(
    data: bytes | AsyncIterable[bytes],
    *,
    content_type: str | None,
    content_length: int | None,
    etag: str | None = None,
    if_none_match: str | None = None,
    if_header: str | None = None,
    headers: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Validate optional `content_length` and build request headers for `PUT`/`POST` uploads."""
    if content_length is not None:
        if content_length < 0:
            raise ValueError(
                f"content_length must be non-negative, got {content_length}"
            )
        if isinstance(data, bytes) and content_length != len(data):
            raise ValueError(
                f"content_length ({content_length}) does not match payload length ({len(data)})"
            )
    req_headers = dict(headers) if headers else {}
    if content_type is not None:
        set_header(req_headers, HttpHeader.CONTENT_TYPE, content_type)
    elif not has_header(req_headers, HttpHeader.CONTENT_TYPE):
        req_headers[HttpHeader.CONTENT_TYPE] = MediaType.OCTET_STREAM
    if content_length is not None:
        set_header(req_headers, HttpHeader.CONTENT_LENGTH, str(content_length))
    apply_precondition_headers(
        req_headers, etag=etag, if_none_match=if_none_match, if_header=if_header
    )
    return req_headers


async def add_member_resource(
    client: WebDavClient,
    url: str,
    data: bytes | AsyncIterable[bytes],
    *,
    content_type: str | None = None,
    content_length: int | None = None,
    if_header: str | None = None,
    headers: Mapping[str, str] | None = None,
) -> AddMemberResult:
    """Create a server-named collection member via HTTP `POST` (RFC 4918 §9.5, RFC 5995)."""
    req_headers = prepare_upload_headers(
        data,
        content_type=content_type,
        content_length=content_length,
        if_header=if_header,
        headers=headers,
    )
    async with client.request(
        HttpMethod.POST,
        url,
        data=data,
        headers=req_headers,
        expected_status=201,
    ) as resp:
        locations = resp.headers.getall(HttpHeader.LOCATION, [])
        if len(locations) != 1 or not (raw_location := locations[0].strip()):
            raise WebDavError(
                "POST add-member 201 response requires a single non-empty Location header"
            )
        origin = url_origin(resp.url)
        location, _ = resolve_http_location(
            resp.url,
            raw_location,
            require_https=(origin is not None and origin[0] == "https"),
            label="Location",
        )
        return AddMemberResult(
            location=location,
            etag=unquote_etag(resp.headers.get(HttpHeader.ETAG, "")),
        )
