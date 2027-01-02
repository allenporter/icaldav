"""Generic asynchronous WebDAV client built on aiohttp.

RFC References:
  - RFC 4918: WebDAV Core (PROPFIND, PROPPATCH, MKCOL, GET/PUT, DELETE, COPY, MOVE, LOCK, UNLOCK).
  - RFC 3744 Section 9.4: DAV:principal-property-search REPORT.
  - RFC 6578: WebDAV Collection Synchronization (sync-collection REPORT).
  - RFC 9110 Section 14.2: HTTP Range requests and 206 Partial Content.
"""

from __future__ import annotations

from collections.abc import (
    AsyncGenerator,
    AsyncIterable,
    AsyncIterator,
    Callable,
    Mapping,
    Sequence,
)
from collections.abc import Set as AbstractSet
from contextlib import asynccontextmanager
from dataclasses import dataclass

from icaldav.webdav.client.exceptions import (
    WebDavError,
    WebDavMultiStatusError,
    WebDavResponseTooLargeError,
)
from icaldav.webdav.client.lock import (
    LockResult,
    lock_resource,
    refresh_lock_resource,
    unlock_resource,
)
from icaldav.webdav.client.mkcol import mkcol_resource
from icaldav.webdav.client.redirects import has_header, set_header
from icaldav.webdav.client.sync import paginate_sync_collection
from icaldav.webdav.client.transport import (
    READ_CHUNK_SIZE,
    WebDavTransport,
    apply_precondition_headers,
)
from icaldav.webdav.client.upload import (
    AddMemberResult,
    add_member_resource,
    prepare_upload_headers,
)
from icaldav.webdav.protocol import (
    DAV,
    DavProp,
    Depth,
    HttpHeader,
    HttpMethod,
    LockScope,
    Overwrite,
    unquote_etag,
)
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import parse_clark_tag
from icaldav.webdav.xml.error import parse_error_multistatus
from icaldav.webdav.xml.principal_report import build_principal_property_search_xml
from icaldav.webdav.xml.propfind import (
    PropfindItem,
    build_propfind_xml,
    parse_multistatus_xml,
)
from icaldav.webdav.xml.proppatch import build_proppatch_xml, parse_proppatch_response
from icaldav.webdav.xml.sync import (
    WebDavSyncPage,
    build_sync_collection_xml,
    parse_sync_collection_page,
)

__all__ = ["AddMemberResult", "OptionsResult", "WebDavClient", "WebDavStreamResponse"]

_DEFAULT_PROPFIND_PROPS: tuple[PropertyTag, ...] = (
    PropertyTag(DAV, DavProp.RESOURCETYPE),
    PropertyTag(DAV, DavProp.GETETAG),
    PropertyTag(DAV, DavProp.DISPLAYNAME),
)
_GET_OK_STATUSES = frozenset({200, 204})
_GET_RANGE_STATUSES = frozenset({200, 206})
_OPTIONS_OK_STATUSES = frozenset({200, 204})
_COPYMOVE_STATUSES = frozenset({201, 204, 207})
_COPY_COLLECTION_DEPTHS = frozenset({Depth.ZERO, Depth.INFINITY})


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


@dataclass(frozen=True)
class WebDavStreamResponse:
    """Streaming HTTP GET response metadata and byte-chunk iterator."""

    status: int
    etag: str
    content_type: str
    content_length: int | None
    content_range: str | None
    charset: str | None
    stream: AsyncIterator[bytes]

    async def read(self, limit: int | None = None) -> bytes:
        """Consume `stream` into `bytes`, optionally enforcing a maximum byte `limit`."""
        if limit is not None and limit < 0:
            raise ValueError(f"limit must be non-negative, got {limit}")
        chunks: list[bytes] = []
        total = 0
        async for chunk in self.stream:
            total += len(chunk)
            if limit is not None and total > limit:
                raise WebDavResponseTooLargeError(
                    f"Response body exceeds maximum allowed size of {limit} bytes"
                )
            chunks.append(chunk)
        return b"".join(chunks)


def _format_range_header(byte_range: tuple[int, int | None]) -> str | None:
    """Validate a half-open `[start, end)` byte range and format an HTTP `Range` header.

    Translates half-open `[start, end)` (matching `WebDavStore.open_read`) to the
    inclusive `Range: bytes=start-(end-1)` header syntax (RFC 9110 §14.1.2).
    Returns `None` for `(0, None)` so zero-byte resources do not trigger HTTP 416.
    """
    start, end = byte_range
    if start < 0:
        raise ValueError(f"Range start must be non-negative, got {start}")
    if end is not None and end <= start:
        raise ValueError(f"Range end ({end}) must be > start ({start})")
    if start == 0 and end is None:
        return None
    return f"bytes={start}-" if end is None else f"bytes={start}-{end - 1}"


def _parse_multistatus_or_raise[T](parse: Callable[[], T]) -> T:
    """Run a Multi-Status XML parser, raising `WebDavError` on invalid XML."""
    try:
        return parse()
    except ValueError as err:
        raise WebDavError(f"Invalid Multi-Status response XML: {err}") from err


class WebDavClient(WebDavTransport):
    """Asynchronous WebDAV client supporting streaming I/O, locking, and RFC 6578 sync."""

    async def options(self, url: str) -> OptionsResult:
        """Query server-advertised HTTP methods and WebDAV compliance classes via OPTIONS."""
        async with self.request(
            HttpMethod.OPTIONS, url, expected_status=_OPTIONS_OK_STATUSES
        ) as resp:
            return OptionsResult(
                allow=_parse_header_tokens(resp.headers.getall(HttpHeader.ALLOW, ())),
                dav=_parse_header_tokens(
                    resp.headers.getall(HttpHeader.DAV, ()), allow_coded_urls=True
                ),
                status=resp.status,
            )

    async def propfind(
        self,
        url: str,
        depth: int | Depth = 1,
        props: Sequence[str] | None = None,
        *,
        extra_href_set_props: AbstractSet[str] = frozenset(),
    ) -> list[PropfindItem]:
        """Query collection or resource properties via PROPFIND (RFC 4918 §9.1)."""
        prop_tags = (
            [parse_clark_tag(p, default_ns=DAV) for p in props]
            if props
            else _DEFAULT_PROPFIND_PROPS
        )
        body = build_propfind_xml(prop_tags)
        content, _ = await self.xml_request(
            HttpMethod.PROPFIND, url, body, headers={HttpHeader.DEPTH: str(depth)}
        )
        return _parse_multistatus_or_raise(
            lambda: parse_multistatus_xml(
                content, extra_href_set_props=extra_href_set_props
            )
        )

    async def proppatch(
        self,
        url: str,
        set_props: Mapping[PropertyTag, str] | None = None,
        remove_props: Sequence[PropertyTag] | None = None,
        etag: str | None = None,
        *,
        if_none_match: str | None = None,
        if_header: str | None = None,
    ) -> dict[PropertyTag, int]:
        """Update or remove properties on a resource or collection via PROPPATCH (RFC 4918 §9.2)."""
        body = build_proppatch_xml(set_props=set_props, remove_props=remove_props)
        headers: dict[str, str] = {}
        apply_precondition_headers(
            headers, etag=etag, if_none_match=if_none_match, if_header=if_header
        )
        content, _ = await self.xml_request(
            HttpMethod.PROPPATCH, url, body, headers=headers
        )
        return _parse_multistatus_or_raise(lambda: parse_proppatch_response(content))

    async def mkcol(
        self,
        url: str,
        *,
        resourcetypes: Sequence[PropertyTag] | None = None,
        set_props: Mapping[PropertyTag, str] | None = None,
        body: bytes | None = None,
        content_type: str | None = None,
        if_header: str | None = None,
    ) -> int:
        """Create a collection via plain (RFC 4918 §9.3) or Extended MKCOL (RFC 5689), returning HTTP 201.

        Include `PropertyTag(DAV, DavTag.COLLECTION)` in `resourcetypes` when creating
        a collection. `set_props` accepts plain text values or encoded XML Infoset
        payloads. Cannot combine raw `body` with `resourcetypes` or `set_props`; callers
        passing a raw `body` should also supply `content_type` so servers do not return
        415. Raises `WebDavMkcolError` on `<DAV:mkcol-response>` failure bodies.
        """
        return await mkcol_resource(
            self,
            url,
            resourcetypes=resourcetypes,
            set_props=set_props,
            body=body,
            content_type=content_type,
            if_header=if_header,
        )

    @asynccontextmanager
    async def open_get(
        self,
        url: str,
        *,
        byte_range: tuple[int, int | None] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> AsyncGenerator[WebDavStreamResponse]:
        """Open a streaming HTTP GET response with optional half-open `byte_range`.

        When `byte_range=(start, end)` is provided, it uses Python half-open
        `[start, end)` semantics (matching `WebDavStore.open_read`) and translates
        `end` to inclusive `Range: bytes=start-(end-1)` on the wire (RFC 9110 §14.1.2).
        Passing `(0, None)` omits the `Range` header so zero-byte resources return
        200/204 instead of 416. Accepts 200 or 206 whenever a `Range` header is sent
        (via `byte_range` or `headers`), and 200 or 204 otherwise (RFC 4918 §9.10.4).
        """
        req_headers = dict(headers) if headers else {}
        range_header = (
            _format_range_header(byte_range) if byte_range is not None else None
        )
        if range_header is not None:
            set_header(req_headers, HttpHeader.RANGE, range_header)
            expected = _GET_RANGE_STATUSES
        elif has_header(req_headers, HttpHeader.RANGE):
            expected = _GET_RANGE_STATUSES
        else:
            expected = _GET_OK_STATUSES

        async with self.request(
            HttpMethod.GET,
            url,
            headers=req_headers,
            expected_status=expected,
        ) as resp:
            yield WebDavStreamResponse(
                status=resp.status,
                etag=unquote_etag(resp.headers.get(HttpHeader.ETAG, "")),
                content_type=resp.content_type,
                content_length=resp.content_length,
                content_range=resp.headers.get(HttpHeader.CONTENT_RANGE),
                charset=resp.charset,
                stream=resp.content.iter_chunked(READ_CHUNK_SIZE),
            )

    async def put_stream(
        self,
        url: str,
        data: bytes | AsyncIterable[bytes],
        *,
        content_type: str | None = None,
        content_length: int | None = None,
        etag: str | None = None,
        if_none_match: str | None = None,
        if_header: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> str:
        """Upload raw bytes or an async byte stream via HTTP PUT and return the ETag.

        When `content_type` is omitted and `headers` does not include `Content-Type`,
        defaults to `application/octet-stream`. Pass `if_none_match="*"` to require
        creating a new resource without overwriting an existing one.
        """
        req_headers = prepare_upload_headers(
            data,
            content_type=content_type,
            content_length=content_length,
            etag=etag,
            if_none_match=if_none_match,
            if_header=if_header,
            headers=headers,
        )

        async with self.request(
            HttpMethod.PUT, url, data=data, headers=req_headers
        ) as resp:
            return unquote_etag(resp.headers.get(HttpHeader.ETAG, ""))

    async def add_member(
        self,
        url: str,
        data: bytes | AsyncIterable[bytes],
        *,
        content_type: str | None = None,
        content_length: int | None = None,
        if_header: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> AddMemberResult:
        """Create a server-named collection member via HTTP POST (RFC 4918 §9.5, RFC 5995).

        Verify `result.location` origin before sending authenticated follow-up requests
        if calling an untrusted server, since RFC 9110 §10.2.2 allows cross-origin `Location`.
        """
        return await add_member_resource(
            self,
            url,
            data,
            content_type=content_type,
            content_length=content_length,
            if_header=if_header,
            headers=headers,
        )

    async def delete_resource(
        self,
        url: str,
        etag: str | None = None,
        *,
        if_none_match: str | None = None,
        if_header: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        """Delete a resource or collection via HTTP DELETE (RFC 4918 §9.6).

        Some WebDAV/CalDAV servers accept extra delete parameters via custom
        `headers`. Explicit `etag`, `if_none_match`, and `if_header`
        preconditions take precedence over case-insensitive duplicates in `headers`.
        """
        req_headers = dict(headers) if headers else {}
        apply_precondition_headers(
            req_headers, etag=etag, if_none_match=if_none_match, if_header=if_header
        )
        async with self.request(HttpMethod.DELETE, url, headers=req_headers):
            pass

    async def _copy_or_move(
        self,
        method: HttpMethod,
        url: str,
        destination: str,
        overwrite: Overwrite | bool,
        *,
        depth: Depth | None = None,
        etag: str | None = None,
        if_none_match: str | None = None,
        if_header: str | None = None,
    ) -> int:
        overwrite_val = (
            overwrite
            if isinstance(overwrite, Overwrite)
            else (Overwrite.TRUE if overwrite else Overwrite.FALSE)
        )
        headers: dict[str, str] = {
            HttpHeader.DESTINATION: destination,
            HttpHeader.OVERWRITE: overwrite_val,
        }
        if depth is not None:
            headers[HttpHeader.DEPTH] = depth
        apply_precondition_headers(
            headers, etag=etag, if_none_match=if_none_match, if_header=if_header
        )
        async with self.request(
            method, url, headers=headers, expected_status=_COPYMOVE_STATUSES
        ) as resp:
            if resp.status == 207:
                body = await self.read_xml_body(resp)
                raise WebDavMultiStatusError(
                    url=str(resp.url),
                    status=resp.status,
                    errors=parse_error_multistatus(body),
                )
            return resp.status

    async def copy_resource(
        self,
        url: str,
        destination: str,
        overwrite: bool | Overwrite = True,
        etag: str | None = None,
        *,
        if_none_match: str | None = None,
        if_header: str | None = None,
    ) -> int:
        """Copy a resource to `destination` via COPY (RFC 4918 §9.8).

        Returns HTTP 201 or 204. Raises `WebDavMultiStatusError` if a `207`
        Multi-Status error is returned (for example when overwriting a locked
        destination collection). To authorize a locked destination, pass a tagged
        `if_header` targeting the destination URI (`<destination> (<token>)`).
        """
        return await self._copy_or_move(
            HttpMethod.COPY,
            url,
            destination,
            overwrite,
            etag=etag,
            if_none_match=if_none_match,
            if_header=if_header,
        )

    async def move_resource(
        self,
        url: str,
        destination: str,
        overwrite: bool | Overwrite = True,
        etag: str | None = None,
        *,
        if_none_match: str | None = None,
        if_header: str | None = None,
    ) -> int:
        """Move a resource to `destination` via MOVE (RFC 4918 §9.9).

        Returns HTTP 201 or 204. Raises `WebDavMultiStatusError` if a `207`
        Multi-Status error is returned (for example when overwriting a locked
        destination collection). To authorize a locked destination, pass a tagged
        `if_header` targeting the destination URI (`<destination> (<token>)`).
        """
        return await self._copy_or_move(
            HttpMethod.MOVE,
            url,
            destination,
            overwrite,
            etag=etag,
            if_none_match=if_none_match,
            if_header=if_header,
        )

    async def copy_collection(
        self,
        url: str,
        destination: str,
        *,
        depth: Depth = Depth.INFINITY,
        overwrite: bool | Overwrite = Overwrite.TRUE,
        if_header: str | None = None,
    ) -> int:
        """Copy a collection to `destination` via COPY (RFC 4918 §9.8.3).

        Supports `Depth.ZERO` (collection and properties only) and
        `Depth.INFINITY` (recursive copy). Returns HTTP 201 when creating a new
        collection or 204 when replacing an existing destination, and raises
        `WebDavMultiStatusError` on HTTP 207 descendant failures.
        """
        if depth not in _COPY_COLLECTION_DEPTHS:
            raise ValueError(
                f"COPY collection Depth must be '0' or 'infinity', got {depth!r}"
            )
        return await self._copy_or_move(
            HttpMethod.COPY,
            url,
            destination,
            overwrite,
            depth=depth,
            if_header=if_header,
        )

    async def move_collection(
        self,
        url: str,
        destination: str,
        *,
        overwrite: bool | Overwrite = Overwrite.TRUE,
        if_header: str | None = None,
    ) -> int:
        """Move a collection to `destination` via MOVE with `Depth: infinity` (RFC 4918 §9.9.2).

        Returns HTTP 201 when creating a new collection or 204 when replacing an
        existing destination, and raises `WebDavMultiStatusError` on HTTP 207
        descendant failures.
        """
        return await self._copy_or_move(
            HttpMethod.MOVE,
            url,
            destination,
            overwrite,
            depth=Depth.INFINITY,
            if_header=if_header,
        )

    async def lock(
        self,
        url: str,
        *,
        scope: LockScope = LockScope.EXCLUSIVE,
        depth: Depth = Depth.INFINITY,
        timeout: str | None = None,
        owner: str | None = None,
        if_header: str | None = None,
    ) -> LockResult:
        """Acquire a WebDAV write lock via LOCK (RFC 4918 §9.10)."""
        return await lock_resource(
            self,
            url,
            scope=scope,
            depth=depth,
            timeout=timeout,
            owner=owner,
            if_header=if_header,
        )

    async def refresh_lock(
        self,
        url: str,
        lock_token: str,
        *,
        timeout: str | None = None,
    ) -> LockResult:
        """Refresh an existing WebDAV write lock via bodyless LOCK (RFC 4918 §9.10.2)."""
        return await refresh_lock_resource(self, url, lock_token, timeout=timeout)

    async def unlock(self, url: str, lock_token: str) -> None:
        """Release an existing WebDAV lock via UNLOCK (RFC 4918 §9.11)."""
        await unlock_resource(self, url, lock_token)

    async def principal_property_search(
        self,
        url: str = "/",
        match: str = "",
        prop_tag: str = DavProp.DISPLAYNAME,
        *,
        extra_href_set_props: AbstractSet[str] = frozenset(),
    ) -> list[PropfindItem]:
        """Run a WebDAV principal-property-search REPORT (RFC 3744 §9.4)."""
        body = build_principal_property_search_xml(
            match=match, prop_tag=parse_clark_tag(prop_tag, default_ns=DAV)
        )
        content, _ = await self.xml_request(
            HttpMethod.REPORT, url, body, headers={HttpHeader.DEPTH: Depth.ZERO}
        )
        return _parse_multistatus_or_raise(
            lambda: parse_multistatus_xml(
                content, extra_href_set_props=extra_href_set_props
            )
        )

    async def _sync_collection_page(
        self,
        url: str,
        sync_token: str | None = "",
        limit: int | None = None,
        *,
        props: Sequence[PropertyTag] | None = None,
    ) -> WebDavSyncPage:
        """Fetch a single page of sync-collection REPORT results."""
        body = build_sync_collection_xml(
            sync_token=sync_token or "", limit=limit, props=props
        )
        content, final_url = await self.xml_request(
            HttpMethod.REPORT,
            url,
            body,
            headers={HttpHeader.DEPTH: Depth.ZERO},
        )
        return _parse_multistatus_or_raise(
            lambda: parse_sync_collection_page(content, collection_url=final_url)
        )

    async def sync_collection(
        self,
        url: str,
        sync_token: str | None = "",
        limit: int | None = None,
        auto_paginate: bool = False,
        *,
        props: Sequence[PropertyTag] | None = None,
    ) -> WebDavSyncPage:
        """Run a WebDAV sync-collection REPORT (RFC 6578), optionally following 507 pages.

        `props` defaults to `(DAV:getetag,)`. `DAV:getetag` is exposed on
        `WebDavSyncItem.etag`; other requested properties store direct character
        data in `WebDavSyncItem.properties` (without stripping whitespace).
        """
        if not auto_paginate:
            return await self._sync_collection_page(url, sync_token, limit, props=props)
        return await paginate_sync_collection(
            lambda token: self._sync_collection_page(url, token, limit, props=props),
            sync_token,
        )
