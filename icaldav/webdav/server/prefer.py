"""RFC 7240 / RFC 8144 `Prefer` header parsing and response helpers for WebDAV/CalDAV."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from aiohttp import web

from icaldav.webdav.engine.models import (
    ExpandedPropertyValue,
    PropstatBlock,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.engine.paths import prefix_wire_href
from icaldav.webdav.protocol import (
    DAV,
    DavPrivilege,
    HttpHeader,
    MediaType,
    PreferToken,
    encode_href_path,
    format_etag,
)
from icaldav.webdav.server.access import has_any_privilege
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.http import DavHttpError, evaluate_preconditions
from icaldav.webdav.server.streams import maybe_aclose
from icaldav.webdav.store.protocols import WebDavStore
from icaldav.webdav.store.types import PropertyTag, ResourceMeta, ResourcePath

_COMMA_ITEM_RE = re.compile(r'(?:"(?:\\.|[^"\\])*"|[^,])+')
_SEMI_ITEM_RE = re.compile(r'(?:"(?:\\.|[^"\\])*"|[^;])+')
_UNESCAPE_RE = re.compile(r"\\(.)")
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)


@dataclass(frozen=True)
class ParsedPrefer:
    """Normalized RFC 8144 preferences parsed from a request's `Prefer` header(s)."""

    return_mode: Literal["minimal", "representation"] | None = None
    depth_noroot: bool = False


def _unquote_prefer_value(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        return _UNESCAPE_RE.sub(r"\1", val[1:-1])
    return val


def _iter_prefer_entries(header_values: list[str]) -> list[tuple[str, str | None]]:
    entries: list[tuple[str, str | None]] = []
    for header in header_values:
        for part in _COMMA_ITEM_RE.findall(header):
            semi_parts = _SEMI_ITEM_RE.findall(part)
            if not semi_parts:
                continue
            core = semi_parts[0].strip()
            if not core:
                continue
            if "=" in core:
                raw_name, raw_val = core.split("=", 1)
                name = raw_name.strip().lower()
                if name:
                    entries.append((name, _unquote_prefer_value(raw_val)))
            else:
                entries.append((core.lower(), None))
    return entries


def parse_prefer_header(request: web.Request) -> ParsedPrefer:
    """Parse RFC 7240 §2 `Prefer` header(s) using first-wins semantics per preference name."""
    raw_headers = request.headers.getall(HttpHeader.PREFER, [])
    if not raw_headers:
        return ParsedPrefer()
    seen_names: set[str] = set()
    return_mode: Literal["minimal", "representation"] | None = None
    depth_noroot = False
    for name, value in _iter_prefer_entries(raw_headers):
        if name in seen_names:
            continue
        seen_names.add(name)
        if name == "return" and value in ("minimal", "representation"):
            return_mode = value
        elif name == PreferToken.DEPTH_NOROOT and value in (None, ""):
            depth_noroot = True
    return ParsedPrefer(return_mode=return_mode, depth_noroot=depth_noroot)


def minimal_applied_headers(request: web.Request) -> dict[str, str]:
    """Return `Preference-Applied: return=minimal` when the request prefers `return=minimal`."""
    if parse_prefer_header(request).return_mode == "minimal":
        return {HttpHeader.PREFERENCE_APPLIED: PreferToken.RETURN_MINIMAL}
    return {}


def _strip_404_in_prop_value(val: Any) -> Any:
    if isinstance(val, ExpandedPropertyValue):
        return ExpandedPropertyValue(
            raw_value=val.raw_value,
            expanded_hrefs={
                href: _strip_404_propstats(sub)
                for href, sub in val.expanded_hrefs.items()
            },
        )
    return val


def _strip_404_propstats(entry: WebDavResourceStatus) -> WebDavResourceStatus:
    """Omit 404 propstats recursively, substituting an empty 200 propstat if none remain (RFC 8144 §2.1)."""
    if entry.status_code is not None:
        return entry
    kept = [
        PropstatBlock(
            status_code=ps.status_code,
            properties={
                tag: _strip_404_in_prop_value(val) for tag, val in ps.properties.items()
            },
        )
        for ps in entry.propstats
        if ps.status_code != 404
    ]
    if not kept:
        kept = [PropstatBlock(status_code=200, properties={})]
    return WebDavResourceStatus(href=entry.href, propstats=kept)


def apply_multistatus_prefer(
    ms: WebDavMultiStatus,
    request: web.Request,
    *,
    root_href: str | None = None,
    depth: int = 0,
) -> tuple[WebDavMultiStatus, dict[str, str]]:
    """Apply RFC 8144 `depth-noroot` (§4) and `return=minimal` (§2.1) to a 207 Multi-Status IR."""
    prefer = parse_prefer_header(request)
    responses = ms.responses
    applied: list[str] = []

    if prefer.depth_noroot and depth > 0 and root_href is not None:
        responses = [entry for entry in responses if entry.href != root_href]
        applied.append(PreferToken.DEPTH_NOROOT)

    if prefer.return_mode == "minimal":
        responses = [_strip_404_propstats(entry) for entry in responses]
        applied.append(PreferToken.RETURN_MINIMAL)

    if not applied:
        return ms, {}
    return (
        WebDavMultiStatus(responses=responses, sync_token=ms.sync_token),
        {HttpHeader.PREFERENCE_APPLIED: ", ".join(applied)},
    )


async def _read_resource_bytes(store: WebDavStore, path: ResourcePath) -> bytes:
    stream = store.open_read(path)
    chunks: list[bytes] = []
    try:
        async for chunk in stream:
            if chunk:
                chunks.append(chunk)
    finally:
        await maybe_aclose(stream)
    return b"".join(chunks)


def _split_media_type(content_type: str) -> tuple[str, str | None]:
    media_type, *rest = content_type.split(";", 1)
    charset: str | None = None
    if rest:
        for param in rest[0].split(";"):
            k, sep, v = param.partition("=")
            if sep and k.strip().lower() == "charset":
                charset = v.strip().strip('"') or None
    return media_type.strip() or MediaType.OCTET_STREAM, charset


async def representation_response(
    store: WebDavStore,
    path: ResourcePath,
    meta: ResourceMeta,
    *,
    status: int,
    extra_headers: Mapping[str, str] | None = None,
    base_path: str = "",
) -> web.Response:
    """Build a response containing the current resource representation (RFC 8144 §3.1)."""
    body = await _read_resource_bytes(store, path)
    content_location = encode_href_path(prefix_wire_href(path.canonical, base_path))
    headers: dict[str, str] = dict(extra_headers) if extra_headers else {}
    headers[HttpHeader.ETAG] = format_etag(meta.etag)
    headers[HttpHeader.CONTENT_LOCATION] = content_location
    headers[HttpHeader.PREFERENCE_APPLIED] = PreferToken.RETURN_REPRESENTATION
    media_type, charset = _split_media_type(meta.content_type)
    return web.Response(
        status=status,
        body=body,
        content_type=media_type,
        charset=charset,
        headers=headers,
    )


async def mutation_response(
    request: web.Request,
    ctx: WebDavContext,
    path: ResourcePath,
    meta: ResourceMeta,
    *,
    created: bool,
    extra_headers: Mapping[str, str] | None = None,
) -> web.Response:
    """Return a 201/200 representation response if requested, else 201/204 with ETag."""
    if parse_prefer_header(
        request
    ).return_mode == "representation" and await has_any_privilege(
        request, ctx, path.canonical, (_READ_PRIV,)
    ):
        return await representation_response(
            ctx.store,
            path,
            meta,
            status=201 if created else 200,
            extra_headers=extra_headers,
            base_path=ctx.base_path,
        )
    headers: dict[str, str] = dict(extra_headers) if extra_headers else {}
    headers[HttpHeader.ETAG] = format_etag(meta.etag)
    return web.Response(status=201 if created else 204, headers=headers)


async def evaluate_preconditions_with_prefer(
    request: web.Request,
    ctx: WebDavContext,
    path: ResourcePath,
    existing: ResourceMeta | None,
) -> None:
    """Evaluate conditional headers, returning the current entity on 412 when requested (RFC 8144 §3.2)."""
    try:
        evaluate_preconditions(request, existing)
    except DavHttpError as err:
        if (
            err.status == 412
            and existing is not None
            and parse_prefer_header(request).return_mode == "representation"
            and await has_any_privilege(request, ctx, path.canonical, (_READ_PRIV,))
        ):
            body = await _read_resource_bytes(ctx.store, path)
            content_location = encode_href_path(
                prefix_wire_href(path.canonical, ctx.base_path)
            )
            media_type, charset = _split_media_type(existing.content_type)
            raise DavHttpError(
                412,
                body=body,
                content_type=media_type,
                charset=charset,
                headers={
                    HttpHeader.ETAG: format_etag(existing.etag),
                    HttpHeader.CONTENT_LOCATION: content_location,
                    HttpHeader.PREFERENCE_APPLIED: PreferToken.RETURN_REPRESENTATION,
                },
            ) from err
        raise
