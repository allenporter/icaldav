"""Shared HTTP utilities for the self-contained WebDAV server layer.

Centralizes typed HTTP/DAV errors and translation middleware, XML responses,
Depth/Destination/Overwrite header parsing, same-origin URI validation, ETag
precondition checks against lightweight metadata, streaming upload bounding,
and safe single-decoded path extraction.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from urllib.parse import SplitResult, urlsplit

from aiohttp import web
from aiohttp.typedefs import Handler, Middleware
from multidict import CIMultiDict, MultiMapping

from icaldav.webdav.engine.acl import normalized_origin
from icaldav.webdav.engine.models import PropfindRequest, WebDavMultiStatus
from icaldav.webdav.engine.paths import strip_base_path_segments
from icaldav.webdav.protocol import (
    Depth,
    HttpHeader,
    HttpMethod,
    MediaType,
    Overwrite,
    decode_wire_path_segments,
    format_etag,
)
from icaldav.webdav.server.conditional_dates import (
    is_unmodified_since_violated,
)
from icaldav.webdav.store.protocols import WebDavStore
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    ResourceMeta,
    ResourcePath,
    parent_collection,
)
from icaldav.webdav.xml.error import build_dav_error_xml
from icaldav.webdav.xml.propfind import PropertyBuilder, build_propfind_response_xml

_VALID_DEPTHS: frozenset[Depth] = frozenset({Depth.ZERO, Depth.ONE, Depth.INFINITY})
DEFAULT_MAX_XML_REQUEST_SIZE = 1024 * 1024  # 1 MiB for XML control bodies


class DavHttpError(Exception):
    """Typed HTTP/WebDAV error translated into an HTTP response by router middleware."""

    def __init__(
        self,
        status: int,
        text: str | None = None,
        *,
        body: bytes | None = None,
        content_type: str = MediaType.TEXT_PLAIN,
        charset: str = "utf-8",
        headers: Mapping[str, str] | MultiMapping[str] | None = None,
        _dav_error: tuple[str, str, str | None] | None = None,
    ) -> None:
        if body is not None and text is not None:
            raise ValueError("Cannot specify both body and text on DavHttpError")
        super().__init__(text or f"HTTP {status}")
        self.status = status
        self.text = text
        self.body = body
        self.content_type = content_type
        self.charset = charset
        self.headers: CIMultiDict[str] = (
            CIMultiDict(headers) if headers else CIMultiDict()
        )
        self._dav_error = _dav_error

    @classmethod
    def from_dav_error(
        cls,
        ns: str,
        condition: str,
        *,
        status: int = 403,
        href: str | None = None,
        base_path: str = "",
    ) -> DavHttpError:
        """Build a WebDAV `<D:error>` XML exception (RFC 4918 §16)."""
        return cls(
            status,
            body=build_dav_error_xml(ns, condition, href=href, base_path=base_path),
            content_type=MediaType.XML,
            _dav_error=(ns, condition, href),
        )

    def with_header(self, name: str, value: str) -> DavHttpError:
        """Attach `name: value` to this error's response headers and return `self`."""
        self.headers[name] = value
        return self

    def to_response(self, *, base_path: str = "") -> web.Response:
        """Serialize this error into an aiohttp Response."""
        headers = self.headers or None
        body = (
            build_dav_error_xml(
                *self._dav_error[:2], href=self._dav_error[2], base_path=base_path
            )
            if self._dav_error is not None
            and self._dav_error[2] is not None
            and base_path
            else self.body
        )
        return web.Response(
            status=self.status,
            body=body,
            text=None if body is not None else self.text,
            content_type=self.content_type,
            charset=self.charset,
            headers=headers,
        )


type DomainErrorMapper = Callable[[Exception, str], web.Response]


def _find_error_mapper(
    mappers: Mapping[type[Exception], DomainErrorMapper],
    exc_type: type[Exception],
) -> DomainErrorMapper | None:
    for cls in exc_type.__mro__:
        if issubclass(cls, Exception) and (mapper := mappers.get(cls)):
            return mapper
    return None


def create_error_middleware(
    *,
    base_path: str = "",
    error_mappers: Mapping[type[Exception], DomainErrorMapper] | None = None,
) -> Middleware:
    """Translate `DavHttpError` and mapped domain errors to HTTP responses and stamp `Cache-Control`."""
    mappers = error_mappers or {}

    @web.middleware
    async def _error_middleware(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        cache_control = _NON_CACHEABLE_CACHE_CONTROL.get(request.method)
        try:
            response = await handler(request)
        except DavHttpError as err:
            response = err.to_response(base_path=base_path)
        except web.HTTPException as err:
            if cache_control is not None:
                err.headers.setdefault(HttpHeader.CACHE_CONTROL, cache_control)
            raise
        except Exception as err:
            if (mapper := _find_error_mapper(mappers, type(err))) is None:
                raise
            response = mapper(err, base_path)
        if cache_control is not None:
            response.headers.setdefault(HttpHeader.CACHE_CONTROL, cache_control)
        return response

    return _error_middleware


def xml_response(
    body: bytes,
    status: int = 207,
    *,
    headers: Mapping[str, str] | None = None,
) -> web.Response:
    """Build an `application/xml; charset=utf-8` aiohttp Response."""
    return web.Response(
        status=status,
        body=body,
        content_type=MediaType.XML,
        charset="utf-8",
        headers=headers,
    )


def multistatus_response(
    ms: WebDavMultiStatus,
    *,
    extra_property_builder: PropertyBuilder | None = None,
    extra_resource_types: Mapping[str, str] | None = None,
    base_path: str = "",
) -> web.Response:
    """Serialize a `WebDavMultiStatus` into a 207 `application/xml` response."""
    return xml_response(
        build_propfind_response_xml(
            ms,
            extra_property_builder=extra_property_builder,
            extra_resource_types=extra_resource_types,
            base_path=base_path,
        )
    )


def dav_error_response(
    ns: str,
    condition: str,
    *,
    status: int = 403,
    href: str | None = None,
    base_path: str = "",
) -> web.Response:
    """Build a WebDAV `<D:error>` XML response (RFC 4918 §16)."""
    return DavHttpError.from_dav_error(
        ns, condition, status=status, href=href, base_path=base_path
    ).to_response()


@dataclass(frozen=True)
class RequestTarget:
    """Classified WebDAV target derived from validated, single-decoded segments."""

    segments: tuple[str, ...]
    is_collection: bool
    has_trailing_slash: bool = False
    is_principal: bool = False

    @property
    def canonical(self) -> str:
        """Return canonical no-trailing-slash decoded path (or `'/'`)."""
        return f"/{'/'.join(self.segments)}" if self.segments else "/"

    @property
    def href(self) -> str:
        """Return canonical decoded href (trailing slash for collections/principals)."""
        base = self.canonical
        return f"{base}/" if self.segments and not self.is_leaf else base

    @property
    def collection_path(self) -> CollectionPath:
        """Return this target's `CollectionPath` (or parent collection for resources)."""
        if self.is_collection:
            return CollectionPath(path=self.canonical)
        return ResourcePath(path=self.canonical).collection_path

    @property
    def is_leaf(self) -> bool:
        """Return `True` iff this target is a non-collection, non-principal leaf resource."""
        return bool(self.segments) and not self.is_collection and not self.is_principal

    @property
    def resource_path(self) -> ResourcePath:
        """Return this target's `ResourcePath`."""
        return ResourcePath(path=self.canonical)


REQUEST_TARGET_KEY: web.RequestKey[RequestTarget] = web.RequestKey(
    "webdav_request_target", RequestTarget
)
REQUEST_SEGMENTS_KEY: web.RequestKey[tuple[str, ...]] = web.RequestKey(
    "webdav_request_segments", tuple
)
REQUEST_PROPFIND_KEY: web.RequestKey[PropfindRequest] = web.RequestKey(
    "webdav_request_propfind", PropfindRequest
)


def get_request_target(request: web.Request) -> RequestTarget:
    """Return the classified `RequestTarget` attached to `request` by `WebDavRouter`."""
    return request[REQUEST_TARGET_KEY]


def get_request_segments(request: web.Request) -> tuple[str, ...]:
    """Return validated, single-decoded path segments attached by path middleware."""
    segments = request.get(REQUEST_SEGMENTS_KEY)
    if segments is not None:
        return segments
    parsed = decode_wire_path_segments(request.raw_path)
    if parsed is None:
        raise DavHttpError(400, "Bad Request: Invalid path")
    return tuple(parsed)


# RFC 4918 §9.2/§9.3/§9.8-§9.11 and RFC 4791 §5.3.1: responses MUST NOT be cached.
_NON_CACHEABLE_CACHE_CONTROL: dict[str, str] = {
    HttpMethod.MKCOL: "no-store",
    HttpMethod.MKCALENDAR: "no-cache",
    HttpMethod.COPY: "no-store",
    HttpMethod.MOVE: "no-store",
    HttpMethod.LOCK: "no-cache",
    HttpMethod.UNLOCK: "no-cache",
    HttpMethod.PROPPATCH: "no-cache",
}


def create_path_validation_middleware(
    *,
    base_path: str = "",
    options_handler: Handler,
) -> Middleware:
    """Validate, single-decode, and strip `base_path` from `request.raw_path`.

    `options_handler` handles RFC 9110 `OPTIONS *` directly before aiohttp's
    `HTTPNotFound` short-circuit. Middleware registered *before* this middleware
    (error and auth) still runs, while middleware appended *after* it is
    bypassed for `OPTIONS *`.
    """

    @web.middleware
    async def _path_middleware(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        # Handle RFC 9110 OPTIONS * before aiohttp's HTTPNotFound short-circuit.
        if request.method == HttpMethod.OPTIONS and request.raw_path == "*":
            request[REQUEST_SEGMENTS_KEY] = ()
            return await options_handler(request)
        if isinstance(request.match_info.http_exception, web.HTTPException):
            return await handler(request)
        segments = decode_wire_path_segments(request.raw_path)
        if segments is None:
            cache_control = _NON_CACHEABLE_CACHE_CONTROL.get(request.method)
            headers: dict[str, str] | None = (
                {HttpHeader.CACHE_CONTROL: cache_control} if cache_control else None
            )
            raise DavHttpError(400, "Bad Request: Invalid path", headers=headers)
        stripped = strip_base_path_segments(segments, base_path)
        if stripped is None:
            raise DavHttpError(404, "Not Found")
        request[REQUEST_SEGMENTS_KEY] = tuple(stripped)
        return await handler(request)

    return _path_middleware


def parse_depth_header(
    request: web.Request,
    *,
    default: Depth = Depth.ZERO,
    allowed: frozenset[Depth] = _VALID_DEPTHS,
) -> Depth:
    """Parse and validate an optional HTTP `Depth` header."""
    depths = request.headers.getall(HttpHeader.DEPTH, [])
    if len(depths) > 1:
        raise DavHttpError(400, "Duplicate Depth headers")
    raw_depth = depths[0].strip().lower() if depths else default
    if raw_depth not in allowed:
        raise DavHttpError(400, f"Invalid Depth header: {raw_depth!r}")
    return Depth(raw_depth)


def request_origin(request: web.Request) -> tuple[str, str, int] | None:
    """Return normalized `(scheme, host, port)` for `request`, or `None`."""
    return normalized_origin(request.url.scheme, request.url.host, request.url.port)


def same_origin(request: web.Request, parsed: SplitResult) -> bool:
    """Return `True` iff `parsed` matches `request` scheme, host, and port."""
    try:
        parsed_port = parsed.port
    except ValueError:
        return False
    req_orig = request_origin(request)
    return (
        req_orig is not None
        and normalized_origin(parsed.scheme, parsed.hostname, parsed_port) == req_orig
    )


def _validate_absolute_origin(request: web.Request, parsed: SplitResult) -> None:
    if not parsed.netloc or not parsed.hostname:
        raise DavHttpError(400, "Bad Request: Invalid absolute URI")
    try:
        _ = parsed.port
    except ValueError as err:
        raise DavHttpError(400, "Bad Request: Invalid URI port") from err
    if not same_origin(request, parsed):
        raise DavHttpError(502, "Bad Gateway: Cross-origin URI rejected")


def validate_same_origin_url(request: web.Request, raw_uri: str) -> SplitResult:
    """Validate a path-absolute or same-origin absolute URI (RFC 4918 §10.3)."""
    if (
        "#" in raw_uri
        or "?" in raw_uri
        or any(ord(c) < 0x21 or ord(c) >= 0x7F for c in raw_uri)
    ):
        raise DavHttpError(400, "Bad Request: Invalid URI")
    try:
        parsed = urlsplit(raw_uri)
    except ValueError as err:
        raise DavHttpError(400, "Bad Request: Invalid URI") from err
    if (
        parsed.query
        or parsed.fragment
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise DavHttpError(400, "Bad Request: Invalid URI components")
    if parsed.scheme:
        _validate_absolute_origin(request, parsed)
    elif parsed.netloc or not parsed.path.startswith("/"):
        raise DavHttpError(
            400, "Bad Request: URI must be absolute-URI or path-absolute"
        )
    if decode_wire_path_segments(parsed.path, allow_empty=True) is None:
        raise DavHttpError(400, "Bad Request: URI must not contain dot-segments")
    return parsed


def resolve_same_origin_path(request: web.Request, raw_uri: str) -> str | None:
    """Return the raw percent-encoded path for a valid same-origin URI, or `None`."""
    try:
        parsed = validate_same_origin_url(request, raw_uri)
    except DavHttpError:
        return None
    return parsed.path if parsed.path.startswith("/") else None


def resolve_canonical_uri_path(
    request: web.Request,
    raw_uri: str,
    *,
    base_path: str = "",
    cross_origin_status: int = 502,
) -> tuple[str, bool]:
    """Validate a same-origin URI, strip `base_path`, and return `(canonical_path, trailing_slash)`."""
    try:
        split = validate_same_origin_url(request, raw_uri)
    except DavHttpError as err:
        if err.status == 502 and cross_origin_status != 502:
            raise DavHttpError(
                cross_origin_status, "Bad Request: Cross-origin URI rejected"
            ) from err
        raise
    decoded = decode_wire_path_segments(split.path, allow_empty=True)
    assert decoded is not None
    stripped = strip_base_path_segments(decoded, base_path)
    if stripped is None:
        raise DavHttpError(cross_origin_status, "Cross-prefix URI rejected")
    return (f"/{'/'.join(stripped)}" if stripped else "/"), split.path.endswith("/")


def parse_destination_segments(
    request: web.Request, *, base_path: str = ""
) -> list[str]:
    """Parse and validate the RFC 4918 §10.3 `Destination` header into canonical segments."""
    dest_headers = request.headers.getall(HttpHeader.DESTINATION, [])
    if len(dest_headers) != 1 or not (raw_dest := dest_headers[0].strip()):
        raise DavHttpError(400, "Bad Request: Missing or duplicate Destination header")
    parsed = validate_same_origin_url(request, raw_dest)
    segments = decode_wire_path_segments(parsed.path)
    if segments is None:
        raise DavHttpError(400, "Bad Request: Invalid Destination path")
    stripped = strip_base_path_segments(segments, base_path)
    if stripped is None:
        raise DavHttpError(502, "Bad Gateway: Cross-prefix Destination rejected")
    return stripped


def parse_overwrite_header(request: web.Request) -> bool:
    """Parse RFC 4918 §10.6 `Overwrite` header (default `True`)."""
    headers = request.headers.getall(HttpHeader.OVERWRITE, [])
    if len(headers) > 1:
        raise DavHttpError(400, "Bad Request: Duplicate Overwrite header")
    value = headers[0].strip().upper() if headers else Overwrite.TRUE
    if value in (Overwrite.TRUE, Overwrite.FALSE):
        return value == Overwrite.TRUE
    raise DavHttpError(400, "Bad Request: Invalid Overwrite header value")


def parse_destination_and_overwrite(
    request: web.Request, *, base_path: str = ""
) -> tuple[list[str], bool]:
    """Parse and validate `Destination` segments and `Overwrite` flag."""
    return (
        parse_destination_segments(request, base_path=base_path),
        parse_overwrite_header(request),
    )


def _split_single_etag_header(value: str) -> list[str]:
    tags: list[str] = []
    start = 0
    in_quotes = False
    for idx, ch in enumerate(value):
        if ch == '"':
            in_quotes = not in_quotes
        elif ch == "," and not in_quotes:
            if token := value[start:idx].strip():
                tags.append(token)
            start = idx + 1
    if token := value[start:].strip():
        tags.append(token)
    return tags


def _parse_header_tags(request: web.Request, name: str) -> list[str] | None:
    values = request.headers.getall(name, [])
    if not values:
        return None
    return [tag for v in values for tag in _split_single_etag_header(v)]


def _parse_etag(tag: str, *, allow_weak: bool = True) -> str | None:
    cleaned = tag.strip()
    if cleaned.startswith("W/"):
        if not allow_weak:
            return None
        cleaned = cleaned[2:]
    if (
        len(cleaned) >= 2
        and cleaned[0] == '"'
        and cleaned[-1] == '"'
        and '"' not in cleaned[1:-1]
    ):
        return cleaned[1:-1]
    return None


def _check_if_match_etag(tags: Sequence[str], etag: str | None) -> None:
    if tags == ["*"]:
        return
    if etag is None or etag.strip().startswith("W/"):
        raise DavHttpError(412, "Precondition Failed: Weak or missing ETag")
    existing_clean = etag.strip().strip('"')
    strong_tags = {
        s for t in tags if (s := _parse_etag(t, allow_weak=False)) is not None
    }
    if existing_clean not in strong_tags:
        raise DavHttpError(412, "Precondition Failed: ETag mismatch")


def _etag_matches_weak(tags: Sequence[str], etag: str | None) -> bool:
    if tags == ["*"]:
        return True
    if "*" in tags or etag is None:
        return False
    existing_tag = _parse_etag(format_etag(etag))
    return existing_tag in {s for t in tags if (s := _parse_etag(t)) is not None}


def evaluate_if_match(
    request: web.Request,
    existing: ResourceMeta | CollectionMeta | None,
) -> None:
    """Evaluate HTTP `If-Match` precondition against lightweight metadata (RFC 9110 §13.1.1)."""
    tags = _parse_header_tags(request, HttpHeader.IF_MATCH)
    if tags is None:
        return
    if existing is None:
        raise DavHttpError(412, "Precondition Failed: Resource does not exist")
    _check_if_match_etag(tags, existing.etag)


def if_none_match_matches(
    request: web.Request,
    existing: ResourceMeta | CollectionMeta,
) -> bool:
    """Return `True` iff HTTP `If-None-Match` matches `existing` (RFC 9110 §13.1.2)."""
    tags = _parse_header_tags(request, HttpHeader.IF_NONE_MATCH)
    return tags is not None and _etag_matches_weak(tags, existing.etag)


def evaluate_if_unmodified_since(
    request: web.Request,
    existing: ResourceMeta | CollectionMeta | None,
) -> None:
    """Evaluate HTTP `If-Unmodified-Since` when `If-Match` is absent (RFC 9110 §13.1.4, §13.2.2)."""
    if is_unmodified_since_violated(request, existing):
        raise DavHttpError(
            412, "Precondition Failed: Resource modified since If-Unmodified-Since"
        )


def evaluate_preconditions(
    request: web.Request,
    existing: ResourceMeta | CollectionMeta | None,
) -> None:
    """Evaluate HTTP `If-Match`, `If-Unmodified-Since`, and `If-None-Match` (RFC 9110 §13.1, §13.2.2)."""
    evaluate_if_match(request, existing)
    evaluate_if_unmodified_since(request, existing)
    tags = _parse_header_tags(request, HttpHeader.IF_NONE_MATCH)
    if tags is None or existing is None:
        return
    if not _etag_matches_weak(tags, existing.etag):
        return
    if tags == ["*"]:
        raise DavHttpError(412, "Precondition Failed: Resource already exists")
    raise DavHttpError(412, "Precondition Failed: ETag match")


async def _subtree_matches_etags(
    store: WebDavStore,
    coll: CollectionPath,
    parsed_tags: set[str],
) -> bool:
    queue: list[CollectionPath] = [coll]
    while queue:
        current = queue.pop()
        for child in await store.list_children(current):
            if isinstance(child, CollectionMeta):
                queue.append(child.path)
            elif _parse_etag(format_etag(child.etag)) in parsed_tags:
                return True
    return False


async def _check_collection_if_none_match(
    request: web.Request,
    store: WebDavStore,
    coll: CollectionPath,
    meta: CollectionMeta,
    *,
    check_member_etags: bool,
) -> None:
    if_none_match_tags = _parse_header_tags(request, HttpHeader.IF_NONE_MATCH)
    if if_none_match_tags is None:
        return
    if if_none_match_tags == ["*"]:
        raise DavHttpError(412, "Precondition Failed: Collection already exists")
    if "*" in if_none_match_tags:
        return
    if meta.etag is not None and _etag_matches_weak(if_none_match_tags, meta.etag):
        raise DavHttpError(412, "Precondition Failed: Collection ETag match")
    if not check_member_etags:
        return
    parsed_tags = {s for t in if_none_match_tags if (s := _parse_etag(t)) is not None}
    if parsed_tags and await _subtree_matches_etags(store, coll, parsed_tags):
        raise DavHttpError(412, "Precondition Failed: Member ETag match")


async def evaluate_collection_preconditions(
    request: web.Request,
    store: WebDavStore,
    coll: CollectionPath,
    *,
    meta: CollectionMeta | None,
    check_member_etags: bool = True,
) -> None:
    """Evaluate `If-Match` and `If-None-Match` on a collection using lightweight metadata."""
    if_match_tags = _parse_header_tags(request, HttpHeader.IF_MATCH)
    if if_match_tags is not None:
        if meta is None:
            raise DavHttpError(412, "Precondition Failed: Collection does not exist")
        _check_if_match_etag(if_match_tags, meta.etag)
    if meta is not None:
        await _check_collection_if_none_match(
            request, store, coll, meta, check_member_etags=check_member_etags
        )


def collection_parent(coll: CollectionPath) -> CollectionPath:
    """Return the immediate parent `CollectionPath` (returning `'/'` for top-level)."""
    return parent_collection(coll)
