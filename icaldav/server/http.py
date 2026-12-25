"""Shared HTTP utilities for CalDAV/WebDAV server handlers.

Centralizes typed HTTP/DAV errors and translation middleware, XML/error
responses, Depth/Destination/Overwrite header parsing, same-origin URL
validation, HTTP ETag precondition evaluation, bounded streaming body reads,
and path extraction.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from urllib.parse import SplitResult, urlsplit

from aiohttp import web
from aiohttp.typedefs import Handler, Middleware
from multidict import CIMultiDict, MultiMapping

from icaldav.engine.acl import normalized_origin
from icaldav.engine.collections import list_descendant_collections
from icaldav.engine.models import ReportMultiStatus, WebDavMultiStatus
from icaldav.protocol import decode_wire_path_segments
from icaldav.store.types import (
    CalendarResource,
    CollectionKind,
    CollectionPath,
    LocalStore,
    ResourcePath,
)
from icaldav.xml.codec import format_etag
from icaldav.xml.error import build_dav_error_xml
from icaldav.xml.namespaces import CALDAV, CalDavProp
from icaldav.xml.propfind import build_propfind_response_xml
from icaldav.xml.report import build_report_response

_VALID_DEPTHS: frozenset[str] = frozenset({"0", "1", "infinity"})
_READ_CHUNK_SIZE = 65536


class DavHttpError(Exception):
    """Typed HTTP/WebDAV error translated into an HTTP response by router middleware."""

    def __init__(
        self,
        status: int,
        text: str | None = None,
        *,
        body: bytes | None = None,
        content_type: str = "text/plain",
        charset: str = "utf-8",
        headers: Mapping[str, str] | MultiMapping[str] | None = None,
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

    @classmethod
    def from_dav_error(
        cls,
        ns: str,
        condition: str,
        *,
        status: int = 403,
        href: str | None = None,
    ) -> DavHttpError:
        """Build a WebDAV/CalDAV `<D:error>` XML exception (RFC 4918 §16)."""
        return cls(
            status,
            body=build_dav_error_xml(ns, condition, href=href),
            content_type="application/xml",
        )

    def with_header(self, name: str, value: str) -> DavHttpError:
        """Attach `name: value` to this error's response headers and return `self`."""
        self.headers[name] = value
        return self

    def to_response(self) -> web.Response:
        """Serialize this error into an aiohttp Response."""
        headers = self.headers or None
        if self.body is not None:
            return web.Response(
                status=self.status,
                body=self.body,
                content_type=self.content_type,
                charset=self.charset,
                headers=headers,
            )
        return web.Response(
            status=self.status,
            text=self.text,
            content_type=self.content_type,
            charset=self.charset,
            headers=headers,
        )


def create_error_middleware() -> Middleware:
    """Create an aiohttp middleware translating `DavHttpError` into HTTP responses."""

    @web.middleware
    async def _error_middleware(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        try:
            return await handler(request)
        except DavHttpError as err:
            return err.to_response()

    return _error_middleware


def xml_response(
    body: bytes,
    status: int = 207,
    *,
    headers: dict[str, str] | None = None,
) -> web.Response:
    """Build an application/xml UTF-8 aiohttp Response."""
    return web.Response(
        status=status,
        body=body,
        content_type="application/xml",
        charset="utf-8",
        headers=headers,
    )


def multistatus_response(ms: WebDavMultiStatus) -> web.Response:
    """Serialize a `WebDavMultiStatus` into a 207 application/xml response."""
    return xml_response(build_propfind_response_xml(ms))


def report_response(ms: ReportMultiStatus) -> web.Response:
    """Serialize a `ReportMultiStatus` into a 207 application/xml response."""
    return xml_response(build_report_response(ms))


def dav_error_response(
    ns: str,
    condition: str,
    *,
    status: int = 403,
    href: str | None = None,
) -> web.Response:
    """Build a WebDAV/CalDAV `<D:error>` XML response (RFC 4918 §16)."""
    return DavHttpError.from_dav_error(
        ns, condition, status=status, href=href
    ).to_response()


@dataclass(frozen=True)
class RequestTarget:
    """Classified WebDAV target extracted from a routed request path."""

    collection_id: str
    resource_id: str = ""
    is_collection: bool = False
    collection_kind: CollectionKind | None = None


REQUEST_TARGET_KEY: web.RequestKey[RequestTarget] = web.RequestKey(
    "request_target", RequestTarget
)
REQUEST_SEGMENTS_KEY: web.RequestKey[tuple[str, ...]] = web.RequestKey(
    "request_segments", tuple
)


def get_request_target(request: web.Request) -> RequestTarget:
    """Return the classified `RequestTarget` attached to `request` by `CalDavRouter`."""
    return request[REQUEST_TARGET_KEY]


def get_request_segments(request: web.Request) -> tuple[str, ...]:
    """Return validated, single-decoded path segments attached by path middleware."""
    segments = request.get(REQUEST_SEGMENTS_KEY)
    if segments is not None:
        return segments
    parsed = parse_request_segments(request.raw_path)
    if parsed is None:
        raise DavHttpError(400, "Bad Request: Invalid path")
    return tuple(parsed)


_INVALID_PATH_CACHE_CONTROL: dict[str, str] = {
    "MKCOL": "no-store",
    "COPY": "no-store",
    "MOVE": "no-store",
    "MKCALENDAR": "no-cache",
    "LOCK": "no-cache",
    "UNLOCK": "no-cache",
}


def create_path_validation_middleware() -> Middleware:
    """Validate and single-decode `request.raw_path` once before any matched handler runs."""

    @web.middleware
    async def _path_middleware(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        if isinstance(request.match_info.http_exception, web.HTTPException):
            return await handler(request)
        if request.method == "OPTIONS" and request.raw_path == "*":
            request[REQUEST_SEGMENTS_KEY] = ()
            return await handler(request)
        segments = parse_request_segments(request.raw_path)
        if segments is None:
            cache_control = _INVALID_PATH_CACHE_CONTROL.get(request.method)
            headers = {"Cache-Control": cache_control} if cache_control else None
            raise DavHttpError(400, "Bad Request: Invalid path", headers=headers)
        request[REQUEST_SEGMENTS_KEY] = tuple(segments)
        return await handler(request)

    return _path_middleware


def parent_collection(coll: CollectionPath) -> CollectionPath:
    """Return the immediate parent `CollectionPath` of `coll` (returning `/` for top-level)."""
    parent_str = coll.canonical.rsplit("/", 1)[0]
    return CollectionPath(path=parent_str or "/")


def collection_ancestors(coll: CollectionPath) -> list[CollectionPath]:
    """Return non-root ancestor collections of `coll` from shallowest to deepest."""
    if coll.canonical == "/":
        return []
    parts = coll.canonical.lstrip("/").split("/")[:-1]
    ancestors: list[CollectionPath] = []
    prefix = ""
    for part in parts:
        prefix = f"{prefix}/{part}"
        ancestors.append(CollectionPath(path=prefix))
    return ancestors


def parse_request_segments(raw_path: str) -> list[str] | None:
    """Validate and single-decode raw URL path segments for general router dispatch.

    Rejects empty interior segments (`//`), dot-segments (`.`/`..`, raw or
    percent-encoded), invalid UTF-8 escapes, decoded `/` or `\\`, and control
    characters while preserving `?` and `%` for resource filenames.
    """
    return decode_wire_path_segments(raw_path)


def is_valid_collection_segment(decoded: str) -> bool:
    """Return True iff a decoded segment is valid as a collection path segment."""
    return decoded == decoded.strip() and not any(ch in "#?%" for ch in decoded)


def parse_collection_segments(raw_path: str) -> list[str] | None:
    """Validate and decode raw collection path segments before normalization.

    Rejects empty interior segments (`//`), dot-segments (`.`/`..`, raw or
    percent-encoded), invalid UTF-8 escapes, literal or encoded `/`, `\\`, `#`,
    `?`, `%`, control chars, and segments with leading/trailing whitespace.
    """
    segments = parse_request_segments(raw_path)
    if segments is None or not all(is_valid_collection_segment(s) for s in segments):
        return None
    return segments


def collection_path(request: web.Request) -> CollectionPath:
    """Extract `collection_id` from the routed `RequestTarget` without double-decoding."""
    return CollectionPath(path=f"/{get_request_target(request).collection_id}")


def resource_path(request: web.Request) -> ResourcePath:
    """Extract `collection_id`/`resource_id` from the routed `RequestTarget` without double-decoding."""
    target = get_request_target(request)
    return ResourcePath(path=f"/{target.collection_id}/{target.resource_id}")


def parse_depth_header(
    request: web.Request,
    *,
    default: str = "0",
    allowed: frozenset[str] = _VALID_DEPTHS,
) -> str:
    """Parse and validate an optional HTTP Depth header ('0', '1', or 'infinity')."""
    depths = request.headers.getall("Depth", [])
    if len(depths) > 1:
        raise DavHttpError(400, "Duplicate Depth headers")
    depth = depths[0].strip().lower() if depths else default
    if depth not in allowed:
        raise DavHttpError(400, f"Invalid Depth header: {depth!r}")
    return depth


def request_origin(request: web.Request) -> tuple[str, str, int] | None:
    """Return normalized `(scheme, host, port)` for `request`, or None if port is unknown."""
    return normalized_origin(request.url.scheme, request.url.host, request.url.port)


def same_origin(request: web.Request, parsed: SplitResult) -> bool:
    """Return True iff `parsed` absolute URL matches `request` scheme, host, and port."""
    try:
        parsed_port = parsed.port
    except ValueError:
        return False
    req_orig = request_origin(request)
    return (
        req_orig is not None
        and normalized_origin(parsed.scheme, parsed.hostname, parsed_port) == req_orig
    )


def _split_single_etag_header(value: str) -> list[str]:
    """Split a single ETag header value on unquoted commas (RFC 9110 §8.8.3)."""
    tags: list[str] = []
    start = 0
    in_quotes = False
    for idx, ch in enumerate(value):
        if ch == '"':
            # RFC 9110 etagc forbids '"' and has no backslash escape mechanism.
            in_quotes = not in_quotes
        elif ch == "," and not in_quotes:
            if token := value[start:idx].strip():
                tags.append(token)
            start = idx + 1
    if token := value[start:].strip():
        tags.append(token)
    return tags


def _parse_header_tags(request: web.Request, name: str) -> list[str] | None:
    """Combine all values of an ETag-list HTTP header without splitting inside quotes."""
    values = request.headers.getall(name, [])
    if not values:
        return None
    # Parse each header line separately so an unclosed quote cannot swallow later lines.
    tags: list[str] = []
    for value in values:
        tags.extend(_split_single_etag_header(value))
    return tags


def _parse_weak_etag(tag: str) -> str | None:
    """Return the unquoted opaque-tag iff `tag` is a valid strong or weak ETag (RFC 9110 §8.8.3)."""
    cleaned = tag.strip()
    # Keep no whitespace between case-sensitive W/ and the opening quote.
    body = cleaned[2:] if cleaned.startswith("W/") else cleaned
    if len(body) >= 2 and body[0] == '"' and body[-1] == '"' and '"' not in body[1:-1]:
        return body[1:-1]
    return None


def _parse_strong_etag(tag: str) -> str | None:
    """Return the unquoted opaque-tag iff `tag` is a syntactically valid strong ETag."""
    cleaned = tag.strip()
    if cleaned.startswith("W/"):
        return None
    return _parse_weak_etag(cleaned)


def _check_if_match(tags: Sequence[str], existing: CalendarResource | None) -> None:
    if existing is None:
        raise DavHttpError(412, "Precondition Failed: Resource does not exist")
    if tags == ["*"]:
        return

    # RFC 9110 §13.1.1 & §8.8.3.2: If-Match MUST use strong comparison;
    # weak ETags (W/...) and unquoted/malformed tags never match.
    if existing.etag.strip().startswith("W/"):
        raise DavHttpError(412, "Precondition Failed: Weak ETag")
    existing_clean = existing.etag.strip().strip('"')
    strong_tags = {s for t in tags if (s := _parse_strong_etag(t)) is not None}
    if existing_clean not in strong_tags:
        raise DavHttpError(412, "Precondition Failed: ETag mismatch")


def _if_none_match_matches(tags: Sequence[str], existing: CalendarResource) -> bool:
    """Return True iff `If-None-Match` tags match `existing` under weak comparison."""
    if tags == ["*"]:
        return True
    if "*" in tags:
        return False
    existing_tag = _parse_weak_etag(format_etag(existing.etag))
    return existing_tag in {s for t in tags if (s := _parse_weak_etag(t)) is not None}


def _check_if_none_match(
    tags: Sequence[str], existing: CalendarResource | None
) -> None:
    if existing is None or not _if_none_match_matches(tags, existing):
        return
    if tags == ["*"]:
        raise DavHttpError(412, "Precondition Failed: Resource already exists")
    raise DavHttpError(412, "Precondition Failed: ETag match")


def evaluate_if_match(request: web.Request, existing: CalendarResource | None) -> None:
    """Evaluate HTTP If-Match precondition (RFC 9110 §13.1.1)."""
    if (if_match_tags := _parse_header_tags(request, "If-Match")) is not None:
        _check_if_match(if_match_tags, existing)


def if_none_match_matches(request: web.Request, existing: CalendarResource) -> bool:
    """Return True iff an HTTP If-None-Match header matches `existing` (RFC 9110 §13.1.2)."""
    tags = _parse_header_tags(request, "If-None-Match")
    return tags is not None and _if_none_match_matches(tags, existing)


def evaluate_preconditions(
    request: web.Request, existing: CalendarResource | None
) -> None:
    """Evaluate HTTP If-Match and If-None-Match preconditions (RFC 9110 §13.1)."""
    evaluate_if_match(request, existing)
    if (if_none_match_tags := _parse_header_tags(request, "If-None-Match")) is not None:
        _check_if_none_match(if_none_match_tags, existing)


async def evaluate_collection_preconditions(
    request: web.Request,
    store: LocalStore,
    coll: CollectionPath,
    *,
    exists: bool,
    check_member_etags: bool = True,
) -> None:
    """Evaluate HTTP If-Match and If-None-Match preconditions for a collection.

    Collections do not expose a collection-level ETag, so only a sole `If-Match: *`
    passes for an existing collection while specific or compound tags fail closed
    with 412. `If-None-Match` rejects `*` on existing collections and, when
    `check_member_etags` is True, any tag matching a member resource ETag.
    """
    if_match_tags = _parse_header_tags(request, "If-Match")
    if if_match_tags is not None and (not exists or if_match_tags != ["*"]):
        raise DavHttpError(412, "Precondition Failed: Collection precondition failed")
    if_none_match_tags = _parse_header_tags(request, "If-None-Match")
    if if_none_match_tags is None or not exists:
        return
    if if_none_match_tags == ["*"]:
        raise DavHttpError(412, "Precondition Failed: Collection already exists")
    if not check_member_etags or "*" in if_none_match_tags:
        return
    parsed_tags = {
        s for t in if_none_match_tags if (s := _parse_weak_etag(t)) is not None
    }
    if not parsed_tags:
        return
    # RFC 4918 §9.6.1: apply DELETE preconditions to every resource in the subtree.
    subtree_colls = [coll, *(await list_descendant_collections(store, coll))]
    for target_coll in subtree_colls:
        member_etags = (await store.get_etags(target_coll)).values()
        if any(
            _parse_weak_etag(format_etag(etag)) in parsed_tags for etag in member_etags
        ):
            raise DavHttpError(412, "Precondition Failed: Member ETag match")


def has_dot_or_encoded_slash(path: str) -> bool:
    """Return True if any segment is invalid UTF-8, '.', '..', or contains '/', '\\', or control chars."""
    return decode_wire_path_segments(path, allow_empty=True) is None


def _validate_absolute_origin(request: web.Request, parsed: SplitResult) -> None:
    """Validate that an absolute URI has a valid host/port matching `request` origin."""
    if not parsed.netloc or not parsed.hostname:
        raise DavHttpError(400, "Bad Request: Invalid absolute URI")
    try:
        _ = parsed.port
    except ValueError as err:
        raise DavHttpError(400, "Bad Request: Invalid URI port") from err
    if not same_origin(request, parsed):
        raise DavHttpError(502, "Bad Gateway: Cross-origin URI rejected")


def validate_same_origin_url(request: web.Request, raw_uri: str) -> SplitResult:
    """Parse and validate a path-absolute or same-origin absolute URI (RFC 4918 §10.3).

    Raises `DavHttpError(400)` for malformed, relative, query/fragment, userinfo,
    or dot-segment URIs, and `DavHttpError(502)` for valid cross-origin absolute URIs.
    """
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
    if has_dot_or_encoded_slash(parsed.path):
        raise DavHttpError(400, "Bad Request: URI must not contain dot-segments")
    return parsed


def resolve_same_origin_path(request: web.Request, raw_uri: str) -> str | None:
    """Return the raw percent-encoded path for a valid same-origin URI, or None."""
    try:
        parsed = validate_same_origin_url(request, raw_uri)
    except DavHttpError:
        return None
    return parsed.path if parsed.path.startswith("/") else None


def parse_destination_path(request: web.Request) -> ResourcePath:
    """Parse and validate the RFC 4918 §8.3/§10.3 Destination header into a ResourcePath."""
    dest_headers = request.headers.getall("Destination", [])
    if len(dest_headers) != 1 or not (raw_dest := dest_headers[0].strip()):
        raise DavHttpError(400, "Bad Request: Missing or duplicate Destination header")
    parsed = validate_same_origin_url(request, raw_dest)
    segments = parse_request_segments(parsed.path)
    if not segments:
        raise DavHttpError(400, "Bad Request: Destination cannot be root collection")
    if not all(is_valid_collection_segment(seg) for seg in segments[:-1]):
        raise DavHttpError(400, "Bad Request: Invalid Destination path")
    return ResourcePath(path=f"/{'/'.join(segments)}")


def parse_overwrite_header(request: web.Request) -> bool:
    """Parse RFC 4918 §10.6 Overwrite header (default 'T')."""
    overwrite_headers = request.headers.getall("Overwrite", [])
    if len(overwrite_headers) > 1:
        raise DavHttpError(400, "Bad Request: Duplicate Overwrite header")
    overwrite_hdr = overwrite_headers[0].strip().upper() if overwrite_headers else "T"
    if overwrite_hdr == "T":
        return True
    if overwrite_hdr == "F":
        return False
    raise DavHttpError(400, "Bad Request: Invalid Overwrite header value")


def parse_destination_and_overwrite(request: web.Request) -> tuple[ResourcePath, bool]:
    """Parse and validate Destination and Overwrite HTTP headers for COPY and MOVE."""
    return parse_destination_path(request), parse_overwrite_header(request)


def max_resource_size_error() -> DavHttpError:
    """Return RFC 4791 §5.3.2.1 403 Forbidden `<D:error><C:max-resource-size/></D:error>`."""
    return DavHttpError.from_dav_error(CALDAV, CalDavProp.MAX_RESOURCE_SIZE)


async def read_bounded_body(
    request: web.Request,
    max_resource_size: int | None,
) -> bytes:
    """Read a request body enforcing `max_resource_size` without aiohttp 413 truncation."""
    if max_resource_size is None:
        chunks: list[bytes] = []
        while chunk := await request.content.read(_READ_CHUNK_SIZE):
            chunks.append(chunk)
        return b"".join(chunks)

    content_encoding = request.headers.get("Content-Encoding", "").strip().lower()
    if (
        content_encoding in ("", "identity")
        and request.content_length is not None
        and request.content_length > max_resource_size
    ):
        raise max_resource_size_error()

    chunks = []
    total = 0
    while True:
        remaining = max_resource_size + 1 - total
        chunk = await request.content.read(min(_READ_CHUNK_SIZE, remaining))
        if not chunk:
            break
        total += len(chunk)
        if total > max_resource_size:
            raise max_resource_size_error()
        chunks.append(chunk)
    return b"".join(chunks)
