"""Shared HTTP utilities for CalDAV/WebDAV server handlers.

Centralizes XML/error responses, Depth/Destination/Overwrite header parsing,
same-origin checks, HTTP ETag precondition evaluation, bounded streaming body
reads, path extraction, and shared PROPPATCH execution.
"""

from urllib.parse import SplitResult, unquote, urlsplit

from aiohttp import web

from icaldav.engine.proppatch import (
    COLLECTION_ONLY_CALDAV_PROPERTIES,
    validate_calendar_collection_props,
    validate_proppatch_properties,
)
from icaldav.store.types import (
    CalendarResource,
    CollectionPath,
    LocalStore,
    ResourcePath,
)
from icaldav.xml.error import build_dav_error_xml
from icaldav.xml.namespaces import CALDAV, CalDavProp
from icaldav.xml.proppatch import (
    build_proppatch_response_xml,
    parse_proppatch_request,
)

_DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}
_VALID_DEPTHS: frozenset[str] = frozenset({"0", "1", "infinity"})
_READ_CHUNK_SIZE = 65536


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


def dav_error_response(
    ns: str,
    condition: str,
    *,
    status: int = 403,
    href: str | None = None,
) -> web.Response:
    """Build a WebDAV/CalDAV `<D:error>` XML response (RFC 4918 §16)."""
    return xml_response(build_dav_error_xml(ns, condition, href=href), status=status)


def collection_path(request: web.Request) -> CollectionPath:
    """Extract and parse `collection_id` from `request.match_info`."""
    return CollectionPath.parse(f"/{request.match_info['collection_id']}")


def resource_path(request: web.Request) -> ResourcePath:
    """Extract and parse `collection_id`/`resource_id` from `request.match_info`."""
    return ResourcePath.parse(
        f"/{request.match_info['collection_id']}/{request.match_info['resource_id']}"
    )


def parse_depth_header(
    request: web.Request,
    *,
    default: str = "0",
    allowed: frozenset[str] = _VALID_DEPTHS,
) -> str:
    """Parse and validate an optional HTTP Depth header ('0', '1', or 'infinity')."""
    depths = request.headers.getall("Depth", [])
    if len(depths) > 1:
        raise ValueError("Duplicate Depth headers")
    depth = depths[0].strip().lower() if depths else default
    if depth not in allowed:
        raise ValueError(f"Invalid Depth header: {depth!r}")
    return depth


def same_origin(request: web.Request, parsed: SplitResult) -> bool:
    """Return True iff `parsed` absolute URL matches `request` scheme, host, and port."""
    try:
        parsed_port = parsed.port
    except ValueError:
        return False
    scheme = parsed.scheme.lower()
    req_scheme = request.url.scheme.lower()
    if scheme != req_scheme:
        return False
    req_host = (request.url.host or "").lower()
    if (parsed.hostname or "").lower() != req_host:
        return False
    eff_parsed_port = (
        parsed_port if parsed_port is not None else _DEFAULT_PORTS.get(scheme)
    )
    eff_req_port = (
        request.url.port
        if request.url.port is not None
        else _DEFAULT_PORTS.get(req_scheme)
    )
    return eff_parsed_port == eff_req_port


def _normalize_etag(etag: str) -> str:
    """Normalize an HTTP ETag by stripping whitespace, quotes, and weak validator prefix."""
    return etag.strip().removeprefix("W/").strip('"')


def _parse_strong_etag(tag: str) -> str | None:
    """Return the unquoted opaque-tag iff `tag` is a syntactically valid strong ETag."""
    cleaned = tag.strip()
    if len(cleaned) >= 2 and cleaned[0] == '"' and cleaned[-1] == '"':
        inner = cleaned[1:-1]
        if '"' not in inner:
            return inner
    return None


def _check_if_match(
    if_match: str, existing: CalendarResource | None
) -> web.Response | None:
    tags = [t.strip() for t in if_match.split(",")]
    if existing is None:
        return web.Response(
            status=412, text="Precondition Failed: Resource does not exist"
        )
    if "*" in tags:
        return None

    # RFC 9110 §13.1.1 & §8.8.3.2: If-Match MUST use strong comparison;
    # weak ETags (W/...) and unquoted/malformed tags never match.
    if existing.etag.strip().startswith("W/"):
        return web.Response(status=412, text="Precondition Failed: Weak ETag")
    existing_clean = existing.etag.strip().strip('"')
    strong_tags = {s for t in tags if (s := _parse_strong_etag(t)) is not None}
    if existing_clean not in strong_tags:
        return web.Response(status=412, text="Precondition Failed: ETag mismatch")
    return None


def _check_if_none_match(
    if_none_match: str, existing: CalendarResource | None
) -> web.Response | None:
    if existing is None:
        return None
    tags = [t.strip() for t in if_none_match.split(",")]
    if "*" in tags:
        return web.Response(
            status=412, text="Precondition Failed: Resource already exists"
        )
    existing_clean = _normalize_etag(existing.etag)
    if existing_clean in {_normalize_etag(t) for t in tags}:
        return web.Response(status=412, text="Precondition Failed: ETag match")
    return None


def evaluate_preconditions(
    request: web.Request, existing: CalendarResource | None
) -> web.Response | None:
    """Evaluate HTTP If-Match and If-None-Match preconditions (RFC 9110 §13.1)."""
    if (if_match := request.headers.get("If-Match")) is not None:
        if resp := _check_if_match(if_match, existing):
            return resp
    if (if_none_match := request.headers.get("If-None-Match")) is not None:
        if resp := _check_if_none_match(if_none_match, existing):
            return resp
    return None


def _parse_header_tags(request: web.Request, name: str) -> list[str] | None:
    """Combine all values of a comma-separated HTTP header (RFC 9110 §5.3)."""
    values = request.headers.getall(name, [])
    if not values:
        return None
    return [t.strip() for val in values for t in val.split(",")]


async def evaluate_collection_preconditions(
    request: web.Request,
    store: LocalStore,
    coll: CollectionPath,
    *,
    exists: bool,
) -> web.Response | None:
    """Evaluate HTTP If-Match and If-None-Match preconditions for a collection.

    Collections do not expose a collection-level ETag, so only a sole `If-Match: *`
    passes for an existing collection while specific or compound tags fail closed
    with 412. `If-None-Match` rejects `*` on existing collections and any tag
    matching a member resource ETag (RFC 4918 §9.6.1).
    """
    if_match_tags = _parse_header_tags(request, "If-Match")
    if if_match_tags is not None and (not exists or if_match_tags != ["*"]):
        return web.Response(
            status=412,
            text="Precondition Failed: Collection precondition failed",
        )
    if_none_match_tags = _parse_header_tags(request, "If-None-Match")
    if if_none_match_tags is None or not exists:
        return None
    if "*" in if_none_match_tags:
        return web.Response(
            status=412, text="Precondition Failed: Collection already exists"
        )
    normalized = {_normalize_etag(t) for t in if_none_match_tags}
    member_etags = (await store.get_etags(coll)).values()
    if any(_normalize_etag(etag) in normalized for etag in member_etags):
        return web.Response(status=412, text="Precondition Failed: Member ETag match")
    return None


def _validate_absolute_destination(
    request: web.Request, parsed: SplitResult
) -> web.Response | None:
    """Validate that an absolute Destination URI targets the same origin (RFC 4918 §10.3)."""
    if not parsed.netloc or not parsed.hostname:
        return web.Response(status=400, text="Bad Request: Invalid Destination URI")
    try:
        _ = parsed.port
    except ValueError:
        return web.Response(status=400, text="Bad Request: Invalid Destination port")
    if not same_origin(request, parsed):
        return web.Response(
            status=502, text="Bad Gateway: Destination on external server"
        )
    return None


def _parse_destination_url(request: web.Request) -> SplitResult | web.Response:
    """Extract and syntax-check a single non-empty Destination header as a URL tuple."""
    dest_headers = request.headers.getall("Destination", [])
    if len(dest_headers) != 1 or not (raw_dest := dest_headers[0].strip()):
        return web.Response(
            status=400, text="Bad Request: Missing or duplicate Destination header"
        )
    if "#" in raw_dest or any(ord(c) < 0x21 or ord(c) >= 0x7F for c in raw_dest):
        return web.Response(status=400, text="Bad Request: Invalid Destination URI")
    try:
        return urlsplit(raw_dest)
    except ValueError:
        return web.Response(status=400, text="Bad Request: Invalid Destination URI")


def has_dot_or_encoded_slash(path: str) -> bool:
    """Return True if any path segment decodes to '.', '..', or contains '/'."""
    return any(
        (dec := unquote(seg)) in (".", "..") or "/" in dec for seg in path.split("/")
    )


def parse_destination_path(request: web.Request) -> ResourcePath | web.Response:
    """Parse and validate the RFC 4918 §8.3/§10.3 Destination header into a ResourcePath."""
    parsed = _parse_destination_url(request)
    if isinstance(parsed, web.Response):
        return parsed

    if parsed.scheme:
        if err := _validate_absolute_destination(request, parsed):
            return err
    elif parsed.netloc or not parsed.path.startswith("/"):
        return web.Response(
            status=400,
            text="Bad Request: Destination must be absolute-URI or path-absolute",
        )

    if has_dot_or_encoded_slash(parsed.path):
        return web.Response(
            status=400, text="Bad Request: Destination must not contain dot-segments"
        )

    try:
        dest_path = ResourcePath.parse(parsed.path)
    except ValueError:
        return web.Response(status=400, text="Bad Request: Invalid Destination path")
    if dest_path.canonical == "/":
        return web.Response(
            status=400, text="Bad Request: Destination cannot be root collection"
        )
    return dest_path


def parse_overwrite_header(request: web.Request) -> bool | web.Response:
    """Parse RFC 4918 §10.6 Overwrite header (default 'T')."""
    overwrite_headers = request.headers.getall("Overwrite", [])
    if len(overwrite_headers) > 1:
        return web.Response(status=400, text="Bad Request: Duplicate Overwrite header")
    overwrite_hdr = overwrite_headers[0].strip().upper() if overwrite_headers else "T"
    if overwrite_hdr == "T":
        return True
    if overwrite_hdr == "F":
        return False
    return web.Response(status=400, text="Bad Request: Invalid Overwrite header value")


def parse_destination_and_overwrite(
    request: web.Request,
) -> tuple[ResourcePath, bool] | web.Response:
    """Parse and validate Destination and Overwrite HTTP headers for COPY and MOVE."""
    dest_path = parse_destination_path(request)
    if isinstance(dest_path, web.Response):
        return dest_path
    overwrite = parse_overwrite_header(request)
    if isinstance(overwrite, web.Response):
        return overwrite
    return dest_path, overwrite


def max_resource_size_error() -> web.Response:
    """Return RFC 4791 §5.3.2.1 403 Forbidden with `<D:error><C:max-resource-size/></D:error>`."""
    return dav_error_response(CALDAV, CalDavProp.MAX_RESOURCE_SIZE)


async def read_bounded_body(
    request: web.Request,
    max_resource_size: int | None,
) -> bytes | web.Response:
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
        return max_resource_size_error()

    chunks = []
    total = 0
    while True:
        remaining = max_resource_size + 1 - total
        chunk = await request.content.read(min(_READ_CHUNK_SIZE, remaining))
        if not chunk:
            break
        total += len(chunk)
        if total > max_resource_size:
            return max_resource_size_error()
        chunks.append(chunk)
    return b"".join(chunks)


async def apply_proppatch(
    body_bytes: bytes,
    store: LocalStore,
    target: CollectionPath | ResourcePath,
    *,
    is_collection: bool,
) -> web.Response:
    """Parse, validate, and apply a WebDAV PROPPATCH request body (RFC 4918 §9.2)."""
    try:
        set_props, remove_props = parse_proppatch_request(body_bytes)
    except ValueError as err:
        return web.Response(status=400, text=str(err))

    if not set_props and not remove_props:
        return web.Response(status=400, text="Bad Request: Empty propertyupdate")

    if is_collection:
        ok_props, failed_props, error_conditions = validate_calendar_collection_props(
            set_props, remove_props
        )
    else:
        ok_props, failed_props = validate_proppatch_properties(
            set_props,
            remove_props,
            extra_protected=COLLECTION_ONLY_CALDAV_PROPERTIES,
        )
        error_conditions = None

    if failed_props:
        return xml_response(
            build_proppatch_response_xml(
                target.canonical, ok_props, failed_props, error_conditions
            )
        )

    await store.set_properties(target, set_props, remove_props)
    return xml_response(build_proppatch_response_xml(target.canonical, ok_props))
