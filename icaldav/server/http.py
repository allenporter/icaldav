"""CalDAV HTTP helpers layered over `icaldav.webdav.server.http`."""

from __future__ import annotations

from aiohttp import web

from icaldav.engine.models import ReportMultiStatus
from icaldav.protocol import CALDAV, CalDavError
from icaldav.webdav.engine.models import WebDavMultiStatus
from icaldav.webdav.protocol import decode_wire_path_segments
from icaldav.webdav.server.http import (
    REQUEST_SEGMENTS_KEY as REQUEST_SEGMENTS_KEY,
)
from icaldav.webdav.server.http import (
    REQUEST_TARGET_KEY as REQUEST_TARGET_KEY,
)
from icaldav.webdav.server.http import (
    DavHttpError as DavHttpError,
)
from icaldav.webdav.server.http import (
    RequestTarget as RequestTarget,
)
from icaldav.webdav.server.http import (
    dav_error_response as dav_error_response,
)
from icaldav.webdav.server.http import (
    get_request_segments as get_request_segments,
)
from icaldav.webdav.server.http import (
    get_request_target as get_request_target,
)
from icaldav.webdav.server.http import (
    parse_depth_header as parse_depth_header,
)
from icaldav.webdav.server.http import (
    request_origin as request_origin,
)
from icaldav.webdav.server.http import (
    xml_response as xml_response,
)
from icaldav.webdav.store.types import CollectionPath, parent_collection
from icaldav.xml.propfind import build_propfind_response_xml
from icaldav.xml.report import build_report_response


def multistatus_response(ms: WebDavMultiStatus, *, base_path: str = "") -> web.Response:
    """Serialize a `WebDavMultiStatus` including CalDAV properties into a 207 XML response."""
    return xml_response(build_propfind_response_xml(ms, base_path=base_path))


def report_response(ms: ReportMultiStatus, *, base_path: str = "") -> web.Response:
    """Serialize a `ReportMultiStatus` into a 207 `application/xml` response."""
    return xml_response(build_report_response(ms, base_path=base_path))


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


def is_valid_collection_segment(decoded: str) -> bool:
    """Return True iff a decoded segment is valid as a collection path segment."""
    return decoded == decoded.strip() and not any(ch in "#?%" for ch in decoded)


def parse_collection_segments(raw_path: str) -> list[str] | None:
    """Validate and decode raw collection path segments before normalization."""
    segments = decode_wire_path_segments(raw_path)
    if segments is None or not all(is_valid_collection_segment(s) for s in segments):
        return None
    return segments


def max_resource_size_error() -> DavHttpError:
    """Return RFC 4791 §5.3.2.1 403 `<D:error><C:max-resource-size/></D:error>`."""
    return DavHttpError.from_dav_error(CALDAV, CalDavError.MAX_RESOURCE_SIZE)


__all__ = [
    "DavHttpError",
    "REQUEST_SEGMENTS_KEY",
    "REQUEST_TARGET_KEY",
    "RequestTarget",
    "collection_ancestors",
    "dav_error_response",
    "get_request_segments",
    "get_request_target",
    "is_valid_collection_segment",
    "max_resource_size_error",
    "multistatus_response",
    "parent_collection",
    "parse_collection_segments",
    "parse_depth_header",
    "report_response",
    "request_origin",
    "xml_response",
]
