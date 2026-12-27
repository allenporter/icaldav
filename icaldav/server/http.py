"""CalDAV HTTP response and collection path helpers layered over `icaldav.webdav.server.http`."""

from __future__ import annotations

from aiohttp import web

from icaldav.engine.models import ReportMultiStatus
from icaldav.webdav.engine.models import WebDavMultiStatus
from icaldav.webdav.protocol import DAV, DavError
from icaldav.webdav.server.http import dav_error_response, xml_response
from icaldav.webdav.store.types import CollectionPath
from icaldav.xml.propfind import build_propfind_response_xml
from icaldav.xml.report import build_report_response


def multistatus_response(ms: WebDavMultiStatus, *, base_path: str = "") -> web.Response:
    """Serialize a `WebDavMultiStatus` including CalDAV properties into a 207 XML response."""
    return xml_response(build_propfind_response_xml(ms, base_path=base_path))


def report_response(ms: ReportMultiStatus, *, base_path: str = "") -> web.Response:
    """Serialize a `ReportMultiStatus` into a 207 `application/xml` response."""
    return xml_response(build_report_response(ms, base_path=base_path))


def expansion_limit_response() -> web.Response:
    """Return 507 Insufficient Storage with `<D:error><D:number-of-matches-within-limits/></D:error>`."""
    return dav_error_response(DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS, status=507)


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


__all__ = [
    "collection_ancestors",
    "expansion_limit_response",
    "is_valid_collection_segment",
    "multistatus_response",
    "report_response",
]
