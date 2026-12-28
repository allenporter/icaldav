"""CalDAV HTTP response and collection path helpers layered over `icaldav.webdav.server.http`."""

from __future__ import annotations

from aiohttp import web

from icaldav.engine.calendar_data import (
    CalendarDataSpec,
    validate_calendar_data_spec,
)
from icaldav.engine.time_range import InvalidFilterError
from icaldav.engine.timezones import parse_caldav_timezones_header
from icaldav.protocol import CALDAV, CalDavError, CalDavHeader
from icaldav.webdav.engine.models import WebDavMultiStatus
from icaldav.webdav.server.http import DavHttpError, xml_response
from icaldav.webdav.store.types import CollectionPath
from icaldav.xml.propfind import build_propfind_response_xml


def calendar_location_not_ok_error() -> DavHttpError:
    """Return HTTP 403 `<CALDAV:calendar-collection-location-ok>` (RFC 4791 §5.3.1)."""
    return DavHttpError.from_dav_error(
        CALDAV, CalDavError.CALENDAR_COLLECTION_LOCATION_OK, status=403
    )


def multistatus_response(ms: WebDavMultiStatus, *, base_path: str = "") -> web.Response:
    """Serialize a `WebDavMultiStatus` including CalDAV properties into a 207 XML response."""
    return xml_response(build_propfind_response_xml(ms, base_path=base_path))


def validate_calendar_data_spec_http(spec: CalendarDataSpec | None) -> None:
    """Validate optional `<CALDAV:calendar-data>` directives, mapping bad ranges to 400."""
    try:
        validate_calendar_data_spec(spec)
    except InvalidFilterError as err:
        raise DavHttpError(status=400, text=str(err)) from err


def parse_caldav_timezones_request_header(request: web.Request) -> bool:
    """Parse `CalDAV-Timezones` header (`'T'` -> `True`, `'F'` -> `False`, absent -> `True`).

    Raises:
        DavHttpError: HTTP 400 if the header is present with an invalid value.
    """
    try:
        parsed = parse_caldav_timezones_header(
            request.headers.getall(CalDavHeader.CALDAV_TIMEZONES, [])
        )
    except ValueError as err:
        raise DavHttpError(status=400, text=str(err)) from err
    return True if parsed is None else parsed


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
    "calendar_location_not_ok_error",
    "collection_ancestors",
    "is_valid_collection_segment",
    "multistatus_response",
    "parse_caldav_timezones_request_header",
    "validate_calendar_data_spec_http",
]
