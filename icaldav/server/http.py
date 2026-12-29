"""CalDAV HTTP response and collection path helpers layered over `icaldav.webdav.server.http`."""

from __future__ import annotations

from collections.abc import Mapping

from aiohttp import web

from icaldav.engine.calendar_data import (
    CalendarDataSpec,
    validate_calendar_data_spec,
)
from icaldav.engine.time_range import InvalidFilterError
from icaldav.protocol import CALDAV, CALDAV_TIMEZONES_HEADER, CalDavError
from icaldav.webdav.engine.models import WebDavMultiStatus
from icaldav.webdav.engine.paths import normalize_base_path as normalize_base_path
from icaldav.webdav.server.http import DavHttpError, xml_response
from icaldav.webdav.store.types import CollectionPath
from icaldav.xml.propfind import build_propfind_response_xml


def calendar_location_not_ok_error() -> DavHttpError:
    """Return HTTP 403 `<CALDAV:calendar-collection-location-ok>` (RFC 4791 §5.3.1)."""
    return DavHttpError.from_dav_error(
        CALDAV, CalDavError.CALENDAR_COLLECTION_LOCATION_OK, status=403
    )


def multistatus_response(
    ms: WebDavMultiStatus,
    *,
    base_path: str = "",
    headers: Mapping[str, str] | None = None,
) -> web.Response:
    """Serialize a `WebDavMultiStatus` including CalDAV properties into a 207 XML response."""
    return xml_response(
        build_propfind_response_xml(ms, base_path=base_path),
        headers=headers,
    )


def parse_caldav_timezones_header(request: web.Request) -> bool | None:
    """Parse RFC 7809 §7.1 `CalDAV-Timezones` request header (`'T'` -> True, `'F'` -> False, absent -> None)."""
    values = request.headers.getall(CALDAV_TIMEZONES_HEADER, [])
    if not values:
        return None
    if len(values) != 1:
        raise DavHttpError(
            status=400,
            text="Bad Request: Duplicate CalDAV-Timezones header",
        )
    raw = values[0].strip()
    if raw == "T":
        return True
    if raw == "F":
        return False
    raise DavHttpError(
        status=400,
        text=f"Bad Request: Invalid CalDAV-Timezones header {raw!r} (expected 'T' or 'F')",
    )


def validate_calendar_data_spec_http(spec: CalendarDataSpec | None) -> None:
    """Validate optional `<CALDAV:calendar-data>` directives, mapping bad ranges to 400."""
    try:
        validate_calendar_data_spec(spec)
    except InvalidFilterError as err:
        raise DavHttpError(status=400, text=str(err)) from err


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
    "normalize_base_path",
    "parse_caldav_timezones_header",
    "validate_calendar_data_spec_http",
]
