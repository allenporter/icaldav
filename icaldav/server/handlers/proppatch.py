"""Shared WebDAV PROPPATCH execution helper for collection and resource handlers.

RFC Reference:
    - RFC 4918 Section 9.2: PROPPATCH Method.
"""

from aiohttp import web

from icaldav.engine.proppatch import (
    COLLECTION_ONLY_CALDAV_PROPERTIES,
    validate_calendar_collection_props,
    validate_proppatch_properties,
)
from icaldav.server.http import DavHttpError, xml_response
from icaldav.store.types import CollectionPath, LocalStore, ResourcePath
from icaldav.xml.proppatch import (
    build_proppatch_response_xml,
    parse_proppatch_request,
)


async def apply_proppatch(
    body_bytes: bytes,
    store: LocalStore,
    target: CollectionPath | ResourcePath,
    *,
    is_calendar_collection: bool,
) -> web.Response:
    """Parse, validate, and apply a WebDAV PROPPATCH request body (RFC 4918 §9.2)."""
    try:
        set_props, remove_props = parse_proppatch_request(body_bytes)
    except ValueError as err:
        raise DavHttpError(400, str(err)) from err

    if not set_props and not remove_props:
        raise DavHttpError(400, "Bad Request: Empty propertyupdate")

    if is_calendar_collection:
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
