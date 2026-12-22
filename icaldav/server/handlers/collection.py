"""Server collection handlers for MKCALENDAR and PROPPATCH operations.

RFC Reference:
    - RFC 4791 Section 5.3.1: Creating Calendar Collections.
    - RFC 4918 Section 9.2: PROPPATCH Method.
"""

from aiohttp import web

from icaldav.engine.validation import validate_calendar_timezone
from icaldav.server.handlers.access import check_privileges, collection_href
from icaldav.server.handlers.decorators import path_args
from icaldav.server.handlers.resource import _validate_proppatch_properties
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalStore
from icaldav.store.types import CollectionPath, LocalStore, PropertyTag
from icaldav.xml.namespaces import CALDAV, DAV, CalDavProp, DavPrivilege
from icaldav.xml.proppatch.request import (
    extract_plain_text_property_value,
    parse_mkcalendar_request,
    parse_proppatch_request,
)
from icaldav.xml.proppatch.response import build_proppatch_response_xml

_CALENDAR_DESCRIPTION_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_DESCRIPTION)
_CALENDAR_TIMEZONE_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE)


def _validate_calendar_collection_props(
    set_props: dict[PropertyTag, str],
    remove_props: list[PropertyTag],
) -> tuple[
    list[PropertyTag], dict[PropertyTag, int], dict[PropertyTag, tuple[str, str]]
]:
    """Validate protected properties, CALDAV:calendar-description, and CALDAV:calendar-timezone."""
    ok_props, failed_props = _validate_proppatch_properties(set_props, remove_props)
    error_conditions: dict[PropertyTag, tuple[str, str]] = {}

    if (
        _CALENDAR_DESCRIPTION_TAG in set_props
        and _CALENDAR_DESCRIPTION_TAG not in failed_props
    ):
        try:
            extract_plain_text_property_value(set_props[_CALENDAR_DESCRIPTION_TAG])
        except ValueError:
            ok_props = [p for p in ok_props if p != _CALENDAR_DESCRIPTION_TAG]
            failed_props[_CALENDAR_DESCRIPTION_TAG] = 403
            error_conditions[_CALENDAR_DESCRIPTION_TAG] = (
                CALDAV,
                "valid-calendar-data",
            )

    if (
        _CALENDAR_TIMEZONE_TAG in set_props
        and _CALENDAR_TIMEZONE_TAG not in failed_props
    ):
        try:
            tz_text = extract_plain_text_property_value(
                set_props[_CALENDAR_TIMEZONE_TAG]
            )
            tz_err = validate_calendar_timezone(tz_text)
        except ValueError as err:
            tz_err = str(err)
        if tz_err is not None:
            ok_props = [p for p in ok_props if p != _CALENDAR_TIMEZONE_TAG]
            failed_props[_CALENDAR_TIMEZONE_TAG] = 403
            error_conditions[_CALENDAR_TIMEZONE_TAG] = (CALDAV, "valid-calendar-data")

    return ok_props, failed_props, error_conditions


class CollectionHandler:
    """Handler for calendar collection operations (MKCALENDAR, PROPPATCH)."""

    def __init__(
        self,
        store: LocalStore,
        principal_store: PrincipalStore | None = None,
    ) -> None:
        self.store = store
        self.principal_store = principal_store or InMemoryPrincipalStore()

    @path_args
    async def handle_mkcalendar(
        self, request: web.Request, collection_id: str
    ) -> web.Response:
        """Handle MKCALENDAR request (RFC 4791 §5.3.1) to create a new calendar collection."""
        if denied := await check_privileges(
            request,
            self.store,
            self.principal_store,
            [("/", PropertyTag(DAV, DavPrivilege.BIND))],
        ):
            return denied

        coll = CollectionPath.parse(f"/{collection_id}")
        if await self.store.collection_exists(coll):
            return web.Response(
                status=405,
                text="Collection already exists",
                headers={"Cache-Control": "no-cache"},
            )

        body_bytes = await request.read()
        try:
            set_props = parse_mkcalendar_request(body_bytes)
        except ValueError as err:
            return web.Response(
                status=400, text=str(err), headers={"Cache-Control": "no-cache"}
            )

        if set_props:
            ok_props, failed_props, error_conditions = (
                _validate_calendar_collection_props(set_props, [])
            )
            if failed_props:
                resp_xml = build_proppatch_response_xml(
                    coll.canonical, ok_props, failed_props, error_conditions
                )
                return web.Response(
                    status=207,
                    body=resp_xml,
                    content_type="application/xml",
                    charset="utf-8",
                    headers={"Cache-Control": "no-cache"},
                )

        await self.store.create_collection(coll)
        if set_props:
            await self.store.set_properties(coll, set_props, [])
        return web.Response(status=201, headers={"Cache-Control": "no-cache"})

    @path_args
    async def handle_proppatch(
        self, request: web.Request, collection_id: str
    ) -> web.Response:
        """Handle PROPPATCH request (RFC 4918 §9.2) on calendar collections."""
        coll = CollectionPath.parse(f"/{collection_id}")
        if not await self.store.collection_exists(coll):
            return web.Response(status=404, text="Collection Not Found")

        if denied := await check_privileges(
            request,
            self.store,
            self.principal_store,
            [(collection_href(coll), PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES))],
        ):
            return denied

        body_bytes = await request.read()
        try:
            set_props, remove_props = parse_proppatch_request(body_bytes)
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        if not set_props and not remove_props:
            return web.Response(status=400, text="Bad Request: Empty propertyupdate")

        ok_props, failed_props, error_conditions = _validate_calendar_collection_props(
            set_props, remove_props
        )
        if failed_props:
            resp_xml = build_proppatch_response_xml(
                coll.canonical, ok_props, failed_props, error_conditions
            )
            return web.Response(
                status=207,
                body=resp_xml,
                content_type="application/xml",
                charset="utf-8",
            )

        await self.store.set_properties(coll, set_props, remove_props)
        resp_xml = build_proppatch_response_xml(coll.canonical, ok_props)
        return web.Response(
            status=207,
            body=resp_xml,
            content_type="application/xml",
            charset="utf-8",
        )
