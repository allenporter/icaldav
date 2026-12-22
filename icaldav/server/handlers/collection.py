"""Server collection handlers for MKCALENDAR and PROPPATCH operations.

RFC Reference:
    - RFC 4791 Section 5.3.1: Creating Calendar Collections.
    - RFC 4918 Section 9.2: PROPPATCH Method.
"""

from aiohttp import web

from icaldav.engine.proppatch import validate_calendar_collection_props
from icaldav.server.access import check_privileges, collection_href
from icaldav.server.context import ServerContext
from icaldav.server.http import apply_proppatch, collection_path, xml_response
from icaldav.store.types import PropertyTag
from icaldav.xml.namespaces import DAV, DavPrivilege
from icaldav.xml.proppatch import (
    build_proppatch_response_xml,
    parse_mkcalendar_request,
)

_NO_CACHE = {"Cache-Control": "no-cache"}


class CollectionHandler:
    """Handler for calendar collection operations (MKCALENDAR, PROPPATCH)."""

    def __init__(self, ctx: ServerContext) -> None:
        self.ctx = ctx

    async def handle_mkcalendar(self, request: web.Request) -> web.Response:
        """Handle MKCALENDAR request (RFC 4791 §5.3.1) to create a new calendar collection."""
        if denied := await check_privileges(
            request,
            self.ctx,
            [("/", PropertyTag(DAV, DavPrivilege.BIND))],
        ):
            return denied

        coll = collection_path(request)
        async with self.ctx.locks.lock(coll):
            if await self.ctx.store.collection_exists(coll):
                return web.Response(
                    status=405, text="Collection already exists", headers=_NO_CACHE
                )

            body_bytes = await request.read()
            try:
                set_props = parse_mkcalendar_request(body_bytes)
            except ValueError as err:
                return web.Response(status=400, text=str(err), headers=_NO_CACHE)

            if set_props:
                ok_props, failed_props, error_conditions = (
                    validate_calendar_collection_props(set_props, [])
                )
                if failed_props:
                    return xml_response(
                        build_proppatch_response_xml(
                            coll.canonical, ok_props, failed_props, error_conditions
                        ),
                        headers=_NO_CACHE,
                    )

            await self.ctx.store.create_collection(coll)
            if set_props:
                await self.ctx.store.set_properties(coll, set_props, [])
            return web.Response(status=201, headers=_NO_CACHE)

    async def handle_proppatch(self, request: web.Request) -> web.Response:
        """Handle PROPPATCH request (RFC 4918 §9.2) on calendar collections."""
        coll = collection_path(request)
        async with self.ctx.locks.lock(coll):
            if not await self.ctx.store.collection_exists(coll):
                return web.Response(status=404, text="Collection Not Found")

            if denied := await check_privileges(
                request,
                self.ctx,
                [
                    (
                        collection_href(coll),
                        PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES),
                    )
                ],
            ):
                return denied

            return await apply_proppatch(
                request, self.ctx.store, coll, is_collection=True
            )
