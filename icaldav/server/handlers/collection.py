"""Server collection handlers for MKCALENDAR, PROPPATCH, and DELETE operations.

RFC Reference:
    - RFC 4791 Section 5.3.1: Creating Calendar Collections.
    - RFC 4918 Section 9.2: PROPPATCH Method.
    - RFC 4918 Section 9.6.1: DELETE for Collections.
"""

from aiohttp import web

from icaldav.engine.proppatch import validate_calendar_collection_props
from icaldav.server.access import check_privileges, collection_href
from icaldav.server.context import ServerContext
from icaldav.server.http import (
    apply_proppatch,
    collection_path,
    evaluate_collection_preconditions,
    parse_depth_header,
    xml_response,
)
from icaldav.store.types import CollectionPath, PropertyTag
from icaldav.xml.namespaces import DAV, DavPrivilege
from icaldav.xml.proppatch import (
    build_proppatch_response_xml,
    parse_mkcalendar_request,
)

_NO_CACHE = {"Cache-Control": "no-cache"}
_DEPTH_INFINITY_ONLY: frozenset[str] = frozenset({"infinity"})


class CollectionHandler:
    """Handler for calendar collection operations (MKCALENDAR, PROPPATCH, DELETE)."""

    def __init__(self, ctx: ServerContext) -> None:
        self.ctx = ctx

    async def _check_mkcalendar_state(
        self, request: web.Request, coll: CollectionPath
    ) -> web.Response | None:
        """Return 403 or 405 if MKCALENDAR cannot proceed."""
        if denied := await check_privileges(
            request,
            self.ctx,
            [("/", PropertyTag(DAV, DavPrivilege.BIND))],
        ):
            return denied
        if await self.ctx.store.collection_exists(coll):
            return web.Response(
                status=405, text="Collection already exists", headers=_NO_CACHE
            )
        return None

    async def handle_mkcalendar(self, request: web.Request) -> web.Response:
        """Handle MKCALENDAR request (RFC 4791 §5.3.1) to create a new calendar collection."""
        coll = collection_path(request)
        if err := await self._check_mkcalendar_state(request, coll):
            return err
        body_bytes = await request.read()
        async with self.ctx.locks.lock(coll):
            if err := await self._check_mkcalendar_state(request, coll):
                return err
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

    async def _check_proppatch_state(
        self, request: web.Request, coll: CollectionPath
    ) -> web.Response | None:
        """Return 404 or 403 if collection PROPPATCH cannot proceed."""
        if not await self.ctx.store.collection_exists(coll):
            return web.Response(status=404, text="Collection Not Found")
        return await check_privileges(
            request,
            self.ctx,
            [
                (
                    collection_href(coll),
                    PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES),
                )
            ],
        )

    async def handle_proppatch(self, request: web.Request) -> web.Response:
        """Handle PROPPATCH request (RFC 4918 §9.2) on calendar collections."""
        coll = collection_path(request)
        if err := await self._check_proppatch_state(request, coll):
            return err
        body_bytes = await request.read()
        async with self.ctx.locks.lock(coll):
            if err := await self._check_proppatch_state(request, coll):
                return err
            return await apply_proppatch(
                body_bytes, self.ctx.store, coll, is_collection=True
            )

    async def handle_delete(self, request: web.Request) -> web.Response:
        """Handle DELETE request (RFC 4918 §9.6.1) to remove a calendar collection."""
        coll = collection_path(request)
        if coll.canonical in ("/", ""):
            return web.Response(status=400, text="Bad Request: Invalid collection path")
        async with self.ctx.locks.lock(coll):
            if denied := await check_privileges(
                request,
                self.ctx,
                [("/", PropertyTag(DAV, DavPrivilege.UNBIND))],
            ):
                return denied
            try:
                parse_depth_header(
                    request, default="infinity", allowed=_DEPTH_INFINITY_ONLY
                )
            except ValueError as err:
                return web.Response(status=400, text=str(err))

            exists = await self.ctx.store.collection_exists(coll)
            if precond_error := await evaluate_collection_preconditions(
                request, self.ctx.store, coll, exists=exists
            ):
                return precond_error

            if not await self.ctx.store.delete_collection(coll):
                return web.Response(status=404, text="Collection Not Found")
            return web.Response(status=204)
