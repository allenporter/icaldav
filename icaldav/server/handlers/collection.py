"""Server collection handlers for MKCOL, MKCALENDAR, PROPPATCH, DELETE, COPY, and MOVE.

RFC Reference:
    - RFC 4918 Section 9.2: PROPPATCH Method.
    - RFC 4918 Section 9.3: MKCOL Method.
    - RFC 4918 Section 9.6.1: DELETE for Collections.
    - RFC 4918 Section 9.8.3: COPY for Collections.
    - RFC 4918 Section 9.9.2: MOVE for Collections.
    - RFC 4791 Section 5.3.1: Creating Calendar Collections.
"""

from typing import NoReturn

from aiohttp import web

from icaldav.engine.proppatch import validate_calendar_collection_props
from icaldav.server.access import check_privileges, collection_href
from icaldav.server.context import ServerContext
from icaldav.server.handlers.copymove import handle_collection_copymove
from icaldav.server.handlers.proppatch import apply_proppatch
from icaldav.server.http import (
    DavHttpError,
    collection_path,
    evaluate_collection_preconditions,
    parse_collection_segments,
    parse_depth_header,
    xml_response,
)
from icaldav.server.locks import (
    collect_locks_for_paths,
    enforce_write_locks,
    evaluate_if_header,
)
from icaldav.store.types import (
    CollectionKind,
    CollectionPath,
    PropertyTag,
    ResourcePath,
)
from icaldav.xml.namespaces import CALDAV, DAV, CalDavProp, DavPrivilege
from icaldav.xml.proppatch import (
    build_proppatch_response_xml,
    encode_supported_calendar_component_set,
    parse_mkcalendar_request,
    parse_supported_calendar_component_set,
)

_NO_CACHE = {"Cache-Control": "no-cache"}
_DEPTH_INFINITY_ONLY: frozenset[str] = frozenset({"infinity"})
_ALLOW_ROOT_OR_PRINCIPAL = "OPTIONS, PROPFIND, REPORT, ACL, LOCK, UNLOCK"
_ALLOW_WELL_KNOWN = "OPTIONS, GET, HEAD, PROPFIND"
_ALLOW_COLLECTION = (
    "OPTIONS, DELETE, PROPFIND, PROPPATCH, COPY, MOVE, REPORT, ACL, LOCK, UNLOCK"
)
_ALLOW_RESOURCE = "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, COPY, MOVE, REPORT, ACL, LOCK, UNLOCK"
_BIND_PRIV = PropertyTag(DAV, DavPrivilege.BIND)
_SUPPORTED_COMPONENT_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)


def _with_no_store(resp: web.Response) -> web.Response:
    """Attach `Cache-Control: no-store` to non-cacheable collection responses."""
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _resource_must_be_null_error(allow: str) -> DavHttpError:
    """Return 405 with Allow and `<D:error><D:resource-must-be-null/></D:error>`."""
    # RFC 4791 §1.3 prescribes 403/409 for failed preconditions; RFC 4918 §9.3.1
    # uses 405 for mapped targets and §16 allows <D:error> with any appropriate status.
    return DavHttpError.from_dav_error(
        DAV, "resource-must-be-null", status=405
    ).with_header("Allow", allow)


def _mapped_target_error(allow: str, text: str, *, is_calendar: bool) -> DavHttpError:
    """Return 405 for an already-mapped MKCOL or MKCALENDAR target."""
    if is_calendar:
        return _resource_must_be_null_error(allow)
    return DavHttpError(405, text, headers={"Allow": allow})


def _calendar_location_not_ok_error() -> DavHttpError:
    """Return 403 `<D:error><C:calendar-collection-location-ok/></D:error>`."""
    return DavHttpError.from_dav_error(
        CALDAV, "calendar-collection-location-ok", status=403
    )


def _create_if_auth_paths(
    request: web.Request, *, is_calendar: bool, parent_href: str = "/"
) -> tuple[str, ...]:
    """Return paths authorized for `If`-header lock tokens during MKCOL/MKCALENDAR."""
    return (request.path, parent_href) if is_calendar else (request.path,)


class CollectionHandler:
    """Handler for collection operations (MKCOL, MKCALENDAR, PROPPATCH, DELETE, COPY, MOVE)."""

    def __init__(self, ctx: ServerContext) -> None:
        self.ctx = ctx

    async def _check_create_collection_state(
        self, request: web.Request, coll: CollectionPath, *, is_calendar: bool
    ) -> None:
        """Raise 403, 405, 412, or 423 if top-level MKCOL/MKCALENDAR cannot proceed."""
        await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
        parsed_if = await evaluate_if_header(
            request, self.ctx, coll.canonical, authorized_paths=(coll.canonical, "/")
        )
        if await self.ctx.store.collection_exists(coll):
            raise _mapped_target_error(
                _ALLOW_COLLECTION, "Collection already exists", is_calendar=is_calendar
            )
        required_locks = await collect_locks_for_paths(self.ctx.store, ("/",))
        enforce_write_locks(request, required_locks, parsed_if)

    async def _reject_create_principals(
        self, request: web.Request, segments: list[str], *, is_calendar: bool
    ) -> NoReturn:
        await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
        await evaluate_if_header(
            request,
            self.ctx,
            request.path,
            authorized_paths=_create_if_auth_paths(request, is_calendar=is_calendar),
        )
        if len(segments) == 1:
            raise _mapped_target_error(
                _ALLOW_ROOT_OR_PRINCIPAL,
                "Collection already exists",
                is_calendar=is_calendar,
            )
        target_path = f"/{'/'.join(segments)}/"
        if await self.ctx.principal_store.get_principal_by_path(target_path):
            raise _mapped_target_error(
                _ALLOW_ROOT_OR_PRINCIPAL,
                "Principal resource already exists",
                is_calendar=is_calendar,
            )
        if is_calendar:
            raise _calendar_location_not_ok_error()
        if len(segments) == 2:
            raise DavHttpError(403, "Cannot create collections under /principals/")
        parent_path = f"/{'/'.join(segments[:-1])}/"
        if await self.ctx.principal_store.get_principal_by_path(parent_path):
            raise DavHttpError(403, "Parent resource cannot accept collection members")
        raise DavHttpError(409, "Conflict: Parent collection does not exist")

    async def _reject_create_well_known(
        self, request: web.Request, segments: list[str], *, is_calendar: bool
    ) -> NoReturn:
        await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
        await evaluate_if_header(
            request,
            self.ctx,
            request.path,
            authorized_paths=_create_if_auth_paths(request, is_calendar=is_calendar),
        )
        if segments == [".well-known", "caldav"]:
            raise _mapped_target_error(
                _ALLOW_WELL_KNOWN, "Resource already exists", is_calendar=is_calendar
            )
        if is_calendar:
            raise _calendar_location_not_ok_error()
        raise DavHttpError(403, "Cannot create collections under /.well-known/")

    async def _reject_create_under_existing_parent(
        self,
        request: web.Request,
        parent_coll: CollectionPath,
        segments: list[str],
        *,
        is_calendar: bool,
    ) -> NoReturn:
        # Check DAV:bind on the parent collection before probing child resources
        # so 403 <DAV:href> does not reveal whether a child resource exists.
        parent_href = collection_href(parent_coll)
        await check_privileges(request, self.ctx, [(parent_href, _BIND_PRIV)])
        await evaluate_if_header(
            request,
            self.ctx,
            request.path,
            authorized_paths=_create_if_auth_paths(
                request, is_calendar=is_calendar, parent_href=parent_href
            ),
        )
        if len(segments) == 2:
            res_path = ResourcePath(path=f"/{segments[0]}/{segments[1]}")
            if await self.ctx.store.get_resource(res_path) is not None:
                raise _mapped_target_error(
                    _ALLOW_RESOURCE, "Resource already exists", is_calendar=is_calendar
                )
            if is_calendar:
                raise _calendar_location_not_ok_error()
            raise DavHttpError(
                403, "Parent collection cannot accept collection members"
            )
        if is_calendar:
            raise _calendar_location_not_ok_error()
        if len(segments) == 3:
            parent_res = ResourcePath(path=f"/{segments[0]}/{segments[1]}")
            if await self.ctx.store.get_resource(parent_res) is not None:
                raise DavHttpError(
                    403, "Parent resource cannot accept collection members"
                )
        raise DavHttpError(409, "Conflict: Parent collection does not exist")

    async def _reject_create_nested(
        self, request: web.Request, segments: list[str], *, is_calendar: bool
    ) -> NoReturn:
        if is_calendar:
            # Check DAV:bind on '/' before probing parent_coll so unauthorized callers
            # cannot distinguish existing top-level collections from missing ones.
            await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
        parent_coll = CollectionPath(path=f"/{segments[0]}")
        if await self.ctx.store.collection_exists(parent_coll):
            await self._reject_create_under_existing_parent(
                request, parent_coll, segments, is_calendar=is_calendar
            )
        if not is_calendar:
            await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
        await evaluate_if_header(
            request,
            self.ctx,
            request.path,
            authorized_paths=_create_if_auth_paths(request, is_calendar=is_calendar),
        )
        if is_calendar:
            # Return 403 rather than MKCOL's 409 because icaldav only permits top-level
            # calendar collections, so creating intermediate collections still fails.
            raise _calendar_location_not_ok_error()
        raise DavHttpError(409, "Conflict: Parent collection does not exist")

    async def _resolve_create_target(
        self, request: web.Request, *, is_calendar: bool
    ) -> CollectionPath:
        """Validate MKCOL/MKCALENDAR target path and return the top-level CollectionPath."""
        method = "MKCALENDAR" if is_calendar else "MKCOL"
        segments = parse_collection_segments(request.raw_path)
        if segments is None:
            raise DavHttpError(400, f"Bad Request: Invalid {method} path")
        if not segments:
            await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
            await evaluate_if_header(request, self.ctx, "/", authorized_paths=("/",))
            raise _mapped_target_error(
                _ALLOW_ROOT_OR_PRINCIPAL,
                "Collection already exists",
                is_calendar=is_calendar,
            )
        if segments[0] == "principals":
            await self._reject_create_principals(
                request, segments, is_calendar=is_calendar
            )
        if segments[0] == ".well-known":
            await self._reject_create_well_known(
                request, segments, is_calendar=is_calendar
            )
        if len(segments) >= 2:
            await self._reject_create_nested(request, segments, is_calendar=is_calendar)
        return CollectionPath(path=f"/{segments[0]}")

    async def _create_ordinary_collection(
        self, request: web.Request, coll: CollectionPath
    ) -> web.Response:
        await self._check_create_collection_state(request, coll, is_calendar=False)
        # Check Content-Length first (when not chunked) so declared non-empty bodies
        # return 415 immediately without stalling or hitting aiohttp's 413 limit.
        has_body = (
            "Transfer-Encoding" not in request.headers
            and request.content_length is not None
            and request.content_length > 0
        ) or bool(await request.content.read(1))
        async with self.ctx.locks.lock(coll):
            async with self.ctx.store.transaction(write=True):
                await self._check_create_collection_state(
                    request, coll, is_calendar=False
                )
                if has_body:
                    return web.Response(
                        status=415,
                        text="Unsupported Media Type: MKCOL body not supported",
                    )
                await self.ctx.store.create_collection(
                    coll, kind=CollectionKind.COLLECTION
                )
                return web.Response(status=201)

    async def _create_calendar_collection(
        self, request: web.Request, coll: CollectionPath
    ) -> web.Response:
        await self._check_create_collection_state(request, coll, is_calendar=True)
        body_bytes = await request.read()
        async with self.ctx.locks.lock(coll):
            async with self.ctx.store.transaction(write=True):
                await self._check_create_collection_state(
                    request, coll, is_calendar=True
                )
                try:
                    set_props = parse_mkcalendar_request(body_bytes)
                except ValueError as err:
                    raise DavHttpError(400, str(err)) from err

                if set_props:
                    ok_props, failed_props, error_conditions = (
                        validate_calendar_collection_props(
                            set_props, [], is_mkcalendar=True
                        )
                    )
                    if failed_props:
                        return xml_response(
                            build_proppatch_response_xml(
                                coll.canonical,
                                ok_props,
                                failed_props,
                                error_conditions,
                            ),
                            headers=_NO_CACHE,
                        )
                    if _SUPPORTED_COMPONENT_SET_TAG in set_props:
                        comps = parse_supported_calendar_component_set(
                            set_props[_SUPPORTED_COMPONENT_SET_TAG]
                        )
                        set_props[_SUPPORTED_COMPONENT_SET_TAG] = (
                            encode_supported_calendar_component_set(comps)
                        )

                await self.ctx.store.create_collection(coll)
                if set_props:
                    await self.ctx.store.set_properties(coll, set_props, [])
                return web.Response(status=201, headers=_NO_CACHE)

    async def handle_mkcol(self, request: web.Request) -> web.Response:
        """Handle MKCOL request (RFC 4918 §9.3) to create an ordinary WebDAV collection."""
        try:
            coll = await self._resolve_create_target(request, is_calendar=False)
            return _with_no_store(await self._create_ordinary_collection(request, coll))
        except DavHttpError as err:
            raise err.with_header("Cache-Control", "no-store") from err

    async def handle_mkcalendar(self, request: web.Request) -> web.Response:
        """Handle MKCALENDAR request (RFC 4791 §5.3.1) to create a new calendar collection."""
        try:
            coll = await self._resolve_create_target(request, is_calendar=True)
            return await self._create_calendar_collection(request, coll)
        except DavHttpError as err:
            raise err.with_header("Cache-Control", "no-cache") from err

    async def _check_proppatch_state(
        self, request: web.Request, coll: CollectionPath
    ) -> None:
        """Enforce WRITE_PROPERTIES, preconditions, and write locks."""
        coll_href = collection_href(coll)
        await check_privileges(
            request,
            self.ctx,
            [
                (
                    coll_href,
                    PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES),
                )
            ],
        )
        parsed_if = await evaluate_if_header(
            request, self.ctx, coll_href, authorized_paths=(coll_href,)
        )
        if not await self.ctx.store.collection_exists(coll):
            raise DavHttpError(404, "Collection Not Found")
        required_locks = await collect_locks_for_paths(
            self.ctx.store, (coll.canonical,)
        )
        enforce_write_locks(request, required_locks, parsed_if)

    async def handle_proppatch(self, request: web.Request) -> web.Response:
        """Handle PROPPATCH request (RFC 4918 §9.2) on calendar and ordinary collections."""
        coll = collection_path(request)
        await self._check_proppatch_state(request, coll)
        body_bytes = await request.read()
        async with self.ctx.locks.lock(coll):
            async with self.ctx.store.transaction(write=True):
                await self._check_proppatch_state(request, coll)
                coll_kind = await self.ctx.store.get_collection_kind(coll)
                return await apply_proppatch(
                    body_bytes,
                    self.ctx.store,
                    coll,
                    is_calendar_collection=coll_kind != CollectionKind.COLLECTION,
                )

    async def handle_delete(self, request: web.Request) -> web.Response:
        """Handle DELETE request (RFC 4918 §9.6.1) to remove a calendar collection."""
        coll = collection_path(request)
        if coll.canonical in ("/", ""):
            return web.Response(status=400, text="Bad Request: Invalid collection path")
        async with self.ctx.locks.lock(coll):
            async with self.ctx.store.transaction(write=True):
                await check_privileges(
                    request,
                    self.ctx,
                    [("/", PropertyTag(DAV, DavPrivilege.UNBIND))],
                )
                parse_depth_header(
                    request, default="infinity", allowed=_DEPTH_INFINITY_ONLY
                )
                coll_href = collection_href(coll)
                parsed_if = await evaluate_if_header(
                    request, self.ctx, coll_href, authorized_paths=(coll_href, "/")
                )

                exists = await self.ctx.store.collection_exists(coll)
                await evaluate_collection_preconditions(
                    request, self.ctx.store, coll, exists=exists
                )
                required_locks = await collect_locks_for_paths(
                    self.ctx.store,
                    ("/", coll.canonical),
                    subtree_paths=(coll.canonical,),
                )
                enforce_write_locks(request, required_locks, parsed_if)

                if not await self.ctx.store.delete_collection(coll):
                    return web.Response(status=404, text="Collection Not Found")
                return web.Response(status=204)

    async def handle_copy(self, request: web.Request) -> web.Response:
        """Handle COPY request (RFC 4918 §9.8.3) to duplicate a collection."""
        try:
            return _with_no_store(
                await handle_collection_copymove(self.ctx, request, is_move=False)
            )
        except DavHttpError as err:
            raise err.with_header("Cache-Control", "no-store") from err

    async def handle_move(self, request: web.Request) -> web.Response:
        """Handle MOVE request (RFC 4918 §9.9.2) to relocate or rename a collection."""
        try:
            return _with_no_store(
                await handle_collection_copymove(self.ctx, request, is_move=True)
            )
        except DavHttpError as err:
            raise err.with_header("Cache-Control", "no-store") from err
