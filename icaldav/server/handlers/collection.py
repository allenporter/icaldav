"""Server collection handlers for MKCOL, MKCALENDAR, PROPPATCH, and DELETE operations.

RFC Reference:
    - RFC 4918 Section 9.2: PROPPATCH Method.
    - RFC 4918 Section 9.3: MKCOL Method.
    - RFC 4918 Section 9.6.1: DELETE for Collections.
    - RFC 4791 Section 5.3.1: Creating Calendar Collections.
"""

from typing import NoReturn
from urllib.parse import unquote

from aiohttp import web

from icaldav.engine.proppatch import validate_calendar_collection_props
from icaldav.server.access import check_privileges, collection_href
from icaldav.server.context import ServerContext
from icaldav.server.handlers.proppatch import apply_proppatch
from icaldav.server.http import (
    DavHttpError,
    collection_path,
    evaluate_collection_preconditions,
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
_ALLOW_COLLECTION = "OPTIONS, DELETE, PROPFIND, PROPPATCH, REPORT, ACL, LOCK, UNLOCK"
_ALLOW_RESOURCE = "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, COPY, MOVE, REPORT, ACL, LOCK, UNLOCK"
_BIND_PRIV = PropertyTag(DAV, DavPrivilege.BIND)
_SUPPORTED_COMPONENT_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)


def _with_no_store(resp: web.Response) -> web.Response:
    """Attach `Cache-Control: no-store` to every MKCOL response (RFC 4918 §9.3)."""
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _method_not_allowed(allow: str, text: str) -> web.Response:
    return web.Response(status=405, text=text, headers={"Allow": allow})


def _resource_must_be_null_error(allow: str) -> DavHttpError:
    """Return 405 with Allow and `<D:error><D:resource-must-be-null/></D:error>`."""
    # RFC 4791 §1.3 prescribes 403/409 for failed preconditions; RFC 4918 §9.3.1
    # uses 405 for mapped targets and §16 allows <D:error> with any appropriate status.
    return DavHttpError.from_dav_error(
        DAV, "resource-must-be-null", status=405
    ).with_header("Allow", allow)


def _calendar_location_not_ok_error() -> DavHttpError:
    """Return 403 `<D:error><C:calendar-collection-location-ok/></D:error>`."""
    return DavHttpError.from_dav_error(
        CALDAV, "calendar-collection-location-ok", status=403
    )


def _parse_mkcol_segments(raw_path: str) -> list[str] | None:
    """Validate and decode raw MKCOL request-target path segments.

    Rejects empty interior segments (`//`), dot-segments (`.`/`..`, raw or
    percent-encoded), invalid UTF-8 escapes, literal or encoded `/`, `#`, `?`,
    `%`, control chars, and segments with leading/trailing whitespace before any
    path normalization.
    """
    path_part = raw_path.split("?", 1)[0]
    if not path_part.startswith("/"):
        return None
    if path_part == "/":
        return []
    trimmed = path_part[1:-1] if path_part.endswith("/") else path_part[1:]
    segments: list[str] = []
    for raw_seg in trimmed.split("/"):
        try:
            decoded = unquote(raw_seg, errors="strict")
        except UnicodeDecodeError:
            return None
        if (
            not decoded
            or decoded in (".", "..")
            or decoded != decoded.strip()
            or any(ch in "/#?%" or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded)
        ):
            return None
        segments.append(decoded)
    return segments


class CollectionHandler:
    """Handler for collection operations (MKCOL, MKCALENDAR, PROPPATCH, DELETE)."""

    def __init__(self, ctx: ServerContext) -> None:
        self.ctx = ctx

    async def _check_mkcol_top_level(
        self, request: web.Request, coll: CollectionPath
    ) -> None:
        """Raise 403, 405, 412, or 423 if top-level MKCOL cannot proceed."""
        await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
        parsed_if = await evaluate_if_header(
            request, self.ctx, coll.canonical, authorized_paths=(coll.canonical, "/")
        )
        if await self.ctx.store.collection_exists(coll):
            raise DavHttpError(
                405,
                "Collection already exists",
                headers={"Allow": _ALLOW_COLLECTION},
            )
        required_locks = await collect_locks_for_paths(self.ctx.store, ("/",))
        enforce_write_locks(request, required_locks, parsed_if)

    async def _handle_mkcol_principals(
        self, request: web.Request, segments: list[str]
    ) -> web.Response:
        await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
        await evaluate_if_header(
            request, self.ctx, request.path, authorized_paths=(request.path,)
        )
        if len(segments) == 1:
            return _method_not_allowed(
                _ALLOW_ROOT_OR_PRINCIPAL, "Collection already exists"
            )
        target_path = f"/{'/'.join(segments)}/"
        if await self.ctx.principal_store.get_principal_by_path(target_path):
            return _method_not_allowed(
                _ALLOW_ROOT_OR_PRINCIPAL, "Principal resource already exists"
            )
        if len(segments) == 2:
            return web.Response(
                status=403, text="Cannot create collections under /principals/"
            )
        parent_path = f"/{'/'.join(segments[:-1])}/"
        if await self.ctx.principal_store.get_principal_by_path(parent_path):
            return web.Response(
                status=403, text="Parent resource cannot accept collection members"
            )
        return web.Response(
            status=409, text="Conflict: Parent collection does not exist"
        )

    async def _handle_mkcol_well_known(
        self, request: web.Request, segments: list[str]
    ) -> web.Response:
        await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
        await evaluate_if_header(
            request, self.ctx, request.path, authorized_paths=(request.path,)
        )
        if segments == [".well-known", "caldav"]:
            return _method_not_allowed(_ALLOW_WELL_KNOWN, "Resource already exists")
        return web.Response(
            status=403, text="Cannot create collections under /.well-known/"
        )

    async def _handle_mkcol_under_existing_parent(
        self, request: web.Request, parent_coll: CollectionPath, segments: list[str]
    ) -> web.Response:
        # Check DAV:bind on the parent collection before probing child resources
        # so 403 <DAV:href> does not reveal whether a child resource exists.
        parent_href = collection_href(parent_coll)
        await check_privileges(request, self.ctx, [(parent_href, _BIND_PRIV)])
        await evaluate_if_header(
            request,
            self.ctx,
            request.path,
            authorized_paths=(request.path,),
        )
        if len(segments) == 2:
            res_path = ResourcePath(path=f"/{segments[0]}/{segments[1]}")
            if await self.ctx.store.get_resource(res_path) is not None:
                return _method_not_allowed(_ALLOW_RESOURCE, "Resource already exists")
            return web.Response(
                status=403, text="Parent collection cannot accept collection members"
            )
        if len(segments) == 3:
            parent_res = ResourcePath(path=f"/{segments[0]}/{segments[1]}")
            if await self.ctx.store.get_resource(parent_res) is not None:
                return web.Response(
                    status=403, text="Parent resource cannot accept collection members"
                )
        return web.Response(
            status=409, text="Conflict: Parent collection does not exist"
        )

    async def _handle_mkcol_nested(
        self, request: web.Request, segments: list[str]
    ) -> web.Response:
        parent_coll = CollectionPath(path=f"/{segments[0]}")
        if await self.ctx.store.collection_exists(parent_coll):
            return await self._handle_mkcol_under_existing_parent(
                request, parent_coll, segments
            )
        await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
        await evaluate_if_header(
            request, self.ctx, request.path, authorized_paths=(request.path,)
        )
        return web.Response(
            status=409, text="Conflict: Parent collection does not exist"
        )

    async def _handle_mkcol_top_level(
        self, request: web.Request, segment: str
    ) -> web.Response:
        coll = CollectionPath(path=f"/{segment}")
        await self._check_mkcol_top_level(request, coll)
        # Check Content-Length first (when not chunked) so declared non-empty bodies
        # return 415 immediately without stalling or hitting aiohttp's 413 limit.
        has_body = (
            "Transfer-Encoding" not in request.headers
            and request.content_length is not None
            and request.content_length > 0
        ) or bool(await request.content.read(1))
        async with self.ctx.locks.lock(coll):
            async with self.ctx.store.transaction(write=True):
                await self._check_mkcol_top_level(request, coll)
                if has_body:
                    return web.Response(
                        status=415,
                        text="Unsupported Media Type: MKCOL body not supported",
                    )
                await self.ctx.store.create_collection(
                    coll, kind=CollectionKind.COLLECTION
                )
                return web.Response(status=201)

    async def _handle_mkcol_dispatch(self, request: web.Request) -> web.Response:
        segments = _parse_mkcol_segments(request.raw_path)
        if segments is None:
            return web.Response(status=400, text="Bad Request: Invalid MKCOL path")
        if not segments:
            await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
            await evaluate_if_header(request, self.ctx, "/", authorized_paths=("/",))
            return _method_not_allowed(
                _ALLOW_ROOT_OR_PRINCIPAL, "Collection already exists"
            )
        if segments[0] == "principals":
            return await self._handle_mkcol_principals(request, segments)
        if segments[0] == ".well-known":
            return await self._handle_mkcol_well_known(request, segments)
        if len(segments) >= 2:
            return await self._handle_mkcol_nested(request, segments)
        return await self._handle_mkcol_top_level(request, segments[0])

    async def handle_mkcol(self, request: web.Request) -> web.Response:
        """Handle MKCOL request (RFC 4918 §9.3) to create an ordinary WebDAV collection."""
        try:
            return _with_no_store(await self._handle_mkcol_dispatch(request))
        except DavHttpError as err:
            raise err.with_header("Cache-Control", "no-store") from err

    async def _check_mkcalendar_state(
        self, request: web.Request, coll: CollectionPath
    ) -> None:
        """Raise 403, 405, 412, or 423 if MKCALENDAR cannot proceed."""
        await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
        parsed_if = await evaluate_if_header(
            request, self.ctx, coll.canonical, authorized_paths=(coll.canonical, "/")
        )
        if await self.ctx.store.collection_exists(coll):
            raise _resource_must_be_null_error(_ALLOW_COLLECTION)
        required_locks = await collect_locks_for_paths(self.ctx.store, ("/",))
        enforce_write_locks(request, required_locks, parsed_if)

    async def _handle_mkcalendar_principals(
        self, request: web.Request, segments: list[str]
    ) -> NoReturn:
        await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
        await evaluate_if_header(
            request, self.ctx, request.path, authorized_paths=(request.path, "/")
        )
        if len(segments) == 1 or await self.ctx.principal_store.get_principal_by_path(
            f"/{'/'.join(segments)}/"
        ):
            raise _resource_must_be_null_error(_ALLOW_ROOT_OR_PRINCIPAL)
        raise _calendar_location_not_ok_error()

    async def _handle_mkcalendar_well_known(
        self, request: web.Request, segments: list[str]
    ) -> NoReturn:
        await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
        await evaluate_if_header(
            request, self.ctx, request.path, authorized_paths=(request.path, "/")
        )
        if segments == [".well-known", "caldav"]:
            raise _resource_must_be_null_error(_ALLOW_WELL_KNOWN)
        raise _calendar_location_not_ok_error()

    async def _handle_mkcalendar_nested(
        self, request: web.Request, segments: list[str]
    ) -> NoReturn:
        # Check DAV:bind on '/' before probing parent_coll so unauthorized callers
        # cannot distinguish existing top-level collections from missing ones.
        await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
        parent_coll = CollectionPath(path=f"/{segments[0]}")
        if await self.ctx.store.collection_exists(parent_coll):
            parent_href = collection_href(parent_coll)
            await check_privileges(request, self.ctx, [(parent_href, _BIND_PRIV)])
            await evaluate_if_header(
                request,
                self.ctx,
                request.path,
                authorized_paths=(request.path, parent_href),
            )
            if (
                len(segments) == 2
                and await self.ctx.store.get_resource(
                    ResourcePath(path=f"/{segments[0]}/{segments[1]}")
                )
                is not None
            ):
                raise _resource_must_be_null_error(_ALLOW_RESOURCE)
            raise _calendar_location_not_ok_error()
        await evaluate_if_header(
            request, self.ctx, request.path, authorized_paths=(request.path, "/")
        )
        # Return 403 rather than MKCOL's 409 because icaldav only permits top-level
        # calendar collections, so creating intermediate collections still fails.
        raise _calendar_location_not_ok_error()

    async def _handle_mkcalendar_top_level(
        self, request: web.Request, segment: str
    ) -> web.Response:
        coll = CollectionPath(path=f"/{segment}")
        await self._check_mkcalendar_state(request, coll)
        body_bytes = await request.read()
        async with self.ctx.locks.lock(coll):
            async with self.ctx.store.transaction(write=True):
                await self._check_mkcalendar_state(request, coll)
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

    async def _handle_mkcalendar_dispatch(self, request: web.Request) -> web.Response:
        segments = _parse_mkcol_segments(request.raw_path)
        if segments is None:
            raise DavHttpError(400, "Bad Request: Invalid MKCALENDAR path")
        if not segments:
            await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
            await evaluate_if_header(request, self.ctx, "/", authorized_paths=("/",))
            raise _resource_must_be_null_error(_ALLOW_ROOT_OR_PRINCIPAL)
        if segments[0] == "principals":
            await self._handle_mkcalendar_principals(request, segments)
        if segments[0] == ".well-known":
            await self._handle_mkcalendar_well_known(request, segments)
        if len(segments) >= 2:
            await self._handle_mkcalendar_nested(request, segments)
        return await self._handle_mkcalendar_top_level(request, segments[0])

    async def handle_mkcalendar(self, request: web.Request) -> web.Response:
        """Handle MKCALENDAR request (RFC 4791 §5.3.1) to create a new calendar collection."""
        try:
            return await self._handle_mkcalendar_dispatch(request)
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
