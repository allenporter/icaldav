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
from urllib.parse import unquote

from aiohttp import web

from icaldav.engine.if_header import ParsedIfHeader
from icaldav.engine.lock import check_write_locks
from icaldav.engine.proppatch import validate_calendar_collection_props
from icaldav.server.access import (
    check_privileges,
    collection_href,
    current_user,
    filter_hrefs_by_privileges,
)
from icaldav.server.context import ServerContext
from icaldav.server.handlers.proppatch import apply_proppatch
from icaldav.server.http import (
    DavHttpError,
    collection_path,
    evaluate_collection_preconditions,
    parse_depth_header,
    parse_overwrite_header,
    validate_same_origin_url,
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
from icaldav.xml.error import MultiStatusErrorEntry, build_error_multistatus_xml
from icaldav.xml.namespaces import CALDAV, DAV, CalDavProp, DavPrivilege
from icaldav.xml.proppatch import (
    build_proppatch_response_xml,
    encode_supported_calendar_component_set,
    parse_mkcalendar_request,
    parse_supported_calendar_component_set,
)

_NO_CACHE = {"Cache-Control": "no-cache"}
_DEPTH_INFINITY_ONLY: frozenset[str] = frozenset({"infinity"})
_DEPTH_COPY_ALLOWED: frozenset[str] = frozenset({"0", "infinity"})
_ALLOW_ROOT_OR_PRINCIPAL = "OPTIONS, PROPFIND, REPORT, ACL, LOCK, UNLOCK"
_ALLOW_WELL_KNOWN = "OPTIONS, GET, HEAD, PROPFIND"
_ALLOW_COLLECTION = (
    "OPTIONS, DELETE, PROPFIND, PROPPATCH, COPY, MOVE, REPORT, ACL, LOCK, UNLOCK"
)
_ALLOW_RESOURCE = "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, COPY, MOVE, REPORT, ACL, LOCK, UNLOCK"
_BIND_PRIV = PropertyTag(DAV, DavPrivilege.BIND)
_UNBIND_PRIV = PropertyTag(DAV, DavPrivilege.UNBIND)
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_WRITE_CONTENT_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_CONTENT)
_WRITE_PROPS_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES)
_SUPPORTED_COMPONENT_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)


def _with_no_store(resp: web.Response) -> web.Response:
    """Attach `Cache-Control: no-store` to non-cacheable collection responses."""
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


def _parse_collection_segments(raw_path: str) -> list[str] | None:
    """Validate and decode raw collection path segments before normalization.

    Rejects empty interior segments (`//`), dot-segments (`.`/`..`, raw or
    percent-encoded), invalid UTF-8 escapes, literal or encoded `/`, `#`, `?`,
    `%`, control chars, and segments with leading/trailing whitespace.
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
    """Handler for collection operations (MKCOL, MKCALENDAR, PROPPATCH, DELETE, COPY, MOVE)."""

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
        segments = _parse_collection_segments(request.raw_path)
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
        segments = _parse_collection_segments(request.raw_path)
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

    def _parse_copymove_destination(
        self, request: web.Request
    ) -> tuple[list[str], bool]:
        """Parse and validate Destination segments and Overwrite flag for collection COPY/MOVE."""
        dest_headers = request.headers.getall("Destination", [])
        if len(dest_headers) != 1 or not (raw_dest := dest_headers[0].strip()):
            raise DavHttpError(
                400, "Bad Request: Missing or duplicate Destination header"
            )
        parsed = validate_same_origin_url(request, raw_dest)
        segments = _parse_collection_segments(parsed.path)
        if segments is None:
            raise DavHttpError(400, "Bad Request: Invalid Destination path")
        return segments, parse_overwrite_header(request)

    def _collection_location_error(
        self, src_kind: CollectionKind, message: str
    ) -> DavHttpError:
        if src_kind == CollectionKind.CALENDAR:
            return _calendar_location_not_ok_error()
        return DavHttpError(403, message)

    async def _check_copymove_dest_privileges(
        self,
        request: web.Request,
        dst_href: str,
        *,
        exists: bool,
        is_move: bool,
    ) -> None:
        """Enforce RFC 3744 Appendix B destination privileges on top-level/mapped targets."""
        if is_move or not exists:
            await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
            return
        try:
            await check_privileges(
                request,
                self.ctx,
                [
                    (dst_href, _WRITE_CONTENT_PRIV),
                    (dst_href, _WRITE_PROPS_PRIV),
                ],
            )
        except DavHttpError:
            # Report BIND denial when lacking both BIND and write so callers cannot
            # distinguish an existing destination collection from an unmapped URL.
            await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
            raise

    async def _is_reserved_target_mapped(self, dest_segments: list[str]) -> bool:
        if dest_segments in (["principals"], [".well-known", "caldav"]):
            return True
        if dest_segments[0] != "principals":
            return False
        target_path = f"/{'/'.join(dest_segments)}/"
        return (
            await self.ctx.principal_store.get_principal_by_path(target_path)
            is not None
        )

    async def _reject_reserved_destination(
        self,
        request: web.Request,
        src_href: str,
        src_kind: CollectionKind,
        dest_segments: list[str],
        overwrite: bool,
        *,
        is_move: bool,
    ) -> NoReturn:
        mapped = await self._is_reserved_target_mapped(dest_segments)
        target_href = (
            "/.well-known/caldav"
            if dest_segments == [".well-known", "caldav"]
            else f"/{'/'.join(dest_segments)}/"
        )
        await self._check_copymove_dest_privileges(
            request, target_href, exists=mapped, is_move=is_move
        )
        await evaluate_if_header(
            request, self.ctx, src_href, authorized_paths=(src_href, "/")
        )
        if mapped and not overwrite:
            raise DavHttpError(
                412,
                "Precondition Failed: Destination already exists and Overwrite is F",
            )
        if src_kind == CollectionKind.COLLECTION and len(dest_segments) >= 3:
            parent_path = f"/{'/'.join(dest_segments[:-1])}/"
            if (
                await self.ctx.principal_store.get_principal_by_path(parent_path)
                is None
            ):
                raise DavHttpError(
                    409, "Conflict: Destination intermediate collection does not exist"
                )
        raise self._collection_location_error(
            src_kind, "Forbidden: Destination location is reserved"
        )

    async def _reject_nested_under_collection(
        self,
        request: web.Request,
        src_coll: CollectionPath,
        src_kind: CollectionKind,
        dest_segments: list[str],
        overwrite: bool,
        *,
        is_move: bool,
    ) -> NoReturn:
        src_href = collection_href(src_coll)
        # Check DAV:bind on '/' before probing parent_coll so unauthorized callers
        # cannot distinguish existing private top-level collections from missing ones.
        await check_privileges(request, self.ctx, [("/", _BIND_PRIV)])
        parent_coll = CollectionPath(path=f"/{dest_segments[0]}")
        if not await self.ctx.store.collection_exists(parent_coll):
            await evaluate_if_header(
                request, self.ctx, src_href, authorized_paths=(src_href, "/")
            )
            if src_kind == CollectionKind.CALENDAR:
                raise _calendar_location_not_ok_error()
            raise DavHttpError(
                409, "Conflict: Destination intermediate collection does not exist"
            )
        parent_href = collection_href(parent_coll)
        await check_privileges(request, self.ctx, [(parent_href, _BIND_PRIV)])
        auth_paths = (
            (src_href, parent_href, "/") if is_move else (src_href, parent_href)
        )
        await evaluate_if_header(
            request, self.ctx, src_href, authorized_paths=auth_paths
        )
        if dest_segments[0] == src_coll.canonical.lstrip("/"):
            raise self._collection_location_error(
                src_kind, "Forbidden: Cannot copy or move collection into descendant"
            )
        if (
            len(dest_segments) == 2
            and await self.ctx.store.get_resource(
                ResourcePath(path=f"/{dest_segments[0]}/{dest_segments[1]}")
            )
            is not None
            and not overwrite
        ):
            raise DavHttpError(
                412,
                "Precondition Failed: Destination already exists and Overwrite is F",
            )
        if (
            len(dest_segments) >= 3
            and src_kind == CollectionKind.COLLECTION
            and await self.ctx.store.get_resource(
                ResourcePath(path=f"/{dest_segments[0]}/{dest_segments[1]}")
            )
            is None
        ):
            raise DavHttpError(
                409, "Conflict: Destination intermediate collection does not exist"
            )
        raise self._collection_location_error(
            src_kind, "Forbidden: Parent collection cannot accept collection members"
        )

    async def _reject_non_top_level_destination(
        self,
        request: web.Request,
        src_coll: CollectionPath,
        src_kind: CollectionKind,
        dest_segments: list[str],
        overwrite: bool,
        *,
        is_move: bool,
    ) -> NoReturn:
        src_href = collection_href(src_coll)
        if not dest_segments:
            await self._check_copymove_dest_privileges(
                request, "/", exists=True, is_move=is_move
            )
            await evaluate_if_header(
                request, self.ctx, src_href, authorized_paths=(src_href, "/")
            )
            if not overwrite:
                raise DavHttpError(
                    412,
                    "Precondition Failed: Destination already exists and Overwrite is F",
                )
            raise self._collection_location_error(
                src_kind, "Forbidden: Cannot overwrite root collection"
            )
        if dest_segments[0] in ("principals", ".well-known"):
            await self._reject_reserved_destination(
                request, src_href, src_kind, dest_segments, overwrite, is_move=is_move
            )
        await self._reject_nested_under_collection(
            request, src_coll, src_kind, dest_segments, overwrite, is_move=is_move
        )

    async def _collect_descendant_lock_roots(
        self,
        src_coll: CollectionPath,
        dst_coll: CollectionPath,
        *,
        dst_exists: bool,
        is_move: bool,
    ) -> dict[str, str]:
        sources = [src_coll] if is_move else []
        if dst_exists:
            sources.append(dst_coll)
        excluded = (src_coll.canonical, dst_coll.canonical)
        desc_roots: dict[str, str] = {}
        for coll in sources:
            for lock in await self.ctx.store.get_locks_in_subtree(coll):
                if lock.lock_root not in excluded:
                    desc_roots[lock.lock_root] = lock.lock_root_href
        return desc_roots

    async def _collect_descendant_lock_errors(
        self,
        src_coll: CollectionPath,
        dst_coll: CollectionPath,
        *,
        dst_exists: bool,
        is_move: bool,
        submitted_tokens: frozenset[str],
        caller_user_id: str | None,
    ) -> dict[str, MultiStatusErrorEntry]:
        desc_roots = await self._collect_descendant_lock_roots(
            src_coll, dst_coll, dst_exists=dst_exists, is_move=is_move
        )
        errors: dict[str, MultiStatusErrorEntry] = {}
        for lock_root, href in sorted(desc_roots.items()):
            scope_locks = await self.ctx.store.get_locks_in_scope(lock_root)
            missing, non_creator = check_write_locks(
                scope_locks, submitted_tokens, caller_user_id
            )
            if missing:
                errors[href] = MultiStatusErrorEntry(
                    href=href, status_code=423, lock_token_hrefs=tuple(missing)
                )
            elif non_creator:
                errors[href] = MultiStatusErrorEntry(href=href, status_code=403)
        return errors

    async def _collect_descendant_errors(
        self,
        request: web.Request,
        src_coll: CollectionPath,
        dst_coll: CollectionPath,
        *,
        dst_exists: bool,
        depth: str,
        is_move: bool,
        parsed_if: ParsedIfHeader | None,
    ) -> list[MultiStatusErrorEntry]:
        submitted = parsed_if.submitted_tokens if parsed_if is not None else frozenset()
        errors = await self._collect_descendant_lock_errors(
            src_coll,
            dst_coll,
            dst_exists=dst_exists,
            is_move=is_move,
            submitted_tokens=submitted,
            caller_user_id=current_user(request),
        )
        if not is_move and depth == "infinity":
            members = sorted(
                await self.ctx.store.get_resources(src_coll), key=lambda r: r.href
            )
            readable = await filter_hrefs_by_privileges(
                request, self.ctx, (m.href for m in members), (_READ_PRIV,)
            )
            for member in members:
                if member.href not in readable and member.href not in errors:
                    errors[member.href] = MultiStatusErrorEntry(
                        href=member.href,
                        status_code=403,
                        need_privileges=((member.href, _READ_PRIV),),
                    )
        return list(errors.values())

    async def _execute_copymove_top_level(
        self,
        request: web.Request,
        src_coll: CollectionPath,
        dst_coll: CollectionPath,
        *,
        depth: str,
        overwrite: bool,
        is_move: bool,
    ) -> web.Response:
        src_href = collection_href(src_coll)
        dst_href = collection_href(dst_coll)
        dst_exists = await self.ctx.store.collection_exists(dst_coll)
        await self._check_copymove_dest_privileges(
            request, dst_href, exists=dst_exists, is_move=is_move
        )
        auth_paths = (
            (src_href, dst_href, "/")
            if (is_move or not dst_exists)
            else (src_href, dst_href)
        )
        parsed_if = await evaluate_if_header(
            request, self.ctx, src_href, authorized_paths=auth_paths
        )
        if dst_exists and not overwrite:
            raise DavHttpError(
                412,
                "Precondition Failed: Destination collection exists and Overwrite is F",
            )
        await evaluate_collection_preconditions(
            request,
            self.ctx.store,
            src_coll,
            exists=True,
            check_member_etags=(is_move or depth == "infinity"),
        )
        if is_move:
            scope_paths: tuple[str, ...] = ("/", src_coll.canonical, dst_coll.canonical)
        elif dst_exists:
            scope_paths = (dst_coll.canonical,)
        else:
            scope_paths = ("/", dst_coll.canonical)
        required_locks = await collect_locks_for_paths(self.ctx.store, scope_paths)
        enforce_write_locks(request, required_locks, parsed_if)

        desc_errors = await self._collect_descendant_errors(
            request,
            src_coll,
            dst_coll,
            dst_exists=dst_exists,
            depth=depth,
            is_move=is_move,
            parsed_if=parsed_if,
        )
        if desc_errors:
            return xml_response(build_error_multistatus_xml(desc_errors), status=207)

        if is_move:
            overwritten = await self.ctx.store.move_collection(
                src_coll, dst_coll, overwrite=overwrite
            )
        else:
            overwritten = await self.ctx.store.copy_collection(
                src_coll, dst_coll, depth=depth, overwrite=overwrite
            )
        return web.Response(status=204 if overwritten else 201)

    async def _handle_copymove_dispatch(
        self, request: web.Request, *, is_move: bool
    ) -> web.Response:
        src_segments = _parse_collection_segments(request.raw_path)
        if src_segments is None or len(src_segments) != 1:
            raise DavHttpError(400, "Bad Request: Invalid collection path")
        src_coll = CollectionPath(path=f"/{src_segments[0]}")
        src_href = collection_href(src_coll)
        initial_checks = (
            [("/", _UNBIND_PRIV), ("/", _BIND_PRIV)]
            if is_move
            else [(src_href, _READ_PRIV)]
        )
        await check_privileges(request, self.ctx, initial_checks)

        allowed_depths = _DEPTH_INFINITY_ONLY if is_move else _DEPTH_COPY_ALLOWED
        depth = parse_depth_header(request, default="infinity", allowed=allowed_depths)
        dest_segments, overwrite = self._parse_copymove_destination(request)

        lock_targets = [src_coll]
        if len(dest_segments) == 1 and dest_segments[0] not in (
            "principals",
            ".well-known",
        ):
            lock_targets.append(CollectionPath(path=f"/{dest_segments[0]}"))

        async with self.ctx.locks.lock(*lock_targets):
            async with self.ctx.store.transaction(write=True):
                await check_privileges(request, self.ctx, initial_checks)
                src_kind = await self.ctx.store.get_collection_kind(src_coll)
                if src_kind is None:
                    src_auth = (src_href, "/") if is_move else (src_href,)
                    await evaluate_if_header(
                        request, self.ctx, src_href, authorized_paths=src_auth
                    )
                    raise DavHttpError(404, "Source Collection Not Found")
                if dest_segments == src_segments:
                    raise DavHttpError(
                        403, "Forbidden: Source and destination are identical"
                    )
                if len(dest_segments) != 1 or dest_segments[0] in (
                    "principals",
                    ".well-known",
                ):
                    await self._reject_non_top_level_destination(
                        request,
                        src_coll,
                        src_kind,
                        dest_segments,
                        overwrite,
                        is_move=is_move,
                    )
                dst_coll = CollectionPath(path=f"/{dest_segments[0]}")
                return await self._execute_copymove_top_level(
                    request,
                    src_coll,
                    dst_coll,
                    depth=depth,
                    overwrite=overwrite,
                    is_move=is_move,
                )

    async def handle_copy(self, request: web.Request) -> web.Response:
        """Handle COPY request (RFC 4918 §9.8.3) to duplicate a collection."""
        try:
            return _with_no_store(
                await self._handle_copymove_dispatch(request, is_move=False)
            )
        except DavHttpError as err:
            raise err.with_header("Cache-Control", "no-store") from err

    async def handle_move(self, request: web.Request) -> web.Response:
        """Handle MOVE request (RFC 4918 §9.9.2) to relocate or rename a collection."""
        try:
            return _with_no_store(
                await self._handle_copymove_dispatch(request, is_move=True)
            )
        except DavHttpError as err:
            raise err.with_header("Cache-Control", "no-store") from err
