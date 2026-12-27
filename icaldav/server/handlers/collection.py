"""CalDAV `MKCALENDAR` and `/.well-known` `MKCOL` handlers layered over `WebDavRouter`."""

from __future__ import annotations

from typing import NoReturn

from aiohttp import web

from icaldav.engine.proppatch import validate_calendar_collection_props
from icaldav.protocol import CALDAV, CalDavError, CalDavProp
from icaldav.server.collections import (
    check_bind_on_parent,
    has_calendar_ancestor,
    mkcol_if_auth_paths,
)
from icaldav.server.context import ServerContext
from icaldav.server.http import is_valid_collection_segment
from icaldav.store.types import CollectionKind
from icaldav.webdav.protocol import DAV, DavError, DavPrivilege, HttpHeader, HttpMethod
from icaldav.webdav.server.access import check_privileges
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.http import (
    DavHttpError,
    get_request_segments,
    xml_response,
)
from icaldav.webdav.server.locks import (
    collect_locks_for_paths,
    enforce_write_locks,
    evaluate_if_header,
)
from icaldav.webdav.server.observers import notify_collection_created
from icaldav.webdav.server.streams import read_xml_request_body
from icaldav.webdav.store.types import (
    CollectionPath,
    PropertyTag,
    ResourcePath,
    parent_collection,
)
from icaldav.webdav.xml.proppatch import build_proppatch_response_xml
from icaldav.xml.proppatch import (
    encode_supported_calendar_component_set,
    parse_mkcalendar_request,
    parse_supported_calendar_component_set,
)

_NO_CACHE: dict[str, str] = {HttpHeader.CACHE_CONTROL: "no-cache"}
_ALLOW_ROOT_OR_PRINCIPAL = ", ".join(
    (
        HttpMethod.OPTIONS,
        HttpMethod.PROPFIND,
        HttpMethod.REPORT,
        HttpMethod.ACL,
        HttpMethod.LOCK,
        HttpMethod.UNLOCK,
    )
)
_ALLOW_WELL_KNOWN = ", ".join(
    (HttpMethod.OPTIONS, HttpMethod.GET, HttpMethod.HEAD, HttpMethod.PROPFIND)
)
_ALLOW_COLLECTION = ", ".join(
    (
        HttpMethod.OPTIONS,
        HttpMethod.DELETE,
        HttpMethod.PROPFIND,
        HttpMethod.PROPPATCH,
        HttpMethod.COPY,
        HttpMethod.MOVE,
        HttpMethod.REPORT,
        HttpMethod.ACL,
        HttpMethod.LOCK,
        HttpMethod.UNLOCK,
    )
)
_ALLOW_RESOURCE = ", ".join(
    (
        HttpMethod.OPTIONS,
        HttpMethod.GET,
        HttpMethod.HEAD,
        HttpMethod.PUT,
        HttpMethod.DELETE,
        HttpMethod.PROPFIND,
        HttpMethod.PROPPATCH,
        HttpMethod.COPY,
        HttpMethod.MOVE,
        HttpMethod.REPORT,
        HttpMethod.ACL,
        HttpMethod.LOCK,
        HttpMethod.UNLOCK,
    )
)
_BIND_PRIV = PropertyTag(DAV, DavPrivilege.BIND)
_SUPPORTED_COMPONENT_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)


def _resource_must_be_null_error(allow: str) -> DavHttpError:
    return DavHttpError.from_dav_error(
        DAV, DavError.RESOURCE_MUST_BE_NULL, status=405
    ).with_header(HttpHeader.ALLOW, allow)


def _mapped_target_error(allow: str, text: str, *, is_calendar: bool) -> DavHttpError:
    if is_calendar:
        return _resource_must_be_null_error(allow)
    return DavHttpError(405, text, headers={HttpHeader.ALLOW: allow})


def _calendar_location_not_ok_error() -> DavHttpError:
    return DavHttpError.from_dav_error(
        CALDAV, CalDavError.CALENDAR_COLLECTION_LOCATION_OK, status=403
    )


class CollectionHandler:
    """Handler for `MKCALENDAR` (RFC 4791 §5.3.1) and `/.well-known` `MKCOL` rejection."""

    def __init__(self, ctx: ServerContext, webdav_ctx: WebDavContext) -> None:
        self.ctx = ctx
        self.webdav_ctx = webdav_ctx

    async def _check_create_state(
        self,
        request: web.Request,
        coll: CollectionPath,
        parent: CollectionPath,
    ) -> None:
        parent_kind = await check_bind_on_parent(
            request, self.ctx, self.webdav_ctx, parent
        )
        parsed_if = await evaluate_if_header(
            request,
            self.webdav_ctx,
            coll.canonical,
            authorized_paths=mkcol_if_auth_paths(coll.canonical, parent, parent_kind),
        )
        cal_ancestor = parent.canonical != "/" and await has_calendar_ancestor(
            self.ctx.store, parent
        )
        if parent_kind is None:
            raise _calendar_location_not_ok_error()
        if cal_ancestor and parent_kind != CollectionKind.CALENDAR:
            raise _calendar_location_not_ok_error()
        if (
            await self.webdav_ctx.store.get_resource_meta(
                ResourcePath(path=coll.canonical)
            )
            is not None
        ):
            raise _resource_must_be_null_error(_ALLOW_RESOURCE)
        if cal_ancestor:
            raise _calendar_location_not_ok_error()
        if await self.ctx.store.collection_exists(coll):
            raise _mapped_target_error(
                _ALLOW_COLLECTION, "Collection already exists", is_calendar=True
            )
        required_locks = await collect_locks_for_paths(
            self.webdav_ctx, (parent.canonical,)
        )
        enforce_write_locks(request, self.webdav_ctx, required_locks, parsed_if)

    async def _reject_create_principals(
        self, request: web.Request, segments: list[str]
    ) -> NoReturn:
        await check_privileges(request, self.webdav_ctx, [("/", _BIND_PRIV)])
        target_path = f"/{'/'.join(segments)}/"
        await evaluate_if_header(
            request,
            self.webdav_ctx,
            target_path,
            authorized_paths=(target_path, "/"),
        )
        if len(segments) == 1:
            raise _mapped_target_error(
                _ALLOW_ROOT_OR_PRINCIPAL, "Collection already exists", is_calendar=True
            )
        if await self.ctx.principal_store.get_principal_by_path(target_path):
            raise _mapped_target_error(
                _ALLOW_ROOT_OR_PRINCIPAL,
                "Principal resource already exists",
                is_calendar=True,
            )
        raise _calendar_location_not_ok_error()

    async def reject_well_known_create(
        self, request: web.Request, segments: list[str], *, is_calendar: bool
    ) -> NoReturn:
        """Reject `MKCOL`/`MKCALENDAR` under `/.well-known/` after ACL and `If` checks."""
        await check_privileges(request, self.webdav_ctx, [("/", _BIND_PRIV)])
        target_path = f"/{'/'.join(segments)}/"
        auth = (target_path, "/") if is_calendar else (target_path,)
        await evaluate_if_header(
            request, self.webdav_ctx, target_path, authorized_paths=auth
        )
        if segments == [".well-known", "caldav"]:
            raise _mapped_target_error(
                _ALLOW_WELL_KNOWN, "Resource already exists", is_calendar=is_calendar
            )
        if is_calendar:
            raise _calendar_location_not_ok_error()
        raise DavHttpError(403, "Cannot create collections under /.well-known/")

    async def _resolve_target(self, request: web.Request) -> CollectionPath:
        segments = list(get_request_segments(request))
        if not all(is_valid_collection_segment(seg) for seg in segments):
            raise DavHttpError(400, "Bad Request: Invalid MKCALENDAR path")
        if not segments:
            await check_privileges(request, self.webdav_ctx, [("/", _BIND_PRIV)])
            await evaluate_if_header(
                request, self.webdav_ctx, "/", authorized_paths=("/",)
            )
            raise _mapped_target_error(
                _ALLOW_ROOT_OR_PRINCIPAL, "Collection already exists", is_calendar=True
            )
        if segments[0] == "principals":
            await self._reject_create_principals(request, segments)
        if segments[0] == ".well-known":
            await self.reject_well_known_create(request, segments, is_calendar=True)
        return CollectionPath(path=f"/{'/'.join(segments)}")

    async def handle_mkcalendar(self, request: web.Request) -> web.Response:
        """Handle `MKCALENDAR` (RFC 4791 §5.3.1) creating a calendar collection."""
        try:
            coll = await self._resolve_target(request)
            parent = parent_collection(coll)
            await self._check_create_state(request, coll, parent)
            body_bytes = await read_xml_request_body(request)
            async with self.webdav_ctx.write_lock:
                async with self.ctx.store.transaction(write=True):
                    await self._check_create_state(request, coll, parent)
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
                                    base_path=self.ctx.base_path,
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

                    created_meta = await self.ctx.store.create_collection(
                        coll, kind=CollectionKind.CALENDAR
                    )
                    if set_props:
                        await self.ctx.store.set_properties(coll, set_props, [])
            await notify_collection_created(
                self.webdav_ctx.observers, coll, created_meta
            )
            return web.Response(status=201, headers=_NO_CACHE)
        except DavHttpError as err:
            raise err.with_header(HttpHeader.CACHE_CONTROL, "no-cache") from err
