"""Server resource handlers for HTTP GET, HEAD, PUT, DELETE, COPY, MOVE, and PROPPATCH.

RFC Reference:
    - RFC 4918 Section 9.2: PROPPATCH Method.
    - RFC 4918 Section 9.7: DELETE Method.
    - RFC 4918 Section 9.8: COPY Method.
    - RFC 4918 Section 9.9: MOVE Method.
    - RFC 4791 Section 5.2: Calendar Object Resources (GET).
    - RFC 4791 Section 5.3: Creating/Replacing Calendar Object Resources (PUT).
"""

import hashlib
import re

from aiohttp import web

from icaldav.engine.properties import DEFAULT_SUPPORTED_COMPONENTS
from icaldav.engine.validation import extract_calendar_uid, validate_calendar_object
from icaldav.protocol import DEFAULT_CALENDAR_CONTENT_TYPE
from icaldav.server.access import check_privileges, collection_href
from icaldav.server.context import ServerContext
from icaldav.server.handlers.proppatch import apply_proppatch
from icaldav.server.http import (
    DavHttpError,
    dav_error_response,
    evaluate_if_match,
    evaluate_preconditions,
    if_none_match_matches,
    max_resource_size_error,
    parse_destination_and_overwrite,
    read_bounded_body,
    resource_path,
)
from icaldav.server.locks import (
    collect_locks_for_paths,
    enforce_write_locks,
    evaluate_if_header,
)
from icaldav.store.types import (
    CalendarResource,
    CollectionKind,
    CollectionPath,
    PropertyTag,
    ResourcePath,
)
from icaldav.xml.codec import format_etag, format_http_date
from icaldav.xml.namespaces import CALDAV, DAV, CalDavProp, DavPrivilege
from icaldav.xml.proppatch import parse_supported_calendar_component_set

_BIND_PRIV = PropertyTag(DAV, DavPrivilege.BIND)
_UNBIND_PRIV = PropertyTag(DAV, DavPrivilege.UNBIND)
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_WRITE_CONTENT_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_CONTENT)
_WRITE_PROPS_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES)
_SUPPORTED_COMPONENT_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)
# Keep shared proxies from storing ACL-gated calendars while allowing client revalidation.
_RESOURCE_CACHE_CONTROL = "private, no-cache"


_HTTP_TOKEN = r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+"
_PARAM_VALUE = rf'(?:{_HTTP_TOKEN}|"(?:[^"\\]|\\.)*")'
_MEDIA_TYPE_RE = re.compile(
    rf"^({_HTTP_TOKEN}/{_HTTP_TOKEN})((?:\s*;\s*{_HTTP_TOKEN}={_PARAM_VALUE})*)\Z"
)
_PARAM_RE = re.compile(rf"\s*;\s*({_HTTP_TOKEN})=({_PARAM_VALUE})")
_ALLOWED_CHARSETS = frozenset({"utf-8", "us-ascii", "ascii"})


def _extract_content_type_charsets(params_text: str) -> list[str] | None:
    """Extract lowercased `charset` values from Content-Type params, or None on RFC 2231 `charset*`."""
    charsets: list[str] = []
    for param_match in _PARAM_RE.finditer(params_text):
        name = param_match.group(1).lower()
        if name.startswith("charset*"):
            return None
        if name != "charset":
            continue
        raw_val = param_match.group(2)
        if raw_val.startswith('"'):
            raw_val = re.sub(r"\\(.)", r"\1", raw_val[1:-1])
        charsets.append(raw_val.lower())
    return charsets


def _parse_calendar_content_type(request: web.Request) -> str | None:
    """Return the validated decode charset for a single `text/calendar` Content-Type, or None."""
    headers = request.headers.getall("Content-Type", [])
    if len(headers) != 1:
        return None
    match = _MEDIA_TYPE_RE.match(headers[0].strip())
    if match is None or match.group(1).lower() != "text/calendar":
        return None
    charsets = _extract_content_type_charsets(match.group(2))
    if charsets is None:
        return None
    if not charsets:
        return "utf-8"
    if len(charsets) != 1 or charsets[0] not in _ALLOWED_CHARSETS:
        return None
    return charsets[0]


def _resource_headers(resource: CalendarResource) -> dict[str, str]:
    """Build ETag, Cache-Control, and optional Last-Modified headers for GET/HEAD."""
    headers = {
        "ETag": format_etag(resource.etag),
        "Cache-Control": _RESOURCE_CACHE_CONTROL,
    }
    if resource.last_modified is not None:
        headers["Last-Modified"] = format_http_date(resource.last_modified)
    return headers


def _copymove_lock_scopes(
    src_path: ResourcePath,
    dest_path: ResourcePath,
    dst_res: CalendarResource | None,
    *,
    is_move: bool,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return `(authorized_paths, lock_scope_paths)` for a COPY or MOVE request."""
    src_coll = collection_href(src_path.collection_path)
    dst_coll = collection_href(dest_path.collection_path)
    if is_move:
        return (
            (src_path.canonical, src_coll, dest_path.canonical, dst_coll),
            (
                src_path.canonical,
                src_path.collection_path.canonical,
                dest_path.canonical,
                dest_path.collection_path.canonical,
            ),
        )
    if dst_res is not None:
        return (src_path.canonical, dest_path.canonical), (dest_path.canonical,)
    return (
        (src_path.canonical, dest_path.canonical, dst_coll),
        (dest_path.canonical, dest_path.collection_path.canonical),
    )


class ResourceHandler:
    """Handler for calendar resource CRUD and manipulation operations."""

    def __init__(self, ctx: ServerContext) -> None:
        self.ctx = ctx

    async def handle_get(self, request: web.Request) -> web.Response:
        """Handle GET/HEAD request to retrieve a raw calendar object resource."""
        path = resource_path(request)
        # Check DAV:read before lookup so denied callers cannot probe existence.
        await check_privileges(request, self.ctx, [(path.canonical, _READ_PRIV)])
        await evaluate_if_header(
            request, self.ctx, path.canonical, authorized_paths=(path.canonical,)
        )
        resource = await self.ctx.store.get_resource(path)
        if resource is None:
            return web.Response(status=404, text="Resource Not Found")

        # Evaluate If-Match before If-None-Match (RFC 9110 §13.2.2).
        evaluate_if_match(request, resource)
        headers = _resource_headers(resource)
        if if_none_match_matches(request, resource):
            return web.Response(status=304, headers=headers)

        headers["Content-Type"] = resource.content_type
        return web.Response(
            status=200,
            body=resource.ics_data.encode("utf-8"),
            headers=headers,
        )

    async def _get_supported_components(
        self, coll_path: CollectionPath
    ) -> tuple[str, ...]:
        """Return persisted supported component types for `coll_path`, or the advertised default."""
        props = await self.ctx.store.get_properties(coll_path)
        raw = props.get(_SUPPORTED_COMPONENT_SET_TAG)
        if raw is None:
            return DEFAULT_SUPPORTED_COMPONENTS
        return parse_supported_calendar_component_set(raw)

    async def _check_uid_conflict(
        self,
        target_path: ResourcePath,
        uid: str,
        existing_target: CalendarResource | None,
        *,
        exclude_path: ResourcePath | None = None,
    ) -> None:
        """Enforce RFC 4791 §5.3.2.1 CALDAV:no-uid-conflict for PUT, COPY, and MOVE."""
        if existing_target is not None:
            existing_uid = existing_target.uid or extract_calendar_uid(
                existing_target.ics_data
            )
            if existing_uid is not None and existing_uid != uid:
                raise DavHttpError.from_dav_error(
                    CALDAV,
                    "no-uid-conflict",
                    href=target_path.canonical,
                )
        conflict_path = await self.ctx.store.find_resource_by_uid(
            target_path.collection_path,
            uid,
            exclude_path=exclude_path or target_path,
        )
        if conflict_path is not None:
            raise DavHttpError.from_dav_error(
                CALDAV,
                "no-uid-conflict",
                href=conflict_path.canonical,
            )

    async def _check_put_access(
        self,
        request: web.Request,
        path: ResourcePath,
        existing: CalendarResource | None,
    ) -> None:
        """Enforce PUT ACL privileges and HTTP preconditions against `existing`."""
        put_check = (
            (path.canonical, _WRITE_CONTENT_PRIV)
            if existing is not None
            else (collection_href(path.collection_path), _BIND_PRIV)
        )
        await check_privileges(request, self.ctx, [put_check])
        coll_kind: CollectionKind | None = None
        if existing is None:
            coll_kind = await self.ctx.store.get_collection_kind(path.collection_path)
            if coll_kind is None:
                raise DavHttpError(409, "Conflict: Parent collection does not exist")
        put_auth = (
            (path.canonical,)
            if existing is not None
            else (path.canonical, collection_href(path.collection_path))
        )
        parsed_if = await evaluate_if_header(
            request,
            self.ctx,
            path.canonical,
            authorized_paths=put_auth,
        )
        if existing is None and coll_kind == CollectionKind.COLLECTION:
            raise DavHttpError(403, "Forbidden: Target is not a calendar collection")
        evaluate_preconditions(request, existing)
        scope_paths = (
            (path.canonical,)
            if existing is not None
            else (path.canonical, path.collection_path.canonical)
        )
        required_locks = await collect_locks_for_paths(self.ctx.store, scope_paths)
        enforce_write_locks(request, required_locks, parsed_if)

    async def handle_put(self, request: web.Request) -> web.Response:
        """Handle PUT request to create or replace an iCalendar object resource."""
        path = resource_path(request)
        # Pre-check before buffering so 403/409/412/423 rejections read zero body bytes.
        await self._check_put_access(
            request, path, await self.ctx.store.get_resource(path)
        )
        charset = _parse_calendar_content_type(request)
        if charset is None:
            raise DavHttpError.from_dav_error(
                CALDAV, CalDavProp.SUPPORTED_CALENDAR_DATA
            )

        # Defer size errors until after re-checking ACL/preconditions under the lock.
        body_error: DavHttpError | None = None
        try:
            body = await read_bounded_body(request, self.ctx.max_resource_size)
        except DavHttpError as err:
            body = b""
            body_error = err

        async with self.ctx.locks.lock(path.collection_path):
            async with self.ctx.store.transaction(write=True):
                existing = await self.ctx.store.get_resource(path)
                await self._check_put_access(request, path, existing)
                if body_error is not None:
                    raise body_error

                try:
                    ics_content = body.decode(charset)
                except UnicodeDecodeError:
                    return dav_error_response(CALDAV, "valid-calendar-data")

                validation = validate_calendar_object(ics_content)
                if (
                    validation.error_condition is not None
                    or validation.uid is None
                    or validation.component_type is None
                ):
                    return dav_error_response(
                        CALDAV, validation.error_condition or "valid-calendar-data"
                    )

                allowed = await self._get_supported_components(path.collection_path)
                if validation.component_type not in allowed:
                    raise DavHttpError.from_dav_error(
                        CALDAV, "supported-calendar-component"
                    )

                await self._check_uid_conflict(path, validation.uid, existing)

                etag = hashlib.sha256(body).hexdigest()[:16]
                resource = CalendarResource(
                    path=path,
                    etag=etag,
                    ics_data=ics_content,
                    uid=validation.uid,
                    content_type=DEFAULT_CALENDAR_CONTENT_TYPE,
                )
                await self.ctx.store.save_resource(resource)
                return web.Response(
                    status=204 if existing else 201, headers={"ETag": f'"{etag}"'}
                )

    async def handle_delete(self, request: web.Request) -> web.Response:
        """Handle DELETE request to remove a calendar object resource."""
        path = resource_path(request)
        async with self.ctx.locks.lock(path.collection_path):
            async with self.ctx.store.transaction(write=True):
                parent_href = collection_href(path.collection_path)
                await check_privileges(
                    request,
                    self.ctx,
                    [(parent_href, _UNBIND_PRIV)],
                )
                parsed_if = await evaluate_if_header(
                    request,
                    self.ctx,
                    path.canonical,
                    authorized_paths=(path.canonical, parent_href),
                )
                existing = await self.ctx.store.get_resource(path)
                evaluate_preconditions(request, existing)
                required_locks = await collect_locks_for_paths(
                    self.ctx.store, (path.canonical, path.collection_path.canonical)
                )
                enforce_write_locks(request, required_locks, parsed_if)

                if not await self.ctx.store.delete_resource(path):
                    return web.Response(status=404, text="Resource Not Found")
                return web.Response(status=204)

    async def _check_copymove_dest_privileges(
        self,
        request: web.Request,
        dest_path: ResourcePath,
        dst_res: CalendarResource | None,
        *,
        is_move: bool,
    ) -> None:
        """Enforce RFC 3744 Appendix B destination privileges for COPY and MOVE."""
        dst_coll = collection_href(dest_path.collection_path)
        if is_move:
            # RFC 3744 Appendix B only requires destination UNBIND when overwriting,
            # so drop-box callers with BIND but not UNBIND can observe 403 vs 201.
            if dst_res is not None:
                await check_privileges(request, self.ctx, [(dst_coll, _UNBIND_PRIV)])
            return
        if dst_res is None:
            await check_privileges(request, self.ctx, [(dst_coll, _BIND_PRIV)])
            return
        try:
            await check_privileges(
                request,
                self.ctx,
                [
                    (dest_path.canonical, _WRITE_CONTENT_PRIV),
                    (dest_path.canonical, _WRITE_PROPS_PRIV),
                ],
            )
        except DavHttpError:
            # Report BIND denial when the caller lacks both BIND and write so they
            # cannot distinguish an existing destination from an unmapped URL.
            await check_privileges(request, self.ctx, [(dst_coll, _BIND_PRIV)])
            raise

    async def _check_copymove_domain_rules(
        self,
        src_path: ResourcePath,
        src_res: CalendarResource,
        dest_path: ResourcePath,
        dst_res: CalendarResource | None,
        *,
        is_move: bool,
    ) -> None:
        """Enforce calendar collection, size, component-type, and UID rules for COPY and MOVE."""
        if (
            await self.ctx.store.get_collection_kind(dest_path.collection_path)
            == CollectionKind.COLLECTION
        ):
            raise DavHttpError(
                403, "Forbidden: Destination is not a calendar collection"
            )
        if (
            self.ctx.max_resource_size is not None
            and len(src_res.ics_data.encode("utf-8")) > self.ctx.max_resource_size
        ):
            raise max_resource_size_error()
        validation = validate_calendar_object(src_res.ics_data)
        if (
            validation.error_condition is not None
            or validation.component_type is None
            or validation.uid is None
        ):
            raise DavHttpError.from_dav_error(
                CALDAV, validation.error_condition or "valid-calendar-data"
            )
        allowed = await self._get_supported_components(dest_path.collection_path)
        if validation.component_type not in allowed:
            raise DavHttpError.from_dav_error(CALDAV, "supported-calendar-component")
        src_uid = validation.uid
        exclude = (
            src_path
            if (is_move and src_path.collection_path == dest_path.collection_path)
            else dest_path
        )
        await self._check_uid_conflict(
            dest_path, src_uid, dst_res, exclude_path=exclude
        )

    async def _validate_copymove(
        self,
        request: web.Request,
        src_path: ResourcePath,
        dest_path: ResourcePath,
        overwrite: bool,
        *,
        is_move: bool,
    ) -> None:
        """Validate ACL privileges, preconditions, write locks, and CalDAV rules."""
        src_coll = collection_href(src_path.collection_path)
        dst_coll = collection_href(dest_path.collection_path)
        initial_checks = (
            [(src_coll, _UNBIND_PRIV), (dst_coll, _BIND_PRIV)]
            if is_move
            else [(src_path.canonical, _READ_PRIV)]
        )
        await check_privileges(request, self.ctx, initial_checks)

        src_res = await self.ctx.store.get_resource(src_path)
        if src_res is None:
            src_auth = (
                (src_path.canonical, src_coll) if is_move else (src_path.canonical,)
            )
            await evaluate_if_header(
                request, self.ctx, src_path.canonical, authorized_paths=src_auth
            )
            raise DavHttpError(404, "Source Resource Not Found")
        if src_path.canonical == dest_path.canonical:
            raise DavHttpError(403, "Forbidden: Source and destination are identical")
        if not await self.ctx.store.collection_exists(dest_path.collection_path):
            if not is_move:
                await check_privileges(request, self.ctx, [(dst_coll, _BIND_PRIV)])
            raise DavHttpError(
                409, "Conflict: Destination intermediate collection does not exist"
            )

        dst_res = await self.ctx.store.get_resource(dest_path)
        await self._check_copymove_dest_privileges(
            request, dest_path, dst_res, is_move=is_move
        )
        auth_paths, scope_paths = _copymove_lock_scopes(
            src_path, dest_path, dst_res, is_move=is_move
        )
        parsed_if = await evaluate_if_header(
            request, self.ctx, src_path.canonical, authorized_paths=auth_paths
        )
        if dst_res is not None and not overwrite:
            raise DavHttpError(
                412,
                "Precondition Failed: Destination resource exists and Overwrite is F",
            )
        evaluate_preconditions(request, src_res)
        required_locks = await collect_locks_for_paths(self.ctx.store, scope_paths)
        enforce_write_locks(request, required_locks, parsed_if)
        await self._check_copymove_domain_rules(
            src_path, src_res, dest_path, dst_res, is_move=is_move
        )

    async def _handle_copymove(
        self, request: web.Request, *, is_move: bool
    ) -> web.Response:
        """Execute a COPY (RFC 4918 §9.8) or MOVE (RFC 4918 §9.9) request."""
        src_path = resource_path(request)
        dest_path, overwrite = parse_destination_and_overwrite(request)
        async with self.ctx.locks.lock(
            src_path.collection_path, dest_path.collection_path
        ):
            async with self.ctx.store.transaction(write=True):
                await self._validate_copymove(
                    request, src_path, dest_path, overwrite, is_move=is_move
                )
                transfer = (
                    self.ctx.store.move_resource
                    if is_move
                    else self.ctx.store.copy_resource
                )
                overwritten = await transfer(src_path, dest_path, overwrite=overwrite)
                return web.Response(status=204 if overwritten else 201)

    async def handle_copy(self, request: web.Request) -> web.Response:
        """Handle COPY request (RFC 4918 §9.8) to duplicate a resource."""
        return await self._handle_copymove(request, is_move=False)

    async def handle_move(self, request: web.Request) -> web.Response:
        """Handle MOVE request (RFC 4918 §9.9) to relocate a resource."""
        return await self._handle_copymove(request, is_move=True)

    async def _check_proppatch_state(
        self, request: web.Request, path: ResourcePath
    ) -> None:
        """Enforce WRITE_PROPERTIES, preconditions, and write locks."""
        await check_privileges(request, self.ctx, [(path.canonical, _WRITE_PROPS_PRIV)])
        parsed_if = await evaluate_if_header(
            request,
            self.ctx,
            path.canonical,
            authorized_paths=(path.canonical,),
        )
        existing = await self.ctx.store.get_resource(path)
        if existing is None:
            raise DavHttpError(404, "Resource Not Found")
        evaluate_preconditions(request, existing)
        required_locks = await collect_locks_for_paths(
            self.ctx.store, (path.canonical,)
        )
        enforce_write_locks(request, required_locks, parsed_if)

    async def handle_proppatch(self, request: web.Request) -> web.Response:
        """Handle PROPPATCH request (RFC 4918 §9.2) to update resource properties."""
        path = resource_path(request)
        await self._check_proppatch_state(request, path)
        body_bytes = await request.read()
        async with self.ctx.locks.lock(path.collection_path):
            async with self.ctx.store.transaction(write=True):
                await self._check_proppatch_state(request, path)
                return await apply_proppatch(
                    body_bytes, self.ctx.store, path, is_calendar_collection=False
                )
