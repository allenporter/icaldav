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
from dataclasses import dataclass

from aiohttp import web

from icaldav.engine.validation import extract_calendar_uid, validate_calendar_object
from icaldav.server.access import check_privileges, collection_href
from icaldav.server.context import ServerContext
from icaldav.server.http import (
    apply_proppatch,
    dav_error_response,
    evaluate_preconditions,
    max_resource_size_error,
    parse_destination_and_overwrite,
    prepare_proppatch,
    read_bounded_body,
    resource_path,
)
from icaldav.store.types import CalendarResource, PropertyTag, ResourcePath
from icaldav.xml.namespaces import CALDAV, DAV, DavPrivilege


@dataclass(frozen=True)
class _PreparedPut:
    """Validated iCalendar payload and strong ETag ready to commit under lock."""

    ics_data: str
    uid: str
    etag: str


class ResourceHandler:
    """Handler for calendar resource CRUD and manipulation operations."""

    def __init__(self, ctx: ServerContext) -> None:
        self.ctx = ctx

    async def handle_get(self, request: web.Request) -> web.Response:
        """Handle GET/HEAD request to retrieve a raw calendar object resource."""
        path = resource_path(request)
        resource = await self.ctx.store.get_resource(path)
        if not resource:
            return web.Response(status=404, text="Resource Not Found")

        if denied := await check_privileges(
            request, self.ctx, [(path.canonical, PropertyTag(DAV, DavPrivilege.READ))]
        ):
            return denied

        clean_etag = resource.etag.strip('"')
        return web.Response(
            status=200,
            text=resource.ics_data,
            content_type="text/calendar",
            charset="utf-8",
            headers={"ETag": f'"{clean_etag}"'},
        )

    async def _check_uid_conflict(
        self,
        target_path: ResourcePath,
        uid: str,
        existing_target: CalendarResource | None,
        *,
        exclude_path: ResourcePath | None = None,
    ) -> web.Response | None:
        """Enforce RFC 4791 §5.3.2.1 CALDAV:no-uid-conflict for PUT, COPY, and MOVE."""
        if existing_target is not None:
            existing_uid = existing_target.uid or extract_calendar_uid(
                existing_target.ics_data
            )
            if existing_uid is not None and existing_uid != uid:
                return dav_error_response(
                    CALDAV, "no-uid-conflict", href=target_path.canonical
                )
        conflict_path = await self.ctx.store.find_resource_by_uid(
            target_path.collection_path,
            uid,
            exclude_path=exclude_path or target_path,
        )
        if conflict_path is not None:
            return dav_error_response(
                CALDAV, "no-uid-conflict", href=conflict_path.canonical
            )
        return None

    async def _check_put_state(
        self, request: web.Request, path: ResourcePath
    ) -> CalendarResource | None | web.Response:
        """Return existing resource or an ACL/precondition error response for PUT."""
        existing = await self.ctx.store.get_resource(path)
        put_check = (
            (path.canonical, PropertyTag(DAV, DavPrivilege.WRITE_CONTENT))
            if existing is not None
            else (
                collection_href(path.collection_path),
                PropertyTag(DAV, DavPrivilege.BIND),
            )
        )
        if denied := await check_privileges(request, self.ctx, [put_check]):
            return denied
        if precond_error := evaluate_preconditions(request, existing):
            return precond_error
        return existing

    async def _prepare_put_payload(
        self, request: web.Request
    ) -> _PreparedPut | web.Response:
        """Read, decode, validate, and hash a PUT body outside the collection lock."""
        body = await read_bounded_body(request, self.ctx.max_resource_size)
        if isinstance(body, web.Response):
            return body
        try:
            ics_content = body.decode("utf-8")
        except UnicodeDecodeError:
            return dav_error_response(CALDAV, "valid-calendar-data")
        validation = validate_calendar_object(ics_content)
        if validation.error_condition is not None or validation.uid is None:
            return dav_error_response(
                CALDAV, validation.error_condition or "valid-calendar-data"
            )
        etag = hashlib.sha256(body).hexdigest()[:16]
        return _PreparedPut(ics_data=ics_content, uid=validation.uid, etag=etag)

    async def handle_put(self, request: web.Request) -> web.Response:
        """Handle PUT request to create or replace an iCalendar object resource."""
        path = resource_path(request)
        # Pre-check before buffering so 403/412 rejections read zero body bytes.
        pre = await self._check_put_state(request, path)
        if isinstance(pre, web.Response):
            return pre
        prepared = await self._prepare_put_payload(request)
        async with self.ctx.locks.lock(path.collection_path):
            existing = await self._check_put_state(request, path)
            if isinstance(existing, web.Response):
                return existing
            if isinstance(prepared, web.Response):
                return prepared
            if uid_error := await self._check_uid_conflict(
                path, prepared.uid, existing
            ):
                return uid_error
            resource = CalendarResource(
                path=path,
                etag=prepared.etag,
                ics_data=prepared.ics_data,
                uid=prepared.uid,
            )
            await self.ctx.store.save_resource(resource)
            return web.Response(
                status=204 if existing else 201, headers={"ETag": f'"{prepared.etag}"'}
            )

    async def handle_delete(self, request: web.Request) -> web.Response:
        """Handle DELETE request to remove a calendar object resource."""
        path = resource_path(request)
        async with self.ctx.locks.lock(path.collection_path):
            existing = await self.ctx.store.get_resource(path)
            if denied := await check_privileges(
                request,
                self.ctx,
                [
                    (
                        collection_href(path.collection_path),
                        PropertyTag(DAV, DavPrivilege.UNBIND),
                    )
                ],
            ):
                return denied

            if precond_error := evaluate_preconditions(request, existing):
                return precond_error

            if not await self.ctx.store.delete_resource(path):
                return web.Response(status=404, text="Resource Not Found")
            return web.Response(status=204)

    async def _check_copymove_privileges(
        self,
        request: web.Request,
        src_path: ResourcePath,
        dest_path: ResourcePath,
        dst_res: CalendarResource | None,
        *,
        is_move: bool,
    ) -> web.Response | None:
        """Enforce RFC 3744 Appendix B privileges for COPY and MOVE."""
        dst_coll = collection_href(dest_path.collection_path)
        if is_move:
            checks = [
                (
                    collection_href(src_path.collection_path),
                    PropertyTag(DAV, DavPrivilege.UNBIND),
                ),
                (dst_coll, PropertyTag(DAV, DavPrivilege.BIND)),
            ]
            if dst_res is not None:
                checks.append((dst_coll, PropertyTag(DAV, DavPrivilege.UNBIND)))
        elif dst_res is not None:
            checks = [
                (src_path.canonical, PropertyTag(DAV, DavPrivilege.READ)),
                (dest_path.canonical, PropertyTag(DAV, DavPrivilege.WRITE_CONTENT)),
                (dest_path.canonical, PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES)),
            ]
        else:
            checks = [
                (src_path.canonical, PropertyTag(DAV, DavPrivilege.READ)),
                (dst_coll, PropertyTag(DAV, DavPrivilege.BIND)),
            ]
        return await check_privileges(request, self.ctx, checks)

    async def _check_copymove_domain_rules(
        self,
        request: web.Request,
        src_path: ResourcePath,
        src_res: CalendarResource,
        dest_path: ResourcePath,
        dst_res: CalendarResource | None,
        *,
        is_move: bool,
    ) -> web.Response | None:
        """Enforce RFC 3744 Appendix B privileges, HTTP preconditions, and RFC 4791 §5.3.2.1 rules."""
        if denied := await self._check_copymove_privileges(
            request, src_path, dest_path, dst_res, is_move=is_move
        ):
            return denied
        if precond_error := evaluate_preconditions(request, src_res):
            return precond_error
        if (
            self.ctx.max_resource_size is not None
            and len(src_res.ics_data.encode("utf-8")) > self.ctx.max_resource_size
        ):
            return max_resource_size_error()
        src_uid = src_res.uid or extract_calendar_uid(src_res.ics_data)
        if src_uid is None:
            return None
        exclude = (
            src_path
            if (is_move and src_path.collection_path == dest_path.collection_path)
            else dest_path
        )
        return await self._check_uid_conflict(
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
    ) -> web.Response | None:
        """Validate COPY/MOVE existence, preconditions, ACL privileges, and CalDAV rules."""
        src_res = await self.ctx.store.get_resource(src_path)
        if src_res is None:
            return web.Response(status=404, text="Source Resource Not Found")
        if src_path.canonical == dest_path.canonical:
            return web.Response(
                status=403, text="Forbidden: Source and destination are identical"
            )
        if not await self.ctx.store.collection_exists(dest_path.collection_path):
            return web.Response(
                status=409,
                text="Conflict: Destination intermediate collection does not exist",
            )

        dst_res = await self.ctx.store.get_resource(dest_path)
        if dst_res is not None and not overwrite:
            return web.Response(
                status=412,
                text="Precondition Failed: Destination resource exists and Overwrite is F",
            )
        return await self._check_copymove_domain_rules(
            request, src_path, src_res, dest_path, dst_res, is_move=is_move
        )

    async def handle_copy(self, request: web.Request) -> web.Response:
        """Handle COPY request (RFC 4918 §9.8) to duplicate a resource."""
        src_path = resource_path(request)
        parsed = parse_destination_and_overwrite(request)
        if isinstance(parsed, web.Response):
            return parsed
        dest_path, overwrite = parsed
        async with self.ctx.locks.lock(
            src_path.collection_path, dest_path.collection_path
        ):
            if err := await self._validate_copymove(
                request, src_path, dest_path, overwrite, is_move=False
            ):
                return err
            overwritten = await self.ctx.store.copy_resource(
                src_path, dest_path, overwrite=overwrite
            )
            return web.Response(status=204 if overwritten else 201)

    async def handle_move(self, request: web.Request) -> web.Response:
        """Handle MOVE request (RFC 4918 §9.9) to relocate a resource."""
        src_path = resource_path(request)
        parsed = parse_destination_and_overwrite(request)
        if isinstance(parsed, web.Response):
            return parsed
        dest_path, overwrite = parsed
        async with self.ctx.locks.lock(
            src_path.collection_path, dest_path.collection_path
        ):
            if err := await self._validate_copymove(
                request, src_path, dest_path, overwrite, is_move=True
            ):
                return err
            overwritten = await self.ctx.store.move_resource(
                src_path, dest_path, overwrite=overwrite
            )
            return web.Response(status=204 if overwritten else 201)

    async def _check_proppatch_state(
        self, request: web.Request, path: ResourcePath
    ) -> web.Response | None:
        """Return 404, 403, or 412 if resource PROPPATCH cannot proceed."""
        existing = await self.ctx.store.get_resource(path)
        if existing is None:
            return web.Response(status=404, text="Resource Not Found")
        if denied := await check_privileges(
            request,
            self.ctx,
            [(path.canonical, PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES))],
        ):
            return denied
        return evaluate_preconditions(request, existing)

    async def handle_proppatch(self, request: web.Request) -> web.Response:
        """Handle PROPPATCH request (RFC 4918 §9.2) to update resource properties."""
        path = resource_path(request)
        if err := await self._check_proppatch_state(request, path):
            return err
        prepared = await prepare_proppatch(request, path, is_collection=False)
        async with self.ctx.locks.lock(path.collection_path):
            if err := await self._check_proppatch_state(request, path):
                return err
            if isinstance(prepared, web.Response):
                return prepared
            return await apply_proppatch(self.ctx.store, path, prepared)
