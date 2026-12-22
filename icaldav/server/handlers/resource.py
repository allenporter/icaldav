"""Server resource handlers for HTTP GET, PUT, DELETE, COPY, MOVE, and PROPPATCH operations.

RFC Reference:
    - RFC 4918 Section 9.2: PROPPATCH Method.
    - RFC 4918 Section 9.7: DELETE Method.
    - RFC 4918 Section 9.8: COPY Method.
    - RFC 4918 Section 9.9: MOVE Method.
    - RFC 4791 Section 5.2: Calendar Object Resources (GET).
    - RFC 4791 Section 5.3: Creating/Replacing Calendar Object Resources (PUT).
"""

import hashlib
from urllib.parse import SplitResult, unquote, urlsplit

from aiohttp import web

from icaldav.engine.validation import extract_calendar_uid, validate_calendar_object
from icaldav.server.handlers.access import check_privileges, collection_href
from icaldav.server.handlers.decorators import path_args
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalStore
from icaldav.store.types import (
    CalendarResource,
    LocalStore,
    PropertyTag,
    ResourcePath,
)
from icaldav.xml.error import build_dav_error_xml
from icaldav.xml.namespaces import (
    CALDAV,
    CALSERVER,
    DAV,
    CalDavProp,
    CalServerProp,
    DavPrivilege,
    DavProp,
)
from icaldav.xml.proppatch.request import parse_proppatch_request
from icaldav.xml.proppatch.response import build_proppatch_response_xml

PROTECTED_PROPERTIES = {
    (DAV, DavProp.RESOURCETYPE),
    (DAV, DavProp.GETETAG),
    (DAV, DavProp.CURRENT_USER_PRINCIPAL),
    (DAV, DavProp.PRINCIPAL_URL),
    (DAV, DavProp.OWNER),
    (DAV, DavProp.GROUP),
    (DAV, DavProp.SUPPORTED_PRIVILEGE_SET),
    (DAV, DavProp.CURRENT_USER_PRIVILEGE_SET),
    (DAV, DavProp.ACL),
    (DAV, DavProp.ACL_RESTRICTIONS),
    (DAV, DavProp.INHERITED_ACL_SET),
    (DAV, DavProp.PRINCIPAL_COLLECTION_SET),
    (DAV, DavProp.SUPPORTED_REPORT_SET),
    (DAV, DavProp.SYNC_TOKEN),
    (CALDAV, CalDavProp.CALENDAR_HOME_SET),
    (CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET),
    (CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET),
    (CALDAV, CalDavProp.MAX_RESOURCE_SIZE),
    (CALSERVER, CalServerProp.GETCTAG),
}


def _normalize_etag(etag: str) -> str:
    """Normalize an HTTP ETag by stripping whitespace, quotes, and weak validator prefix."""
    cleaned = etag.strip()
    cleaned = cleaned.removeprefix("W/")
    return cleaned.strip('"')


def _parse_strong_etag(tag: str) -> str | None:
    """Return the unquoted opaque-tag iff `tag` is a syntactically valid strong ETag."""
    cleaned = tag.strip()
    if len(cleaned) >= 2 and cleaned[0] == '"' and cleaned[-1] == '"':
        inner = cleaned[1:-1]
        if '"' not in inner:
            return inner
    return None


def _check_if_match(
    if_match: str, existing: CalendarResource | None
) -> web.Response | None:
    tags = [t.strip() for t in if_match.split(",")]
    if "*" in tags:
        if existing is None:
            return web.Response(
                status=412, text="Precondition Failed: Resource does not exist"
            )
        return None

    if existing is None:
        return web.Response(
            status=412, text="Precondition Failed: Resource does not exist"
        )

    # RFC 9110 §13.1.1 & §8.8.3.2: If-Match MUST use strong comparison;
    # weak ETags (W/...) and unquoted/malformed tags never match.
    if existing.etag.strip().startswith("W/"):
        return web.Response(status=412, text="Precondition Failed: Weak ETag")
    existing_clean = existing.etag.strip().strip('"')
    strong_tags = {s for t in tags if (s := _parse_strong_etag(t)) is not None}
    if existing_clean not in strong_tags:
        return web.Response(status=412, text="Precondition Failed: ETag mismatch")
    return None


def _check_if_none_match(
    if_none_match: str, existing: CalendarResource | None
) -> web.Response | None:
    tags = [t.strip() for t in if_none_match.split(",")]
    if "*" in tags:
        if existing is not None:
            return web.Response(
                status=412, text="Precondition Failed: Resource already exists"
            )
        return None

    if existing is not None:
        existing_clean = _normalize_etag(existing.etag)
        matched_tags = {_normalize_etag(t) for t in tags}
        if existing_clean in matched_tags:
            return web.Response(status=412, text="Precondition Failed: ETag match")
    return None


def _check_preconditions(
    request: web.Request, existing: CalendarResource | None
) -> web.Response | None:
    if_match = request.headers.get("If-Match")
    if if_match is not None:
        resp = _check_if_match(if_match, existing)
        if resp is not None:
            return resp

    if_none_match = request.headers.get("If-None-Match")
    if if_none_match is not None:
        resp = _check_if_none_match(if_none_match, existing)
        if resp is not None:
            return resp

    return None


def _validate_absolute_destination(
    request: web.Request, parsed: SplitResult
) -> web.Response | None:
    """Validate that an absolute Destination URI targets the same scheme, host, and port (RFC 4918 §10.3)."""
    if not parsed.netloc or not parsed.hostname:
        return web.Response(status=400, text="Bad Request: Invalid Destination URI")
    try:
        dest_port = parsed.port
    except ValueError:
        return web.Response(status=400, text="Bad Request: Invalid Destination port")

    dest_scheme = parsed.scheme.lower()
    if dest_port is None:
        dest_port = (
            443 if dest_scheme == "https" else 80 if dest_scheme == "http" else None
        )
    dest_host = (parsed.hostname or "").lower()

    req_scheme = request.url.scheme.lower()
    req_host = (request.url.host or "").lower()
    req_port = request.url.port

    if (dest_scheme, dest_host, dest_port) != (req_scheme, req_host, req_port):
        return web.Response(
            status=502, text="Bad Gateway: Destination on external server"
        )
    return None


def _parse_destination_url(
    request: web.Request,
) -> tuple[SplitResult | None, web.Response | None]:
    """Extract and syntax-check a single non-empty Destination header as a URL tuple."""
    dest_headers = request.headers.getall("Destination", [])
    if len(dest_headers) != 1 or not (raw_dest := dest_headers[0].strip()):
        return None, web.Response(
            status=400, text="Bad Request: Missing or duplicate Destination header"
        )
    if "#" in raw_dest or any(ord(c) < 0x21 or ord(c) >= 0x7F for c in raw_dest):
        return None, web.Response(
            status=400, text="Bad Request: Invalid Destination URI"
        )
    try:
        return urlsplit(raw_dest), None
    except ValueError:
        return None, web.Response(
            status=400, text="Bad Request: Invalid Destination URI"
        )


def _parse_destination_path(
    request: web.Request,
) -> tuple[ResourcePath | None, web.Response | None]:
    """Parse and validate the RFC 4918 §8.3/§10.3 Destination header into a ResourcePath."""
    parsed, parse_err = _parse_destination_url(request)
    if parse_err is not None or parsed is None:
        return None, parse_err

    if parsed.scheme:
        if err := _validate_absolute_destination(request, parsed):
            return None, err
    elif parsed.netloc or not parsed.path.startswith("/"):
        return None, web.Response(
            status=400,
            text="Bad Request: Destination must be absolute-URI or path-absolute",
        )

    if any(
        (dec := unquote(seg)) in (".", "..") or "/" in dec
        for seg in parsed.path.split("/")
    ):
        return None, web.Response(
            status=400, text="Bad Request: Destination must not contain dot-segments"
        )

    try:
        dest_path = ResourcePath.parse(parsed.path)
    except ValueError:
        return None, web.Response(
            status=400, text="Bad Request: Invalid Destination path"
        )
    if dest_path.canonical == "/":
        return None, web.Response(
            status=400, text="Bad Request: Destination cannot be root collection"
        )
    return dest_path, None


def _parse_overwrite_header(
    request: web.Request,
) -> tuple[bool, web.Response | None]:
    """Parse RFC 4918 §10.6 Overwrite header (default 'T')."""
    overwrite_headers = request.headers.getall("Overwrite", [])
    if len(overwrite_headers) > 1:
        return True, web.Response(
            status=400, text="Bad Request: Duplicate Overwrite header"
        )
    overwrite_hdr = overwrite_headers[0].strip().upper() if overwrite_headers else "T"
    if overwrite_hdr == "T":
        return True, None
    if overwrite_hdr == "F":
        return False, None
    return True, web.Response(
        status=400, text="Bad Request: Invalid Overwrite header value"
    )


def _parse_destination_and_overwrite(
    request: web.Request,
) -> tuple[ResourcePath | None, bool, web.Response | None]:
    """Parse and validate Destination and Overwrite HTTP headers for COPY and MOVE."""
    dest_path, dest_err = _parse_destination_path(request)
    if dest_err is not None or dest_path is None:
        return None, True, dest_err

    overwrite, ow_err = _parse_overwrite_header(request)
    if ow_err is not None:
        return None, True, ow_err
    return dest_path, overwrite, None


COLLECTION_ONLY_CALDAV_PROPERTIES: frozenset[tuple[str, str]] = frozenset(
    {
        (CALDAV, CalDavProp.CALENDAR_DESCRIPTION),
        (CALDAV, CalDavProp.CALENDAR_TIMEZONE),
    }
)


def _validate_proppatch_properties(
    set_props: dict[PropertyTag, str],
    remove_props: list[PropertyTag],
    *,
    extra_protected: frozenset[tuple[str, str]] | None = None,
) -> tuple[list[PropertyTag], dict[PropertyTag, int]]:
    """Validate requested properties against protected live properties."""
    protected = (
        PROTECTED_PROPERTIES | extra_protected
        if extra_protected
        else PROTECTED_PROPERTIES
    )
    failed_props: dict[PropertyTag, int] = {}
    ok_props: list[PropertyTag] = []

    for tag in list(set_props.keys()) + remove_props:
        if (tag.namespace, tag.name) in protected:
            failed_props[tag] = 403
        else:
            ok_props.append(tag)

    return ok_props, failed_props


_READ_CHUNK_SIZE = 65536


def _max_resource_size_error() -> web.Response:
    """Return RFC 4791 §5.3.2.1 403 Forbidden with <D:error><C:max-resource-size/></D:error>."""
    return web.Response(
        status=403,
        body=build_dav_error_xml(CALDAV, CalDavProp.MAX_RESOURCE_SIZE),
        content_type="application/xml",
        charset="utf-8",
    )


async def _read_bounded_body(
    request: web.Request,
    max_resource_size: int | None,
) -> tuple[bytes | None, web.Response | None]:
    """Read a PUT request body enforcing `max_resource_size` without aiohttp 413 truncation."""
    if max_resource_size is None:
        chunks: list[bytes] = []
        while chunk := await request.content.read(_READ_CHUNK_SIZE):
            chunks.append(chunk)
        return b"".join(chunks), None
    content_encoding = request.headers.get("Content-Encoding", "").strip().lower()
    if (
        content_encoding in ("", "identity")
        and request.content_length is not None
        and request.content_length > max_resource_size
    ):
        return None, _max_resource_size_error()

    chunks = []
    total = 0
    while True:
        remaining = max_resource_size + 1 - total
        chunk = await request.content.read(min(_READ_CHUNK_SIZE, remaining))
        if not chunk:
            break
        total += len(chunk)
        if total > max_resource_size:
            return None, _max_resource_size_error()
        chunks.append(chunk)
    return b"".join(chunks), None


class ResourceHandler:
    """Handler for calendar resource CRUD and manipulation operations (GET, PUT, DELETE, COPY, MOVE, PROPPATCH)."""

    def __init__(
        self,
        store: LocalStore,
        principal_store: PrincipalStore | None = None,
        *,
        max_resource_size: int | None,
    ) -> None:
        self.store = store
        self.principal_store = principal_store or InMemoryPrincipalStore()
        self.max_resource_size = max_resource_size

    @path_args
    async def handle_get(
        self, request: web.Request, collection_id: str, resource_id: str
    ) -> web.Response:
        """Handle GET request to retrieve a raw calendar object resource."""
        path = ResourcePath.parse(f"/{collection_id}/{resource_id}")

        resource = await self.store.get_resource(path)
        if not resource:
            return web.Response(status=404, text="Resource Not Found")

        if denied := await check_privileges(
            request,
            self.store,
            self.principal_store,
            [(path.canonical, PropertyTag(DAV, DavPrivilege.READ))],
        ):
            return denied

        clean_etag = resource.etag.strip('"')
        headers = {"ETag": f'"{clean_etag}"'}
        return web.Response(
            status=200,
            text=resource.ics_data,
            content_type="text/calendar",
            charset="utf-8",
            headers=headers,
        )

    async def _check_caldav_uid_conflict(
        self,
        path: ResourcePath,
        uid: str,
        existing: CalendarResource | None,
    ) -> web.Response | None:
        if existing is not None:
            existing_uid = existing.uid or extract_calendar_uid(existing.ics_data)
            if existing_uid is not None and existing_uid != uid:
                return web.Response(
                    status=403,
                    body=build_dav_error_xml(
                        CALDAV, "no-uid-conflict", href=path.canonical
                    ),
                    content_type="application/xml",
                    charset="utf-8",
                )
        conflict_path = await self.store.find_resource_by_uid(
            path.collection_path, uid, exclude_path=path
        )
        if conflict_path is not None:
            return web.Response(
                status=403,
                body=build_dav_error_xml(
                    CALDAV, "no-uid-conflict", href=conflict_path.canonical
                ),
                content_type="application/xml",
                charset="utf-8",
            )
        return None

    @path_args
    async def handle_put(
        self, request: web.Request, collection_id: str, resource_id: str
    ) -> web.Response:
        """Handle PUT request to create or replace an iCalendar object resource file."""
        path = ResourcePath.parse(f"/{collection_id}/{resource_id}")

        existing = await self.store.get_resource(path)
        put_check = (
            (path.canonical, PropertyTag(DAV, DavPrivilege.WRITE_CONTENT))
            if existing is not None
            else (
                collection_href(path.collection_path),
                PropertyTag(DAV, DavPrivilege.BIND),
            )
        )
        if denied := await check_privileges(
            request, self.store, self.principal_store, [put_check]
        ):
            return denied

        if precond_error := _check_preconditions(request, existing):
            return precond_error

        body_bytes, size_error = await _read_bounded_body(
            request, self.max_resource_size
        )
        if size_error is not None or body_bytes is None:
            return size_error or _max_resource_size_error()
        try:
            ics_content = body_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return web.Response(
                status=403,
                body=build_dav_error_xml(CALDAV, "valid-calendar-data"),
                content_type="application/xml",
                charset="utf-8",
            )

        validation = validate_calendar_object(ics_content)
        if validation.error_condition is not None or validation.uid is None:
            return web.Response(
                status=403,
                body=build_dav_error_xml(
                    CALDAV, validation.error_condition or "valid-calendar-data"
                ),
                content_type="application/xml",
                charset="utf-8",
            )

        if uid_error := await self._check_caldav_uid_conflict(
            path, validation.uid, existing
        ):
            return uid_error

        etag = hashlib.sha256(body_bytes).hexdigest()[:16]
        status = 204 if existing else 201

        resource = CalendarResource(
            path=path,
            etag=etag,
            ics_data=ics_content,
            uid=validation.uid,
        )
        await self.store.save_resource(resource)

        headers = {"ETag": f'"{etag}"'}
        return web.Response(status=status, headers=headers)

    @path_args
    async def handle_delete(
        self, request: web.Request, collection_id: str, resource_id: str
    ) -> web.Response:
        """Handle DELETE request to remove a calendar object resource."""
        path = ResourcePath.parse(f"/{collection_id}/{resource_id}")

        existing = await self.store.get_resource(path)
        if denied := await check_privileges(
            request,
            self.store,
            self.principal_store,
            [
                (
                    collection_href(path.collection_path),
                    PropertyTag(DAV, DavPrivilege.UNBIND),
                )
            ],
        ):
            return denied

        if precond_error := _check_preconditions(request, existing):
            return precond_error

        deleted = await self.store.delete_resource(path)
        if not deleted:
            return web.Response(status=404, text="Resource Not Found")

        return web.Response(status=204)

    async def _check_copymove_uid_conflict(
        self,
        src_path: ResourcePath,
        src_res: CalendarResource,
        dest_path: ResourcePath,
        dst_res: CalendarResource | None,
        *,
        is_move: bool,
    ) -> web.Response | None:
        src_uid = src_res.uid or extract_calendar_uid(src_res.ics_data)
        if src_uid is None:
            return None
        if dst_res is not None:
            dst_uid = dst_res.uid or extract_calendar_uid(dst_res.ics_data)
            if dst_uid is not None and dst_uid != src_uid:
                return web.Response(
                    status=403,
                    body=build_dav_error_xml(
                        CALDAV, "no-uid-conflict", href=dest_path.canonical
                    ),
                    content_type="application/xml",
                    charset="utf-8",
                )
        exclude = (
            src_path
            if (is_move and src_path.collection_path == dest_path.collection_path)
            else dest_path
        )
        conflict_path = await self.store.find_resource_by_uid(
            dest_path.collection_path, src_uid, exclude_path=exclude
        )
        if conflict_path is not None:
            return web.Response(
                status=403,
                body=build_dav_error_xml(
                    CALDAV, "no-uid-conflict", href=conflict_path.canonical
                ),
                content_type="application/xml",
                charset="utf-8",
            )
        return None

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
        return await check_privileges(request, self.store, self.principal_store, checks)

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
        if precond_error := _check_preconditions(request, src_res):
            return precond_error
        if (
            self.max_resource_size is not None
            and len(src_res.ics_data.encode("utf-8")) > self.max_resource_size
        ):
            return _max_resource_size_error()
        return await self._check_copymove_uid_conflict(
            src_path, src_res, dest_path, dst_res, is_move=is_move
        )

    async def _validate_copymove(
        self,
        request: web.Request,
        src_path: ResourcePath,
        *,
        is_move: bool,
    ) -> tuple[ResourcePath | None, bool, web.Response | None]:
        """Validate COPY/MOVE headers, existence, preconditions, ACL privileges, and CalDAV rules."""
        dest_path, overwrite, err_resp = _parse_destination_and_overwrite(request)
        if err_resp is not None or dest_path is None:
            return None, True, err_resp or web.Response(status=400)

        src_res = await self.store.get_resource(src_path)
        if src_res is None:
            return (
                None,
                True,
                web.Response(status=404, text="Source Resource Not Found"),
            )
        if src_path.canonical == dest_path.canonical:
            return (
                None,
                True,
                web.Response(
                    status=403, text="Forbidden: Source and destination are identical"
                ),
            )

        if not await self.store.collection_exists(dest_path.collection_path):
            return (
                None,
                True,
                web.Response(
                    status=409,
                    text="Conflict: Destination intermediate collection does not exist",
                ),
            )

        dst_res = await self.store.get_resource(dest_path)
        if dst_res is not None and not overwrite:
            return (
                None,
                True,
                web.Response(
                    status=412,
                    text="Precondition Failed: Destination resource exists and Overwrite is F",
                ),
            )
        if domain_err := await self._check_copymove_domain_rules(
            request, src_path, src_res, dest_path, dst_res, is_move=is_move
        ):
            return None, True, domain_err
        return dest_path, overwrite, None

    @path_args
    async def handle_copy(
        self, request: web.Request, collection_id: str, resource_id: str
    ) -> web.Response:
        """Handle COPY request (RFC 4918 §9.8) to duplicate a resource."""
        src_path = ResourcePath.parse(f"/{collection_id}/{resource_id}")
        dest_path, overwrite, err_resp = await self._validate_copymove(
            request, src_path, is_move=False
        )
        if err_resp is not None or dest_path is None:
            return err_resp or web.Response(status=400)

        overwritten = await self.store.copy_resource(
            src_path, dest_path, overwrite=overwrite
        )
        return web.Response(status=204 if overwritten else 201)

    @path_args
    async def handle_move(
        self, request: web.Request, collection_id: str, resource_id: str
    ) -> web.Response:
        """Handle MOVE request (RFC 4918 §9.9) to relocate a resource."""
        src_path = ResourcePath.parse(f"/{collection_id}/{resource_id}")
        dest_path, overwrite, err_resp = await self._validate_copymove(
            request, src_path, is_move=True
        )
        if err_resp is not None or dest_path is None:
            return err_resp or web.Response(status=400)

        overwritten = await self.store.move_resource(
            src_path, dest_path, overwrite=overwrite
        )
        return web.Response(status=204 if overwritten else 201)

    @path_args
    async def handle_proppatch(
        self, request: web.Request, collection_id: str, resource_id: str
    ) -> web.Response:
        """Handle PROPPATCH request (RFC 4918 §9.2) to update resource properties."""
        path = ResourcePath.parse(f"/{collection_id}/{resource_id}")
        existing = await self.store.get_resource(path)
        if existing is None:
            return web.Response(status=404, text="Resource Not Found")
        if denied := await check_privileges(
            request,
            self.store,
            self.principal_store,
            [(path.canonical, PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES))],
        ):
            return denied
        if precond_error := _check_preconditions(request, existing):
            return precond_error

        body_bytes = await request.read()
        try:
            set_props, remove_props = parse_proppatch_request(body_bytes)
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        if not set_props and not remove_props:
            return web.Response(status=400, text="Bad Request: Empty propertyupdate")

        ok_props, failed_props = _validate_proppatch_properties(
            set_props,
            remove_props,
            extra_protected=COLLECTION_ONLY_CALDAV_PROPERTIES,
        )
        if failed_props:
            resp_xml = build_proppatch_response_xml(
                path.canonical, ok_props, failed_props
            )
            return web.Response(
                status=207,
                body=resp_xml,
                content_type="application/xml",
                charset="utf-8",
            )

        await self.store.set_properties(path, set_props, remove_props)
        resp_xml = build_proppatch_response_xml(path.canonical, ok_props)
        return web.Response(
            status=207,
            body=resp_xml,
            content_type="application/xml",
            charset="utf-8",
        )
