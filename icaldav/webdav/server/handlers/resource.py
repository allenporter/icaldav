"""Server resource handlers for streaming GET/HEAD/PUT, DELETE, COPY, MOVE, and PROPPATCH.

RFC References:
    - RFC 4918 §9.2, §9.7-§9.9: PROPPATCH, DELETE, COPY, MOVE.
    - RFC 9110 §13.1, §14: Conditional requests and HTTP byte-range serving.
"""

from __future__ import annotations

from contextlib import nullcontext

from aiohttp import web

from icaldav.webdav.engine.range import (
    RangeNotSatisfiableError,
    evaluate_if_range,
    format_content_range,
    format_unsatisfiable_content_range,
    parse_byte_range,
)
from icaldav.webdav.protocol import (
    DAV,
    DavPrivilege,
    Depth,
    HttpHeader,
    HttpMethod,
    MediaType,
    format_etag,
    format_http_date,
)
from icaldav.webdav.server.access import check_privileges, collection_href, current_user
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.copymove_ops import (
    cleanup_resource_sidecars,
    collect_descendant_lock_errors,
    copy_resource_with_sidecars,
    delete_collection_for_overwrite,
    move_resource_with_sidecars,
)
from icaldav.webdav.server.handlers.proppatch import apply_proppatch
from icaldav.webdav.server.http import (
    DavHttpError,
    evaluate_if_match,
    evaluate_preconditions,
    get_request_target,
    if_none_match_matches,
    parse_destination_and_overwrite,
    xml_response,
)
from icaldav.webdav.server.locks import (
    collect_locks_for_paths,
    enforce_write_locks,
    evaluate_if_header,
)
from icaldav.webdav.server.streams import (
    StagedUpload,
    bounded_upload_stream,
    maybe_aclose,
)
from icaldav.webdav.store.protocols import TransactionalStore
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
    is_descendant_or_self,
    normalize_content_type,
)
from icaldav.webdav.xml.error import build_error_multistatus_xml

_BIND_PRIV = PropertyTag(DAV, DavPrivilege.BIND)
_UNBIND_PRIV = PropertyTag(DAV, DavPrivilege.UNBIND)
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_WRITE_CONTENT_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_CONTENT)
_WRITE_PROPS_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES)
_NO_CACHE: dict[str, str] = {HttpHeader.CACHE_CONTROL: "no-cache"}
_NO_STORE: dict[str, str] = {HttpHeader.CACHE_CONTROL: "no-store"}
_DEFAULT_PUT_CONTENT_TYPE = MediaType.OCTET_STREAM


def _resource_headers(
    ctx: WebDavContext,
    request: web.Request,
    meta: ResourceMeta,
) -> dict[str, str]:
    headers = dict(ctx.policy.get_response_headers(request, meta))
    headers[HttpHeader.ETAG] = format_etag(meta.etag)
    headers[HttpHeader.ACCEPT_RANGES] = "bytes"
    headers[HttpHeader.X_CONTENT_TYPE_OPTIONS] = "nosniff"
    # Assign via headers mapping because aiohttp rejects '; charset=...' in content_type=.
    headers[HttpHeader.CONTENT_TYPE] = meta.content_type
    if meta.last_modified is not None:
        headers[HttpHeader.LAST_MODIFIED] = format_http_date(meta.last_modified)
    return headers


def _resolve_put_content_type(request: web.Request) -> str:
    raw = request.headers.get(HttpHeader.CONTENT_TYPE)
    if raw is None:
        return _DEFAULT_PUT_CONTENT_TYPE
    try:
        return normalize_content_type(raw)
    except ValueError as err:
        raise DavHttpError(400, f"Bad Request: {err}") from err


def _resolve_byte_range(
    request: web.Request,
    meta: ResourceMeta,
    headers: dict[str, str],
) -> tuple[int, int, int, int]:
    """Return `(status, first, last, content_length)` for a `GET` request."""
    total = meta.content_length
    if request.method == HttpMethod.HEAD:
        return 200, 0, total - 1, total
    range_hdr = request.headers.get(HttpHeader.RANGE)
    if range_hdr is None or not evaluate_if_range(
        request.headers.get(HttpHeader.IF_RANGE), meta.etag, meta.last_modified
    ):
        return 200, 0, total - 1, total
    try:
        parsed = parse_byte_range(range_hdr, total)
    except RangeNotSatisfiableError as err:
        err_headers = {
            k: v
            for k, v in headers.items()
            if k.lower() != HttpHeader.CONTENT_TYPE.lower()
        }
        err_headers[HttpHeader.CONTENT_RANGE] = format_unsatisfiable_content_range(
            total
        )
        raise DavHttpError(416, "Range Not Satisfiable", headers=err_headers) from err
    if parsed is None:
        return 200, 0, total - 1, total
    first, last = parsed
    headers[HttpHeader.CONTENT_RANGE] = format_content_range(first, last, total)
    return 206, first, last, last - first + 1


def _resolve_upload_length(
    request: web.Request,
) -> int | None:
    """Validate identity encoding and return declared upload length without buffering."""
    content_encoding = (
        request.headers.get(HttpHeader.CONTENT_ENCODING, "").strip().lower()
    )
    if content_encoding not in ("", "identity"):
        # aiohttp auto-decompresses requests; reject encoded PUTs rather than losing encoding.
        raise DavHttpError(
            415,
            f"Unsupported Media Type: Content-Encoding {content_encoding!r} is not supported",
        )
    return request.content_length


def _copymove_lock_scopes(
    src_path: ResourcePath,
    dst_path: ResourcePath,
    dst_href: str,
    *,
    dst_exists: bool,
    cross_kind_overwrite: bool,
    is_move: bool,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    src_coll = collection_href(src_path.collection_path)
    dst_coll = collection_href(dst_path.collection_path)
    if is_move:
        return (
            (src_path.canonical, src_coll, dst_href, dst_coll),
            (
                src_path.canonical,
                src_path.collection_path.canonical,
                dst_path.canonical,
                dst_path.collection_path.canonical,
            ),
        )
    if dst_exists and not cross_kind_overwrite:
        return (src_path.canonical, dst_href), (dst_path.canonical,)
    # New bindings and cross-kind COPY overwrites modify dst_coll membership (RFC 4918 §7, §7.4).
    return (
        (src_path.canonical, dst_href, dst_coll),
        (dst_path.canonical, dst_path.collection_path.canonical),
    )


class ResourceHandler:
    """Handler for WebDAV resource CRUD, streaming I/O, and byte-range retrieval."""

    def __init__(self, ctx: WebDavContext) -> None:
        self.ctx = ctx

    async def handle_get(self, request: web.Request) -> web.StreamResponse:
        """Stream a resource on `GET` (with `Range`/`206`/`416`) or headers only on `HEAD`."""
        path = get_request_target(request).resource_path
        await check_privileges(request, self.ctx, [(path.canonical, _READ_PRIV)])
        await evaluate_if_header(
            request, self.ctx, path.canonical, authorized_paths=(path.canonical,)
        )
        meta = await self.ctx.store.get_resource_meta(path)
        if meta is None:
            return web.Response(status=404, text="Resource Not Found")

        evaluate_if_match(request, meta)
        headers = _resource_headers(self.ctx, request, meta)
        if if_none_match_matches(request, meta):
            not_modified_headers = {
                k: v
                for k, v in headers.items()
                if k.lower()
                not in (
                    HttpHeader.CONTENT_TYPE.lower(),
                    HttpHeader.CONTENT_LENGTH.lower(),
                )
            }
            return web.Response(status=304, headers=not_modified_headers)

        status, first, last, length = _resolve_byte_range(request, meta, headers)
        resp = web.StreamResponse(status=status, headers=headers)
        resp.content_length = length
        if request.method == HttpMethod.HEAD or length == 0:
            await resp.prepare(request)
            await resp.write_eof()
            return resp

        stream = self.ctx.store.open_read(path, start=first, end=last + 1)
        try:
            await resp.prepare(request)
            async for chunk in stream:
                if chunk:
                    await resp.write(chunk)
            await resp.write_eof()
            return resp
        finally:
            await maybe_aclose(stream)

    async def _check_put_access(
        self,
        request: web.Request,
        path: ResourcePath,
        existing: ResourceMeta | None,
        content_type: str,
        declared_length: int | None,
    ) -> None:
        put_check = (
            (path.canonical, _WRITE_CONTENT_PRIV)
            if existing is not None
            else (collection_href(path.collection_path), _BIND_PRIV)
        )
        await check_privileges(request, self.ctx, [put_check])
        if (
            existing is None
            and await self.ctx.store.get_collection_meta(path.collection_path) is None
        ):
            raise DavHttpError(409, "Conflict: Parent collection does not exist")
        auth_paths = (
            (path.canonical,)
            if existing is not None
            else (path.canonical, collection_href(path.collection_path))
        )
        parsed_if = await evaluate_if_header(
            request, self.ctx, path.canonical, authorized_paths=auth_paths
        )
        evaluate_preconditions(request, existing)
        scope_paths = (
            (path.canonical,)
            if existing is not None
            else (path.canonical, path.collection_path.canonical)
        )
        required_locks = await collect_locks_for_paths(self.ctx, scope_paths)
        enforce_write_locks(request, self.ctx, required_locks, parsed_if)
        await self.ctx.policy.check_put(
            request,
            path,
            content_type=content_type,
            content_length=declared_length,
            existing=existing,
        )

    async def _stage_upload_body(
        self,
        request: web.Request,
        path: ResourcePath,
        content_type: str,
        declared_length: int | None,
        staged: StagedUpload,
    ) -> None:
        raw_stream = bounded_upload_stream(
            request,
            self.ctx.max_resource_size,
            on_exceeded=lambda: self.ctx.policy.max_resource_size_error(
                request, path, self.ctx.max_resource_size or 0
            ),
        )
        try:
            async for chunk in raw_stream:
                if chunk:
                    await staged.write(chunk)
        except DavHttpError as err:
            if err.status in (403, 413):
                async with self.ctx.write_lock:
                    latest = await self.ctx.store.get_resource_meta(path)
                    await self._check_put_access(
                        request, path, latest, content_type, declared_length
                    )
            raise
        finally:
            await raw_stream.aclose()

    async def _commit_staged_put(
        self,
        request: web.Request,
        path: ResourcePath,
        content_type: str,
        declared_length: int | None,
        staged: StagedUpload,
    ) -> web.Response:
        # Re-verify ACL, preconditions, locks, and size under write_lock (and one tx if supported).
        async with self.ctx.write_lock:
            tx = (
                self.ctx.store.transaction(write=True)
                if isinstance(self.ctx.store, TransactionalStore)
                else nullcontext()
            )
            async with tx:
                existing = await self.ctx.store.get_resource_meta(path)
                await self._check_put_access(
                    request, path, existing, content_type, declared_length
                )
                staged_iter = staged.iter_chunks()
                upload_stream = self.ctx.policy.wrap_put_stream(
                    request,
                    path,
                    staged_iter,
                    content_type=content_type,
                    content_length=declared_length,
                    existing=existing,
                )
                try:
                    meta = await self.ctx.store.write_resource(
                        path,
                        upload_stream,
                        content_type=content_type,
                        expected_length=declared_length,
                    )
                except FileNotFoundError as err:
                    raise DavHttpError(
                        409, "Conflict: Parent collection does not exist"
                    ) from err
                except IsADirectoryError as err:
                    raise DavHttpError(
                        405, "Method Not Allowed: Target is a collection"
                    ) from err
                except ValueError as err:
                    raise DavHttpError(400, f"Bad Request: {err}") from err
                finally:
                    if upload_stream is not staged_iter:
                        await maybe_aclose(upload_stream)
                    await staged_iter.aclose()
                if self.ctx.external_sync_store is not None:
                    await self.ctx.external_sync_store.record_change(
                        path.collection_path, path, deleted=False
                    )
                return web.Response(
                    status=204 if existing is not None else 201,
                    headers={HttpHeader.ETAG: format_etag(meta.etag)},
                )

    async def handle_put(self, request: web.Request) -> web.Response:
        """Stream a `PUT` upload with mid-stream `max_resource_size` enforcement."""
        if HttpHeader.CONTENT_RANGE in request.headers:
            raise DavHttpError(
                400, "Bad Request: Content-Range is not supported on PUT"
            )
        path = get_request_target(request).resource_path
        content_type = _resolve_put_content_type(request)
        declared_length = _resolve_upload_length(request)

        # Validate access and stage body outside write_lock so slow uploads never stall other writers.
        initial_existing = await self.ctx.store.get_resource_meta(path)
        await self._check_put_access(
            request, path, initial_existing, content_type, declared_length
        )
        if (
            declared_length is not None
            and self.ctx.max_resource_size is not None
            and declared_length > self.ctx.max_resource_size
        ):
            raise self.ctx.policy.max_resource_size_error(
                request, path, self.ctx.max_resource_size
            )
        staged = StagedUpload()
        try:
            await self._stage_upload_body(
                request, path, content_type, declared_length, staged
            )
            return await self._commit_staged_put(
                request, path, content_type, declared_length, staged
            )
        finally:
            await staged.aclose()

    async def handle_delete(self, request: web.Request) -> web.Response:
        """Delete a resource, clearing its sidecar properties, ACL, and locks."""
        path = get_request_target(request).resource_path
        async with self.ctx.write_lock:
            parent_href = collection_href(path.collection_path)
            await check_privileges(request, self.ctx, [(parent_href, _UNBIND_PRIV)])
            parsed_if = await evaluate_if_header(
                request,
                self.ctx,
                path.canonical,
                authorized_paths=(path.canonical, parent_href),
            )
            existing = await self.ctx.store.get_resource_meta(path)
            # RFC 9110 §13.2.1: ignore preconditions when unconditioned DELETE would return 404.
            if existing is not None:
                evaluate_preconditions(request, existing)
            required_locks = await collect_locks_for_paths(
                self.ctx, (path.canonical, path.collection_path.canonical)
            )
            enforce_write_locks(request, self.ctx, required_locks, parsed_if)
            await self.ctx.policy.check_delete(request, path, is_collection=False)
            if not await self.ctx.store.delete_resource(path):
                return web.Response(status=404, text="Resource Not Found")
            await cleanup_resource_sidecars(self.ctx, path, delete_locks=True)
            return web.Response(status=204)

    async def _check_copymove_dest_privileges(
        self,
        request: web.Request,
        dst_path: ResourcePath,
        dst_href: str,
        *,
        dst_exists: bool,
        is_move: bool,
    ) -> None:
        dst_coll = collection_href(dst_path.collection_path)
        if is_move:
            if dst_exists:
                await check_privileges(request, self.ctx, [(dst_coll, _UNBIND_PRIV)])
            return
        if not dst_exists:
            await check_privileges(request, self.ctx, [(dst_coll, _BIND_PRIV)])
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
            await check_privileges(request, self.ctx, [(dst_coll, _BIND_PRIV)])
            raise

    async def _validate_copymove(
        self,
        request: web.Request,
        src_path: ResourcePath,
        dst_path: ResourcePath,
        overwrite: bool,
        *,
        is_move: bool,
    ) -> tuple[ResourceMeta, ResourceMeta | CollectionMeta | None, frozenset[str]]:
        src_coll = collection_href(src_path.collection_path)
        dst_coll = collection_href(dst_path.collection_path)
        initial_checks = (
            [(src_coll, _UNBIND_PRIV), (dst_coll, _BIND_PRIV)]
            if is_move
            else [(src_path.canonical, _READ_PRIV)]
        )
        await check_privileges(request, self.ctx, initial_checks)
        src_res = await self.ctx.store.get_resource_meta(src_path)
        if src_res is None:
            auth = (src_path.canonical, src_coll) if is_move else (src_path.canonical,)
            await evaluate_if_header(
                request, self.ctx, src_path.canonical, authorized_paths=auth
            )
            raise DavHttpError(404, "Source Resource Not Found")
        if src_path == dst_path:
            raise DavHttpError(403, "Forbidden: Source and destination are identical")
        dst_coll_path = CollectionPath(path=dst_path.canonical)
        dst_coll_meta = await self.ctx.store.get_collection_meta(dst_coll_path)
        if dst_coll_meta is not None and is_descendant_or_self(
            src_path.canonical, dst_coll_path.canonical
        ):
            raise DavHttpError(
                403, "Forbidden: Cannot copy or move resource over ancestor collection"
            )
        if await self.ctx.store.get_collection_meta(dst_path.collection_path) is None:
            if not is_move:
                await check_privileges(request, self.ctx, [(dst_coll, _BIND_PRIV)])
            raise DavHttpError(
                409, "Conflict: Destination intermediate collection does not exist"
            )
        dst_meta: ResourceMeta | CollectionMeta | None = (
            dst_coll_meta
            if dst_coll_meta is not None
            else await self.ctx.store.get_resource_meta(dst_path)
        )
        dst_href = (
            collection_href(dst_coll_path)
            if dst_coll_meta is not None
            else dst_path.canonical
        )
        await self._check_copymove_dest_privileges(
            request,
            dst_path,
            dst_href,
            dst_exists=(dst_meta is not None),
            is_move=is_move,
        )
        auth_paths, scope_paths = _copymove_lock_scopes(
            src_path,
            dst_path,
            dst_href,
            dst_exists=(dst_meta is not None),
            cross_kind_overwrite=(dst_coll_meta is not None),
            is_move=is_move,
        )
        parsed_if = await evaluate_if_header(
            request, self.ctx, src_path.canonical, authorized_paths=auth_paths
        )
        if dst_meta is not None and not overwrite:
            raise DavHttpError(
                412,
                "Precondition Failed: Destination exists and Overwrite is F",
            )
        evaluate_preconditions(request, src_res)
        required_locks = await collect_locks_for_paths(self.ctx, scope_paths)
        enforce_write_locks(request, self.ctx, required_locks, parsed_if)
        submitted = parsed_if.submitted_tokens if parsed_if is not None else frozenset()
        return src_res, dst_meta, submitted

    async def _handle_copymove(
        self, request: web.Request, *, is_move: bool
    ) -> web.Response:
        src_path = get_request_target(request).resource_path
        dest_segments, overwrite = parse_destination_and_overwrite(
            request, base_path=self.ctx.base_path
        )
        if not dest_segments:
            raise DavHttpError(
                400, "Bad Request: Destination cannot be root collection"
            )
        if self.ctx.principal_store is not None and dest_segments[0] == "principals":
            raise DavHttpError(403, "Forbidden: Cannot copy or move into /principals/")
        dst_path = ResourcePath(path=f"/{'/'.join(dest_segments)}")
        async with self.ctx.write_lock:
            src_res, dst_meta, submitted = await self._validate_copymove(
                request, src_path, dst_path, overwrite, is_move=is_move
            )
            if is_move:
                await self.ctx.policy.check_move(
                    request,
                    src_path,
                    dst_path,
                    is_collection=False,
                    overwrite=overwrite,
                    src_meta=src_res,
                    dst_meta=dst_meta,
                )
            else:
                await self.ctx.policy.check_copy(
                    request,
                    src_path,
                    dst_path,
                    is_collection=False,
                    depth=Depth.ZERO,
                    overwrite=overwrite,
                    src_meta=src_res,
                    dst_meta=dst_meta,
                )
            if isinstance(dst_meta, CollectionMeta):
                desc_errors = await collect_descendant_lock_errors(
                    self.ctx,
                    current_user(request),
                    [dst_meta.path],
                    (dst_meta.path.canonical,),
                    submitted,
                )
                if desc_errors:
                    return xml_response(
                        build_error_multistatus_xml(
                            desc_errors, base_path=self.ctx.base_path
                        ),
                        status=207,
                        headers=_NO_STORE,
                    )
                # RFC 4918 §9.8.4/§9.9.3: no cross-store 2PC; policy & lock checks finish before delete.
                await delete_collection_for_overwrite(self.ctx, dst_meta.path)
            overwritten = (
                await move_resource_with_sidecars(
                    self.ctx, src_path, dst_path, overwrite=overwrite
                )
                if is_move
                else await copy_resource_with_sidecars(
                    self.ctx, src_path, dst_path, overwrite=overwrite
                )
            )
            status = 204 if (overwritten or dst_meta is not None) else 201
            return web.Response(status=status, headers=_NO_STORE)

    async def handle_copy(self, request: web.Request) -> web.Response:
        """Handle `COPY` (RFC 4918 §9.8) for a single resource."""
        try:
            return await self._handle_copymove(request, is_move=False)
        except DavHttpError as err:
            raise err.with_header(HttpHeader.CACHE_CONTROL, "no-store") from err

    async def handle_move(self, request: web.Request) -> web.Response:
        """Handle `MOVE` (RFC 4918 §9.9) for a single resource."""
        try:
            return await self._handle_copymove(request, is_move=True)
        except DavHttpError as err:
            raise err.with_header(HttpHeader.CACHE_CONTROL, "no-store") from err

    async def _check_proppatch_state(
        self, request: web.Request, path: ResourcePath
    ) -> None:
        await check_privileges(request, self.ctx, [(path.canonical, _WRITE_PROPS_PRIV)])
        parsed_if = await evaluate_if_header(
            request, self.ctx, path.canonical, authorized_paths=(path.canonical,)
        )
        existing = await self.ctx.store.get_resource_meta(path)
        if existing is None:
            raise DavHttpError(404, "Resource Not Found")
        evaluate_preconditions(request, existing)
        required_locks = await collect_locks_for_paths(self.ctx, (path.canonical,))
        enforce_write_locks(request, self.ctx, required_locks, parsed_if)

    async def handle_proppatch(self, request: web.Request) -> web.Response:
        """Handle `PROPPATCH` (RFC 4918 §9.2) on a single resource."""
        path = get_request_target(request).resource_path
        try:
            await self._check_proppatch_state(request, path)
            body_bytes = await request.read()
            async with self.ctx.write_lock:
                await self._check_proppatch_state(request, path)
                return await apply_proppatch(
                    self.ctx, request, body_bytes, path, is_collection=False
                )
        except DavHttpError as err:
            raise err.with_header(HttpHeader.CACHE_CONTROL, "no-cache") from err
