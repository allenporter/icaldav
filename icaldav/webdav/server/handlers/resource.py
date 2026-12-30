"""Server resource handlers for streaming GET/HEAD/PUT/POST, DELETE, COPY, MOVE, and PROPPATCH.

RFC References:
    - RFC 4918 §9.2, §9.5, §9.7-§9.9: PROPPATCH, POST, DELETE, COPY, MOVE.
    - RFC 5995: Using POST to Add Members to WebDAV Collections.
    - RFC 9110 §13.1, §14: Conditional requests and HTTP byte-range serving.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from aiohttp import web

from icaldav.webdav.engine.paths import collection_href, prefix_wire_href
from icaldav.webdav.protocol import (
    DAV,
    DavPrivilege,
    HttpHeader,
    HttpMethod,
    MediaType,
    encode_href_path,
    format_etag,
    format_http_date,
    is_valid_path_segment,
)
from icaldav.webdav.server.access import (
    check_privileges,
    check_resource_write_or_bind,
    has_any_privilege,
    reject_unexpected_body,
)
from icaldav.webdav.server.conditional_dates import is_not_modified_since
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.copymove_ops import cleanup_resource_sidecars
from icaldav.webdav.server.handlers.copymove import handle_resource_copymove
from icaldav.webdav.server.handlers.proppatch import handle_proppatch_target
from icaldav.webdav.server.http import (
    DavHttpError,
    RequestTarget,
    evaluate_collection_preconditions,
    evaluate_if_match,
    evaluate_if_unmodified_since,
    get_request_target,
    if_none_match_matches,
)
from icaldav.webdav.server.locks import (
    enforce_locks_for_paths,
    evaluate_if_header,
)
from icaldav.webdav.server.prefer import (
    evaluate_preconditions_with_prefer,
    mutation_response,
)
from icaldav.webdav.server.quota import check_put_quota, check_quota_for_delta
from icaldav.webdav.server.streams import (
    StagedUpload,
    bounded_upload_stream,
    maybe_aclose,
    reject_non_identity_content_encoding,
    resolve_byte_range,
)
from icaldav.webdav.store.types import (
    CollectionPath,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
    normalize_content_type,
    parent_collection,
)

_BIND_PRIV = PropertyTag(DAV, DavPrivilege.BIND)
_UNBIND_PRIV = PropertyTag(DAV, DavPrivilege.UNBIND)
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_DEFAULT_PUT_CONTENT_TYPE = MediaType.OCTET_STREAM
_MAX_MEMBER_NAME_ATTEMPTS = 8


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


def _resolve_upload_length(
    request: web.Request,
) -> int | None:
    """Validate identity encoding across all Content-Encoding headers and return declared length."""
    reject_non_identity_content_encoding(request)
    return request.content_length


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
        evaluate_if_unmodified_since(request, meta)
        headers = _resource_headers(self.ctx, request, meta)
        if if_none_match_matches(request, meta) or is_not_modified_since(request, meta):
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

        transformed = await self.ctx.policy.transform_get_response(
            request, path, meta, headers
        )
        if transformed is not None:
            effective_meta = ResourceMeta(
                path=meta.path,
                etag=meta.etag,
                content_type=meta.content_type,
                content_length=len(transformed),
                created_at=meta.created_at,
                last_modified=meta.last_modified,
            )
            status, first, last, length = resolve_byte_range(
                request, effective_meta, headers
            )
            if request.method == HttpMethod.HEAD or length == 0:
                resp = web.StreamResponse(status=status, headers=headers)
                resp.content_length = length
                await resp.prepare(request)
                await resp.write_eof()
                return resp
            return web.Response(
                status=status,
                headers=headers,
                body=transformed[first : last + 1],
            )

        status, first, last, length = resolve_byte_range(request, meta, headers)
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
        *,
        check_acl: bool,
    ) -> None:
        if check_acl:
            await check_resource_write_or_bind(
                request, self.ctx, path, exists=existing is not None
            )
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
        await evaluate_preconditions_with_prefer(request, self.ctx, path, existing)
        scope_paths = (
            (path.canonical,)
            if existing is not None
            else (path.canonical, path.collection_path.canonical)
        )
        await enforce_locks_for_paths(request, self.ctx, scope_paths, parsed_if)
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
        staged: StagedUpload,
        recheck_access: Callable[[], Awaitable[None]],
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
                await staged.write(chunk)
        except DavHttpError as err:
            if err.status in (403, 413):
                async with self.ctx.locked_transaction(write=False):
                    await recheck_access()
            raise
        finally:
            await raw_stream.aclose()

    def _validate_upload_headers(
        self, request: web.Request, method: HttpMethod
    ) -> tuple[str, int | None]:
        if HttpHeader.CONTENT_RANGE in request.headers:
            raise DavHttpError(
                400, f"Bad Request: Content-Range is not supported on {method}"
            )
        return _resolve_put_content_type(request), _resolve_upload_length(request)

    def _check_declared_max_size(
        self, request: web.Request, path: ResourcePath, declared_length: int | None
    ) -> None:
        if (
            declared_length is not None
            and self.ctx.max_resource_size is not None
            and declared_length > self.ctx.max_resource_size
        ):
            raise self.ctx.policy.max_resource_size_error(
                request, path, self.ctx.max_resource_size
            )

    async def _write_staged_upload(
        self,
        request: web.Request,
        path: ResourcePath,
        content_type: str,
        declared_length: int | None,
        staged: StagedUpload,
        *,
        existing: ResourceMeta | None,
        missing_parent_error: DavHttpError,
        collection_collision_error: DavHttpError,
    ) -> ResourceMeta:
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
            raise missing_parent_error from err
        except IsADirectoryError as err:
            raise collection_collision_error from err
        except ValueError as err:
            raise DavHttpError(400, f"Bad Request: {err}") from err
        finally:
            if upload_stream is not staged_iter:
                await maybe_aclose(upload_stream)
            await staged_iter.aclose()
        await self.ctx.sync_record_change(path, deleted=False)
        return meta

    async def _commit_staged_put(
        self,
        request: web.Request,
        path: ResourcePath,
        content_type: str,
        declared_length: int | None,
        staged: StagedUpload,
    ) -> web.Response:
        # Re-verify ACL, preconditions, locks, and size under write_lock (and one tx if unified).
        async with self.ctx.locked_mutation() as mutations:
            existing = await self.ctx.store.get_resource_meta(path)
            await self._check_put_access(
                request, path, existing, content_type, declared_length, check_acl=True
            )
            await check_put_quota(
                self.ctx.store, self.ctx.quota_bytes, path, staged.size, existing
            )
            meta = await self._write_staged_upload(
                request,
                path,
                content_type,
                declared_length,
                staged,
                existing=existing,
                missing_parent_error=DavHttpError(
                    409, "Conflict: Parent collection does not exist"
                ),
                collection_collision_error=DavHttpError(
                    405, "Method Not Allowed: Target is a collection"
                ),
            )
            created = existing is None
            mutations.resource_put(path, meta, created=created)
            return await mutation_response(
                request, self.ctx, path, meta, created=created
            )

    async def _stage_and_commit(
        self,
        request: web.Request,
        path: ResourcePath,
        declared_length: int | None,
        *,
        recheck: Callable[[], Awaitable[None]],
        commit: Callable[[StagedUpload], Awaitable[web.Response]],
    ) -> web.Response:
        """Enforce declared size, stage upload body outside `write_lock`, and commit."""
        self._check_declared_max_size(request, path, declared_length)
        async with StagedUpload() as staged:
            await self._stage_upload_body(request, path, staged, recheck)
            return await commit(staged)

    async def handle_put(self, request: web.Request) -> web.Response:
        """Stream a `PUT` upload with mid-stream `max_resource_size` enforcement."""
        path = get_request_target(request).resource_path
        initial_existing = await self.ctx.store.get_resource_meta(path)
        await check_resource_write_or_bind(
            request, self.ctx, path, exists=initial_existing is not None
        )
        content_type, declared_length = self._validate_upload_headers(
            request, HttpMethod.PUT
        )

        # Validate access and stage body outside write_lock so slow uploads never stall other writers.
        await self._check_put_access(
            request,
            path,
            initial_existing,
            content_type,
            declared_length,
            check_acl=False,
        )

        async def _recheck_put() -> None:
            latest = await self.ctx.store.get_resource_meta(path)
            await self._check_put_access(
                request, path, latest, content_type, declared_length, check_acl=True
            )

        return await self._stage_and_commit(
            request,
            path,
            declared_length,
            recheck=_recheck_put,
            commit=lambda staged: self._commit_staged_put(
                request, path, content_type, declared_length, staged
            ),
        )

    async def _check_post_collection_bind(
        self,
        request: web.Request,
        target: RequestTarget,
        coll: CollectionPath,
        coll_href: str,
    ) -> None:
        if not target.has_trailing_slash and (
            len(target.segments) > 1 or self.ctx.allow_root_resources
        ):
            # Match non-collection POST on slashless URLs so hidden collections never leak via 403.
            parent_href = collection_href(parent_collection(coll))
            try:
                await check_privileges(request, self.ctx, [(coll_href, _BIND_PRIV)])
            except DavHttpError as err:
                if err.status == 403 and not await has_any_privilege(
                    request, self.ctx, coll_href, (_READ_PRIV,)
                ):
                    await check_privileges(
                        request, self.ctx, [(parent_href, _BIND_PRIV)]
                    )
                    raise DavHttpError(404, "Resource Not Found") from err
                raise
            return
        await check_privileges(request, self.ctx, [(coll_href, _BIND_PRIV)])

    async def _validated_member_path(
        self, request: web.Request, coll: CollectionPath
    ) -> ResourcePath:
        name = await self.ctx.policy.new_member_name(request, coll)
        if not is_valid_path_segment(name):
            raise DavHttpError(
                500, "Internal Server Error: Invalid generated member name"
            )
        return ResourcePath(
            path=f"/{name}" if coll.canonical == "/" else f"{coll.canonical}/{name}"
        )

    async def _allocate_member_path(
        self,
        request: web.Request,
        coll: CollectionPath,
        *,
        first_candidate: ResourcePath,
    ) -> ResourcePath:
        for attempt in range(_MAX_MEMBER_NAME_ATTEMPTS):
            candidate = (
                first_candidate
                if attempt == 0
                else await self._validated_member_path(request, coll)
            )
            if (
                await self.ctx.store.get_resource_meta(candidate) is None
                and await self.ctx.store.get_collection_meta(
                    CollectionPath(path=candidate.canonical)
                )
                is None
            ):
                return candidate
        raise DavHttpError(409, "Conflict: Could not allocate unique member name")

    async def _check_post_collection_state(
        self,
        request: web.Request,
        target: RequestTarget,
        coll: CollectionPath,
        *,
        check_acl: bool,
    ) -> None:
        coll_href = collection_href(coll)
        if check_acl:
            await self._check_post_collection_bind(request, target, coll, coll_href)
        parsed_if = await evaluate_if_header(
            request, self.ctx, coll_href, authorized_paths=(coll_href,)
        )
        coll_meta = await self.ctx.store.get_collection_meta(coll)
        if coll_meta is None:
            raise DavHttpError(404, "Collection Not Found")
        await evaluate_collection_preconditions(
            request, self.ctx.store, coll, meta=coll_meta, check_member_etags=False
        )
        evaluate_if_unmodified_since(request, coll_meta)
        await enforce_locks_for_paths(request, self.ctx, (coll.canonical,), parsed_if)

    async def _commit_staged_post(
        self,
        request: web.Request,
        target: RequestTarget,
        coll: CollectionPath,
        provisional_path: ResourcePath,
        content_type: str,
        declared_length: int | None,
        staged: StagedUpload,
    ) -> web.Response:
        async with self.ctx.locked_mutation() as mutations:
            await self._check_post_collection_state(
                request, target, coll, check_acl=True
            )
            path = await self._allocate_member_path(
                request, coll, first_candidate=provisional_path
            )
            await self.ctx.policy.check_put(
                request,
                path,
                content_type=content_type,
                content_length=declared_length,
                existing=None,
            )
            await check_quota_for_delta(
                self.ctx.store, self.ctx.quota_bytes, staged.size
            )
            meta = await self._write_staged_upload(
                request,
                path,
                content_type,
                declared_length,
                staged,
                existing=None,
                missing_parent_error=DavHttpError(404, "Collection Not Found"),
                collection_collision_error=DavHttpError(
                    409, "Conflict: Generated member name collides with a collection"
                ),
            )
            mutations.resource_put(path, meta, created=True)
            location = encode_href_path(
                prefix_wire_href(path.canonical, self.ctx.base_path)
            )
            return await mutation_response(
                request,
                self.ctx,
                path,
                meta,
                created=True,
                extra_headers={HttpHeader.LOCATION: location},
            )

    async def handle_post(self, request: web.Request) -> web.Response:
        """Create a new server-named member in a collection via `POST` (RFC 4918 §9.5, RFC 5995)."""
        target = get_request_target(request)
        coll = target.collection_path
        await self._check_post_collection_bind(
            request, target, coll, collection_href(coll)
        )
        content_type, declared_length = self._validate_upload_headers(
            request, HttpMethod.POST
        )

        await self._check_post_collection_state(request, target, coll, check_acl=False)
        provisional_path = await self._validated_member_path(request, coll)
        await self.ctx.policy.check_put(
            request,
            provisional_path,
            content_type=content_type,
            content_length=declared_length,
            existing=None,
        )

        async def _recheck_post() -> None:
            await self._check_post_collection_state(
                request, target, coll, check_acl=True
            )
            await self.ctx.policy.check_put(
                request,
                provisional_path,
                content_type=content_type,
                content_length=declared_length,
                existing=None,
            )

        return await self._stage_and_commit(
            request,
            provisional_path,
            declared_length,
            recheck=_recheck_post,
            commit=lambda staged: self._commit_staged_post(
                request,
                target,
                coll,
                provisional_path,
                content_type,
                declared_length,
                staged,
            ),
        )

    async def handle_delete(self, request: web.Request) -> web.Response:
        """Delete a resource, clearing its sidecar properties, ACL, and locks."""
        path = get_request_target(request).resource_path
        parent_href = collection_href(path.collection_path)
        await reject_unexpected_body(
            request, self.ctx, [(parent_href, _UNBIND_PRIV)], HttpMethod.DELETE
        )
        async with self.ctx.locked_mutation() as mutations:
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
                await evaluate_preconditions_with_prefer(
                    request, self.ctx, path, existing
                )
            await enforce_locks_for_paths(
                request,
                self.ctx,
                (path.canonical, path.collection_path.canonical),
                parsed_if,
            )
            await self.ctx.policy.check_delete(request, path, is_collection=False)
            if not await self.ctx.store.delete_resource(path):
                return web.Response(status=404, text="Resource Not Found")
            await cleanup_resource_sidecars(self.ctx, path, delete_locks=True)
            mutations.resource_delete(path)
        return web.Response(status=204)

    async def handle_copy(self, request: web.Request) -> web.Response:
        """Handle `COPY` (RFC 4918 §9.8) for a single resource."""
        return await handle_resource_copymove(self.ctx, request, is_move=False)

    async def handle_move(self, request: web.Request) -> web.Response:
        """Handle `MOVE` (RFC 4918 §9.9) for a single resource."""
        return await handle_resource_copymove(self.ctx, request, is_move=True)

    async def handle_proppatch(self, request: web.Request) -> web.Response:
        """Handle `PROPPATCH` (RFC 4918 §9.2) on a single resource."""
        return await handle_proppatch_target(
            self.ctx, request, get_request_target(request).resource_path
        )
