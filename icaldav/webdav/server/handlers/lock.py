"""Server handlers for RFC 4918 §7.3, §9.10 `LOCK` and §9.11 `UNLOCK`."""

from __future__ import annotations

from aiohttp import web

from icaldav.webdav.engine.lock import (
    DEFAULT_LOCK_TIMEOUT_SECONDS,
    lock_covers_path,
    new_lock_token,
    parse_lock_token_header,
    parse_refresh_if_token,
    parse_timeout_header,
)
from icaldav.webdav.engine.models import WebDavMultiStatus, WebDavResourceStatus
from icaldav.webdav.protocol import (
    DAV,
    DavError,
    DavPrivilege,
    Depth,
    HttpHeader,
    LockScope,
    MediaType,
)
from icaldav.webdav.server.access import (
    check_privileges,
    check_resource_write_or_bind,
    collect_denied_privilege_errors,
    collection_href,
    current_user,
)
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.copymove_ops import collect_descendant_hrefs
from icaldav.webdav.server.http import (
    REQUEST_TARGET_KEY,
    DavHttpError,
    RequestTarget,
    get_request_segments,
    parse_depth_header,
    resolve_canonical_uri_path,
    xml_response,
)
from icaldav.webdav.server.locks import (
    collect_locks_for_paths,
    enforce_write_locks,
    evaluate_if_header,
)
from icaldav.webdav.server.observers import notify_resource_put
from icaldav.webdav.server.streams import (
    empty_byte_stream,
    has_non_identity_content_encoding,
    has_request_body,
    read_xml_request_body,
)
from icaldav.webdav.store.protocols import LockStore
from icaldav.webdav.store.types import (
    LockConflictError,
    LockRecord,
    NewLock,
    PropertyTag,
    ResourceMeta,
)
from icaldav.webdav.xml.error import (
    MultiStatusErrorEntry,
    build_error_multistatus_xml,
)
from icaldav.webdav.xml.lock import build_lock_prop_response_xml, parse_lock_request
from icaldav.webdav.xml.propfind import build_propfind_response_xml

_LOCK_DEPTHS: frozenset[Depth] = frozenset({Depth.ZERO, Depth.INFINITY})
_WRITE_CONTENT_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_CONTENT)
_UNLOCK_PRIV = PropertyTag(DAV, DavPrivilege.UNLOCK)


def _resolve_target(request: web.Request) -> RequestTarget:
    if (target := request.get(REQUEST_TARGET_KEY)) is not None:
        return target
    segments = get_request_segments(request)
    return RequestTarget(
        segments=segments,
        is_collection=not segments,
        has_trailing_slash=not segments or request.raw_path.endswith("/"),
        is_principal=bool(segments),
    )


def _is_resource_target(target: RequestTarget) -> bool:
    return (
        bool(target.segments)
        and not target.is_collection
        and not target.is_principal
        and not target.has_trailing_slash
    )


def _is_strict_descendant(lock_root: str, target_root: str) -> bool:
    return lock_root != target_root and (
        target_root == "/" or lock_root.startswith(f"{target_root}/")
    )


def _locks_conflict(
    existing: LockRecord, root: str, depth: Depth, scope: LockScope
) -> bool:
    if existing.scope != LockScope.EXCLUSIVE and scope != LockScope.EXCLUSIVE:
        return False
    return lock_covers_path(existing, root) or (
        depth == Depth.INFINITY and _is_strict_descendant(existing.lock_root, root)
    )


def _build_lock_conflict_error(
    target: RequestTarget,
    depth: Depth,
    conflicting_locks: tuple[LockRecord, ...],
    *,
    base_path: str = "",
) -> DavHttpError:
    direct_or_ancestor = [
        lk
        for lk in conflicting_locks
        if not _is_strict_descendant(lk.lock_root, target.canonical)
    ]
    if direct_or_ancestor or depth != Depth.INFINITY:
        chosen = min(
            direct_or_ancestor or conflicting_locks,
            key=lambda lk: (
                lk.lock_root != target.canonical,
                lk.lock_root.count("/"),
                lk.lock_root,
            ),
        )
        return DavHttpError.from_dav_error(
            DAV,
            DavError.NO_CONFLICTING_LOCK,
            status=423,
            href=chosen.lock_root_href,
            base_path=base_path,
        )
    responses = [
        WebDavResourceStatus(href=href, status_code=423)
        for href in sorted({lk.lock_root_href for lk in conflicting_locks})
    ]
    responses.append(WebDavResourceStatus(href=target.href, status_code=424))
    return DavHttpError(
        207,
        body=build_propfind_response_xml(
            WebDavMultiStatus(responses=responses), base_path=base_path
        ),
        content_type=MediaType.XML,
    )


def _creator_matches(ctx: WebDavContext, lock: LockRecord, caller: str | None) -> bool:
    if lock.creator_user_id is None:
        return ctx.acl_store is None
    return caller == lock.creator_user_id


def _lock_token_mismatch_error(*, status: int) -> DavHttpError:
    return DavHttpError.from_dav_error(
        DAV, DavError.LOCK_TOKEN_MATCHES_REQUEST_URI, status=status
    )


class LockHandler:
    """Handler for WebDAV Level 2 `LOCK` (incl. §7.3 unmapped) and `UNLOCK`."""

    def __init__(self, ctx: WebDavContext) -> None:
        self.ctx = ctx

    def _require_lock_store(self) -> LockStore:
        if self.ctx.lock_store is None:
            raise DavHttpError(
                501, "Not Implemented: Locking is not enabled on this server"
            )
        return self.ctx.lock_store

    async def _lock_prop_response(
        self,
        lock_store: LockStore,
        norm_path: str,
        *,
        status: int,
        token: str | None = None,
    ) -> web.Response:
        active_locks = await lock_store.get_locks_in_scope(norm_path)
        headers: dict[str, str] | None = (
            {HttpHeader.LOCK_TOKEN: f"<{token}>"} if token is not None else None
        )
        return xml_response(
            build_lock_prop_response_xml(active_locks, base_path=self.ctx.base_path),
            status=status,
            headers=headers,
        )

    async def _target_exists(self, target: RequestTarget) -> bool:
        if not target.segments:
            return True
        if target.is_principal:
            return (
                self.ctx.principal_store is not None
                and await self.ctx.principal_store.get_principal_by_path(target.href)
                is not None
            )
        if target.is_collection:
            return (
                await self.ctx.store.get_collection_meta(target.collection_path)
                is not None
            )
        return await self.ctx.store.get_resource_meta(target.resource_path) is not None

    async def _check_lock_access(
        self, request: web.Request, target: RequestTarget, *, exists: bool
    ) -> None:
        if _is_resource_target(target):
            await check_resource_write_or_bind(
                request, self.ctx, target.resource_path, exists=exists
            )
            return
        await check_privileges(request, self.ctx, [(target.href, _WRITE_CONTENT_PRIV)])

    async def _collect_descendant_lock_acl_errors(
        self, request: web.Request, target: RequestTarget, depth: Depth
    ) -> list[MultiStatusErrorEntry]:
        """Return 207 error entries for `Depth: infinity` descendants lacking `DAV:write-content`."""
        if (
            self.ctx.acl_store is None
            or depth != Depth.INFINITY
            or target.is_principal
            or (target.segments and not target.is_collection)
        ):
            return []
        member_hrefs = await collect_descendant_hrefs(self.ctx, target.collection_path)
        if not target.segments and self.ctx.principal_store is not None:
            # lock_covers_path("/") matches /principals/* even though principals live outside ctx.store.
            principal_hrefs = [
                "/principals/",
                *(
                    p.principal_path
                    for p in await self.ctx.principal_store.list_principals()
                ),
            ]
            member_hrefs = sorted({*member_hrefs, *principal_hrefs})
        errors = await collect_denied_privilege_errors(
            request, self.ctx, member_hrefs, _WRITE_CONTENT_PRIV
        )
        if errors:
            errors.append(MultiStatusErrorEntry(href=target.href, status_code=424))
        return errors

    async def _handle_refresh(
        self, request: web.Request, lock_store: LockStore, target: RequestTarget
    ) -> web.Response:
        # RFC 4918 §9.10.2: refresh MUST ignore Depth and omit Lock-Token header.
        timeout = parse_timeout_header(request.headers.getall(HttpHeader.TIMEOUT, []))
        caller = current_user(request)
        async with self.ctx.locked_transaction(write=True):
            await check_privileges(
                request, self.ctx, [(target.href, _WRITE_CONTENT_PRIV)]
            )
            try:
                tag_uri, token = parse_refresh_if_token(
                    request.headers.getall(HttpHeader.IF, [])
                )
            except ValueError as err:
                return web.Response(status=400, text=str(err))
            if tag_uri is None:
                tag_path = target.canonical
            else:
                try:
                    tag_path, _ = resolve_canonical_uri_path(
                        request, tag_uri, base_path=self.ctx.base_path
                    )
                except DavHttpError as err:
                    raise _lock_token_mismatch_error(status=412) from err
            if not await self._target_exists(target):
                raise _lock_token_mismatch_error(status=412)
            lock = await lock_store.get_lock(token)
            if (
                lock is None
                or not lock_covers_path(lock, target.canonical)
                or not lock_covers_path(lock, tag_path)
            ):
                raise _lock_token_mismatch_error(status=412)
            if not _creator_matches(self.ctx, lock, caller):
                return web.Response(
                    status=403, text="Forbidden: Only the lock creator may refresh"
                )
            if await lock_store.refresh_lock(token, target.canonical, timeout) is None:
                raise _lock_token_mismatch_error(status=412)
            return await self._lock_prop_response(
                lock_store, target.canonical, status=200
            )

    async def _prepare_unmapped_create(
        self,
        request: web.Request,
        lock_store: LockStore,
        target: RequestTarget,
        depth: Depth,
        scope: LockScope,
    ) -> ResourceMeta:
        if not _is_resource_target(target):
            raise DavHttpError(404, "Target collection or resource not found")
        res_path = target.resource_path
        parent = res_path.collection_path
        if await self.ctx.store.get_collection_meta(parent) is None:
            raise DavHttpError(409, "Conflict: Parent collection does not exist")
        parsed_if = await evaluate_if_header(
            request,
            self.ctx,
            target.canonical,
            authorized_paths=(target.canonical, collection_href(parent)),
        )
        await self.ctx.policy.check_lock_unmapped(request, res_path)
        conflicts = tuple(
            rec
            for rec in await lock_store.get_locks_in_scope(target.canonical)
            if _locks_conflict(rec, target.canonical, depth, scope)
        )
        if conflicts:
            raise _build_lock_conflict_error(
                target, depth, conflicts, base_path=self.ctx.base_path
            )
        # RFC 4918 §7.4: creating a new member URL requires any covering parent collection lock token.
        parent_locks = await collect_locks_for_paths(self.ctx, (parent.canonical,))
        enforce_write_locks(request, self.ctx, parent_locks, parsed_if)
        return await self.ctx.store.write_resource(
            res_path,
            empty_byte_stream(),
            content_type=MediaType.OCTET_STREAM,
            expected_length=0,
        )

    async def _create_lock_record(
        self,
        lock_store: LockStore,
        target: RequestTarget,
        new_lock: NewLock,
        depth: Depth,
        created_meta: ResourceMeta | None,
    ) -> web.Response:
        try:
            created = await lock_store.create_lock(new_lock)
        except LockConflictError as err:
            if created_meta is not None:
                await self.ctx.store.delete_resource(target.resource_path)
            raise _build_lock_conflict_error(
                target, depth, err.conflicting_locks, base_path=self.ctx.base_path
            ) from err
        except BaseException:
            if created_meta is not None:
                await self.ctx.store.delete_resource(target.resource_path)
            raise
        if created_meta is not None and self.ctx.external_sync_store is not None:
            res_path = target.resource_path
            await self.ctx.external_sync_store.record_change(
                res_path.collection_path, res_path, deleted=False
            )
        return await self._lock_prop_response(
            lock_store,
            target.canonical,
            status=201 if created_meta is not None else 200,
            token=created.token,
        )

    async def _handle_create(
        self,
        request: web.Request,
        lock_store: LockStore,
        target: RequestTarget,
        body_bytes: bytes,
    ) -> web.Response:
        timeout = parse_timeout_header(request.headers.getall(HttpHeader.TIMEOUT, []))
        effective_timeout = DEFAULT_LOCK_TIMEOUT_SECONDS if timeout is None else timeout
        caller = current_user(request)
        created_meta: ResourceMeta | None = None
        async with self.ctx.locked_transaction(write=True):
            exists = await self._target_exists(target)
            await self._check_lock_access(request, target, exists=exists)
            depth = parse_depth_header(
                request, default=Depth.INFINITY, allowed=_LOCK_DEPTHS
            )
            if exists and (
                acl_errors := await self._collect_descendant_lock_acl_errors(
                    request, target, depth
                )
            ):
                # RFC 4918 §8.1/§9.10.3: report descendant 403s before body/If/lock errors.
                return xml_response(
                    build_error_multistatus_xml(
                        acl_errors, base_path=self.ctx.base_path
                    ),
                    status=207,
                )
            try:
                lock_req = parse_lock_request(body_bytes)
            except ValueError as err:
                return web.Response(status=400, text=str(err))
            new_lock = NewLock(
                token=new_lock_token(),
                lock_root=target.canonical,
                lock_root_href=target.href,
                scope=lock_req.scope,
                lock_type=lock_req.lock_type,
                depth=depth,
                timeout_seconds=effective_timeout,
                owner_xml=lock_req.owner_xml,
                creator_user_id=caller,
            )
            if not exists:
                created_meta = await self._prepare_unmapped_create(
                    request, lock_store, target, depth, new_lock.scope
                )
            else:
                await evaluate_if_header(
                    request,
                    self.ctx,
                    target.canonical,
                    authorized_paths=(target.canonical,),
                )
            resp = await self._create_lock_record(
                lock_store, target, new_lock, depth, created_meta
            )
        if created_meta is not None:
            await notify_resource_put(
                self.ctx.observers, target.resource_path, created_meta, created=True
            )
        return resp

    async def _check_unlock_access(
        self,
        request: web.Request,
        lock_store: LockStore,
        target: RequestTarget,
        token: str | None,
        caller: str | None,
    ) -> bool:
        lock = await lock_store.get_lock(token) if token is not None else None
        covers = lock is not None and lock_covers_path(lock, target.canonical)
        if lock is None or not covers:
            await check_privileges(request, self.ctx, [(target.href, _UNLOCK_PRIV)])
        elif not _creator_matches(self.ctx, lock, caller):
            unlock_checks = [(target.href, _UNLOCK_PRIV)]
            if lock.lock_root_href != target.href:
                unlock_checks.append((lock.lock_root_href, _UNLOCK_PRIV))
            await check_privileges(request, self.ctx, unlock_checks)
        return covers

    async def handle_lock(self, request: web.Request) -> web.Response:
        """Handle WebDAV `LOCK` request to create or refresh a write lock."""
        lock_store = self._require_lock_store()
        target = _resolve_target(request)
        try:
            body_bytes = await read_xml_request_body(request)
        except (DavHttpError, web.HTTPRequestEntityTooLarge):
            async with self.ctx.locked_transaction(write=False):
                await self._check_lock_access(
                    request, target, exists=await self._target_exists(target)
                )
            raise
        if not body_bytes:
            return await self._handle_refresh(request, lock_store, target)
        return await self._handle_create(request, lock_store, target, body_bytes)

    async def handle_unlock(self, request: web.Request) -> web.Response:
        """Handle WebDAV `UNLOCK` request removing the identified lock."""
        lock_store = self._require_lock_store()
        target = _resolve_target(request)
        token: str | None = None
        parse_err: str | None = None
        try:
            token = parse_lock_token_header(
                request.headers.getall(HttpHeader.LOCK_TOKEN, [])
            )
        except ValueError as err:
            parse_err = str(err)
        caller = current_user(request)
        async with self.ctx.locked_transaction(write=False):
            await self._check_unlock_access(request, lock_store, target, token, caller)
        has_body = has_non_identity_content_encoding(request) or await has_request_body(
            request
        )
        async with self.ctx.locked_transaction(write=True):
            covers = await self._check_unlock_access(
                request, lock_store, target, token, caller
            )
            if has_body:
                raise DavHttpError(
                    415, "Unsupported Media Type: UNLOCK body not supported"
                )
            if parse_err is not None or token is None:
                return web.Response(status=400, text=parse_err)
            await evaluate_if_header(
                request, self.ctx, target.href, authorized_paths=()
            )
            if not covers or not await lock_store.delete_lock(token, target.canonical):
                raise _lock_token_mismatch_error(status=409)
            return web.Response(status=204)
