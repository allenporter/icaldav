"""Server handlers for RFC 4918 §7.3, §9.10 `LOCK` and §9.11 `UNLOCK`."""

from __future__ import annotations

from dataclasses import dataclass

from aiohttp import web

from icaldav.webdav.engine.if_header import ParsedIfHeader
from icaldav.webdav.engine.lock import (
    DEFAULT_LOCK_TIMEOUT_SECONDS,
    lock_covers_path,
    new_lock_token,
    parse_lock_token_header,
    parse_refresh_if_token,
    parse_timeout_header,
)
from icaldav.webdav.engine.models import WebDavMultiStatus, WebDavResourceStatus
from icaldav.webdav.engine.paths import strip_base_path_segments
from icaldav.webdav.protocol import (
    DAV,
    DavError,
    DavPrivilege,
    Depth,
    HttpHeader,
    LockScope,
    MediaType,
    decode_wire_path_segments,
)
from icaldav.webdav.server.access import (
    canonical_target_href,
    check_privileges,
    check_resource_write_or_bind,
    collection_href,
    current_user,
    filter_hrefs_by_privileges,
)
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.copymove_ops import collect_descendant_hrefs
from icaldav.webdav.server.http import (
    REQUEST_TARGET_KEY,
    DavHttpError,
    dav_error_response,
    get_request_segments,
    parse_depth_header,
    resolve_same_origin_path,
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
    CollectionPath,
    LockConflictError,
    LockRecord,
    NewLock,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
)
from icaldav.webdav.xml.error import (
    MultiStatusErrorEntry,
    build_error_multistatus_xml,
)
from icaldav.webdav.xml.lock import build_lock_prop_response_xml, parse_lock_request
from icaldav.webdav.xml.propfind import build_propfind_response_xml

_LOCK_DEPTHS: frozenset[Depth] = frozenset({Depth.ZERO, Depth.INFINITY})
_BIND_PRIV = PropertyTag(DAV, DavPrivilege.BIND)
_WRITE_CONTENT_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_CONTENT)
_UNLOCK_PRIV = PropertyTag(DAV, DavPrivilege.UNLOCK)


@dataclass(frozen=True)
class _UnmappedLockResult:
    response: web.Response
    created_meta: ResourceMeta | None = None


@dataclass(frozen=True)
class _LockTarget:
    kind: str
    norm_path: str
    href: str
    has_trailing_slash: bool
    lock_key: CollectionPath | ResourcePath | str


def _resolve_target(request: web.Request) -> _LockTarget:
    target = request.get(REQUEST_TARGET_KEY)
    if target is not None and not target.is_principal:
        if not target.segments:
            return _LockTarget("root", "/", "/", True, CollectionPath(path="/"))
        if target.is_collection:
            coll = target.collection_path
            return _LockTarget(
                "collection", coll.canonical, collection_href(coll), True, coll
            )
        res = target.resource_path
        return _LockTarget(
            "resource", res.canonical, res.canonical, False, res.collection_path
        )
    segments = get_request_segments(request)
    if segments:
        href = canonical_target_href(request)
        norm = href.rstrip("/") or "/"
        return _LockTarget("principal", norm, href, href.endswith("/"), norm)
    return _LockTarget("root", "/", "/", True, CollectionPath(path="/"))


def _is_strict_descendant(lock_root: str, target_root: str) -> bool:
    if lock_root == target_root:
        return False
    return target_root == "/" or lock_root.startswith(f"{target_root}/")


def _locks_conflict(
    existing: LockRecord, root: str, depth: Depth, scope: LockScope
) -> bool:
    if existing.scope != LockScope.EXCLUSIVE and scope != LockScope.EXCLUSIVE:
        return False
    return lock_covers_path(existing, root) or (
        depth == Depth.INFINITY and _is_strict_descendant(existing.lock_root, root)
    )


def _build_lock_conflict_response(
    target: _LockTarget,
    depth: Depth,
    conflicting_locks: tuple[LockRecord, ...],
    *,
    base_path: str = "",
) -> web.Response:
    direct_or_ancestor = [
        lk
        for lk in conflicting_locks
        if not _is_strict_descendant(lk.lock_root, target.norm_path)
    ]
    if direct_or_ancestor or depth != Depth.INFINITY:
        chosen = min(
            direct_or_ancestor or conflicting_locks,
            key=lambda lk: (
                lk.lock_root != target.norm_path,
                lk.lock_root.count("/"),
                lk.lock_root,
            ),
        )
        return dav_error_response(
            DAV,
            DavError.NO_CONFLICTING_LOCK,
            status=423,
            href=chosen.lock_root_href,
            base_path=base_path,
        )
    descendant_hrefs = sorted({lk.lock_root_href for lk in conflicting_locks})
    responses = [
        WebDavResourceStatus(href=href, status_code=423) for href in descendant_hrefs
    ]
    responses.append(WebDavResourceStatus(href=target.href, status_code=424))
    return xml_response(
        build_propfind_response_xml(
            WebDavMultiStatus(responses=responses), base_path=base_path
        ),
        status=207,
    )


def _resolve_refresh_tag_path(
    request: web.Request, tag_uri: str | None, *, base_path: str = ""
) -> str | None:
    if tag_uri is None:
        return _resolve_target(request).norm_path
    resolved = resolve_same_origin_path(request, tag_uri)
    if resolved is None:
        return None
    decoded = decode_wire_path_segments(resolved, allow_empty=True)
    assert decoded is not None
    stripped = strip_base_path_segments(decoded, base_path)
    if stripped is None:
        return None
    return f"/{'/'.join(stripped)}" if stripped else "/"


def _creator_matches(ctx: WebDavContext, lock: LockRecord, caller: str | None) -> bool:
    if lock.creator_user_id is None:
        return ctx.acl_store is None
    return caller == lock.creator_user_id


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

    async def _target_exists(self, target: _LockTarget) -> bool:
        if target.kind == "resource":
            return (
                await self.ctx.store.get_resource_meta(
                    ResourcePath(path=target.norm_path)
                )
                is not None
            )
        if target.kind == "collection":
            return (
                await self.ctx.store.get_collection_meta(
                    CollectionPath(path=target.norm_path)
                )
                is not None
            )
        if target.kind == "principal":
            return (
                self.ctx.principal_store is not None
                and await self.ctx.principal_store.get_principal_by_path(target.href)
                is not None
            )
        return True

    async def _check_unmapped_create(
        self, request: web.Request, target: _LockTarget
    ) -> tuple[ResourcePath, ParsedIfHeader | None]:
        if target.has_trailing_slash or target.kind != "resource":
            raise DavHttpError(
                404,
                "Target collection or resource not found",
            )
        res_path = ResourcePath(path=target.norm_path)
        parent = res_path.collection_path
        if await self.ctx.store.get_collection_meta(parent) is None:
            raise DavHttpError(409, "Conflict: Parent collection does not exist")
        parsed_if = await evaluate_if_header(
            request,
            self.ctx,
            target.norm_path,
            authorized_paths=(target.norm_path, collection_href(parent)),
        )
        await self.ctx.policy.check_lock_unmapped(request, res_path)
        return res_path, parsed_if

    async def _check_lock_access(
        self,
        request: web.Request,
        target: _LockTarget,
        *,
        exists: bool,
    ) -> None:
        if not exists:
            if target.has_trailing_slash or target.kind != "resource":
                await check_privileges(
                    request, self.ctx, [(target.href, _WRITE_CONTENT_PRIV)]
                )
            else:
                parent = ResourcePath(path=target.norm_path).collection_path
                await check_privileges(
                    request, self.ctx, [(collection_href(parent), _BIND_PRIV)]
                )
            return
        if target.kind == "resource":
            await check_resource_write_or_bind(
                request, self.ctx, ResourcePath(path=target.norm_path), exists=True
            )
            return
        await check_privileges(request, self.ctx, [(target.href, _WRITE_CONTENT_PRIV)])

    async def _collect_descendant_lock_acl_errors(
        self,
        request: web.Request,
        target: _LockTarget,
        depth: Depth,
    ) -> list[MultiStatusErrorEntry]:
        """Return 207 error entries for `Depth: infinity` descendants lacking `DAV:write-content`."""
        if (
            self.ctx.acl_store is None
            or depth != Depth.INFINITY
            or target.kind not in ("collection", "root")
        ):
            return []
        member_hrefs = await collect_descendant_hrefs(
            self.ctx, CollectionPath(path=target.norm_path)
        )
        if target.kind == "root" and self.ctx.principal_store is not None:
            # lock_covers_path("/") matches /principals/* even though principals live outside ctx.store.
            principal_hrefs = [
                "/principals/",
                *(
                    p.principal_path
                    for p in await self.ctx.principal_store.list_principals()
                ),
            ]
            member_hrefs = sorted({*member_hrefs, *principal_hrefs})
        if not member_hrefs:
            return []
        allowed = await filter_hrefs_by_privileges(
            request, self.ctx, member_hrefs, (_WRITE_CONTENT_PRIV,)
        )
        denied = [href for href in member_hrefs if href not in allowed]
        if not denied:
            return []
        errors = [
            MultiStatusErrorEntry(
                href=href,
                status_code=403,
                need_privileges=((href, _WRITE_CONTENT_PRIV),),
            )
            for href in denied
        ]
        errors.append(MultiStatusErrorEntry(href=target.href, status_code=424))
        return errors

    async def _handle_refresh(
        self, request: web.Request, lock_store: LockStore, target: _LockTarget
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
            tag_path = _resolve_refresh_tag_path(
                request, tag_uri, base_path=self.ctx.base_path
            )
            if tag_path is None:
                return dav_error_response(
                    DAV, DavError.LOCK_TOKEN_MATCHES_REQUEST_URI, status=412
                )
            if not await self._target_exists(target):
                return dav_error_response(
                    DAV, DavError.LOCK_TOKEN_MATCHES_REQUEST_URI, status=412
                )
            lock = await lock_store.get_lock(token)
            if (
                lock is None
                or not lock_covers_path(lock, target.norm_path)
                or not lock_covers_path(lock, tag_path)
            ):
                return dav_error_response(
                    DAV, DavError.LOCK_TOKEN_MATCHES_REQUEST_URI, status=412
                )
            if not _creator_matches(self.ctx, lock, caller):
                return web.Response(
                    status=403, text="Forbidden: Only the lock creator may refresh"
                )
            refreshed = await lock_store.refresh_lock(token, target.norm_path, timeout)
            if refreshed is None:
                return dav_error_response(
                    DAV, DavError.LOCK_TOKEN_MATCHES_REQUEST_URI, status=412
                )
            active_locks = await lock_store.get_locks_in_scope(target.norm_path)
            return xml_response(
                build_lock_prop_response_xml(
                    active_locks, base_path=self.ctx.base_path
                ),
                status=200,
            )

    async def _create_lock_on_unmapped(
        self,
        request: web.Request,
        lock_store: LockStore,
        res_path: ResourcePath,
        new_lock: NewLock,
        target: _LockTarget,
        depth: Depth,
        parsed_if: ParsedIfHeader | None,
    ) -> _UnmappedLockResult:
        existing_in_scope = await lock_store.get_locks_in_scope(target.norm_path)
        conflicts = tuple(
            rec
            for rec in existing_in_scope
            if _locks_conflict(rec, target.norm_path, depth, new_lock.scope)
        )
        if conflicts:
            return _UnmappedLockResult(
                _build_lock_conflict_response(
                    target, depth, conflicts, base_path=self.ctx.base_path
                )
            )
        # RFC 4918 §7.4: creating a new member URL requires any covering parent collection lock token.
        parent_locks = await collect_locks_for_paths(
            self.ctx, (res_path.collection_path.canonical,)
        )
        enforce_write_locks(request, self.ctx, parent_locks, parsed_if)
        meta = await self.ctx.store.write_resource(
            res_path,
            empty_byte_stream(),
            content_type=MediaType.OCTET_STREAM,
            expected_length=0,
        )
        try:
            created = await lock_store.create_lock(new_lock)
        except LockConflictError as err:
            await self.ctx.store.delete_resource(res_path)
            return _UnmappedLockResult(
                _build_lock_conflict_response(
                    target, depth, err.conflicting_locks, base_path=self.ctx.base_path
                )
            )
        except BaseException:
            await self.ctx.store.delete_resource(res_path)
            raise
        if self.ctx.external_sync_store is not None:
            await self.ctx.external_sync_store.record_change(
                res_path.collection_path, res_path, deleted=False
            )
        active_locks = await lock_store.get_locks_in_scope(target.norm_path)
        return _UnmappedLockResult(
            xml_response(
                build_lock_prop_response_xml(
                    active_locks, base_path=self.ctx.base_path
                ),
                status=201,
                headers={HttpHeader.LOCK_TOKEN: f"<{created.token}>"},
            ),
            created_meta=meta,
        )

    async def _handle_create(
        self,
        request: web.Request,
        lock_store: LockStore,
        target: _LockTarget,
        body_bytes: bytes,
    ) -> web.Response:
        timeout = parse_timeout_header(request.headers.getall(HttpHeader.TIMEOUT, []))
        effective_timeout = DEFAULT_LOCK_TIMEOUT_SECONDS if timeout is None else timeout
        caller = current_user(request)
        async with self.ctx.locked_transaction(write=True):
            exists = await self._target_exists(target)
            await self._check_lock_access(request, target, exists=exists)
            depth = parse_depth_header(
                request, default=Depth.INFINITY, allowed=_LOCK_DEPTHS
            )
            if exists:
                # RFC 4918 §8.1/§9.10.3: report descendant 403s before body/If/lock errors.
                acl_errors = await self._collect_descendant_lock_acl_errors(
                    request, target, depth
                )
                if acl_errors:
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
            unmapped_path: ResourcePath | None = None
            unmapped_if: ParsedIfHeader | None = None
            if not exists:
                unmapped_path, unmapped_if = await self._check_unmapped_create(
                    request, target
                )
            else:
                await evaluate_if_header(
                    request,
                    self.ctx,
                    target.norm_path,
                    authorized_paths=(target.norm_path,),
                )
            new_lock = NewLock(
                token=new_lock_token(),
                lock_root=target.norm_path,
                lock_root_href=target.href,
                scope=lock_req.scope,
                lock_type=lock_req.lock_type,
                depth=depth,
                timeout_seconds=effective_timeout,
                owner_xml=lock_req.owner_xml,
                creator_user_id=caller,
            )
            created_meta: ResourceMeta | None = None
            if unmapped_path is not None:
                result = await self._create_lock_on_unmapped(
                    request,
                    lock_store,
                    unmapped_path,
                    new_lock,
                    target,
                    depth,
                    unmapped_if,
                )
                resp, created_meta = result.response, result.created_meta
            else:
                try:
                    created = await lock_store.create_lock(new_lock)
                except LockConflictError as err:
                    return _build_lock_conflict_response(
                        target,
                        depth,
                        err.conflicting_locks,
                        base_path=self.ctx.base_path,
                    )
                active_locks = await lock_store.get_locks_in_scope(target.norm_path)
                resp = xml_response(
                    build_lock_prop_response_xml(
                        active_locks, base_path=self.ctx.base_path
                    ),
                    status=200,
                    headers={HttpHeader.LOCK_TOKEN: f"<{created.token}>"},
                )
        if unmapped_path is not None and created_meta is not None:
            await notify_resource_put(
                self.ctx.observers, unmapped_path, created_meta, created=True
            )
        return resp

    async def _check_unlock_access(
        self,
        request: web.Request,
        lock_store: LockStore,
        target: _LockTarget,
        token: str | None,
        caller: str | None,
    ) -> bool:
        lock = await lock_store.get_lock(token) if token is not None else None
        covers = lock is not None and lock_covers_path(lock, target.norm_path)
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
            if not covers:
                return dav_error_response(
                    DAV, DavError.LOCK_TOKEN_MATCHES_REQUEST_URI, status=409
                )
            if not await lock_store.delete_lock(token, target.norm_path):
                return dav_error_response(
                    DAV, DavError.LOCK_TOKEN_MATCHES_REQUEST_URI, status=409
                )
            return web.Response(status=204)
