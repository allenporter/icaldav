"""Server handlers for RFC 4918 §9.10 LOCK and §9.11 UNLOCK HTTP methods."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import unquote

from aiohttp import web

from icaldav.engine.lock import (
    DEFAULT_LOCK_TIMEOUT_SECONDS,
    lock_covers_path,
    new_lock_token,
    parse_lock_token_header,
    parse_refresh_if_token,
    parse_timeout_header,
)
from icaldav.engine.models import WebDavMultiStatus, WebDavResourceStatus
from icaldav.server.access import (
    canonical_target_href,
    check_privileges,
    collection_href,
    current_user,
)
from icaldav.server.context import ServerContext
from icaldav.server.http import (
    REQUEST_TARGET_KEY,
    DavHttpError,
    dav_error_response,
    get_request_segments,
    parse_depth_header,
    resolve_same_origin_path,
    xml_response,
)
from icaldav.server.locks import evaluate_if_header
from icaldav.store.types import (
    CollectionPath,
    LockConflictError,
    LockRecord,
    NewLock,
    PropertyTag,
    ResourcePath,
)
from icaldav.xml.lock import build_lock_prop_response_xml, parse_lock_request
from icaldav.xml.namespaces import DAV, DavPrivilege
from icaldav.xml.propfind import build_propfind_response_xml

_LOCK_DEPTHS = frozenset({"0", "infinity"})
_NO_CACHE = {"Cache-Control": "no-cache"}


@dataclass(frozen=True)
class _LockTarget:
    kind: str
    norm_path: str
    href: str
    lock_key: CollectionPath | str


def _resolve_target(request: web.Request) -> _LockTarget:
    """Classify the request target path using single-decoded canonical hrefs."""
    target = request.get(REQUEST_TARGET_KEY)
    if target is not None and target.resource_id:
        res_path = ResourcePath(path=f"/{target.collection_id}/{target.resource_id}")
        return _LockTarget(
            kind="resource",
            norm_path=res_path.canonical,
            href=res_path.canonical,
            lock_key=res_path.collection_path,
        )
    if target is not None and target.collection_id:
        coll = CollectionPath(path=f"/{target.collection_id}")
        return _LockTarget(
            kind="collection",
            norm_path=coll.canonical,
            href=collection_href(coll),
            lock_key=coll,
        )
    segments = get_request_segments(request)
    if segments and segments[0] == "principals":
        href = canonical_target_href(request)
        norm = href.rstrip("/") or "/"
        return _LockTarget(
            kind="principal",
            norm_path=norm,
            href=href,
            lock_key=norm,
        )
    return _LockTarget(
        kind="root",
        norm_path="/",
        href="/",
        lock_key="/",
    )


def _is_strict_descendant(lock_root: str, target_root: str) -> bool:
    """Return True iff `lock_root` is strictly nested under `target_root`."""
    if lock_root == target_root:
        return False
    return target_root == "/" or lock_root.startswith(f"{target_root}/")


def _build_lock_conflict_response(
    target: _LockTarget,
    depth: str,
    conflicting_locks: tuple[LockRecord, ...],
) -> web.Response:
    """Return 207 Multi-Status for descendant conflicts on Depth:infinity LOCK, else 423."""
    direct_or_ancestor = [
        lk
        for lk in conflicting_locks
        if not _is_strict_descendant(lk.lock_root, target.norm_path)
    ]
    if direct_or_ancestor or depth != "infinity":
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
            "no-conflicting-lock",
            status=423,
            href=chosen.lock_root_href,
        )
    descendant_hrefs = sorted({lk.lock_root_href for lk in conflicting_locks})
    responses = [
        WebDavResourceStatus(href=href, status_code=423) for href in descendant_hrefs
    ]
    responses.append(WebDavResourceStatus(href=target.href, status_code=424))
    return xml_response(
        build_propfind_response_xml(WebDavMultiStatus(responses=responses)),
        status=207,
    )


def _resolve_refresh_tag_path(request: web.Request, tag_uri: str | None) -> str | None:
    """Resolve an optional `If` Resource-Tag URI to a normalized same-origin path."""
    if tag_uri is None:
        return _resolve_target(request).norm_path
    resolved = resolve_same_origin_path(request, tag_uri)
    return None if resolved is None else (unquote(resolved).rstrip("/") or "/")


def _with_no_cache(response: web.Response) -> web.Response:
    """Ensure every LOCK/UNLOCK response carries `Cache-Control: no-cache` (RFC 4918 §9.10)."""
    response.headers["Cache-Control"] = "no-cache"
    return response


class LockHandler:
    """Handler for WebDAV Level 2 LOCK and UNLOCK methods (RFC 4918 §9.10–§9.11)."""

    def __init__(self, ctx: ServerContext) -> None:
        self.ctx = ctx

    async def _target_exists(self, target: _LockTarget) -> bool:
        """Return True iff the addressed resource, collection, principal, or root exists."""
        if target.kind == "resource":
            return (
                await self.ctx.store.get_resource(ResourcePath(path=target.norm_path))
                is not None
            )
        if target.kind == "collection":
            return await self.ctx.store.collection_exists(
                CollectionPath(path=target.norm_path)
            )
        if target.kind == "principal":
            return (
                await self.ctx.principal_store.get_principal_by_path(target.href)
                is not None
            )
        return True

    async def _check_create_state(
        self, request: web.Request, target: _LockTarget
    ) -> None:
        """Validate target existence and RFC 3744 Appendix B privileges for LOCK create."""
        if target.kind == "resource":
            parent = ResourcePath(path=target.norm_path).collection_path
            if not await self.ctx.store.collection_exists(parent):
                raise DavHttpError(409, "Conflict: Parent collection does not exist")
            if not await self._target_exists(target):
                await check_privileges(
                    request,
                    self.ctx,
                    [(collection_href(parent), PropertyTag(DAV, DavPrivilege.BIND))],
                )
                raise DavHttpError(
                    403,
                    "Forbidden: Cannot lock unmapped URL in calendar collection",
                )
        elif not await self._target_exists(target):
            raise DavHttpError(404, "Target resource not found")
        await check_privileges(
            request,
            self.ctx,
            [(target.href, PropertyTag(DAV, DavPrivilege.WRITE_CONTENT))],
        )
        await evaluate_if_header(
            request, self.ctx, target.norm_path, authorized_paths=(target.norm_path,)
        )

    async def _handle_refresh(
        self, request: web.Request, target: _LockTarget
    ) -> web.Response:
        """Refresh an existing lock identified by a single `If` header token (§9.10.2)."""
        try:
            tag_uri, token = parse_refresh_if_token(request.headers.getall("If", []))
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        tag_path = _resolve_refresh_tag_path(request, tag_uri)
        if tag_path is None:
            return dav_error_response(DAV, "lock-token-matches-request-uri", status=412)
        timeout = parse_timeout_header(request.headers.getall("Timeout", []))
        caller = current_user(request)

        async with self.ctx.locks.lock(target.lock_key):
            if not await self._target_exists(target):
                return dav_error_response(
                    DAV, "lock-token-matches-request-uri", status=412
                )
            await check_privileges(
                request,
                self.ctx,
                [(target.href, PropertyTag(DAV, DavPrivilege.WRITE_CONTENT))],
            )
            lock = await self.ctx.store.get_lock(token)
            if (
                lock is None
                or not lock_covers_path(lock, target.norm_path)
                or not lock_covers_path(lock, tag_path)
            ):
                return dav_error_response(
                    DAV, "lock-token-matches-request-uri", status=412
                )
            if lock.creator_user_id is None or caller != lock.creator_user_id:
                return web.Response(
                    status=403, text="Forbidden: Only the lock creator may refresh"
                )
            refreshed = await self.ctx.store.refresh_lock(
                token, target.norm_path, timeout
            )
            if refreshed is None:
                return dav_error_response(
                    DAV, "lock-token-matches-request-uri", status=412
                )
            active_locks = await self.ctx.store.get_locks_in_scope(target.norm_path)
            return xml_response(build_lock_prop_response_xml(active_locks), status=200)

    async def _handle_create(
        self, request: web.Request, target: _LockTarget, body_bytes: bytes
    ) -> web.Response:
        """Create a new write lock from a `<DAV:lockinfo>` request body (§9.10.1)."""
        depth = parse_depth_header(request, default="infinity", allowed=_LOCK_DEPTHS)

        timeout = parse_timeout_header(request.headers.getall("Timeout", []))
        effective_timeout = DEFAULT_LOCK_TIMEOUT_SECONDS if timeout is None else timeout
        caller = current_user(request)

        async with self.ctx.locks.lock(target.lock_key):
            async with self.ctx.store.transaction(write=True):
                await self._check_create_state(request, target)
                try:
                    lock_req = parse_lock_request(body_bytes)
                except ValueError as err:
                    return web.Response(status=400, text=str(err))
                try:
                    created = await self.ctx.store.create_lock(
                        NewLock(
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
                    )
                except LockConflictError as err:
                    return _build_lock_conflict_response(
                        target, depth, err.conflicting_locks
                    )
                active_locks = await self.ctx.store.get_locks_in_scope(target.norm_path)
                return xml_response(
                    build_lock_prop_response_xml(active_locks),
                    status=200,
                    headers={"Lock-Token": f"<{created.token}>"},
                )

    async def handle_lock(self, request: web.Request) -> web.Response:
        """Handle WebDAV LOCK request to create or refresh a write lock (RFC 4918 §9.10)."""
        target = _resolve_target(request)
        body_bytes = await request.read()
        try:
            resp = (
                await self._handle_refresh(request, target)
                if not body_bytes
                else await self._handle_create(request, target, body_bytes)
            )
            return _with_no_cache(resp)
        except DavHttpError as err:
            raise err.with_header("Cache-Control", "no-cache") from err

    async def handle_unlock(self, request: web.Request) -> web.Response:
        """Handle WebDAV UNLOCK request removing the identified lock (RFC 4918 §9.11)."""
        target = _resolve_target(request)
        try:
            token = parse_lock_token_header(request.headers.getall("Lock-Token", []))
        except ValueError as err:
            return _with_no_cache(web.Response(status=400, text=str(err)))

        caller = current_user(request)
        try:
            async with self.ctx.locks.lock(target.lock_key):
                lock = await self.ctx.store.get_lock(token)
                # RFC 3744 §3.5: the lock creator may always UNLOCK their own lock;
                # everyone else (and anonymous locks) must hold DAV:unlock privilege.
                if lock is not None and (
                    lock.creator_user_id is None or caller != lock.creator_user_id
                ):
                    await check_privileges(
                        request,
                        self.ctx,
                        [(target.href, PropertyTag(DAV, DavPrivilege.UNLOCK))],
                    )
                await evaluate_if_header(
                    request, self.ctx, target.href, authorized_paths=()
                )
                if lock is None or not lock_covers_path(lock, target.norm_path):
                    return _with_no_cache(
                        dav_error_response(
                            DAV, "lock-token-matches-request-uri", status=409
                        )
                    )
                if not await self.ctx.store.delete_lock(token, target.norm_path):
                    return _with_no_cache(
                        dav_error_response(
                            DAV, "lock-token-matches-request-uri", status=409
                        )
                    )
                return web.Response(status=204, headers=_NO_CACHE)
        except DavHttpError as err:
            raise err.with_header("Cache-Control", "no-cache") from err
