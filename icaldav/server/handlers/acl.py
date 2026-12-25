"""Server handler for RFC 3744 §8.1 WebDAV ACL HTTP method.

RFC Reference:
    - RFC 3744 Section 8.1: ACL Method.
    - RFC 3744 Section 8.1.1: ACL Preconditions.
    - RFC 3744 Section 8.1.5: Malformed ACE syntax (400 Bad Request).
"""

from dataclasses import replace

from aiohttp import web

from icaldav.engine.acl import (
    AccessControlEntry,
    AclPrecondition,
    AclPreconditionError,
    PrincipalMatchKind,
    deserialize_acl,
    serialize_acl,
    validate_acl_aces,
)
from icaldav.engine.collections import canonicalize_local_path
from icaldav.server.access import canonical_target_href, check_privileges
from icaldav.server.context import ServerContext
from icaldav.server.http import (
    REQUEST_TARGET_KEY,
    DavHttpError,
    RequestTarget,
    dav_error_response,
    resolve_same_origin_path,
)
from icaldav.server.locks import evaluate_if_header
from icaldav.store.types import CollectionPath, PropertyTag, ResourcePath
from icaldav.xml.acl import parse_acl_request
from icaldav.xml.namespaces import DAV, DavPrivilege


def _extract_immutable_aces(existing_raw: str | None) -> list[AccessControlEntry]:
    """Return protected or inherited ACEs from an existing stored ACL JSON payload."""
    if existing_raw is None:
        return []
    return [
        ace
        for ace in deserialize_acl(existing_raw)
        if ace.protected or ace.inherited_href is not None
    ]


class AclHandler:
    """Handler for WebDAV ACL method requests (RFC 3744 §8.1)."""

    def __init__(self, ctx: ServerContext) -> None:
        self.ctx = ctx

    async def _target_exists(
        self, target_href: str, target: RequestTarget | None
    ) -> bool:
        """Return True iff the addressed ACL target resource exists."""
        if target is not None and target.resource_id:
            res_path = ResourcePath(
                path=f"/{target.collection_id}/{target.resource_id}"
            )
            return await self.ctx.store.get_resource(res_path) is not None
        if target is not None and target.collection_id:
            coll = CollectionPath(path=f"/{target.collection_id}")
            return await self.ctx.store.collection_exists(coll)
        if target_href in ("/", "/principals/"):
            return True
        if target_href.startswith("/principals/"):
            return (
                await self.ctx.principal_store.get_principal_by_path(target_href)
                is not None
            )
        return False

    async def _resolve_submitted_aces(
        self, request: web.Request, submitted: list[AccessControlEntry]
    ) -> tuple[list[AccessControlEntry], set[str]]:
        """Normalize submitted HREF principals to decoded canonical paths and collect known ones."""
        normalized: list[AccessControlEntry] = []
        known: set[str] = set()
        for ace in submitted:
            if ace.principal_kind != PrincipalMatchKind.HREF or not ace.principal_href:
                normalized.append(ace)
                continue
            lookup_raw = resolve_same_origin_path(request, ace.principal_href)
            lookup_path = (
                canonicalize_local_path(lookup_raw) if lookup_raw is not None else None
            )
            if lookup_path is None:
                raise AclPreconditionError(
                    AclPrecondition.RECOGNIZED_PRINCIPAL,
                    f"Unrecognized principal URL: {ace.principal_href!r}",
                )
            if (
                await self.ctx.principal_store.get_principal_by_path(lookup_path)
                is not None
            ):
                known.add(ace.principal_href)
            normalized.append(replace(ace, principal_href=lookup_path))
        return normalized, known

    async def _check_acl_state(
        self,
        request: web.Request,
        target_href: str,
        target: RequestTarget | None,
    ) -> None:
        """Enforce WRITE_ACL before checking existence so denied callers cannot probe."""
        await check_privileges(
            request,
            self.ctx,
            [(target_href, PropertyTag(DAV, DavPrivilege.WRITE_ACL))],
        )
        await evaluate_if_header(request, self.ctx, target_href, authorized_paths=())
        if not await self._target_exists(target_href, target):
            raise DavHttpError(404, "Target resource not found")

    async def handle_acl(self, request: web.Request) -> web.Response:
        """Handle RFC 3744 §8.1 ACL request to atomically replace mutable ACEs."""
        target = request.get(REQUEST_TARGET_KEY)
        target_href = canonical_target_href(request)
        if target is not None and target.resource_id:
            store_key: CollectionPath | ResourcePath | str = ResourcePath(
                path=f"/{target.collection_id}/{target.resource_id}"
            )
            lock_target: CollectionPath | str = store_key.collection_path
        elif target is not None and target.collection_id:
            coll = CollectionPath(path=f"/{target.collection_id}")
            store_key = coll
            lock_target = coll
        else:
            store_key = target_href
            lock_target = target_href
        # Pre-check before buffering so 403/404 rejections read zero body bytes.
        await self._check_acl_state(request, target_href, target)
        body_bytes = await request.read()
        async with self.ctx.locks.lock(lock_target):
            await self._check_acl_state(request, target_href, target)
            try:
                submitted = parse_acl_request(body_bytes)
            except ValueError as err:
                return web.Response(status=400, text=str(err))

            try:
                normalized, known = await self._resolve_submitted_aces(
                    request, submitted
                )
                validate_acl_aces(submitted, known_principal_hrefs=known)
            except AclPreconditionError as err:
                return dav_error_response(DAV, err.condition)

            immutable = _extract_immutable_aces(await self.ctx.store.get_acl(store_key))
            await self.ctx.store.set_acl(
                store_key, serialize_acl([*normalized, *immutable])
            )
            return web.Response(status=200)
