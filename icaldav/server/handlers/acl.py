"""Server handler for RFC 3744 §8.1 WebDAV ACL HTTP method.

RFC Reference:
    - RFC 3744 Section 8.1: ACL Method.
    - RFC 3744 Section 8.1.1: ACL Preconditions.
    - RFC 3744 Section 8.1.5: Malformed ACE syntax (400 Bad Request).
"""

from urllib.parse import urlsplit

from aiohttp import web

from icaldav.engine.acl import (
    AccessControlEntry,
    AclPreconditionError,
    PrincipalMatchKind,
    deserialize_acl,
    serialize_acl,
    validate_acl_aces,
)
from icaldav.server.access import check_privileges
from icaldav.server.context import ServerContext
from icaldav.server.http import dav_error_response, read_request_body, same_origin
from icaldav.store.types import CollectionPath, PropertyTag, ResourcePath
from icaldav.xml.acl import parse_acl_request
from icaldav.xml.namespaces import DAV, DavPrivilege


def _resolve_principal_lookup_path(request: web.Request, href: str) -> str | None:
    """Resolve a path-absolute or same-origin absolute principal URL to its path."""
    try:
        parsed = urlsplit(href)
    except ValueError:
        return None
    if (
        parsed.query
        or parsed.fragment
        or parsed.username is not None
        or parsed.password is not None
    ):
        return None
    if parsed.scheme:
        if not same_origin(request, parsed):
            return None
        return parsed.path if parsed.path.startswith("/") else None
    if parsed.netloc or not parsed.path.startswith("/"):
        return None
    return parsed.path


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
        self, request_path: str, collection_id: str, resource_id: str
    ) -> bool:
        """Return True iff the ACL target resource exists."""
        if resource_id:
            res_path = ResourcePath.parse(f"/{collection_id}/{resource_id}")
            return await self.ctx.store.get_resource(res_path) is not None
        if collection_id:
            coll = CollectionPath.parse(f"/{collection_id}")
            return await self.ctx.store.collection_exists(coll)
        if request_path.startswith("/principals/"):
            return (
                await self.ctx.principal_store.get_principal_by_path(request_path)
                is not None
            )
        return request_path == "/"

    async def _collect_known_principals(
        self, request: web.Request, submitted: list[AccessControlEntry]
    ) -> set[str]:
        """Resolve which submitted HREF principal URLs exist in `principal_store`."""
        known: set[str] = set()
        for ace in submitted:
            if ace.principal_kind != PrincipalMatchKind.HREF or not ace.principal_href:
                continue
            lookup_path = _resolve_principal_lookup_path(request, ace.principal_href)
            if (
                lookup_path is not None
                and await self.ctx.principal_store.get_principal_by_path(lookup_path)
                is not None
            ):
                known.add(ace.principal_href)
        return known

    async def _check_acl_state(
        self, request: web.Request, collection_id: str, resource_id: str
    ) -> web.Response | None:
        """Return 404 or 403 if ACL replacement cannot proceed."""
        if not await self._target_exists(request.path, collection_id, resource_id):
            return web.Response(status=404, text="Target resource not found")
        return await check_privileges(
            request,
            self.ctx,
            [(request.path, PropertyTag(DAV, DavPrivilege.WRITE_ACL))],
        )

    async def _prepare_acl_request(
        self, request: web.Request
    ) -> list[AccessControlEntry] | web.Response:
        """Read and parse an ACL request body outside the collection lock."""
        body_bytes = await read_request_body(request)
        if isinstance(body_bytes, web.Response):
            return body_bytes
        try:
            return parse_acl_request(body_bytes)
        except ValueError as err:
            return web.Response(status=400, text=str(err))

    async def handle_acl(self, request: web.Request) -> web.Response:
        """Handle RFC 3744 §8.1 ACL request to atomically replace mutable ACEs."""
        collection_id = request.match_info.get("collection_id", "")
        resource_id = request.match_info.get("resource_id", "")
        lock_target: CollectionPath | str = (
            CollectionPath.parse(f"/{collection_id}") if collection_id else request.path
        )
        # Pre-check before buffering so 404/403 rejections read zero body bytes.
        if err := await self._check_acl_state(request, collection_id, resource_id):
            return err
        prepared = await self._prepare_acl_request(request)
        async with self.ctx.locks.lock(lock_target):
            if err := await self._check_acl_state(request, collection_id, resource_id):
                return err
            if isinstance(prepared, web.Response):
                return prepared

            known = await self._collect_known_principals(request, prepared)
            try:
                validate_acl_aces(prepared, known_principal_hrefs=known)
            except AclPreconditionError as err:
                return dav_error_response(DAV, err.condition)

            immutable = _extract_immutable_aces(
                await self.ctx.store.get_acl(request.path)
            )
            await self.ctx.store.set_acl(
                request.path, serialize_acl([*prepared, *immutable])
            )
            return web.Response(status=200)
