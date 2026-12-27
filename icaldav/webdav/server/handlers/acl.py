"""Server handler for RFC 3744 §8.1 WebDAV `ACL` HTTP method."""

from __future__ import annotations

from dataclasses import replace

from aiohttp import web

from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    AclPrecondition,
    AclPreconditionError,
    PrincipalMatchKind,
    deserialize_acl,
    normalize_principal_href,
    serialize_acl,
    validate_acl_aces,
)
from icaldav.webdav.engine.acl_conflicts import validate_protected_ace_conflicts
from icaldav.webdav.engine.paths import strip_base_path_segments
from icaldav.webdav.engine.principals import principal_collection_exists
from icaldav.webdav.protocol import DAV, DavPrivilege, decode_wire_path_segments
from icaldav.webdav.server.access import (
    canonical_target_href,
    check_privileges,
    resolve_owner_href,
)
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.http import (
    REQUEST_TARGET_KEY,
    DavHttpError,
    RequestTarget,
    dav_error_response,
    resolve_same_origin_path,
)
from icaldav.webdav.server.locks import (
    enforce_locks_for_paths,
    evaluate_if_header,
)
from icaldav.webdav.server.streams import read_xml_request_body
from icaldav.webdav.store.protocols import AclStore
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath
from icaldav.webdav.xml.acl import parse_acl_request

_WRITE_ACL_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_ACL)


def _extract_immutable_aces(existing_raw: str | None) -> list[AccessControlEntry]:
    if existing_raw is None:
        return []
    return [
        ace
        for ace in deserialize_acl(existing_raw)
        if ace.protected or ace.inherited_href is not None
    ]


def _normalize_principal_local_path(raw_path: str, base_path: str) -> str | None:
    decoded = decode_wire_path_segments(raw_path)
    if decoded is None:
        return None
    stripped = strip_base_path_segments(decoded, base_path)
    if stripped is None:
        return None
    return f"/{'/'.join(stripped)}/" if stripped else "/"


class AclHandler:
    """Handler for WebDAV `ACL` method requests (RFC 3744 §8.1)."""

    def __init__(self, ctx: WebDavContext) -> None:
        self.ctx = ctx

    def _require_acl_store(self) -> AclStore:
        if self.ctx.acl_store is None:
            raise DavHttpError(
                501, "Not Implemented: ACL is not enabled on this server"
            )
        return self.ctx.acl_store

    async def _target_exists(
        self, target_href: str, target: RequestTarget | None
    ) -> bool:
        if target is not None and not target.is_principal:
            if not target.segments:
                return True
            if target.is_collection:
                return (
                    await self.ctx.store.get_collection_meta(target.collection_path)
                    is not None
                )
            return (
                await self.ctx.store.get_resource_meta(target.resource_path) is not None
            )
        if target_href == "/":
            return True
        return await principal_collection_exists(self.ctx.principal_store, target_href)

    async def _resolve_submitted_aces(
        self, request: web.Request, submitted: list[AccessControlEntry]
    ) -> tuple[list[AccessControlEntry], set[str]]:
        normalized: list[AccessControlEntry] = []
        known: set[str] = set()
        for ace in submitted:
            if ace.principal_kind != PrincipalMatchKind.HREF or not ace.principal_href:
                normalized.append(ace)
                continue
            lookup_raw = resolve_same_origin_path(request, ace.principal_href)
            lookup_path = (
                _normalize_principal_local_path(lookup_raw, self.ctx.base_path)
                if lookup_raw is not None
                else None
            )
            if lookup_path is None:
                raise AclPreconditionError(
                    AclPrecondition.RECOGNIZED_PRINCIPAL,
                    f"Unrecognized principal URL: {ace.principal_href!r}",
                )
            if (
                self.ctx.principal_store is not None
                and await self.ctx.principal_store.get_principal_by_path(lookup_path)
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
        await check_privileges(request, self.ctx, [(target_href, _WRITE_ACL_PRIV)])
        parsed_if = await evaluate_if_header(
            request, self.ctx, target_href, authorized_paths=()
        )
        if not await self._target_exists(target_href, target):
            raise DavHttpError(404, "Target resource not found")
        scope_path = target_href.rstrip("/") or "/"
        await enforce_locks_for_paths(request, self.ctx, (scope_path,), parsed_if)

    async def _load_principal_groups(self) -> dict[str, frozenset[str]]:
        if self.ctx.principal_store is None:
            return {}
        # Compute transitive membership in memory from one snapshot to avoid N+1 reads under lock.
        principals = await self.ctx.principal_store.list_principals()
        direct_parents: dict[str, set[str]] = {}
        for group in principals:
            group_path = normalize_principal_href(group.principal_path)
            for member in group.group_members:
                direct_parents.setdefault(normalize_principal_href(member), set()).add(
                    group_path
                )
        groups_by_href: dict[str, frozenset[str]] = {}
        for principal in principals:
            start = normalize_principal_href(principal.principal_path)
            visited: set[str] = set()
            stack = list(direct_parents.get(start, ()))
            while stack:
                parent = stack.pop()
                if parent == start or parent in visited:
                    continue
                visited.add(parent)
                stack.extend(direct_parents.get(parent, ()))
            groups_by_href[start] = frozenset(visited)
        return groups_by_href

    async def handle_acl(self, request: web.Request) -> web.Response:
        """Atomically replace mutable ACEs on the target resource (RFC 3744 §8.1)."""
        acl_store = self._require_acl_store()
        target = request.get(REQUEST_TARGET_KEY)
        target_href = canonical_target_href(request)
        if target is not None and not target.is_principal:
            if not target.segments:
                store_key: CollectionPath | ResourcePath | str = CollectionPath(
                    path="/"
                )
            elif target.is_collection:
                store_key = target.collection_path
            else:
                store_key = target.resource_path
        else:
            store_key = target_href
        await self._check_acl_state(request, target_href, target)
        body_bytes = await read_xml_request_body(request)
        async with self.ctx.locked_transaction(write=True):
            await self._check_acl_state(request, target_href, target)
            try:
                submitted = parse_acl_request(body_bytes)
            except ValueError as err:
                return web.Response(status=400, text=str(err))
            try:
                normalized, known = await self._resolve_submitted_aces(
                    request, submitted
                )
                validate_acl_aces(
                    submitted,
                    known_principal_hrefs=known,
                    supported_privileges=self.ctx.extensions.supported_privileges,
                )
                immutable = _extract_immutable_aces(await acl_store.get_acl(store_key))
                protected = [ace for ace in immutable if ace.protected]
                if protected:
                    is_registered_principal = (
                        target is not None
                        and target.is_principal
                        and target_href != "/principals/"
                        and self.ctx.principal_store is not None
                        and await self.ctx.principal_store.get_principal_by_path(
                            target_href
                        )
                        is not None
                    )
                    validate_protected_ace_conflicts(
                        normalized,
                        protected,
                        supported_privileges=self.ctx.extensions.supported_privileges,
                        owner_href=await resolve_owner_href(self.ctx),
                        resource_href=target_href,
                        resource_is_principal=is_registered_principal,
                        principal_groups_by_href=await self._load_principal_groups(),
                    )
            except AclPreconditionError as err:
                return dav_error_response(DAV, err.condition)
            # RFC 3744 §5.5.3 / §6: protected and inherited ACEs precede mutable ACEs.
            await acl_store.set_acl(store_key, serialize_acl([*immutable, *normalized]))
            return web.Response(status=200)
