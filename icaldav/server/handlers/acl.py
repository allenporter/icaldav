"""Server handler for RFC 3744 §8.1 WebDAV ACL HTTP method.

RFC Reference:
    - RFC 3744 Section 8.1: ACL Method.
    - RFC 3744 Section 8.1.1: ACL Preconditions.
    - RFC 3744 Section 8.1.5: Malformed ACE syntax (400 Bad Request).
"""

from urllib.parse import SplitResult, urlsplit

from aiohttp import web

from icaldav.engine.acl import (
    AccessControlEntry,
    AclPreconditionError,
    PrincipalMatchKind,
    deserialize_acl,
    serialize_acl,
    validate_acl_aces,
)
from icaldav.server.handlers.access import check_privileges
from icaldav.server.handlers.decorators import path_args
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalStore
from icaldav.store.types import CollectionPath, LocalStore, PropertyTag, ResourcePath
from icaldav.xml.acl.request import parse_acl_request
from icaldav.xml.error import build_dav_error_xml
from icaldav.xml.namespaces import DAV, DavPrivilege

_DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}


def _same_origin(request: web.Request, parsed: SplitResult) -> bool:
    """Return True iff `parsed` absolute URL has the same scheme, host, and port as `request`."""
    try:
        parsed_port = parsed.port
    except ValueError:
        return False
    scheme = parsed.scheme.lower()
    req_scheme = request.url.scheme.lower()
    if scheme != req_scheme:
        return False
    req_host = (request.url.host or "").lower()
    if (parsed.hostname or "").lower() != req_host:
        return False
    return (parsed_port or _DEFAULT_PORTS.get(scheme)) == (
        request.url.port or _DEFAULT_PORTS.get(req_scheme)
    )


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
        if not _same_origin(request, parsed):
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

    def __init__(
        self,
        store: LocalStore,
        principal_store: PrincipalStore | None = None,
    ) -> None:
        self.store = store
        self.principal_store = principal_store or InMemoryPrincipalStore()

    async def _target_exists(
        self, request_path: str, collection_id: str, resource_id: str
    ) -> bool:
        """Return True iff the ACL target resource exists."""
        if resource_id:
            res_path = ResourcePath.parse(f"/{collection_id}/{resource_id}")
            return await self.store.get_resource(res_path) is not None
        if collection_id:
            coll = CollectionPath.parse(f"/{collection_id}")
            return await self.store.collection_exists(coll)
        if request_path.startswith("/principals/"):
            return (
                await self.principal_store.get_principal_by_path(request_path)
                is not None
            )
        return request_path == "/"

    async def _collect_known_principals(
        self, request: web.Request, submitted: list[AccessControlEntry]
    ) -> set[str]:
        """Resolve which submitted HREF principal URLs exist in `self.principal_store`."""
        known: set[str] = set()
        for ace in submitted:
            if ace.principal_kind != PrincipalMatchKind.HREF or not ace.principal_href:
                continue
            lookup_path = _resolve_principal_lookup_path(request, ace.principal_href)
            if (
                lookup_path is not None
                and await self.principal_store.get_principal_by_path(lookup_path)
                is not None
            ):
                known.add(ace.principal_href)
        return known

    @path_args
    async def handle_acl(
        self,
        request: web.Request,
        collection_id: str = "",
        resource_id: str = "",
        tail: str = "",
    ) -> web.Response:
        """Handle RFC 3744 §8.1 ACL request to atomically replace mutable ACEs."""
        _ = tail
        if not await self._target_exists(request.path, collection_id, resource_id):
            return web.Response(status=404, text="Target resource not found")

        if denied := await check_privileges(
            request,
            self.store,
            self.principal_store,
            [(request.path, PropertyTag(DAV, DavPrivilege.WRITE_ACL))],
        ):
            return denied

        body_bytes = await request.read()
        try:
            submitted = parse_acl_request(body_bytes)
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        known = await self._collect_known_principals(request, submitted)
        try:
            validate_acl_aces(submitted, known_principal_hrefs=known)
        except AclPreconditionError as err:
            return web.Response(
                status=403,
                body=build_dav_error_xml(DAV, err.condition),
                content_type="application/xml",
                charset="utf-8",
            )

        immutable = _extract_immutable_aces(await self.store.get_acl(request.path))
        await self.store.set_acl(request.path, serialize_acl([*submitted, *immutable]))
        return web.Response(status=200)
