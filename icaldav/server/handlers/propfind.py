"""Server PROPFIND handlers for root, collection, and resource endpoints.

RFC Reference:
    - RFC 4918 Section 9.1: PROPFIND Method.
    - RFC 4918 Section 13: Multi-Status Response.
"""

from aiohttp import web

from icaldav.engine.core import CoreWebDavEngine
from icaldav.engine.models import PropfindQuery
from icaldav.server.handlers.access import check_privileges
from icaldav.server.handlers.decorators import path_args
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalStore
from icaldav.store.types import CollectionPath, LocalStore, PropertyTag
from icaldav.xml.namespaces import DAV, DavPrivilege, DavProp
from icaldav.xml.propfind.request import parse_propfind_request
from icaldav.xml.propfind.response import build_propfind_response_xml

_ACL_TAG = PropertyTag(DAV, DavProp.ACL)
_CUPS_TAG = PropertyTag(DAV, DavProp.CURRENT_USER_PRIVILEGE_SET)


def _propfind_privilege_checks(
    href: str, requested_props: list[PropertyTag] | None
) -> list[tuple[str, PropertyTag]]:
    """Return RFC 3744 Appendix B privileges required for PROPFIND on `href`."""
    if requested_props is None:
        return [(href, PropertyTag(DAV, DavPrivilege.READ))]
    checks: list[tuple[str, PropertyTag]] = []
    if any(p not in (_ACL_TAG, _CUPS_TAG) for p in requested_props):
        checks.append((href, PropertyTag(DAV, DavPrivilege.READ)))
    if _ACL_TAG in requested_props:
        checks.append((href, PropertyTag(DAV, DavPrivilege.READ_ACL)))
    if _CUPS_TAG in requested_props:
        checks.append(
            (href, PropertyTag(DAV, DavPrivilege.READ_CURRENT_USER_PRIVILEGE_SET))
        )
    return checks or [(href, PropertyTag(DAV, DavPrivilege.READ))]


class PropfindHandler:
    """Handler for WebDAV PROPFIND method queries."""

    def __init__(
        self,
        store: LocalStore,
        principal_store: PrincipalStore | None = None,
        *,
        max_resource_size: int | None,
    ) -> None:
        self.store = store
        self.principal_store = principal_store or InMemoryPrincipalStore()
        self.engine = CoreWebDavEngine(max_resource_size=max_resource_size)

    async def handle_root(self, request: web.Request) -> web.Response:
        """Handle PROPFIND request for root '/' autodiscovery and principal endpoints."""
        body_bytes = await request.read()
        requested_props = parse_propfind_request(body_bytes)
        depth_val = request.headers.get("Depth", "0")
        try:
            depth = int(depth_val)
        except ValueError:
            depth = 0

        query = PropfindQuery(
            href=request.path,
            depth=depth,
            requested_props=requested_props,
            user_id=request.get("user"),
        )
        if denied := await check_privileges(
            request,
            self.store,
            self.principal_store,
            _propfind_privilege_checks(request.path, requested_props),
        ):
            return denied
        try:
            multistatus = await self.engine.evaluate_propfind(
                self.store, self.principal_store, query
            )
        except FileNotFoundError as err:
            return web.Response(status=404, text=str(err))

        xml_bytes = build_propfind_response_xml(multistatus)
        return web.Response(
            status=207,
            body=xml_bytes,
            content_type="application/xml",
            charset="utf-8",
        )

    async def _allowed_child_hrefs(
        self,
        request: web.Request,
        coll_href: str,
        depth: int,
        requested_props: list[PropertyTag] | None,
    ) -> set[str] | None:
        """Return child hrefs passing PROPFIND privilege checks when depth > 0 and user is set."""
        if depth <= 0 or request.get("user") is None:
            return None
        resources = await self.store.get_resources(CollectionPath.parse(coll_href))
        allowed: set[str] = set()
        for res in resources:
            checks = _propfind_privilege_checks(res.href, requested_props)
            if (
                await check_privileges(
                    request, self.store, self.principal_store, checks
                )
                is None
            ):
                allowed.add(res.href)
        return allowed

    @path_args
    async def handle_collection(
        self, request: web.Request, collection_id: str
    ) -> web.Response:
        """Handle PROPFIND request for a calendar collection listing."""
        body_bytes = await request.read()
        requested_props = parse_propfind_request(body_bytes)
        depth_val = request.headers.get("Depth", "1")
        try:
            depth = int(depth_val)
        except ValueError:
            depth = 1

        coll_href = f"/{collection_id}/"
        if denied := await check_privileges(
            request,
            self.store,
            self.principal_store,
            _propfind_privilege_checks(coll_href, requested_props),
        ):
            return denied
        allowed_children = await self._allowed_child_hrefs(
            request, coll_href, depth, requested_props
        )
        query = PropfindQuery(
            href=coll_href,
            depth=depth,
            requested_props=requested_props,
            user_id=request.get("user"),
        )
        try:
            multistatus = await self.engine.evaluate_propfind(
                self.store,
                self.principal_store,
                query,
                allowed_child_hrefs=allowed_children,
            )
        except FileNotFoundError as err:
            return web.Response(status=404, text=str(err))

        xml_bytes = build_propfind_response_xml(multistatus)
        return web.Response(
            status=207,
            body=xml_bytes,
            content_type="application/xml",
            charset="utf-8",
        )

    @path_args
    async def handle_resource(
        self, request: web.Request, collection_id: str, resource_id: str
    ) -> web.Response:
        """Handle PROPFIND request for a single calendar object resource stat."""
        body_bytes = await request.read()
        requested_props = parse_propfind_request(body_bytes)
        depth_val = request.headers.get("Depth", "0")
        try:
            depth = int(depth_val)
        except ValueError:
            depth = 0

        res_href = f"/{collection_id}/{resource_id}"
        if denied := await check_privileges(
            request,
            self.store,
            self.principal_store,
            _propfind_privilege_checks(res_href, requested_props),
        ):
            return denied
        query = PropfindQuery(
            href=res_href,
            depth=depth,
            requested_props=requested_props,
            user_id=request.get("user"),
        )
        try:
            multistatus = await self.engine.evaluate_propfind(
                self.store, self.principal_store, query
            )
        except FileNotFoundError as err:
            return web.Response(status=404, text=str(err))

        xml_bytes = build_propfind_response_xml(multistatus)
        return web.Response(
            status=207,
            body=xml_bytes,
            content_type="application/xml",
            charset="utf-8",
        )
