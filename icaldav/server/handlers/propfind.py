"""Server PROPFIND handlers for root, collection, and resource endpoints.

RFC Reference:
    - RFC 4918 Section 9.1: PROPFIND Method.
    - RFC 4918 Section 13: Multi-Status Response.
"""

from aiohttp import web

from icaldav.engine.models import PropfindQuery
from icaldav.engine.properties import evaluate_propfind
from icaldav.server.access import (
    check_privileges,
    current_user,
    filter_hrefs_by_privileges,
)
from icaldav.server.context import ServerContext
from icaldav.server.http import parse_depth_header, resource_path, xml_response
from icaldav.store.types import CalendarResource, CollectionPath, PropertyTag
from icaldav.xml.namespaces import DAV, DavPrivilege, DavProp
from icaldav.xml.propfind import build_propfind_response_xml, parse_propfind_request

_ACL_TAG = PropertyTag(DAV, DavProp.ACL)
_CUPS_TAG = PropertyTag(DAV, DavProp.CURRENT_USER_PRIVILEGE_SET)
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)


def _required_propfind_privileges(
    requested_props: list[PropertyTag] | None,
) -> tuple[PropertyTag, ...]:
    """Return RFC 3744 Appendix B privileges required for PROPFIND."""
    if requested_props is None:
        return (_READ_PRIV,)
    required: list[PropertyTag] = []
    if any(p not in (_ACL_TAG, _CUPS_TAG) for p in requested_props):
        required.append(_READ_PRIV)
    if _ACL_TAG in requested_props:
        required.append(PropertyTag(DAV, DavPrivilege.READ_ACL))
    if _CUPS_TAG in requested_props:
        required.append(PropertyTag(DAV, DavPrivilege.READ_CURRENT_USER_PRIVILEGE_SET))
    return tuple(required) if required else (_READ_PRIV,)


class PropfindHandler:
    """Handler for WebDAV PROPFIND method queries."""

    def __init__(self, ctx: ServerContext) -> None:
        self.ctx = ctx

    async def _execute_propfind(
        self,
        request: web.Request,
        href: str,
        *,
        default_depth: str,
        is_collection: bool = False,
    ) -> web.Response:
        """Execute a PROPFIND request against root, collection, or resource."""
        body_bytes = await request.read()
        requested_props = parse_propfind_request(body_bytes)
        try:
            depth_str = parse_depth_header(request, default=default_depth)
        except ValueError as err:
            return web.Response(status=400, text=str(err))

        depth = 0 if depth_str == "0" else 1
        required_privs = _required_propfind_privileges(requested_props)
        if denied := await check_privileges(
            request, self.ctx, [(href, priv) for priv in required_privs]
        ):
            return denied

        child_resources: list[CalendarResource] | None = None
        if is_collection and depth > 0 and current_user(request) is not None:
            resources = await self.ctx.store.get_resources(CollectionPath.parse(href))
            allowed_children = await filter_hrefs_by_privileges(
                request,
                self.ctx,
                (res.href for res in resources),
                required_privs,
                require_all=True,
            )
            if allowed_children is not None:
                child_resources = [
                    res for res in resources if res.href in allowed_children
                ]

        query = PropfindQuery(
            href=href,
            depth=depth,
            requested_props=requested_props,
            user_id=current_user(request),
        )
        try:
            multistatus = await evaluate_propfind(
                self.ctx.store,
                self.ctx.principal_store,
                query,
                max_resource_size=self.ctx.max_resource_size,
                resources=child_resources,
            )
        except FileNotFoundError as err:
            return web.Response(status=404, text=str(err))

        return xml_response(build_propfind_response_xml(multistatus))

    async def handle_root(self, request: web.Request) -> web.Response:
        """Handle PROPFIND request for root '/' autodiscovery and principal endpoints."""
        return await self._execute_propfind(request, request.path, default_depth="0")

    async def handle_collection(self, request: web.Request) -> web.Response:
        """Handle PROPFIND request for a calendar collection listing."""
        coll_href = f"/{request.match_info['collection_id']}/"
        return await self._execute_propfind(
            request, coll_href, default_depth="1", is_collection=True
        )

    async def handle_resource(self, request: web.Request) -> web.Response:
        """Handle PROPFIND request for a single calendar object resource stat."""
        return await self._execute_propfind(
            request, resource_path(request).canonical, default_depth="0"
        )
