"""Server PROPFIND handlers for root, collection, and resource endpoints.

RFC Reference:
    - RFC 4918 Section 9.1: PROPFIND Method.
    - RFC 4918 Section 13: Multi-Status Response.
"""

from aiohttp import web

from icaldav.engine.collections import list_child_collections
from icaldav.engine.models import PropfindMode, PropfindQuery
from icaldav.engine.properties import (
    evaluate_propfind,
    required_privileges_for_propfind,
)
from icaldav.server.access import (
    canonical_target_href,
    check_privileges,
    current_user,
    filter_collection_paths,
    filter_collection_resources,
    resolve_owner_href,
)
from icaldav.server.context import ServerContext
from icaldav.server.http import multistatus_response, parse_depth_header
from icaldav.server.locks import evaluate_if_header
from icaldav.store.types import CollectionKind, CollectionPath, PropertyTag
from icaldav.xml.namespaces import DAV, DavPrivilege
from icaldav.xml.propfind import parse_propfind_request

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)


async def _list_authorized_child_collections(
    request: web.Request,
    ctx: ServerContext,
    parent: CollectionPath,
    child_privs: tuple[PropertyTag, ...],
) -> list[CollectionPath]:
    """List direct child collections of `parent` permitted by `child_privs`."""
    candidates = await list_child_collections(ctx.store, parent)
    return await filter_collection_paths(
        request, ctx, candidates, child_privs, require_all=True
    )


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
        try:
            propfind_req = parse_propfind_request(body_bytes)
        except ValueError as err:
            return web.Response(status=400, text=str(err))
        depth_str = parse_depth_header(request, default=default_depth)

        depth = 0 if depth_str == "0" else 1
        required_privs = required_privileges_for_propfind(propfind_req)
        # For allprop/propname, include every readable member and let evaluation
        # omit or 403 restricted included properties per resource (RFC 4918 §9.1).
        child_privs = (
            (_READ_PRIV,)
            if propfind_req.mode in (PropfindMode.ALLPROP, PropfindMode.PROPNAME)
            else required_privs
        )
        query = PropfindQuery(
            href=href,
            depth=depth,
            request=propfind_req,
            user_id=current_user(request),
        )
        owner_href = await resolve_owner_href(self.ctx)
        # Share one read transaction across ACL checks, listing, and evaluation so
        # concurrent ACL revocations cannot expose member metadata or protected props.
        async with self.ctx.store.transaction(write=False):
            await check_privileges(
                request, self.ctx, [(href, priv) for priv in required_privs]
            )
            await evaluate_if_header(
                request,
                self.ctx,
                href,
                authorized_paths=(href,) if _READ_PRIV in required_privs else (),
            )
            parent_coll = CollectionPath(path=href.rstrip("/") or "/")
            coll_kind = (
                await self.ctx.store.get_collection_kind(parent_coll)
                if is_collection and depth > 0
                else None
            )
            child_resources = (
                await filter_collection_resources(
                    request,
                    self.ctx,
                    parent_coll,
                    child_privs,
                    require_all=True,
                )
                if coll_kind == CollectionKind.CALENDAR
                else None
            )
            child_collections = (
                await _list_authorized_child_collections(
                    request, self.ctx, parent_coll, child_privs
                )
                if (
                    href == "/"
                    or (
                        coll_kind == CollectionKind.COLLECTION
                        and not href.startswith("/principals/")
                    )
                )
                and depth > 0
                else None
            )
            try:
                multistatus = await evaluate_propfind(
                    self.ctx.store,
                    self.ctx.principal_store,
                    query,
                    owner_href=owner_href,
                    max_resource_size=self.ctx.max_resource_size,
                    resources=child_resources,
                    collections=child_collections,
                )
            except FileNotFoundError as err:
                return web.Response(status=404, text=str(err))

        return multistatus_response(multistatus)

    async def handle_root(self, request: web.Request) -> web.Response:
        """Handle PROPFIND request for root '/' autodiscovery and principal endpoints."""
        return await self._execute_propfind(
            request, canonical_target_href(request), default_depth="0"
        )

    async def handle_collection(self, request: web.Request) -> web.Response:
        """Handle PROPFIND request for a calendar collection listing."""
        return await self._execute_propfind(
            request,
            canonical_target_href(request),
            default_depth="1",
            is_collection=True,
        )

    async def handle_resource(self, request: web.Request) -> web.Response:
        """Handle PROPFIND request for a single calendar object resource stat."""
        return await self._execute_propfind(
            request, canonical_target_href(request), default_depth="0"
        )
