"""Server PROPFIND handlers for root, collection, principal, and resource endpoints."""

from __future__ import annotations

from contextlib import nullcontext

from aiohttp import web

from icaldav.webdav.engine.models import PropfindMode, PropfindQuery, PropfindRequest
from icaldav.webdav.engine.prop_eval import required_privileges_for_propfind
from icaldav.webdav.engine.propfind import evaluate_webdav_propfind
from icaldav.webdav.engine.propfind_targets import PropfindDeps
from icaldav.webdav.protocol import DAV, DavError, DavPrivilege, Depth
from icaldav.webdav.server.access import (
    canonical_target_href,
    check_privileges,
    current_user,
    evaluate_effective_privileges_from_acl,
    read_xml_body_or_deny,
    resolve_owner_href,
    resolve_principal_tuple,
)
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.http import (
    REQUEST_PROPFIND_KEY,
    DavHttpError,
    multistatus_response,
    parse_depth_header,
)
from icaldav.webdav.server.locks import evaluate_if_header
from icaldav.webdav.server.quota import compute_quota_snapshot, propfind_needs_quota
from icaldav.webdav.store.protocols import TransactionalStore
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import parse_clark_tag
from icaldav.webdav.xml.propfind import parse_propfind_request

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)


def _extra_report_tags(ctx: WebDavContext) -> tuple[PropertyTag, ...]:
    tags: list[PropertyTag] = []
    for clark in ctx.extensions.report_handlers:
        try:
            tags.append(parse_clark_tag(clark))
        except ValueError:
            continue
    return tuple(tags)


def build_propfind_deps(
    ctx: WebDavContext,
    owner_href: str | None,
    *,
    quota_used_bytes: int | None = None,
    quota_available_bytes: int | None = None,
) -> PropfindDeps:
    """Construct `PropfindDeps` from `WebDavContext` for PROPFIND and principal REPORTs."""
    return PropfindDeps(
        store=ctx.store,
        specs=ctx.property_specs,
        property_store=ctx.property_store,
        lock_store=ctx.lock_store,
        acl_store=ctx.acl_store,
        sync_store=ctx.sync_store,
        principal_store=ctx.principal_store,
        owner_href=owner_href,
        extra_reports=_extra_report_tags(ctx),
        collection_classifier=ctx.extensions.collection_classifier,
        supported_privileges=ctx.extensions.supported_privileges,
        supported_reports_resolver=ctx.extensions.supported_reports_resolver,
        quota_available_bytes=quota_available_bytes,
        quota_used_bytes=quota_used_bytes,
    )


class PropfindHandler:
    """Handler for WebDAV `PROPFIND` requests (RFC 4918 §9.1)."""

    def __init__(self, ctx: WebDavContext) -> None:
        self.ctx = ctx

    async def _read_propfind_request(
        self, request: web.Request, href: str
    ) -> PropfindRequest:
        propfind_req = request.get(REQUEST_PROPFIND_KEY)
        if propfind_req is not None:
            return propfind_req
        body_bytes = await read_xml_body_or_deny(
            request, self.ctx, [(href, _READ_PRIV)]
        )
        try:
            return parse_propfind_request(body_bytes)
        except ValueError as err:
            await check_privileges(request, self.ctx, [(href, _READ_PRIV)])
            raise DavHttpError(400, str(err)) from err

    def _resolve_depth(self, request: web.Request, default_depth: Depth | None) -> int:
        if default_depth is None:
            # RFC 4918 §10.2: ignore Depth on resources without internal members.
            return 0
        depth_str = parse_depth_header(request, default=default_depth)
        # Enforce Depth: infinity rejection after ACL checks to avoid a policy oracle.
        if depth_str == Depth.INFINITY and not self.ctx.policy.allow_propfind_infinity:
            raise DavHttpError.from_dav_error(
                DAV, DavError.PROPFIND_FINITE_DEPTH, status=403
            )
        return 0 if depth_str == Depth.ZERO else 1

    async def _execute_propfind(
        self,
        request: web.Request,
        href: str,
        *,
        default_depth: Depth | None,
    ) -> web.Response:
        propfind_req = await self._read_propfind_request(request, href)
        required_privs = required_privileges_for_propfind(
            propfind_req, self.ctx.property_specs
        )
        child_privs = (
            (_READ_PRIV,)
            if propfind_req.mode in (PropfindMode.ALLPROP, PropfindMode.PROPNAME)
            else required_privs
        )
        tx = (
            self.ctx.store.transaction(write=False)
            if isinstance(self.ctx.store, TransactionalStore)
            else nullcontext()
        )
        async with tx:
            await check_privileges(
                request, self.ctx, [(href, priv) for priv in required_privs]
            )
            depth = self._resolve_depth(request, default_depth)
            await evaluate_if_header(
                request,
                self.ctx,
                href,
                authorized_paths=(href,) if _READ_PRIV in required_privs else (),
            )
            owner_href = await resolve_owner_href(self.ctx)
            principal_tuple = (
                await resolve_principal_tuple(self.ctx, current_user(request))
                if self.ctx.acl_store is not None
                else None
            )
            quota_used: int | None = None
            quota_avail: int | None = None
            if self.ctx.quota_bytes is not None and propfind_needs_quota(propfind_req):
                if propfind_req.mode == PropfindMode.PROPNAME:
                    # PROPNAME only reports property names, so avoid walking the store.
                    quota_used, quota_avail = 0, 0
                else:
                    quota_used, quota_avail = await compute_quota_snapshot(
                        self.ctx.store, self.ctx.quota_bytes
                    )
            deps = build_propfind_deps(
                self.ctx,
                owner_href,
                quota_used_bytes=quota_used,
                quota_available_bytes=quota_avail,
            )
            query = PropfindQuery(
                href=href,
                depth=depth,
                request=propfind_req,
                user_id=current_user(request),
            )

            def _allow_member(member_href: str, raw_acl: str | None) -> bool:
                if principal_tuple is None:
                    return False
                granted = evaluate_effective_privileges_from_acl(
                    self.ctx, member_href, raw_acl, principal_tuple
                )
                return all(priv in granted for priv in child_privs)

            try:
                multistatus = await evaluate_webdav_propfind(
                    deps,
                    query,
                    allow_member=_allow_member
                    if self.ctx.acl_store is not None
                    else None,
                )
            except FileNotFoundError as err:
                return web.Response(status=404, text=str(err))

        return multistatus_response(
            multistatus,
            extra_property_builder=self.ctx.extensions.property_builder,
            extra_resource_types=self.ctx.extensions.extra_resource_types or None,
            base_path=self.ctx.base_path,
        )

    async def handle_root(self, request: web.Request) -> web.Response:
        """Handle `PROPFIND` for `'/'` and principal endpoints (default `Depth: 0`)."""
        return await self._execute_propfind(
            request, canonical_target_href(request), default_depth=Depth.ZERO
        )

    async def handle_collection(self, request: web.Request) -> web.Response:
        """Handle `PROPFIND` for a collection (default `Depth: 1`)."""
        return await self._execute_propfind(
            request, canonical_target_href(request), default_depth=Depth.ONE
        )

    async def handle_resource(self, request: web.Request) -> web.Response:
        """Handle `PROPFIND` for a single resource (ignores `Depth` per RFC 4918 §10.2)."""
        return await self._execute_propfind(
            request, canonical_target_href(request), default_depth=None
        )
