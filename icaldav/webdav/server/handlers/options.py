"""Server OPTIONS discovery handler driven by configured sidecars and extensions."""

from __future__ import annotations

from aiohttp import web

from icaldav.webdav.protocol import (
    DAV,
    DavCompliance,
    DavPrivilege,
    HttpHeader,
    HttpMethod,
)
from icaldav.webdav.server.access import canonical_target_href, check_privileges
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.store.types import PropertyTag

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)

ROOT_OR_PRINCIPAL_ALLOW_METHODS: frozenset[HttpMethod] = frozenset(
    {
        HttpMethod.OPTIONS,
        HttpMethod.PROPFIND,
        HttpMethod.COPY,
        HttpMethod.MOVE,
        HttpMethod.REPORT,
        HttpMethod.ACL,
        HttpMethod.LOCK,
        HttpMethod.UNLOCK,
    }
)
_EXCLUDED_ON_COLLECTION: frozenset[HttpMethod] = frozenset(
    {
        HttpMethod.GET,
        HttpMethod.HEAD,
        HttpMethod.PUT,
        HttpMethod.MKCOL,
        HttpMethod.MKCALENDAR,
    }
)
_EXCLUDED_ON_RESOURCE: frozenset[HttpMethod] = frozenset(
    {HttpMethod.POST, HttpMethod.MKCOL, HttpMethod.MKCALENDAR}
)


def build_root_or_principal_allow_header(ctx: WebDavContext) -> str:
    """Build the `Allow` header subset supported on `/` and principal targets."""
    return ", ".join(
        m
        for m in build_allow_methods(ctx).split(", ")
        if m in ROOT_OR_PRINCIPAL_ALLOW_METHODS
    )


def build_collection_allow_header(ctx: WebDavContext) -> str:
    """Build the `Allow` header subset supported on existing collections."""
    return ", ".join(
        m
        for m in build_allow_methods(ctx).split(", ")
        if m not in _EXCLUDED_ON_COLLECTION
    )


def build_resource_allow_header(ctx: WebDavContext) -> str:
    """Build the `Allow` header subset supported on existing leaf resources."""
    return ", ".join(
        m
        for m in build_allow_methods(ctx).split(", ")
        if m not in _EXCLUDED_ON_RESOURCE
    )


def build_allow_methods(ctx: WebDavContext) -> str:
    """Build the comma-separated HTTP `Allow` header matching enabled capabilities."""
    methods: list[str] = [
        HttpMethod.OPTIONS,
        HttpMethod.GET,
        HttpMethod.HEAD,
        HttpMethod.POST,
        HttpMethod.PUT,
        HttpMethod.DELETE,
        HttpMethod.PROPFIND,
        HttpMethod.PROPPATCH,
        HttpMethod.COPY,
        HttpMethod.MOVE,
        HttpMethod.MKCOL,
    ]
    if (
        ctx.sync_store is not None
        or ctx.principal_store is not None
        or ctx.extensions.report_handlers
    ):
        methods.append(HttpMethod.REPORT)
    if ctx.acl_store is not None:
        methods.append(HttpMethod.ACL)
    if ctx.lock_store is not None:
        methods.extend((HttpMethod.LOCK, HttpMethod.UNLOCK))
    for extra in ctx.extensions.extra_allow_methods:
        if extra not in methods:
            methods.append(extra)
    return ", ".join(methods)


def build_dav_header(ctx: WebDavContext) -> str:
    """Build the `DAV:` compliance class header (RFC 4918 §18.1–§18.3, RFC 5689 §3.1)."""
    caps: list[str] = [DavCompliance.CLASS_1]
    if ctx.lock_store is not None:
        caps.append(DavCompliance.CLASS_2)
    caps.append(DavCompliance.CLASS_3)
    if ctx.acl_store is not None:
        caps.append(DavCompliance.ACCESS_CONTROL)
    caps.append(DavCompliance.EXTENDED_MKCOL)
    for extra in ctx.extensions.dav_capabilities:
        if extra not in caps:
            caps.append(extra)
    return ", ".join(caps)


async def handle_options(ctx: WebDavContext, request: web.Request) -> web.Response:
    """Handle `OPTIONS`, enforcing `DAV:read` on the routed target (`REQUEST_TARGET_KEY`)."""
    await check_privileges(request, ctx, [(canonical_target_href(request), _READ_PRIV)])
    return web.Response(
        status=200,
        headers={
            HttpHeader.ALLOW: build_allow_methods(ctx),
            HttpHeader.DAV: build_dav_header(ctx),
        },
    )
