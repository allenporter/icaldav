"""Server OPTIONS discovery handler driven by configured sidecars and extensions."""

from __future__ import annotations

from aiohttp import web

from icaldav.webdav.server.context import WebDavContext


def build_allow_methods(ctx: WebDavContext) -> str:
    """Build the comma-separated HTTP `Allow` header matching enabled capabilities."""
    methods = [
        "OPTIONS",
        "GET",
        "HEAD",
        "PUT",
        "DELETE",
        "PROPFIND",
        "PROPPATCH",
        "COPY",
        "MOVE",
        "MKCOL",
    ]
    if (
        ctx.sync_store is not None
        or ctx.principal_store is not None
        or ctx.extensions.report_handlers
    ):
        methods.append("REPORT")
    if ctx.acl_store is not None:
        methods.append("ACL")
    if ctx.lock_store is not None:
        methods.extend(("LOCK", "UNLOCK"))
    for extra in ctx.extensions.extra_allow_methods:
        if extra not in methods:
            methods.append(extra)
    return ", ".join(methods)


def build_dav_header(ctx: WebDavContext) -> str:
    """Build the `DAV:` compliance class header (RFC 4918 §18.1)."""
    caps = ["1"]
    if ctx.lock_store is not None:
        caps.append("2")
    if ctx.acl_store is not None:
        caps.append("access-control")
    for extra in ctx.extensions.dav_capabilities:
        if extra not in caps:
            caps.append(extra)
    return ", ".join(caps)


async def handle_options(ctx: WebDavContext, request: web.Request) -> web.Response:
    """Handle `OPTIONS` advertising enabled WebDAV compliance classes and methods."""
    del request
    return web.Response(
        status=200,
        headers={
            "Allow": build_allow_methods(ctx),
            "DAV": build_dav_header(ctx),
        },
    )
