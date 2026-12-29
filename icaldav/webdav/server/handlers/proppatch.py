"""Shared WebDAV PROPPATCH execution helper (RFC 4918 §9.2)."""

from __future__ import annotations

from aiohttp import web

from icaldav.webdav.engine.paths import collection_href
from icaldav.webdav.protocol import DAV, DavError, DavPrivilege, HttpHeader
from icaldav.webdav.server.access import check_privileges
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.http import (
    DavHttpError,
    evaluate_collection_preconditions,
    evaluate_preconditions,
    xml_response,
)
from icaldav.webdav.server.locks import (
    enforce_locks_for_paths,
    evaluate_if_header,
)
from icaldav.webdav.server.prefer import minimal_applied_headers
from icaldav.webdav.server.streams import read_xml_request_body
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath
from icaldav.webdav.xml.proppatch import (
    build_proppatch_response_xml,
    parse_proppatch_request,
)

_NO_CACHE: dict[str, str] = {HttpHeader.CACHE_CONTROL: "no-cache"}
_WRITE_PROPS_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES)


def _no_property_store_response(
    href: str,
    set_props: dict[PropertyTag, str],
    remove_props: list[PropertyTag],
    protected: frozenset[PropertyTag],
    *,
    base_path: str = "",
) -> web.Response:
    """Return 207 Multi-Status rejecting every update when no `PropertyStore` is attached."""
    failed: dict[PropertyTag, int] = {}
    error_conditions: dict[PropertyTag, tuple[str, str]] = {}
    for tag in list(set_props.keys()) + remove_props:
        failed[tag] = 403
        if tag in protected:
            error_conditions[tag] = (DAV, DavError.CANNOT_MODIFY_PROTECTED_PROPERTY)
    return xml_response(
        build_proppatch_response_xml(
            href, [], failed, error_conditions, base_path=base_path
        ),
        headers=_NO_CACHE,
    )


async def apply_proppatch(
    ctx: WebDavContext,
    request: web.Request,
    body_bytes: bytes,
    target: CollectionPath | ResourcePath,
    *,
    is_collection: bool,
) -> web.Response:
    """Parse, validate via policy, and persist a WebDAV `PROPPATCH` update."""
    try:
        set_props, remove_props = parse_proppatch_request(body_bytes)
    except ValueError as err:
        raise DavHttpError(400, str(err), headers=_NO_CACHE) from err

    if not set_props and not remove_props:
        raise DavHttpError(400, "Bad Request: Empty propertyupdate", headers=_NO_CACHE)

    ok_props, failed_props, error_conditions = await ctx.policy.validate_proppatch(
        request,
        target,
        set_props,
        remove_props,
        ctx.property_specs,
        is_collection=is_collection,
    )
    href = (
        collection_href(target)
        if isinstance(target, CollectionPath)
        else target.canonical
    )
    if ctx.property_store is None:
        protected = {tag for tag in failed_props if tag not in error_conditions}
        return _no_property_store_response(
            href,
            set_props,
            remove_props,
            frozenset(protected),
            base_path=ctx.base_path,
        )

    if failed_props:
        return xml_response(
            build_proppatch_response_xml(
                href,
                ok_props,
                failed_props,
                error_conditions,
                base_path=ctx.base_path,
            ),
            headers=_NO_CACHE,
        )

    persisted_set, persisted_remove = ctx.policy.normalize_proppatch_props(
        set_props, remove_props
    )
    await ctx.property_store.set_properties(target, persisted_set, persisted_remove)
    if minimal_headers := minimal_applied_headers(request):
        return web.Response(status=204, headers={**_NO_CACHE, **minimal_headers})
    return xml_response(
        build_proppatch_response_xml(href, ok_props, base_path=ctx.base_path),
        headers=_NO_CACHE,
    )


async def _check_proppatch_target_state(
    ctx: WebDavContext,
    request: web.Request,
    target: CollectionPath | ResourcePath,
) -> None:
    if isinstance(target, CollectionPath):
        href = collection_href(target)
    else:
        href = target.canonical
    await check_privileges(request, ctx, [(href, _WRITE_PROPS_PRIV)])
    parsed_if = await evaluate_if_header(request, ctx, href, authorized_paths=(href,))
    if isinstance(target, CollectionPath):
        meta = await ctx.store.get_collection_meta(target)
        if meta is None:
            raise DavHttpError(404, "Collection Not Found")
        await evaluate_collection_preconditions(
            request, ctx.store, target, meta=meta, check_member_etags=False
        )
    else:
        existing = await ctx.store.get_resource_meta(target)
        if existing is None:
            raise DavHttpError(404, "Resource Not Found")
        evaluate_preconditions(request, existing)
    await enforce_locks_for_paths(request, ctx, (target.canonical,), parsed_if)


async def handle_proppatch_target(
    ctx: WebDavContext,
    request: web.Request,
    target: CollectionPath | ResourcePath,
) -> web.Response:
    """Handle `PROPPATCH` (RFC 4918 §9.2) for either a collection or a resource."""
    await _check_proppatch_target_state(ctx, request, target)
    body_bytes = await read_xml_request_body(request)
    async with ctx.locked_transaction(write=True):
        await _check_proppatch_target_state(ctx, request, target)
        return await apply_proppatch(
            ctx,
            request,
            body_bytes,
            target,
            is_collection=isinstance(target, CollectionPath),
        )
