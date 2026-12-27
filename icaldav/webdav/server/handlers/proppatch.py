"""Shared WebDAV PROPPATCH execution helper (RFC 4918 §9.2)."""

from __future__ import annotations

from aiohttp import web

from icaldav.webdav.protocol import DAV, DavError, HttpHeader
from icaldav.webdav.server.access import collection_href
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.http import DavHttpError, xml_response
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath
from icaldav.webdav.xml.proppatch import (
    build_proppatch_response_xml,
    parse_proppatch_request,
)

_NO_CACHE: dict[str, str] = {HttpHeader.CACHE_CONTROL: "no-cache"}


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

    await ctx.property_store.set_properties(target, set_props, remove_props)
    return xml_response(
        build_proppatch_response_xml(href, ok_props, base_path=ctx.base_path),
        headers=_NO_CACHE,
    )
