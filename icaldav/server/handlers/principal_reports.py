"""HTTP handlers for RFC 3744 §9.2–§9.5 principal REPORTs."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from aiohttp import web

from icaldav.engine.expand import ExpandLimitError
from icaldav.engine.principal_reports import (
    SEARCHABLE_PRINCIPAL_PROPERTY_DESCRIPTIONS,
    UnsupportedReportError,
    evaluate_acl_principal_prop_set,
    evaluate_principal_match,
)
from icaldav.engine.principal_search import (
    PrincipalCollectionPrivilegeError,
    evaluate_principal_search,
)
from icaldav.server.context import ServerContext
from icaldav.server.http import (
    DavHttpError,
    dav_error_response,
    multistatus_response,
    parse_depth_header,
    request_origin,
    xml_response,
)
from icaldav.store.types import CollectionKind
from icaldav.webdav.engine.models import (
    AclPrincipalPropSetQuery,
    PrincipalMatchQuery,
    PrincipalSearchQuery,
)
from icaldav.webdav.protocol import DavError, Depth
from icaldav.webdav.server.access import (
    canonical_target_href,
    check_privileges,
    current_user,
    resolve_owner_href,
)
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.locks import evaluate_if_header
from icaldav.webdav.store.protocols import WebDavStore
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath
from icaldav.webdav.xml.error import build_need_privileges_xml
from icaldav.webdav.xml.namespaces import (
    DAV,
    DAV_ACL_PRINCIPAL_PROP_SET,
    DAV_PRINCIPAL_MATCH,
    DAV_PRINCIPAL_PROPERTY_SEARCH,
    DAV_PRINCIPAL_SEARCH_PROPERTY_SET,
    DavPrivilege,
)
from icaldav.webdav.xml.principal_report import (
    build_principal_search_property_set_xml,
    parse_acl_principal_prop_set,
    parse_principal_match,
    parse_principal_property_search,
    parse_principal_search_property_set,
)

type PrincipalReportHandler = Callable[
    [ServerContext, WebDavContext, web.Request, str, str, bytes],
    Awaitable[web.Response],
]

_DEPTH_ZERO_ONLY: frozenset[Depth] = frozenset({Depth.ZERO})
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_READ_ACL_PRIV = PropertyTag(DAV, DavPrivilege.READ_ACL)


async def handle_acl_principal_prop_set(
    ctx: ServerContext,
    webdav_ctx: WebDavContext,
    request: web.Request,
    collection_id: str,
    resource_id: str,
    body_bytes: bytes,
) -> web.Response:
    """Evaluate an RFC 3744 §9.2 `DAV:acl-principal-prop-set` REPORT."""
    del collection_id, resource_id
    target_href = canonical_target_href(request)
    required_privs = [(target_href, _READ_PRIV), (target_href, _READ_ACL_PRIV)]
    try:
        props = parse_acl_principal_prop_set(body_bytes)
    except ValueError as err:
        await check_privileges(request, webdav_ctx, required_privs)
        return web.Response(status=400, text=str(err))

    query = AclPrincipalPropSetQuery(
        href=target_href, props=props, user_id=current_user(request)
    )
    owner_href = await resolve_owner_href(webdav_ctx)
    # Share one store read tx (store -> principal_store) across privilege check and evaluation.
    async with ctx.store.transaction(write=False):
        await check_privileges(request, webdav_ctx, required_privs)
        parse_depth_header(request, default=Depth.ZERO, allowed=_DEPTH_ZERO_ONLY)
        await evaluate_if_header(
            request, webdav_ctx, target_href, authorized_paths=(target_href,)
        )
        try:
            multistatus = await evaluate_acl_principal_prop_set(
                ctx.store,
                ctx.principal_store,
                query,
                owner_href=owner_href,
                max_resource_size=ctx.max_resource_size,
                origin=request_origin(request),
                base_path=ctx.base_path,
            )
        except ExpandLimitError:
            return dav_error_response(
                DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS, status=507
            )
        except FileNotFoundError as err:
            return web.Response(status=404, text=str(err))

    return multistatus_response(multistatus, base_path=ctx.base_path)


async def handle_principal_match(
    ctx: ServerContext,
    webdav_ctx: WebDavContext,
    request: web.Request,
    collection_id: str,
    resource_id: str,
    body_bytes: bytes,
) -> web.Response:
    """Evaluate an RFC 3744 §9.3 `DAV:principal-match` REPORT."""
    del collection_id, resource_id
    target_href = canonical_target_href(request)
    try:
        spec = parse_principal_match(body_bytes)
    except ValueError as err:
        await check_privileges(request, webdav_ctx, [(target_href, _READ_PRIV)])
        return web.Response(status=400, text=str(err))

    query = PrincipalMatchQuery(
        href=target_href,
        self_match=spec.self_match,
        principal_property=spec.principal_property,
        props=spec.props,
        user_id=current_user(request),
    )
    owner_href = await resolve_owner_href(webdav_ctx)
    async with ctx.store.transaction(write=False):
        await check_privileges(request, webdav_ctx, [(target_href, _READ_PRIV)])
        parse_depth_header(request, default=Depth.ZERO, allowed=_DEPTH_ZERO_ONLY)
        await evaluate_if_header(
            request, webdav_ctx, target_href, authorized_paths=(target_href,)
        )
        try:
            multistatus = await evaluate_principal_match(
                ctx.store,
                ctx.principal_store,
                query,
                owner_href=owner_href,
                max_resource_size=ctx.max_resource_size,
                origin=request_origin(request),
                base_path=ctx.base_path,
            )
        except UnsupportedReportError:
            return dav_error_response(DAV, DavError.SUPPORTED_REPORT)
        except FileNotFoundError as err:
            return web.Response(status=404, text=str(err))

    return multistatus_response(multistatus, base_path=ctx.base_path)


async def _ensure_root_or_principal_target(
    ctx: ServerContext,
    target_href: str,
    *,
    allow_ordinary: bool,
    allow_principal: bool,
) -> None:
    """Validate `/`, `/principals/`, or `/principals/<user>/` REPORT targets."""
    if target_href.startswith("/principals/") and target_href != "/principals/":
        if await ctx.principal_store.get_principal_by_path(target_href) is None:
            raise DavHttpError(404, "Collection not found")
        if not allow_principal:
            raise DavHttpError.from_dav_error(DAV, DavError.SUPPORTED_REPORT)
        return
    if not allow_ordinary:
        raise DavHttpError.from_dav_error(DAV, DavError.SUPPORTED_REPORT)
    if target_href not in ("/", "/principals/"):
        raise DavHttpError(404, "Collection not found")


async def ensure_report_target(
    ctx: ServerContext,
    webdav_store: WebDavStore,
    target_href: str,
    collection_id: str,
    resource_id: str = "",
    *,
    allow_ordinary: bool = True,
    allow_principal: bool = False,
) -> None:
    """Raise 404 for missing targets and 403 `DAV:supported-report` for unsupported target kinds."""
    if resource_id:
        res_path = ResourcePath(path=f"/{collection_id}/{resource_id}")
        if await webdav_store.get_resource_meta(res_path) is None:
            raise DavHttpError(404, "Resource not found")
        raise DavHttpError.from_dav_error(DAV, DavError.SUPPORTED_REPORT)
    if collection_id:
        coll = CollectionPath(path=f"/{collection_id}")
        coll_kind = await ctx.store.get_collection_kind(coll)
        if coll_kind is None:
            raise DavHttpError(404, "Collection not found")
        if not allow_ordinary and coll_kind == CollectionKind.COLLECTION:
            raise DavHttpError.from_dav_error(DAV, DavError.SUPPORTED_REPORT)
        return
    await _ensure_root_or_principal_target(
        ctx,
        target_href,
        allow_ordinary=allow_ordinary,
        allow_principal=allow_principal,
    )


async def handle_principal_property_search(
    ctx: ServerContext,
    webdav_ctx: WebDavContext,
    request: web.Request,
    collection_id: str,
    resource_id: str,
    body_bytes: bytes,
) -> web.Response:
    """Evaluate an RFC 3744 §9.4 `DAV:principal-property-search` REPORT."""
    del collection_id, resource_id
    target_href = canonical_target_href(request)
    try:
        parsed = parse_principal_property_search(body_bytes)
    except ValueError as err:
        await check_privileges(request, webdav_ctx, [(target_href, _READ_PRIV)])
        return web.Response(status=400, text=str(err))

    query = PrincipalSearchQuery(
        criteria=parsed.criteria,
        props=parsed.props,
        user_id=current_user(request),
        href=target_href,
        apply_to_principal_collection_set=parsed.apply_to_principal_collection_set,
    )
    owner_href = await resolve_owner_href(webdav_ctx)
    async with ctx.store.transaction(write=False):
        await check_privileges(request, webdav_ctx, [(target_href, _READ_PRIV)])
        parse_depth_header(request, default=Depth.ZERO, allowed=_DEPTH_ZERO_ONLY)
        await evaluate_if_header(
            request, webdav_ctx, target_href, authorized_paths=(target_href,)
        )
        try:
            multistatus = await evaluate_principal_search(
                ctx.store,
                ctx.principal_store,
                query,
                owner_href=owner_href,
                max_resource_size=ctx.max_resource_size,
                origin=request_origin(request),
            )
        except PrincipalCollectionPrivilegeError as err:
            return xml_response(
                build_need_privileges_xml(
                    [(err.href, _READ_PRIV)], base_path=ctx.base_path
                ),
                status=403,
            )
        except UnsupportedReportError:
            return dav_error_response(DAV, DavError.SUPPORTED_REPORT)
        except ExpandLimitError:
            return dav_error_response(
                DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS, status=507
            )
        except FileNotFoundError as err:
            return web.Response(status=404, text=str(err))

    return multistatus_response(multistatus, base_path=ctx.base_path)


async def handle_principal_search_property_set(
    ctx: ServerContext,
    webdav_ctx: WebDavContext,
    request: web.Request,
    collection_id: str,
    resource_id: str,
    body_bytes: bytes,
) -> web.Response:
    """Evaluate an RFC 3744 §9.5 `DAV:principal-search-property-set` REPORT."""
    target_href = canonical_target_href(request)
    try:
        parse_principal_search_property_set(body_bytes)
    except ValueError as err:
        await check_privileges(request, webdav_ctx, [(target_href, _READ_PRIV)])
        return web.Response(status=400, text=str(err))

    async with ctx.store.transaction(write=False):
        await check_privileges(request, webdav_ctx, [(target_href, _READ_PRIV)])
        parse_depth_header(request, default=Depth.ZERO, allowed=_DEPTH_ZERO_ONLY)
        await evaluate_if_header(
            request, webdav_ctx, target_href, authorized_paths=(target_href,)
        )
        await ensure_report_target(
            ctx, webdav_ctx.store, target_href, collection_id, resource_id
        )

    return xml_response(
        build_principal_search_property_set_xml(
            SEARCHABLE_PRINCIPAL_PROPERTY_DESCRIPTIONS
        ),
        status=200,
    )


PRINCIPAL_REPORT_HANDLERS: dict[str, PrincipalReportHandler] = {
    DAV_ACL_PRINCIPAL_PROP_SET: handle_acl_principal_prop_set,
    DAV_PRINCIPAL_MATCH: handle_principal_match,
    DAV_PRINCIPAL_PROPERTY_SEARCH: handle_principal_property_search,
    DAV_PRINCIPAL_SEARCH_PROPERTY_SET: handle_principal_search_property_set,
}
