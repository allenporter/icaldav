"""Server REPORT handler with extension registry, RFC 6578 sync, and RFC 3744 principal reports."""

from __future__ import annotations

from contextlib import nullcontext

from aiohttp import web

from icaldav.webdav.engine.expand import (
    ExpandLimitError,
    evaluate_expand_property,
)
from icaldav.webdav.engine.models import (
    AclPrincipalPropSetQuery,
    ExpandPropertyQuery,
    PrincipalMatchQuery,
    PrincipalSearchQuery,
    WebDavMultiStatus,
    WebDavResourceStatus,
    WebDavSyncQuery,
)
from icaldav.webdav.engine.principal_reports import (
    UnsupportedReportError,
    evaluate_acl_principal_prop_set,
    evaluate_principal_match,
)
from icaldav.webdav.engine.principal_search import (
    PrincipalCollectionPrivilegeError,
    evaluate_principal_search,
)
from icaldav.webdav.engine.principals import resolve_caller_principal_and_groups
from icaldav.webdav.engine.property_specs import (
    WebDavResourceKind,
    evaluate_resource_properties,
    required_privileges_for_props,
)
from icaldav.webdav.engine.propfind import build_resource_target, load_target_by_href
from icaldav.webdav.protocol import DAV, DavError, DavPrivilege, Depth, SyncLevel
from icaldav.webdav.server.access import (
    canonical_target_href,
    check_privileges,
    current_user,
    read_xml_body_or_deny,
    resolve_effective_privileges,
    resolve_owner_href,
    resolve_principal_tuple,
)
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.handlers.propfind import build_propfind_deps
from icaldav.webdav.server.http import (
    REQUEST_TARGET_KEY,
    DavHttpError,
    dav_error_response,
    multistatus_response,
    parse_depth_header,
    request_origin,
    xml_response,
)
from icaldav.webdav.server.locks import evaluate_if_header
from icaldav.webdav.store.protocols import TransactionalStore
from icaldav.webdav.store.types import (
    CollectionPath,
    InvalidSyncTokenError,
    PropertyTag,
    SyncDelta,
    SyncLimitError,
)
from icaldav.webdav.xml.codec import peek_root_tag
from icaldav.webdav.xml.error import build_need_privileges_xml
from icaldav.webdav.xml.namespaces import (
    DAV_ACL_PRINCIPAL_PROP_SET,
    DAV_EXPAND_PROPERTY,
    DAV_PRINCIPAL_MATCH,
    DAV_PRINCIPAL_PROPERTY_SEARCH,
    DAV_PRINCIPAL_SEARCH_PROPERTY_SET,
    DAV_SYNC_COLLECTION,
)
from icaldav.webdav.xml.principal_report import (
    build_principal_search_property_set_xml,
    parse_acl_principal_prop_set,
    parse_expand_property,
    parse_principal_match,
    parse_principal_property_search,
    parse_principal_search_property_set,
)
from icaldav.webdav.xml.sync import parse_sync_collection_request

_DEPTH_ZERO_ONLY: frozenset[Depth] = frozenset({Depth.ZERO})
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_READ_ACL_PRIV = PropertyTag(DAV, DavPrivilege.READ_ACL)


class ReportHandler:
    """Handler for WebDAV `REPORT` requests with pluggable custom report dispatch."""

    def __init__(self, ctx: WebDavContext) -> None:
        self.ctx = ctx
        self._builtin_handlers = {
            DAV_EXPAND_PROPERTY: self._handle_expand_property,
            DAV_SYNC_COLLECTION: self._handle_sync_collection,
            DAV_ACL_PRINCIPAL_PROP_SET: self._handle_acl_principal_prop_set,
            DAV_PRINCIPAL_MATCH: self._handle_principal_match,
            DAV_PRINCIPAL_PROPERTY_SEARCH: self._handle_principal_property_search,
            DAV_PRINCIPAL_SEARCH_PROPERTY_SET: self._handle_principal_search_property_set,
        }

    def _multistatus(self, ms: WebDavMultiStatus) -> web.Response:
        return multistatus_response(
            ms,
            extra_property_builder=self.ctx.extensions.property_builder,
            extra_resource_types=self.ctx.extensions.extra_resource_types or None,
            base_path=self.ctx.base_path,
        )

    async def handle_report(self, request: web.Request) -> web.Response:
        """Dispatch `REPORT` to registered extensions, `sync-collection`, or principal reports."""
        target_href = canonical_target_href(request)
        body_bytes = await read_xml_body_or_deny(
            request, self.ctx, [(target_href, _READ_PRIV)]
        )
        if not body_bytes:
            await check_privileges(request, self.ctx, [(target_href, _READ_PRIV)])
            return web.Response(status=400, text="REPORT requires XML body")
        root_tag = peek_root_tag(body_bytes)
        if not root_tag:
            await check_privileges(request, self.ctx, [(target_href, _READ_PRIV)])
            return web.Response(status=400, text="Invalid XML")
        tx = (
            self.ctx.store.transaction(write=False)
            if isinstance(self.ctx.store, TransactionalStore)
            else nullcontext()
        )
        if (
            ext_handler := self.ctx.extensions.report_handlers.get(root_tag)
        ) is not None:
            return await ext_handler(self.ctx, request, body_bytes)
        if (builtin := self._builtin_handlers.get(root_tag)) is not None:
            async with tx:
                return await builtin(request, body_bytes)
        await check_privileges(request, self.ctx, [(target_href, _READ_PRIV)])
        return dav_error_response(DAV, DavError.SUPPORTED_REPORT)

    def _parse_sync_query(
        self, request: web.Request, body_bytes: bytes
    ) -> WebDavSyncQuery:
        target = request.get(REQUEST_TARGET_KEY)
        if target is not None and not target.is_collection and not target.is_principal:
            raise DavHttpError(
                405, "sync-collection REPORT requires a collection target"
            )
        if self.ctx.sync_store is None:
            raise DavHttpError.from_dav_error(DAV, DavError.SUPPORTED_REPORT)
        parse_depth_header(request, default=Depth.ZERO, allowed=_DEPTH_ZERO_ONLY)
        try:
            query = parse_sync_collection_request(body_bytes)
        except ValueError as err:
            raise DavHttpError(400, str(err)) from err
        if query.sync_level == SyncLevel.INFINITE:
            raise DavHttpError.from_dav_error(DAV, DavError.SYNC_TRAVERSAL_SUPPORTED)
        if query.sync_level != SyncLevel.ONE:
            raise DavHttpError(
                400,
                "sync-collection REPORT requires DAV:sync-level of '1' or 'infinite'",
            )
        return query

    async def _build_sync_responses(
        self,
        request: web.Request,
        delta: SyncDelta,
        query: WebDavSyncQuery,
        target_href: str,
    ) -> list[WebDavResourceStatus]:
        user_id = current_user(request)
        owner_href = await resolve_owner_href(self.ctx)
        principal_tuple = (
            await resolve_principal_tuple(self.ctx, user_id)
            if self.ctx.acl_store is not None
            else None
        )
        deps = build_propfind_deps(self.ctx, owner_href)
        _known, caller, caller_groups = await resolve_caller_principal_and_groups(
            self.ctx.principal_store, user_id
        )
        responses: list[WebDavResourceStatus] = []
        for res_path in delta.changed_paths:
            granted: set[PropertyTag] | None = None
            if self.ctx.acl_store is not None:
                if principal_tuple is None:
                    continue
                granted = await resolve_effective_privileges(
                    self.ctx,
                    res_path.canonical,
                    user_id,
                    principal_tuple=principal_tuple,
                )
                if _READ_PRIV not in granted:
                    continue
            meta = await self.ctx.store.get_resource_meta(res_path)
            if meta is None:
                continue
            res_target = await build_resource_target(
                deps, meta, caller=caller, caller_groups=caller_groups
            )
            responses.append(
                evaluate_resource_properties(
                    res_target, query.props, deps.specs, granted=granted
                )
            )
        responses.extend(
            WebDavResourceStatus(href=deleted_path.canonical, status_code=404)
            for deleted_path in delta.deleted_paths
        )
        if delta.has_more:
            responses.append(
                WebDavResourceStatus(
                    href=target_href,
                    status_code=507,
                    error_condition=(DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS),
                )
            )
        return responses

    async def _handle_sync_collection(
        self, request: web.Request, body_bytes: bytes
    ) -> web.Response:
        target_href = canonical_target_href(request)
        await check_privileges(request, self.ctx, [(target_href, _READ_PRIV)])
        query = self._parse_sync_query(request, body_bytes)
        assert self.ctx.sync_store is not None
        coll = CollectionPath(path=target_href.rstrip("/") or "/")
        await evaluate_if_header(
            request, self.ctx, target_href, authorized_paths=(target_href,)
        )
        if await self.ctx.store.get_collection_meta(coll) is None:
            raise DavHttpError(404, "Collection not found")
        try:
            delta = await self.ctx.sync_store.get_sync_changes(
                coll,
                sync_token=query.sync_token or None,
                limit=query.limit,
            )
        except InvalidSyncTokenError:
            return dav_error_response(DAV, DavError.VALID_SYNC_TOKEN)
        except SyncLimitError:
            return dav_error_response(
                DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS, status=507
            )
        responses = await self._build_sync_responses(request, delta, query, target_href)
        return self._multistatus(
            WebDavMultiStatus(responses=responses, sync_token=delta.sync_token)
        )

    def _require_principal_store(self) -> None:
        if self.ctx.principal_store is None:
            raise DavHttpError.from_dav_error(DAV, DavError.SUPPORTED_REPORT)

    async def _handle_expand_property(
        self, request: web.Request, body_bytes: bytes
    ) -> web.Response:
        target_href = canonical_target_href(request)
        try:
            specs = parse_expand_property(body_bytes)
        except ValueError as err:
            await check_privileges(request, self.ctx, [(target_href, _READ_PRIV)])
            return web.Response(status=400, text=str(err))
        required_privs = required_privileges_for_props(
            [spec.tag for spec in specs], self.ctx.property_specs
        )
        await check_privileges(
            request, self.ctx, [(target_href, priv) for priv in required_privs]
        )
        req_target = request.get(REQUEST_TARGET_KEY)
        is_leaf = (
            req_target is not None
            and not req_target.is_collection
            and not req_target.is_principal
        )
        depth_str = (
            Depth.ZERO if is_leaf else parse_depth_header(request, default=Depth.ZERO)
        )
        await evaluate_if_header(
            request,
            self.ctx,
            target_href,
            authorized_paths=(target_href,) if _READ_PRIV in required_privs else (),
        )
        owner_href = await resolve_owner_href(self.ctx)
        deps = build_propfind_deps(self.ctx, owner_href)
        query = ExpandPropertyQuery(
            href=target_href,
            depth=0 if depth_str == Depth.ZERO else 1,
            properties=specs,
            user_id=current_user(request),
        )
        try:
            result = await evaluate_expand_property(
                deps,
                query,
                origin=request_origin(request),
                base_path=self.ctx.base_path,
                config=self.ctx.extensions.principal_report_config,
            )
        except ExpandLimitError:
            return dav_error_response(
                DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS, status=507
            )
        except FileNotFoundError as err:
            return web.Response(status=404, text=str(err))
        return self._multistatus(result)

    async def _handle_acl_principal_prop_set(
        self, request: web.Request, body_bytes: bytes
    ) -> web.Response:
        target_href = canonical_target_href(request)
        required_privs = [(target_href, _READ_PRIV), (target_href, _READ_ACL_PRIV)]
        try:
            props = parse_acl_principal_prop_set(body_bytes)
        except ValueError as err:
            await check_privileges(request, self.ctx, required_privs)
            return web.Response(status=400, text=str(err))
        await check_privileges(request, self.ctx, required_privs)
        self._require_principal_store()
        parse_depth_header(request, default=Depth.ZERO, allowed=_DEPTH_ZERO_ONLY)
        await evaluate_if_header(
            request, self.ctx, target_href, authorized_paths=(target_href,)
        )
        owner_href = await resolve_owner_href(self.ctx)
        deps = build_propfind_deps(self.ctx, owner_href)
        query = AclPrincipalPropSetQuery(
            href=target_href, props=props, user_id=current_user(request)
        )
        try:
            result = await evaluate_acl_principal_prop_set(
                deps,
                query,
                origin=request_origin(request),
                base_path=self.ctx.base_path,
                config=self.ctx.extensions.principal_report_config,
            )
        except ExpandLimitError:
            return dav_error_response(
                DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS, status=507
            )
        except FileNotFoundError as err:
            return web.Response(status=404, text=str(err))
        return self._multistatus(result)

    async def _handle_principal_match(
        self, request: web.Request, body_bytes: bytes
    ) -> web.Response:
        target_href = canonical_target_href(request)
        try:
            spec = parse_principal_match(body_bytes)
        except ValueError as err:
            await check_privileges(request, self.ctx, [(target_href, _READ_PRIV)])
            return web.Response(status=400, text=str(err))
        await check_privileges(request, self.ctx, [(target_href, _READ_PRIV)])
        self._require_principal_store()
        parse_depth_header(request, default=Depth.ZERO, allowed=_DEPTH_ZERO_ONLY)
        await evaluate_if_header(
            request, self.ctx, target_href, authorized_paths=(target_href,)
        )
        owner_href = await resolve_owner_href(self.ctx)
        deps = build_propfind_deps(self.ctx, owner_href)
        query = PrincipalMatchQuery(
            href=target_href,
            self_match=spec.self_match,
            principal_property=spec.principal_property,
            props=spec.props,
            user_id=current_user(request),
        )
        try:
            result = await evaluate_principal_match(
                deps,
                query,
                origin=request_origin(request),
                base_path=self.ctx.base_path,
                config=self.ctx.extensions.principal_report_config,
            )
        except UnsupportedReportError:
            return dav_error_response(DAV, DavError.SUPPORTED_REPORT)
        except FileNotFoundError as err:
            return web.Response(status=404, text=str(err))
        return self._multistatus(result)

    async def _handle_principal_property_search(
        self, request: web.Request, body_bytes: bytes
    ) -> web.Response:
        target_href = canonical_target_href(request)
        try:
            parsed = parse_principal_property_search(body_bytes)
        except ValueError as err:
            await check_privileges(request, self.ctx, [(target_href, _READ_PRIV)])
            return web.Response(status=400, text=str(err))
        await check_privileges(request, self.ctx, [(target_href, _READ_PRIV)])
        self._require_principal_store()
        parse_depth_header(request, default=Depth.ZERO, allowed=_DEPTH_ZERO_ONLY)
        await evaluate_if_header(
            request, self.ctx, target_href, authorized_paths=(target_href,)
        )
        owner_href = await resolve_owner_href(self.ctx)
        deps = build_propfind_deps(self.ctx, owner_href)
        query = PrincipalSearchQuery(
            criteria=parsed.criteria,
            props=parsed.props,
            user_id=current_user(request),
            href=target_href,
            apply_to_principal_collection_set=parsed.apply_to_principal_collection_set,
        )
        try:
            result = await evaluate_principal_search(
                deps,
                query,
                origin=request_origin(request),
                config=self.ctx.extensions.principal_report_config,
            )
        except PrincipalCollectionPrivilegeError as err:
            return xml_response(
                build_need_privileges_xml(
                    [(err.href, _READ_PRIV)], base_path=self.ctx.base_path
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
        return self._multistatus(result)

    async def _handle_principal_search_property_set(
        self, request: web.Request, body_bytes: bytes
    ) -> web.Response:
        target_href = canonical_target_href(request)
        try:
            parse_principal_search_property_set(body_bytes)
        except ValueError as err:
            await check_privileges(request, self.ctx, [(target_href, _READ_PRIV)])
            return web.Response(status=400, text=str(err))
        await check_privileges(request, self.ctx, [(target_href, _READ_PRIV)])
        self._require_principal_store()
        parse_depth_header(request, default=Depth.ZERO, allowed=_DEPTH_ZERO_ONLY)
        await evaluate_if_header(
            request, self.ctx, target_href, authorized_paths=(target_href,)
        )
        owner_href = await resolve_owner_href(self.ctx)
        deps = build_propfind_deps(self.ctx, owner_href)
        target = await load_target_by_href(
            deps, target_href, caller=None, caller_groups=frozenset()
        )
        if target is None:
            return web.Response(status=404, text="Target not found")
        if target.kind in (WebDavResourceKind.RESOURCE, WebDavResourceKind.PRINCIPAL):
            return dav_error_response(DAV, DavError.SUPPORTED_REPORT)
        return xml_response(
            build_principal_search_property_set_xml(
                self.ctx.extensions.principal_report_config.searchable_property_descriptions
            ),
            status=200,
        )
