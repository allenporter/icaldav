"""Embeddable WebDAV server router backed by `WebDavStore` and optional sidecars."""

from __future__ import annotations

import inspect
import re
from collections.abc import Awaitable, Callable, Sequence
from typing import Protocol, runtime_checkable

from aiohttp import web

from icaldav.webdav.engine.paths import normalize_base_path, strip_base_path_segments
from icaldav.webdav.engine.property_specs import merge_property_specs
from icaldav.webdav.protocol import (
    DAV,
    DavPrivilege,
    HttpHeader,
    HttpMethod,
    decode_wire_path_segments,
)
from icaldav.webdav.server.access import check_privileges
from icaldav.webdav.server.auth import (
    HttpAuthConfig,
    create_auth_middleware,
    create_default_user_middleware,
)
from icaldav.webdav.server.context import DEFAULT_MAX_RESOURCE_SIZE, WebDavContext
from icaldav.webdav.server.handlers.acl import AclHandler
from icaldav.webdav.server.handlers.collection import CollectionHandler
from icaldav.webdav.server.handlers.lock import LockHandler
from icaldav.webdav.server.handlers.options import build_allow_methods, handle_options
from icaldav.webdav.server.handlers.propfind import PropfindHandler
from icaldav.webdav.server.handlers.report import ReportHandler
from icaldav.webdav.server.handlers.resource import ResourceHandler
from icaldav.webdav.server.http import (
    DEFAULT_MAX_XML_REQUEST_SIZE,
    REQUEST_TARGET_KEY,
    DavHttpError,
    RequestTarget,
    create_error_middleware,
    create_path_validation_middleware,
    get_request_segments,
)
from icaldav.webdav.server.locks import evaluate_if_header
from icaldav.webdav.server.observers import MutationObserver
from icaldav.webdav.server.policy import (
    DefaultWebDavPolicy,
    WebDavExtensions,
    WebDavPolicy,
)
from icaldav.webdav.store.principals import WebDavPrincipalStore
from icaldav.webdav.store.protocols import (
    AclStore,
    LockStore,
    PropertyStore,
    SyncStore,
    WebDavStore,
)
from icaldav.webdav.store.types import CollectionPath, PropertyTag

_ALLOW_COLLECTION = ", ".join(
    (
        HttpMethod.OPTIONS,
        HttpMethod.DELETE,
        HttpMethod.PROPFIND,
        HttpMethod.PROPPATCH,
        HttpMethod.COPY,
        HttpMethod.MOVE,
        HttpMethod.REPORT,
        HttpMethod.ACL,
        HttpMethod.LOCK,
        HttpMethod.UNLOCK,
    )
)
_ALLOW_PRINCIPAL = ", ".join(
    (
        HttpMethod.OPTIONS,
        HttpMethod.PROPFIND,
        HttpMethod.REPORT,
        HttpMethod.ACL,
        HttpMethod.LOCK,
        HttpMethod.UNLOCK,
    )
)
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_WRITE_CONTENT_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_CONTENT)
_WRITE_PROPS_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES)
_UNBIND_PRIV = PropertyTag(DAV, DavPrivilege.UNBIND)
_METHOD_NOT_ALLOWED_PRIV: dict[str, PropertyTag] = {
    HttpMethod.GET: _READ_PRIV,
    HttpMethod.HEAD: _READ_PRIV,
    HttpMethod.COPY: _READ_PRIV,
    HttpMethod.PUT: _WRITE_CONTENT_PRIV,
    HttpMethod.PROPPATCH: _WRITE_PROPS_PRIV,
    HttpMethod.DELETE: _UNBIND_PRIV,
    HttpMethod.MOVE: _UNBIND_PRIV,
}


@runtime_checkable
class _Closable(Protocol):
    def close(self) -> object: ...


def _normalize_owner_href(owner_href: str | None) -> str | None:
    if owner_href is None:
        return None
    stripped = owner_href.strip().strip("/")
    if not stripped:
        raise ValueError("owner_href must be a non-empty principal path")
    return f"/{stripped}/"


class WebDavRouter:
    """Embeddable WebDAV server router producing an `aiohttp.web.Application`."""

    def __init__(
        self,
        store: WebDavStore,
        *,
        property_store: PropertyStore | None = None,
        lock_store: LockStore | None = None,
        acl_store: AclStore | None = None,
        sync_store: SyncStore | None = None,
        principal_store: WebDavPrincipalStore | None = None,
        policy: WebDavPolicy | None = None,
        extensions: WebDavExtensions | None = None,
        max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE,
        client_max_size: int = DEFAULT_MAX_XML_REQUEST_SIZE,
        auth: HttpAuthConfig | None = None,
        default_user: str | None = None,
        owner_href: str | None = None,
        reserved_prefixes: tuple[str, ...] = (),
        allow_root_resources: bool = True,
        base_path: str = "",
        observers: Sequence[MutationObserver] = (),
    ) -> None:
        """Initialize the router with a `WebDavStore`, optional sidecars, auth, policy, and extensions.

        `base_path` is an optional decoded path-absolute mount prefix (e.g.
        `"/dav"`). Outbound `<DAV:href>` values are prefixed while store and ACL
        keys remain canonical. Mount with `parent.add_subapp(base_path, app)`
        (note: aiohttp's `add_subapp` does not match prefixes containing spaces)
        or serve behind a proxy forwarding `base_path` unchanged.

        `observers` registers optional `MutationObserver` instances notified
        after committed mutations (see `MutationObserver` and `guides/server.md`).

        Raises `ValueError` if `base_path` is invalid, if `acl_store` is configured
        without either `auth` or `default_user` (since ACLs fail closed with 403
        for anonymous callers), or if `acl_store` is configured without
        `principal_store`.
        """
        if max_resource_size is not None and max_resource_size <= 0:
            raise ValueError(
                f"max_resource_size must be a positive integer or None, got {max_resource_size!r}"
            )
        if client_max_size <= 0:
            raise ValueError(
                f"client_max_size must be a positive integer, got {client_max_size!r}"
            )
        if auth is not None and default_user is not None:
            raise ValueError("Cannot combine auth with default_user")
        if default_user is not None and not default_user.strip():
            raise ValueError("default_user must be a non-empty user ID")
        if acl_store is not None and principal_store is None:
            raise ValueError("acl_store requires principal_store")
        if acl_store is not None and auth is None and default_user is None:
            raise ValueError(
                "ACL enforcement is active (acl_store is configured) with neither "
                "auth nor default_user; every request would fail closed with 403. "
                "Pass auth=HttpAuthConfig(...) for authenticated/anonymous access or "
                "default_user='...' for single-user mode."
            )

        normalized_base_path = normalize_base_path(base_path)
        resolved_policy = policy or DefaultWebDavPolicy()
        resolved_extensions = extensions or WebDavExtensions()
        self.auth = auth
        self.base_path = normalized_base_path
        self.ctx = WebDavContext(
            store=store,
            policy=resolved_policy,
            extensions=resolved_extensions,
            property_specs=merge_property_specs(resolved_extensions.property_specs),
            property_store=property_store,
            lock_store=lock_store,
            acl_store=acl_store,
            sync_store=sync_store,
            principal_store=principal_store,
            max_resource_size=max_resource_size,
            owner_href=_normalize_owner_href(owner_href),
            default_user=default_user,
            reserved_prefixes=reserved_prefixes,
            base_path=normalized_base_path,
            observers=tuple(observers),
        )
        self.client_max_size = client_max_size
        self._reserved_prefixes = reserved_prefixes
        self._allow_root_resources = allow_root_resources
        self.propfind_handler = PropfindHandler(self.ctx)
        self.report_handler = ReportHandler(self.ctx)
        self.resource_handler = ResourceHandler(self.ctx)
        self.collection_handler = CollectionHandler(self.ctx)
        self.acl_handler = AclHandler(self.ctx)
        self.lock_handler = LockHandler(self.ctx)
        self._dispatch_map: dict[
            tuple[str, bool], Callable[[web.Request], Awaitable[web.StreamResponse]]
        ] = {
            (HttpMethod.DELETE, True): self.collection_handler.handle_delete,
            (HttpMethod.DELETE, False): self.resource_handler.handle_delete,
            (HttpMethod.PROPFIND, True): self.propfind_handler.handle_collection,
            (HttpMethod.PROPFIND, False): self.propfind_handler.handle_resource,
            (HttpMethod.PROPPATCH, True): self.collection_handler.handle_proppatch,
            (HttpMethod.PROPPATCH, False): self.resource_handler.handle_proppatch,
            (HttpMethod.COPY, True): self.collection_handler.handle_copy,
            (HttpMethod.COPY, False): self.resource_handler.handle_copy,
            (HttpMethod.MOVE, True): self.collection_handler.handle_move,
            (HttpMethod.MOVE, False): self.resource_handler.handle_move,
            (HttpMethod.REPORT, True): self.report_handler.handle_report,
            (HttpMethod.REPORT, False): self.report_handler.handle_report,
            (HttpMethod.ACL, True): self.acl_handler.handle_acl,
            (HttpMethod.ACL, False): self.acl_handler.handle_acl,
            (HttpMethod.LOCK, True): self.lock_handler.handle_lock,
            (HttpMethod.LOCK, False): self.lock_handler.handle_lock,
            (HttpMethod.UNLOCK, True): self.lock_handler.handle_unlock,
            (HttpMethod.UNLOCK, False): self.lock_handler.handle_unlock,
        }

    def _allow_header(self, base: str) -> str:
        enabled = set(build_allow_methods(self.ctx).split(", "))
        return ", ".join(m for m in base.split(", ") if m in enabled)

    async def _handle_mkcol(self, request: web.Request) -> web.StreamResponse:
        segments = get_request_segments(request)
        if (
            self.ctx.principal_store is not None
            and segments
            and segments[0] == "principals"
        ):
            await check_privileges(
                request, self.ctx, [("/", PropertyTag(DAV, DavPrivilege.BIND))]
            )
            p_path = f"/{'/'.join(segments)}/"
            await evaluate_if_header(
                request, self.ctx, p_path, authorized_paths=(p_path, "/")
            )
            if len(segments) == 1:
                raise DavHttpError(
                    405,
                    "Method Not Allowed: Collection already exists",
                    headers={
                        HttpHeader.ALLOW: self._allow_header(_ALLOW_PRINCIPAL),
                        HttpHeader.CACHE_CONTROL: "no-store",
                    },
                )
            if await self.ctx.principal_store.get_principal_by_path(p_path) is not None:
                raise DavHttpError(
                    405,
                    "Method Not Allowed: Principal already exists",
                    headers={
                        HttpHeader.ALLOW: self._allow_header(_ALLOW_PRINCIPAL),
                        HttpHeader.CACHE_CONTROL: "no-store",
                    },
                )
            if len(segments) >= 3:
                parent_path = f"/{'/'.join(segments[:-1])}/"
                if (
                    await self.ctx.principal_store.get_principal_by_path(parent_path)
                    is None
                ):
                    raise DavHttpError(
                        409,
                        "Conflict: Parent collection does not exist",
                        headers={HttpHeader.CACHE_CONTROL: "no-store"},
                    )
            raise DavHttpError(
                403,
                "Forbidden: Cannot create collections under /principals/",
                headers={HttpHeader.CACHE_CONTROL: "no-store"},
            )
        return await self.collection_handler.handle_mkcol(request)

    async def _handle_options(self, request: web.Request) -> web.StreamResponse:
        if self.ctx.acl_store is not None:
            segments = get_request_segments(request)
            if not segments:
                request[REQUEST_TARGET_KEY] = RequestTarget(
                    segments=(), is_collection=True, has_trailing_slash=True
                )
            elif self.ctx.principal_store is not None and segments[0] == "principals":
                request[REQUEST_TARGET_KEY] = RequestTarget(
                    segments=segments,
                    is_collection=True,
                    has_trailing_slash=request.raw_path.split("?", 1)[0].endswith("/"),
                    is_principal=True,
                )
            else:
                await self._classify_target(request, segments)
        return await handle_options(self.ctx, request)

    async def _dispatch_principal(
        self, request: web.Request, segments: tuple[str, ...]
    ) -> web.StreamResponse:
        request[REQUEST_TARGET_KEY] = RequestTarget(
            segments=segments,
            is_collection=True,
            has_trailing_slash=request.raw_path.split("?", 1)[0].endswith("/"),
            is_principal=True,
        )
        handler = {
            HttpMethod.PROPFIND: self.propfind_handler.handle_root,
            HttpMethod.REPORT: self.report_handler.handle_report,
            HttpMethod.ACL: self.acl_handler.handle_acl,
            HttpMethod.LOCK: self.lock_handler.handle_lock,
            HttpMethod.UNLOCK: self.lock_handler.handle_unlock,
        }.get(request.method)
        if handler is not None:
            return await handler(request)
        if (priv := _METHOD_NOT_ALLOWED_PRIV.get(request.method)) is not None:
            await check_privileges(
                request, self.ctx, [(f"/{'/'.join(segments)}/", priv)]
            )
        return web.Response(
            status=405,
            text="Method Not Allowed",
            headers={HttpHeader.ALLOW: self._allow_header(_ALLOW_PRINCIPAL)},
        )

    async def _classify_target(
        self, request: web.Request, segments: tuple[str, ...]
    ) -> RequestTarget:
        norm_path = f"/{'/'.join(segments)}"
        has_trailing_slash = request.raw_path.split("?", 1)[0].endswith("/")
        coll_meta = await self.ctx.store.get_collection_meta(
            CollectionPath(path=norm_path)
        )
        target = RequestTarget(
            segments=segments,
            is_collection=(
                coll_meta is not None
                or has_trailing_slash
                or (not self._allow_root_resources and len(segments) == 1)
            ),
            has_trailing_slash=has_trailing_slash,
        )
        request[REQUEST_TARGET_KEY] = target
        return target

    async def _dispatch_get(
        self, request: web.Request, target: RequestTarget
    ) -> web.StreamResponse:
        if target.is_collection:
            await check_privileges(request, self.ctx, [(target.href, _READ_PRIV)])
            if (
                await self.ctx.store.get_collection_meta(target.collection_path)
                is not None
            ):
                return web.Response(
                    status=405,
                    text="Method Not Allowed",
                    headers={HttpHeader.ALLOW: self._allow_header(_ALLOW_COLLECTION)},
                )
            return web.Response(status=404, text="Not Found")
        return await self.resource_handler.handle_get(request)

    async def _dispatch_put(
        self, request: web.Request, target: RequestTarget
    ) -> web.StreamResponse:
        if target.is_collection:
            await check_privileges(
                request, self.ctx, [(target.href, _WRITE_CONTENT_PRIV)]
            )
            return web.Response(
                status=405,
                text="Method Not Allowed",
                headers={HttpHeader.ALLOW: self._allow_header(_ALLOW_COLLECTION)},
            )
        return await self.resource_handler.handle_put(request)

    async def _dispatch(self, request: web.Request) -> web.StreamResponse:
        segments = get_request_segments(request)
        if not segments:
            if self.base_path:
                return await self._dispatch_root(request)
            raise DavHttpError(400, "Bad Request: Invalid path")
        if self.ctx.principal_store is not None and segments[0] == "principals":
            return await self._dispatch_principal(request, segments)
        target = await self._classify_target(request, segments)
        method = HttpMethod.GET if request.method == HttpMethod.HEAD else request.method
        if method == HttpMethod.GET:
            return await self._dispatch_get(request, target)
        if method == HttpMethod.PUT:
            return await self._dispatch_put(request, target)
        return await self._dispatch_map[(method, target.is_collection)](request)

    async def _dispatch_root(self, request: web.Request) -> web.StreamResponse:
        request[REQUEST_TARGET_KEY] = RequestTarget(
            segments=(), is_collection=True, has_trailing_slash=True
        )
        handler = {
            HttpMethod.PROPFIND: self.propfind_handler.handle_root,
            HttpMethod.REPORT: self.report_handler.handle_report,
            HttpMethod.ACL: self.acl_handler.handle_acl,
            HttpMethod.LOCK: self.lock_handler.handle_lock,
            HttpMethod.UNLOCK: self.lock_handler.handle_unlock,
            HttpMethod.DELETE: self.collection_handler.handle_delete,
        }.get(request.method)
        if handler is not None:
            return await handler(request)
        if (priv := _METHOD_NOT_ALLOWED_PRIV.get(request.method)) is not None:
            await check_privileges(request, self.ctx, [("/", priv)])
        return web.Response(
            status=405,
            text="Method Not Allowed",
            headers={HttpHeader.ALLOW: self._allow_header(_ALLOW_PRINCIPAL)},
        )

    async def _handle_method_not_allowed(
        self,
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        # Run ACL checks on /principals/* 405s without inflating aiohttp's Allow header.
        if self.ctx.principal_store is not None:
            decoded = decode_wire_path_segments(request.raw_path)
            stripped = (
                strip_base_path_segments(decoded, self.ctx.base_path)
                if decoded is not None
                else None
            )
            if stripped and stripped[0] == "principals":
                if (priv := _METHOD_NOT_ALLOWED_PRIV.get(request.method)) is not None:
                    await check_privileges(
                        request, self.ctx, [(f"/{'/'.join(stripped)}/", priv)]
                    )
                return web.Response(
                    status=405,
                    text="Method Not Allowed",
                    headers={HttpHeader.ALLOW: self._allow_header(_ALLOW_PRINCIPAL)},
                )
        return await handler(request)

    def _register_principal_routes(self, app: web.Application) -> None:
        for p_path in ("/principals", "/principals/{tail:.*}"):
            for method in (
                HttpMethod.PROPFIND,
                HttpMethod.REPORT,
                HttpMethod.ACL,
                HttpMethod.LOCK,
                HttpMethod.UNLOCK,
            ):
                app.router.add_route(method, p_path, self._dispatch)

    def _path_pattern(self) -> str:
        excluded = (
            ("principals", *self._reserved_prefixes)
            if self.ctx.principal_store is not None
            else self._reserved_prefixes
        )
        if not excluded:
            return r"/{path:.+}"
        alt = "|".join(re.escape(p) for p in excluded)
        return rf"/{{path:(?!(?:{alt})(?:/|%2[fF]|$)).+}}"

    async def _close_stores(self, _app: web.Application) -> None:
        try:
            await self.ctx.store.close()
        finally:
            principal_store = self.ctx.principal_store
            if (
                principal_store is not None
                and principal_store is not self.ctx.store
                and isinstance(principal_store, _Closable)
            ):
                result = principal_store.close()
                if inspect.isawaitable(result):
                    await result

    def create_app(self) -> web.Application:
        """Create and configure an `aiohttp.web.Application` serving WebDAV routes.

        When `base_path` is non-empty, bare `""` root routes are also registered
        so `parent.add_subapp(base_path, app)` handles requests with or without
        a trailing slash. Registers an `on_cleanup` hook that closes `store`
        (and `principal_store` if distinct and closable) on shutdown, so callers
        must not read or reuse `:memory:` stores after the application shuts down.
        """
        middlewares = [create_error_middleware(base_path=self.ctx.base_path)]
        if self.auth is not None:
            middlewares.append(
                create_auth_middleware(self.auth, base_path=self.ctx.base_path)
            )
        elif self.ctx.default_user is not None:
            middlewares.append(create_default_user_middleware(self.ctx.default_user))
        middlewares.append(
            create_path_validation_middleware(
                base_path=self.ctx.base_path,
                options_handler=self._handle_options,
                method_not_allowed_handler=self._handle_method_not_allowed,
            )
        )
        app = web.Application(
            client_max_size=self.client_max_size, middlewares=middlewares
        )

        app.on_cleanup.append(self._close_stores)
        app.router.add_route(HttpMethod.OPTIONS, "/{tail:.*}", self._handle_options)
        app.router.add_route(HttpMethod.MKCOL, "/{tail:.*}", self._handle_mkcol)
        if self.base_path:
            # aiohttp add_subapp("/dav", app) omits the bare "/dav" path unless "" is registered.
            app.router.add_route(HttpMethod.OPTIONS, "", self._handle_options)
            app.router.add_route(HttpMethod.MKCOL, "", self._handle_mkcol)
        root_methods = (
            HttpMethod.PUT,
            HttpMethod.PROPFIND,
            HttpMethod.PROPPATCH,
            HttpMethod.COPY,
            HttpMethod.MOVE,
            HttpMethod.REPORT,
            HttpMethod.ACL,
            HttpMethod.LOCK,
            HttpMethod.UNLOCK,
            HttpMethod.DELETE,
        )
        for root_path in ("", "/") if self.base_path else ("/",):
            app.router.add_get(root_path, self._dispatch_root)
            for method in root_methods:
                app.router.add_route(method, root_path, self._dispatch_root)
        if self.ctx.principal_store is not None:
            self._register_principal_routes(app)
        path_pattern = self._path_pattern()
        app.router.add_get(path_pattern, self._dispatch)
        for method in (
            HttpMethod.PUT,
            HttpMethod.DELETE,
            HttpMethod.PROPFIND,
            HttpMethod.PROPPATCH,
            HttpMethod.COPY,
            HttpMethod.MOVE,
            HttpMethod.REPORT,
            HttpMethod.ACL,
            HttpMethod.LOCK,
            HttpMethod.UNLOCK,
        ):
            app.router.add_route(method, path_pattern, self._dispatch)
        return app


def create_app(
    store: WebDavStore,
    *,
    property_store: PropertyStore | None = None,
    lock_store: LockStore | None = None,
    acl_store: AclStore | None = None,
    sync_store: SyncStore | None = None,
    principal_store: WebDavPrincipalStore | None = None,
    policy: WebDavPolicy | None = None,
    extensions: WebDavExtensions | None = None,
    max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE,
    client_max_size: int = DEFAULT_MAX_XML_REQUEST_SIZE,
    auth: HttpAuthConfig | None = None,
    default_user: str | None = None,
    owner_href: str | None = None,
    base_path: str = "",
    observers: Sequence[MutationObserver] = (),
) -> web.Application:
    """Instantiate a `WebDavRouter` `aiohttp.web.Application` for `store`.

    `base_path` specifies an optional decoded path-absolute mount prefix (see
    `WebDavRouter`). `observers` registers optional post-commit `MutationObserver`
    listeners. Raises `ValueError` if `base_path` is invalid or if
    `acl_store` is configured without `auth` or `default_user`. The returned app
    closes `store` (and any distinct closable `principal_store`) on shutdown.
    """
    return WebDavRouter(
        store,
        property_store=property_store,
        lock_store=lock_store,
        acl_store=acl_store,
        sync_store=sync_store,
        principal_store=principal_store,
        policy=policy,
        extensions=extensions,
        max_resource_size=max_resource_size,
        client_max_size=client_max_size,
        auth=auth,
        default_user=default_user,
        owner_href=owner_href,
        base_path=base_path,
        observers=observers,
    ).create_app()
