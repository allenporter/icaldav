"""Embeddable WebDAV server router backed by `WebDavStore` and optional sidecars."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Sequence
from typing import Protocol, runtime_checkable

from aiohttp import web

from icaldav.webdav.engine.expand import ExpandLimitError
from icaldav.webdav.engine.paths import (
    collection_href,
    normalize_base_path,
    segments_path,
)
from icaldav.webdav.engine.principal_reports import UnsupportedReportError
from icaldav.webdav.engine.principal_search import PrincipalCollectionPrivilegeError
from icaldav.webdav.engine.property_specs import merge_property_specs
from icaldav.webdav.protocol import (
    DAV,
    DavError,
    DavPrivilege,
    HttpHeader,
    HttpMethod,
)
from icaldav.webdav.server.access import check_privileges
from icaldav.webdav.server.asgi import AsgiApp
from icaldav.webdav.server.auth import (
    HttpAuthConfig,
    attach_auth_info_header,
    create_auth_middleware,
    create_default_user_middleware,
)
from icaldav.webdav.server.context import DEFAULT_MAX_RESOURCE_SIZE, WebDavContext
from icaldav.webdav.server.handlers.acl import AclHandler
from icaldav.webdav.server.handlers.collection import CollectionHandler
from icaldav.webdav.server.handlers.lock import LockHandler
from icaldav.webdav.server.handlers.options import (
    build_collection_allow_header,
    build_resource_allow_header,
    build_root_or_principal_allow_header,
    handle_options,
)
from icaldav.webdav.server.handlers.propfind import PropfindHandler
from icaldav.webdav.server.handlers.report import ReportHandler
from icaldav.webdav.server.handlers.resource import ResourceHandler
from icaldav.webdav.server.http import (
    DEFAULT_MAX_XML_REQUEST_SIZE,
    REQUEST_TARGET_KEY,
    DomainErrorMapper,
    RequestTarget,
    dav_error_response,
    get_request_segments,
    request_has_trailing_slash,
    xml_response,
)
from icaldav.webdav.server.middleware import (
    create_error_middleware,
    create_path_validation_middleware,
)
from icaldav.webdav.server.observers import MutationObserver
from icaldav.webdav.server.policy import (
    DefaultWebDavPolicy,
    WebDavExtensions,
    WebDavPolicy,
)
from icaldav.webdav.server.quota import validate_quota_bytes
from icaldav.webdav.store.principals import WebDavPrincipalStore
from icaldav.webdav.store.protocols import (
    AclStore,
    WebDavStorage,
    WebDavStorageProvider,
    WebDavStore,
    resolve_storage,
)
from icaldav.webdav.store.types import (
    CollectionPath,
    InvalidSyncTokenError,
    PropertyTag,
    SyncLimitError,
)
from icaldav.webdav.xml.error import build_need_privileges_xml

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_BIND_PRIV = PropertyTag(DAV, DavPrivilege.BIND)
_WRITE_CONTENT_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_CONTENT)
_WRITE_PROPS_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES)
_UNBIND_PRIV = PropertyTag(DAV, DavPrivilege.UNBIND)
_METHOD_NOT_ALLOWED_PRIV: dict[str, PropertyTag] = {
    HttpMethod.GET: _READ_PRIV,
    HttpMethod.HEAD: _READ_PRIV,
    HttpMethod.POST: _BIND_PRIV,
    HttpMethod.PUT: _WRITE_CONTENT_PRIV,
    HttpMethod.PROPPATCH: _WRITE_PROPS_PRIV,
    HttpMethod.DELETE: _UNBIND_PRIV,
}


_KNOWN_TARGET_METHODS: frozenset[str] = frozenset(
    {
        HttpMethod.GET,
        HttpMethod.HEAD,
        HttpMethod.POST,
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
    }
)


def _map_principal_priv_error(err: Exception, base_path: str) -> web.Response:
    assert isinstance(err, PrincipalCollectionPrivilegeError)
    return xml_response(
        build_need_privileges_xml([(err.href, _READ_PRIV)], base_path=base_path),
        status=403,
    )


_WEBDAV_ERROR_MAPPERS: dict[type[Exception], DomainErrorMapper] = {
    ExpandLimitError: lambda _err, _bp: dav_error_response(
        DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS, status=507
    ),
    SyncLimitError: lambda _err, _bp: dav_error_response(
        DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS, status=507
    ),
    InvalidSyncTokenError: lambda _err, _bp: dav_error_response(
        DAV, DavError.VALID_SYNC_TOKEN
    ),
    UnsupportedReportError: lambda _err, _bp: dav_error_response(
        DAV, DavError.SUPPORTED_REPORT
    ),
    PrincipalCollectionPrivilegeError: _map_principal_priv_error,
    PermissionError: lambda _err, _bp: web.Response(status=403, text="Forbidden"),
}


@runtime_checkable
class _Closable(Protocol):
    def close(self) -> object: ...


def validate_router_args(
    *,
    max_resource_size: int | None,
    client_max_size: int,
    auth: HttpAuthConfig | None,
    default_user: str | None,
    quota_bytes: int | None = None,
) -> None:
    """Validate common size, quota, and authentication arguments for `WebDavRouter` and `CalDavRouter`."""
    if max_resource_size is not None and max_resource_size <= 0:
        raise ValueError(
            f"max_resource_size must be a positive integer or None, got {max_resource_size!r}"
        )
    validate_quota_bytes(quota_bytes)
    if client_max_size <= 0:
        raise ValueError(
            f"client_max_size must be a positive integer, got {client_max_size!r}"
        )
    if auth is not None and default_user is not None:
        raise ValueError("Cannot combine auth with default_user")
    if default_user is not None and not default_user.strip():
        raise ValueError("default_user must be a non-empty user ID")


def normalize_owner_href(owner_href: str | None) -> str | None:
    """Normalize an optional principal `owner_href` to `/.../` or raise `ValueError`."""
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
        storage: WebDavStorage | WebDavStorageProvider | WebDavStore,
        *,
        principal_store: WebDavPrincipalStore | None = None,
        policy: WebDavPolicy | None = None,
        extensions: WebDavExtensions | None = None,
        max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE,
        quota_bytes: int | None = None,
        client_max_size: int = DEFAULT_MAX_XML_REQUEST_SIZE,
        auth: HttpAuthConfig | None = None,
        default_user: str | None = None,
        owner_href: str | None = None,
        reserved_prefixes: tuple[str, ...] = (),
        allow_root_resources: bool = True,
        base_path: str = "",
        observers: Sequence[MutationObserver] = (),
    ) -> None:
        """Initialize the router with a `WebDavStorage`, all-in-one store, or bare `WebDavStore`.

        All-in-one stores implementing `WebDavStorageProvider` (such as
        `SQLiteStore` and `FilesystemStore`) enable properties, locks, and sync
        automatically via `as_storage()`, and enable ACLs when `principal_store`
        is provided. Pass a `WebDavStorage(...)` bundle explicitly to customize
        capabilities or compose standalone sidecars.

        `base_path` is an optional decoded path-absolute mount prefix (e.g.
        `"/dav"`). Outbound `<DAV:href>` values are prefixed while store and ACL
        keys remain canonical. Mount with `parent.add_subapp(base_path, app)`
        (note: aiohttp's `add_subapp` does not match prefixes containing spaces)
        or serve behind a proxy forwarding `base_path` unchanged.

        `observers` registers optional `MutationObserver` instances notified
        after committed mutations (see `MutationObserver` and `guides/server.md`).

        Raises `ValueError` if `base_path` is invalid, if `principal_store` and
        `WebDavStorage.acls` are mismatched (either set without the other), or
        if ACLs are active without either `auth` or `default_user` (since ACLs
        fail closed with 403 for anonymous callers).
        """
        validate_router_args(
            max_resource_size=max_resource_size,
            client_max_size=client_max_size,
            auth=auth,
            default_user=default_user,
            quota_bytes=quota_bytes,
        )
        resolved = resolve_storage(storage, enable_acls=principal_store is not None)
        if resolved.acls is not None and principal_store is None:
            raise ValueError("WebDavStorage.acls requires principal_store")
        if (
            principal_store is not None
            and resolved.acls is None
            and (
                isinstance(resolved.files, AclStore)
                or auth is not None
                or default_user is not None
            )
        ):
            raise ValueError(
                "principal_store requires WebDavStorage.acls "
                "(pass acls=True to as_storage() or configure WebDavStorage.acls)"
            )
        if resolved.acls is not None and auth is None and default_user is None:
            raise ValueError(
                "ACL enforcement is active (WebDavStorage.acls is configured) with neither "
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
            store=resolved.files,
            policy=resolved_policy,
            extensions=resolved_extensions,
            property_specs=merge_property_specs(resolved_extensions.property_specs),
            property_store=resolved.properties,
            lock_store=resolved.locks,
            acl_store=resolved.acls,
            sync_store=resolved.sync,
            transaction=resolved.transaction,
            principal_store=principal_store,
            max_resource_size=max_resource_size,
            quota_bytes=quota_bytes,
            owner_href=normalize_owner_href(owner_href),
            default_user=default_user,
            reserved_prefixes=reserved_prefixes,
            allow_root_resources=allow_root_resources,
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
        self._method_handlers: dict[
            str, Callable[[web.Request], Awaitable[web.StreamResponse]]
        ] = {
            HttpMethod.OPTIONS: self._handle_options,
            HttpMethod.MKCOL: self.collection_handler.handle_mkcol,
        }
        self._static_handlers: dict[
            str, Callable[[web.Request], Awaitable[web.StreamResponse]]
        ] = {
            HttpMethod.PROPFIND: self.propfind_handler.handle_root,
            HttpMethod.COPY: self.collection_handler.handle_copy,
            HttpMethod.MOVE: self.collection_handler.handle_move,
            HttpMethod.REPORT: self.report_handler.handle_report,
            HttpMethod.ACL: self.acl_handler.handle_acl,
            HttpMethod.LOCK: self.lock_handler.handle_lock,
            HttpMethod.UNLOCK: self.lock_handler.handle_unlock,
        }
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

    def add_method_handler(
        self,
        method: str,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> None:
        """Register an additional HTTP method handler (e.g. `MKCALENDAR`) on the catch-all router."""
        self._method_handlers[method] = handler

    def _set_static_target(
        self,
        request: web.Request,
        segments: tuple[str, ...],
        *,
        is_principal: bool,
    ) -> None:
        request[REQUEST_TARGET_KEY] = RequestTarget(
            segments=segments,
            is_collection=True,
            has_trailing_slash=request_has_trailing_slash(request),
            is_principal=is_principal,
        )

    async def _handle_options(self, request: web.Request) -> web.StreamResponse:
        if self.ctx.acl_store is not None:
            segments = get_request_segments(request)
            if not segments:
                self._set_static_target(request, (), is_principal=False)
            elif self.ctx.principal_store is not None and segments[0] == "principals":
                self._set_static_target(request, segments, is_principal=True)
            else:
                await self._classify_target(request, segments)
        return await handle_options(self.ctx, request)

    async def _dispatch_static_target(
        self,
        request: web.Request,
        segments: tuple[str, ...],
        *,
        is_principal: bool,
        allow_delete: bool = False,
    ) -> web.StreamResponse:
        self._set_static_target(request, segments, is_principal=is_principal)
        if allow_delete and request.method == HttpMethod.DELETE:
            return await self.collection_handler.handle_delete(request)
        if (handler := self._static_handlers.get(request.method)) is not None:
            return await handler(request)
        if (priv := _METHOD_NOT_ALLOWED_PRIV.get(request.method)) is not None:
            href = segments_path(segments, trailing_slash=True)
            await check_privileges(request, self.ctx, [(href, priv)])
        return web.Response(
            status=405,
            text="Method Not Allowed",
            headers={HttpHeader.ALLOW: build_root_or_principal_allow_header(self.ctx)},
        )

    async def _classify_target(
        self, request: web.Request, segments: tuple[str, ...]
    ) -> tuple[RequestTarget, bool]:
        norm_path = segments_path(segments)
        has_trailing_slash = request_has_trailing_slash(request)
        coll_exists = (
            await self.ctx.store.get_collection_meta(CollectionPath(path=norm_path))
            is not None
        )
        target = RequestTarget(
            segments=segments,
            is_collection=(
                coll_exists
                or has_trailing_slash
                or (not self._allow_root_resources and len(segments) == 1)
            ),
            has_trailing_slash=has_trailing_slash,
        )
        request[REQUEST_TARGET_KEY] = target
        return target, coll_exists

    async def _dispatch_get(
        self, request: web.Request, target: RequestTarget, *, coll_exists: bool
    ) -> web.StreamResponse:
        if target.is_collection:
            await check_privileges(request, self.ctx, [(target.href, _READ_PRIV)])
            if coll_exists:
                return web.Response(
                    status=405,
                    text="Method Not Allowed",
                    headers={HttpHeader.ALLOW: build_collection_allow_header(self.ctx)},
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
                headers={HttpHeader.ALLOW: build_collection_allow_header(self.ctx)},
            )
        return await self.resource_handler.handle_put(request)

    async def _dispatch_post(
        self, request: web.Request, target: RequestTarget
    ) -> web.StreamResponse:
        if target.is_collection:
            return await self.resource_handler.handle_post(request)
        await check_privileges(
            request,
            self.ctx,
            [(collection_href(target.resource_path.collection_path), _BIND_PRIV)],
        )
        if await self.ctx.store.get_resource_meta(target.resource_path) is None:
            return web.Response(status=404, text="Resource Not Found")
        return web.Response(
            status=405,
            text="Method Not Allowed",
            headers={HttpHeader.ALLOW: build_resource_allow_header(self.ctx)},
        )

    async def _dispatch_target(
        self, request: web.Request, target: RequestTarget, *, coll_exists: bool
    ) -> web.StreamResponse:
        method = HttpMethod.GET if request.method == HttpMethod.HEAD else request.method
        if method == HttpMethod.GET:
            return await self._dispatch_get(request, target, coll_exists=coll_exists)
        if method == HttpMethod.POST:
            return await self._dispatch_post(request, target)
        if method == HttpMethod.PUT:
            return await self._dispatch_put(request, target)
        return await self._dispatch_map[(method, target.is_collection)](request)

    async def _route(self, request: web.Request) -> web.StreamResponse:
        if (direct := self._method_handlers.get(request.method)) is not None:
            return await direct(request)
        segments = get_request_segments(request)
        if not segments:
            return await self._dispatch_static_target(
                request, (), is_principal=False, allow_delete=True
            )
        if self.ctx.principal_store is not None and segments[0] == "principals":
            return await self._dispatch_static_target(
                request, segments, is_principal=True
            )
        if segments[0] in self._reserved_prefixes:
            return web.Response(status=404, text="Not Found")
        if request.method not in _KNOWN_TARGET_METHODS:
            # Reject unknown methods before store classification to avoid existence oracles.
            return web.Response(
                status=405,
                text="Method Not Allowed",
                headers={HttpHeader.ALLOW: build_resource_allow_header(self.ctx)},
            )
        target, coll_exists = await self._classify_target(request, segments)
        return await self._dispatch_target(request, target, coll_exists=coll_exists)

    async def _close_stores(self, _app: web.Application) -> None:
        candidates: tuple[object, ...] = (
            self.ctx.store,
            self.ctx.property_store,
            self.ctx.lock_store,
            self.ctx.acl_store,
            self.ctx.sync_store,
            self.ctx.principal_store,
            self.ctx.transaction,
        )
        seen: set[int] = set()
        first_err: BaseException | None = None
        for obj in candidates:
            if obj is None or id(obj) in seen or not isinstance(obj, _Closable):
                continue
            seen.add(id(obj))
            try:
                result = obj.close()
                if inspect.isawaitable(result):
                    await result
            except BaseException as err:
                if first_err is None or (
                    isinstance(first_err, Exception) and not isinstance(err, Exception)
                ):
                    first_err = err
        if first_err is not None:
            raise first_err

    def create_app(self) -> web.Application:
        """Create and configure an `aiohttp.web.Application` serving WebDAV routes.

        When `base_path` is non-empty, bare `""` root routes are also registered
        so `parent.add_subapp(base_path, app)` handles requests with or without
        a trailing slash. Registers an `on_cleanup` hook that closes every
        distinct closable store and sidecar wired into the router on shutdown,
        so callers must not read or reuse `:memory:` stores after shutdown.
        """
        error_mappers = {**_WEBDAV_ERROR_MAPPERS, **self.ctx.extensions.error_mappers}
        middlewares = [
            create_error_middleware(
                base_path=self.ctx.base_path, error_mappers=error_mappers
            )
        ]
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
            )
        )
        app = web.Application(
            client_max_size=self.client_max_size, middlewares=middlewares
        )
        if self.auth is not None and self.auth.digest_provider is not None:
            app.on_response_prepare.append(attach_auth_info_header)
        app.on_cleanup.append(self._close_stores)
        app.router.add_route("*", "/{tail:.*}", self._route)
        if self.base_path:
            # aiohttp add_subapp("/dav", app) omits the bare "/dav" path unless "" is registered.
            app.router.add_route("*", "", self._route)
        return app

    def create_asgi_app(self) -> AsgiApp:
        """Create an ASGI 3.0 adapter serving WebDAV for Starlette or FastAPI.

        Mount the returned `AsgiApp` at `base_path` (or root when `base_path` is
        empty). Startup runs lazily on the first request if the host framework
        does not forward ASGI lifespan events; call `await asgi_app.cleanup()`
        from your host lifespan to close stores on shutdown.
        """
        return AsgiApp(
            self.create_app(),
            base_path=self.ctx.base_path,
            client_max_size=self.client_max_size,
        )


def create_app(
    storage: WebDavStorage | WebDavStorageProvider | WebDavStore,
    *,
    principal_store: WebDavPrincipalStore | None = None,
    policy: WebDavPolicy | None = None,
    max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE,
    quota_bytes: int | None = None,
    auth: HttpAuthConfig | None = None,
    default_user: str | None = None,
    owner_href: str | None = None,
    base_path: str = "",
    observers: Sequence[MutationObserver] = (),
) -> web.Application:
    """Instantiate a `WebDavRouter` `aiohttp.web.Application` for `storage`.

    Use `WebDavRouter` directly when you need protocol extensions
    (`extensions=WebDavExtensions(...)`), custom HTTP methods, or custom
    `client_max_size` tuning.

    `base_path` specifies an optional decoded path-absolute mount prefix (see
    `WebDavRouter`). `observers` registers optional post-commit `MutationObserver`
    listeners. Raises `ValueError` if `base_path` is invalid, if `principal_store`
    and `WebDavStorage.acls` are mismatched, or if ACLs are active without
    `auth` or `default_user`. The returned app closes every distinct closable
    store and sidecar on shutdown.
    """
    return WebDavRouter(
        storage,
        principal_store=principal_store,
        policy=policy,
        max_resource_size=max_resource_size,
        quota_bytes=quota_bytes,
        auth=auth,
        default_user=default_user,
        owner_href=owner_href,
        base_path=base_path,
        observers=observers,
    ).create_app()


def create_asgi_app(
    storage: WebDavStorage | WebDavStorageProvider | WebDavStore,
    *,
    principal_store: WebDavPrincipalStore | None = None,
    policy: WebDavPolicy | None = None,
    max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE,
    quota_bytes: int | None = None,
    auth: HttpAuthConfig | None = None,
    default_user: str | None = None,
    owner_href: str | None = None,
    base_path: str = "",
    observers: Sequence[MutationObserver] = (),
) -> AsgiApp:
    """Instantiate a `WebDavRouter` ASGI 3.0 adapter (`AsgiApp`) for `storage`.

    Accepts the same configuration as `create_app` and returns an `AsgiApp`
    ready to mount in Starlette, FastAPI, or any ASGI 3.0 server.
    """
    return WebDavRouter(
        storage,
        principal_store=principal_store,
        policy=policy,
        max_resource_size=max_resource_size,
        quota_bytes=quota_bytes,
        auth=auth,
        default_user=default_user,
        owner_href=owner_href,
        base_path=base_path,
        observers=observers,
    ).create_asgi_app()
