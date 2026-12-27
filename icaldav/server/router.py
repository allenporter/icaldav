"""Compose `CalDavRouter` on top of `WebDavRouter` using `CalDavPolicy` and extensions."""

from __future__ import annotations

from collections.abc import Sequence

from aiohttp import web
from aiohttp.typedefs import Handler, Middleware

from icaldav.engine.freebusy import MAX_FREE_BUSY_INSTANCES
from icaldav.protocol import WELL_KNOWN_CALDAV
from icaldav.server.asgi import AsgiApp
from icaldav.server.auth import HttpAuthConfig
from icaldav.server.context import DEFAULT_MAX_RESOURCE_SIZE, ServerContext
from icaldav.server.extensions import build_caldav_extensions
from icaldav.server.handlers.collection import CollectionHandler
from icaldav.server.handlers.discovery import make_well_known_handler
from icaldav.server.handlers.report import ReportHandler
from icaldav.server.http import is_valid_collection_segment
from icaldav.server.policy import CalDavPolicy
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.principal_types import PrincipalStore
from icaldav.store.types import CalendarStore
from icaldav.webdav.engine.paths import normalize_base_path, strip_base_path_segments
from icaldav.webdav.protocol import (
    HttpHeader,
    HttpMethod,
    decode_wire_path_segments,
)
from icaldav.webdav.server.http import (
    DEFAULT_MAX_XML_REQUEST_SIZE,
    DavHttpError,
    get_request_segments,
    parse_destination_and_overwrite,
)
from icaldav.webdav.server.observers import MutationObserver
from icaldav.webdav.server.router import WebDavRouter
from icaldav.webdav.store.protocols import (
    AclStore,
    LockStore,
    PropertyStore,
    SyncStore,
    WebDavStore,
)
from icaldav.xml.report import DEFAULT_MAX_MULTIGET_HREFS

_ALLOW_WELL_KNOWN = ", ".join(
    (HttpMethod.OPTIONS, HttpMethod.GET, HttpMethod.HEAD, HttpMethod.PROPFIND)
)
_WELL_KNOWN_CALDAV_PATHS = (WELL_KNOWN_CALDAV, f"{WELL_KNOWN_CALDAV}/")


def _normalize_owner_href(owner_href: str | None) -> str | None:
    if owner_href is None:
        return None
    stripped = owner_href.strip().strip("/")
    if not stripped:
        raise ValueError("owner_href must be a non-empty principal path")
    return f"/{stripped}/"


_INVALID_COLLECTION_CACHE_CONTROL: dict[str, str] = {
    HttpMethod.MKCOL: "no-store",
    HttpMethod.MKCALENDAR: "no-cache",
    HttpMethod.COPY: "no-store",
    HttpMethod.MOVE: "no-store",
}


def _check_destination_segments(request: web.Request, base_path: str) -> None:
    if request.method not in (HttpMethod.COPY, HttpMethod.MOVE):
        return
    try:
        dest_segments, _ = parse_destination_and_overwrite(request, base_path=base_path)
    except DavHttpError:
        return
    if not dest_segments:
        return
    raw_dest = request.headers.get(HttpHeader.DESTINATION, "").strip()
    dest_coll_segments = (
        dest_segments
        if (raw_dest.endswith("/") or len(dest_segments) == 1)
        else dest_segments[:-1]
    )
    if not all(is_valid_collection_segment(seg) for seg in dest_coll_segments):
        raise DavHttpError(
            400,
            "Bad Request: Invalid destination collection path",
            headers={HttpHeader.CACHE_CONTROL: "no-store"},
        )


def _validate_request_collection_segments(
    request: web.Request, segments: tuple[str, ...], base_path: str
) -> None:
    has_trailing_slash = request.raw_path.split("?", 1)[0].endswith("/")
    coll_segments = (
        segments
        if (
            has_trailing_slash
            or len(segments) == 1
            or request.method == HttpMethod.MKCOL
        )
        else segments[:-1]
    )
    if not all(is_valid_collection_segment(seg) for seg in coll_segments):
        cache_control = _INVALID_COLLECTION_CACHE_CONTROL.get(request.method)
        headers: dict[str, str] | None = (
            {HttpHeader.CACHE_CONTROL: cache_control} if cache_control else None
        )
        raise DavHttpError(400, "Bad Request: Invalid collection path", headers=headers)
    _check_destination_segments(request, base_path)


async def _handle_well_known_middleware_request(
    collection_handler: CollectionHandler,
    well_known_handler: Handler,
    request: web.Request,
    handler: Handler,
    segments: tuple[str, ...],
) -> web.StreamResponse:
    if request.method == HttpMethod.MKCALENDAR:
        return await handler(request)
    if request.method == HttpMethod.MKCOL:
        try:
            await collection_handler.reject_well_known_create(
                request, list(segments), is_calendar=False
            )
        except DavHttpError as err:
            updated = err.with_header(HttpHeader.CACHE_CONTROL, "no-store")
            if err.status == 405:
                updated = updated.with_header(HttpHeader.ALLOW, _ALLOW_WELL_KNOWN)
            raise updated from err
    if segments == (".well-known", "caldav") and request.method in (
        HttpMethod.GET,
        HttpMethod.HEAD,
        HttpMethod.OPTIONS,
        HttpMethod.PROPFIND,
    ):
        return await well_known_handler(request)
    return web.Response(
        status=405,
        text="Method Not Allowed",
        headers={HttpHeader.ALLOW: _ALLOW_WELL_KNOWN},
    )


def _create_caldav_path_middleware(
    collection_handler: CollectionHandler,
    well_known_handler: Handler,
    *,
    base_path: str,
) -> Middleware:
    """Handle `/.well-known/caldav` discovery and validate CalDAV collection segments."""

    @web.middleware
    async def _caldav_path_middleware(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        if isinstance(request.match_info.http_exception, web.HTTPException):
            if isinstance(request.match_info.http_exception, web.HTTPMethodNotAllowed):
                decoded = decode_wire_path_segments(request.raw_path)
                stripped = (
                    strip_base_path_segments(decoded, base_path)
                    if decoded is not None
                    else None
                )
                if stripped == [".well-known", "caldav"]:
                    return web.Response(
                        status=405,
                        text="Method Not Allowed",
                        headers={HttpHeader.ALLOW: _ALLOW_WELL_KNOWN},
                    )
            return await handler(request)
        segments = get_request_segments(request)
        if not segments or segments[0] == "principals":
            return await handler(request)
        if segments[0] == ".well-known":
            return await _handle_well_known_middleware_request(
                collection_handler, well_known_handler, request, handler, segments
            )
        _validate_request_collection_segments(request, segments, base_path)
        return await handler(request)

    return _caldav_path_middleware


def _validate_caldav_store(store: CalendarStore) -> tuple[WebDavStore, AclStore]:
    if not isinstance(store, WebDavStore):
        raise TypeError(
            f"CalDavRouter store must implement WebDavStore, got {type(store).__name__}"
        )
    if not isinstance(store, AclStore):
        raise TypeError(
            f"CalDavRouter store must implement AclStore, got {type(store).__name__}"
        )
    return store, store


class CalDavRouter:
    """Embeddable CalDAV server router composed on top of `WebDavRouter`."""

    def __init__(
        self,
        store: CalendarStore,
        principal_store: PrincipalStore | None = None,
        *,
        max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE,
        max_multiget_hrefs: int | None = DEFAULT_MAX_MULTIGET_HREFS,
        max_free_busy_instances: int = MAX_FREE_BUSY_INSTANCES,
        client_max_size: int = DEFAULT_MAX_XML_REQUEST_SIZE,
        auth: HttpAuthConfig | None = None,
        default_user: str | None = None,
        owner_href: str | None = None,
        base_path: str = "",
        observers: Sequence[MutationObserver] = (),
    ) -> None:
        """Initialize `CalDavRouter` composing `WebDavRouter` with `CalDavPolicy`.

        `base_path` is an optional decoded path-absolute mount prefix (e.g.
        `"/dav"`). Outbound `<DAV:href>` values and `/.well-known/caldav`
        redirect `Location` headers are prefixed while store and ACL keys remain
        canonical. Mount with `parent.add_subapp(base_path, app)` (aiohttp's
        `add_subapp` does not match prefixes containing spaces) or behind a
        proxy forwarding `base_path` unchanged.

        `observers` registers optional `MutationObserver` instances notified
        after committed mutations (see `MutationObserver` and `guides/server.md`).

        Raises `ValueError` if `base_path` is invalid or if neither `auth` nor
        `default_user` is configured. Raises `TypeError` if `store` does not
        implement both `WebDavStore` and `AclStore`.
        """
        if max_resource_size is not None and max_resource_size <= 0:
            raise ValueError(
                f"max_resource_size must be a positive integer or None, got {max_resource_size!r}"
            )
        if max_multiget_hrefs is not None and (
            not isinstance(max_multiget_hrefs, int)
            or isinstance(max_multiget_hrefs, bool)
            or max_multiget_hrefs <= 0
        ):
            raise ValueError(
                f"max_multiget_hrefs must be a positive integer or None, got {max_multiget_hrefs!r}"
            )
        if max_free_busy_instances <= 0:
            raise ValueError(
                f"max_free_busy_instances must be a positive integer, got {max_free_busy_instances!r}"
            )
        if client_max_size <= 0:
            raise ValueError(
                f"client_max_size must be a positive integer, got {client_max_size!r}"
            )
        if auth is not None and default_user is not None:
            raise ValueError("Cannot combine auth with default_user")
        if default_user is not None and not default_user.strip():
            raise ValueError("default_user must be a non-empty user ID")
        webdav_store, acl_store = _validate_caldav_store(store)

        normalized_owner_href = _normalize_owner_href(owner_href)
        normalized_base_path = normalize_base_path(base_path)
        resolved_principal_store = principal_store or InMemoryPrincipalStore()
        self.store = store
        self.principal_store = resolved_principal_store
        self.max_resource_size = max_resource_size
        self.max_multiget_hrefs = max_multiget_hrefs
        self.max_free_busy_instances = max_free_busy_instances
        self.client_max_size = client_max_size
        self.auth = auth
        self.default_user = default_user
        self.owner_href = normalized_owner_href
        self.base_path = normalized_base_path

        self.ctx = ServerContext(
            store=store,
            principal_store=resolved_principal_store,
            max_resource_size=max_resource_size,
            max_multiget_hrefs=max_multiget_hrefs,
            max_free_busy_instances=max_free_busy_instances,
            owner_href=normalized_owner_href,
            default_user=default_user,
            base_path=normalized_base_path,
        )
        self.policy = CalDavPolicy(store, max_resource_size=max_resource_size)
        self.report_handler = ReportHandler(self.ctx)
        extensions = build_caldav_extensions(self.ctx, self.report_handler)

        self.webdav_router = WebDavRouter(
            webdav_store,
            property_store=store if isinstance(store, PropertyStore) else None,
            lock_store=store if isinstance(store, LockStore) else None,
            acl_store=acl_store,
            sync_store=store if isinstance(store, SyncStore) else None,
            principal_store=resolved_principal_store,
            policy=self.policy,
            extensions=extensions,
            max_resource_size=max_resource_size,
            client_max_size=client_max_size,
            auth=auth,
            default_user=default_user,
            owner_href=normalized_owner_href,
            reserved_prefixes=(".well-known",),
            allow_root_resources=False,
            base_path=normalized_base_path,
            observers=observers,
        )
        self.collection_handler = CollectionHandler(self.ctx, self.webdav_router.ctx)

    def create_app(self) -> web.Application:
        """Create an `aiohttp.web.Application` serving CalDAV via `WebDavRouter`.

        When `base_path` is non-empty, bare `""` root routes are also registered
        so `parent.add_subapp(base_path, app)` handles requests with or without
        a trailing slash. The returned app closes `store` and `principal_store`
        on shutdown, so callers must not read or reuse `:memory:` stores after
        shutdown.
        """
        app = self.webdav_router.create_app()
        well_known_handler = make_well_known_handler(self.base_path)
        # Run after WebDavRouter's error, auth, and path-validation middlewares.
        app.middlewares.append(
            _create_caldav_path_middleware(
                self.collection_handler,
                well_known_handler,
                base_path=self.base_path,
            )
        )
        app.router.add_route(
            HttpMethod.MKCALENDAR,
            "/{tail:.*}",
            self.collection_handler.handle_mkcalendar,
        )
        if self.base_path:
            app.router.add_route(
                HttpMethod.MKCALENDAR,
                "",
                self.collection_handler.handle_mkcalendar,
            )
        for wk_path in _WELL_KNOWN_CALDAV_PATHS:
            app.router.add_get(wk_path, well_known_handler)
            app.router.add_route(HttpMethod.PROPFIND, wk_path, well_known_handler)
        return app

    def create_asgi_app(self) -> AsgiApp:
        """Create an ASGI 3.0 adapter serving CalDAV for Starlette or FastAPI.

        Mount the returned `AsgiApp` at `base_path` (or root when `base_path` is
        empty). Because Starlette/FastAPI `Mount` does not always forward ASGI
        lifespan events to mounted sub-applications, startup runs lazily on the
        first HTTP request when needed, and callers in that setup should call
        `await asgi_app.cleanup()` from their host lifespan to close stores.
        """
        return AsgiApp(
            self.create_app(),
            base_path=self.base_path,
            client_max_size=self.client_max_size,
        )


def create_app(
    store: CalendarStore,
    principal_store: PrincipalStore | None = None,
    *,
    max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE,
    max_multiget_hrefs: int | None = DEFAULT_MAX_MULTIGET_HREFS,
    max_free_busy_instances: int = MAX_FREE_BUSY_INSTANCES,
    client_max_size: int = DEFAULT_MAX_XML_REQUEST_SIZE,
    auth: HttpAuthConfig | None = None,
    default_user: str | None = None,
    owner_href: str | None = None,
    base_path: str = "",
    observers: Sequence[MutationObserver] = (),
) -> web.Application:
    """Instantiate a `CalDavRouter` `aiohttp.web.Application` for `store`.

    `base_path` specifies an optional decoded path-absolute mount prefix (see
    `CalDavRouter`). `observers` registers optional post-commit `MutationObserver`
    listeners. Raises `ValueError` if `base_path` is invalid or if neither
    `auth` nor `default_user` is configured. Raises `TypeError` if `store` does
    not implement both `WebDavStore` and `AclStore`. The returned app closes
    `store` and `principal_store` on shutdown.
    """
    return CalDavRouter(
        store,
        principal_store=principal_store,
        max_resource_size=max_resource_size,
        max_multiget_hrefs=max_multiget_hrefs,
        max_free_busy_instances=max_free_busy_instances,
        client_max_size=client_max_size,
        auth=auth,
        default_user=default_user,
        owner_href=owner_href,
        base_path=base_path,
        observers=observers,
    ).create_app()
