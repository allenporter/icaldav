"""Compose `CalDavRouter` on top of `WebDavRouter` using `CalDavPolicy` and extensions."""

from __future__ import annotations

from collections.abc import Sequence
from urllib.parse import quote, urlsplit

from aiohttp import web
from aiohttp.typedefs import Handler, Middleware

from icaldav.engine.freebusy import MAX_FREE_BUSY_INSTANCES
from icaldav.engine.limits import CalendarLimits
from icaldav.protocol import WELL_KNOWN_CALDAV
from icaldav.server.auth import HttpAuthConfig
from icaldav.server.context import DEFAULT_MAX_RESOURCE_SIZE, ServerContext
from icaldav.server.extensions import build_caldav_extensions
from icaldav.server.handlers.collection import ALLOW_WELL_KNOWN, CollectionHandler
from icaldav.server.handlers.report import ReportHandler
from icaldav.server.http import is_valid_collection_segment
from icaldav.server.policy import CalDavPolicy
from icaldav.store.principal import MemoryPrincipalStore, default_principal
from icaldav.store.types import CalendarStore, PrincipalStore
from icaldav.webdav.engine.paths import normalize_base_path
from icaldav.webdav.protocol import HttpHeader, HttpMethod
from icaldav.webdav.server.asgi import AsgiApp
from icaldav.webdav.server.http import (
    DEFAULT_MAX_XML_REQUEST_SIZE,
    DavHttpError,
    get_request_segments,
    parse_destination_and_overwrite,
    request_has_trailing_slash,
)
from icaldav.webdav.server.observers import MutationObserver
from icaldav.webdav.server.router import (
    WebDavRouter,
    normalize_owner_href,
    validate_router_args,
)
from icaldav.webdav.store.protocols import (
    AclStore,
    LockStore,
    PropertyStore,
    SyncStore,
    TransactionalStore,
    WebDavStorage,
    WebDavStorageProvider,
    WebDavStore,
)
from icaldav.xml.report import DEFAULT_MAX_MULTIGET_HREFS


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
        raise DavHttpError(400, "Bad Request: Invalid destination collection path")


def _validate_request_collection_segments(
    request: web.Request, segments: tuple[str, ...], base_path: str
) -> None:
    coll_segments = (
        segments
        if (
            request_has_trailing_slash(request)
            or len(segments) == 1
            or request.method == HttpMethod.MKCOL
        )
        else segments[:-1]
    )
    if not all(is_valid_collection_segment(seg) for seg in coll_segments):
        raise DavHttpError(400, "Bad Request: Invalid collection path")
    _check_destination_segments(request, base_path)


_WELL_KNOWN_METHODS = frozenset(
    {
        HttpMethod.GET,
        HttpMethod.HEAD,
        HttpMethod.OPTIONS,
        HttpMethod.PROPFIND,
    }
)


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
        await collection_handler.reject_well_known_create(
            request, list(segments), is_calendar=False
        )
    if segments != (".well-known", "caldav"):
        # Only /.well-known/caldav is mapped; unmapped paths return 404 rather
        # than a 405 advertising methods that are rejected (RFC 9110 §15.5.6).
        return web.Response(status=404, text="Not Found")
    if request.method in _WELL_KNOWN_METHODS:
        return await well_known_handler(request)
    return web.Response(
        status=405,
        text="Method Not Allowed",
        headers={HttpHeader.ALLOW: ALLOW_WELL_KNOWN},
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


def _validate_caldav_router_args(
    *,
    max_resource_size: int | None,
    quota_bytes: int | None,
    max_multiget_hrefs: int | None,
    max_free_busy_instances: int,
    client_max_size: int,
    auth: HttpAuthConfig | None,
    default_user: str | None,
) -> None:
    validate_router_args(
        max_resource_size=max_resource_size,
        quota_bytes=quota_bytes,
        client_max_size=client_max_size,
        auth=auth,
        default_user=default_user,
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


class CalDavRouter:
    """Embeddable CalDAV server router composed on top of `WebDavRouter`."""

    def __init__(
        self,
        store: CalendarStore,
        principal_store: PrincipalStore | None = None,
        *,
        max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE,
        quota_bytes: int | None = None,
        limits: CalendarLimits | None = None,
        max_multiget_hrefs: int | None = DEFAULT_MAX_MULTIGET_HREFS,
        max_free_busy_instances: int = MAX_FREE_BUSY_INSTANCES,
        client_max_size: int = DEFAULT_MAX_XML_REQUEST_SIZE,
        auth: HttpAuthConfig | None = None,
        default_user: str | None = None,
        owner_href: str | None = None,
        base_path: str = "",
        observers: Sequence[MutationObserver] = (),
        timezone_service_urls: Sequence[str] = (),
        reject_unknown_timezones: bool = False,
    ) -> None:
        """Initialize `CalDavRouter` composing `WebDavRouter` with `CalDavPolicy`.

        `limits` configures optional RFC 4791 §5.2.6–§5.2.9 calendar limits
        (`min_date_time`, `max_date_time`, `max_instances`,
        `max_attendees_per_instance`). `base_path` is an optional decoded
        path-absolute mount prefix (e.g. `"/dav"`). Outbound `<DAV:href>`
        values and `/.well-known/caldav` redirect `Location` headers are
        prefixed while store and ACL keys remain canonical. Mount with
        `parent.add_subapp(base_path, app)` (aiohttp's `add_subapp` does not
        match prefixes containing spaces) or behind a proxy forwarding
        `base_path` unchanged.

        `observers` registers optional `MutationObserver` instances notified
        after committed mutations (see `MutationObserver` and `guides/server.md`).

        Raises `ValueError` if `base_path` is invalid, if any limit argument
        is invalid, or if neither `auth` nor `default_user` is configured.
        Raises `TypeError` if `store` does not implement both `WebDavStore`
        and `AclStore`.
        """
        _validate_caldav_router_args(
            max_resource_size=max_resource_size,
            quota_bytes=quota_bytes,
            max_multiget_hrefs=max_multiget_hrefs,
            max_free_busy_instances=max_free_busy_instances,
            client_max_size=client_max_size,
            auth=auth,
            default_user=default_user,
        )
        resolved_limits = limits if limits is not None else CalendarLimits()
        webdav_store, acl_store = _validate_caldav_store(store)

        normalized_owner_href = normalize_owner_href(owner_href)
        normalized_base_path = normalize_base_path(base_path)
        normalized_tz_urls = tuple(url.strip() for url in timezone_service_urls)
        for url in normalized_tz_urls:
            parsed = urlsplit(url)
            if (
                parsed.scheme.lower() not in ("http", "https")
                or not parsed.netloc
                or any(ch.isspace() or ord(ch) < 0x21 for ch in url)
            ):
                raise ValueError(
                    f"timezone_service_urls entries must be valid http(s) URLs, got {url!r}"
                )
        if auth is not None and principal_store is None:
            raise ValueError(
                "CalDavRouter with auth configured requires an explicit principal_store "
                "(e.g. MemoryPrincipalStore([default_principal('alice')]) or SQLitePrincipalStore)."
            )
        resolved_principal_store = (
            principal_store
            if principal_store is not None
            else MemoryPrincipalStore(
                [default_principal(default_user)] if default_user is not None else None
            )
        )
        self.store = store
        self.principal_store = resolved_principal_store
        self.max_resource_size = max_resource_size
        self.limits = resolved_limits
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
            calendar_limits=resolved_limits,
            max_multiget_hrefs=max_multiget_hrefs,
            max_free_busy_instances=max_free_busy_instances,
            base_path=normalized_base_path,
            timezone_service_urls=normalized_tz_urls,
            reject_unknown_timezones=reject_unknown_timezones,
        )
        self.policy = CalDavPolicy(
            store,
            max_resource_size=max_resource_size,
            limits=resolved_limits,
            reject_unknown_timezones=reject_unknown_timezones,
        )
        self.report_handler = ReportHandler(self.ctx)
        extensions = build_caldav_extensions(self.ctx, self.report_handler)

        storage = (
            store.as_storage(acls=True)
            if isinstance(store, WebDavStorageProvider)
            else WebDavStorage(
                files=webdav_store,
                properties=store if isinstance(store, PropertyStore) else None,
                locks=store if isinstance(store, LockStore) else None,
                acls=acl_store,
                sync=store if isinstance(store, SyncStore) else None,
                transaction=store if isinstance(store, TransactionalStore) else None,
            )
        )
        self.webdav_router = WebDavRouter(
            storage,
            principal_store=resolved_principal_store,
            policy=self.policy,
            extensions=extensions,
            max_resource_size=max_resource_size,
            quota_bytes=quota_bytes,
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
        self.webdav_router.add_method_handler(
            HttpMethod.MKCALENDAR, self.collection_handler.handle_mkcalendar
        )

    def create_app(self) -> web.Application:
        """Create an `aiohttp.web.Application` serving CalDAV via `WebDavRouter`.

        When `base_path` is non-empty, bare `""` root routes are also registered
        so `parent.add_subapp(base_path, app)` handles requests with or without
        a trailing slash. The returned app closes `store` and `principal_store`
        on shutdown, so callers must not read or reuse `:memory:` stores after
        shutdown.
        """
        app = self.webdav_router.create_app()
        well_known_target = f"{self.base_path}/"

        async def well_known_handler(request: web.Request) -> web.Response:
            del request
            raise web.HTTPMovedPermanently(location=well_known_target)

        # Run after WebDavRouter's error, auth, and path-validation middlewares.
        app.middlewares.append(
            _create_caldav_path_middleware(
                self.collection_handler,
                well_known_handler,
                base_path=self.base_path,
            )
        )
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
    quota_bytes: int | None = None,
    limits: CalendarLimits | None = None,
    max_multiget_hrefs: int | None = DEFAULT_MAX_MULTIGET_HREFS,
    max_free_busy_instances: int = MAX_FREE_BUSY_INSTANCES,
    client_max_size: int = DEFAULT_MAX_XML_REQUEST_SIZE,
    auth: HttpAuthConfig | None = None,
    default_user: str | None = None,
    owner_href: str | None = None,
    base_path: str = "",
    observers: Sequence[MutationObserver] = (),
    timezone_service_urls: Sequence[str] = (),
    reject_unknown_timezones: bool = False,
) -> web.Application:
    """Instantiate a `CalDavRouter` `aiohttp.web.Application` for `store`.

    `limits` configures optional RFC 4791 §5.2.6–§5.2.9 calendar limits (see
    `CalendarLimits`). `base_path` specifies an optional decoded path-absolute
    mount prefix (see `CalDavRouter`). `observers` registers optional
    post-commit `MutationObserver` listeners. Raises `ValueError` if
    `base_path` is invalid, if any limit argument is invalid, or if neither
    `auth` nor `default_user` is configured. Raises `TypeError` if `store`
    does not implement both `WebDavStore` and `AclStore`. The returned app
    closes `store` and `principal_store` on shutdown.
    """
    return CalDavRouter(
        store,
        principal_store=principal_store,
        max_resource_size=max_resource_size,
        quota_bytes=quota_bytes,
        limits=limits,
        max_multiget_hrefs=max_multiget_hrefs,
        max_free_busy_instances=max_free_busy_instances,
        client_max_size=client_max_size,
        auth=auth,
        default_user=default_user,
        owner_href=owner_href,
        base_path=base_path,
        observers=observers,
        timezone_service_urls=timezone_service_urls,
        reject_unknown_timezones=reject_unknown_timezones,
    ).create_app()


def create_asgi_app(
    store: CalendarStore,
    principal_store: PrincipalStore | None = None,
    *,
    max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE,
    quota_bytes: int | None = None,
    limits: CalendarLimits | None = None,
    max_multiget_hrefs: int | None = DEFAULT_MAX_MULTIGET_HREFS,
    max_free_busy_instances: int = MAX_FREE_BUSY_INSTANCES,
    client_max_size: int = DEFAULT_MAX_XML_REQUEST_SIZE,
    auth: HttpAuthConfig | None = None,
    default_user: str | None = None,
    owner_href: str | None = None,
    base_path: str = "",
    observers: Sequence[MutationObserver] = (),
    timezone_service_urls: Sequence[str] = (),
    reject_unknown_timezones: bool = False,
) -> AsgiApp:
    """Instantiate a `CalDavRouter` ASGI 3.0 adapter (`AsgiApp`) for `store`.

    Accepts the same configuration as `create_app` and returns an `AsgiApp`
    ready to mount in Starlette, FastAPI, or any ASGI 3.0 server.
    """
    return CalDavRouter(
        store,
        principal_store=principal_store,
        max_resource_size=max_resource_size,
        quota_bytes=quota_bytes,
        limits=limits,
        max_multiget_hrefs=max_multiget_hrefs,
        max_free_busy_instances=max_free_busy_instances,
        client_max_size=client_max_size,
        auth=auth,
        default_user=default_user,
        owner_href=owner_href,
        base_path=base_path,
        observers=observers,
        timezone_service_urls=timezone_service_urls,
        reject_unknown_timezones=reject_unknown_timezones,
    ).create_asgi_app()


def register_well_known_redirect(app: web.Application, base_path: str) -> None:
    """Register domain-root `/.well-known/caldav` 301 redirects on a parent `aiohttp` app.

    When mounting `create_app(..., base_path="/dav")` via `parent.add_subapp("/dav", app)`,
    call `register_well_known_redirect(parent, "/dav")` so RFC 6764 domain-root
    autodiscovery probes (`GET`, `HEAD`, `OPTIONS`, `PROPFIND`) redirect permanently
    to `"/dav/"` while disallowed methods receive `405 Method Not Allowed`.
    Raises `ValueError` if `base_path` is invalid.
    """
    normalized = normalize_base_path(base_path)
    target = quote(f"{normalized}/", safe="/")

    async def _well_known_redirect(request: web.Request) -> web.Response:
        if request.method in _WELL_KNOWN_METHODS:
            return web.Response(status=301, headers={HttpHeader.LOCATION: target})
        return web.Response(
            status=405,
            text="Method Not Allowed",
            headers={HttpHeader.ALLOW: ALLOW_WELL_KNOWN},
        )

    app.router.add_route("*", WELL_KNOWN_CALDAV, _well_known_redirect)
    app.router.add_route("*", f"{WELL_KNOWN_CALDAV}/", _well_known_redirect)
