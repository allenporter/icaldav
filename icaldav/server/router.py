"""Embeddable WebDAV / CalDAV web application router based on aiohttp.web.

RFC References:
  - RFC 4918: WebDAV Specification.
  - RFC 4791: CalDAV Specification.
"""

from aiohttp import web

from icaldav.engine.freebusy import MAX_FREE_BUSY_INSTANCES
from icaldav.server.access import check_privileges
from icaldav.server.auth import (
    HttpAuthConfig,
    create_auth_middleware,
    create_default_user_middleware,
)
from icaldav.server.context import DEFAULT_MAX_RESOURCE_SIZE, ServerContext
from icaldav.server.handlers.acl import AclHandler
from icaldav.server.handlers.collection import CollectionHandler
from icaldav.server.handlers.discovery import handle_options, handle_well_known
from icaldav.server.handlers.lock import LockHandler
from icaldav.server.handlers.propfind import PropfindHandler
from icaldav.server.handlers.report import ReportHandler
from icaldav.server.handlers.resource import ResourceHandler
from icaldav.server.http import (
    REQUEST_TARGET_KEY,
    DavHttpError,
    RequestTarget,
    create_error_middleware,
    create_path_validation_middleware,
    get_request_segments,
    is_valid_collection_segment,
)
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalStore
from icaldav.store.types import CollectionPath, LocalStore, PropertyTag
from icaldav.xml.namespaces import DAV, DavPrivilege
from icaldav.xml.report import DEFAULT_MAX_MULTIGET_HREFS

_ALLOW_ROOT_OR_PRINCIPAL = "OPTIONS, PROPFIND, REPORT, ACL, LOCK, UNLOCK"
_ALLOW_WELL_KNOWN = "OPTIONS, GET, HEAD, PROPFIND"
_ALLOW_COLLECTION = (
    "OPTIONS, DELETE, PROPFIND, PROPPATCH, COPY, MOVE, REPORT, ACL, LOCK, UNLOCK"
)
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_WRITE_CONTENT_PRIV = PropertyTag(DAV, DavPrivilege.WRITE_CONTENT)


def _normalize_owner_href(owner_href: str | None) -> str | None:
    """Validate and normalize an optional owner principal path."""
    if owner_href is None:
        return None
    stripped = owner_href.strip().strip("/")
    if not stripped:
        raise ValueError("owner_href must be a non-empty principal path")
    return f"/{stripped}/"


class CalDavRouter:
    """Embeddable CalDAV server router producing an aiohttp.web.Application.

    RFC Reference:
        - RFC 4918: WebDAV Specification.
        - RFC 4791: CalDAV Specification.
    """

    def __init__(
        self,
        store: LocalStore,
        principal_store: PrincipalStore | None = None,
        *,
        max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE,
        max_multiget_hrefs: int | None = DEFAULT_MAX_MULTIGET_HREFS,
        max_free_busy_instances: int = MAX_FREE_BUSY_INSTANCES,
        client_max_size: int = DEFAULT_MAX_RESOURCE_SIZE,
        auth: HttpAuthConfig | None = None,
        default_user: str | None = None,
        owner_href: str | None = None,
    ) -> None:
        """Initialize router with storage, principal resolution, auth, and size limits.

        Args:
            store: An implementation of the LocalStore protocol.
            principal_store: Optional implementation of the PrincipalStore protocol.
            max_resource_size: Optional maximum calendar object resource size in octets
                advertised via CALDAV:max-resource-size and enforced on PUT/COPY/MOVE
                (RFC 4791 §5.2.5, §5.3.2.1). Set to None to disable the limit.
            max_multiget_hrefs: Optional maximum number of direct href elements (any
                namespace) accepted in a single calendar-multiget REPORT request. Set to
                None to disable the limit.
            max_free_busy_instances: Maximum recurrence instances expanded across
                resources in a single free-busy-query REPORT before returning 507.
            client_max_size: Maximum HTTP request body size in octets for aiohttp
                non-streaming endpoints (PROPFIND/REPORT/PROPPATCH/MKCALENDAR).
                Pass 0 to disable aiohttp's request body limit.
            auth: Optional HTTP Basic/Bearer authentication configuration.
            default_user: Optional user ID assigned to unauthenticated requests for
                single-user local/dev servers. Mutually exclusive with `auth`.
            owner_href: Optional principal URL path owning resources that have no
                explicit ACL (e.g. `"/principals/alice/"`). Defaults to the
                `default_user` principal when `default_user` is set, or `None`
                (fail-closed) otherwise.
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
        if client_max_size < 0:
            raise ValueError(
                f"client_max_size must be a non-negative integer, got {client_max_size!r}"
            )
        if auth is not None and default_user is not None:
            raise ValueError("Cannot combine auth with default_user")
        if default_user is not None and not default_user.strip():
            raise ValueError("default_user must be a non-empty user ID")
        normalized_owner_href = _normalize_owner_href(owner_href)
        resolved_principal_store = principal_store or InMemoryPrincipalStore()
        self.ctx = ServerContext(
            store=store,
            principal_store=resolved_principal_store,
            max_resource_size=max_resource_size,
            max_multiget_hrefs=max_multiget_hrefs,
            max_free_busy_instances=max_free_busy_instances,
            owner_href=normalized_owner_href,
            default_user=default_user,
        )
        self.store = store
        self.principal_store = resolved_principal_store
        self.max_resource_size = max_resource_size
        self.max_multiget_hrefs = max_multiget_hrefs
        self.max_free_busy_instances = max_free_busy_instances
        self.client_max_size = client_max_size
        self.auth = auth
        self.default_user = default_user
        self.owner_href = normalized_owner_href
        self.propfind_handler = PropfindHandler(self.ctx)
        self.report_handler = ReportHandler(self.ctx)
        self.resource_handler = ResourceHandler(self.ctx)
        self.collection_handler = CollectionHandler(self.ctx)
        self.acl_handler = AclHandler(self.ctx)
        self.lock_handler = LockHandler(self.ctx)
        self._method_dispatch_map = {
            ("DELETE", True): self.collection_handler.handle_delete,
            ("DELETE", False): self.resource_handler.handle_delete,
            ("PROPFIND", True): self.propfind_handler.handle_collection,
            ("PROPFIND", False): self.propfind_handler.handle_resource,
            ("PROPPATCH", True): self.collection_handler.handle_proppatch,
            ("PROPPATCH", False): self.resource_handler.handle_proppatch,
            ("COPY", True): self.collection_handler.handle_copy,
            ("COPY", False): self.resource_handler.handle_copy,
            ("MOVE", True): self.collection_handler.handle_move,
            ("MOVE", False): self.resource_handler.handle_move,
            ("REPORT", True): self.report_handler.handle_report,
            ("REPORT", False): self.report_handler.handle_report,
            ("ACL", True): self.acl_handler.handle_acl,
            ("ACL", False): self.acl_handler.handle_acl,
            ("LOCK", True): self.lock_handler.handle_lock,
            ("LOCK", False): self.lock_handler.handle_lock,
            ("UNLOCK", True): self.lock_handler.handle_unlock,
            ("UNLOCK", False): self.lock_handler.handle_unlock,
        }

    async def _dispatch_reserved(
        self, request: web.Request, segments: list[str]
    ) -> web.Response:
        """Route percent-encoded `/principals` or `/.well-known` paths without fallthrough."""
        if segments[0] == "principals":
            handler = {
                "PROPFIND": self.propfind_handler.handle_root,
                "REPORT": self.report_handler.handle_report,
                "ACL": self.acl_handler.handle_acl,
                "LOCK": self.lock_handler.handle_lock,
                "UNLOCK": self.lock_handler.handle_unlock,
            }.get(request.method)
            if handler is not None:
                return await handler(request)
            return web.Response(
                status=405,
                text="Method Not Allowed",
                headers={"Allow": _ALLOW_ROOT_OR_PRINCIPAL},
            )
        if segments == [".well-known", "caldav"] and request.method in (
            "GET",
            "HEAD",
            "PROPFIND",
        ):
            return await handle_well_known(request)
        return web.Response(
            status=405,
            text="Method Not Allowed",
            headers={"Allow": _ALLOW_WELL_KNOWN},
        )

    async def _classify_target(
        self, request: web.Request, segments: list[str]
    ) -> RequestTarget:
        """Build and attach `RequestTarget` for a validated non-reserved path."""
        norm_path = f"/{'/'.join(segments)}"
        has_trailing_slash = request.raw_path.split("?", 1)[0].endswith("/")
        coll_kind = await self.store.get_collection_kind(CollectionPath(path=norm_path))
        is_coll = coll_kind is not None or has_trailing_slash or len(segments) == 1
        coll_segments = segments if is_coll else segments[:-1]
        if not all(is_valid_collection_segment(seg) for seg in coll_segments):
            headers = (
                {"Cache-Control": "no-store"}
                if request.method in ("COPY", "MOVE")
                else None
            )
            raise DavHttpError(
                400, "Bad Request: Invalid collection path", headers=headers
            )
        target = (
            RequestTarget(
                collection_id="/".join(segments),
                is_collection=True,
                collection_kind=coll_kind,
            )
            if is_coll
            else RequestTarget(
                collection_id="/".join(segments[:-1]),
                resource_id=segments[-1],
                is_collection=False,
            )
        )
        request[REQUEST_TARGET_KEY] = target
        return target

    async def _dispatch_get(
        self, request: web.Request, target: RequestTarget
    ) -> web.Response:
        if target.is_collection:
            await check_privileges(
                request, self.ctx, [(f"/{target.collection_id}/", _READ_PRIV)]
            )
            if target.collection_kind is not None:
                return web.Response(
                    status=405,
                    text="Method Not Allowed",
                    headers={"Allow": _ALLOW_COLLECTION},
                )
            return web.Response(status=404, text="Not Found")
        return await self.resource_handler.handle_get(request)

    async def _dispatch_put(
        self, request: web.Request, target: RequestTarget
    ) -> web.Response:
        if target.is_collection:
            await check_privileges(
                request, self.ctx, [(f"/{target.collection_id}/", _WRITE_CONTENT_PRIV)]
            )
            return web.Response(
                status=405,
                text="Method Not Allowed",
                headers={"Allow": _ALLOW_COLLECTION},
            )
        return await self.resource_handler.handle_put(request)

    async def _dispatch(self, request: web.Request) -> web.Response:
        """Classify a non-root request once and dispatch to the matching handler."""
        segments = list(get_request_segments(request))
        if not segments:
            raise DavHttpError(400, "Bad Request: Invalid path")
        if segments[0] in ("principals", ".well-known"):
            return await self._dispatch_reserved(request, segments)
        target = await self._classify_target(request, segments)
        method = "GET" if request.method == "HEAD" else request.method
        if method == "GET":
            return await self._dispatch_get(request, target)
        if method == "PUT":
            return await self._dispatch_put(request, target)
        return await self._method_dispatch_map[(method, target.is_collection)](request)

    def create_app(self) -> web.Application:
        """Create and configure an aiohttp.web.Application with WebDAV routes.

        Returns:
            Configured aiohttp.web.Application ready to serve requests or be tested.
        """
        middlewares = [create_error_middleware()]
        if self.auth is not None:
            middlewares.append(create_auth_middleware(self.auth))
        elif self.default_user is not None:
            middlewares.append(create_default_user_middleware(self.default_user))
        middlewares.append(create_path_validation_middleware())
        app = web.Application(
            client_max_size=self.client_max_size, middlewares=middlewares
        )

        # Discovery & Autodiscovery (RFC 6764 §5, RFC 5397 §3)
        for path in ("/.well-known/caldav", "/.well-known/caldav/"):
            app.router.add_get(path, handle_well_known)
            app.router.add_route("OPTIONS", path, handle_well_known)
            app.router.add_route("PROPFIND", path, handle_well_known)
        app.router.add_route("OPTIONS", "/{tail:.*}", handle_options)
        app.router.add_route(
            "MKCOL", "/{tail:.*}", self.collection_handler.handle_mkcol
        )
        app.router.add_route(
            "MKCALENDAR", "/{tail:.*}", self.collection_handler.handle_mkcalendar
        )
        for path in ("/", "/principals", "/principals/{tail:.*}"):
            app.router.add_route("PROPFIND", path, self.propfind_handler.handle_root)
            app.router.add_route("REPORT", path, self.report_handler.handle_report)
            app.router.add_route("ACL", path, self.acl_handler.handle_acl)
            app.router.add_route("LOCK", path, self.lock_handler.handle_lock)
            app.router.add_route("UNLOCK", path, self.lock_handler.handle_unlock)

        # Collections & resources (exclude raw /principals and /.well-known, including %2F, so
        # unsupported methods return 405; percent-encoded prefixes are also guarded at dispatch).
        path_pattern = r"/{path:(?!(?:principals|\.well-known)(?:/|%2[fF]|$)).+}"
        app.router.add_get(path_pattern, self._dispatch)
        for method in (
            "PUT",
            "DELETE",
            "PROPFIND",
            "PROPPATCH",
            "COPY",
            "MOVE",
            "REPORT",
            "ACL",
            "LOCK",
            "UNLOCK",
        ):
            app.router.add_route(method, path_pattern, self._dispatch)

        return app


def create_app(
    store: LocalStore,
    principal_store: PrincipalStore | None = None,
    *,
    max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE,
    max_multiget_hrefs: int | None = DEFAULT_MAX_MULTIGET_HREFS,
    max_free_busy_instances: int = MAX_FREE_BUSY_INSTANCES,
    client_max_size: int = DEFAULT_MAX_RESOURCE_SIZE,
    auth: HttpAuthConfig | None = None,
    default_user: str | None = None,
    owner_href: str | None = None,
) -> web.Application:
    """Instantiate a CalDavRouter aiohttp.web.Application for `store`.

    See `CalDavRouter.__init__` for `max_resource_size`, `max_multiget_hrefs`,
    `max_free_busy_instances`, `client_max_size`, `auth`, `default_user`, and
    `owner_href` semantics.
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
    ).create_app()
