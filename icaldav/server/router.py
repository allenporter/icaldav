"""Embeddable WebDAV / CalDAV web application router based on aiohttp.web.

RFC References:
  - RFC 4918: WebDAV Specification.
  - RFC 4791: CalDAV Specification.
"""

from aiohttp import web

from icaldav.engine.freebusy import MAX_FREE_BUSY_INSTANCES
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
from icaldav.server.http import create_error_middleware
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalStore
from icaldav.store.types import LocalStore
from icaldav.xml.report import DEFAULT_MAX_MULTIGET_HREFS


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

        # Collections (exclude reserved /principals and /.well-known segments so unsupported methods return 405)
        coll_base = r"/{collection_id:(?!(?:principals|\.well-known)(?:/|$))[^/]+}"
        for path in (coll_base, f"{coll_base}/"):
            app.router.add_route("ACL", path, self.acl_handler.handle_acl)
            app.router.add_route("LOCK", path, self.lock_handler.handle_lock)
            app.router.add_route("UNLOCK", path, self.lock_handler.handle_unlock)
            app.router.add_route(
                "PROPFIND", path, self.propfind_handler.handle_collection
            )
            app.router.add_route(
                "PROPPATCH", path, self.collection_handler.handle_proppatch
            )
            app.router.add_route("DELETE", path, self.collection_handler.handle_delete)
            app.router.add_route("COPY", path, self.collection_handler.handle_copy)
            app.router.add_route("MOVE", path, self.collection_handler.handle_move)
            app.router.add_route("REPORT", path, self.report_handler.handle_report)

        # Resources
        res = f"{coll_base}/{{resource_id}}"
        app.router.add_get(res, self.resource_handler.handle_get)
        app.router.add_route("ACL", res, self.acl_handler.handle_acl)
        app.router.add_route("REPORT", res, self.report_handler.handle_report)
        app.router.add_route("PROPFIND", res, self.propfind_handler.handle_resource)
        app.router.add_route("PROPPATCH", res, self.resource_handler.handle_proppatch)
        app.router.add_route("PUT", res, self.resource_handler.handle_put)
        app.router.add_route("DELETE", res, self.resource_handler.handle_delete)
        app.router.add_route("COPY", res, self.resource_handler.handle_copy)
        app.router.add_route("MOVE", res, self.resource_handler.handle_move)
        app.router.add_route("LOCK", res, self.lock_handler.handle_lock)
        app.router.add_route("UNLOCK", res, self.lock_handler.handle_unlock)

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
