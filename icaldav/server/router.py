"""Embeddable WebDAV / CalDAV web application router based on aiohttp.web.

RFC References:
  - RFC 4918: WebDAV Specification.
  - RFC 4791: CalDAV Specification.
"""

from aiohttp import web

from icaldav.server.handlers.acl import AclHandler
from icaldav.server.handlers.collection import CollectionHandler
from icaldav.server.handlers.discovery import handle_options, handle_well_known
from icaldav.server.handlers.propfind import PropfindHandler
from icaldav.server.handlers.report import ReportHandler
from icaldav.server.handlers.resource import ResourceHandler
from icaldav.store.principal import PrincipalStore
from icaldav.store.types import LocalStore
from icaldav.xml.namespaces import DEFAULT_MAX_RESOURCE_SIZE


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
        client_max_size: int = DEFAULT_MAX_RESOURCE_SIZE,
    ) -> None:
        """Initialize router with storage, principal resolution, and size limits.

        Args:
            store: An implementation of the LocalStore protocol.
            principal_store: Optional implementation of the PrincipalStore protocol.
            max_resource_size: Optional maximum calendar object resource size in octets
                advertised via CALDAV:max-resource-size and enforced on PUT/COPY/MOVE
                (RFC 4791 §5.2.5, §5.3.2.1). Set to None to disable the limit.
            client_max_size: Maximum HTTP request body size in octets for aiohttp
                non-streaming endpoints (PROPFIND/REPORT/PROPPATCH/MKCALENDAR).
                Pass 0 to disable aiohttp's request body limit.
        """
        if max_resource_size is not None and max_resource_size <= 0:
            raise ValueError(
                f"max_resource_size must be a positive integer or None, got {max_resource_size!r}"
            )
        if client_max_size < 0:
            raise ValueError(
                f"client_max_size must be a non-negative integer, got {client_max_size!r}"
            )
        self.store = store
        self.principal_store = principal_store
        self.max_resource_size = max_resource_size
        self.client_max_size = client_max_size
        self.propfind_handler = PropfindHandler(
            store,
            principal_store=principal_store,
            max_resource_size=max_resource_size,
        )
        self.report_handler = ReportHandler(store, principal_store=principal_store)
        self.resource_handler = ResourceHandler(
            store,
            principal_store=principal_store,
            max_resource_size=max_resource_size,
        )
        self.collection_handler = CollectionHandler(
            store, principal_store=principal_store
        )
        self.acl_handler = AclHandler(store, principal_store=principal_store)

    def create_app(self) -> web.Application:
        """Create and configure an aiohttp.web.Application with WebDAV routes.

        Returns:
            Configured aiohttp.web.Application ready to serve requests or be tested.
        """
        app = web.Application(client_max_size=self.client_max_size)

        # Discovery & Autodiscovery (RFC 6764 §5, RFC 5397 §3)
        app.router.add_route("GET", "/.well-known/caldav", handle_well_known)
        app.router.add_route("OPTIONS", "/{tail:.*}", handle_options)
        app.router.add_route("PROPFIND", "/", self.propfind_handler.handle_root)
        app.router.add_route(
            "PROPFIND", "/principals/{tail:.*}", self.propfind_handler.handle_root
        )
        app.router.add_route("REPORT", "/", self.report_handler.handle_report)
        app.router.add_route(
            "REPORT", "/principals/{tail:.*}", self.report_handler.handle_report
        )

        app.router.add_route("ACL", "/", self.acl_handler.handle_acl)
        app.router.add_route(
            "ACL", "/principals/{tail:.*}", self.acl_handler.handle_acl
        )

        # Collections
        for path in ("/{collection_id}", "/{collection_id}/"):
            app.router.add_route("ACL", path, self.acl_handler.handle_acl)
            app.router.add_route(
                "MKCALENDAR", path, self.collection_handler.handle_mkcalendar
            )
            app.router.add_route(
                "PROPFIND", path, self.propfind_handler.handle_collection
            )
            app.router.add_route(
                "PROPPATCH", path, self.collection_handler.handle_proppatch
            )
            app.router.add_route("REPORT", path, self.report_handler.handle_report)

        # Resources
        app.router.add_route(
            "ACL",
            "/{collection_id}/{resource_id}",
            self.acl_handler.handle_acl,
        )
        app.router.add_route(
            "REPORT",
            "/{collection_id}/{resource_id}",
            self.report_handler.handle_report,
        )
        app.router.add_route(
            "PROPFIND",
            "/{collection_id}/{resource_id}",
            self.propfind_handler.handle_resource,
        )
        app.router.add_route(
            "PROPPATCH",
            "/{collection_id}/{resource_id}",
            self.resource_handler.handle_proppatch,
        )
        app.router.add_route(
            "GET", "/{collection_id}/{resource_id}", self.resource_handler.handle_get
        )
        app.router.add_route(
            "PUT", "/{collection_id}/{resource_id}", self.resource_handler.handle_put
        )
        app.router.add_route(
            "DELETE",
            "/{collection_id}/{resource_id}",
            self.resource_handler.handle_delete,
        )
        app.router.add_route(
            "COPY",
            "/{collection_id}/{resource_id}",
            self.resource_handler.handle_copy,
        )
        app.router.add_route(
            "MOVE",
            "/{collection_id}/{resource_id}",
            self.resource_handler.handle_move,
        )

        return app


def create_app(
    store: LocalStore,
    principal_store: PrincipalStore | None = None,
    *,
    max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE,
    client_max_size: int = DEFAULT_MAX_RESOURCE_SIZE,
) -> web.Application:
    """Instantiate a CalDavRouter aiohttp.web.Application for `store`.

    See `CalDavRouter.__init__` for `max_resource_size` and `client_max_size` semantics.
    """
    return CalDavRouter(
        store,
        principal_store=principal_store,
        max_resource_size=max_resource_size,
        client_max_size=client_max_size,
    ).create_app()
