"""CalDAV RFC 3744 §9.4 `DAV:principal-property-search` facade over `icaldav.webdav.engine`."""

from __future__ import annotations

from icaldav.engine.principal_reports import CALDAV_PRINCIPAL_REPORT_CONFIG
from icaldav.engine.property_specs import build_caldav_propfind_deps
from icaldav.store.types import CalendarStore, PrincipalStore
from icaldav.webdav.engine.models import PrincipalSearchQuery, WebDavMultiStatus
from icaldav.webdav.engine.principal_search import (
    PrincipalCollectionPrivilegeError as PrincipalCollectionPrivilegeError,
)
from icaldav.webdav.engine.principal_search import (
    evaluate_principal_search as _evaluate_webdav_principal_search,
)


async def evaluate_principal_search(
    store: CalendarStore,
    principal_store: PrincipalStore,
    query: PrincipalSearchQuery,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
    origin: tuple[str, str, int] | None = None,
) -> WebDavMultiStatus:
    """Evaluate a CalDAV RFC 3744 §9.4 `DAV:principal-property-search` REPORT."""
    deps = build_caldav_propfind_deps(
        store,
        principal_store,
        owner_href=owner_href,
        max_resource_size=max_resource_size,
    )
    return await _evaluate_webdav_principal_search(
        deps,
        query,
        origin=origin,
        config=CALDAV_PRINCIPAL_REPORT_CONFIG,
    )
