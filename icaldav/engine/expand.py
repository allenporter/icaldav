"""CalDAV `DAV:expand-property` REPORT facade over `icaldav.webdav.engine.expand`."""

from __future__ import annotations

from collections.abc import Sequence

from icaldav.engine.principal_reports import CALDAV_PRINCIPAL_REPORT_CONFIG
from icaldav.engine.property_specs import build_caldav_propfind_deps
from icaldav.store.principal import PrincipalStore
from icaldav.store.types import CalendarResource, CalendarStore
from icaldav.webdav.engine.expand import (
    MAX_EXPAND_PROPERTY_EXPANSIONS as MAX_EXPAND_PROPERTY_EXPANSIONS,
)
from icaldav.webdav.engine.expand import (
    ExpandLimitError as ExpandLimitError,
)
from icaldav.webdav.engine.expand import (
    evaluate_expand_property as _evaluate_webdav_expand_property,
)
from icaldav.webdav.engine.expand import (
    extract_property_hrefs as extract_property_hrefs,
)
from icaldav.webdav.engine.models import ExpandPropertyQuery, WebDavMultiStatus
from icaldav.webdav.store.types import CollectionPath


async def evaluate_expand_property(
    store: CalendarStore,
    principal_store: PrincipalStore,
    query: ExpandPropertyQuery,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
    origin: tuple[str, str, int] | None = None,
    base_path: str = "",
    resources: Sequence[CalendarResource] | None = None,
    collections: Sequence[CollectionPath] | None = None,
) -> WebDavMultiStatus:
    """Evaluate a CalDAV `DAV:expand-property` REPORT via `webdav.engine.expand`."""
    deps = build_caldav_propfind_deps(
        store,
        principal_store,
        owner_href=owner_href,
        max_resource_size=max_resource_size,
    )
    allowed_child_hrefs: frozenset[str] | None = None
    if resources is not None or collections is not None:
        allowed: set[str] = set()
        if resources is not None:
            allowed.update(res.href for res in resources)
        if collections is not None:
            allowed.update(f"{coll.canonical}/" for coll in collections)
        allowed_child_hrefs = frozenset(allowed)
    return await _evaluate_webdav_expand_property(
        deps,
        query,
        origin=origin,
        base_path=base_path,
        config=CALDAV_PRINCIPAL_REPORT_CONFIG,
        allowed_child_hrefs=allowed_child_hrefs,
    )
