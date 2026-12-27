"""CalDAV PROPFIND evaluation facade built on `icaldav.webdav.engine.propfind`."""

from __future__ import annotations

from collections.abc import Sequence

from icaldav.engine.expand import (
    MAX_EXPAND_PROPERTY_EXPANSIONS as MAX_EXPAND_PROPERTY_EXPANSIONS,
)
from icaldav.engine.expand import (
    ExpandLimitError as ExpandLimitError,
)
from icaldav.engine.expand import (
    evaluate_expand_property as evaluate_expand_property,
)
from icaldav.engine.principal_search import (
    evaluate_principal_search as evaluate_principal_search,
)
from icaldav.engine.property_specs import (
    PROPERTY_SPECS as PROPERTY_SPECS,
)
from icaldav.engine.property_specs import (
    build_caldav_propfind_deps,
)
from icaldav.engine.property_specs import (
    evaluate_resource_properties as evaluate_resource_properties,
)
from icaldav.engine.property_specs import (
    required_privileges_for_propfind as required_privileges_for_propfind,
)
from icaldav.store.types import CalendarResource, CalendarStore, PrincipalStore
from icaldav.webdav.engine.models import PropfindQuery, WebDavMultiStatus
from icaldav.webdav.engine.propfind import evaluate_webdav_propfind
from icaldav.webdav.store.types import CollectionPath


async def evaluate_propfind(
    store: CalendarStore,
    principal_store: PrincipalStore,
    query: PropfindQuery,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
    resources: Sequence[CalendarResource] | None = None,
    collections: Sequence[CollectionPath] | None = None,
) -> WebDavMultiStatus:
    """Evaluate a CalDAV PROPFIND query via `evaluate_webdav_propfind`."""
    deps = build_caldav_propfind_deps(
        store,
        principal_store,
        owner_href=owner_href,
        max_resource_size=max_resource_size,
    )
    allowed_res = {res.href for res in resources} if resources is not None else None
    allowed_colls = (
        {f"{c.canonical}/" for c in collections if c.canonical != "/.well-known"}
        if collections is not None
        else None
    )
    seen: set[str] = set()

    def _allow_member(href: str, _raw_acl: str | None) -> bool:
        if href == "/.well-known/" or href in seen:
            return False
        if (
            allowed_res is not None
            and not href.endswith("/")
            and href not in allowed_res
        ):
            return False
        if (
            allowed_colls is not None
            and href.endswith("/")
            and href not in allowed_colls
        ):
            return False
        seen.add(href)
        return True

    return await evaluate_webdav_propfind(deps, query, allow_member=_allow_member)
