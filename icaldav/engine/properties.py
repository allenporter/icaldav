"""WebDAV / CalDAV PROPFIND evaluation and property resolution facade.

RFC References:
    - RFC 4918: WebDAV Core (PROPFIND)
    - RFC 3253 Section 3.8: DAV:expand-property REPORT
    - RFC 4791: CalDAV Core
    - RFC 3744: WebDAV Access Control Protocol
"""

from __future__ import annotations

from collections.abc import Collection, Sequence

from icaldav.engine.acl import normalized_origin as normalized_origin
from icaldav.engine.expand import (
    MAX_EXPAND_PROPERTY_EXPANSIONS as MAX_EXPAND_PROPERTY_EXPANSIONS,
)
from icaldav.engine.expand import (
    ExpandLimitError as ExpandLimitError,
)
from icaldav.engine.expand import (
    evaluate_expand_property as evaluate_expand_property,
)
from icaldav.engine.models import (
    PropfindMode,
    PropfindQuery,
    PropfindRequest,
    ResourceKind,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.engine.property_specs import (
    DEFAULT_SUPPORTED_CALENDAR_DATA as DEFAULT_SUPPORTED_CALENDAR_DATA,
)
from icaldav.engine.property_specs import (
    DEFAULT_SUPPORTED_COMPONENTS as DEFAULT_SUPPORTED_COMPONENTS,
)
from icaldav.engine.property_specs import (
    PROPERTY_SPECS as PROPERTY_SPECS,
)
from icaldav.engine.property_specs import (
    SUPPORTED_COLLATIONS as SUPPORTED_COLLATIONS,
)
from icaldav.engine.property_specs import (
    PropertySpec as PropertySpec,
)
from icaldav.engine.property_specs import (
    evaluate_resource_properties as evaluate_resource_properties,
)
from icaldav.engine.property_specs import (
    evaluate_target,
)
from icaldav.engine.property_specs import (
    required_privilege_for_prop as required_privilege_for_prop,
)
from icaldav.engine.property_specs import (
    required_privileges_for_propfind as required_privileges_for_propfind,
)
from icaldav.engine.property_specs import (
    required_privileges_for_props as required_privileges_for_props,
)
from icaldav.engine.reports import (
    evaluate_principal_search as evaluate_principal_search,
)
from icaldav.engine.target_loader import (
    PRINCIPALS_COLLECTION_PATH as PRINCIPALS_COLLECTION_PATH,
)
from icaldav.engine.target_loader import (
    RESERVED_TOP_LEVEL_SEGMENTS as RESERVED_TOP_LEVEL_SEGMENTS,
)
from icaldav.engine.target_loader import (
    build_target_context,
    is_enumerable_root_collection,
    load_root_child_target,
)
from icaldav.engine.target_loader import (
    is_direct_child_collection as is_direct_child_collection,
)
from icaldav.engine.target_loader import (
    list_root_child_collections as list_root_child_collections,
)
from icaldav.engine.target_loader import (
    load_calendar_resource_target as load_calendar_resource_target,
)
from icaldav.engine.target_loader import (
    resolve_caller_principal_and_groups as resolve_caller_principal_and_groups,
)
from icaldav.protocol import DAV, DavPrivilege, DavProp
from icaldav.store.principal import PrincipalInfo, PrincipalStore
from icaldav.store.types import (
    CalendarResource,
    CollectionPath,
    LocalStore,
    PropertyTag,
)

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_LOCKDISCOVERY_TAG = PropertyTag(DAV, DavProp.LOCKDISCOVERY)
_GROUP_MEMBER_SET_TAG = PropertyTag(DAV, DavProp.GROUP_MEMBER_SET)
_GROUP_MEMBERSHIP_TAG = PropertyTag(DAV, DavProp.GROUP_MEMBERSHIP)


async def _evaluate_root_children(
    store: LocalStore,
    req: PropfindRequest,
    *,
    principal: PrincipalInfo | None,
    principal_groups: frozenset[str],
    caller_known: bool,
    owner_href: str | None,
    max_resource_size: int | None,
    allowed_child_hrefs: Collection[str] | None,
    collections: Sequence[CollectionPath] | None,
    include_locks: bool,
    include_acl: bool,
) -> list[WebDavResourceStatus]:
    """Evaluate direct child collections of `/`, deduplicating by canonical path."""
    child_colls = (
        await list_root_child_collections(store)
        if collections is None
        else [c for c in collections if is_enumerable_root_collection(c)]
    )

    seen: set[str] = set()
    results: list[WebDavResourceStatus] = []
    for coll in child_colls:
        if coll.canonical in seen:
            continue
        seen.add(coll.canonical)
        if (
            allowed_child_hrefs is not None
            and f"{coll.canonical}/" not in allowed_child_hrefs
        ):
            continue
        child_ctx = await load_root_child_target(
            store,
            coll,
            principal=principal,
            principal_groups=principal_groups,
            owner_href=owner_href,
            max_resource_size=max_resource_size,
            include_locks=include_locks,
            include_acl=include_acl,
        )
        if child_ctx is not None:
            results.append(evaluate_target(child_ctx, req, caller_known=caller_known))
    return results


async def evaluate_propfind(
    store: LocalStore,
    principal_store: PrincipalStore,
    query: PropfindQuery,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
    allowed_child_hrefs: Collection[str] | None = None,
    resources: Sequence[CalendarResource] | None = None,
    collections: Sequence[CollectionPath] | None = None,
) -> WebDavMultiStatus:
    """Perform a logical WebDAV PROPFIND query against the storage layer."""
    req = query.request
    include_locks = req.mode == PropfindMode.ALLPROP or (
        req.mode == PropfindMode.PROP and _LOCKDISCOVERY_TAG in req.props
    )
    include_acl = req.mode == PropfindMode.PROPNAME or any(
        required_privilege_for_prop(tag) != _READ_PRIV for tag in req.props
    )
    include_group_members = _GROUP_MEMBER_SET_TAG in req.props
    include_group_membership = _GROUP_MEMBERSHIP_TAG in req.props
    # Lock order is always store -> principal_store to prevent AB-BA deadlocks with handlers.
    async with store.transaction(write=False):
        async with principal_store.transaction(write=False):
            (
                caller_known,
                principal,
                principal_groups,
            ) = await resolve_caller_principal_and_groups(
                principal_store, query.user_id
            )
            ctx = await build_target_context(
                store,
                principal_store,
                query.href,
                principal,
                principal_groups,
                owner_href,
                max_resource_size,
                include_locks=include_locks,
                include_acl=include_acl,
                include_group_members=include_group_members,
                include_group_membership=include_group_membership,
            )
    responses: list[WebDavResourceStatus] = [
        evaluate_target(ctx, req, caller_known=caller_known)
    ]

    if query.depth > 0 and ctx.kind == ResourceKind.ROOT:
        responses.extend(
            await _evaluate_root_children(
                store,
                req,
                principal=principal,
                principal_groups=principal_groups,
                caller_known=caller_known,
                owner_href=owner_href,
                max_resource_size=max_resource_size,
                allowed_child_hrefs=allowed_child_hrefs,
                collections=collections,
                include_locks=include_locks,
                include_acl=include_acl,
            )
        )
    elif query.depth > 0 and ctx.kind == ResourceKind.CALENDAR:
        child_list = (
            await store.get_resources(CollectionPath.parse(query.href))
            if resources is None
            else resources
        )
        for res in child_list:
            if allowed_child_hrefs is not None and res.href not in allowed_child_hrefs:
                continue
            child_ctx = await load_calendar_resource_target(
                store,
                res,
                caller=principal,
                owner_href=owner_href,
                include_props=True,
                include_acl=include_acl,
                include_locks=include_locks,
                principal_groups=principal_groups,
            )
            responses.append(evaluate_target(child_ctx, req, caller_known=caller_known))

    return WebDavMultiStatus(responses=responses)
