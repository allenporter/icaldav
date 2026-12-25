"""CalDAV and WebDAV REPORT evaluation functions.

RFC References:
    - RFC 4791: CalDAV Core (calendar-query, calendar-multiget, free-busy-query)
    - RFC 6578: Collection Synchronization (sync-collection)
"""

from __future__ import annotations

import asyncio
from collections.abc import Collection, Mapping, Sequence
from datetime import UTC, tzinfo

from icaldav.engine.calendar_data import (
    CalendarDataSpec,
    ExpansionBudget,
    apply_calendar_data_spec,
    validate_calendar_data_spec,
)
from icaldav.engine.collections import (
    canonicalize_local_path,
    resolve_local_href,
    resolve_same_origin_split,
)
from icaldav.engine.filter import (
    MAX_EXPANSION_RANGE,
    CompFilter,
    matches_comp_filter,
    parse_time_range,
    validate_comp_filter,
)
from icaldav.engine.freebusy import (
    MAX_FREE_BUSY_INSTANCES,
    build_free_busy_calendar,
    build_free_busy_calendar_rollup,
)
from icaldav.engine.models import (
    CalendarMultigetQuery,
    CalendarQuery,
    FreeBusyQuery,
    PrincipalSearchQuery,
    PropertyValue,
    PropfindMode,
    PropfindRequest,
    ReportMultiStatus,
    ReportResource,
    ResourceKind,
    ResourceTarget,
    SearchCriteria,
    SyncCollectionQuery,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.engine.property_specs import (
    evaluate_resource_properties,
    evaluate_target,
    required_privilege_for_prop,
)
from icaldav.engine.target_loader import (
    load_calendar_resource_target,
    resolve_caller_principal_and_groups,
)
from icaldav.engine.validation import parse_calendar_timezone
from icaldav.protocol import (
    CALDAV,
    DAV,
    CalDavProp,
    DavPrivilege,
    DavProp,
    decode_plain_text_property_value,
)
from icaldav.store.types import (
    CalendarResource,
    CollectionPath,
    LocalStore,
    PrincipalInfo,
    PrincipalStore,
    PropertyTag,
    ResourcePath,
)

_GETETAG_TAG = PropertyTag(DAV, DavProp.GETETAG)
_CALENDAR_DATA_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_DATA)
_LOCKDISCOVERY_TAG = PropertyTag(DAV, DavProp.LOCKDISCOVERY)
_GROUP_MEMBER_SET_TAG = PropertyTag(DAV, DavProp.GROUP_MEMBER_SET)
_GROUP_MEMBERSHIP_TAG = PropertyTag(DAV, DavProp.GROUP_MEMBERSHIP)
_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)
_EMAIL_TAG = PropertyTag(DAV, "email")
_CALENDAR_USER_ADDRESS_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET
)
_SEARCHABLE_PRINCIPAL_PROPS = frozenset(
    {_DISPLAYNAME_TAG, _EMAIL_TAG, _CALENDAR_USER_ADDRESS_SET_TAG}
)
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_FAST_REPORT_PROPS = frozenset({_GETETAG_TAG, _CALENDAR_DATA_TAG})


def calendar_query_props(props: Sequence[PropertyTag]) -> tuple[PropertyTag, ...]:
    """Return deduplicated requested properties, defaulting to `DAV:getetag` when omitted."""
    return tuple(dict.fromkeys(props)) if props else (_GETETAG_TAG,)


def calendar_query_metadata_flags(
    requested_props: Sequence[PropertyTag],
) -> tuple[bool, bool, bool]:
    """Return `(include_props, include_acl, include_locks)` store reads needed for `requested_props`."""
    include_props = any(tag not in _FAST_REPORT_PROPS for tag in requested_props)
    include_acl = any(
        required_privilege_for_prop(tag) != _READ_PRIV for tag in requested_props
    )
    include_locks = _LOCKDISCOVERY_TAG in requested_props
    return include_props, include_acl, include_locks


async def resolve_collection_default_tz(
    store: LocalStore, collection: CollectionPath
) -> tzinfo:
    """Resolve a collection's CALDAV:calendar-timezone property, defaulting to UTC."""
    coll_props = await store.get_properties(collection)
    raw_tz = coll_props.get(PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE))
    if raw_tz:
        try:
            return parse_calendar_timezone(decode_plain_text_property_value(raw_tz))
        except ValueError:
            return UTC
    return UTC


async def evaluate_sync_collection(
    store: LocalStore,
    collection: CollectionPath,
    query: SyncCollectionQuery,
    *,
    allowed_hrefs: Collection[str] | None = None,
) -> ReportMultiStatus:
    """Evaluate collection sync query mapping active resources and tombstones."""
    changes = await store.get_changes_since(
        collection=collection,
        sync_token=query.sync_token,
        limit=query.limit,
    )
    matched = [
        ReportResource(href=res.href, etag=res.etag, ics_data=res.ics_data)
        for res in changes.changed
        if allowed_hrefs is None or res.href in allowed_hrefs
    ]
    coll_href = f"{collection.canonical.rstrip('/')}/"
    return ReportMultiStatus(
        responses=matched,
        deleted_hrefs=changes.deleted_hrefs,
        sync_token=changes.sync_token,
        has_more=changes.has_more,
        collection_href=coll_href,
    )


def _match_calendar_resources(
    resources: Sequence[CalendarResource],
    comp_filter: CompFilter,
    default_tz: tzinfo,
) -> list[CalendarResource]:
    """Filter calendar resources synchronously for offloading to a worker thread."""
    return [
        resource
        for resource in resources
        if matches_comp_filter(resource.ics_data, comp_filter, default_tz=default_tz)
    ]


def _project_ics_batch(
    ics_items: Sequence[str],
    spec: CalendarDataSpec,
    default_tz: tzinfo,
) -> list[str]:
    """Apply `spec` to `ics_items` synchronously sharing one expansion instance budget."""
    budget = ExpansionBudget()
    return [
        apply_calendar_data_spec(ics_data, spec, default_tz=default_tz, budget=budget)
        for ics_data in ics_items
    ]


async def _project_query_data(
    matched: Sequence[CalendarResource],
    spec: CalendarDataSpec | None,
    resolved_tz: tzinfo,
) -> list[str]:
    if spec is not None and not spec.is_empty:
        return await asyncio.to_thread(
            _project_ics_batch, [res.ics_data for res in matched], spec, resolved_tz
        )
    return [res.ics_data for res in matched]


async def evaluate_calendar_query(
    store: LocalStore,
    principal_store: PrincipalStore,
    collection: CollectionPath,
    query: CalendarQuery,
    *,
    depth: str,
    user_id: str | None = None,
    owner_href: str | None = None,
    allowed_hrefs: Collection[str] | None = None,
    resources: Sequence[CalendarResource] | None = None,
    resource_targets: Mapping[str, ResourceTarget] | None = None,
    default_tz: tzinfo | None = None,
) -> WebDavMultiStatus:
    """Evaluate a calendar-query component filter tree and project requested WebDAV properties.

    When `resource_targets` is provided, it must contain an entry for every matched
    resource's `href` and is used authoritatively without extra store metadata reads.
    """
    validate_comp_filter(query.comp_filter)
    validate_calendar_data_spec(query.calendar_data_spec)
    # Validate request-scoped <CALDAV:timezone> before the Depth: 0 early return (§7.8).
    resolved_tz = (
        default_tz
        if default_tz is not None
        else (
            parse_calendar_timezone(query.timezone)
            if query.timezone is not None
            else None
        )
    )
    if depth == "0":
        return WebDavMultiStatus(responses=[])

    all_resources = (
        await store.get_resources(collection) if resources is None else resources
    )
    if allowed_hrefs is not None:
        all_resources = [r for r in all_resources if r.href in allowed_hrefs]
    if resolved_tz is None:
        resolved_tz = await resolve_collection_default_tz(store, collection)

    resource_snapshot = list(all_resources)
    matched = (
        await asyncio.to_thread(
            _match_calendar_resources,
            resource_snapshot,
            query.comp_filter,
            resolved_tz,
        )
        if resource_snapshot
        else []
    )
    if not matched:
        return WebDavMultiStatus(responses=[])

    requested_props = calendar_query_props(query.props)
    include_data = _CALENDAR_DATA_TAG in requested_props
    include_props, include_acl, include_locks = calendar_query_metadata_flags(
        requested_props
    )
    needs_metadata = include_props or include_acl or include_locks
    caller = None
    caller_groups: frozenset[str] = frozenset()
    if resource_targets is None and needs_metadata:
        (
            caller_known,
            caller,
            caller_groups,
        ) = await resolve_caller_principal_and_groups(principal_store, user_id)
        if not caller_known:
            raise PermissionError(f"Unknown principal: {user_id!r}")
    projected_data = (
        await _project_query_data(matched, query.calendar_data_spec, resolved_tz)
        if include_data
        else None
    )
    responses = []
    for idx, res in enumerate(matched):
        target = (
            resource_targets[res.href]
            if resource_targets is not None
            else await load_calendar_resource_target(
                store,
                res,
                caller=caller,
                owner_href=owner_href,
                include_props=include_props,
                include_acl=include_acl,
                include_locks=include_locks,
                principal_groups=caller_groups,
            )
        )
        # Omit CALDAV:calendar-data from PROPERTY_SPECS to avoid allprop/propname exposure;
        # override here so dead properties cannot shadow it in calendar-query.
        overrides: dict[PropertyTag, PropertyValue] | None = (
            {_CALENDAR_DATA_TAG: projected_data[idx]}
            if projected_data is not None
            else None
        )
        responses.append(
            evaluate_resource_properties(target, requested_props, overrides=overrides)
        )
    return WebDavMultiStatus(responses=responses)


async def evaluate_free_busy_query(
    store: LocalStore,
    collection: CollectionPath,
    query: FreeBusyQuery,
    *,
    depth: str,
    allowed_hrefs: Collection[str] | None = None,
    resources: Sequence[CalendarResource] | None = None,
    max_instances: int = MAX_FREE_BUSY_INSTANCES,
) -> str:
    """Evaluate a CALDAV:free-busy-query REPORT against a collection (RFC 4791 §7.10)."""
    parse_time_range(query.time_range, require_both=True, max_span=MAX_EXPANSION_RANGE)
    if depth == "0":
        return build_free_busy_calendar((), query.time_range)

    target_resources = (
        await store.get_resources(collection) if resources is None else resources
    )
    if allowed_hrefs is not None:
        target_resources = [
            res for res in target_resources if res.href in allowed_hrefs
        ]
    default_tz = await resolve_collection_default_tz(store, collection)
    ics_items = [res.ics_data for res in target_resources]
    return await asyncio.to_thread(
        build_free_busy_calendar,
        ics_items,
        query.time_range,
        default_tz=default_tz,
        max_instances=max_instances,
    )


async def evaluate_free_busy_collections(
    store: LocalStore,
    collections: Sequence[tuple[CollectionPath, Sequence[CalendarResource]]],
    query: FreeBusyQuery,
    *,
    max_instances: int = MAX_FREE_BUSY_INSTANCES,
) -> str:
    """Evaluate a CALDAV:free-busy-query rollup across authorized collections (RFC 4791 §7.10)."""
    parse_time_range(query.time_range, require_both=True, max_span=MAX_EXPANSION_RANGE)
    groups: list[tuple[list[str], tzinfo]] = []
    for collection, resources in collections:
        if not resources:
            continue
        default_tz = await resolve_collection_default_tz(store, collection)
        groups.append(([res.ics_data for res in resources], default_tz))
    if not groups:
        return build_free_busy_calendar((), query.time_range)
    return await asyncio.to_thread(
        build_free_busy_calendar_rollup,
        groups,
        query.time_range,
        max_instances=max_instances,
    )


def _multiget_projection(props: Sequence[PropertyTag]) -> tuple[bool, bool]:
    """Return `(include_etag, include_data)` for requested multiget properties."""
    include_etag = PropertyTag(DAV, DavProp.GETETAG) in props if props else True
    include_data = PropertyTag(CALDAV, CalDavProp.CALENDAR_DATA) in props
    return include_etag, include_data


def build_multiget_resource_result(
    resource: CalendarResource,
    props: Sequence[PropertyTag],
    *,
    calendar_data_spec: CalendarDataSpec | None = None,
    default_tz: tzinfo = UTC,
) -> ReportMultiStatus:
    """Build a single-resource calendar-multiget result without re-parsing its path."""
    validate_calendar_data_spec(calendar_data_spec)
    include_etag, include_data = _multiget_projection(props)
    ics_data = (
        apply_calendar_data_spec(
            resource.ics_data, calendar_data_spec, default_tz=default_tz
        )
        if include_data
        else None
    )
    return ReportMultiStatus(
        responses=[
            ReportResource(
                href=resource.href,
                etag=resource.etag,
                ics_data=ics_data,
            )
        ],
        include_etag=include_etag,
    )


async def project_multiget_resources(
    found_resources: Sequence[CalendarResource],
    missing_hrefs: Sequence[str],
    query: CalendarMultigetQuery,
    *,
    default_tz: tzinfo = UTC,
) -> ReportMultiStatus:
    """Project already-fetched multiget resources with optional partial retrieval."""
    validate_calendar_data_spec(query.calendar_data_spec)
    include_etag, include_data = _multiget_projection(query.props)
    spec = query.calendar_data_spec
    if include_data and spec is not None and not spec.is_empty and found_resources:
        projected = await asyncio.to_thread(
            _project_ics_batch,
            [r.ics_data for r in found_resources],
            spec,
            default_tz,
        )
        found = [
            ReportResource(href=r.href, etag=r.etag, ics_data=ics)
            for r, ics in zip(found_resources, projected, strict=True)
        ]
    else:
        found = [
            ReportResource(
                href=r.href,
                etag=r.etag,
                ics_data=r.ics_data if include_data else None,
            )
            for r in found_resources
        ]
    return ReportMultiStatus(
        responses=found, missing_hrefs=list(missing_hrefs), include_etag=include_etag
    )


def resolve_multiget_resource_path(
    href: str, origin: tuple[str, str, int] | None
) -> ResourcePath | None:
    """Resolve a wire `<DAV:href>` to a non-collection `ResourcePath`, or None if invalid."""
    parsed = resolve_same_origin_split(href, origin)
    if parsed is None or parsed.path.endswith("/"):
        return None
    local_path = canonicalize_local_path(parsed.path)
    if local_path is None or local_path.endswith("/"):
        return None
    return ResourcePath(path=local_path)


async def fetch_multiget_resources(
    store: LocalStore,
    hrefs: Sequence[str],
    collection: CollectionPath | None,
    *,
    allowed_hrefs: Collection[str] | None = None,
    origin: tuple[str, str, int] | None = None,
) -> tuple[list[CalendarResource], list[str]]:
    """Fetch authorized calendar resources matching `hrefs` scoped to `collection`.

    Raises:
        ValueError: If any href is malformed, cross-origin, has dot-segments,
            query/fragment, encoded slashes, or invalid UTF-8 escapes.
    """
    found_resources: list[CalendarResource] = []
    missing: list[str] = []
    for href in hrefs:
        local_href = resolve_local_href(href, origin)
        if local_href is None:
            raise ValueError(f"Invalid calendar-multiget DAV:href: {href!r}")
        if href.rstrip("/") != href and not local_href.endswith("/"):
            missing.append(f"{local_href}/")
            continue
        if local_href.endswith("/"):
            missing.append(local_href)
            continue
        res_path = ResourcePath(path=local_href)
        if collection is not None and res_path.collection_path != collection:
            missing.append(local_href)
            continue
        if allowed_hrefs is not None and res_path.canonical not in allowed_hrefs:
            missing.append(local_href)
            continue
        resource = await store.get_resource(res_path)
        if resource:
            found_resources.append(resource)
        else:
            missing.append(local_href)
    return found_resources, missing


async def evaluate_calendar_multiget(
    store: LocalStore,
    query: CalendarMultigetQuery,
    collection: CollectionPath | None = None,
    *,
    allowed_hrefs: Collection[str] | None = None,
    default_tz: tzinfo | None = None,
) -> ReportMultiStatus:
    """Resolve specific resource paths for calendar-multiget."""
    validate_calendar_data_spec(query.calendar_data_spec)
    _, include_data = _multiget_projection(query.props)
    spec = query.calendar_data_spec
    needs_tz = include_data and spec is not None and spec.needs_timezone
    resolved_tz = (
        default_tz
        if default_tz is not None
        else (
            await resolve_collection_default_tz(store, collection)
            if needs_tz and collection is not None
            else UTC
        )
    )
    found_resources, missing = await fetch_multiget_resources(
        store, query.hrefs, collection, allowed_hrefs=allowed_hrefs
    )
    return await project_multiget_resources(
        found_resources, missing, query, default_tz=resolved_tz
    )


def _searchable_principal_value(
    principal: PrincipalInfo, prop_tag: PropertyTag
) -> str | None:
    """Return the searchable text value for `prop_tag` on `principal`, or None if absent."""
    if prop_tag == _DISPLAYNAME_TAG:
        return principal.display_name
    if prop_tag in (_EMAIL_TAG, _CALENDAR_USER_ADDRESS_SET_TAG):
        return principal.email
    return None


def _parse_search_criteria(
    criteria: Sequence[SearchCriteria],
) -> list[SearchCriteria] | None:
    """Validate and trim criteria, returning None if any prop is unsearchable or match is blank."""
    active: list[SearchCriteria] = []
    for criterion in criteria:
        if criterion.prop_tag not in _SEARCHABLE_PRINCIPAL_PROPS:
            return None
        term = criterion.match.strip()
        if not term:
            return None
        active.append(SearchCriteria(prop_tag=criterion.prop_tag, match=term))
    return active


def _matches_criterion(principal: PrincipalInfo, criterion: SearchCriteria) -> bool:
    val = _searchable_principal_value(principal, criterion.prop_tag)
    return val is not None and criterion.match.casefold() in val.casefold()


async def _find_matching_principals(
    principal_store: PrincipalStore,
    criteria: Sequence[SearchCriteria],
    caller: PrincipalInfo | None,
) -> list[PrincipalInfo]:
    """Resolve principals matching all `criteria` (RFC 3744 §9.4 logical AND)."""
    if not criteria:
        return [caller] if caller is not None else []
    active_criteria = _parse_search_criteria(criteria)
    if not active_criteria:
        return []
    # SQLite search_principals uses ASCII-only COLLATE NOCASE, so non-ASCII
    # case-folding depends on rows returned by the store query.
    candidates: list[PrincipalInfo] | None = None
    for criterion in active_criteria:
        found = [
            p
            for p in await principal_store.search_principals(criterion.match)
            if _matches_criterion(p, criterion)
        ]
        if candidates is None:
            candidates = found
        else:
            matched_paths = {p.principal_path for p in found}
            candidates = [p for p in candidates if p.principal_path in matched_paths]
        if not candidates:
            return []
    return candidates or []


async def evaluate_principal_search(
    principal_store: PrincipalStore,
    query: PrincipalSearchQuery,
    *,
    owner_href: str | None = None,
) -> WebDavMultiStatus:
    """Search principals matching all criteria (RFC 3744 §9.4 logical AND)."""
    responses: list[WebDavResourceStatus] = []
    search_request = PropfindRequest(mode=PropfindMode.PROP, props=tuple(query.props))
    include_group_members = _GROUP_MEMBER_SET_TAG in query.props
    include_group_membership = _GROUP_MEMBERSHIP_TAG in query.props
    async with principal_store.transaction(write=False):
        _, caller, caller_groups = await resolve_caller_principal_and_groups(
            principal_store, query.user_id
        )
        principals = await _find_matching_principals(
            principal_store, query.criteria, caller
        )
        for p in principals:
            group_members = (
                tuple(await principal_store.get_group_members(p.principal_path))
                if include_group_members
                else ()
            )
            group_membership = (
                tuple(await principal_store.get_group_membership(p.principal_path))
                if include_group_membership
                else ()
            )
            responses.append(
                evaluate_target(
                    ResourceTarget(
                        href=p.principal_path,
                        kind=ResourceKind.PRINCIPAL,
                        principal=caller,
                        target_principal=p,
                        owner_href=owner_href,
                        principal_groups=caller_groups,
                        target_group_members=group_members,
                        target_group_membership=group_membership,
                    ),
                    search_request,
                    caller_known=True,
                )
            )
    return WebDavMultiStatus(responses=responses)
