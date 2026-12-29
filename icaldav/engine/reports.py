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
    apply_calendar_data_spec,
    validate_calendar_data_spec,
)
from icaldav.engine.duration import ExpansionBudget, ExpansionLimitError
from icaldav.engine.filter import matches_comp_filter
from icaldav.engine.filter_spec import CompFilter, validate_comp_filter
from icaldav.engine.freebusy import (
    MAX_FREE_BUSY_INSTANCES,
    build_free_busy_calendar,
    build_free_busy_calendar_rollup,
)
from icaldav.engine.models import (
    CalendarQuery,
    FreeBusyQuery,
    SyncCollectionQuery,
)
from icaldav.engine.property_specs import (
    PROPERTY_SPECS,
    load_calendar_resource_target,
)
from icaldav.engine.time_range import MAX_EXPANSION_RANGE, parse_time_range
from icaldav.engine.validation import (
    apply_caldav_timezones,
    parse_calendar_timezone,
    parse_calendar_timezone_id,
)
from icaldav.protocol import CALDAV, CalDavProp
from icaldav.store.types import (
    CalendarResource,
    CalendarStore,
    PrincipalStore,
    SyncChanges,
)
from icaldav.webdav.engine.models import (
    PropertyValue,
    PropfindMode,
    PropfindRequest,
    PropstatBlock,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.engine.paths import (
    canonicalize_local_path,
    resolve_local_href,
    resolve_same_origin_split,
)
from icaldav.webdav.engine.principals import resolve_caller_principal_and_groups
from icaldav.webdav.engine.prop_eval import (
    evaluate_resource_properties,
    evaluate_target,
    required_privilege_for_prop,
)
from icaldav.webdav.engine.property_specs import WebDavResourceTarget
from icaldav.webdav.protocol import (
    DAV,
    DavError,
    DavPrivilege,
    DavProp,
    Depth,
)
from icaldav.webdav.protocol.infoset import decode_plain_text_property_value
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath

_GETETAG_TAG = PropertyTag(DAV, DavProp.GETETAG)
_CALENDAR_DATA_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_DATA)
_LOCKDISCOVERY_TAG = PropertyTag(DAV, DavProp.LOCKDISCOVERY)
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_FAST_REPORT_PROPS = frozenset({_GETETAG_TAG, _CALENDAR_DATA_TAG})

DEFAULT_MAX_MULTIGET_RESPONSE_BYTES = 32 * 1024 * 1024
"""Maximum cumulative raw iCalendar bytes returned by a single calendar-multiget REPORT."""


def calendar_query_props(props: Sequence[PropertyTag]) -> tuple[PropertyTag, ...]:
    """Return deduplicated requested properties, defaulting to `DAV:getetag` when omitted."""
    return tuple(dict.fromkeys(props)) if props else (_GETETAG_TAG,)


def calendar_query_metadata_flags(
    requested_props: Sequence[PropertyTag],
) -> tuple[bool, bool, bool]:
    """Return `(include_props, include_acl, include_locks)` store reads needed for `requested_props`."""
    include_props = any(tag not in _FAST_REPORT_PROPS for tag in requested_props)
    include_acl = any(
        required_privilege_for_prop(tag, PROPERTY_SPECS) != _READ_PRIV
        for tag in requested_props
    )
    include_locks = _LOCKDISCOVERY_TAG in requested_props
    return include_props, include_acl, include_locks


def resolve_query_timezone(query: CalendarQuery) -> tzinfo | None:
    """Resolve optional `<CALDAV:timezone>` (RFC 4791 §9.8) or `<CALDAV:timezone-id>` (RFC 7809 §3.1.6)."""
    if query.timezone is not None:
        return parse_calendar_timezone(query.timezone)
    if query.timezone_id is not None:
        return parse_calendar_timezone_id(query.timezone_id)
    return None


async def resolve_collection_default_tz(
    store: CalendarStore, collection: CollectionPath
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


def _match_calendar_resources(
    resources: Sequence[CalendarResource],
    comp_filter: CompFilter,
    default_tz: tzinfo,
) -> list[CalendarResource]:
    return [
        resource
        for resource in resources
        if matches_comp_filter(resource.ics_data, comp_filter, default_tz=default_tz)
    ]


def _project_ics_batch(
    ics_items: Sequence[str],
    spec: CalendarDataSpec | None,
    default_tz: tzinfo,
    *,
    include_timezones: bool,
) -> list[str]:
    budget = ExpansionBudget()
    results: list[str] = []
    for ics_data in ics_items:
        projected = (
            apply_calendar_data_spec(
                ics_data, spec, default_tz=default_tz, budget=budget
            )
            if spec is not None and not spec.is_empty
            else ics_data
        )
        results.append(
            apply_caldav_timezones(projected, include_timezones=include_timezones)
        )
    return results


async def project_query_data(
    matched: Sequence[CalendarResource],
    spec: CalendarDataSpec | None,
    resolved_tz: tzinfo,
    *,
    include_timezones: bool | None = None,
) -> list[str]:
    """Apply optional `CALDAV:calendar-data` partial retrieval and `CalDAV-Timezones` filtering."""
    effective_include = True if include_timezones is None else include_timezones
    return await asyncio.to_thread(
        _project_ics_batch,
        [res.ics_data for res in matched],
        spec,
        resolved_tz,
        include_timezones=effective_include,
    )


async def _resolve_targets_for_projection(
    store: CalendarStore,
    principal_store: PrincipalStore | None,
    resources: Sequence[CalendarResource],
    *,
    include_props: bool,
    include_acl: bool,
    include_locks: bool,
    is_prop_mode: bool,
    user_id: str | None,
    owner_href: str | None,
    resource_targets: Mapping[str, WebDavResourceTarget] | None,
    caller_known: bool | None,
) -> tuple[Mapping[str, WebDavResourceTarget], bool | None]:
    if resource_targets is not None:
        if (not is_prop_mode or include_acl) and caller_known is None:
            raise ValueError(
                "caller_known is required when passing resource_targets for allprop/propname or ACL-gated properties"
            )
        effective_known = caller_known if (not is_prop_mode or include_acl) else None
        return resource_targets, effective_known

    needs_metadata = include_props or include_acl or include_locks
    caller = None
    caller_groups: frozenset[str] = frozenset()
    resolved_known: bool | None = caller_known
    if needs_metadata:
        if principal_store is not None:
            (
                resolved_known,
                caller,
                caller_groups,
            ) = await resolve_caller_principal_and_groups(principal_store, user_id)
            if not resolved_known:
                raise PermissionError(f"Unknown principal: {user_id!r}")
        elif resolved_known is None:
            resolved_known = False
    targets = {
        res.href: await load_calendar_resource_target(
            store,
            res,
            caller=caller,
            owner_href=owner_href,
            include_props=include_props,
            include_acl=include_acl,
            include_locks=include_locks,
            principal_groups=caller_groups,
        )
        for res in resources
    }
    return targets, (resolved_known if (not is_prop_mode or include_acl) else None)


async def project_calendar_resources(
    store: CalendarStore,
    principal_store: PrincipalStore | None,
    resources: Sequence[CalendarResource],
    *,
    props: Sequence[PropertyTag],
    prop_mode: PropfindMode = PropfindMode.PROP,
    default_to_etag: bool = True,
    calendar_data_spec: CalendarDataSpec | None = None,
    resolved_tz: tzinfo = UTC,
    user_id: str | None = None,
    owner_href: str | None = None,
    resource_targets: Mapping[str, WebDavResourceTarget] | None = None,
    caller_known: bool | None = None,
    include_timezones: bool | None = None,
) -> list[WebDavResourceStatus]:
    """Project `CalendarResource`s into `WebDavResourceStatus` blocks for REPORT responses."""
    if not resources:
        return []
    is_prop_mode = prop_mode == PropfindMode.PROP
    requested_props = (
        (
            calendar_query_props(props)
            if default_to_etag
            else tuple(dict.fromkeys(props))
        )
        if is_prop_mode
        else ()
    )
    include_props, include_acl, include_locks = (
        calendar_query_metadata_flags(requested_props)
        if is_prop_mode
        else (True, True, True)
    )
    targets, effective_known = await _resolve_targets_for_projection(
        store,
        principal_store,
        resources,
        include_props=include_props,
        include_acl=include_acl,
        include_locks=include_locks,
        is_prop_mode=is_prop_mode,
        user_id=user_id,
        owner_href=owner_href,
        resource_targets=resource_targets,
        caller_known=caller_known,
    )
    projected_data = (
        await project_query_data(
            resources,
            calendar_data_spec,
            resolved_tz,
            include_timezones=include_timezones,
        )
        if is_prop_mode and _CALENDAR_DATA_TAG in requested_props
        else None
    )
    responses: list[WebDavResourceStatus] = []
    for idx, res in enumerate(resources):
        target = targets[res.href]
        if not is_prop_mode:
            responses.append(
                evaluate_target(
                    target,
                    PropfindRequest(mode=prop_mode),
                    PROPERTY_SPECS,
                    caller_known=bool(effective_known),
                )
            )
            continue
        if not requested_props:
            # RFC 6578 §3.2: changed members MUST contain at least one DAV:propstat.
            responses.append(
                WebDavResourceStatus(
                    href=res.href,
                    propstats=[PropstatBlock(status_code=200, properties={})],
                )
            )
            continue
        overrides: dict[PropertyTag, PropertyValue] | None = (
            {_CALENDAR_DATA_TAG: projected_data[idx]}
            if projected_data is not None
            else None
        )
        responses.append(
            evaluate_resource_properties(
                target,
                requested_props,
                PROPERTY_SPECS,
                overrides=overrides,
                caller_known=effective_known,
            )
        )
    return responses


async def evaluate_calendar_query(
    store: CalendarStore,
    principal_store: PrincipalStore,
    collection: CollectionPath,
    query: CalendarQuery,
    *,
    depth: Depth,
    user_id: str | None = None,
    owner_href: str | None = None,
    allowed_hrefs: Collection[str] | None = None,
    resources: Sequence[CalendarResource] | None = None,
    resource_targets: Mapping[str, WebDavResourceTarget] | None = None,
    default_tz: tzinfo | None = None,
    caller_known: bool | None = None,
    include_timezones: bool | None = None,
) -> WebDavMultiStatus:
    """Evaluate a calendar-query component filter tree and project requested WebDAV properties."""
    validate_comp_filter(query.comp_filter)
    validate_calendar_data_spec(query.calendar_data_spec)
    # Validate request-scoped <CALDAV:timezone> / <CALDAV:timezone-id> before the Depth: 0 early return (§7.8).
    resolved_tz = (
        default_tz if default_tz is not None else resolve_query_timezone(query)
    )
    if depth == Depth.ZERO:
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
    responses = await project_calendar_resources(
        store,
        principal_store,
        matched,
        props=query.props,
        prop_mode=query.prop_mode,
        calendar_data_spec=query.calendar_data_spec,
        resolved_tz=resolved_tz,
        user_id=user_id,
        owner_href=owner_href,
        resource_targets=resource_targets,
        caller_known=caller_known,
        include_timezones=include_timezones,
    )
    return WebDavMultiStatus(responses=responses)


async def evaluate_sync_collection(
    store: CalendarStore,
    collection: CollectionPath,
    query: SyncCollectionQuery,
    *,
    principal_store: PrincipalStore | None = None,
    user_id: str | None = None,
    owner_href: str | None = None,
    allowed_hrefs: Collection[str] | None = None,
    changes: SyncChanges | None = None,
    resource_targets: Mapping[str, WebDavResourceTarget] | None = None,
    default_tz: tzinfo | None = None,
    caller_known: bool | None = None,
    include_timezones: bool | None = None,
) -> WebDavMultiStatus:
    """Evaluate collection sync query honoring requested `<DAV:prop>` and tombstones."""
    validate_calendar_data_spec(query.calendar_data_spec)
    resolved_changes = (
        changes
        if changes is not None
        else await store.get_changes_since(
            collection=collection,
            sync_token=query.sync_token,
            limit=query.limit,
        )
    )
    matched = [
        res
        for res in resolved_changes.changed
        if allowed_hrefs is None or res.href in allowed_hrefs
    ]
    spec = query.calendar_data_spec
    resolved_tz: tzinfo = (
        default_tz
        if default_tz is not None
        else (
            await resolve_collection_default_tz(store, collection)
            if matched and spec is not None and spec.needs_timezone
            else UTC
        )
    )
    responses = await project_calendar_resources(
        store,
        principal_store,
        matched,
        props=query.props,
        default_to_etag=False,
        calendar_data_spec=spec,
        resolved_tz=resolved_tz,
        user_id=user_id,
        owner_href=owner_href,
        resource_targets=resource_targets,
        caller_known=caller_known,
        include_timezones=include_timezones,
    )
    for del_href in resolved_changes.deleted_hrefs:
        responses.append(WebDavResourceStatus(href=del_href, status_code=404))
    if resolved_changes.has_more:
        coll_href = f"{collection.canonical.rstrip('/')}/"
        responses.append(
            WebDavResourceStatus(
                href=coll_href,
                status_code=507,
                error_condition=(DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS),
            )
        )
    return WebDavMultiStatus(
        responses=responses, sync_token=resolved_changes.sync_token
    )


async def evaluate_free_busy_collections(
    store: CalendarStore,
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


async def evaluate_free_busy_query(
    store: CalendarStore,
    collection: CollectionPath,
    query: FreeBusyQuery,
    *,
    depth: Depth,
    allowed_hrefs: Collection[str] | None = None,
    resources: Sequence[CalendarResource] | None = None,
    max_instances: int = MAX_FREE_BUSY_INSTANCES,
) -> str:
    """Evaluate a CALDAV:free-busy-query REPORT against a collection (RFC 4791 §7.10)."""
    parse_time_range(query.time_range, require_both=True, max_span=MAX_EXPANSION_RANGE)
    if depth == Depth.ZERO:
        return build_free_busy_calendar((), query.time_range)
    target_resources = (
        await store.get_resources(collection) if resources is None else resources
    )
    if allowed_hrefs is not None:
        target_resources = [
            res for res in target_resources if res.href in allowed_hrefs
        ]
    return await evaluate_free_busy_collections(
        store, [(collection, target_resources)], query, max_instances=max_instances
    )


def resolve_multiget_resource_path(
    href: str,
    origin: tuple[str, str, int] | None,
    *,
    base_path: str = "",
) -> ResourcePath | None:
    """Resolve a wire `<DAV:href>` to a non-collection `ResourcePath`, or None if invalid."""
    parsed = resolve_same_origin_split(href, origin)
    if parsed is None or parsed.path.endswith("/"):
        return None
    local_path = canonicalize_local_path(parsed.path, base_path=base_path)
    if local_path is None or local_path.endswith("/"):
        return None
    return ResourcePath(path=local_path)


def _classify_multiget_href(
    href: str,
    collection: CollectionPath | None,
    allowed_hrefs: Collection[str] | None,
    origin: tuple[str, str, int] | None,
    base_path: str,
) -> tuple[ResourcePath | None, str | None]:
    local_href = resolve_local_href(href, origin, base_path=base_path)
    if local_href is None:
        raise ValueError(f"Invalid calendar-multiget DAV:href: {href!r}")
    if href.rstrip("/") != href and not local_href.endswith("/"):
        return None, f"{local_href}/"
    if local_href.endswith("/"):
        return None, local_href
    res_path = ResourcePath(path=local_href)
    if collection is not None and res_path.collection_path != collection:
        return None, local_href
    if allowed_hrefs is not None and res_path.canonical not in allowed_hrefs:
        return None, local_href
    return res_path, None


async def fetch_multiget_resources(
    store: CalendarStore,
    hrefs: Sequence[str],
    collection: CollectionPath | None,
    *,
    allowed_hrefs: Collection[str] | None = None,
    origin: tuple[str, str, int] | None = None,
    base_path: str = "",
    max_response_bytes: int | None = DEFAULT_MAX_MULTIGET_RESPONSE_BYTES,
) -> tuple[list[CalendarResource], list[str]]:
    """Fetch authorized calendar resources matching `hrefs` scoped to `collection`."""
    found_resources: list[CalendarResource] = []
    missing: list[str] = []
    seen: set[str] = set()
    total_bytes = 0
    for href in hrefs:
        res_path, missing_href = _classify_multiget_href(
            href, collection, allowed_hrefs, origin, base_path
        )
        if missing_href is not None:
            if missing_href not in seen:
                seen.add(missing_href)
                missing.append(missing_href)
            continue
        assert res_path is not None
        if res_path.canonical in seen:
            continue
        seen.add(res_path.canonical)
        resource = await store.get_resource(res_path)
        if resource is None:
            missing.append(res_path.canonical)
            continue
        if max_response_bytes is not None:
            total_bytes += len(resource.ics_data.encode("utf-8"))
            if total_bytes > max_response_bytes:
                raise ExpansionLimitError(
                    f"calendar-multiget response exceeds limit of {max_response_bytes} bytes"
                )
        found_resources.append(resource)
    return found_resources, missing
