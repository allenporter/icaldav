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
from icaldav.engine.filter import (
    MAX_EXPANSION_RANGE,
    CompFilter,
    ExpansionLimitError,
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
    ReportMultiStatus,
    ReportResource,
)
from icaldav.engine.property_specs import (
    evaluate_resource_properties,
    evaluate_target,
    load_calendar_resource_target,
    required_privilege_for_prop,
)
from icaldav.engine.validation import parse_calendar_timezone
from icaldav.protocol import CALDAV, CalDavProp
from icaldav.store.types import CalendarResource, CalendarStore, PrincipalStore
from icaldav.webdav.engine.models import (
    PropertyValue,
    PropfindMode,
    PropfindRequest,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.engine.paths import (
    canonicalize_local_path,
    resolve_local_href,
    resolve_same_origin_split,
)
from icaldav.webdav.engine.principals import resolve_caller_principal_and_groups
from icaldav.webdav.engine.property_specs import WebDavResourceTarget
from icaldav.webdav.protocol import (
    DAV,
    DavPrivilege,
    DavProp,
    Depth,
    decode_plain_text_property_value,
)
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath

_GETETAG_TAG = PropertyTag(DAV, DavProp.GETETAG)
_CALENDAR_DATA_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_DATA)
_LOCKDISCOVERY_TAG = PropertyTag(DAV, DavProp.LOCKDISCOVERY)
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


async def project_query_data(
    matched: Sequence[CalendarResource],
    spec: CalendarDataSpec | None,
    resolved_tz: tzinfo,
) -> list[str]:
    """Apply optional `CALDAV:calendar-data` partial retrieval to `matched`."""
    if spec is not None and not spec.is_empty:
        return await asyncio.to_thread(
            _project_ics_batch, [res.ics_data for res in matched], spec, resolved_tz
        )
    return [res.ics_data for res in matched]


async def _evaluate_matched_query_responses(
    store: CalendarStore,
    principal_store: PrincipalStore,
    matched: Sequence[CalendarResource],
    query: CalendarQuery,
    *,
    resolved_tz: tzinfo,
    user_id: str | None,
    owner_href: str | None,
    resource_targets: Mapping[str, WebDavResourceTarget] | None,
    caller_known: bool | None,
) -> WebDavMultiStatus:
    """Evaluate requested props or ALLPROP/PROPNAME for matched `calendar-query` resources."""
    is_prop_mode = query.prop_mode == PropfindMode.PROP
    requested_props = calendar_query_props(query.props) if is_prop_mode else ()
    include_data = is_prop_mode and _CALENDAR_DATA_TAG in requested_props
    include_props, include_acl, include_locks = (
        calendar_query_metadata_flags(requested_props)
        if is_prop_mode
        else (True, True, True)
    )
    needs_metadata = include_props or include_acl or include_locks
    caller = None
    caller_groups: frozenset[str] = frozenset()
    resolved_caller_known = False if caller_known is None else caller_known
    if resource_targets is not None and not is_prop_mode and caller_known is None:
        raise ValueError(
            "caller_known is required when passing resource_targets for allprop/propname"
        )
    if resource_targets is None and needs_metadata:
        (
            resolved_caller_known,
            caller,
            caller_groups,
        ) = await resolve_caller_principal_and_groups(principal_store, user_id)
        if not resolved_caller_known:
            raise PermissionError(f"Unknown principal: {user_id!r}")
    projected_data = (
        await project_query_data(matched, query.calendar_data_spec, resolved_tz)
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
        if not is_prop_mode:
            responses.append(
                evaluate_target(
                    target,
                    PropfindRequest(mode=query.prop_mode),
                    caller_known=resolved_caller_known,
                )
            )
            continue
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
    if not matched:
        return WebDavMultiStatus(responses=[])

    return await _evaluate_matched_query_responses(
        store,
        principal_store,
        matched,
        query,
        resolved_tz=resolved_tz,
        user_id=user_id,
        owner_href=owner_href,
        resource_targets=resource_targets,
        caller_known=caller_known,
    )


def build_multiget_prop_mode_multistatus(
    found_resources: Sequence[CalendarResource],
    missing_hrefs: Sequence[str],
    resource_targets: Mapping[str, WebDavResourceTarget],
    prop_mode: PropfindMode,
    *,
    caller_known: bool,
) -> WebDavMultiStatus:
    """Build a `WebDavMultiStatus` for `DAV:allprop` or `DAV:propname` calendar-multiget."""
    request = PropfindRequest(mode=prop_mode)
    responses = [
        evaluate_target(resource_targets[res.href], request, caller_known=caller_known)
        for res in found_resources
    ]
    responses.extend(
        WebDavResourceStatus(href=href, status_code=404) for href in missing_hrefs
    )
    return WebDavMultiStatus(responses=responses)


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


DEFAULT_MAX_MULTIGET_RESPONSE_BYTES = 32 * 1024 * 1024
"""Maximum cumulative raw iCalendar bytes returned by a single calendar-multiget REPORT."""


def _classify_multiget_href(
    href: str,
    collection: CollectionPath | None,
    allowed_hrefs: Collection[str] | None,
    origin: tuple[str, str, int] | None,
    base_path: str,
) -> tuple[ResourcePath | None, str | None]:
    """Return `(res_path, None)` for fetchable hrefs or `(None, missing_href)`."""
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
    """Fetch authorized calendar resources matching `hrefs` scoped to `collection`.

    Deduplicates canonicalized hrefs preserving first-seen order and bounds
    cumulative payload bytes to `max_response_bytes`.

    Raises:
        ExpansionLimitError: If cumulative fetched payload bytes exceed `max_response_bytes`.
        ValueError: If any href is malformed, cross-origin, cross-prefix, has
            dot-segments, query/fragment, encoded slashes, or invalid UTF-8 escapes.
    """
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


async def evaluate_calendar_multiget(
    store: CalendarStore,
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
