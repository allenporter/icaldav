"""CalDAV and WebDAV REPORT evaluation functions.

RFC References:
    - RFC 4791: CalDAV Core (calendar-query, calendar-multiget, free-busy-query)
    - RFC 6578: Collection Synchronization (sync-collection)
"""

from __future__ import annotations

import asyncio
from collections.abc import Collection, Sequence
from datetime import UTC, tzinfo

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
    ReportMultiStatus,
    ReportResource,
    SyncCollectionQuery,
)
from icaldav.engine.validation import parse_calendar_timezone
from icaldav.store.types import (
    CalendarResource,
    CollectionPath,
    LocalStore,
    PropertyTag,
    ResourcePath,
)
from icaldav.xml.codec import extract_plain_text_property_value
from icaldav.xml.namespaces import CALDAV, DAV, CalDavProp, DavProp


async def _resolve_collection_default_tz(
    store: LocalStore, collection: CollectionPath
) -> tzinfo:
    """Resolve a collection's CALDAV:calendar-timezone property, defaulting to UTC."""
    coll_props = await store.get_properties(collection)
    raw_tz = coll_props.get(PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE))
    if raw_tz:
        try:
            return parse_calendar_timezone(extract_plain_text_property_value(raw_tz))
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
    include_data: bool,
) -> list[ReportResource]:
    """Filter calendar resources synchronously for offloading to a worker thread."""
    return [
        ReportResource(
            href=resource.href,
            etag=resource.etag,
            ics_data=resource.ics_data if include_data else None,
        )
        for resource in resources
        if matches_comp_filter(resource.ics_data, comp_filter, default_tz=default_tz)
    ]


async def evaluate_calendar_query(
    store: LocalStore,
    collection: CollectionPath,
    query: CalendarQuery,
    *,
    depth: str,
    allowed_hrefs: Collection[str] | None = None,
    resources: Sequence[CalendarResource] | None = None,
    default_tz: tzinfo | None = None,
) -> ReportMultiStatus:
    """Evaluate a calendar-query component filter tree against collection resources."""
    validate_comp_filter(query.comp_filter)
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
        return ReportMultiStatus(responses=[])

    all_resources = (
        await store.get_resources(collection) if resources is None else resources
    )
    if allowed_hrefs is not None:
        all_resources = [r for r in all_resources if r.href in allowed_hrefs]
    if resolved_tz is None:
        resolved_tz = await _resolve_collection_default_tz(store, collection)

    include_etag = (
        PropertyTag(DAV, DavProp.GETETAG) in query.props if query.props else True
    )
    include_data = PropertyTag(CALDAV, CalDavProp.CALENDAR_DATA) in query.props

    resource_snapshot = list(all_resources)
    matched = (
        await asyncio.to_thread(
            _match_calendar_resources,
            resource_snapshot,
            query.comp_filter,
            resolved_tz,
            include_data,
        )
        if resource_snapshot
        else []
    )
    return ReportMultiStatus(responses=matched, include_etag=include_etag)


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
    default_tz = await _resolve_collection_default_tz(store, collection)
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
        default_tz = await _resolve_collection_default_tz(store, collection)
        groups.append(([res.ics_data for res in resources], default_tz))
    if not groups:
        return build_free_busy_calendar((), query.time_range)
    return await asyncio.to_thread(
        build_free_busy_calendar_rollup,
        groups,
        query.time_range,
        max_instances=max_instances,
    )


async def evaluate_calendar_multiget(
    store: LocalStore,
    query: CalendarMultigetQuery,
    collection: CollectionPath | None = None,
    *,
    allowed_hrefs: Collection[str] | None = None,
) -> ReportMultiStatus:
    """Resolve specific resource paths for calendar-multiget."""
    include_etag = (
        PropertyTag(DAV, DavProp.GETETAG) in query.props if query.props else True
    )
    include_data = PropertyTag(CALDAV, CalDavProp.CALENDAR_DATA) in query.props

    found: list[ReportResource] = []
    missing: list[str] = []
    for href in query.hrefs:
        try:
            res_path = ResourcePath.parse(href)
        except ValueError:
            missing.append(href)
            continue
        if collection is not None and res_path.collection_path != collection:
            missing.append(href)
            continue
        if allowed_hrefs is not None and res_path.canonical not in allowed_hrefs:
            missing.append(href)
            continue
        resource = await store.get_resource(res_path)
        if resource:
            found.append(
                ReportResource(
                    href=resource.href,
                    etag=resource.etag,
                    ics_data=resource.ics_data if include_data else None,
                )
            )
        else:
            missing.append(href)

    return ReportMultiStatus(
        responses=found, missing_hrefs=missing, include_etag=include_etag
    )
