"""CalDAV and WebDAV REPORT evaluation functions.

RFC References:
    - RFC 4791: CalDAV Core (calendar-query, calendar-multiget, free-busy-query)
    - RFC 6578: Collection Synchronization (sync-collection)
"""

from __future__ import annotations

from collections.abc import Collection, Sequence
from datetime import UTC, tzinfo

from icaldav.engine.filter import matches_comp_filter, validate_comp_filter
from icaldav.engine.freebusy import build_free_busy_calendar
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


async def evaluate_calendar_query(
    store: LocalStore,
    collection: CollectionPath,
    query: CalendarQuery,
    *,
    depth: str,
    allowed_hrefs: Collection[str] | None = None,
    resources: Sequence[CalendarResource] | None = None,
) -> ReportMultiStatus:
    """Evaluate a calendar-query component filter tree against collection resources."""
    validate_comp_filter(query.comp_filter)
    if depth == "0":
        return ReportMultiStatus(responses=[])

    all_resources = (
        await store.get_resources(collection) if resources is None else resources
    )
    if allowed_hrefs is not None:
        all_resources = [r for r in all_resources if r.href in allowed_hrefs]
    default_tz = await _resolve_collection_default_tz(store, collection)

    include_etag = (
        PropertyTag(DAV, DavProp.GETETAG) in query.props if query.props else True
    )
    include_data = PropertyTag(CALDAV, CalDavProp.CALENDAR_DATA) in query.props

    matched = [
        ReportResource(
            href=resource.href,
            etag=resource.etag,
            ics_data=resource.ics_data if include_data else None,
        )
        for resource in all_resources
        if matches_comp_filter(
            resource.ics_data, query.comp_filter, default_tz=default_tz
        )
    ]
    return ReportMultiStatus(responses=matched, include_etag=include_etag)


async def evaluate_free_busy_query(
    store: LocalStore,
    collection: CollectionPath,
    query: FreeBusyQuery,
    *,
    depth: str,
    allowed_hrefs: Collection[str] | None = None,
    resources: Sequence[CalendarResource] | None = None,
) -> str:
    """Evaluate a CALDAV:free-busy-query REPORT against a collection (RFC 4791 §7.10)."""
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
    return build_free_busy_calendar(
        (res.ics_data for res in target_resources),
        query.time_range,
        default_tz=default_tz,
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
