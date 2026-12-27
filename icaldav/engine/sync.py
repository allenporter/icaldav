"""RFC 6578 `<DAV:sync-collection>` REPORT evaluation."""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from datetime import UTC, tzinfo

from icaldav.engine.calendar_data import validate_calendar_data_spec
from icaldav.engine.models import SyncCollectionQuery
from icaldav.engine.property_specs import (
    evaluate_resource_properties,
    load_calendar_resource_target,
)
from icaldav.engine.reports import (
    calendar_query_metadata_flags,
    project_query_data,
    resolve_collection_default_tz,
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
    PropstatBlock,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.engine.principals import resolve_caller_principal_and_groups
from icaldav.webdav.engine.property_specs import (
    WebDavResourceTarget,
)
from icaldav.webdav.protocol import DAV, DavError
from icaldav.webdav.store.types import CollectionPath, PropertyTag

_CALENDAR_DATA_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_DATA)


def _build_sync_resource_status(
    res: CalendarResource,
    requested_props: tuple[PropertyTag, ...],
    target: WebDavResourceTarget,
    *,
    projected_ics: str | None,
    caller_known: bool | None,
) -> WebDavResourceStatus:
    """Evaluate requested properties for one changed sync-collection member."""
    if not requested_props:
        # RFC 6578 §3.2: changed members MUST contain at least one DAV:propstat.
        return WebDavResourceStatus(
            href=res.href,
            propstats=[PropstatBlock(status_code=200, properties={})],
        )
    overrides: dict[PropertyTag, PropertyValue] | None = (
        {_CALENDAR_DATA_TAG: projected_ics} if projected_ics is not None else None
    )
    return evaluate_resource_properties(
        target,
        requested_props,
        overrides=overrides,
        caller_known=caller_known,
    )


async def _load_sync_targets_and_caller(
    store: CalendarStore,
    principal_store: PrincipalStore | None,
    matched: Sequence[CalendarResource],
    requested_props: tuple[PropertyTag, ...],
    *,
    user_id: str | None,
    owner_href: str | None,
    caller_known: bool | None,
) -> tuple[dict[str, WebDavResourceTarget], bool | None]:
    """Load `WebDavResourceTarget` metadata and caller authorization for sync-collection."""
    include_props, include_acl, include_locks = calendar_query_metadata_flags(
        requested_props
    )
    needs_metadata = include_props or include_acl or include_locks
    if not needs_metadata:
        targets = {
            res.href: await load_calendar_resource_target(
                store,
                res,
                caller=None,
                owner_href=owner_href,
                include_props=False,
                include_acl=False,
                include_locks=False,
            )
            for res in matched
        }
        return targets, None

    resolved_known = caller_known
    caller = None
    caller_groups: frozenset[str] = frozenset()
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
        for res in matched
    }
    return targets, (resolved_known if include_acl else None)


async def _project_sync_data(
    store: CalendarStore,
    collection: CollectionPath,
    query: SyncCollectionQuery,
    matched: Sequence[CalendarResource],
    requested_props: tuple[PropertyTag, ...],
    default_tz: tzinfo | None,
) -> list[str] | None:
    """Resolve `CALDAV:calendar-data` values for `matched` if requested."""
    if not matched or _CALENDAR_DATA_TAG not in requested_props:
        return None
    spec = query.calendar_data_spec
    if spec is None or spec.is_empty:
        return [res.ics_data for res in matched]
    resolved_tz = (
        default_tz
        if default_tz is not None
        else (
            await resolve_collection_default_tz(store, collection)
            if spec.needs_timezone
            else UTC
        )
    )
    return await project_query_data(matched, spec, resolved_tz)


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
) -> WebDavMultiStatus:
    """Evaluate collection sync query honoring requested `<DAV:prop>` and tombstones."""
    validate_calendar_data_spec(query.calendar_data_spec)
    requested_props = tuple(dict.fromkeys(query.props))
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
    projected_data = await _project_sync_data(
        store, collection, query, matched, requested_props, default_tz
    )

    effective_known = caller_known
    if resource_targets is None:
        targets, effective_known = await _load_sync_targets_and_caller(
            store,
            principal_store,
            matched,
            requested_props,
            user_id=user_id,
            owner_href=owner_href,
            caller_known=caller_known,
        )
    else:
        targets = dict(resource_targets)
        _, include_acl, _ = calendar_query_metadata_flags(requested_props)
        if not include_acl:
            effective_known = None

    responses: list[WebDavResourceStatus] = [
        _build_sync_resource_status(
            res,
            requested_props,
            targets[res.href],
            projected_ics=projected_data[idx] if projected_data is not None else None,
            caller_known=effective_known,
        )
        for idx, res in enumerate(matched)
    ]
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
        responses=responses,
        sync_token=resolved_changes.sync_token,
    )
