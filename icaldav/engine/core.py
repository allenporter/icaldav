"""Core WebDAV logical evaluation engine for icaldav.

Decouples HTTP route handler routing and XML parsing/serialization from store
interactions and property evaluation.

RFC References:
    - RFC 4918: WebDAV Core
    - RFC 4791: CalDAV Core
    - RFC 6578: Collection Synchronization
    - RFC 3744: WebDAV Access Control Protocol
"""

from collections.abc import Collection
from datetime import UTC, tzinfo

from icaldav.engine.acl import (
    DEFAULT_SUPPORTED_PRIVILEGES,
    AccessControlEntry,
    SupportedPrivilege,
    default_owner_acl,
    deserialize_acl,
    evaluate_privileges,
)
from icaldav.engine.freebusy import build_free_busy_calendar
from icaldav.engine.models import (
    CalendarMultigetQuery,
    CalendarQuery,
    FreeBusyQuery,
    PrincipalSearchQuery,
    PropertyTag,
    PropfindQuery,
    PropstatBlock,
    ReportMultiStatus,
    ReportResource,
    SyncCollectionQuery,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.engine.validation import parse_calendar_timezone
from icaldav.filter import matches_comp_filter, validate_comp_filter
from icaldav.store.principal import PrincipalInfo, PrincipalStore
from icaldav.store.types import (
    CollectionPath,
    LocalStore,
    ResourceKind,
    ResourcePath,
    ResourceTarget,
)
from icaldav.xml.namespaces import (
    CALDAV,
    CALSERVER,
    DAV,
    DEFAULT_SUPPORTED_COMPONENTS,
    CalDavProp,
    CalDavReport,
    CalServerProp,
    DavProp,
    DavReport,
)
from icaldav.xml.proppatch.request import extract_plain_text_property_value

# --- Individual Property Resolvers to Enforce McCabe C901 (Complexity <= 8) ---


def _resolve_resourcetype(ctx: ResourceTarget) -> list[str]:
    if ctx.kind == ResourceKind.PRINCIPAL:
        return ["collection", "principal"]
    elif ctx.kind == ResourceKind.ROOT:
        return ["collection"]
    elif ctx.kind == ResourceKind.CALENDAR:
        return ["collection", "calendar"]
    return []


def _resolve_getetag(ctx: ResourceTarget) -> str | None:
    return ctx.etag


def _resolve_current_user_principal(ctx: ResourceTarget) -> str | None:
    return ctx.principal.principal_path if ctx.principal else None


def _resolve_principal_url(ctx: ResourceTarget) -> str | None:
    return ctx.principal.principal_path if ctx.principal else None


def _resolve_owner(ctx: ResourceTarget) -> str:
    if ctx.owner_href is not None:
        return ctx.owner_href
    return ctx.principal.principal_path if ctx.principal else ""


def _resolve_group(ctx: ResourceTarget) -> str:
    _ = ctx
    return ""


def _resolve_supported_privilege_set(
    ctx: ResourceTarget,
) -> list[SupportedPrivilege]:
    _ = ctx
    return list(DEFAULT_SUPPORTED_PRIVILEGES)


def _resolve_acl(ctx: ResourceTarget) -> list[AccessControlEntry]:
    if ctx.acl_json is not None:
        return deserialize_acl(ctx.acl_json)
    owner_href = _resolve_owner(ctx) or None
    return default_owner_acl(owner_href)


def _resolve_current_user_privilege_set(ctx: ResourceTarget) -> list[PropertyTag]:
    aces = _resolve_acl(ctx)
    caller_href = ctx.principal.principal_path if ctx.principal else None
    owner_href = _resolve_owner(ctx) or None
    return evaluate_privileges(
        aces,
        current_principal_href=caller_href,
        owner_href=owner_href,
        resource_href=ctx.href,
    )


def _resolve_acl_restrictions(ctx: ResourceTarget) -> list[str]:
    _ = ctx
    return []


def _resolve_inherited_acl_set(ctx: ResourceTarget) -> list[str]:
    _ = ctx
    return []


def _resolve_principal_collection_set(ctx: ResourceTarget) -> list[str]:
    _ = ctx
    return ["/principals/"]


def _resolve_supported_report_set(ctx: ResourceTarget) -> list[PropertyTag] | None:
    if ctx.kind == ResourceKind.CALENDAR:
        return [
            PropertyTag(DAV, DavReport.EXPAND_PROPERTY),
            PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
            PropertyTag(DAV, DavReport.SYNC_COLLECTION),
            PropertyTag(CALDAV, CalDavReport.CALENDAR_QUERY),
            PropertyTag(CALDAV, CalDavReport.CALENDAR_MULTIGET),
            PropertyTag(CALDAV, CalDavReport.FREE_BUSY_QUERY),
        ]
    if ctx.kind in (ResourceKind.ROOT, ResourceKind.PRINCIPAL):
        return [
            PropertyTag(DAV, DavReport.EXPAND_PROPERTY),
            PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
            PropertyTag(DAV, DavReport.SYNC_COLLECTION),
        ]
    return None


def _resolve_sync_token(ctx: ResourceTarget) -> str | None:
    return ctx.sync_token


def _resolve_displayname(ctx: ResourceTarget) -> str | None:
    if ctx.kind == ResourceKind.ROOT:
        return "root"
    elif ctx.kind == ResourceKind.PRINCIPAL and ctx.principal:
        return ctx.principal.display_name
    elif ctx.kind == ResourceKind.CALENDAR and ctx.displayname:
        return ctx.displayname
    return None


def _resolve_calendar_home_set(ctx: ResourceTarget) -> str | None:
    return ctx.principal.calendar_home_path if ctx.principal else None


def _resolve_calendar_user_address_set(ctx: ResourceTarget) -> str | None:
    return ctx.principal.email if ctx.principal else None


def _resolve_supported_calendar_component_set(ctx: ResourceTarget) -> list[str] | None:
    if ctx.kind == ResourceKind.CALENDAR:
        return list(DEFAULT_SUPPORTED_COMPONENTS)
    return None


def _resolve_max_resource_size(ctx: ResourceTarget) -> str | None:
    if ctx.kind == ResourceKind.CALENDAR and ctx.max_resource_size is not None:
        return str(ctx.max_resource_size)
    return None


def _resolve_getctag(ctx: ResourceTarget) -> str | None:
    if ctx.kind == ResourceKind.CALENDAR:
        token = ctx.sync_token or "default"
        return f'"ctag-{token}"'
    return None


# Registry maps qualified property tags to target resolver methods
RESOLVER_REGISTRY = {
    (DAV, DavProp.RESOURCETYPE): _resolve_resourcetype,
    (DAV, DavProp.GETETAG): _resolve_getetag,
    (DAV, DavProp.CURRENT_USER_PRINCIPAL): _resolve_current_user_principal,
    (DAV, DavProp.PRINCIPAL_URL): _resolve_principal_url,
    (DAV, DavProp.OWNER): _resolve_owner,
    (DAV, DavProp.GROUP): _resolve_group,
    (DAV, DavProp.SUPPORTED_PRIVILEGE_SET): _resolve_supported_privilege_set,
    (DAV, DavProp.CURRENT_USER_PRIVILEGE_SET): _resolve_current_user_privilege_set,
    (DAV, DavProp.ACL): _resolve_acl,
    (DAV, DavProp.ACL_RESTRICTIONS): _resolve_acl_restrictions,
    (DAV, DavProp.INHERITED_ACL_SET): _resolve_inherited_acl_set,
    (DAV, DavProp.PRINCIPAL_COLLECTION_SET): _resolve_principal_collection_set,
    (DAV, DavProp.SUPPORTED_REPORT_SET): _resolve_supported_report_set,
    (DAV, DavProp.SYNC_TOKEN): _resolve_sync_token,
    (DAV, DavProp.DISPLAYNAME): _resolve_displayname,
    (CALDAV, CalDavProp.CALENDAR_HOME_SET): _resolve_calendar_home_set,
    (CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET): _resolve_calendar_user_address_set,
    (
        CALDAV,
        CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET,
    ): _resolve_supported_calendar_component_set,
    (CALDAV, CalDavProp.MAX_RESOURCE_SIZE): _resolve_max_resource_size,
    (CALSERVER, CalServerProp.GETCTAG): _resolve_getctag,
}


_ALLPROP_EXCLUDED_PROPS = frozenset(
    {
        PropertyTag(DAV, DavProp.OWNER),
        PropertyTag(DAV, DavProp.GROUP),
        PropertyTag(DAV, DavProp.SUPPORTED_PRIVILEGE_SET),
        PropertyTag(DAV, DavProp.CURRENT_USER_PRIVILEGE_SET),
        PropertyTag(DAV, DavProp.ACL),
        PropertyTag(DAV, DavProp.ACL_RESTRICTIONS),
        PropertyTag(DAV, DavProp.INHERITED_ACL_SET),
        PropertyTag(DAV, DavProp.PRINCIPAL_COLLECTION_SET),
        PropertyTag(CALDAV, CalDavProp.CALENDAR_DESCRIPTION),
        PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE),
        PropertyTag(CALDAV, CalDavProp.MAX_RESOURCE_SIZE),
    }
)


type PropertyValue = (
    str
    | list[str]
    | list[PropertyTag]
    | list[SupportedPrivilege]
    | list[AccessControlEntry]
)


def _resolve_all_props(
    ctx: ResourceTarget,
) -> dict[PropertyTag, PropertyValue]:
    ok_props: dict[PropertyTag, PropertyValue] = {}
    for (ns, name), resolver in RESOLVER_REGISTRY.items():
        tag = PropertyTag(ns, name)
        if tag in _ALLPROP_EXCLUDED_PROPS:
            continue
        val = resolver(ctx)
        if val is not None:
            ok_props[tag] = val
    if ctx.custom_properties:
        for tag, custom_val in ctx.custom_properties.items():
            if tag not in ok_props and tag not in _ALLPROP_EXCLUDED_PROPS:
                ok_props[tag] = custom_val
    return ok_props


def _resolve_explicit_props(
    ctx: ResourceTarget,
    requested_props: list[PropertyTag],
) -> tuple[dict[PropertyTag, PropertyValue], dict[PropertyTag, str]]:
    ok_props: dict[PropertyTag, PropertyValue] = {}
    err_props: dict[PropertyTag, str] = {}
    for tag in requested_props:
        resolver = RESOLVER_REGISTRY.get((tag.namespace, tag.name))
        if resolver is not None:
            val = resolver(ctx)
            if val is not None:
                ok_props[tag] = val
                continue
        if ctx.custom_properties and tag in ctx.custom_properties:
            ok_props[tag] = ctx.custom_properties[tag]
            continue
        err_props[tag] = ""
    return ok_props, err_props


async def _safe_get_principal(
    principal_store: PrincipalStore, user_id: str | None
) -> PrincipalInfo | None:
    """Look up `user_id` in `principal_store`, returning None if unregistered."""
    try:
        return await principal_store.get_principal(user_id)
    except KeyError:
        return None


class CoreWebDavEngine:
    """Logical execution core evaluating WebDAV and CalDAV query specifications."""

    def __init__(self, *, max_resource_size: int | None = None) -> None:
        self.max_resource_size = max_resource_size

    def _evaluate_target(
        self,
        ctx: ResourceTarget,
        requested_props: list[PropertyTag] | None,
    ) -> WebDavResourceStatus:
        """Evaluate properties of a specific Target context, returning structured status block."""
        if requested_props is None:
            ok_props = _resolve_all_props(ctx)
            err_props: dict[PropertyTag, str] = {}
        else:
            ok_props, err_props = _resolve_explicit_props(ctx, requested_props)

        blocks = []
        if ok_props:
            blocks.append(PropstatBlock(status_code=200, properties=ok_props))
        if err_props:
            blocks.append(PropstatBlock(status_code=404, properties=err_props))

        return WebDavResourceStatus(href=ctx.href, propstats=blocks)

    async def evaluate_propfind(
        self,
        store: LocalStore,
        principal_store: PrincipalStore,
        query: PropfindQuery,
        *,
        allowed_child_hrefs: Collection[str] | None = None,
    ) -> WebDavMultiStatus:
        """Perform a logical WebDAV PROPFIND query against storage layer.

        Args:
            store: LocalStore database instance.
            principal_store: PrincipalStore database instance.
            query: PropfindQuery IR representation of the request.
            allowed_child_hrefs: Optional collection of child hrefs the caller is
                authorized to read when `depth > 0`.

        Returns:
            WebDavMultiStatus containing status information for all resources.
        """
        responses: list[WebDavResourceStatus] = []

        # Determine target kind and properties
        href = query.href
        principal = await _safe_get_principal(principal_store, query.user_id)
        default_principal = await principal_store.get_principal(None)
        owner_href = default_principal.principal_path

        kind = ResourceKind.RESOURCE
        etag: str | None = None
        sync_token: str | None = None
        displayname: str | None = None

        custom_props: dict[PropertyTag, str] = {}
        if href.startswith("/principals/"):
            kind = ResourceKind.PRINCIPAL
        elif href == "/":
            kind = ResourceKind.ROOT
        else:
            coll_path = CollectionPath.parse(href)
            segments = [s for s in href.strip("/").split("/") if s]
            if len(segments) <= 1:
                kind = ResourceKind.CALENDAR
                sync_token = await store.get_sync_token(coll_path)
                custom_props = await store.get_properties(coll_path)
                displayname = custom_props.get(
                    PropertyTag(DAV, DavProp.DISPLAYNAME)
                ) or coll_path.path.strip("/")
            else:
                res_path = ResourcePath.parse(href)
                res = await store.get_resource(res_path)
                if not res:
                    raise FileNotFoundError(f"Resource not found: {href}")
                kind = ResourceKind.RESOURCE
                etag = res.etag
                custom_props = await store.get_properties(res_path)

        # 1. Evaluate target itself
        acl_json = await store.get_acl(href)
        ctx = ResourceTarget(
            href=href,
            kind=kind,
            principal=principal,
            etag=etag,
            sync_token=sync_token,
            displayname=displayname,
            custom_properties=custom_props,
            max_resource_size=self.max_resource_size
            if kind == ResourceKind.CALENDAR
            else None,
            acl_json=acl_json,
            owner_href=owner_href,
        )
        responses.append(self._evaluate_target(ctx, query.requested_props))

        # 2. Evaluate children if Depth requires it
        if query.depth > 0 and kind == ResourceKind.CALENDAR:
            coll_path = CollectionPath.parse(href)
            resources = await store.get_resources(coll_path)
            for res in resources:
                if (
                    allowed_child_hrefs is not None
                    and res.href not in allowed_child_hrefs
                ):
                    continue
                child_props = await store.get_properties(res.path)
                child_acl = await store.get_acl(res.path)
                child_ctx = ResourceTarget(
                    href=res.href,
                    kind=ResourceKind.RESOURCE,
                    principal=principal,
                    etag=res.etag,
                    custom_properties=child_props,
                    acl_json=child_acl,
                    owner_href=owner_href,
                )
                responses.append(
                    self._evaluate_target(child_ctx, query.requested_props)
                )

        return WebDavMultiStatus(responses=responses)

    async def evaluate_sync_collection(
        self,
        store: LocalStore,
        collection: CollectionPath,
        query: SyncCollectionQuery,
        *,
        allowed_hrefs: Collection[str] | None = None,
    ) -> ReportMultiStatus:
        """Evaluate collection sync query mapping active resources and tombstones.

        Args:
            store: LocalStore database instance.
            collection: CollectionPath target identifier.
            query: SyncCollectionQuery IR representation of the request.
            allowed_hrefs: Optional collection of resource hrefs the caller may read.

        Returns:
            ReportMultiStatus containing updated/deleted resource statuses and sync token.
        """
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

    async def _resolve_collection_default_tz(
        self, store: LocalStore, collection: CollectionPath
    ) -> tzinfo:
        """Resolve a collection's CALDAV:calendar-timezone property, defaulting to UTC."""
        coll_props = await store.get_properties(collection)
        raw_tz = coll_props.get(PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE))
        if raw_tz:
            try:
                return parse_calendar_timezone(
                    extract_plain_text_property_value(raw_tz)
                )
            except ValueError:
                return UTC
        return UTC

    async def evaluate_calendar_query(
        self,
        store: LocalStore,
        collection: CollectionPath,
        query: CalendarQuery,
        *,
        depth: str,
        allowed_hrefs: Collection[str] | None = None,
    ) -> ReportMultiStatus:
        """Evaluate a calendar-query component filter tree against collection resources.

        Args:
            store: LocalStore database instance.
            collection: CollectionPath target identifier.
            query: CalendarQuery IR representation of the request.
            depth: HTTP Depth header value ("0", "1", or "infinity").
            allowed_hrefs: Optional collection of resource hrefs the caller may read.

        Returns:
            ReportMultiStatus containing matching resources.
        """
        validate_comp_filter(query.comp_filter)
        if depth == "0":
            return ReportMultiStatus(responses=[])

        all_resources = await store.get_resources(collection)
        if allowed_hrefs is not None:
            all_resources = [r for r in all_resources if r.href in allowed_hrefs]
        default_tz = await self._resolve_collection_default_tz(store, collection)

        include_etag = (
            PropertyTag(DAV, DavProp.GETETAG) in query.props if query.props else True
        )
        include_data = PropertyTag(CALDAV, CalDavProp.CALENDAR_DATA) in query.props

        matched = []
        for resource in all_resources:
            if matches_comp_filter(
                resource.ics_data, query.comp_filter, default_tz=default_tz
            ):
                matched.append(
                    ReportResource(
                        href=resource.href,
                        etag=resource.etag,
                        ics_data=resource.ics_data if include_data else None,
                    )
                )

        return ReportMultiStatus(responses=matched, include_etag=include_etag)

    async def evaluate_free_busy_query(
        self,
        store: LocalStore,
        collection: CollectionPath,
        query: FreeBusyQuery,
        *,
        depth: str,
        allowed_hrefs: Collection[str] | None = None,
    ) -> str:
        """Evaluate a CALDAV:free-busy-query REPORT against a collection (RFC 4791 §7.10).

        Args:
            store: LocalStore database instance.
            collection: Target CollectionPath (regular or calendar collection).
            query: FreeBusyQuery IR representation of the request.
            depth: HTTP Depth header value ("0", "1", or "infinity").
            allowed_hrefs: Optional collection of resource hrefs for which the caller holds
                CALDAV:read-free-busy or DAV:read; when set, other resources are excluded.

        Returns:
            Serialized iCalendar VCALENDAR string containing a single VFREEBUSY component.
        """
        if depth == "0":
            return build_free_busy_calendar((), query.time_range)

        resources = await store.get_resources(collection)
        if allowed_hrefs is not None:
            resources = [res for res in resources if res.href in allowed_hrefs]
        default_tz = await self._resolve_collection_default_tz(store, collection)
        return build_free_busy_calendar(
            (res.ics_data for res in resources),
            query.time_range,
            default_tz=default_tz,
        )

    async def evaluate_calendar_multiget(
        self,
        store: LocalStore,
        query: CalendarMultigetQuery,
        collection: CollectionPath | None = None,
        *,
        allowed_hrefs: Collection[str] | None = None,
    ) -> ReportMultiStatus:
        """Resolve specific resource paths for calendar-multiget.

        Args:
            store: LocalStore database instance.
            query: CalendarMultigetQuery IR representation of the request.
            collection: Optional target CollectionPath to scope requested hrefs.
            allowed_hrefs: Optional collection of resource hrefs the caller may read.

        Returns:
            ReportMultiStatus containing resolved resources.
        """
        include_etag = (
            PropertyTag(DAV, DavProp.GETETAG) in query.props if query.props else True
        )
        include_data = PropertyTag(CALDAV, CalDavProp.CALENDAR_DATA) in query.props

        found = []
        missing = []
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

    async def evaluate_principal_search(
        self,
        principal_store: PrincipalStore,
        query: PrincipalSearchQuery,
    ) -> WebDavMultiStatus:
        """Search principals directory matching criteria, mapping to WebDavMultiStatus.

        Args:
            principal_store: PrincipalStore database instance.
            query: PrincipalSearchQuery IR representation of the request.

        Returns:
            WebDavMultiStatus containing status information for matching principals.
        """
        principals = []
        match_terms = [c.match for c in query.criteria if c.match]

        if match_terms:
            for term in match_terms:
                found = await principal_store.search_principals(term)
                for p in found:
                    if p not in principals:
                        principals.append(p)
        else:
            principal = await _safe_get_principal(principal_store, query.user_id)
            if principal:
                principals.append(principal)

        responses = []
        for p in principals:
            ctx = ResourceTarget(
                href=p.principal_path,
                kind=ResourceKind.PRINCIPAL,
                principal=p,
            )
            responses.append(self._evaluate_target(ctx, query.props))

        return WebDavMultiStatus(responses=responses)
