"""WebDAV / CalDAV property resolution, PROPFIND, and principal-property-search evaluation.

RFC References:
    - RFC 4918: WebDAV Core (PROPFIND)
    - RFC 4791: CalDAV Core
    - RFC 3744: WebDAV Access Control Protocol
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Sequence

from icaldav.engine.acl import (
    DEFAULT_SUPPORTED_PRIVILEGES,
    AccessControlEntry,
    default_owner_acl,
    deserialize_acl,
    evaluate_privileges,
)
from icaldav.engine.lock import SUPPORTED_LOCKS
from icaldav.engine.models import (
    PrincipalSearchQuery,
    PropertyValue,
    PropfindQuery,
    PropstatBlock,
    ResourceKind,
    ResourceTarget,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.store.principal import PrincipalInfo, PrincipalStore
from icaldav.store.types import (
    CalendarResource,
    CollectionPath,
    LocalStore,
    PropertyTag,
    ResourcePath,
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

type _PropertyResolver = Callable[[ResourceTarget], PropertyValue | None]

_RESOURCETYPE_BY_KIND: dict[ResourceKind, tuple[str, ...]] = {
    ResourceKind.PRINCIPAL: ("collection", "principal"),
    ResourceKind.ROOT: ("collection",),
    ResourceKind.CALENDAR: ("collection", "calendar"),
}

# DAV:expand-property is omitted until implemented; DAV:sync-collection is advertised
# only on calendars because root/principal targets do not define DAV:sync-token (RFC 6578 §4).
_BASE_REPORTS: tuple[PropertyTag, ...] = (
    PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
)

_CALENDAR_REPORTS: tuple[PropertyTag, ...] = (
    *_BASE_REPORTS,
    PropertyTag(DAV, DavReport.SYNC_COLLECTION),
    PropertyTag(CALDAV, CalDavReport.CALENDAR_QUERY),
    PropertyTag(CALDAV, CalDavReport.CALENDAR_MULTIGET),
    PropertyTag(CALDAV, CalDavReport.FREE_BUSY_QUERY),
)


def _resolve_owner(ctx: ResourceTarget) -> str:
    if ctx.owner_href is not None:
        return ctx.owner_href
    return ctx.current_user_principal


def _resolve_acl(ctx: ResourceTarget) -> list[AccessControlEntry]:
    if ctx.acl_json is not None:
        return deserialize_acl(ctx.acl_json)
    return default_owner_acl(_resolve_owner(ctx) or None)


def _resolve_current_user_privilege_set(ctx: ResourceTarget) -> list[PropertyTag]:
    return evaluate_privileges(
        _resolve_acl(ctx),
        current_principal_href=ctx.principal_path,
        owner_href=_resolve_owner(ctx) or None,
        resource_href=ctx.href,
    )


def _resolve_supported_report_set(ctx: ResourceTarget) -> list[PropertyTag] | None:
    if ctx.kind == ResourceKind.CALENDAR:
        return list(_CALENDAR_REPORTS)
    if ctx.kind in (ResourceKind.ROOT, ResourceKind.PRINCIPAL):
        return list(_BASE_REPORTS)
    return None


def _resolve_displayname(ctx: ResourceTarget) -> str | None:
    if ctx.kind == ResourceKind.ROOT:
        return "root"
    if ctx.kind == ResourceKind.PRINCIPAL and ctx.principal:
        return ctx.principal.display_name
    if ctx.kind == ResourceKind.CALENDAR and ctx.displayname:
        return ctx.displayname
    return None


RESOLVER_REGISTRY: dict[PropertyTag, _PropertyResolver] = {
    PropertyTag(DAV, DavProp.RESOURCETYPE): lambda ctx: list(
        _RESOURCETYPE_BY_KIND.get(ctx.kind, ())
    ),
    PropertyTag(DAV, DavProp.GETETAG): lambda ctx: ctx.etag,
    PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL): lambda ctx: (
        ctx.current_user_principal
    ),
    PropertyTag(DAV, DavProp.PRINCIPAL_URL): lambda ctx: ctx.principal_path,
    PropertyTag(DAV, DavProp.OWNER): _resolve_owner,
    PropertyTag(DAV, DavProp.GROUP): lambda _ctx: "",
    PropertyTag(DAV, DavProp.SUPPORTED_PRIVILEGE_SET): lambda _ctx: list(
        DEFAULT_SUPPORTED_PRIVILEGES
    ),
    PropertyTag(
        DAV, DavProp.CURRENT_USER_PRIVILEGE_SET
    ): _resolve_current_user_privilege_set,
    PropertyTag(DAV, DavProp.ACL): _resolve_acl,
    PropertyTag(DAV, DavProp.ACL_RESTRICTIONS): lambda _ctx: [],
    PropertyTag(DAV, DavProp.INHERITED_ACL_SET): lambda _ctx: [],
    PropertyTag(DAV, DavProp.PRINCIPAL_COLLECTION_SET): lambda _ctx: ["/principals/"],
    PropertyTag(DAV, DavProp.SUPPORTED_REPORT_SET): _resolve_supported_report_set,
    PropertyTag(DAV, DavProp.SYNC_TOKEN): lambda ctx: ctx.sync_token,
    PropertyTag(DAV, DavProp.SUPPORTEDLOCK): lambda _ctx: list(SUPPORTED_LOCKS),
    PropertyTag(DAV, DavProp.LOCKDISCOVERY): lambda ctx: list(ctx.active_locks),
    PropertyTag(DAV, DavProp.DISPLAYNAME): _resolve_displayname,
    PropertyTag(CALDAV, CalDavProp.CALENDAR_HOME_SET): (
        lambda ctx: ctx.principal.calendar_home_path if ctx.principal else None
    ),
    PropertyTag(CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET): (
        lambda ctx: ctx.principal.email if ctx.principal else None
    ),
    PropertyTag(CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET): (
        lambda ctx: (
            list(DEFAULT_SUPPORTED_COMPONENTS)
            if ctx.kind == ResourceKind.CALENDAR
            else None
        )
    ),
    PropertyTag(CALDAV, CalDavProp.MAX_RESOURCE_SIZE): (
        lambda ctx: (
            str(ctx.max_resource_size)
            if ctx.kind == ResourceKind.CALENDAR and ctx.max_resource_size is not None
            else None
        )
    ),
    PropertyTag(CALSERVER, CalServerProp.GETCTAG): (
        lambda ctx: (
            f'"ctag-{ctx.sync_token or "default"}"'
            if ctx.kind == ResourceKind.CALENDAR
            else None
        )
    ),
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


def _resolve_all_props(ctx: ResourceTarget) -> dict[PropertyTag, PropertyValue]:
    ok_props: dict[PropertyTag, PropertyValue] = {}
    for tag, resolver in RESOLVER_REGISTRY.items():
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
) -> tuple[dict[PropertyTag, PropertyValue], dict[PropertyTag, PropertyValue]]:
    ok_props: dict[PropertyTag, PropertyValue] = {}
    err_props: dict[PropertyTag, PropertyValue] = {}
    for tag in requested_props:
        resolver = RESOLVER_REGISTRY.get(tag)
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


def _evaluate_target(
    ctx: ResourceTarget,
    requested_props: list[PropertyTag] | None,
) -> WebDavResourceStatus:
    """Evaluate properties of a target resource context, returning a structured status block."""
    if requested_props is None:
        ok_props = _resolve_all_props(ctx)
        err_props: dict[PropertyTag, PropertyValue] = {}
    else:
        ok_props, err_props = _resolve_explicit_props(ctx, requested_props)

    blocks = []
    if ok_props:
        blocks.append(PropstatBlock(status_code=200, properties=ok_props))
    if err_props:
        blocks.append(PropstatBlock(status_code=404, properties=err_props))

    return WebDavResourceStatus(href=ctx.href, propstats=blocks)


async def _safe_get_principal(
    principal_store: PrincipalStore, user_id: str | None
) -> PrincipalInfo | None:
    """Look up `user_id` in `principal_store`, returning None if unauthenticated or unregistered."""
    if not user_id or not user_id.strip():
        return None
    try:
        return await principal_store.get_principal(user_id)
    except KeyError:
        return None


_LOCKDISCOVERY_TAG = PropertyTag(DAV, DavProp.LOCKDISCOVERY)


async def _build_target_context(
    store: LocalStore,
    href: str,
    principal: PrincipalInfo | None,
    owner_href: str,
    max_resource_size: int | None,
    *,
    include_locks: bool,
) -> ResourceTarget:
    """Classify `href` and load its store metadata into a ResourceTarget."""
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
        segments = [s for s in href.strip("/").split("/") if s]
        if len(segments) <= 1:
            coll_path = CollectionPath.parse(href)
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
            etag = res.etag
            custom_props = await store.get_properties(res_path)

    acl_json = await store.get_acl(href)
    active_locks = tuple(await store.get_locks_in_scope(href)) if include_locks else ()
    return ResourceTarget(
        href=href,
        kind=kind,
        principal=principal,
        etag=etag,
        sync_token=sync_token,
        displayname=displayname,
        custom_properties=custom_props,
        max_resource_size=max_resource_size if kind == ResourceKind.CALENDAR else None,
        acl_json=acl_json,
        owner_href=owner_href,
        active_locks=active_locks,
    )


async def evaluate_propfind(
    store: LocalStore,
    principal_store: PrincipalStore,
    query: PropfindQuery,
    *,
    max_resource_size: int | None = None,
    allowed_child_hrefs: Collection[str] | None = None,
    resources: Sequence[CalendarResource] | None = None,
) -> WebDavMultiStatus:
    """Perform a logical WebDAV PROPFIND query against the storage layer."""
    principal = await _safe_get_principal(principal_store, query.user_id)
    default_principal = await principal_store.get_principal(None)
    owner_href = default_principal.principal_path

    include_locks = (
        query.requested_props is None or _LOCKDISCOVERY_TAG in query.requested_props
    )
    ctx = await _build_target_context(
        store,
        query.href,
        principal,
        owner_href,
        max_resource_size,
        include_locks=include_locks,
    )
    responses: list[WebDavResourceStatus] = [
        _evaluate_target(ctx, query.requested_props)
    ]

    if query.depth > 0 and ctx.kind == ResourceKind.CALENDAR:
        child_list = (
            await store.get_resources(CollectionPath.parse(query.href))
            if resources is None
            else resources
        )
        for res in child_list:
            if allowed_child_hrefs is not None and res.href not in allowed_child_hrefs:
                continue
            child_props = await store.get_properties(res.path)
            child_acl = await store.get_acl(res.path)
            child_locks = (
                tuple(await store.get_locks_in_scope(res.path)) if include_locks else ()
            )
            child_ctx = ResourceTarget(
                href=res.href,
                kind=ResourceKind.RESOURCE,
                principal=principal,
                etag=res.etag,
                custom_properties=child_props,
                acl_json=child_acl,
                owner_href=owner_href,
                active_locks=child_locks,
            )
            responses.append(_evaluate_target(child_ctx, query.requested_props))

    return WebDavMultiStatus(responses=responses)


async def evaluate_principal_search(
    principal_store: PrincipalStore,
    query: PrincipalSearchQuery,
) -> WebDavMultiStatus:
    """Search principals directory matching criteria, mapping to WebDavMultiStatus."""
    principals: list[PrincipalInfo] = []
    match_terms = [c.match for c in query.criteria if c.match]

    if match_terms:
        for term in match_terms:
            for found_p in await principal_store.search_principals(term):
                if found_p not in principals:
                    principals.append(found_p)
    else:
        principal = await _safe_get_principal(principal_store, query.user_id)
        if principal:
            principals.append(principal)

    responses = [
        _evaluate_target(
            ResourceTarget(
                href=p.principal_path,
                kind=ResourceKind.PRINCIPAL,
                principal=p,
            ),
            query.props,
        )
        for p in principals
    ]
    return WebDavMultiStatus(responses=responses)
