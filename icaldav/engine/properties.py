"""WebDAV / CalDAV property resolution, PROPFIND, DAV:expand-property, and principal-property-search evaluation.

RFC References:
    - RFC 4918: WebDAV Core (PROPFIND)
    - RFC 3253 Section 3.8: DAV:expand-property REPORT
    - RFC 4791: CalDAV Core
    - RFC 3744: WebDAV Access Control Protocol
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import SplitResult, unquote

from icaldav.engine.acl import (
    DEFAULT_SUPPORTED_PRIVILEGES,
    AccessControlEntry,
    default_owner_acl,
    deserialize_acl,
    evaluate_privileges,
    normalized_origin,
    parse_safe_href,
)
from icaldav.engine.filter import Collation
from icaldav.engine.lock import SUPPORTED_LOCKS
from icaldav.engine.models import (
    BasePropertyValue,
    ExpandedPropertyValue,
    ExpandPropertyQuery,
    PrincipalSearchQuery,
    PropertyExpandSpec,
    PropertyValue,
    PropfindMode,
    PropfindQuery,
    PropfindRequest,
    PropstatBlock,
    ResourceKind,
    ResourceTarget,
    SearchCriteria,
    SpecialPropertyValue,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.store.principal import PrincipalInfo, PrincipalStore
from icaldav.store.types import (
    CalendarResource,
    CollectionKind,
    CollectionPath,
    LocalStore,
    LockRecord,
    PropertyTag,
    ResourcePath,
)
from icaldav.xml.codec import format_http_date
from icaldav.xml.namespaces import (
    CALDAV,
    CALSERVER,
    DAV,
    CalDavProp,
    CalDavReport,
    CalServerProp,
    DavPrivilege,
    DavProp,
    DavReport,
)
from icaldav.xml.propfind import extract_property_hrefs
from icaldav.xml.proppatch import parse_supported_calendar_component_set

type _PropertyResolver = Callable[[ResourceTarget], BasePropertyValue | None]

MAX_EXPAND_PROPERTY_EXPANSIONS = 1024
"""Maximum total href expansion occurrences evaluated in a single DAV:expand-property REPORT."""

RESERVED_TOP_LEVEL_SEGMENTS: frozenset[str] = frozenset({"principals", ".well-known"})
PRINCIPALS_COLLECTION_PATH = CollectionPath(path="/principals")


def is_direct_child_collection(coll: CollectionPath) -> bool:
    """Return True when `coll` is a valid non-reserved direct child of `/`."""
    canonical = coll.canonical
    if not canonical.startswith("/") or canonical == "/":
        return False
    segments = canonical[1:].split("/")
    if len(segments) != 1:
        return False
    seg = segments[0]
    return (
        bool(seg) and seg not in (".", "..") and seg not in RESERVED_TOP_LEVEL_SEGMENTS
    )


async def list_root_child_collections(store: LocalStore) -> list[CollectionPath]:
    """Return sorted direct child collections of `/` plus the virtual `/principals` collection."""
    return sorted(
        [
            *[
                coll
                for coll in await store.list_collections()
                if is_direct_child_collection(coll)
            ],
            PRINCIPALS_COLLECTION_PATH,
        ],
        key=lambda c: c.canonical,
    )


_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_READ_ACL_PRIV = PropertyTag(DAV, DavPrivilege.READ_ACL)
_READ_CUPS_PRIV = PropertyTag(DAV, DavPrivilege.READ_CURRENT_USER_PRIVILEGE_SET)
_SUPPORTED_COMPONENT_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)
_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)
_EMAIL_TAG = PropertyTag(DAV, "email")
_CALENDAR_USER_ADDRESS_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET
)
_SEARCHABLE_PRINCIPAL_PROPS = frozenset(
    {_DISPLAYNAME_TAG, _EMAIL_TAG, _CALENDAR_USER_ADDRESS_SET_TAG}
)


@dataclass(frozen=True)
class PropertySpec:
    """Metadata and optional live resolver for a WebDAV/CalDAV property."""

    resolver: _PropertyResolver | None = None
    include_in_allprop: bool = True
    protected: bool = False
    collection_only: bool = False
    read_privilege: PropertyTag = _READ_PRIV


class ExpandLimitError(ValueError):
    """Raised when a DAV:expand-property REPORT exceeds the expansion occurrence budget."""


DEFAULT_SUPPORTED_COMPONENTS = ("VEVENT", "VTODO", "VJOURNAL")
DEFAULT_SUPPORTED_CALENDAR_DATA: tuple[tuple[str, str], ...] = (
    ("text/calendar", "2.0"),
)
# RFC 4791 §7.5: "default" is a client alias for i;ascii-casemap, not an advertised collation.
SUPPORTED_COLLATIONS: tuple[str, ...] = (Collation.ASCII_CASEMAP, Collation.OCTET)

_RESOURCETYPE_BY_KIND: dict[ResourceKind, tuple[str, ...]] = {
    ResourceKind.PRINCIPAL: ("collection", "principal"),
    ResourceKind.COLLECTION: ("collection",),
    ResourceKind.ROOT: ("collection",),
    ResourceKind.CALENDAR: ("collection", "calendar"),
}

# DAV:sync-collection is advertised only on calendars because root/principal targets
# do not define DAV:sync-token (RFC 6578 §4).
_BASE_REPORTS: tuple[PropertyTag, ...] = (
    PropertyTag(DAV, DavReport.EXPAND_PROPERTY),
    PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
)

_REGULAR_COLLECTION_REPORTS: tuple[PropertyTag, ...] = (
    *_BASE_REPORTS,
    PropertyTag(CALDAV, CalDavReport.FREE_BUSY_QUERY),
)

_RESOURCE_REPORTS: tuple[PropertyTag, ...] = (
    PropertyTag(DAV, DavReport.EXPAND_PROPERTY),
    PropertyTag(CALDAV, CalDavReport.CALENDAR_QUERY),
    PropertyTag(CALDAV, CalDavReport.CALENDAR_MULTIGET),
)

_CALENDAR_REPORTS: tuple[PropertyTag, ...] = (
    *_REGULAR_COLLECTION_REPORTS,
    PropertyTag(DAV, DavReport.SYNC_COLLECTION),
    PropertyTag(CALDAV, CalDavReport.CALENDAR_QUERY),
    PropertyTag(CALDAV, CalDavReport.CALENDAR_MULTIGET),
)


def _principal_subject(ctx: ResourceTarget) -> PrincipalInfo | None:
    """Return target principal metadata for principal resources, or caller principal otherwise."""
    if ctx.kind == ResourceKind.PRINCIPAL:
        return ctx.target_principal
    return ctx.principal


def _parse_acl(raw: str | None) -> tuple[AccessControlEntry, ...] | None:
    """Deserialize optional ACL JSON into an immutable tuple, preserving empty ACLs."""
    return tuple(deserialize_acl(raw)) if raw is not None else None


def _resolve_owner(
    ctx: ResourceTarget,
) -> str | Literal[SpecialPropertyValue.EMPTY_HREF]:
    return ctx.owner_href if ctx.owner_href else SpecialPropertyValue.EMPTY_HREF


def _resolve_acl(ctx: ResourceTarget) -> list[AccessControlEntry]:
    if ctx.acl is not None:
        return list(ctx.acl)
    return default_owner_acl(ctx.owner_href or None)


def _resolve_current_user_privilege_set(ctx: ResourceTarget) -> list[PropertyTag]:
    aces = ctx.acl if ctx.acl is not None else default_owner_acl(ctx.owner_href or None)
    return evaluate_privileges(
        aces,
        current_principal_href=ctx.principal_path,
        principal_groups=ctx.principal_groups,
        owner_href=ctx.owner_href or None,
        resource_href=ctx.href,
    )


def _resolve_supported_report_set(ctx: ResourceTarget) -> list[PropertyTag] | None:
    if ctx.kind == ResourceKind.CALENDAR:
        return list(_CALENDAR_REPORTS)
    if ctx.kind in (ResourceKind.ROOT, ResourceKind.COLLECTION):
        return list(_REGULAR_COLLECTION_REPORTS)
    if ctx.kind == ResourceKind.PRINCIPAL:
        return list(_BASE_REPORTS)
    if ctx.kind == ResourceKind.RESOURCE:
        return list(_RESOURCE_REPORTS)
    return None


def _resolve_displayname(ctx: ResourceTarget) -> str | None:
    if ctx.kind == ResourceKind.ROOT:
        return "root"
    if ctx.kind == ResourceKind.PRINCIPAL:
        return ctx.target_principal.display_name if ctx.target_principal else None
    if ctx.kind in (ResourceKind.CALENDAR, ResourceKind.COLLECTION) and ctx.displayname:
        return ctx.displayname
    return None


def _resolve_principal_url(ctx: ResourceTarget) -> str | None:
    subject = _principal_subject(ctx)
    return subject.principal_path if subject else None


def _resolve_alternate_uri_set(ctx: ResourceTarget) -> list[str] | None:
    if ctx.kind != ResourceKind.PRINCIPAL or ctx.target_principal is None:
        return None
    return list(ctx.target_principal.alternate_uris)


def _resolve_group_member_set(ctx: ResourceTarget) -> list[str] | None:
    if ctx.kind != ResourceKind.PRINCIPAL or ctx.target_principal is None:
        return None
    return list(ctx.target_group_members)


def _resolve_group_membership(ctx: ResourceTarget) -> list[str] | None:
    if ctx.kind != ResourceKind.PRINCIPAL or ctx.target_principal is None:
        return None
    return list(ctx.target_group_membership)


def _resolve_calendar_home_set(ctx: ResourceTarget) -> str | None:
    subject = _principal_subject(ctx)
    return subject.calendar_home_path if subject else None


def _resolve_calendar_user_address_set(ctx: ResourceTarget) -> str | None:
    subject = _principal_subject(ctx)
    return subject.email if subject else None


def _resolve_supported_calendar_component_set(ctx: ResourceTarget) -> list[str] | None:
    if ctx.kind != ResourceKind.CALENDAR:
        return None
    if ctx.custom_properties and _SUPPORTED_COMPONENT_SET_TAG in ctx.custom_properties:
        return list(
            parse_supported_calendar_component_set(
                ctx.custom_properties[_SUPPORTED_COMPONENT_SET_TAG]
            )
        )
    return list(DEFAULT_SUPPORTED_COMPONENTS)


PROPERTY_SPECS: dict[PropertyTag, PropertySpec] = {
    PropertyTag(DAV, DavProp.RESOURCETYPE): PropertySpec(
        resolver=lambda ctx: list(_RESOURCETYPE_BY_KIND.get(ctx.kind, ())),
        protected=True,
    ),
    PropertyTag(DAV, DavProp.GETETAG): PropertySpec(
        resolver=lambda ctx: ctx.etag,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.GETLASTMODIFIED): PropertySpec(
        resolver=lambda ctx: (
            format_http_date(ctx.last_modified)
            if ctx.last_modified is not None
            else None
        ),
        protected=True,
    ),
    PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL): PropertySpec(
        resolver=lambda ctx: ctx.current_user_principal,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.PRINCIPAL_URL): PropertySpec(
        resolver=_resolve_principal_url,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.ALTERNATE_URI_SET): PropertySpec(
        resolver=_resolve_alternate_uri_set,
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.GROUP_MEMBER_SET): PropertySpec(
        resolver=_resolve_group_member_set,
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.GROUP_MEMBERSHIP): PropertySpec(
        resolver=_resolve_group_membership,
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.OWNER): PropertySpec(
        resolver=_resolve_owner,
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.GROUP): PropertySpec(
        resolver=lambda _ctx: SpecialPropertyValue.EMPTY_HREF,
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.SUPPORTED_PRIVILEGE_SET): PropertySpec(
        resolver=lambda _ctx: list(DEFAULT_SUPPORTED_PRIVILEGES),
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.CURRENT_USER_PRIVILEGE_SET): PropertySpec(
        resolver=_resolve_current_user_privilege_set,
        include_in_allprop=False,
        protected=True,
        read_privilege=_READ_CUPS_PRIV,
    ),
    PropertyTag(DAV, DavProp.ACL): PropertySpec(
        resolver=_resolve_acl,
        include_in_allprop=False,
        protected=True,
        read_privilege=_READ_ACL_PRIV,
    ),
    PropertyTag(DAV, DavProp.ACL_RESTRICTIONS): PropertySpec(
        resolver=lambda _ctx: [],
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.INHERITED_ACL_SET): PropertySpec(
        resolver=lambda _ctx: [],
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.PRINCIPAL_COLLECTION_SET): PropertySpec(
        resolver=lambda _ctx: ["/principals/"],
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.SUPPORTED_REPORT_SET): PropertySpec(
        resolver=_resolve_supported_report_set,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.SYNC_TOKEN): PropertySpec(
        resolver=lambda ctx: ctx.sync_token,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.SUPPORTEDLOCK): PropertySpec(
        resolver=lambda _ctx: list(SUPPORTED_LOCKS),
        protected=True,
    ),
    PropertyTag(DAV, DavProp.LOCKDISCOVERY): PropertySpec(
        resolver=lambda ctx: list(ctx.active_locks),
        protected=True,
    ),
    PropertyTag(DAV, DavProp.DISPLAYNAME): PropertySpec(
        resolver=_resolve_displayname,
    ),
    PropertyTag(CALDAV, CalDavProp.CALENDAR_HOME_SET): PropertySpec(
        resolver=_resolve_calendar_home_set,
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET): PropertySpec(
        resolver=_resolve_calendar_user_address_set,
        protected=True,
    ),
    PropertyTag(CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET): PropertySpec(
        resolver=_resolve_supported_calendar_component_set,
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(CALDAV, CalDavProp.SUPPORTED_CALENDAR_DATA): PropertySpec(
        resolver=lambda ctx: (
            list(DEFAULT_SUPPORTED_CALENDAR_DATA)
            if ctx.kind == ResourceKind.CALENDAR
            else None
        ),
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(CALDAV, CalDavProp.MAX_RESOURCE_SIZE): PropertySpec(
        resolver=lambda ctx: (
            str(ctx.max_resource_size)
            if ctx.kind == ResourceKind.CALENDAR and ctx.max_resource_size is not None
            else None
        ),
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(CALDAV, CalDavProp.SUPPORTED_COLLATION_SET): PropertySpec(
        resolver=lambda ctx: (
            list(SUPPORTED_COLLATIONS)
            if ctx.kind in (ResourceKind.CALENDAR, ResourceKind.RESOURCE)
            else None
        ),
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(CALSERVER, CalServerProp.GETCTAG): PropertySpec(
        resolver=lambda ctx: (
            f'"ctag-{ctx.sync_token or "default"}"'
            if ctx.kind == ResourceKind.CALENDAR
            else None
        ),
        protected=True,
    ),
    PropertyTag(CALDAV, CalDavProp.CALENDAR_DESCRIPTION): PropertySpec(
        include_in_allprop=False,
        collection_only=True,
    ),
    PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE): PropertySpec(
        include_in_allprop=False,
        collection_only=True,
    ),
}


def _granted_privileges_for_target(
    ctx: ResourceTarget, *, caller_known: bool
) -> set[PropertyTag]:
    """Return effective privileges for the caller on `ctx` (fail-closed if unknown)."""
    if not caller_known:
        return set()
    aces = ctx.acl if ctx.acl is not None else default_owner_acl(ctx.owner_href or None)
    return set(
        evaluate_privileges(
            aces,
            current_principal_href=ctx.principal_path,
            principal_groups=ctx.principal_groups,
            owner_href=ctx.owner_href or None,
            resource_href=ctx.href,
        )
    )


def _is_restricted_prop_permitted(
    spec: PropertySpec | None,
    granted: set[PropertyTag] | None,
    ctx: ResourceTarget,
    *,
    caller_known: bool,
) -> tuple[bool, set[PropertyTag] | None]:
    """Gate non-`DAV:read` properties lazily; `DAV:read` is enforced by the handler."""
    if spec is None or spec.read_privilege == _READ_PRIV:
        return True, granted
    if granted is None:
        granted = _granted_privileges_for_target(ctx, caller_known=caller_known)
    return spec.read_privilege in granted, granted


def _resolve_propnames(
    ctx: ResourceTarget, *, caller_known: bool
) -> dict[PropertyTag, PropertyValue | None]:
    """List names of all defined live and dead properties without values (RFC 4918 §9.1)."""
    propnames: dict[PropertyTag, PropertyValue | None] = {}
    granted: set[PropertyTag] | None = None
    for tag, spec in PROPERTY_SPECS.items():
        if spec.resolver is None:
            continue
        allowed, granted = _is_restricted_prop_permitted(
            spec, granted, ctx, caller_known=caller_known
        )
        if allowed and spec.resolver(ctx) is not None:
            propnames[tag] = SpecialPropertyValue.NAME_ONLY
    if ctx.custom_properties:
        for tag in ctx.custom_properties:
            if tag in propnames:
                continue
            allowed, granted = _is_restricted_prop_permitted(
                PROPERTY_SPECS.get(tag), granted, ctx, caller_known=caller_known
            )
            if allowed:
                propnames[tag] = SpecialPropertyValue.NAME_ONLY
    return propnames


def _collect_allprop_values(ctx: ResourceTarget) -> dict[PropertyTag, PropertyValue]:
    """Collect standard live and dead properties included in `DAV:allprop`."""
    ok_props: dict[PropertyTag, PropertyValue] = {}
    for tag, spec in PROPERTY_SPECS.items():
        if not spec.include_in_allprop or spec.resolver is None:
            continue
        val = spec.resolver(ctx)
        if val is not None:
            ok_props[tag] = val
    if ctx.custom_properties:
        for tag, custom_val in ctx.custom_properties.items():
            spec = PROPERTY_SPECS.get(tag)
            if tag not in ok_props and (spec is None or spec.include_in_allprop):
                ok_props[tag] = custom_val
    return ok_props


def _resolve_all_props(
    ctx: ResourceTarget,
    include_props: Sequence[PropertyTag],
    *,
    caller_known: bool,
) -> tuple[
    dict[PropertyTag, PropertyValue],
    dict[PropertyTag, PropertyValue | None],
    dict[PropertyTag, PropertyValue | None],
]:
    ok_props = _collect_allprop_values(ctx)
    forbidden_props: dict[PropertyTag, PropertyValue | None] = {}
    err_props: dict[PropertyTag, PropertyValue | None] = {}
    granted: set[PropertyTag] | None = None
    for tag in include_props:
        if tag in ok_props:
            continue
        allowed, granted = _is_restricted_prop_permitted(
            PROPERTY_SPECS.get(tag), granted, ctx, caller_known=caller_known
        )
        if not allowed:
            forbidden_props[tag] = None
            continue
        val = _resolve_single_prop(ctx, tag)
        if val is not None:
            ok_props[tag] = val
        else:
            err_props[tag] = None
    return ok_props, forbidden_props, err_props


def required_privilege_for_prop(tag: PropertyTag) -> PropertyTag:
    """Return the RFC 3744 Appendix B privilege required to read `tag`."""
    spec = PROPERTY_SPECS.get(tag)
    return spec.read_privilege if spec is not None else _READ_PRIV


def required_privileges_for_props(
    requested_props: Sequence[PropertyTag] | None,
) -> tuple[PropertyTag, ...]:
    """Return RFC 3744 Appendix B privileges required to read `requested_props`."""
    if not requested_props:
        return (_READ_PRIV,)
    required: list[PropertyTag] = []
    for tag in requested_props:
        priv = required_privilege_for_prop(tag)
        if priv not in required:
            required.append(priv)
    return tuple(required)


def required_privileges_for_propfind(
    request: PropfindRequest,
) -> tuple[PropertyTag, ...]:
    """Return RFC 3744 Appendix B privileges required on the target for a PROPFIND request."""
    if request.mode == PropfindMode.PROPNAME:
        # Restricted properties are omitted from propname results rather than failing with 403.
        return (_READ_PRIV,)
    if request.mode == PropfindMode.ALLPROP:
        extra = tuple(
            priv
            for priv in required_privileges_for_props(request.props)
            if priv != _READ_PRIV
        )
        return (_READ_PRIV, *extra)
    return required_privileges_for_props(request.props)


def _resolve_single_prop(
    ctx: ResourceTarget, tag: PropertyTag
) -> BasePropertyValue | None:
    """Resolve one property tag against live resolvers or stored dead properties."""
    spec = PROPERTY_SPECS.get(tag)
    if spec is not None and spec.resolver is not None:
        val = spec.resolver(ctx)
        if val is not None:
            return val
    if ctx.custom_properties and tag in ctx.custom_properties:
        return ctx.custom_properties[tag]
    return None


def _resolve_explicit_props(
    ctx: ResourceTarget,
    requested_props: Sequence[PropertyTag],
) -> tuple[dict[PropertyTag, PropertyValue], dict[PropertyTag, PropertyValue | None]]:
    ok_props: dict[PropertyTag, PropertyValue] = {}
    err_props: dict[PropertyTag, PropertyValue | None] = {}
    for tag in requested_props:
        val = _resolve_single_prop(ctx, tag)
        if val is not None:
            ok_props[tag] = val
        else:
            err_props[tag] = None
    return ok_props, err_props


def _evaluate_target(
    ctx: ResourceTarget,
    request: PropfindRequest,
    *,
    caller_known: bool,
) -> WebDavResourceStatus:
    """Evaluate properties of a target resource context, returning a structured status block."""
    ok_props: Mapping[PropertyTag, PropertyValue | None]
    forbidden_props: dict[PropertyTag, PropertyValue | None] = {}
    err_props: dict[PropertyTag, PropertyValue | None] = {}
    if request.mode == PropfindMode.PROPNAME:
        ok_props = _resolve_propnames(ctx, caller_known=caller_known)
    elif request.mode == PropfindMode.ALLPROP:
        ok_props, forbidden_props, err_props = _resolve_all_props(
            ctx, request.props, caller_known=caller_known
        )
    else:
        ok_props, err_props = _resolve_explicit_props(ctx, request.props)

    blocks = []
    if ok_props:
        blocks.append(PropstatBlock(status_code=200, properties=ok_props))
    if forbidden_props:
        blocks.append(PropstatBlock(status_code=403, properties=forbidden_props))
    if err_props:
        blocks.append(PropstatBlock(status_code=404, properties=err_props))

    return WebDavResourceStatus(href=ctx.href, propstats=blocks)


def evaluate_resource_properties(
    ctx: ResourceTarget,
    requested_props: Sequence[PropertyTag],
    *,
    overrides: Mapping[PropertyTag, PropertyValue] | None = None,
) -> WebDavResourceStatus:
    """Evaluate deduplicated explicit properties on `ctx`, preferring `overrides` over live/dead lookups."""
    ok_props: dict[PropertyTag, PropertyValue] = {}
    err_props: dict[PropertyTag, PropertyValue | None] = {}
    for tag in dict.fromkeys(requested_props):
        if overrides is not None and tag in overrides:
            ok_props[tag] = overrides[tag]
            continue
        val = _resolve_single_prop(ctx, tag)
        if val is not None:
            ok_props[tag] = val
        else:
            err_props[tag] = None

    blocks: list[PropstatBlock] = []
    if ok_props:
        blocks.append(PropstatBlock(status_code=200, properties=ok_props))
    if err_props:
        blocks.append(PropstatBlock(status_code=404, properties=err_props))
    return WebDavResourceStatus(href=ctx.href, propstats=blocks)


async def load_calendar_resource_target(
    store: LocalStore,
    res: CalendarResource,
    *,
    caller: PrincipalInfo | None,
    owner_href: str | None,
    include_props: bool,
    include_acl: bool,
    include_locks: bool,
    principal_groups: frozenset[str] = frozenset(),
) -> ResourceTarget:
    """Load requested store metadata for a calendar object resource into a ResourceTarget."""
    custom_props = await store.get_properties(res.path) if include_props else None
    acl = _parse_acl(await store.get_acl(res.path)) if include_acl else None
    active_locks = (
        tuple(await store.get_locks_in_scope(res.path)) if include_locks else ()
    )
    return ResourceTarget(
        href=res.href,
        kind=ResourceKind.RESOURCE,
        principal=caller,
        etag=res.etag,
        last_modified=res.last_modified,
        custom_properties=custom_props,
        acl=acl,
        owner_href=owner_href,
        active_locks=active_locks,
        principal_groups=principal_groups,
    )


async def resolve_caller_principal_and_groups(
    principal_store: PrincipalStore, user_id: str | None
) -> tuple[bool, PrincipalInfo | None, frozenset[str]]:
    """Return `(is_known, principal, recursive_group_hrefs)` from one read snapshot."""
    if not user_id or not user_id.strip():
        return True, None, frozenset()
    async with principal_store.transaction(write=False):
        try:
            principal = await principal_store.get_principal(user_id)
        except KeyError:
            return False, None, frozenset()
        groups = await principal_store.get_recursive_group_membership(
            principal.principal_path
        )
    return True, principal, groups


async def _build_collection_target(
    store: LocalStore,
    coll_path: CollectionPath,
    display_href: str,
    *,
    coll_kind: CollectionKind,
    caller: PrincipalInfo | None,
    principal_groups: frozenset[str],
    owner_href: str | None,
    max_resource_size: int | None,
    acl: tuple[AccessControlEntry, ...] | None,
    active_locks: tuple[LockRecord, ...],
) -> ResourceTarget:
    """Load metadata for an existing single-segment collection."""
    is_ordinary = coll_kind == CollectionKind.COLLECTION
    custom_props = await store.get_properties(coll_path)
    return ResourceTarget(
        href=display_href,
        kind=ResourceKind.COLLECTION if is_ordinary else ResourceKind.CALENDAR,
        principal=caller,
        sync_token=None if is_ordinary else await store.get_sync_token(coll_path),
        displayname=custom_props.get(PropertyTag(DAV, DavProp.DISPLAYNAME))
        or coll_path.path.strip("/"),
        custom_properties=custom_props,
        max_resource_size=None if is_ordinary else max_resource_size,
        acl=acl,
        owner_href=owner_href,
        active_locks=active_locks,
        principal_groups=principal_groups,
    )


async def _load_resource_target(
    store: LocalStore,
    principal_store: PrincipalStore,
    display_href: str,
    canonical_href: str,
    *,
    caller: PrincipalInfo | None,
    principal_groups: frozenset[str],
    owner_href: str | None,
    max_resource_size: int | None,
    acl: tuple[AccessControlEntry, ...] | None,
    include_locks: bool,
    include_group_members: bool,
    include_group_membership: bool,
) -> ResourceTarget | None:
    """Classify and load a target resource, returning None when unmapped."""
    active_locks = (
        tuple(await store.get_locks_in_scope(canonical_href)) if include_locks else ()
    )
    if canonical_href == "/":
        return ResourceTarget(
            href=display_href,
            kind=ResourceKind.ROOT,
            principal=caller,
            acl=acl,
            owner_href=owner_href,
            active_locks=active_locks,
            principal_groups=principal_groups,
        )
    if canonical_href == "/principals/":
        return ResourceTarget(
            href=display_href,
            kind=ResourceKind.COLLECTION,
            principal=caller,
            acl=acl,
            owner_href=owner_href,
            active_locks=active_locks,
            principal_groups=principal_groups,
        )
    if canonical_href.startswith("/principals/"):
        target_p = await principal_store.get_principal_by_path(canonical_href)
        if target_p is None:
            return None
        group_members = (
            tuple(await principal_store.get_group_members(target_p.principal_path))
            if include_group_members
            else ()
        )
        group_membership = (
            tuple(await principal_store.get_group_membership(target_p.principal_path))
            if include_group_membership
            else ()
        )
        return ResourceTarget(
            href=display_href,
            kind=ResourceKind.PRINCIPAL,
            principal=caller,
            target_principal=target_p,
            acl=acl,
            owner_href=owner_href,
            active_locks=active_locks,
            principal_groups=principal_groups,
            target_group_members=group_members,
            target_group_membership=group_membership,
        )
    segments = [s for s in canonical_href.strip("/").split("/") if s]
    if len(segments) == 1:
        coll_path = CollectionPath.parse(canonical_href)
        coll_kind = await store.get_collection_kind(coll_path)
        if coll_kind is None:
            return None
        return await _build_collection_target(
            store,
            coll_path,
            display_href,
            coll_kind=coll_kind,
            caller=caller,
            principal_groups=principal_groups,
            owner_href=owner_href,
            max_resource_size=max_resource_size,
            acl=acl,
            active_locks=active_locks,
        )
    res_path = ResourcePath.parse(canonical_href)
    res = await store.get_resource(res_path)
    if res is None:
        return None
    return ResourceTarget(
        href=display_href,
        kind=ResourceKind.RESOURCE,
        principal=caller,
        etag=res.etag,
        last_modified=res.last_modified,
        custom_properties=await store.get_properties(res_path),
        acl=acl,
        owner_href=owner_href,
        active_locks=active_locks,
        principal_groups=principal_groups,
    )


_LOCKDISCOVERY_TAG = PropertyTag(DAV, DavProp.LOCKDISCOVERY)
_GROUP_MEMBER_SET_TAG = PropertyTag(DAV, DavProp.GROUP_MEMBER_SET)
_GROUP_MEMBERSHIP_TAG = PropertyTag(DAV, DavProp.GROUP_MEMBERSHIP)


async def _build_target_context(
    store: LocalStore,
    principal_store: PrincipalStore,
    href: str,
    principal: PrincipalInfo | None,
    principal_groups: frozenset[str],
    owner_href: str | None,
    max_resource_size: int | None,
    *,
    include_locks: bool,
    include_acl: bool,
    include_group_members: bool,
    include_group_membership: bool,
) -> ResourceTarget:
    """Classify `href` and load its store metadata into a ResourceTarget."""
    canonical_href = _canonicalize_local_path(href)
    if canonical_href is None:
        raise FileNotFoundError(f"Resource not found: {href}")
    acl = _parse_acl(await store.get_acl(canonical_href)) if include_acl else None
    target = await _load_resource_target(
        store,
        principal_store,
        href,
        canonical_href,
        caller=principal,
        principal_groups=principal_groups,
        owner_href=owner_href,
        max_resource_size=max_resource_size,
        acl=acl,
        include_locks=include_locks,
        include_group_members=include_group_members,
        include_group_membership=include_group_membership,
    )
    if target is None:
        raise FileNotFoundError(f"Resource not found: {href}")
    return target


def _is_enumerable_root_collection(coll: CollectionPath) -> bool:
    """Allow valid top-level collections plus the virtual `/principals` collection."""
    return coll == PRINCIPALS_COLLECTION_PATH or is_direct_child_collection(coll)


async def _load_root_child_target(
    store: LocalStore,
    coll: CollectionPath,
    *,
    principal: PrincipalInfo | None,
    principal_groups: frozenset[str],
    owner_href: str | None,
    max_resource_size: int | None,
    include_locks: bool,
    include_acl: bool,
) -> ResourceTarget | None:
    """Load target metadata for one direct child collection of `/`."""
    child_href = f"{coll.canonical}/"
    if coll == PRINCIPALS_COLLECTION_PATH:
        child_acl = _parse_acl(await store.get_acl(coll)) if include_acl else None
        child_locks = (
            tuple(await store.get_locks_in_scope(coll)) if include_locks else ()
        )
        return ResourceTarget(
            href=child_href,
            kind=ResourceKind.COLLECTION,
            principal=principal,
            acl=child_acl,
            owner_href=owner_href,
            active_locks=child_locks,
            principal_groups=principal_groups,
        )
    # Check existence before fetching ACL/locks so stale caller-supplied paths skip extra reads.
    coll_kind = await store.get_collection_kind(coll)
    if coll_kind is None:
        return None
    # Pass CollectionPath directly to avoid yarl.URL percent-decoding or `?` truncation.
    child_acl = _parse_acl(await store.get_acl(coll)) if include_acl else None
    child_locks = tuple(await store.get_locks_in_scope(coll)) if include_locks else ()
    return await _build_collection_target(
        store,
        coll,
        child_href,
        coll_kind=coll_kind,
        caller=principal,
        principal_groups=principal_groups,
        owner_href=owner_href,
        max_resource_size=max_resource_size,
        acl=child_acl,
        active_locks=child_locks,
    )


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
        else [c for c in collections if _is_enumerable_root_collection(c)]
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
        child_ctx = await _load_root_child_target(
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
            results.append(_evaluate_target(child_ctx, req, caller_known=caller_known))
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
            ctx = await _build_target_context(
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
        _evaluate_target(ctx, req, caller_known=caller_known)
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
            responses.append(
                _evaluate_target(child_ctx, req, caller_known=caller_known)
            )

    return WebDavMultiStatus(responses=responses)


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


async def evaluate_principal_search(
    principal_store: PrincipalStore,
    query: PrincipalSearchQuery,
    *,
    owner_href: str | None = None,
) -> WebDavMultiStatus:
    """Search principals matching all criteria (RFC 3744 §9.4 logical AND)."""
    principals: list[PrincipalInfo] = []
    responses: list[WebDavResourceStatus] = []
    search_request = PropfindRequest(mode=PropfindMode.PROP, props=tuple(query.props))
    async with principal_store.transaction(write=False):
        _, caller, caller_groups = await resolve_caller_principal_and_groups(
            principal_store, query.user_id
        )
        if not query.criteria:
            if caller is not None:
                principals.append(caller)
        else:
            active_criteria = _parse_search_criteria(query.criteria)
            if active_criteria:
                # SQLite search_principals uses ASCII-only COLLATE NOCASE, so non-ASCII
                # case-folding depends on rows returned by the store query.
                candidates: list[PrincipalInfo] | None = None
                for criterion in active_criteria:
                    found = [
                        p
                        for p in await principal_store.search_principals(
                            criterion.match
                        )
                        if _matches_criterion(p, criterion)
                    ]
                    if candidates is None:
                        candidates = found
                    else:
                        matched_paths = {p.principal_path for p in found}
                        candidates = [
                            p for p in candidates if p.principal_path in matched_paths
                        ]
                    if not candidates:
                        break
                principals = candidates or []

        include_group_members = _GROUP_MEMBER_SET_TAG in query.props
        include_group_membership = _GROUP_MEMBERSHIP_TAG in query.props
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
                _evaluate_target(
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


def _is_same_origin_url(
    parsed: SplitResult, origin: tuple[str, str, int] | None
) -> bool:
    """Return True when `parsed` matches `origin` with default HTTP/HTTPS port normalization."""
    if origin is None or not parsed.netloc or not parsed.hostname:
        return False
    return normalized_origin(parsed.scheme, parsed.hostname, parsed.port) == origin


def _canonicalize_local_path(raw_path: str) -> str | None:
    """Reject dot-segments/encoded slashes and normalize a local URI path."""
    segments: list[str] = []
    for seg in raw_path.split("/"):
        if not seg:
            continue
        decoded = unquote(seg)
        if (
            decoded in (".", "..")
            or "/" in decoded
            or "\\" in decoded
            or any(ord(c) < 0x20 or ord(c) >= 0x7F for c in decoded)
        ):
            return None
        segments.append(decoded)
    if not segments:
        return "/"
    if segments[0] == "principals" or len(segments) == 1:
        return f"/{'/'.join(segments)}/"
    return f"/{'/'.join(segments)}"


def _resolve_local_href(raw: str, origin: tuple[str, str, int] | None) -> str | None:
    """Resolve a path-absolute or same-origin URL to a canonical local path, or None."""
    parsed = parse_safe_href(raw)
    if parsed is None:
        return None
    if parsed.scheme:
        if not _is_same_origin_url(parsed, origin):
            return None
    elif parsed.netloc or not parsed.path.startswith("/"):
        return None
    return _canonicalize_local_path(parsed.path)


@dataclass
class _ExpandState:
    """Per-request caches and expansion counter for `evaluate_expand_property`."""

    store: LocalStore
    principal_store: PrincipalStore
    caller_known: bool
    caller: PrincipalInfo | None
    caller_groups: frozenset[str]
    owner_href: str | None
    max_resource_size: int | None
    origin: tuple[str, str, int] | None
    include_locks: bool = False
    include_group_members: bool = False
    include_group_membership: bool = False
    expansions: int = 0
    acl_cache: dict[str, tuple[AccessControlEntry, ...] | None] = field(
        default_factory=dict
    )
    priv_cache: dict[str, set[PropertyTag]] = field(default_factory=dict)
    target_cache: dict[str, ResourceTarget | None] = field(default_factory=dict)

    async def get_acl(
        self, canonical_href: str
    ) -> tuple[AccessControlEntry, ...] | None:
        """Return cached deserialized ACL entries for `canonical_href`."""
        if canonical_href not in self.acl_cache:
            self.acl_cache[canonical_href] = _parse_acl(
                await self.store.get_acl(canonical_href)
            )
        return self.acl_cache[canonical_href]

    async def granted_privileges(self, canonical_href: str) -> set[PropertyTag]:
        """Return cached effective privileges for the caller on `canonical_href`."""
        if not self.caller_known:
            return set()
        cached = self.priv_cache.get(canonical_href)
        if cached is not None:
            return cached
        parsed_acl = await self.get_acl(canonical_href)
        aces = (
            parsed_acl if parsed_acl is not None else default_owner_acl(self.owner_href)
        )
        granted = set(
            evaluate_privileges(
                aces,
                current_principal_href=(
                    self.caller.principal_path if self.caller else None
                ),
                principal_groups=self.caller_groups,
                owner_href=self.owner_href,
                resource_href=canonical_href,
            )
        )
        self.priv_cache[canonical_href] = granted
        return granted

    async def load_target(self, canonical_href: str) -> ResourceTarget | None:
        """Load and cache target metadata for `canonical_href`, or None if unmapped."""
        if canonical_href in self.target_cache:
            return self.target_cache[canonical_href]
        acl = await self.get_acl(canonical_href)
        target = await _load_resource_target(
            self.store,
            self.principal_store,
            canonical_href,
            canonical_href,
            caller=self.caller,
            principal_groups=self.caller_groups,
            owner_href=self.owner_href,
            max_resource_size=self.max_resource_size,
            acl=acl,
            include_locks=self.include_locks,
            include_group_members=self.include_group_members,
            include_group_membership=self.include_group_membership,
        )
        self.target_cache[canonical_href] = target
        return target

    def consume_expansion(self) -> None:
        """Increment total rendered href expansions and raise on budget overflow."""
        self.expansions += 1
        if self.expansions > MAX_EXPAND_PROPERTY_EXPANSIONS:
            raise ExpandLimitError(
                f"DAV:expand-property exceeded limit of {MAX_EXPAND_PROPERTY_EXPANSIONS} expansions"
            )


def _partition_specs_by_privilege(
    specs: Sequence[PropertyExpandSpec],
    granted: set[PropertyTag],
) -> tuple[list[PropertyExpandSpec], dict[PropertyTag, PropertyValue | None]]:
    """Split requested specs into permitted specs and 403-denied placeholder tags."""
    permitted: list[PropertyExpandSpec] = []
    forbidden: dict[PropertyTag, PropertyValue | None] = {}
    for spec in specs:
        if required_privilege_for_prop(spec.tag) in granted:
            permitted.append(spec)
        else:
            forbidden[spec.tag] = None
    return permitted, forbidden


def _build_expand_propstats(
    ok_props: dict[PropertyTag, PropertyValue],
    err_props: dict[PropertyTag, PropertyValue | None],
    forbidden_props: dict[PropertyTag, PropertyValue | None],
    specs: Sequence[PropertyExpandSpec],
) -> list[PropstatBlock]:
    """Assemble RFC 4918 propstat blocks, emitting an empty 200 propstat for empty requests."""
    blocks: list[PropstatBlock] = []
    if ok_props or (not specs and not err_props and not forbidden_props):
        blocks.append(PropstatBlock(status_code=200, properties=ok_props))
    if forbidden_props:
        blocks.append(PropstatBlock(status_code=403, properties=forbidden_props))
    if err_props:
        blocks.append(PropstatBlock(status_code=404, properties=err_props))
    return blocks


async def _expand_property_value(
    state: _ExpandState,
    source_canonical: str,
    spec: PropertyExpandSpec,
    raw_val: BasePropertyValue,
    ancestors: frozenset[tuple[str, PropertyTag]],
) -> PropertyValue:
    """Recursively expand leaf `<DAV:href>` values inside `raw_val` per `spec.children`."""
    if not spec.children:
        return raw_val
    edge = (source_canonical, spec.tag)
    # Keying on (source_href, prop_tag) skips cyclic re-traversal while keeping
    # finite 1-hop self-references (e.g. principal-URL -> displayname) expanded.
    if edge in ancestors:
        return raw_val
    next_ancestors = ancestors | {edge}
    expanded_map: dict[str, WebDavResourceStatus] = {}
    for raw_href in extract_property_hrefs(spec.tag, raw_val):
        target_href = _resolve_local_href(raw_href, state.origin)
        if target_href is None:
            continue
        state.consume_expansion()
        expanded_map[raw_href] = await _evaluate_expanded_href(
            state, raw_href, target_href, spec.children, next_ancestors
        )
    if not expanded_map:
        return raw_val
    return ExpandedPropertyValue(raw_value=raw_val, expanded_hrefs=expanded_map)


async def _evaluate_expanded_href(
    state: _ExpandState,
    display_href: str,
    canonical_href: str,
    specs: Sequence[PropertyExpandSpec],
    ancestors: frozenset[tuple[str, PropertyTag]],
) -> WebDavResourceStatus:
    """Check privileges before existence for an expanded target href and evaluate `specs`."""
    granted = await state.granted_privileges(canonical_href)
    permitted, forbidden = _partition_specs_by_privilege(specs, granted)
    if not permitted:
        return WebDavResourceStatus(href=display_href, status_code=403)
    target = await state.load_target(canonical_href)
    if target is None:
        return WebDavResourceStatus(href=display_href, status_code=404)
    return await _evaluate_expand_target(
        state, display_href, canonical_href, target, permitted, forbidden, ancestors
    )


async def _evaluate_expand_target(
    state: _ExpandState,
    display_href: str,
    canonical_href: str,
    target: ResourceTarget,
    permitted_specs: Sequence[PropertyExpandSpec],
    forbidden_props: dict[PropertyTag, PropertyValue | None],
    ancestors: frozenset[tuple[str, PropertyTag]],
) -> WebDavResourceStatus:
    """Resolve permitted property specs on `target` and package 200/403/404 propstats."""
    ok_props: dict[PropertyTag, PropertyValue] = {}
    err_props: dict[PropertyTag, PropertyValue | None] = {}
    for spec in permitted_specs:
        raw_val = _resolve_single_prop(target, spec.tag)
        if raw_val is None:
            err_props[spec.tag] = None
            continue
        ok_props[spec.tag] = await _expand_property_value(
            state, canonical_href, spec, raw_val, ancestors
        )
    blocks = _build_expand_propstats(
        ok_props, err_props, forbidden_props, permitted_specs
    )
    return WebDavResourceStatus(href=display_href, propstats=blocks)


async def _evaluate_expand_member(
    state: _ExpandState,
    res: CalendarResource,
    specs: Sequence[PropertyExpandSpec],
    required_privs: tuple[PropertyTag, ...],
) -> WebDavResourceStatus | None:
    """Evaluate `specs` on a collection member if the caller holds all `required_privs`."""
    granted = await state.granted_privileges(res.href)
    if not all(priv in granted for priv in required_privs):
        return None
    child_locks = (
        tuple(await state.store.get_locks_in_scope(res.path))
        if state.include_locks
        else ()
    )
    child_ctx = ResourceTarget(
        href=res.href,
        kind=ResourceKind.RESOURCE,
        principal=state.caller,
        etag=res.etag,
        last_modified=res.last_modified,
        custom_properties=await state.store.get_properties(res.path),
        acl=await state.get_acl(res.href),
        owner_href=state.owner_href,
        active_locks=child_locks,
        principal_groups=state.caller_groups,
    )
    return await _evaluate_expand_target(
        state, res.href, res.href, child_ctx, specs, {}, frozenset()
    )


def _specs_contain_tag(
    specs: Sequence[PropertyExpandSpec], target_tag: PropertyTag
) -> bool:
    """Return True if `target_tag` appears anywhere in the expand-property tree."""
    return any(
        spec.tag == target_tag or _specs_contain_tag(spec.children, target_tag)
        for spec in specs
    )


async def evaluate_expand_property(
    store: LocalStore,
    principal_store: PrincipalStore,
    query: ExpandPropertyQuery,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
    origin: tuple[str, str, int] | None = None,
    resources: Sequence[CalendarResource] | None = None,
) -> WebDavMultiStatus:
    """Evaluate an RFC 3253 §3.8 `DAV:expand-property` REPORT with per-target ACL checks."""
    canonical_href = _canonicalize_local_path(query.href)
    if canonical_href is None:
        raise FileNotFoundError(f"Resource not found: {query.href}")

    # Lock order is always store -> principal_store to prevent AB-BA deadlocks with handlers.
    async with store.transaction(write=False):
        async with principal_store.transaction(write=False):
            (
                caller_known,
                caller,
                caller_groups,
            ) = await resolve_caller_principal_and_groups(
                principal_store, query.user_id
            )
            state = _ExpandState(
                store=store,
                principal_store=principal_store,
                caller_known=caller_known,
                caller=caller,
                caller_groups=caller_groups,
                owner_href=owner_href,
                max_resource_size=max_resource_size,
                origin=origin,
                include_locks=_specs_contain_tag(query.properties, _LOCKDISCOVERY_TAG),
                include_group_members=_specs_contain_tag(
                    query.properties, _GROUP_MEMBER_SET_TAG
                ),
                include_group_membership=_specs_contain_tag(
                    query.properties, _GROUP_MEMBERSHIP_TAG
                ),
            )
            top_granted = await state.granted_privileges(canonical_href)
            if not query.properties and _READ_PRIV not in top_granted:
                return WebDavMultiStatus(
                    responses=[WebDavResourceStatus(href=query.href, status_code=403)]
                )
            permitted, forbidden = _partition_specs_by_privilege(
                query.properties, top_granted
            )
            if query.properties and not permitted:
                return WebDavMultiStatus(
                    responses=[
                        WebDavResourceStatus(
                            href=query.href,
                            propstats=[
                                PropstatBlock(status_code=403, properties=forbidden)
                            ],
                        )
                    ]
                )

            target = await state.load_target(canonical_href)
            if target is None:
                raise FileNotFoundError(f"Resource not found: {query.href}")

            responses = [
                await _evaluate_expand_target(
                    state,
                    query.href,
                    canonical_href,
                    target,
                    permitted,
                    forbidden,
                    frozenset(),
                )
            ]

            if query.depth > 0 and target.kind == ResourceKind.CALENDAR:
                child_list = (
                    await store.get_resources(CollectionPath.parse(canonical_href))
                    if resources is None
                    else resources
                )
                required_privs = required_privileges_for_props(
                    [s.tag for s in query.properties]
                )
                for res in child_list:
                    entry = await _evaluate_expand_member(
                        state, res, query.properties, required_privs
                    )
                    if entry is not None:
                        responses.append(entry)

    return WebDavMultiStatus(responses=responses)
