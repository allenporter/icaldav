"""WebDAV / CalDAV property specifications, live resolvers, privilege gating, and pure target evaluation.

RFC References:
    - RFC 4918: WebDAV Core (PROPFIND, Live/Dead Properties)
    - RFC 4791: CalDAV Core (Calendar Properties)
    - RFC 3744: WebDAV Access Control Protocol (Appendix B Privilege Requirements)
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from icaldav.engine.acl import DEFAULT_SUPPORTED_PRIVILEGES, evaluate_privileges
from icaldav.engine.filter import Collation
from icaldav.engine.models import ResourceKind, ResourceTarget
from icaldav.protocol import (
    CALDAV,
    CALENDAR_CONTENT_TYPE,
    CALSERVER,
    ICAL_VERSION,
    CalDavProp,
    CalDavReport,
    CalDavTag,
    CalServerProp,
    ICalComponent,
    decode_supported_calendar_component_set,
)
from icaldav.store.principal import PrincipalInfo
from icaldav.webdav.engine.acl import AccessControlEntry, default_owner_acl
from icaldav.webdav.engine.lock import SUPPORTED_LOCKS
from icaldav.webdav.engine.models import (
    BasePropertyValue,
    PropertyValue,
    PropfindMode,
    PropfindRequest,
    PropstatBlock,
    SpecialPropertyValue,
    WebDavResourceStatus,
)
from icaldav.webdav.protocol import (
    DAV,
    DavPrivilege,
    DavProp,
    DavReport,
    DavTag,
    format_http_date,
    format_rfc3339,
)
from icaldav.webdav.store.types import PropertyTag

type _PropertyResolver = Callable[[ResourceTarget], BasePropertyValue | None]

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_READ_ACL_PRIV = PropertyTag(DAV, DavPrivilege.READ_ACL)
_READ_CUPS_PRIV = PropertyTag(DAV, DavPrivilege.READ_CURRENT_USER_PRIVILEGE_SET)
_SUPPORTED_COMPONENT_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)


@dataclass(frozen=True)
class PropertySpec:
    """Metadata and optional live resolver for a WebDAV/CalDAV property."""

    resolver: _PropertyResolver | None = None
    include_in_allprop: bool = True
    protected: bool = False
    collection_only: bool = False
    read_privilege: PropertyTag = _READ_PRIV


DEFAULT_SUPPORTED_COMPONENTS = (
    ICalComponent.VEVENT,
    ICalComponent.VTODO,
    ICalComponent.VJOURNAL,
)
DEFAULT_SUPPORTED_CALENDAR_DATA: tuple[tuple[str, str], ...] = (
    (CALENDAR_CONTENT_TYPE, ICAL_VERSION),
)
# RFC 4791 §7.5: "default" is a client alias for i;ascii-casemap, not an advertised collation.
SUPPORTED_COLLATIONS: tuple[str, ...] = (Collation.ASCII_CASEMAP, Collation.OCTET)

_RESOURCETYPE_BY_KIND: dict[ResourceKind, tuple[str, ...]] = {
    ResourceKind.PRINCIPAL: (DavTag.COLLECTION, DavProp.PRINCIPAL),
    ResourceKind.COLLECTION: (DavTag.COLLECTION,),
    ResourceKind.ROOT: (DavTag.COLLECTION,),
    ResourceKind.CALENDAR: (DavTag.COLLECTION, CalDavTag.CALENDAR),
}

# DAV:sync-collection is advertised only on calendars because root/principal targets
# do not define DAV:sync-token (RFC 6578 §4).
_BASE_REPORTS: tuple[PropertyTag, ...] = (
    PropertyTag(DAV, DavReport.EXPAND_PROPERTY),
    PropertyTag(DAV, DavReport.ACL_PRINCIPAL_PROP_SET),
    PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
)

_REGULAR_COLLECTION_REPORTS: tuple[PropertyTag, ...] = (
    *_BASE_REPORTS,
    PropertyTag(DAV, DavReport.PRINCIPAL_MATCH),
    PropertyTag(DAV, DavReport.PRINCIPAL_SEARCH_PROPERTY_SET),
    PropertyTag(CALDAV, CalDavReport.FREE_BUSY_QUERY),
)

_RESOURCE_REPORTS: tuple[PropertyTag, ...] = (
    PropertyTag(DAV, DavReport.EXPAND_PROPERTY),
    PropertyTag(DAV, DavReport.ACL_PRINCIPAL_PROP_SET),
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
            decode_supported_calendar_component_set(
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
    PropertyTag(DAV, DavProp.CREATIONDATE): PropertySpec(
        resolver=lambda ctx: (
            format_rfc3339(ctx.created_at) if ctx.created_at is not None else None
        ),
        protected=True,
    ),
    PropertyTag(DAV, DavProp.GETCONTENTLENGTH): PropertySpec(
        resolver=lambda ctx: (
            str(ctx.content_length) if ctx.content_length is not None else None
        ),
        protected=True,
    ),
    PropertyTag(DAV, DavProp.GETCONTENTTYPE): PropertySpec(
        resolver=lambda ctx: ctx.content_type or None,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL): PropertySpec(
        resolver=lambda ctx: ctx.current_user_principal,
        include_in_allprop=False,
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
        val = resolve_single_prop(ctx, tag)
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


def resolve_single_prop(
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
        val = resolve_single_prop(ctx, tag)
        if val is not None:
            ok_props[tag] = val
        else:
            err_props[tag] = None
    return ok_props, err_props


def evaluate_target(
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

    return WebDavResourceStatus(
        href=ctx.href,
        propstats=_build_propstat_blocks(ok_props, forbidden_props, err_props),
    )


def _build_propstat_blocks(
    ok_props: Mapping[PropertyTag, PropertyValue | None],
    forbidden_props: Mapping[PropertyTag, PropertyValue | None],
    err_props: Mapping[PropertyTag, PropertyValue | None],
) -> list[PropstatBlock]:
    """Pack evaluated 200/403/404 property maps into non-empty `PropstatBlock`s."""
    blocks: list[PropstatBlock] = []
    if ok_props:
        blocks.append(PropstatBlock(status_code=200, properties=ok_props))
    if forbidden_props:
        blocks.append(PropstatBlock(status_code=403, properties=forbidden_props))
    if err_props:
        blocks.append(PropstatBlock(status_code=404, properties=err_props))
    return blocks


def evaluate_resource_properties(
    ctx: ResourceTarget,
    requested_props: Sequence[PropertyTag],
    *,
    overrides: Mapping[PropertyTag, PropertyValue] | None = None,
    caller_known: bool | None = None,
) -> WebDavResourceStatus:
    """Evaluate deduplicated explicit properties on `ctx`, preferring `overrides` over live/dead lookups.

    When `caller_known` is provided, properties whose `read_privilege` exceeds `DAV:read`
    are checked against the caller's privileges on `ctx` and placed in a `403 Forbidden`
    `PropstatBlock` if unauthorized.
    """
    ok_props: dict[PropertyTag, PropertyValue] = {}
    forbidden_props: dict[PropertyTag, PropertyValue | None] = {}
    err_props: dict[PropertyTag, PropertyValue | None] = {}
    granted: set[PropertyTag] | None = None
    for tag in dict.fromkeys(requested_props):
        if caller_known is not None:
            allowed, granted = _is_restricted_prop_permitted(
                PROPERTY_SPECS.get(tag), granted, ctx, caller_known=caller_known
            )
            if not allowed:
                forbidden_props[tag] = None
                continue
        val = (
            overrides[tag]
            if overrides is not None and tag in overrides
            else resolve_single_prop(ctx, tag)
        )
        if val is not None:
            ok_props[tag] = val
        else:
            err_props[tag] = None

    return WebDavResourceStatus(
        href=ctx.href,
        propstats=_build_propstat_blocks(ok_props, forbidden_props, err_props),
    )
