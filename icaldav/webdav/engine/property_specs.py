"""WebDAV live property specifications, evaluation, and PROPPATCH validation.

RFC References:
    - RFC 4918: WebDAV Core (PROPFIND, PROPPATCH, Live/Dead Properties).
    - RFC 3744: WebDAV Access Control Protocol (Appendix B Privilege Requirements).
    - RFC 6578: WebDAV Collection Synchronization (DAV:sync-token).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Literal

from icaldav.webdav.engine.acl import (
    WEBDAV_NON_ABSTRACT_PRIVILEGES,
    WEBDAV_SUPPORTED_PRIVILEGES,
    AccessControlEntry,
    default_owner_acl,
    evaluate_privileges,
)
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
from icaldav.webdav.engine.principals import WebDavPrincipal
from icaldav.webdav.protocol import (
    DAV,
    DavPrivilege,
    DavProp,
    DavReport,
    format_http_date,
    format_rfc3339,
)
from icaldav.webdav.store.types import LockRecord, PropertyTag

type PropertyResolver = Callable[[WebDavResourceTarget], BasePropertyValue | None]

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_READ_ACL_PRIV = PropertyTag(DAV, DavPrivilege.READ_ACL)
_READ_CUPS_PRIV = PropertyTag(DAV, DavPrivilege.READ_CURRENT_USER_PRIVILEGE_SET)


class WebDavResourceKind(StrEnum):
    """Resource kinds understood by the generic WebDAV property engine."""

    ROOT = "root"
    COLLECTION = "collection"
    RESOURCE = "resource"
    PRINCIPAL = "principal"


@dataclass(frozen=True)
class WebDavResourceTarget:
    """Transport-agnostic metadata snapshot used to evaluate WebDAV live properties."""

    href: str
    kind: WebDavResourceKind
    etag: str | None = None
    content_type: str | None = None
    content_length: int | None = None
    created_at: datetime | None = None
    last_modified: datetime | None = None
    displayname: str | None = None
    custom_properties: Mapping[PropertyTag, str] | None = None
    active_locks: tuple[LockRecord, ...] = ()
    locks_enabled: bool = False
    acl_enabled: bool = False
    acl: tuple[AccessControlEntry, ...] | None = None
    sync_token: str | None = None
    owner_href: str | None = None
    caller_principal: WebDavPrincipal | None = None
    caller_groups: frozenset[str] = frozenset()
    target_principal: WebDavPrincipal | None = None
    target_group_members: tuple[str, ...] = ()
    target_group_membership: tuple[str, ...] = ()
    principal_collection_set: tuple[str, ...] = ()
    supported_reports: tuple[PropertyTag, ...] = ()
    collection_kind: str | None = None


@dataclass(frozen=True)
class PropertySpec:
    """Metadata and optional live resolver for a WebDAV property."""

    resolver: PropertyResolver | None = None
    include_in_allprop: bool = True
    protected: bool = False
    collection_only: bool = False
    read_privilege: PropertyTag = _READ_PRIV


_BASE_RESOURCETYPES: dict[WebDavResourceKind, tuple[str, ...]] = {
    WebDavResourceKind.ROOT: ("collection",),
    WebDavResourceKind.COLLECTION: ("collection",),
    WebDavResourceKind.PRINCIPAL: ("collection", "principal"),
    WebDavResourceKind.RESOURCE: (),
}


def _resolve_resourcetype(ctx: WebDavResourceTarget) -> list[str]:
    base = list(_BASE_RESOURCETYPES.get(ctx.kind, ()))
    if ctx.collection_kind and ctx.collection_kind not in base:
        base.append(ctx.collection_kind)
    return base


def _resolve_displayname(ctx: WebDavResourceTarget) -> str | None:
    if ctx.kind == WebDavResourceKind.ROOT:
        return "root"
    if ctx.kind == WebDavResourceKind.PRINCIPAL:
        return ctx.target_principal.display_name if ctx.target_principal else None
    if ctx.kind == WebDavResourceKind.COLLECTION and ctx.displayname:
        return ctx.displayname
    return None


def _resolve_owner(
    ctx: WebDavResourceTarget,
) -> str | Literal[SpecialPropertyValue.EMPTY_HREF] | None:
    if not ctx.acl_enabled:
        return None
    return ctx.owner_href if ctx.owner_href else SpecialPropertyValue.EMPTY_HREF


def _resolve_acl(ctx: WebDavResourceTarget) -> list[AccessControlEntry] | None:
    if not ctx.acl_enabled:
        return None
    if ctx.acl is not None:
        return list(ctx.acl)
    return default_owner_acl(ctx.owner_href)


def _resolve_cups(ctx: WebDavResourceTarget) -> list[PropertyTag] | None:
    if not ctx.acl_enabled:
        return None
    aces = ctx.acl if ctx.acl is not None else default_owner_acl(ctx.owner_href)
    return evaluate_privileges(
        aces,
        current_principal_href=(
            ctx.caller_principal.principal_path if ctx.caller_principal else None
        ),
        principal_groups=ctx.caller_groups,
        owner_href=ctx.owner_href,
        resource_href=ctx.href,
    )


def _resolve_current_user_principal(
    ctx: WebDavResourceTarget,
) -> str | Literal[SpecialPropertyValue.UNAUTHENTICATED] | None:
    if not ctx.principal_collection_set:
        return None
    if ctx.caller_principal is not None:
        return ctx.caller_principal.principal_path
    return SpecialPropertyValue.UNAUTHENTICATED


def _resolve_principal_url(ctx: WebDavResourceTarget) -> str | None:
    subject = (
        ctx.target_principal
        if ctx.kind == WebDavResourceKind.PRINCIPAL
        else ctx.caller_principal
    )
    return subject.principal_path if subject is not None else None


def _resolve_supported_report_set(
    ctx: WebDavResourceTarget,
) -> list[PropertyTag] | None:
    return list(ctx.supported_reports) if ctx.supported_reports else None


def _resolve_acl_prop[T](value: T, ctx: WebDavResourceTarget) -> T | None:
    return value if ctx.acl_enabled else None


WEBDAV_PROPERTY_SPECS: dict[PropertyTag, PropertySpec] = {
    PropertyTag(DAV, DavProp.RESOURCETYPE): PropertySpec(
        resolver=_resolve_resourcetype,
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
    PropertyTag(DAV, DavProp.DISPLAYNAME): PropertySpec(
        resolver=_resolve_displayname,
    ),
    PropertyTag(DAV, DavProp.SUPPORTEDLOCK): PropertySpec(
        resolver=lambda ctx: list(SUPPORTED_LOCKS) if ctx.locks_enabled else None,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.LOCKDISCOVERY): PropertySpec(
        resolver=lambda ctx: list(ctx.active_locks) if ctx.locks_enabled else None,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.SYNC_TOKEN): PropertySpec(
        resolver=lambda ctx: ctx.sync_token,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.SUPPORTED_REPORT_SET): PropertySpec(
        resolver=_resolve_supported_report_set,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL): PropertySpec(
        resolver=_resolve_current_user_principal,
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.PRINCIPAL_URL): PropertySpec(
        resolver=_resolve_principal_url,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.ALTERNATE_URI_SET): PropertySpec(
        resolver=lambda ctx: (
            list(ctx.target_principal.alternate_uris)
            if ctx.kind == WebDavResourceKind.PRINCIPAL
            and ctx.target_principal is not None
            else None
        ),
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.GROUP_MEMBER_SET): PropertySpec(
        resolver=lambda ctx: (
            list(ctx.target_group_members)
            if ctx.kind == WebDavResourceKind.PRINCIPAL
            and ctx.target_principal is not None
            else None
        ),
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.GROUP_MEMBERSHIP): PropertySpec(
        resolver=lambda ctx: (
            list(ctx.target_group_membership)
            if ctx.kind == WebDavResourceKind.PRINCIPAL
            and ctx.target_principal is not None
            else None
        ),
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.OWNER): PropertySpec(
        resolver=_resolve_owner,
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.GROUP): PropertySpec(
        resolver=lambda ctx: _resolve_acl_prop(SpecialPropertyValue.EMPTY_HREF, ctx),
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.SUPPORTED_PRIVILEGE_SET): PropertySpec(
        resolver=lambda ctx: _resolve_acl_prop(list(WEBDAV_SUPPORTED_PRIVILEGES), ctx),
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.CURRENT_USER_PRIVILEGE_SET): PropertySpec(
        resolver=_resolve_cups,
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
        resolver=lambda ctx: _resolve_acl_prop([], ctx),
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.INHERITED_ACL_SET): PropertySpec(
        resolver=lambda ctx: _resolve_acl_prop([], ctx),
        include_in_allprop=False,
        protected=True,
    ),
    PropertyTag(DAV, DavProp.PRINCIPAL_COLLECTION_SET): PropertySpec(
        resolver=lambda ctx: (
            list(ctx.principal_collection_set) if ctx.principal_collection_set else None
        ),
        include_in_allprop=False,
        protected=True,
    ),
}

WEBDAV_PRINCIPAL_REPORTS: tuple[PropertyTag, ...] = (
    PropertyTag(DAV, DavReport.ACL_PRINCIPAL_PROP_SET),
    PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
)
WEBDAV_COLLECTION_PRINCIPAL_REPORTS: tuple[PropertyTag, ...] = (
    *WEBDAV_PRINCIPAL_REPORTS,
    PropertyTag(DAV, DavReport.PRINCIPAL_MATCH),
    PropertyTag(DAV, DavReport.PRINCIPAL_SEARCH_PROPERTY_SET),
)


def merge_property_specs(
    extra_specs: Mapping[PropertyTag, PropertySpec] | None = None,
) -> Mapping[PropertyTag, PropertySpec]:
    """Return `WEBDAV_PROPERTY_SPECS` merged with optional extension overrides."""
    if not extra_specs:
        return WEBDAV_PROPERTY_SPECS
    return {**WEBDAV_PROPERTY_SPECS, **extra_specs}


def protected_property_tags(
    specs: Mapping[PropertyTag, PropertySpec],
    *,
    is_collection: bool,
) -> frozenset[PropertyTag]:
    """Return property tags that cannot be modified via PROPPATCH on this target kind."""
    return frozenset(
        tag
        for tag, spec in specs.items()
        if spec.protected or (not is_collection and spec.collection_only)
    )


def validate_webdav_proppatch(
    set_props: Mapping[PropertyTag, str],
    remove_props: Sequence[PropertyTag],
    specs: Mapping[PropertyTag, PropertySpec],
    *,
    is_collection: bool,
    extra_protected: frozenset[PropertyTag] = frozenset(),
) -> tuple[list[PropertyTag], dict[PropertyTag, int]]:
    """Validate PROPPATCH property updates against protected live properties."""
    protected = (
        protected_property_tags(specs, is_collection=is_collection) | extra_protected
    )
    ok_props: list[PropertyTag] = []
    failed_props: dict[PropertyTag, int] = {}
    for tag in list(set_props.keys()) + list(remove_props):
        if tag in protected:
            failed_props[tag] = 403
        else:
            ok_props.append(tag)
    return ok_props, failed_props


def required_privilege_for_prop(
    tag: PropertyTag,
    specs: Mapping[PropertyTag, PropertySpec],
) -> PropertyTag:
    """Return the RFC 3744 Appendix B privilege required to read `tag`."""
    spec = specs.get(tag)
    return spec.read_privilege if spec is not None else _READ_PRIV


def required_privileges_for_props(
    requested_props: Sequence[PropertyTag] | None,
    specs: Mapping[PropertyTag, PropertySpec],
) -> tuple[PropertyTag, ...]:
    """Return unique RFC 3744 privileges required to read `requested_props`."""
    if not requested_props:
        return (_READ_PRIV,)
    required: list[PropertyTag] = []
    for tag in requested_props:
        priv = required_privilege_for_prop(tag, specs)
        if priv not in required:
            required.append(priv)
    return tuple(required)


def required_privileges_for_propfind(
    request: PropfindRequest,
    specs: Mapping[PropertyTag, PropertySpec],
) -> tuple[PropertyTag, ...]:
    """Return required target privileges for a PROPFIND request."""
    if request.mode == PropfindMode.PROPNAME:
        return (_READ_PRIV,)
    if request.mode == PropfindMode.ALLPROP:
        extra = tuple(
            priv
            for priv in required_privileges_for_props(request.props, specs)
            if priv != _READ_PRIV
        )
        return (_READ_PRIV, *extra)
    return required_privileges_for_props(request.props, specs)


def _granted_privileges(
    ctx: WebDavResourceTarget,
    *,
    caller_known: bool,
) -> set[PropertyTag]:
    if not ctx.acl_enabled:
        return set(WEBDAV_NON_ABSTRACT_PRIVILEGES)
    if not caller_known:
        return set()
    aces = ctx.acl if ctx.acl is not None else default_owner_acl(ctx.owner_href)
    return set(
        evaluate_privileges(
            aces,
            current_principal_href=(
                ctx.caller_principal.principal_path if ctx.caller_principal else None
            ),
            principal_groups=ctx.caller_groups,
            owner_href=ctx.owner_href,
            resource_href=ctx.href,
        )
    )


def _is_prop_allowed(
    spec: PropertySpec | None,
    granted: set[PropertyTag] | None,
    ctx: WebDavResourceTarget,
    *,
    caller_known: bool,
) -> tuple[bool, set[PropertyTag] | None]:
    if not ctx.acl_enabled or spec is None or spec.read_privilege == _READ_PRIV:
        return True, granted
    if granted is None:
        granted = _granted_privileges(ctx, caller_known=caller_known)
    return spec.read_privilege in granted, granted


def resolve_single_prop(
    ctx: WebDavResourceTarget,
    tag: PropertyTag,
    specs: Mapping[PropertyTag, PropertySpec],
) -> BasePropertyValue | None:
    """Resolve one property tag against live resolvers or stored dead properties."""
    spec = specs.get(tag)
    if spec is not None and spec.resolver is not None:
        val = spec.resolver(ctx)
        if val is not None:
            return val
    if ctx.custom_properties and tag in ctx.custom_properties:
        return ctx.custom_properties[tag]
    return None


def _resolve_propnames(
    ctx: WebDavResourceTarget,
    specs: Mapping[PropertyTag, PropertySpec],
    *,
    caller_known: bool,
) -> dict[PropertyTag, PropertyValue | None]:
    propnames: dict[PropertyTag, PropertyValue | None] = {}
    granted: set[PropertyTag] | None = None
    for tag, spec in specs.items():
        if spec.resolver is None:
            continue
        allowed, granted = _is_prop_allowed(
            spec, granted, ctx, caller_known=caller_known
        )
        if allowed and spec.resolver(ctx) is not None:
            propnames[tag] = SpecialPropertyValue.NAME_ONLY
    if ctx.custom_properties:
        for tag in ctx.custom_properties:
            if tag in propnames:
                continue
            allowed, granted = _is_prop_allowed(
                specs.get(tag), granted, ctx, caller_known=caller_known
            )
            if allowed:
                propnames[tag] = SpecialPropertyValue.NAME_ONLY
    return propnames


def _collect_custom_allprop_values(
    ctx: WebDavResourceTarget,
    specs: Mapping[PropertyTag, PropertySpec],
    ok_props: dict[PropertyTag, PropertyValue],
    granted: set[PropertyTag] | None,
    *,
    caller_known: bool,
) -> None:
    if not ctx.custom_properties:
        return
    for tag, custom_val in ctx.custom_properties.items():
        spec = specs.get(tag)
        if tag in ok_props or (spec is not None and not spec.include_in_allprop):
            continue
        allowed, granted = _is_prop_allowed(
            spec, granted, ctx, caller_known=caller_known
        )
        if allowed:
            ok_props[tag] = custom_val


def _collect_allprop_values(
    ctx: WebDavResourceTarget,
    specs: Mapping[PropertyTag, PropertySpec],
    *,
    caller_known: bool,
) -> dict[PropertyTag, PropertyValue]:
    ok_props: dict[PropertyTag, PropertyValue] = {}
    granted: set[PropertyTag] | None = None
    for tag, spec in specs.items():
        if not spec.include_in_allprop or spec.resolver is None:
            continue
        allowed, granted = _is_prop_allowed(
            spec, granted, ctx, caller_known=caller_known
        )
        if allowed and (val := spec.resolver(ctx)) is not None:
            ok_props[tag] = val
    _collect_custom_allprop_values(
        ctx, specs, ok_props, granted, caller_known=caller_known
    )
    return ok_props


def _resolve_all_props(
    ctx: WebDavResourceTarget,
    include_props: Sequence[PropertyTag],
    specs: Mapping[PropertyTag, PropertySpec],
    *,
    caller_known: bool,
) -> tuple[
    dict[PropertyTag, PropertyValue],
    dict[PropertyTag, PropertyValue | None],
    dict[PropertyTag, PropertyValue | None],
]:
    ok_props = _collect_allprop_values(ctx, specs, caller_known=caller_known)
    forbidden_props: dict[PropertyTag, PropertyValue | None] = {}
    err_props: dict[PropertyTag, PropertyValue | None] = {}
    granted: set[PropertyTag] | None = None
    for tag in include_props:
        if tag in ok_props:
            continue
        allowed, granted = _is_prop_allowed(
            specs.get(tag), granted, ctx, caller_known=caller_known
        )
        if not allowed:
            forbidden_props[tag] = None
            continue
        val = resolve_single_prop(ctx, tag, specs)
        if val is not None:
            ok_props[tag] = val
        else:
            err_props[tag] = None
    return ok_props, forbidden_props, err_props


def _build_propstat_blocks(
    ok_props: Mapping[PropertyTag, PropertyValue | None],
    forbidden_props: Mapping[PropertyTag, PropertyValue | None],
    err_props: Mapping[PropertyTag, PropertyValue | None],
) -> list[PropstatBlock]:
    blocks: list[PropstatBlock] = []
    if ok_props:
        blocks.append(PropstatBlock(status_code=200, properties=ok_props))
    if forbidden_props:
        blocks.append(PropstatBlock(status_code=403, properties=forbidden_props))
    if err_props:
        blocks.append(PropstatBlock(status_code=404, properties=err_props))
    return blocks


def evaluate_target(
    ctx: WebDavResourceTarget,
    request: PropfindRequest,
    specs: Mapping[PropertyTag, PropertySpec],
    *,
    caller_known: bool,
) -> WebDavResourceStatus:
    """Evaluate a `PropfindRequest` against `ctx`, returning status-grouped propstats."""
    forbidden_props: dict[PropertyTag, PropertyValue | None] = {}
    err_props: dict[PropertyTag, PropertyValue | None] = {}
    ok_props: Mapping[PropertyTag, PropertyValue | None]
    if request.mode == PropfindMode.PROPNAME:
        ok_props = _resolve_propnames(ctx, specs, caller_known=caller_known)
    elif request.mode == PropfindMode.ALLPROP:
        ok_props, forbidden_props, err_props = _resolve_all_props(
            ctx, request.props, specs, caller_known=caller_known
        )
    else:
        found: dict[PropertyTag, PropertyValue] = {}
        for tag in request.props:
            val = resolve_single_prop(ctx, tag, specs)
            if val is not None:
                found[tag] = val
            else:
                err_props[tag] = None
        ok_props = found
    return WebDavResourceStatus(
        href=ctx.href,
        propstats=_build_propstat_blocks(ok_props, forbidden_props, err_props),
    )


def evaluate_resource_properties(
    ctx: WebDavResourceTarget,
    requested_props: Sequence[PropertyTag],
    specs: Mapping[PropertyTag, PropertySpec],
    *,
    granted: set[PropertyTag] | None = None,
) -> WebDavResourceStatus:
    """Evaluate deduplicated explicit properties on `ctx`, enforcing `granted` if supplied."""
    ok_props: dict[PropertyTag, PropertyValue] = {}
    forbidden_props: dict[PropertyTag, PropertyValue | None] = {}
    err_props: dict[PropertyTag, PropertyValue | None] = {}
    for tag in dict.fromkeys(requested_props):
        if (
            granted is not None
            and ctx.acl_enabled
            and required_privilege_for_prop(tag, specs) not in granted
        ):
            forbidden_props[tag] = None
            continue
        val = resolve_single_prop(ctx, tag, specs)
        if val is not None:
            ok_props[tag] = val
        else:
            err_props[tag] = None
    return WebDavResourceStatus(
        href=ctx.href,
        propstats=_build_propstat_blocks(ok_props, forbidden_props, err_props),
    )
