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
    WEBDAV_SUPPORTED_PRIVILEGES,
    AccessControlEntry,
    SupportedPrivilege,
    default_owner_acl,
    evaluate_privileges,
)
from icaldav.webdav.engine.lock import SUPPORTED_LOCKS
from icaldav.webdav.engine.models import (
    BasePropertyValue,
    SpecialPropertyValue,
)
from icaldav.webdav.engine.principals import principal_display_name
from icaldav.webdav.protocol import (
    DAV,
    DavPrivilege,
    DavProp,
    DavReport,
    DavTag,
    format_http_date,
    format_rfc3339,
)
from icaldav.webdav.store.principals import WebDavPrincipal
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
    parent_collection_kind: str | None = None
    supported_privileges: tuple[SupportedPrivilege, ...] = WEBDAV_SUPPORTED_PRIVILEGES


@dataclass(frozen=True)
class PropertySpec:
    """Metadata and optional live resolver for a WebDAV property."""

    resolver: PropertyResolver | None = None
    include_in_allprop: bool = True
    protected: bool = False
    collection_only: bool = False
    read_privilege: PropertyTag = _READ_PRIV

    @classmethod
    def for_collection(
        cls,
        collection_kind: str,
        resolver: PropertyResolver,
        *,
        include_in_allprop: bool = True,
        protected: bool = True,
    ) -> PropertySpec:
        """Build a live spec that evaluates `resolver` only on collections of `collection_kind` (default `include_in_allprop=True`)."""
        return cls(
            resolver=lambda ctx: (
                resolver(ctx) if ctx.collection_kind == collection_kind else None
            ),
            include_in_allprop=include_in_allprop,
            protected=protected,
        )

    @classmethod
    def constant_for_collection(
        cls,
        collection_kind: str,
        value: BasePropertyValue | None,
        *,
        include_in_allprop: bool = False,
        protected: bool = True,
    ) -> PropertySpec:
        """Build a live spec returning constant `value` on collections of `collection_kind` (default `include_in_allprop=False`)."""
        return cls(
            resolver=(
                None
                if value is None
                else lambda ctx: (
                    value if ctx.collection_kind == collection_kind else None
                )
            ),
            include_in_allprop=include_in_allprop,
            protected=protected,
        )

    @classmethod
    def for_principal(
        cls,
        resolver: Callable[
            [WebDavResourceTarget, WebDavPrincipal], BasePropertyValue | None
        ],
        *,
        include_in_allprop: bool = False,
        protected: bool = True,
    ) -> PropertySpec:
        """Build a live spec that evaluates `resolver` only on principal targets."""
        return cls(
            resolver=lambda ctx: (
                resolver(ctx, ctx.target_principal)
                if ctx.kind == WebDavResourceKind.PRINCIPAL
                and ctx.target_principal is not None
                else None
            ),
            include_in_allprop=include_in_allprop,
            protected=protected,
        )


_BASE_RESOURCETYPES: dict[WebDavResourceKind, tuple[str, ...]] = {
    WebDavResourceKind.ROOT: (DavTag.COLLECTION,),
    WebDavResourceKind.COLLECTION: (DavTag.COLLECTION,),
    WebDavResourceKind.PRINCIPAL: (DavTag.COLLECTION, DavProp.PRINCIPAL),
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
        return (
            principal_display_name(ctx.target_principal)
            if ctx.target_principal is not None
            else None
        )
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
        supported_privileges=ctx.supported_privileges,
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


def _is_virtual_principal_area(ctx: WebDavResourceTarget) -> bool:
    return any(
        ctx.href == norm or ctx.href.startswith(norm)
        for p in ctx.principal_collection_set
        for norm in (p if p.endswith("/") else f"{p}/",)
    )


def _resolve_add_member(ctx: WebDavResourceTarget) -> str | None:
    if ctx.kind != WebDavResourceKind.COLLECTION or _is_virtual_principal_area(ctx):
        return None
    return ctx.href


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
    PropertyTag(DAV, DavProp.ALTERNATE_URI_SET): PropertySpec.for_principal(
        lambda _ctx, p: list(p.alternate_uris),
    ),
    PropertyTag(DAV, DavProp.GROUP_MEMBER_SET): PropertySpec.for_principal(
        lambda ctx, _p: list(ctx.target_group_members),
    ),
    PropertyTag(DAV, DavProp.GROUP_MEMBERSHIP): PropertySpec.for_principal(
        lambda ctx, _p: list(ctx.target_group_membership),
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
        resolver=lambda ctx: _resolve_acl_prop(list(ctx.supported_privileges), ctx),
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
    PropertyTag(DAV, DavProp.ADD_MEMBER): PropertySpec(
        resolver=_resolve_add_member,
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
