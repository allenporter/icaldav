"""CalDAV property specifications, target loaders, and `PropfindDeps` wiring over `icaldav.webdav`.

RFC References:
    - RFC 4918: WebDAV Core (PROPFIND, Live/Dead Properties)
    - RFC 4791: CalDAV Core (Calendar Properties)
    - RFC 3744: WebDAV Access Control Protocol (Appendix B Privilege Requirements)
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from icaldav.engine.acl import DEFAULT_SUPPORTED_PRIVILEGES
from icaldav.engine.filter import Collation
from icaldav.engine.report_capabilities import (
    BASE_REPORTS,
    CALENDAR_REPORTS,
    CALENDAR_RESOURCE_REPORTS,
    ORDINARY_RESOURCE_REPORTS,
    REGULAR_COLLECTION_REPORTS,
)
from icaldav.protocol import (
    CALDAV,
    CALENDAR_CONTENT_TYPE,
    CALSERVER,
    ICAL_VERSION,
    CalDavProp,
    CalDavTag,
    CalServerProp,
    ICalComponent,
    decode_supported_calendar_component_set,
)
from icaldav.store.principal_types import PrincipalInfo, PrincipalStore
from icaldav.store.types import (
    CalDavCollectionMeta,
    CalendarResource,
    CalendarStore,
    CollectionKind,
)
from icaldav.webdav.engine.acl import AccessControlEntry, deserialize_acl
from icaldav.webdav.engine.models import (
    BasePropertyValue,
    PropertyValue,
    PropfindRequest,
    WebDavResourceStatus,
)
from icaldav.webdav.engine.principals import principal_display_name
from icaldav.webdav.engine.prop_eval import (
    evaluate_resource_properties as _webdav_evaluate_resource_properties,
)
from icaldav.webdav.engine.prop_eval import (
    evaluate_target as _webdav_evaluate_target,
)
from icaldav.webdav.engine.prop_eval import (
    required_privilege_for_prop as _webdav_required_privilege_for_prop,
)
from icaldav.webdav.engine.prop_eval import (
    resolve_single_prop as _webdav_resolve_single_prop,
)
from icaldav.webdav.engine.property_specs import (
    PropertySpec as PropertySpec,
)
from icaldav.webdav.engine.property_specs import (
    WebDavResourceKind,
    WebDavResourceTarget,
    merge_property_specs,
)
from icaldav.webdav.engine.property_specs import (
    required_privileges_for_propfind as _webdav_required_privileges_for_propfind,
)
from icaldav.webdav.engine.property_specs import (
    required_privileges_for_props as _webdav_required_privileges_for_props,
)
from icaldav.webdav.engine.propfind import PropfindDeps
from icaldav.webdav.protocol import DAV, DavProp
from icaldav.webdav.store.principals import WebDavPrincipal
from icaldav.webdav.store.protocols import (
    AclStore,
    LockStore,
    PropertyStore,
    SyncStore,
    WebDavStore,
)
from icaldav.webdav.store.types import CollectionMeta, PropertyTag, ResourceMeta

_SUPPORTED_COMPONENT_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)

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


def _principal_subject(ctx: WebDavResourceTarget) -> PrincipalInfo | None:
    subject = (
        ctx.target_principal
        if ctx.kind == WebDavResourceKind.PRINCIPAL
        else ctx.caller_principal
    )
    return subject if isinstance(subject, PrincipalInfo) else None


def _resolve_caldav_displayname(ctx: WebDavResourceTarget) -> str | None:
    if ctx.kind == WebDavResourceKind.ROOT:
        return "root"
    if ctx.kind == WebDavResourceKind.PRINCIPAL:
        return (
            principal_display_name(ctx.target_principal)
            if ctx.target_principal is not None
            else None
        )
    if ctx.kind == WebDavResourceKind.COLLECTION:
        return ctx.displayname or ctx.href.strip("/").rsplit("/", 1)[-1]
    return None


def _resolve_caldav_supported_components(
    ctx: WebDavResourceTarget,
) -> list[str] | None:
    if ctx.collection_kind != CalDavTag.CALENDAR:
        return None
    if ctx.custom_properties and _SUPPORTED_COMPONENT_SET_TAG in ctx.custom_properties:
        return list(
            decode_supported_calendar_component_set(
                ctx.custom_properties[_SUPPORTED_COMPONENT_SET_TAG]
            )
        )
    return list(DEFAULT_SUPPORTED_COMPONENTS)


def resolve_caldav_supported_reports(
    kind: WebDavResourceKind,
    collection_kind: str | None,
    _default_reports: tuple[PropertyTag, ...],
) -> tuple[PropertyTag, ...]:
    """Return advertised `DAV:supported-report-set` entries for a CalDAV resource kind."""
    if kind == WebDavResourceKind.RESOURCE:
        return (
            CALENDAR_RESOURCE_REPORTS
            if collection_kind == CalDavTag.CALENDAR
            else ORDINARY_RESOURCE_REPORTS
        )
    if collection_kind == CalDavTag.CALENDAR:
        return CALENDAR_REPORTS
    if kind in (WebDavResourceKind.ROOT, WebDavResourceKind.COLLECTION):
        return REGULAR_COLLECTION_REPORTS
    if kind == WebDavResourceKind.PRINCIPAL:
        return BASE_REPORTS
    return ()


def classify_caldav_collection(meta: CollectionMeta) -> str | None:
    """Classify a `CollectionMeta` as `CalDavTag.CALENDAR` when it is a calendar collection."""
    if isinstance(meta, CalDavCollectionMeta) and meta.kind == CollectionKind.CALENDAR:
        return CalDavTag.CALENDAR
    return None


def build_caldav_property_specs(
    max_resource_size: int | None = None,
) -> dict[PropertyTag, PropertySpec]:
    """Build CalDAV extension `PropertySpec` entries for merging onto WebDAV specs."""
    return {
        PropertyTag(DAV, DavProp.DISPLAYNAME): PropertySpec(
            resolver=_resolve_caldav_displayname
        ),
        PropertyTag(DAV, DavProp.SYNC_TOKEN): PropertySpec(
            resolver=lambda ctx: (
                ctx.sync_token if ctx.collection_kind == CalDavTag.CALENDAR else None
            ),
            protected=True,
        ),
        PropertyTag(CALDAV, CalDavProp.CALENDAR_HOME_SET): PropertySpec(
            resolver=lambda ctx: (
                s.calendar_home_path if (s := _principal_subject(ctx)) else None
            ),
            include_in_allprop=False,
            protected=True,
        ),
        PropertyTag(CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET): PropertySpec(
            resolver=lambda ctx: s.email if (s := _principal_subject(ctx)) else None,
            protected=True,
        ),
        PropertyTag(CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET): PropertySpec(
            resolver=_resolve_caldav_supported_components,
            include_in_allprop=False,
            protected=True,
        ),
        PropertyTag(CALDAV, CalDavProp.SUPPORTED_CALENDAR_DATA): PropertySpec(
            resolver=lambda ctx: (
                list(DEFAULT_SUPPORTED_CALENDAR_DATA)
                if ctx.collection_kind == CalDavTag.CALENDAR
                else None
            ),
            include_in_allprop=False,
            protected=True,
        ),
        PropertyTag(CALDAV, CalDavProp.MAX_RESOURCE_SIZE): PropertySpec(
            resolver=lambda ctx: (
                str(max_resource_size)
                if ctx.collection_kind == CalDavTag.CALENDAR
                and max_resource_size is not None
                else None
            ),
            include_in_allprop=False,
            protected=True,
        ),
        PropertyTag(CALDAV, CalDavProp.SUPPORTED_COLLATION_SET): PropertySpec(
            resolver=lambda ctx: (
                list(SUPPORTED_COLLATIONS)
                if ctx.collection_kind == CalDavTag.CALENDAR
                or ctx.parent_collection_kind == CalDavTag.CALENDAR
                else None
            ),
            include_in_allprop=False,
            protected=True,
        ),
        PropertyTag(CALSERVER, CalServerProp.GETCTAG): PropertySpec(
            resolver=lambda ctx: (
                f'"ctag-{ctx.sync_token or "default"}"'
                if ctx.collection_kind == CalDavTag.CALENDAR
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
        PropertyTag(CALDAV, CalDavProp.CALENDAR_DATA): PropertySpec(
            include_in_allprop=False,
            protected=True,
        ),
    }


PROPERTY_SPECS: Mapping[PropertyTag, PropertySpec] = merge_property_specs(
    build_caldav_property_specs()
)


def caldav_property_specs(
    max_resource_size: int | None = None,
) -> Mapping[PropertyTag, PropertySpec]:
    """Return merged WebDAV + CalDAV `PropertySpec` registry."""
    if max_resource_size is None:
        return PROPERTY_SPECS
    return merge_property_specs(build_caldav_property_specs(max_resource_size))


def required_privilege_for_prop(tag: PropertyTag) -> PropertyTag:
    """Return the RFC 3744 Appendix B privilege required to read `tag`."""
    return _webdav_required_privilege_for_prop(tag, PROPERTY_SPECS)


def required_privileges_for_props(
    tags: Sequence[PropertyTag],
) -> tuple[PropertyTag, ...]:
    """Return deduplicated required privileges for `tags`, defaulting to `(DAV:read,)`."""
    return _webdav_required_privileges_for_props(tags, PROPERTY_SPECS)


def required_privileges_for_propfind(
    request: PropfindRequest,
) -> tuple[PropertyTag, ...]:
    """Return deduplicated privileges required to satisfy a `PropfindRequest`."""
    return _webdav_required_privileges_for_propfind(request, PROPERTY_SPECS)


def resolve_single_prop(
    ctx: WebDavResourceTarget,
    tag: PropertyTag,
    *,
    max_resource_size: int | None = None,
) -> BasePropertyValue | None:
    """Resolve one property tag against CalDAV live resolvers or dead properties."""
    return _webdav_resolve_single_prop(
        ctx, tag, caldav_property_specs(max_resource_size)
    )


def evaluate_target(
    ctx: WebDavResourceTarget,
    request: PropfindRequest,
    *,
    caller_known: bool = True,
    max_resource_size: int | None = None,
) -> WebDavResourceStatus:
    """Evaluate a `PropfindRequest` against a CalDAV `WebDavResourceTarget`."""
    return _webdav_evaluate_target(
        ctx,
        request,
        caldav_property_specs(max_resource_size),
        caller_known=caller_known,
    )


def evaluate_resource_properties(
    ctx: WebDavResourceTarget,
    requested_props: Sequence[PropertyTag],
    *,
    granted: set[PropertyTag] | None = None,
    overrides: Mapping[PropertyTag, PropertyValue] | None = None,
    caller_known: bool | None = None,
    max_resource_size: int | None = None,
) -> WebDavResourceStatus:
    """Evaluate explicit requested properties on a CalDAV `WebDavResourceTarget`."""
    return _webdav_evaluate_resource_properties(
        ctx,
        requested_props,
        caldav_property_specs(max_resource_size),
        granted=granted,
        overrides=overrides,
        caller_known=caller_known,
    )


def parse_acl(raw: str | None) -> tuple[AccessControlEntry, ...] | None:
    """Deserialize optional ACL JSON into an immutable tuple, preserving empty ACLs."""
    return tuple(deserialize_acl(raw)) if raw is not None else None


async def load_calendar_resource_target(
    store: CalendarStore,
    res: CalendarResource | ResourceMeta,
    *,
    caller: WebDavPrincipal | None,
    owner_href: str | None,
    include_props: bool,
    include_acl: bool,
    include_locks: bool,
    principal_groups: frozenset[str] = frozenset(),
    parent_collection_kind: CollectionKind | None = CollectionKind.CALENDAR,
) -> WebDavResourceTarget:
    """Load requested store metadata for a leaf resource into a `WebDavResourceTarget`."""
    custom_props = await store.get_properties(res.path) if include_props else None
    acl = parse_acl(await store.get_acl(res.path)) if include_acl else None
    active_locks = (
        tuple(await store.get_locks_in_scope(res.path)) if include_locks else ()
    )
    parent_tag = (
        CalDavTag.CALENDAR
        if parent_collection_kind == CollectionKind.CALENDAR
        else None
    )
    return WebDavResourceTarget(
        href=res.href,
        kind=WebDavResourceKind.RESOURCE,
        caller_principal=caller,
        etag=res.etag,
        content_type=res.content_type,
        content_length=res.content_length,
        created_at=res.created_at,
        last_modified=res.last_modified,
        custom_properties=custom_props,
        acl=acl,
        owner_href=owner_href,
        active_locks=active_locks,
        caller_groups=principal_groups,
        parent_collection_kind=parent_tag,
        acl_enabled=True,
        locks_enabled=True,
        supported_privileges=DEFAULT_SUPPORTED_PRIVILEGES,
        supported_reports=(
            CALENDAR_RESOURCE_REPORTS
            if parent_tag == CalDavTag.CALENDAR
            else ORDINARY_RESOURCE_REPORTS
        ),
        principal_collection_set=("/principals/",),
    )


def build_caldav_propfind_deps(
    store: CalendarStore,
    principal_store: PrincipalStore,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
) -> PropfindDeps:
    """Build `PropfindDeps` wiring a `CalendarStore` + `PrincipalStore` onto `webdav.engine.propfind`."""
    if not isinstance(store, WebDavStore):
        raise TypeError(
            f"CalDAV store {type(store).__name__} must implement WebDavStore"
        )
    return PropfindDeps(
        store=store,
        specs=caldav_property_specs(max_resource_size),
        property_store=store if isinstance(store, PropertyStore) else None,
        lock_store=store if isinstance(store, LockStore) else None,
        acl_store=store if isinstance(store, AclStore) else None,
        sync_store=store if isinstance(store, SyncStore) else None,
        principal_store=principal_store,
        owner_href=owner_href,
        collection_classifier=classify_caldav_collection,
        supported_privileges=DEFAULT_SUPPORTED_PRIVILEGES,
        supported_reports_resolver=resolve_caldav_supported_reports,
    )
