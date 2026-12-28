"""CalDAV property specifications, target loaders, and `PropfindDeps` wiring over `icaldav.webdav`.

RFC References:
    - RFC 4918: WebDAV Core (PROPFIND, Live/Dead Properties)
    - RFC 4791: CalDAV Core (Calendar Properties)
    - RFC 3744: WebDAV Access Control Protocol (Appendix B Privilege Requirements)
"""

from __future__ import annotations

from collections.abc import Mapping

from icaldav.engine.acl import DEFAULT_SUPPORTED_PRIVILEGES
from icaldav.engine.filter_spec import Collation
from icaldav.engine.limits import CalendarLimits, format_utc_datetime
from icaldav.engine.report_capabilities import (
    BASE_REPORTS,
    CALENDAR_REPORTS,
    CALENDAR_RESOURCE_REPORTS,
    ORDINARY_RESOURCE_REPORTS,
    REGULAR_COLLECTION_REPORTS,
)
from icaldav.engine.timezones import extract_calendar_timezone_id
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
from icaldav.store.types import (
    CalDavCollectionMeta,
    CalendarResource,
    CalendarStore,
    CollectionKind,
    PrincipalInfo,
)
from icaldav.webdav.engine.acl import AccessControlEntry, deserialize_acl
from icaldav.webdav.engine.expand import PrincipalReportConfig
from icaldav.webdav.engine.principals import principal_display_name
from icaldav.webdav.engine.property_specs import (
    PropertySpec,
    WebDavResourceKind,
    WebDavResourceTarget,
    merge_property_specs,
)
from icaldav.webdav.protocol import DAV, DavProp, decode_plain_text_property_value
from icaldav.webdav.store.principals import WebDavPrincipal
from icaldav.webdav.store.types import CollectionMeta, PropertyTag, ResourceMeta

_SUPPORTED_COMPONENT_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)
_CALENDAR_TIMEZONE_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE)
_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)
_EMAIL_TAG = PropertyTag(DAV, "email")
_CALENDAR_HOME_SET_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_HOME_SET)
_CALENDAR_USER_ADDRESS_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET
)

SEARCHABLE_PRINCIPAL_PROPERTY_DESCRIPTIONS: tuple[tuple[PropertyTag, str], ...] = (
    (_DISPLAYNAME_TAG, "Display name"),
    (_CALENDAR_USER_ADDRESS_SET_TAG, "Calendar user address"),
)
"""Advertised RFC 3744 §9.5 searchable principal properties and English descriptions."""


def _caldav_searchable_principal_value(
    principal: WebDavPrincipal, prop_tag: PropertyTag
) -> str | None:
    if isinstance(principal, PrincipalInfo) and prop_tag in (
        _EMAIL_TAG,
        _CALENDAR_USER_ADDRESS_SET_TAG,
    ):
        return principal.email or None
    return None


CALDAV_PRINCIPAL_REPORT_CONFIG = PrincipalReportConfig(
    extra_href_set_props=frozenset(
        {_CALENDAR_HOME_SET_TAG, _CALENDAR_USER_ADDRESS_SET_TAG}
    ),
    extra_caller_dependent_principal_props=frozenset(
        {_CALENDAR_HOME_SET_TAG, _CALENDAR_USER_ADDRESS_SET_TAG}
    ),
    searchable_property_descriptions=SEARCHABLE_PRINCIPAL_PROPERTY_DESCRIPTIONS,
    searchable_props=frozenset(
        {_DISPLAYNAME_TAG, _EMAIL_TAG, _CALENDAR_USER_ADDRESS_SET_TAG}
    ),
    searchable_value_resolver=_caldav_searchable_principal_value,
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


def _resolve_caldav_timezone_id(ctx: WebDavResourceTarget) -> str | None:
    if ctx.collection_kind != CalDavTag.CALENDAR or not ctx.custom_properties:
        return None
    raw_tz = ctx.custom_properties.get(_CALENDAR_TIMEZONE_TAG)
    if not raw_tz:
        return None
    try:
        tz_text = decode_plain_text_property_value(raw_tz)
    except ValueError:
        return None
    return extract_calendar_timezone_id(tz_text)


def _is_calendar_home(ctx: WebDavResourceTarget) -> bool:
    if ctx.kind == WebDavResourceKind.ROOT:
        return True
    if ctx.kind == WebDavResourceKind.COLLECTION:
        subject = _principal_subject(ctx)
        if subject is not None and ctx.href.rstrip(
            "/"
        ) == subject.calendar_home_path.rstrip("/"):
            return True
    return False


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
    *,
    limits: CalendarLimits | None = None,
    timezone_service_urls: tuple[str, ...] = (),
) -> dict[PropertyTag, PropertySpec]:
    """Build CalDAV extension `PropertySpec` entries for merging onto WebDAV specs."""
    active_limits = limits if limits is not None else CalendarLimits()
    min_dt_str = (
        format_utc_datetime(active_limits.min_date_time)
        if active_limits.min_date_time is not None
        else None
    )
    max_dt_str = (
        format_utc_datetime(active_limits.max_date_time)
        if active_limits.max_date_time is not None
        else None
    )
    max_instances_str = (
        str(active_limits.max_instances)
        if active_limits.max_instances is not None
        else None
    )
    max_attendees_str = (
        str(active_limits.max_attendees_per_instance)
        if active_limits.max_attendees_per_instance is not None
        else None
    )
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
        PropertyTag(CALDAV, CalDavProp.MIN_DATE_TIME): PropertySpec(
            resolver=lambda ctx: (
                min_dt_str if ctx.collection_kind == CalDavTag.CALENDAR else None
            ),
            include_in_allprop=False,
            protected=True,
        ),
        PropertyTag(CALDAV, CalDavProp.MAX_DATE_TIME): PropertySpec(
            resolver=lambda ctx: (
                max_dt_str if ctx.collection_kind == CalDavTag.CALENDAR else None
            ),
            include_in_allprop=False,
            protected=True,
        ),
        PropertyTag(CALDAV, CalDavProp.MAX_INSTANCES): PropertySpec(
            resolver=lambda ctx: (
                max_instances_str if ctx.collection_kind == CalDavTag.CALENDAR else None
            ),
            include_in_allprop=False,
            protected=True,
        ),
        PropertyTag(CALDAV, CalDavProp.MAX_ATTENDEES_PER_INSTANCE): PropertySpec(
            resolver=lambda ctx: (
                max_attendees_str if ctx.collection_kind == CalDavTag.CALENDAR else None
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
        PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE_ID): PropertySpec(
            resolver=_resolve_caldav_timezone_id,
            include_in_allprop=False,
            collection_only=True,
        ),
        PropertyTag(CALDAV, CalDavProp.TIMEZONE_SERVICE_SET): PropertySpec(
            resolver=lambda ctx: (
                list(timezone_service_urls)
                if timezone_service_urls and _is_calendar_home(ctx)
                else None
            ),
            include_in_allprop=False,
            protected=True,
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
    *,
    limits: CalendarLimits | None = None,
) -> Mapping[PropertyTag, PropertySpec]:
    """Return merged WebDAV + CalDAV `PropertySpec` registry."""
    if max_resource_size is None and (limits is None or not limits.has_any()):
        return PROPERTY_SPECS
    return merge_property_specs(
        build_caldav_property_specs(max_resource_size, limits=limits)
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
