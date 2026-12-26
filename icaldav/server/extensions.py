"""CalDAV WebDAV extension wiring: live properties, privileges, and REPORT handlers."""

from __future__ import annotations

from functools import partial

from icaldav.engine.acl import DEFAULT_SUPPORTED_PRIVILEGES
from icaldav.engine.property_specs import (
    DEFAULT_SUPPORTED_CALENDAR_DATA,
    DEFAULT_SUPPORTED_COMPONENTS,
    SUPPORTED_COLLATIONS,
)
from icaldav.protocol import (
    CALDAV,
    CALDAV_COMPLIANCE_CLASS,
    CALSERVER,
    CalDavProp,
    CalDavReport,
    CalDavTag,
    CalServerProp,
    decode_supported_calendar_component_set,
)
from icaldav.server.context import ServerContext
from icaldav.server.handlers.report import ReportHandler
from icaldav.store.principal_types import PrincipalInfo
from icaldav.store.types import CalDavCollectionMeta, CollectionKind
from icaldav.webdav.engine.property_specs import (
    PropertySpec,
    WebDavResourceKind,
    WebDavResourceTarget,
)
from icaldav.webdav.protocol import DAV, DavProp, DavReport, HttpMethod, qname
from icaldav.webdav.server.policy import WebDavExtensions
from icaldav.webdav.store.types import CollectionMeta, PropertyTag
from icaldav.webdav.xml.namespaces import (
    DAV_ACL_PRINCIPAL_PROP_SET,
    DAV_EXPAND_PROPERTY,
    DAV_PRINCIPAL_MATCH,
    DAV_PRINCIPAL_PROPERTY_SEARCH,
    DAV_PRINCIPAL_SEARCH_PROPERTY_SET,
    DAV_SYNC_COLLECTION,
)
from icaldav.xml.namespaces import (
    CALDAV_CALENDAR_MULTIGET,
    CALDAV_CALENDAR_QUERY,
    CALDAV_FREE_BUSY_QUERY,
)
from icaldav.xml.propfind import build_caldav_extension_property

_SUPPORTED_COMPONENT_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)

_CALDAV_BASE_REPORTS: tuple[PropertyTag, ...] = (
    PropertyTag(DAV, DavReport.EXPAND_PROPERTY),
    PropertyTag(DAV, DavReport.ACL_PRINCIPAL_PROP_SET),
    PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
)
_CALDAV_REGULAR_COLLECTION_REPORTS: tuple[PropertyTag, ...] = (
    *_CALDAV_BASE_REPORTS,
    PropertyTag(DAV, DavReport.PRINCIPAL_MATCH),
    PropertyTag(DAV, DavReport.PRINCIPAL_SEARCH_PROPERTY_SET),
    PropertyTag(CALDAV, CalDavReport.FREE_BUSY_QUERY),
)
_CALDAV_RESOURCE_REPORTS: tuple[PropertyTag, ...] = (
    PropertyTag(DAV, DavReport.EXPAND_PROPERTY),
    PropertyTag(DAV, DavReport.ACL_PRINCIPAL_PROP_SET),
    PropertyTag(CALDAV, CalDavReport.CALENDAR_QUERY),
    PropertyTag(CALDAV, CalDavReport.CALENDAR_MULTIGET),
)
_CALDAV_CALENDAR_REPORTS: tuple[PropertyTag, ...] = (
    *_CALDAV_REGULAR_COLLECTION_REPORTS,
    PropertyTag(DAV, DavReport.SYNC_COLLECTION),
    PropertyTag(CALDAV, CalDavReport.CALENDAR_QUERY),
    PropertyTag(CALDAV, CalDavReport.CALENDAR_MULTIGET),
)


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
        return ctx.target_principal.display_name if ctx.target_principal else None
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


def _resolve_caldav_supported_reports(
    kind: WebDavResourceKind,
    collection_kind: str | None,
    _default_reports: tuple[PropertyTag, ...],
) -> tuple[PropertyTag, ...]:
    if collection_kind == CalDavTag.CALENDAR:
        return _CALDAV_CALENDAR_REPORTS
    if kind in (WebDavResourceKind.ROOT, WebDavResourceKind.COLLECTION):
        return _CALDAV_REGULAR_COLLECTION_REPORTS
    if kind == WebDavResourceKind.PRINCIPAL:
        return _CALDAV_BASE_REPORTS
    if kind == WebDavResourceKind.RESOURCE:
        return _CALDAV_RESOURCE_REPORTS
    return ()


def _classify_caldav_collection(meta: CollectionMeta) -> str | None:
    if isinstance(meta, CalDavCollectionMeta) and meta.kind == CollectionKind.CALENDAR:
        return CalDavTag.CALENDAR
    return None


def _build_caldav_property_specs(
    max_resource_size: int | None,
) -> dict[PropertyTag, PropertySpec]:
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
                or ctx.kind == WebDavResourceKind.RESOURCE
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
    }


def build_caldav_extensions(
    server_ctx: ServerContext,
    report_handler: ReportHandler,
) -> WebDavExtensions:
    """Build `WebDavExtensions` registering CalDAV properties, privileges, and REPORTs."""
    adapter = report_handler.handle_report_body
    report_tags = (
        CALDAV_CALENDAR_QUERY,
        CALDAV_CALENDAR_MULTIGET,
        CALDAV_FREE_BUSY_QUERY,
        DAV_EXPAND_PROPERTY,
        DAV_SYNC_COLLECTION,
        DAV_ACL_PRINCIPAL_PROP_SET,
        DAV_PRINCIPAL_MATCH,
        DAV_PRINCIPAL_PROPERTY_SEARCH,
        DAV_PRINCIPAL_SEARCH_PROPERTY_SET,
    )
    property_builder = (
        partial(build_caldav_extension_property, base_path=server_ctx.base_path)
        if server_ctx.base_path
        else build_caldav_extension_property
    )
    return WebDavExtensions(
        property_specs=_build_caldav_property_specs(server_ctx.max_resource_size),
        property_builder=property_builder,
        extra_resource_types={CalDavTag.CALENDAR: qname(CALDAV, CalDavTag.CALENDAR)},
        report_handlers={tag: adapter for tag in report_tags},
        dav_capabilities=(CALDAV_COMPLIANCE_CLASS,),
        extra_allow_methods=(HttpMethod.MKCALENDAR,),
        collection_classifier=_classify_caldav_collection,
        supported_privileges=DEFAULT_SUPPORTED_PRIVILEGES,
        supported_reports_resolver=_resolve_caldav_supported_reports,
    )
