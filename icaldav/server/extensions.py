"""CalDAV WebDAV extension wiring: live properties, privileges, and REPORT handlers."""

from __future__ import annotations

from functools import partial

from icaldav.engine.acl import DEFAULT_SUPPORTED_PRIVILEGES
from icaldav.engine.property_specs import (
    build_caldav_property_specs,
    classify_caldav_collection,
    resolve_caldav_supported_reports,
)
from icaldav.protocol import (
    CALDAV,
    CALDAV_COMPLIANCE_CLASS,
    CalDavTag,
)
from icaldav.server.context import ServerContext
from icaldav.server.handlers.report import ReportHandler
from icaldav.webdav.protocol import HttpMethod, qname
from icaldav.webdav.server.policy import WebDavExtensions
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
        property_specs=build_caldav_property_specs(server_ctx.max_resource_size),
        property_builder=property_builder,
        extra_resource_types={CalDavTag.CALENDAR: qname(CALDAV, CalDavTag.CALENDAR)},
        report_handlers={tag: adapter for tag in report_tags},
        dav_capabilities=(CALDAV_COMPLIANCE_CLASS,),
        extra_allow_methods=(HttpMethod.MKCALENDAR,),
        collection_classifier=classify_caldav_collection,
        supported_privileges=DEFAULT_SUPPORTED_PRIVILEGES,
        supported_reports_resolver=resolve_caldav_supported_reports,
    )
