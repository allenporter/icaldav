"""CalDAV WebDAV extension wiring: live properties, privileges, and REPORT handlers."""

from __future__ import annotations

from functools import partial

from icaldav.engine.acl import DEFAULT_SUPPORTED_PRIVILEGES
from icaldav.engine.calendar_data import UnsupportedCalendarDataError
from icaldav.engine.duration import ExpansionLimitError
from icaldav.engine.filter_spec import UnsupportedCollationError, UnsupportedFilterError
from icaldav.engine.property_specs import (
    CALDAV_PRINCIPAL_REPORT_CONFIG,
    build_caldav_property_specs,
    classify_caldav_collection,
    resolve_caldav_supported_reports,
)
from icaldav.engine.time_range import InvalidFilterError
from icaldav.engine.timezones import InvalidTimezoneError
from icaldav.engine.validation import InvalidCalendarTimezoneError
from icaldav.protocol import (
    CALDAV,
    CALDAV_COMPLIANCE_CLASS,
    CALDAV_NO_TIMEZONE_CLASS,
    CalDavError,
    CalDavTag,
)
from icaldav.server.context import ServerContext
from icaldav.server.handlers.report import ReportHandler
from icaldav.webdav.protocol import DAV, DavError, HttpMethod, qname
from icaldav.webdav.server.http import DomainErrorMapper, dav_error_response
from icaldav.webdav.server.policy import WebDavExtensions
from icaldav.webdav.xml.namespaces import DAV_SYNC_COLLECTION
from icaldav.xml.propfind import build_caldav_extension_property
from icaldav.xml.report import (
    CALDAV_CALENDAR_MULTIGET,
    CALDAV_CALENDAR_QUERY,
    CALDAV_FREE_BUSY_QUERY,
)

_CALDAV_ERROR_MAPPERS: dict[type[Exception], DomainErrorMapper] = {
    ExpansionLimitError: lambda _err, _bp: dav_error_response(
        DAV, DavError.NUMBER_OF_MATCHES_WITHIN_LIMITS, status=507
    ),
    UnsupportedFilterError: lambda _err, _bp: dav_error_response(
        CALDAV, CalDavError.SUPPORTED_FILTER
    ),
    UnsupportedCollationError: lambda _err, _bp: dav_error_response(
        CALDAV, CalDavError.SUPPORTED_COLLATION
    ),
    InvalidFilterError: lambda _err, _bp: dav_error_response(
        CALDAV, CalDavError.VALID_FILTER
    ),
    InvalidCalendarTimezoneError: lambda _err, _bp: dav_error_response(
        CALDAV, CalDavError.VALID_CALENDAR_DATA
    ),
    InvalidTimezoneError: lambda _err, _bp: dav_error_response(
        CALDAV, CalDavError.VALID_TIMEZONE
    ),
    UnsupportedCalendarDataError: lambda _err, _bp: dav_error_response(
        CALDAV, CalDavError.SUPPORTED_CALENDAR_DATA
    ),
}


def build_caldav_extensions(
    server_ctx: ServerContext,
    report_handler: ReportHandler,
) -> WebDavExtensions:
    """Build `WebDavExtensions` registering CalDAV properties, privileges, and REPORTs."""
    property_builder = (
        partial(build_caldav_extension_property, base_path=server_ctx.base_path)
        if server_ctx.base_path
        else build_caldav_extension_property
    )
    return WebDavExtensions(
        property_specs=build_caldav_property_specs(
            server_ctx.max_resource_size,
            limits=server_ctx.calendar_limits,
            timezone_service_urls=server_ctx.timezone_service_urls,
        ),
        property_builder=property_builder,
        extra_resource_types={CalDavTag.CALENDAR: qname(CALDAV, CalDavTag.CALENDAR)},
        report_handlers={
            CALDAV_CALENDAR_QUERY: report_handler.handle_calendar_query,
            CALDAV_CALENDAR_MULTIGET: report_handler.handle_calendar_multiget,
            CALDAV_FREE_BUSY_QUERY: report_handler.handle_free_busy_query,
            DAV_SYNC_COLLECTION: report_handler.handle_sync_collection,
        },
        dav_capabilities=(CALDAV_COMPLIANCE_CLASS, CALDAV_NO_TIMEZONE_CLASS),
        extra_allow_methods=(HttpMethod.MKCALENDAR,),
        collection_classifier=classify_caldav_collection,
        supported_privileges=DEFAULT_SUPPORTED_PRIVILEGES,
        supported_reports_resolver=resolve_caldav_supported_reports,
        principal_report_config=CALDAV_PRINCIPAL_REPORT_CONFIG,
        error_mappers=_CALDAV_ERROR_MAPPERS,
    )
