"""Canonical CalDAV/WebDAV supported-report sets shared by `engine` and `server`."""

from __future__ import annotations

from icaldav.protocol import CALDAV, CalDavReport
from icaldav.webdav.protocol import DAV, DavReport
from icaldav.webdav.store.types import PropertyTag

BASE_REPORTS: tuple[PropertyTag, ...] = (
    PropertyTag(DAV, DavReport.EXPAND_PROPERTY),
    PropertyTag(DAV, DavReport.ACL_PRINCIPAL_PROP_SET),
    PropertyTag(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
)

REGULAR_COLLECTION_REPORTS: tuple[PropertyTag, ...] = (
    *BASE_REPORTS,
    PropertyTag(DAV, DavReport.PRINCIPAL_MATCH),
    PropertyTag(DAV, DavReport.PRINCIPAL_SEARCH_PROPERTY_SET),
    PropertyTag(CALDAV, CalDavReport.FREE_BUSY_QUERY),
)

ORDINARY_RESOURCE_REPORTS: tuple[PropertyTag, ...] = (
    PropertyTag(DAV, DavReport.EXPAND_PROPERTY),
    PropertyTag(DAV, DavReport.ACL_PRINCIPAL_PROP_SET),
)

CALENDAR_RESOURCE_REPORTS: tuple[PropertyTag, ...] = (
    *ORDINARY_RESOURCE_REPORTS,
    PropertyTag(CALDAV, CalDavReport.CALENDAR_QUERY),
    PropertyTag(CALDAV, CalDavReport.CALENDAR_MULTIGET),
)

# DAV:sync-collection is advertised only on calendars because root/principal targets
# do not define DAV:sync-token (RFC 6578 §4).
CALENDAR_REPORTS: tuple[PropertyTag, ...] = (
    *REGULAR_COLLECTION_REPORTS,
    PropertyTag(DAV, DavReport.SYNC_COLLECTION),
    PropertyTag(CALDAV, CalDavReport.CALENDAR_QUERY),
    PropertyTag(CALDAV, CalDavReport.CALENDAR_MULTIGET),
)
