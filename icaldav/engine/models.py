"""Intermediate Representation (IR) domain models for WebDAV/CalDAV operations.

RFC References:
    - RFC 4918: WebDAV Core
    - RFC 4791: CalDAV Core
    - RFC 6578: Collection Synchronization
"""

from __future__ import annotations

from dataclasses import dataclass, field

from icaldav.engine.calendar_data import CalendarDataSpec
from icaldav.engine.filter_spec import CompFilter
from icaldav.engine.time_range import TimeRange
from icaldav.engine.validation import extract_calendar_uid
from icaldav.webdav.engine.models import PropfindMode
from icaldav.webdav.protocol import unquote_etag
from icaldav.webdav.store.types import PropertyTag, ResourcePath


@dataclass
class ReportResource:
    """A single resource entry in a REPORT 207 Multi-Status response.

    Attributes:
        href: Resource URI path.
        etag: Entity tag for version tracking.
        ics_data: Raw iCalendar content, if requested via calendar-data property.
    """

    href: str
    etag: str
    ics_data: str | None = None

    @property
    def normalized_etag(self) -> str:
        """Return the entity tag stripped of surrounding quotes (preserving weak ETags)."""
        return unquote_etag(self.etag)

    @property
    def resource_path(self) -> ResourcePath:
        """Return the strongly-typed ResourcePath object for this resource."""
        return ResourcePath.parse(self.href)

    @property
    def normalized_href(self) -> str:
        """Return the canonical normalized URI href string for this resource."""
        return self.resource_path.canonical

    @property
    def extracted_uid(self) -> str | None:
        """Extract iCalendar UID from raw ics_data using the RFC 5545 parser."""
        if not self.ics_data:
            return None
        return extract_calendar_uid(self.ics_data)


@dataclass(frozen=True)
class SyncCollectionQuery:
    """Parsed, transport-agnostic representation of a sync-collection REPORT query.

    RFC Reference:
        - RFC 6578 Section 3: sync-collection REPORT.
    """

    sync_token: str
    """Prior collection sync-token URI from `<DAV:sync-token>`, or `""` for initial sync (RFC 6578 §3.2)."""

    sync_level: str | None = None
    """Synchronization scope from `<DAV:sync-level>`: `"1"` or `"infinite"`, or `None` when omitted (RFC 6578 §3.3)."""

    limit: int | None = None
    """Optional positive maximum number of member responses per page from `<DAV:limit><DAV:nresults>` (RFC 6578 §3.7)."""

    props: list[PropertyTag] = field(default_factory=list)
    """Requested WebDAV/CalDAV properties from `<DAV:prop>` (RFC 6578 §3.2, §6.1)."""

    calendar_data_spec: CalendarDataSpec | None = None
    """Optional partial-retrieval directives from `<CALDAV:calendar-data>` (RFC 4791 §9.6)."""


@dataclass(frozen=True)
class CalendarQuery:
    """Parsed, transport-agnostic representation of a calendar-query REPORT request.

    RFC Reference:
        - RFC 4791 Section 7.8: calendar-query REPORT.
    """

    comp_filter: CompFilter
    props: list[PropertyTag] = field(default_factory=list)
    prop_mode: PropfindMode = PropfindMode.PROP
    timezone: str | None = None
    """Optional raw iCalendar payload from `<CALDAV:timezone>` (RFC 4791 §9.8)."""
    timezone_id: str | None = None
    """Optional time zone identifier from `<CALDAV:timezone-id>` (RFC 7809 §6.2)."""
    calendar_data_spec: CalendarDataSpec | None = None
    """Optional partial-retrieval directives from `<CALDAV:calendar-data>` (RFC 4791 §9.6)."""


@dataclass(frozen=True)
class CalendarMultigetQuery:
    """Parsed, transport-agnostic representation of a calendar-multiget REPORT request.

    RFC Reference:
        - RFC 4791 Section 7.9: calendar-multiget REPORT.
    """

    hrefs: list[str]
    props: list[PropertyTag] = field(default_factory=list)
    prop_mode: PropfindMode = PropfindMode.PROP
    calendar_data_spec: CalendarDataSpec | None = None
    """Optional partial-retrieval directives from `<CALDAV:calendar-data>` (RFC 4791 §9.6)."""


@dataclass(frozen=True)
class FreeBusyQuery:
    """Parsed, transport-agnostic representation of a free-busy-query REPORT request.

    RFC Reference:
        - RFC 4791 Section 7.10: CALDAV:free-busy-query REPORT.
        - RFC 4791 Section 9.11: CALDAV:free-busy-query XML Element.
    """

    time_range: TimeRange
    """Required bounded `<CALDAV:time-range start="..." end="..."/>` window (RFC 4791 §7.10, §9.9)."""


@dataclass(frozen=True)
class ReportMultiStatus:
    """Domain model representing the result of a REPORT query execution."""

    responses: list[ReportResource] = field(default_factory=list)
    missing_hrefs: list[str] = field(default_factory=list)
    deleted_hrefs: list[str] = field(default_factory=list)
    sync_token: str | None = None
    has_more: bool = False
    collection_href: str | None = None
    include_etag: bool = True
