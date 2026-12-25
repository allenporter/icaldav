"""Intermediate Representation (IR) domain models for WebDAV/CalDAV operations.

RFC References:
    - RFC 4918: WebDAV Core
    - RFC 4791: CalDAV Core
    - RFC 6578: Collection Synchronization
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Literal

from icaldav.engine.acl import AccessControlEntry
from icaldav.engine.calendar_data import CalendarDataSpec
from icaldav.engine.filter import CompFilter, TimeRange
from icaldav.engine.validation import extract_calendar_uid
from icaldav.protocol import unquote_etag
from icaldav.store.types import LockRecord, PrincipalInfo, PropertyTag, ResourcePath
from icaldav.webdav.engine.models import (
    AclPrincipalPropSetQuery as AclPrincipalPropSetQuery,
)
from icaldav.webdav.engine.models import (
    BasePropertyValue as BasePropertyValue,
)
from icaldav.webdav.engine.models import (
    ExpandedPropertyValue as ExpandedPropertyValue,
)
from icaldav.webdav.engine.models import (
    ExpandPropertyQuery as ExpandPropertyQuery,
)
from icaldav.webdav.engine.models import (
    PrincipalMatchQuery as PrincipalMatchQuery,
)
from icaldav.webdav.engine.models import (
    PrincipalSearchQuery as PrincipalSearchQuery,
)
from icaldav.webdav.engine.models import (
    PropertyExpandSpec as PropertyExpandSpec,
)
from icaldav.webdav.engine.models import (
    PropertyValue as PropertyValue,
)
from icaldav.webdav.engine.models import (
    PropfindMode as PropfindMode,
)
from icaldav.webdav.engine.models import (
    PropfindQuery as PropfindQuery,
)
from icaldav.webdav.engine.models import (
    PropfindRequest as PropfindRequest,
)
from icaldav.webdav.engine.models import (
    PropstatBlock as PropstatBlock,
)
from icaldav.webdav.engine.models import (
    SearchCriteria as SearchCriteria,
)
from icaldav.webdav.engine.models import (
    SpecialPropertyValue as SpecialPropertyValue,
)
from icaldav.webdav.engine.models import (
    WebDavMultiStatus as WebDavMultiStatus,
)
from icaldav.webdav.engine.models import (
    WebDavResourceStatus as WebDavResourceStatus,
)


class ResourceKind(StrEnum):
    """Resource entity classification for WebDAV/CalDAV resources."""

    PRINCIPAL = "principal"
    COLLECTION = "collection"
    ROOT = "root"
    CALENDAR = "calendar"
    RESOURCE = "resource"


@dataclass(frozen=True)
class ResourceTarget:
    """Domain model capturing target resource context for WebDAV property responses.

    Attributes:
        href: Canonical relative URI path string (e.g. "/", "/principals/user/", "/work/").
        kind: Explicit ResourceKind classification.
        displayname: Optional human-readable display name string.
        etag: Optional entity tag string for cache control.
        sync_token: Optional synchronization token URI for RFC 6578 WebDAV Sync.
        principal: Optional PrincipalInfo metadata object for WebDAV autodiscovery properties.
        custom_properties: Optional mapping of custom property tags to string values.
    """

    href: str
    kind: ResourceKind
    displayname: str | None = None
    etag: str | None = None
    content_type: str | None = None
    """Optional HTTP Content-Type media type returned by GET (RFC 4918 §15.5)."""

    content_length: int | None = None
    """Optional HTTP Content-Length byte count returned by GET (RFC 4918 §15.4)."""

    created_at: datetime | None = None
    """Optional UTC creation timestamp (RFC 4918 §15.1)."""

    last_modified: datetime | None = None
    """Optional UTC timestamp of the last body change (RFC 4918 §15.7)."""

    sync_token: str | None = None
    principal: PrincipalInfo | None = None
    custom_properties: dict[PropertyTag, str] | None = None
    max_resource_size: int | None = None
    """Optional maximum calendar object resource size in octets (RFC 4791 §5.2.5)."""

    acl: tuple[AccessControlEntry, ...] | None = None
    """Optional deserialized per-resource ACL (`()` is explicit fail-closed empty; `None` falls back to default owner ACL)."""

    owner_href: str | None = None
    """Optional canonical owner principal URL for ACL evaluation and DAV:owner (RFC 3744 §5.1)."""

    active_locks: tuple[LockRecord, ...] = ()
    """Active WebDAV write locks covering this resource (RFC 4918 §15.8)."""

    target_principal: PrincipalInfo | None = None
    """Principal metadata for `ResourceKind.PRINCIPAL` resources, distinct from caller `principal`."""

    principal_groups: frozenset[str] = frozenset()
    """Recursive group principal URLs containing the authenticated caller (RFC 3744 §2, §5.5.1)."""

    target_group_members: tuple[str, ...] = ()
    """Direct registered member principal URLs for `ResourceKind.PRINCIPAL` resources (RFC 3744 §4.3)."""

    target_group_membership: tuple[str, ...] = ()
    """Direct group principal URLs containing a `ResourceKind.PRINCIPAL` target (RFC 3744 §4.4)."""

    @property
    def principal_path(self) -> str | None:
        """Return the authenticated caller's principal URL, or None if unauthenticated."""
        return self.principal.principal_path if self.principal else None

    @property
    def current_user_principal(
        self,
    ) -> str | Literal[SpecialPropertyValue.UNAUTHENTICATED]:
        """Return authenticated principal URL or `UNAUTHENTICATED` (RFC 5397 §3)."""
        return (
            self.principal.principal_path
            if self.principal
            else SpecialPropertyValue.UNAUTHENTICATED
        )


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
    timezone: str | None = None
    """Optional raw iCalendar payload from `<CALDAV:timezone>` (RFC 4791 §9.8)."""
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
