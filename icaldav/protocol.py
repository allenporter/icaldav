"""CalDAV protocol vocabulary and compatibility re-exports of `icaldav.webdav.protocol`.

RFC References:
    - RFC 4918 Section 14: WebDAV XML Element Definitions (Namespace: DAV:).
    - RFC 4791 Section 3: CalDAV XML Namespaces (Namespace: urn:ietf:params:xml:ns:caldav).
    - RFC 3744: WebDAV Access Control Protocol.
    - RFC 6578: Collection Synchronization for WebDAV.
    - RFC 9110 Section 5.6.7 & Section 8.8.3: HTTP-date and ETag syntax.
"""

from __future__ import annotations

from collections.abc import Callable
from enum import StrEnum

from icaldav.webdav.protocol import (
    DAV as DAV,
)
from icaldav.webdav.protocol import (
    XML_INFOSET_PREFIX as XML_INFOSET_PREFIX,
)
from icaldav.webdav.protocol import (
    XML_NS as XML_NS,
)
from icaldav.webdav.protocol import (
    DavPrivilege as DavPrivilege,
)
from icaldav.webdav.protocol import (
    DavProp as DavProp,
)
from icaldav.webdav.protocol import (
    DavReport as DavReport,
)
from icaldav.webdav.protocol import (
    DavTag as DavTag,
)
from icaldav.webdav.protocol import (
    InfosetCodec as InfosetCodec,
)
from icaldav.webdav.protocol import (
    decode_infoset_hrefs as decode_infoset_hrefs,
)
from icaldav.webdav.protocol import (
    decode_plain_text_property_value as decode_plain_text_property_value,
)
from icaldav.webdav.protocol import (
    decode_wire_path_segments as decode_wire_path_segments,
)
from icaldav.webdav.protocol import (
    encode_href_path as encode_href_path,
)
from icaldav.webdav.protocol import (
    encode_wire_href as encode_wire_href,
)
from icaldav.webdav.protocol import (
    format_etag as format_etag,
)
from icaldav.webdav.protocol import (
    format_http_date as format_http_date,
)
from icaldav.webdav.protocol import (
    format_rfc3339 as format_rfc3339,
)
from icaldav.webdav.protocol import (
    is_infoset_value as is_infoset_value,
)
from icaldav.webdav.protocol import (
    is_valid_path_segment as is_valid_path_segment,
)
from icaldav.webdav.protocol import (
    qname as qname,
)
from icaldav.webdav.protocol import (
    register_infoset_codec as register_infoset_codec,
)
from icaldav.webdav.protocol import (
    strip_infoset_prefix as strip_infoset_prefix,
)
from icaldav.webdav.protocol import (
    strip_ns as strip_ns,
)
from icaldav.webdav.protocol import (
    unquote_etag as unquote_etag,
)

CALDAV = "urn:ietf:params:xml:ns:caldav"
CALSERVER = "http://calendarserver.org/ns/"

DEFAULT_CALENDAR_CONTENT_TYPE = "text/calendar; charset=utf-8"
"""Default HTTP Content-Type emitted for stored iCalendar object resources."""


class CalDavProp(StrEnum):
    """Standard CalDAV property local tag names (RFC 4791)."""

    CALENDAR_DESCRIPTION = "calendar-description"
    """Human-readable description of a calendar collection. RFC 4791 §5.2.1."""

    CALENDAR_TIMEZONE = "calendar-timezone"
    """iCalendar VTIMEZONE component specifying default timezone for a calendar collection. RFC 4791 §5.2.2."""

    CALENDAR_HOME_SET = "calendar-home-set"
    """Base directory URL where a user's calendar collections reside. RFC 4791 §6.2.1."""

    CALENDAR_DATA = "calendar-data"
    """Raw iCalendar (.ics) text payload content. RFC 4791 §9.6."""

    CALENDAR_USER_ADDRESS_SET = "calendar-user-address-set"
    """Calendar email addresses (mailto:...) identifying the user for scheduling. RFC 4791 §6.2.2."""

    SUPPORTED_CALENDAR_COMPONENT_SET = "supported-calendar-component-set"
    """Supported iCalendar component types (VEVENT, VTODO, VJOURNAL) for calendar collections. RFC 4791 §5.2.3."""

    SUPPORTED_CALENDAR_DATA = "supported-calendar-data"
    """Supported media types and versions for calendar object resources. RFC 4791 §5.2.4."""

    MAX_RESOURCE_SIZE = "max-resource-size"
    """Maximum single resource payload size in bytes supported by calendar collection. RFC 4791 §5.2.5."""

    SUPPORTED_COLLATION_SET = "supported-collation-set"
    """Supported text-match collations for calendaring reports. RFC 4791 §7.5.1."""


class CalServerProp(StrEnum):
    """Apple CalendarServer extension property local tag names."""

    GETCTAG = "getctag"
    """Collection change tag URI for fast client sync diffing."""


class CalDavReport(StrEnum):
    """Standard CalDAV REPORT root element local tag names (RFC 4791)."""

    CALENDAR_QUERY = "calendar-query"
    """Filters calendar object resources by component/property/time-range criteria. RFC 4791 §7.8."""

    CALENDAR_MULTIGET = "calendar-multiget"
    """Batch-retrieves specific calendar object resources by href. RFC 4791 §7.9."""

    FREE_BUSY_QUERY = "free-busy-query"
    """Generates a VFREEBUSY component over a bounded time range. RFC 4791 §7.10."""


class CalDavFilterTag(StrEnum):
    """Standard CalDAV query filter XML element local tag names (RFC 4791 §9.7–§9.9)."""

    FILTER = "filter"
    """Top-level filter container inside calendar-query. RFC 4791 §9.7."""

    COMP_FILTER = "comp-filter"
    """Component filter matching iCalendar components (VCALENDAR, VEVENT, etc.). RFC 4791 §9.7.1."""

    PROP_FILTER = "prop-filter"
    """Property filter matching iCalendar properties (SUMMARY, UID, etc.). RFC 4791 §9.7.2."""

    PARAM_FILTER = "param-filter"
    """Parameter filter matching iCalendar property parameters (CN, PARTSTAT, etc.). RFC 4791 §9.7.3."""

    IS_NOT_DEFINED = "is-not-defined"
    """Matches when the enclosing component, property, or parameter is absent. RFC 4791 §9.7.4."""

    TEXT_MATCH = "text-match"
    """Substring collation match against a property or parameter value. RFC 4791 §9.7.5."""

    TIME_RANGE = "time-range"
    """UTC half-open [start, end) temporal overlap constraint. RFC 4791 §9.9."""

    TIMEZONE = "timezone"
    """Request-scoped VTIMEZONE for floating/DATE resolution in calendar-query. RFC 4791 §9.8."""


class CalDavDataTag(StrEnum):
    """Standard CalDAV partial-retrieval XML element local tag names (RFC 4791 §9.6)."""

    COMP = "comp"
    """Selects a calendar component type to return. RFC 4791 §9.6.1."""

    ALLCOMP = "allcomp"
    """Selects all sub-components of the enclosing component. RFC 4791 §9.6.2."""

    ALLPROP = "allprop"
    """Selects all properties of the enclosing component. RFC 4791 §9.6.3."""

    PROP = "prop"
    """Selects a named calendar property (optionally with novalue='yes'). RFC 4791 §9.6.4."""

    EXPAND = "expand"
    """Expands recurring components into single-instance UTC components. RFC 4791 §9.6.5."""

    LIMIT_RECURRENCE_SET = "limit-recurrence-set"
    """Retains master components plus overridden components impacting a time range. RFC 4791 §9.6.6."""

    LIMIT_FREEBUSY_SET = "limit-freebusy-set"
    """Retains only FREEBUSY period values intersecting a time range. RFC 4791 §9.6.7."""


class CalDavPrivilege(StrEnum):
    """Standard CalDAV ACL privilege local tag names (RFC 4791 §6.1)."""

    READ_FREE_BUSY = "read-free-busy"
    """Controls CALDAV:free-busy-query access without implying DAV:read. RFC 4791 §6.1.1."""


type ComponentSetDecoder = Callable[[str], tuple[str, ...]]

_registered_component_set_decoder: ComponentSetDecoder | None = None


def register_supported_calendar_component_set_decoder(
    decoder: ComponentSetDecoder,
) -> None:
    """Register the XML decoder for `<CALDAV:supported-calendar-component-set>` payloads."""
    global _registered_component_set_decoder
    _registered_component_set_decoder = decoder


def decode_supported_calendar_component_set(
    raw_value: str,
    *,
    decoder: ComponentSetDecoder | None = None,
) -> tuple[str, ...]:
    """Decode a stored `<CALDAV:supported-calendar-component-set>` Infoset payload."""
    if not is_infoset_value(raw_value):
        raise ValueError(
            "CALDAV:supported-calendar-component-set must contain at least one CALDAV:comp element"
        )
    active = decoder if decoder is not None else _registered_component_set_decoder
    if active is None:
        raise ValueError(
            "CALDAV component-set decoder is not registered; import icaldav.xml.codec or pass decoder"
        )
    return active(raw_value)
