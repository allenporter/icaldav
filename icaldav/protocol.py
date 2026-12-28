"""CalDAV and iCalendar protocol vocabulary (RFC 4791, RFC 5545, RFC 6764, RFC 7809)."""

from __future__ import annotations

from collections.abc import Callable
from enum import StrEnum

from icaldav.webdav.protocol import is_infoset_value

CALDAV = "urn:ietf:params:xml:ns:caldav"
CALSERVER = "http://calendarserver.org/ns/"

CALENDAR_CONTENT_TYPE = "text/calendar"
"""IANA media type for iCalendar object resources (RFC 5545 §8.1)."""

DEFAULT_CALENDAR_CONTENT_TYPE = "text/calendar; charset=utf-8"
"""Default HTTP Content-Type emitted for stored iCalendar object resources."""

WELL_KNOWN_CALDAV = "/.well-known/caldav"
"""Well-known URI path for CalDAV service discovery (RFC 6764 §5)."""

CALDAV_COMPLIANCE_CLASS = "calendar-access"
"""DAV response header compliance class token for CalDAV (RFC 4791 §5.1)."""

CALDAV_NO_TIMEZONE_CLASS = "calendar-no-timezone"
"""DAV response header compliance class token for Time Zones by Reference (RFC 7809 §3.1.1)."""


class CalDavHeader(StrEnum):
    """CalDAV-specific HTTP header field names (RFC 7809 §7.1)."""

    CALDAV_TIMEZONES = "CalDAV-Timezones"
    """Client preference for VTIMEZONE inclusion in responses ('T' or 'F'). RFC 7809 §7.1."""


class CalDavTimezones(StrEnum):
    """Valid values for the `CalDAV-Timezones` HTTP request header (RFC 7809 §7.1)."""

    TRUE = "T"
    FALSE = "F"


ICAL_VERSION = "2.0"
"""iCalendar specification version value (RFC 5545 §3.7.4)."""

ICAL_VALUE_DATE = "DATE"
"""iCalendar VALUE parameter value for calendar dates without time (RFC 5545 §3.3.4)."""

ICAL_VALUE_DATE_TIME = "DATE-TIME"
"""iCalendar VALUE parameter value for date-time instants (RFC 5545 §3.3.5)."""

ICAL_VALUE_PERIOD = "PERIOD"
"""iCalendar VALUE parameter value for time periods (RFC 5545 §3.3.9)."""


class CalDavProp(StrEnum):
    """Standard CalDAV property local tag names (RFC 4791)."""

    CALENDAR_DESCRIPTION = "calendar-description"
    """Human-readable description of a calendar collection. RFC 4791 §5.2.1."""

    CALENDAR_TIMEZONE = "calendar-timezone"
    """iCalendar VTIMEZONE component specifying default timezone for a calendar collection. RFC 4791 §5.2.2."""

    CALENDAR_TIMEZONE_ID = "calendar-timezone-id"
    """Time zone identifier specifying default timezone for a calendar collection. RFC 7809 §5.2."""

    TIMEZONE_SERVICE_SET = "timezone-service-set"
    """Time zone distribution service (TZDIST) URLs advertised on calendar homes. RFC 7809 §5.1."""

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

    MIN_DATE_TIME = "min-date-time"
    """Earliest inclusive UTC DATE-TIME accepted in calendar collection. RFC 4791 §5.2.6."""

    MAX_DATE_TIME = "max-date-time"
    """Latest inclusive UTC DATE-TIME accepted in calendar collection. RFC 4791 §5.2.7."""

    MAX_INSTANCES = "max-instances"
    """Maximum number of recurrence instances a calendar object resource may generate. RFC 4791 §5.2.8."""

    MAX_ATTENDEES_PER_INSTANCE = "max-attendees-per-instance"
    """Maximum number of ATTENDEE properties on any single instance. RFC 4791 §5.2.9."""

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

    TIMEZONE_ID = "timezone-id"
    """Request-scoped TZID for floating/DATE resolution in calendar-query. RFC 7809 §6.2."""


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


class CalDavTag(StrEnum):
    """Standard CalDAV structural XML element local tag names (RFC 4791)."""

    CALENDAR = "calendar"
    """Identifies a collection as a calendar collection inside DAV:resourcetype. RFC 4791 §4.2, §9.1."""

    MKCALENDAR = "mkcalendar"
    """MKCALENDAR request root element. RFC 4791 §9.2."""

    SUPPORTED_COLLATION = "supported-collation"
    """Collation identifier element inside CALDAV:supported-collation-set. RFC 4791 §7.5.1."""


class CalDavAttr(StrEnum):
    """Standard CalDAV XML attribute names (RFC 4791 §5.2, §9.6–§9.9)."""

    NAME = "name"
    START = "start"
    END = "end"
    NOVALUE = "novalue"
    COLLATION = "collation"
    NEGATE_CONDITION = "negate-condition"
    CONTENT_TYPE = "content-type"
    VERSION = "version"


class CalDavBool(StrEnum):
    """Standard CalDAV XML boolean attribute values (`yes` / `no`, RFC 4791 §9.6.4, §9.7.5)."""

    YES = "yes"
    NO = "no"


class CalDavError(StrEnum):
    """Standard CalDAV precondition/postcondition error element names (RFC 4791 §5.3, §7.5, §7.8)."""

    SUPPORTED_CALENDAR_DATA = "supported-calendar-data"
    """Calendar data media type or version is not supported. RFC 4791 §5.3.2.1."""

    VALID_CALENDAR_DATA = "valid-calendar-data"
    """Calendar data is not valid iCalendar syntax or violates VTIMEZONE rules. RFC 4791 §5.3.2.1."""

    VALID_CALENDAR_OBJECT_RESOURCE = "valid-calendar-object-resource"
    """Calendar data violates RFC 4791 §4.1 calendar object resource rules. RFC 4791 §5.3.2.1."""

    SUPPORTED_CALENDAR_COMPONENT = "supported-calendar-component"
    """Calendar component type is not allowed in the target collection. RFC 4791 §5.3.2.1."""

    NO_UID_CONFLICT = "no-uid-conflict"
    """Calendar object UID already exists at another URI in the collection. RFC 4791 §5.3.2.1."""

    CALENDAR_COLLECTION_LOCATION_OK = "calendar-collection-location-ok"
    """Calendar collection cannot be created at the requested URI. RFC 4791 §5.3.1."""

    MAX_RESOURCE_SIZE = "max-resource-size"
    """Calendar object resource exceeds collection max-resource-size. RFC 4791 §5.3.2.1."""

    MIN_DATE_TIME = "min-date-time"
    """Calendar object resource contains a DATE/DATE-TIME earlier than min-date-time. RFC 4791 §5.3.2.1."""

    MAX_DATE_TIME = "max-date-time"
    """Calendar object resource contains a DATE/DATE-TIME later than max-date-time. RFC 4791 §5.3.2.1."""

    MAX_INSTANCES = "max-instances"
    """Calendar object resource generates more recurrence instances than max-instances. RFC 4791 §5.3.2.1."""

    MAX_ATTENDEES_PER_INSTANCE = "max-attendees-per-instance"
    """Calendar object resource instance has more ATTENDEE properties than max-attendees-per-instance. RFC 4791 §5.3.2.1."""

    SUPPORTED_FILTER = "supported-filter"
    """Filter targets an unsupported component, property, or parameter. RFC 4791 §7.8."""

    SUPPORTED_COLLATION = "supported-collation"
    """Text-match specifies an unsupported collation. RFC 4791 §7.5, §7.8."""

    VALID_FILTER = "valid-filter"
    """Filter violates RFC 4791 §9.7 syntax or nesting rules. RFC 4791 §7.8."""

    VALID_TIMEZONE = "valid-timezone"
    """Time zone identifier is unknown or unsupported by the server. RFC 7809 §3.1.4–§3.1.6."""


class ICalComponent(StrEnum):
    """Standard iCalendar component names (RFC 5545 §3.4, §3.6)."""

    VCALENDAR = "VCALENDAR"
    VEVENT = "VEVENT"
    VTODO = "VTODO"
    VJOURNAL = "VJOURNAL"
    VFREEBUSY = "VFREEBUSY"
    VTIMEZONE = "VTIMEZONE"
    VALARM = "VALARM"
    STANDARD = "STANDARD"
    DAYLIGHT = "DAYLIGHT"


class ICalProp(StrEnum):
    """Standard iCalendar property names referenced by CalDAV engine/validation (RFC 5545 §3.7–§3.8)."""

    UID = "UID"
    VERSION = "VERSION"
    DTSTART = "DTSTART"
    DTEND = "DTEND"
    DURATION = "DURATION"
    DUE = "DUE"
    COMPLETED = "COMPLETED"
    CREATED = "CREATED"
    DTSTAMP = "DTSTAMP"
    LAST_MODIFIED = "LAST-MODIFIED"
    RECURRENCE_ID = "RECURRENCE-ID"
    RRULE = "RRULE"
    RDATE = "RDATE"
    EXDATE = "EXDATE"
    EXRULE = "EXRULE"
    FREEBUSY = "FREEBUSY"
    ATTENDEE = "ATTENDEE"
    TRIGGER = "TRIGGER"


class ICalParam(StrEnum):
    """Standard iCalendar property parameter names (RFC 5545 §3.2)."""

    TZID = "TZID"
    VALUE = "VALUE"
    RANGE = "RANGE"


class ICalTransp(StrEnum):
    """Standard iCalendar TRANSP property values (RFC 5545 §3.8.2.7)."""

    OPAQUE = "OPAQUE"
    TRANSPARENT = "TRANSPARENT"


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
