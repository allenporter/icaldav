"""XML Namespace constants and Clark notation utilities.

XML Namespaces & Clark Notation in WebDAV/CalDAV:
  1. XML Namespaces (`DAV:`, `urn:ietf:params:xml:ns:caldav`):
     WebDAV and CalDAV server responses contain XML tags defined by different IETF specifications.
     Namespaces assign a globally unique URI to tag names so that standard WebDAV tags
     (like `DAV:displayname`) are distinguished from CalDAV-specific tags (like `caldav:calendar-data`).

  2. Clark Notation (`{ns}tag`):
     Real-world CalDAV servers (Nextcloud, Apple iCloud, Baïkal, Radicale) use arbitrary prefix aliases
     in their XML payloads. For example:
       - Nextcloud sends: `<d:href xmlns:d="DAV:">`
       - Radicale sends: `<DAV:href xmlns:DAV="DAV:">`
       - Apple iCloud sends: `<n0:href xmlns:n0="DAV:">`
     By converting tag lookups to Clark notation (`qname("DAV:", "href") -> "{DAV:}href"`),
     `icaldav` identifies elements strictly by `{namespace_uri}local_tag`, making element matching
     100% namespace-prefix-agnostic and compatible with all server implementations.

RFC References:
  - RFC 4918 Section 14: WebDAV XML Element Definitions (Namespace: DAV:).
  - RFC 4791 Section 3: CalDAV XML Namespaces (Namespace: urn:ietf:params:xml:ns:caldav).
"""

import xml.etree.ElementTree as ET
from enum import StrEnum

DAV = "DAV:"
CALDAV = "urn:ietf:params:xml:ns:caldav"
CALSERVER = "http://calendarserver.org/ns/"
XML_NS = "http://www.w3.org/XML/1998/namespace"

ET.register_namespace("d", DAV)
ET.register_namespace("c", CALDAV)
ET.register_namespace("cs", CALSERVER)


class DavProp(StrEnum):
    """Standard WebDAV property local tag names (RFC 4918, RFC 5397, RFC 3744)."""

    RESOURCETYPE = "resourcetype"
    """Identifies resource entity type (e.g. collection, calendar). RFC 4918 §14.24."""

    GETETAG = "getetag"
    """Entity tag for cache control and optimistic concurrency diffing. RFC 4918 §14.19."""

    GETLASTMODIFIED = "getlastmodified"
    """HTTP Last-Modified timestamp formatted as an RFC 1123 GMT date. RFC 4918 §15.7."""

    DISPLAYNAME = "displayname"
    """Human-readable display name of a collection or resource. RFC 4918 §14.11."""

    CURRENT_USER_PRINCIPAL = "current-user-principal"
    """Principal URL identifying the currently authenticated user. RFC 5397 §3."""

    PRINCIPAL_URL = "principal-URL"
    """Canonical principal URL for WebDAV access control verification. RFC 3744 §4.2."""

    ALTERNATE_URI_SET = "alternate-URI-set"
    """Additional URIs describing a principal resource. RFC 3744 §4.1."""

    GROUP_MEMBER_SET = "group-member-set"
    """Direct member principal URLs of a group principal. RFC 3744 §4.3."""

    GROUP_MEMBERSHIP = "group-membership"
    """Direct group principal URLs containing a principal. RFC 3744 §4.4."""

    PRINCIPAL = "principal"
    """Identifies resource entity as a WebDAV Principal. RFC 3744 §4.1."""

    OWNER = "owner"
    """Principal URL owning the target resource. RFC 3744 §5.1."""

    GROUP = "group"
    """Group principal URL associated with the target resource. RFC 3744 §5.2."""

    SUPPORTED_PRIVILEGE_SET = "supported-privilege-set"
    """Privilege hierarchy supported on the target resource. RFC 3744 §5.3."""

    CURRENT_USER_PRIVILEGE_SET = "current-user-privilege-set"
    """Privileges granted to the authenticated user on this resource. RFC 3744 §5.4."""

    ACL = "acl"
    """Ordered list of Access Control Entries (ACEs) on the target resource. RFC 3744 §5.5."""

    ACL_RESTRICTIONS = "acl-restrictions"
    """Server ACL syntax restrictions (grant-only, no-invert, etc.). RFC 3744 §5.6."""

    INHERITED_ACL_SET = "inherited-acl-set"
    """List of URLs from which this resource inherits ACEs. RFC 3744 §5.7."""

    PRINCIPAL_COLLECTION_SET = "principal-collection-set"
    """List of collections containing principals usable in ACEs. RFC 3744 §5.8."""

    SUPPORTED_REPORT_SET = "supported-report-set"
    """Supported report types (e.g. calendar-query, calendar-multiget) on collection. RFC 3253 §3.1.5, RFC 4791 §5.3.1."""

    SYNC_TOKEN = "sync-token"
    """Synchronization token URI representing collection modification state. RFC 6578 §6.1."""

    SUPPORTEDLOCK = "supportedlock"
    """Supported lock scope/type combinations on the resource. RFC 4918 §15.10."""

    LOCKDISCOVERY = "lockdiscovery"
    """Listing of active locks covering the resource. RFC 4918 §15.8."""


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


class DavReport(StrEnum):
    """Standard WebDAV REPORT root element local tag names (RFC 3253, RFC 3744, RFC 6578)."""

    EXPAND_PROPERTY = "expand-property"
    """Expands href-valued properties in a single request. RFC 3253 §3.8."""

    PRINCIPAL_PROPERTY_SEARCH = "principal-property-search"
    """Searches principal resources by property criteria. RFC 3744 §9.4."""

    SYNC_COLLECTION = "sync-collection"
    """Incremental collection synchronization report. RFC 6578 §3.2."""


class DavTag(StrEnum):
    """Standard WebDAV structural/request XML element local tag names (RFC 4918, RFC 3744, RFC 6578)."""

    MULTISTATUS = "multistatus"
    """Multi-Status response root container. RFC 4918 §14.16."""

    RESPONSE = "response"
    """Per-resource response entry inside multistatus. RFC 4918 §14.24."""

    PROPSTAT = "propstat"
    """Groups properties sharing an HTTP status inside a response. RFC 4918 §14.22."""

    PROP = "prop"
    """Container for property names or values. RFC 4918 §14.18."""

    STATUS = "status"
    """HTTP status-line element. RFC 4918 §14.28."""

    ERROR = "error"
    """Precondition/postcondition error container. RFC 4918 §14.5."""

    HREF = "href"
    """URI reference element. RFC 4918 §14.7."""

    PROPFIND = "propfind"
    """PROPFIND request root element. RFC 4918 §14.20."""

    ALLPROP = "allprop"
    """Requests all dead and live properties in PROPFIND. RFC 4918 §14.2."""

    INCLUDE = "include"
    """Requests additional live properties alongside DAV:allprop. RFC 4918 §14.8."""

    PROPNAME = "propname"
    """Requests only the names of all properties defined on a resource. RFC 4918 §14.21."""

    PROPERTYUPDATE = "propertyupdate"
    """PROPPATCH request root element. RFC 4918 §14.19."""

    SET = "set"
    """Property set instruction inside propertyupdate/mkcalendar. RFC 4918 §14.26."""

    REMOVE = "remove"
    """Property remove instruction inside propertyupdate. RFC 4918 §14.23."""

    PROPERTY_SEARCH = "property-search"
    """Search criterion container inside principal-property-search. RFC 3744 §9.4."""

    MATCH = "match"
    """Substring match value inside property-search. RFC 3744 §9.4."""

    SYNC_LEVEL = "sync-level"
    """Synchronization depth scope ('1' or 'infinite') inside sync-collection. RFC 6578 §6.3."""

    LIMIT = "limit"
    """Result-count limit container inside sync-collection. RFC 5323 §5.17, RFC 6578 §3.7."""

    NRESULTS = "nresults"
    """Maximum number of results inside DAV:limit. RFC 5323 §5.17."""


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


class DavPrivilege(StrEnum):
    """Standard WebDAV ACL privilege local tag names (RFC 3744 §3)."""

    ALL = "all"
    """Aggregate of all privileges supported on the resource. RFC 3744 §3.11."""

    READ = "read"
    """Controls GET, HEAD, OPTIONS, PROPFIND, and REPORT. RFC 3744 §3.1."""

    WRITE = "write"
    """Aggregate of write-properties, write-content, bind, and unbind. RFC 3744 §3.2, §3.12."""

    WRITE_PROPERTIES = "write-properties"
    """Controls PROPPATCH modifications to dead/live properties. RFC 3744 §3.3."""

    WRITE_CONTENT = "write-content"
    """Controls PUT modifications to existing resource bodies. RFC 3744 §3.4."""

    UNLOCK = "unlock"
    """Controls UNLOCK by a principal other than the lock owner. RFC 3744 §3.5."""

    READ_ACL = "read-acl"
    """Controls PROPFIND retrieval of DAV:acl. RFC 3744 §3.6."""

    READ_CURRENT_USER_PRIVILEGE_SET = "read-current-user-privilege-set"
    """Controls PROPFIND retrieval of DAV:current-user-privilege-set. RFC 3744 §3.7."""

    WRITE_ACL = "write-acl"
    """Controls ACL method modifications. RFC 3744 §3.8."""

    BIND = "bind"
    """Controls adding new member bindings to a collection. RFC 3744 §3.9."""

    UNBIND = "unbind"
    """Controls removing member bindings from a collection. RFC 3744 §3.10."""


class CalDavPrivilege(StrEnum):
    """Standard CalDAV ACL privilege local tag names (RFC 4791 §6.1)."""

    READ_FREE_BUSY = "read-free-busy"
    """Controls CALDAV:free-busy-query access without implying DAV:read. RFC 4791 §6.1.1."""


def qname(ns: str, tag: str) -> str:
    """Construct a Clark notation namespace-qualified tag name.

    Clark Notation represents qualified XML element names in the format `{namespace_uri}local_name`.
    This notation is used natively by Python's `xml.etree.ElementTree`.

    Args:
        ns: XML namespace URI string (e.g. "DAV:" or "urn:ietf:params:xml:ns:caldav").
        tag: Local XML element tag name (e.g. "href" or "getetag").

    Returns:
        The Clark notation string, e.g., "{DAV:}href".
    """
    return f"{{{ns}}}{tag}"


def strip_ns(tag: str) -> str:
    """Strip Clark notation namespace prefix from an ElementTree tag name.

    Args:
        tag: An ElementTree element tag string (e.g. "{DAV:}href" or "href").

    Returns:
        The local tag string without namespace, e.g. "href".
    """
    if tag.startswith("{") and "}" in tag:
        return tag.split("}", 1)[1]
    return tag


# Shared Clark-notation structural tag constants
DAV_MULTISTATUS = qname(DAV, DavTag.MULTISTATUS)
DAV_RESPONSE = qname(DAV, DavTag.RESPONSE)
DAV_PROPSTAT = qname(DAV, DavTag.PROPSTAT)
DAV_PROP = qname(DAV, DavTag.PROP)
DAV_STATUS = qname(DAV, DavTag.STATUS)
DAV_ERROR = qname(DAV, DavTag.ERROR)
DAV_HREF = qname(DAV, DavTag.HREF)
DAV_SYNC_TOKEN = qname(DAV, DavProp.SYNC_TOKEN)
DAV_EXPAND_PROPERTY = qname(DAV, DavReport.EXPAND_PROPERTY)
DAV_PRINCIPAL_PROPERTY_SEARCH = qname(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH)
DAV_SYNC_COLLECTION = qname(DAV, DavReport.SYNC_COLLECTION)
CALDAV_CALENDAR_QUERY = qname(CALDAV, CalDavReport.CALENDAR_QUERY)
CALDAV_CALENDAR_MULTIGET = qname(CALDAV, CalDavReport.CALENDAR_MULTIGET)
CALDAV_FREE_BUSY_QUERY = qname(CALDAV, CalDavReport.FREE_BUSY_QUERY)
XML_LANG = qname(XML_NS, "lang")
