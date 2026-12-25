"""Zero-dependency WebDAV/CalDAV protocol vocabulary, pure HTTP/ETag helpers, and Infoset codec hooks.

This module sits at the base of the `server -> xml -> engine -> store` dependency DAG
and intentionally imports only the Python standard library (no `xml`, `aiohttp`, or
internal `icaldav` submodules).

RFC References:
    - RFC 4918 Section 14: WebDAV XML Element Definitions (Namespace: DAV:).
    - RFC 4791 Section 3: CalDAV XML Namespaces (Namespace: urn:ietf:params:xml:ns:caldav).
    - RFC 3744: WebDAV Access Control Protocol.
    - RFC 6578: Collection Synchronization for WebDAV.
    - RFC 9110 Section 5.6.7 & Section 8.8.3: HTTP-date and ETag syntax.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import format_datetime
from enum import StrEnum
from urllib.parse import quote, unquote

DAV = "DAV:"
CALDAV = "urn:ietf:params:xml:ns:caldav"
CALSERVER = "http://calendarserver.org/ns/"
XML_NS = "http://www.w3.org/XML/1998/namespace"

XML_INFOSET_PREFIX = "\x00xml:"
"""Internal sentinel prefix for stored XML Infoset dead-property payloads (U+0000 is illegal in XML 1.0 text)."""

DEFAULT_CALENDAR_CONTENT_TYPE = "text/calendar; charset=utf-8"
"""Default HTTP Content-Type emitted for stored iCalendar object resources."""


class DavProp(StrEnum):
    """Standard WebDAV property local tag names (RFC 4918, RFC 5397, RFC 3744)."""

    RESOURCETYPE = "resourcetype"
    """Identifies resource entity type (e.g. collection, calendar). RFC 4918 §14.24."""

    GETETAG = "getetag"
    """Entity tag for cache control and optimistic concurrency diffing. RFC 4918 §14.19."""

    GETLASTMODIFIED = "getlastmodified"
    """HTTP Last-Modified timestamp formatted as an RFC 1123 GMT date. RFC 4918 §15.7."""

    CREATIONDATE = "creationdate"
    """Resource creation timestamp formatted as an RFC 3339 date-time. RFC 4918 §15.1."""

    GETCONTENTLENGTH = "getcontentlength"
    """HTTP Content-Length byte count returned by GET. RFC 4918 §15.4."""

    GETCONTENTTYPE = "getcontenttype"
    """HTTP Content-Type media type returned by GET. RFC 4918 §15.5."""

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

    ACL_PRINCIPAL_PROP_SET = "acl-principal-prop-set"
    """Returns properties for all principals listed in a resource's ACL. RFC 3744 §9.2."""

    PRINCIPAL_MATCH = "principal-match"
    """Finds members matching the current user principal. RFC 3744 §9.3."""

    PRINCIPAL_PROPERTY_SEARCH = "principal-property-search"
    """Searches principal resources by property criteria. RFC 3744 §9.4."""

    PRINCIPAL_SEARCH_PROPERTY_SET = "principal-search-property-set"
    """Lists searchable principal properties on a collection. RFC 3744 §9.5."""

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

    APPLY_TO_PRINCIPAL_COLLECTION_SET = "apply-to-principal-collection-set"
    """Directs principal-property-search to DAV:principal-collection-set. RFC 3744 §9.4."""

    PRINCIPAL_PROPERTY = "principal-property"
    """Identifies a principal-valued property to match in principal-match. RFC 3744 §9.3."""

    SELF = "self"
    """Matches the current user principal or its groups in principal-match. RFC 3744 §9.3."""

    PRINCIPAL_SEARCH_PROPERTY = "principal-search-property"
    """Entry advertising a searchable principal property. RFC 3744 §9.5.1."""

    DESCRIPTION = "description"
    """Human-readable description of a searchable principal property. RFC 3744 §9.5.2."""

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
    """Construct a Clark notation namespace-qualified tag name (`{ns}tag`)."""
    return f"{{{ns}}}{tag}"


def strip_ns(tag: str) -> str:
    """Strip Clark notation namespace prefix from a qualified tag name."""
    if tag.startswith("{") and "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def format_http_date(dt: datetime) -> str:
    """Format a datetime as an IMF-fixdate HTTP-date string in GMT (RFC 9110 §5.6.7)."""
    utc = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return format_datetime(utc, usegmt=True)


def format_rfc3339(dt: datetime) -> str:
    """Format a datetime as an RFC 3339 UTC timestamp string (RFC 4918 §15.1)."""
    utc = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def is_valid_path_segment(decoded: str) -> bool:
    """Return True iff a decoded path segment has no traversal, separators, or control chars."""
    return (
        bool(decoded)
        and decoded not in (".", "..")
        and "/" not in decoded
        and "\\" not in decoded
        and not any(ord(c) < 0x20 or ord(c) == 0x7F for c in decoded)
    )


def decode_wire_path_segments(
    raw_path: str, *, allow_empty: bool = False
) -> list[str] | None:
    """Validate and single-decode wire URL path segments strictly (UTF-8).

    Rejects dot-segments (`.`/`..`, raw or percent-encoded), invalid UTF-8
    escapes, decoded `/` or `\\`, control characters (`< 0x20`, `0x7F`), and
    (when `allow_empty` is False) non-leading-slash paths or empty interior
    segments (`//`).
    """
    path_part = raw_path.split("?", 1)[0]
    if not allow_empty:
        if not path_part.startswith("/"):
            return None
        if path_part == "/":
            return []
        trimmed = path_part[1:-1] if path_part.endswith("/") else path_part[1:]
        raw_segments = trimmed.split("/")
    else:
        raw_segments = [seg for seg in path_part.split("/") if seg]
    segments: list[str] = []
    for raw_seg in raw_segments:
        try:
            decoded = unquote(raw_seg, errors="strict")
        except UnicodeDecodeError:
            return None
        if not is_valid_path_segment(decoded):
            return None
        segments.append(decoded)
    return segments


def encode_href_path(decoded_path: str) -> str:
    """Percent-encode a decoded local URI path for RFC 4918 §8.3 `<DAV:href>` output."""
    return quote(decoded_path, safe="/")


def encode_wire_href(href: str) -> str:
    """Percent-encode a local path for `<DAV:href>`, leaving external/scheme-relative URIs intact."""
    if href.startswith("/") and not href.startswith("//"):
        return encode_href_path(href)
    return href


def _is_quoted_strong_etag(value: str) -> bool:
    """Return True if `value` is a double-quoted strong ETag with no inner quotes."""
    return (
        len(value) >= 2
        and value[0] == '"'
        and value[-1] == '"'
        and '"' not in value[1:-1]
    )


def format_etag(etag: str) -> str:
    """Format an entity tag as a quoted HTTP ETag header value.

    Preserves quoted strong ETags (`"abc"`) and weak ETags (`W/"abc"`)
    without double-quoting, and wraps unquoted values (including `""`) in
    double quotes. Raises `ValueError` for embedded quotes or an unquoted
    `W/` weak indicator.
    """
    value = etag.strip()
    if _is_quoted_strong_etag(value):
        return value
    if value.startswith("W/") and _is_quoted_strong_etag(value[2:]):
        return value
    if '"' in value or value.startswith("W/"):
        raise ValueError(f"Invalid ETag value: {etag!r}")
    return f'"{value}"'


def unquote_etag(etag: str) -> str:
    """Remove surrounding quotes from a strong ETag while preserving weak ETags (`W/"..."`)."""
    value = etag.strip()
    if _is_quoted_strong_etag(value):
        return value[1:-1]
    return value


def is_infoset_value(val: object) -> bool:
    """Return True if `val` is an encoded XML Infoset dead-property payload."""
    return isinstance(val, str) and val.startswith(XML_INFOSET_PREFIX)


def strip_infoset_prefix(stored_value: str) -> str:
    """Strip the internal XML Infoset prefix from a stored dead-property string."""
    return stored_value.removeprefix(XML_INFOSET_PREFIX)


@dataclass(frozen=True)
class InfosetCodec:
    """Dependency-injected decoders for XML Infoset dead-property payloads."""

    extract_plain_text: Callable[[str], str]
    parse_supported_calendar_component_set: Callable[[str], tuple[str, ...]]
    extract_hrefs: Callable[[str], list[str]]


_registered_infoset_codec: InfosetCodec | None = None


def register_infoset_codec(codec: InfosetCodec) -> None:
    """Register the XML Infoset decoder implementation provided by `icaldav.xml.codec`."""
    global _registered_infoset_codec
    _registered_infoset_codec = codec


def _resolve_infoset_codec(codec: InfosetCodec | None) -> InfosetCodec:
    """Return `codec` if given, or the registered InfosetCodec, failing closed if absent."""
    active = codec if codec is not None else _registered_infoset_codec
    if active is None:
        raise ValueError(
            "XML Infoset codec is not registered; import icaldav.xml.codec or pass codec"
        )
    return active


def decode_plain_text_property_value(
    stored_value: str,
    *,
    codec: InfosetCodec | None = None,
) -> str:
    """Extract plain PCDATA text from a stored property value, unwrapping XML Infoset if needed."""
    if not is_infoset_value(stored_value):
        return stored_value
    return _resolve_infoset_codec(codec).extract_plain_text(stored_value)


def decode_supported_calendar_component_set(
    raw_value: str,
    *,
    codec: InfosetCodec | None = None,
) -> tuple[str, ...]:
    """Decode a stored `<CALDAV:supported-calendar-component-set>` Infoset payload."""
    if not is_infoset_value(raw_value):
        raise ValueError(
            "CALDAV:supported-calendar-component-set must contain at least one CALDAV:comp element"
        )
    return _resolve_infoset_codec(codec).parse_supported_calendar_component_set(
        raw_value
    )


def decode_infoset_hrefs(
    stored_value: str,
    *,
    codec: InfosetCodec | None = None,
) -> list[str]:
    """Extract unique leaf `<DAV:href>` URIs from an XML Infoset dead-property payload."""
    if not is_infoset_value(stored_value):
        return []
    return _resolve_infoset_codec(codec).extract_hrefs(stored_value)
