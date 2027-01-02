"""Zero-dependency WebDAV protocol vocabulary, pure HTTP/ETag helpers, and Infoset codec hooks.

RFC References:
    - RFC 4918 Section 14: WebDAV XML Element Definitions (Namespace: DAV:).
    - RFC 3744: WebDAV Access Control Protocol.
    - RFC 6578: Collection Synchronization for WebDAV.
    - RFC 9110 Section 5.6.7 & Section 8.8.3: HTTP-date and ETag syntax.
"""

from __future__ import annotations

from datetime import UTC, datetime
from email.utils import format_datetime
from enum import StrEnum
from urllib.parse import quote, unquote

DAV = "DAV:"
XML_NS = "http://www.w3.org/XML/1998/namespace"


class DavProp(StrEnum):
    """Standard WebDAV property local tag names (RFC 4918, RFC 5397, RFC 3744)."""

    RESOURCETYPE = "resourcetype"
    """Identifies resource entity type (e.g. collection, principal). RFC 4918 §14.24."""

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
    """Supported report types on a collection or resource. RFC 3253 §3.1.5."""

    SUPPORTED_LIVE_PROPERTY_SET = "supported-live-property-set"
    """Supported live properties on a resource. RFC 3253 §3.1.4, RFC 5995 §3.2.1."""

    SYNC_TOKEN = "sync-token"
    """Synchronization token URI representing collection modification state. RFC 6578 §6.1."""

    SUPPORTEDLOCK = "supportedlock"
    """Supported lock scope/type combinations on the resource. RFC 4918 §15.10."""

    LOCKDISCOVERY = "lockdiscovery"
    """Listing of active locks covering the resource. RFC 4918 §15.8."""

    ADD_MEMBER = "add-member"
    """Collection member-creation target URI for POST requests. RFC 5995 §3.2.1."""

    QUOTA_AVAILABLE_BYTES = "quota-available-bytes"
    """Maximum additional storage in octets available to be allocated. RFC 4331 §3."""

    QUOTA_USED_BYTES = "quota-used-bytes"
    """Storage in octets currently counted against the quota. RFC 4331 §4."""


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
    """Property set instruction inside propertyupdate. RFC 4918 §14.26."""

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

    COLLECTION = "collection"
    """Identifies a resource as a WebDAV collection inside DAV:resourcetype. RFC 4918 §14.3."""

    SUPPORTED_REPORT = "supported-report"
    """Container for a single supported report inside DAV:supported-report-set. RFC 3253 §3.1.5."""

    SUPPORTED_LIVE_PROPERTY = "supported-live-property"
    """Container for a single supported live property inside DAV:supported-live-property-set. RFC 3253 §3.1.4."""

    REPORT = "report"
    """Wraps a report root element inside DAV:supported-report. RFC 3253 §3.1.5."""

    PROPERTY = "property"
    """Identifies a property inside DAV:expand-property or DAV:principal. RFC 3253 §3.8, RFC 3744 §5.5.1."""

    RESOURCE = "resource"
    """Resource entry inside DAV:need-privileges error body. RFC 3744 §7.1.1."""

    LOCKINFO = "lockinfo"
    """LOCK request root element describing lock scope, type, and owner. RFC 4918 §14.11."""

    LOCKSCOPE = "lockscope"
    """Specifies whether a lock is exclusive or shared. RFC 4918 §14.13."""

    LOCKTYPE = "locktype"
    """Specifies the access type of a lock (e.g. write). RFC 4918 §14.15."""

    DEPTH = "depth"
    """Lock depth element inside DAV:activelock. RFC 4918 §14.4."""

    TIMEOUT = "timeout"
    """Lock timeout element inside DAV:activelock. RFC 4918 §14.29."""

    LOCKTOKEN = "locktoken"
    """Lock token container inside DAV:activelock. RFC 4918 §14.14."""

    LOCKROOT = "lockroot"
    """Root URL of a lock inside DAV:activelock. RFC 4918 §14.12."""

    LOCKENTRY = "lockentry"
    """Supported lock scope/type pair inside DAV:supportedlock. RFC 4918 §14.10."""

    ACTIVELOCK = "activelock"
    """Describes an active lock inside DAV:lockdiscovery. RFC 4918 §14.1."""

    ACE = "ace"
    """Access Control Entry inside DAV:acl. RFC 3744 §5.5."""

    INVERT = "invert"
    """Negates a principal match inside an ACE. RFC 3744 §5.5.1."""

    GRANT = "grant"
    """Grants a set of privileges inside an ACE. RFC 3744 §5.5.2."""

    DENY = "deny"
    """Denies a set of privileges inside an ACE. RFC 3744 §5.5.2."""

    PRIVILEGE = "privilege"
    """Wraps a privilege tag inside grant/deny/supported-privilege/need-privileges. RFC 3744 §5.3."""

    UNAUTHENTICATED = "unauthenticated"
    """Matches unauthenticated requests inside DAV:principal or DAV:current-user-principal. RFC 3744 §5.5.1, RFC 5397 §3."""

    SUPPORTED_PRIVILEGE = "supported-privilege"
    """Node in the DAV:supported-privilege-set hierarchy. RFC 3744 §5.3."""

    ABSTRACT = "abstract"
    """Marks a privilege as abstract (cannot be directly granted/denied). RFC 3744 §5.3."""

    PROTECTED = "protected"
    """Marks an ACE as server-protected. RFC 3744 §5.5.3."""

    INHERITED = "inherited"
    """Indicates the ancestor URL from which an ACE is inherited. RFC 3744 §5.5.4."""

    MKCOL = "mkcol"
    """Extended MKCOL request root element. RFC 5689 §5.1."""

    MKCOL_RESPONSE = "mkcol-response"
    """Extended MKCOL response root element. RFC 5689 §5.2."""


class DavError(StrEnum):
    """Standard WebDAV precondition/postcondition error element names (RFC 4918 §16, RFC 3253, RFC 3744, RFC 6578)."""

    NEED_PRIVILEGES = "need-privileges"
    """Caller lacks required ACL privilege on the target resource. RFC 3744 §7.1.1."""

    LOCK_TOKEN_SUBMITTED = "lock-token-submitted"
    """Request modified a locked resource without submitting its lock token. RFC 4918 §16."""

    CANNOT_MODIFY_PROTECTED_PROPERTY = "cannot-modify-protected-property"
    """PROPPATCH attempted to modify a protected live property. RFC 4918 §16."""

    NO_CONFLICTING_LOCK = "no-conflicting-lock"
    """LOCK request conflicts with an existing lock. RFC 4918 §16."""

    LOCK_TOKEN_MATCHES_REQUEST_URI = "lock-token-matches-request-uri"
    """UNLOCK or lock refresh token does not match the Request-URI. RFC 4918 §16."""

    PROPFIND_FINITE_DEPTH = "propfind-finite-depth"
    """Server refused Depth: infinity PROPFIND on a collection. RFC 4918 §16."""

    SUPPORTED_REPORT = "supported-report"
    """Requested REPORT type is not supported on this resource. RFC 3253 §3.6."""

    VALID_SYNC_TOKEN = "valid-sync-token"
    """Submitted sync-token is invalid or expired. RFC 6578 §3.2."""

    SYNC_TRAVERSAL_SUPPORTED = "sync-traversal-supported"
    """Server does not support the requested sync-level traversal. RFC 6578 §3.2."""

    NUMBER_OF_MATCHES_WITHIN_LIMITS = "number-of-matches-within-limits"
    """Result set exceeded server or client limit. RFC 3253 §3.8, RFC 6578 §3.7."""

    QUOTA_NOT_EXCEEDED = "quota-not-exceeded"
    """Request would cause the allocated storage quota to be exceeded. RFC 4331 §6."""

    SUFFICIENT_DISK_SPACE = "sufficient-disk-space"
    """Insufficient physical disk space to execute the request. RFC 4331 §6."""

    RESOURCE_MUST_BE_NULL = "resource-must-be-null"
    """MKCALENDAR target URI already maps to a resource. RFC 4791 §5.3.1."""

    VALID_RESOURCETYPE = "valid-resourcetype"
    """Extended MKCOL requested an unsupported DAV:resourcetype value. RFC 5689 §3.3."""

    # RFC 3744 §8.1.1 ACL method preconditions
    NO_ACE_CONFLICT = "no-ace-conflict"
    NO_PROTECTED_ACE_CONFLICT = "no-protected-ace-conflict"
    NO_INHERITED_ACE_CONFLICT = "no-inherited-ace-conflict"
    LIMITED_NUMBER_OF_ACES = "limited-number-of-aces"
    DENY_BEFORE_GRANT = "deny-before-grant"
    GRANT_ONLY = "grant-only"
    NO_INVERT = "no-invert"
    NO_ABSTRACT = "no-abstract"
    NOT_SUPPORTED_PRIVILEGE = "not-supported-privilege"
    MISSING_REQUIRED_PRINCIPAL = "missing-required-principal"
    RECOGNIZED_PRINCIPAL = "recognized-principal"
    ALLOWED_PRINCIPAL = "allowed-principal"


class DavAttr(StrEnum):
    """Standard WebDAV XML attribute names (RFC 3253 §3.8)."""

    NAME = "name"
    NAMESPACE = "namespace"


class Depth(StrEnum):
    """WebDAV Depth header values (RFC 4918 §10.2)."""

    ZERO = "0"
    ONE = "1"
    INFINITY = "infinity"


class SyncLevel(StrEnum):
    """WebDAV sync-collection DAV:sync-level values (RFC 6578 §6.3)."""

    ONE = "1"
    INFINITE = "infinite"


class Overwrite(StrEnum):
    """WebDAV Overwrite header values (RFC 4918 §10.6)."""

    TRUE = "T"
    FALSE = "F"


class PreferToken(StrEnum):
    """WebDAV Prefer / Preference-Applied header tokens (RFC 7240, RFC 8144)."""

    RETURN_MINIMAL = "return=minimal"
    """Request minimal response verbosity. RFC 7240 §4.2, RFC 8144 §2."""

    RETURN_REPRESENTATION = "return=representation"
    """Request current resource representation in response. RFC 7240 §4.2, RFC 8144 §3."""

    DEPTH_NOROOT = "depth-noroot"
    """Exclude target root resource on Depth: 1 or infinity requests. RFC 8144 §4."""


class LockScope(StrEnum):
    """WebDAV lock scope element local names (RFC 4918 §14.6, §14.27)."""

    EXCLUSIVE = "exclusive"
    SHARED = "shared"


class LockType(StrEnum):
    """WebDAV lock type element local names (RFC 4918 §14.30)."""

    WRITE = "write"


LOCK_TIMEOUT_INFINITE = "Infinite"
"""RFC 4918 §10.7 Timeout header/element token for an infinite lock timeout."""

LOCK_TIMEOUT_SECOND_PREFIX = "Second-"
"""RFC 4918 §10.7 Timeout header/element prefix for duration in seconds."""


class DavCompliance(StrEnum):
    """WebDAV DAV response header compliance class tokens (RFC 4918 §18.1–§18.3, RFC 3744 §7.2, RFC 5689 §3.1)."""

    CLASS_1 = "1"
    CLASS_2 = "2"
    CLASS_3 = "3"
    ACCESS_CONTROL = "access-control"
    EXTENDED_MKCOL = "extended-mkcol"


class HttpMethod(StrEnum):
    """HTTP, WebDAV, and CalDAV request method names (RFC 9110, RFC 4918, RFC 3253, RFC 3744, RFC 4791)."""

    OPTIONS = "OPTIONS"
    GET = "GET"
    HEAD = "HEAD"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PROPFIND = "PROPFIND"
    PROPPATCH = "PROPPATCH"
    MKCOL = "MKCOL"
    MKCALENDAR = "MKCALENDAR"
    COPY = "COPY"
    MOVE = "MOVE"
    LOCK = "LOCK"
    UNLOCK = "UNLOCK"
    REPORT = "REPORT"
    ACL = "ACL"


class HttpHeader(StrEnum):
    """Standard HTTP and WebDAV header field names (RFC 9110/9111/9112, RFC 4918 §10)."""

    ACCEPT = "Accept"
    ACCEPT_RANGES = "Accept-Ranges"
    ALLOW = "Allow"
    AUTHENTICATION_INFO = "Authentication-Info"
    AUTHORIZATION = "Authorization"
    CACHE_CONTROL = "Cache-Control"
    CONNECTION = "Connection"
    CONTENT_ENCODING = "Content-Encoding"
    CONTENT_LENGTH = "Content-Length"
    CONTENT_LOCATION = "Content-Location"
    CONTENT_RANGE = "Content-Range"
    CONTENT_TYPE = "Content-Type"
    COOKIE = "Cookie"
    DAV = "DAV"
    DEPTH = "Depth"
    DESTINATION = "Destination"
    ETAG = "ETag"
    EXPECT = "Expect"
    HOST = "Host"
    IF = "If"
    IF_MATCH = "If-Match"
    IF_MODIFIED_SINCE = "If-Modified-Since"
    IF_NONE_MATCH = "If-None-Match"
    IF_RANGE = "If-Range"
    IF_UNMODIFIED_SINCE = "If-Unmodified-Since"
    LAST_MODIFIED = "Last-Modified"
    LOCATION = "Location"
    LOCK_TOKEN = "Lock-Token"
    OVERWRITE = "Overwrite"
    PREFER = "Prefer"
    PREFERENCE_APPLIED = "Preference-Applied"
    RANGE = "Range"
    TIMEOUT = "Timeout"
    TRANSFER_ENCODING = "Transfer-Encoding"
    VARY = "Vary"
    WWW_AUTHENTICATE = "WWW-Authenticate"
    X_CONTENT_TYPE_OPTIONS = "X-Content-Type-Options"
    X_FORWARDED_PROTO = "X-Forwarded-Proto"


class MediaType(StrEnum):
    """Standard HTTP/WebDAV media types (RFC 7303, RFC 2046)."""

    XML = "application/xml"
    XML_UTF8 = "application/xml; charset=utf-8"
    OCTET_STREAM = "application/octet-stream"
    TEXT_PLAIN = "text/plain"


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


def is_quoted_strong_etag(value: str) -> bool:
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
    if is_quoted_strong_etag(value):
        return value
    if value.startswith("W/") and is_quoted_strong_etag(value[2:]):
        return value
    if '"' in value or value.startswith("W/"):
        raise ValueError(f"Invalid ETag value: {etag!r}")
    return f'"{value}"'


def unquote_etag(etag: str) -> str:
    """Remove surrounding quotes from a strong ETag while preserving weak ETags (`W/"..."`)."""
    value = etag.strip()
    if is_quoted_strong_etag(value):
        return value[1:-1]
    return value
