"""Client exception classes and `<DAV:error>` classification for `icaldav.webdav.client`."""

from collections.abc import Mapping, Sequence

from icaldav.webdav.auth import parse_www_authenticate
from icaldav.webdav.protocol import DAV, DavTag, HttpMethod, qname
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import peek_root_tag
from icaldav.webdav.xml.error import (
    DAV_NEED_PRIVILEGES,
    DAV_SUPPORTED_REPORT,
    DAV_VALID_SYNC_TOKEN,
    DavErrorCondition,
    MultiStatusErrorItem,
    looks_like_xml,
    parse_dav_error,
)
from icaldav.webdav.xml.namespaces import DAV_ERROR
from icaldav.webdav.xml.proppatch import MkcolPropstat, parse_mkcol_response

_DAV_MKCOL_RESPONSE = qname(DAV, DavTag.MKCOL_RESPONSE)


class WebDavError(Exception):
    """Base exception class for all icaldav client errors."""


class WebDavResponseTooLargeError(WebDavError):
    """Exception raised when an HTTP response body exceeds the configured size limit."""


class WebDavRedirectError(WebDavError):
    """Exception raised when an HTTP redirect violates safety or hop-limit rules."""


_MAX_MULTISTATUS_SUMMARY_ITEMS = 5


class WebDavMultiStatusError(WebDavError):
    """Exception raised when a method such as COPY or MOVE fails with 207 Multi-Status."""

    def __init__(
        self,
        url: str,
        status: int,
        errors: Sequence[MultiStatusErrorItem],
    ) -> None:
        """Initialize with target URL, HTTP status code, and parsed per-href errors."""
        self.url = url
        self.status = status
        self.errors = tuple(errors)
        if self.errors:
            shown = self.errors[:_MAX_MULTISTATUS_SUMMARY_ITEMS]
            summary = ", ".join(f"{item.href} ({item.status})" for item in shown)
            remaining = len(self.errors) - len(shown)
            if remaining:
                summary += f", ... (+{remaining} more)"
        else:
            summary = "no error details"
        super().__init__(
            f"WebDAV Multi-Status error for {url} (HTTP {status}): {summary}"
        )


def _format_conditions(conditions: Sequence[PropertyTag]) -> str:
    return ", ".join(f"{{{tag.namespace}}}{tag.name}" for tag in conditions)


def _collect_hrefs(details: Sequence[DavErrorCondition]) -> tuple[str, ...]:
    return tuple(href for detail in details for href in detail.hrefs)


class WebDavPreconditionError(WebDavError):
    """Exception raised for HTTP 412 or WebDAV `<DAV:error>` precondition failures (RFC 4918 §16)."""

    def __init__(
        self,
        url: str,
        status: int,
        conditions: Sequence[PropertyTag] = (),
        *,
        details: Sequence[DavErrorCondition] = (),
        message: str | None = None,
    ) -> None:
        """Initialize with target URL, HTTP status code, parsed error conditions, and optional message."""
        self.url = url
        self.status = status
        if details:
            self.details = tuple(details)
            self.conditions = tuple(detail.tag for detail in self.details)
        else:
            self.conditions = tuple(conditions)
            self.details = tuple(DavErrorCondition(tag=tag) for tag in self.conditions)
        if message is None:
            message = (
                f"WebDAV precondition failed for {url} (HTTP {status}): "
                f"{_format_conditions(self.conditions)}"
            )
        super().__init__(message)

    @property
    def hrefs(self) -> tuple[str, ...]:
        """All `<DAV:href>` values reported inside the `<DAV:error>` conditions."""
        return _collect_hrefs(self.details)


class WebDavLockError(WebDavPreconditionError):
    """Precondition error for lock-related failures (RFC 4918 §16)."""


class WebDavProtectedPropertyError(WebDavPreconditionError):
    """Precondition error when attempting to modify a protected property (RFC 4918 §16)."""


class WebDavSyncTokenError(WebDavPreconditionError):
    """Precondition error for invalid or expired `DAV:sync-token` values (RFC 6578 §3.2)."""


class WebDavUnsupportedReportError(WebDavPreconditionError):
    """Precondition error for unsupported REPORT types (RFC 3253 / RFC 6578)."""


class WebDavPropfindDepthError(WebDavPreconditionError):
    """Precondition error when infinite-depth PROPFIND is disallowed (RFC 4918 §16)."""


class WebDavMkcolError(WebDavPreconditionError):
    """Error raised when Extended MKCOL fails with a `<DAV:mkcol-response>` body (RFC 5689 §3, §5.2)."""

    def __init__(
        self,
        url: str,
        status: int,
        propstats: Sequence[MkcolPropstat],
    ) -> None:
        """Initialize with target URL, HTTP status code, and parsed `<DAV:propstat>` entries."""
        self.propstats = tuple(propstats)
        details = tuple(
            cond for propstat in self.propstats for cond in propstat.error_conditions
        )
        parts = [
            f"{{{tag.namespace}}}{tag.name} ({propstat.status})"
            for propstat in self.propstats
            for tag in propstat.props
        ]
        summary = ", ".join(parts) or ", ".join(
            f"HTTP {propstat.status}" for propstat in self.propstats
        )
        descriptions = "; ".join(
            propstat.description for propstat in self.propstats if propstat.description
        )
        detail_suffix = f" ({descriptions})" if descriptions else ""
        message = (
            f"Extended MKCOL failed for {url} (HTTP {status}): "
            f"{summary or 'no property details'}{detail_suffix}"
        )
        super().__init__(url=url, status=status, details=details, message=message)


class WebDavAuthError(WebDavError):
    """Exception raised when WebDAV authentication fails (HTTP 401/403 or OAuth callback error).

    RFC Reference:
        - RFC 9110 Section 11.6.1: WWW-Authenticate Header Field.
    """

    def __init__(
        self,
        url: str,
        status: int,
        challenges: Sequence[str] | None = None,
        *,
        message: str | None = None,
    ) -> None:
        """Initialize WebDavAuthError with request URL, HTTP status code, and raw challenges.

        Args:
            url: Target URL that returned the authentication error.
            status: HTTP status code (401 or 403; synthetic for OAuth callback errors).
            challenges: Optional list of raw WWW-Authenticate header challenge strings.
            message: Optional keyword-only error string replacing the default formatted
                HTTP challenge message.
        """
        self.url = url
        self.status = status
        self.challenges = list(challenges) if challenges else []

        if message is None:
            schemes = self.parse_schemes(self.challenges)
            scheme_str = ", ".join(schemes) if schemes else "Unspecified"
            message = (
                f"Authentication failed for {url} (HTTP {status}). "
                f"Supported schemes: {scheme_str}"
            )
        super().__init__(message)

    @staticmethod
    def parse_schemes(challenges: Sequence[str]) -> list[str]:
        """Extract deduplicated title-cased authentication scheme names from challenges.

        Args:
            challenges: Sequence of raw WWW-Authenticate header field values.

        Returns:
            List of unique scheme names in first-seen order (title-cased).
        """
        schemes: list[str] = []
        for challenge in parse_www_authenticate(challenges):
            scheme = challenge.scheme.title()
            if scheme not in schemes:
                schemes.append(scheme)
        return schemes


class WebDavNeedPrivilegesError(WebDavAuthError):
    """Authorization error raised for HTTP 403 `<DAV:need-privileges>` (RFC 3744 §7.1.1)."""

    def __init__(
        self,
        url: str,
        status: int,
        details: Sequence[DavErrorCondition],
        *,
        challenges: Sequence[str] | None = None,
    ) -> None:
        """Initialize with target URL, HTTP status code, and parsed `<DAV:error>` details."""
        self.details = tuple(details)
        self.conditions = tuple(detail.tag for detail in self.details)
        message = (
            f"Authentication failed for {url} (HTTP {status}): "
            f"{_format_conditions(self.conditions)}"
        )
        super().__init__(url=url, status=status, challenges=challenges, message=message)

    @property
    def hrefs(self) -> tuple[str, ...]:
        """All `<DAV:href>` values reported inside `<DAV:need-privileges>` or sibling conditions."""
        return _collect_hrefs(self.details)


WEBDAV_ERROR_CLASSES: dict[PropertyTag, type[WebDavPreconditionError]] = {
    PropertyTag(DAV, "lock-token-submitted"): WebDavLockError,
    PropertyTag(DAV, "no-conflicting-lock"): WebDavLockError,
    PropertyTag(DAV, "lock-token-matches-request-uri"): WebDavLockError,
    PropertyTag(DAV, "cannot-modify-protected-property"): WebDavProtectedPropertyError,
    DAV_VALID_SYNC_TOKEN: WebDavSyncTokenError,
    DAV_SUPPORTED_REPORT: WebDavUnsupportedReportError,
    PropertyTag(DAV, "propfind-finite-depth"): WebDavPropfindDepthError,
}


def classify_dav_error(
    url: str,
    status: int,
    details: Sequence[DavErrorCondition],
    *,
    error_classes: Mapping[PropertyTag, type[WebDavPreconditionError]] | None = None,
) -> WebDavPreconditionError | WebDavNeedPrivilegesError | None:
    """Map parsed `<DAV:error>` conditions to the most specific WebDAV/CalDAV exception.

    Returns `None` when `details` is empty or when an HTTP 403 body contains only
    unrecognized conditions (allowing callers to fall through to `WebDavAuthError`).
    """
    if not details:
        return None
    if status == 403 and any(detail.tag == DAV_NEED_PRIVILEGES for detail in details):
        return WebDavNeedPrivilegesError(url=url, status=status, details=details)
    mapping = (
        WEBDAV_ERROR_CLASSES
        if error_classes is None
        else {**WEBDAV_ERROR_CLASSES, **error_classes}
    )
    for detail in details:
        exc_cls = mapping.get(detail.tag)
        if exc_cls is not None:
            return exc_cls(url=url, status=status, details=details)
    if status == 403:
        return None
    return WebDavPreconditionError(url=url, status=status, details=details)


def classify_error_body(
    method: str,
    url: str,
    status: int,
    body: bytes,
    *,
    is_precondition_status: bool,
    error_classes: Mapping[PropertyTag, type[WebDavPreconditionError]] | None = None,
) -> WebDavPreconditionError | WebDavNeedPrivilegesError | None:
    """Dispatch an XML error body once by root tag into a typed WebDAV/MKCOL exception."""
    if not body or not looks_like_xml(body):
        return None
    root_tag = peek_root_tag(body)
    if is_precondition_status and root_tag == DAV_ERROR:
        details = parse_dav_error(body)
        if not details:
            return None
        return classify_dav_error(
            url=url, status=status, details=details, error_classes=error_classes
        )
    if method == HttpMethod.MKCOL and root_tag == _DAV_MKCOL_RESPONSE:
        try:
            propstats = parse_mkcol_response(body)
        except ValueError:
            return None
        return WebDavMkcolError(url=url, status=status, propstats=propstats)
    return None


__all__ = [
    "WEBDAV_ERROR_CLASSES",
    "WebDavAuthError",
    "WebDavError",
    "WebDavLockError",
    "WebDavMkcolError",
    "WebDavMultiStatusError",
    "WebDavNeedPrivilegesError",
    "WebDavPreconditionError",
    "WebDavPropfindDepthError",
    "WebDavProtectedPropertyError",
    "WebDavRedirectError",
    "WebDavResponseTooLargeError",
    "WebDavSyncTokenError",
    "WebDavUnsupportedReportError",
    "classify_dav_error",
    "classify_error_body",
]
