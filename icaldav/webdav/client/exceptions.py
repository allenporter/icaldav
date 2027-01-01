"""Client exception classes and `<DAV:error>` classification for `icaldav.webdav.client`."""

from collections.abc import Mapping, Sequence

from icaldav.webdav.auth import parse_www_authenticate
from icaldav.webdav.protocol import DAV, DavError
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.error import (
    DAV_NEED_PRIVILEGES,
    DAV_SUPPORTED_REPORT,
    DAV_VALID_SYNC_TOKEN,
    DavErrorCondition,
    MultiStatusErrorItem,
)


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
    PropertyTag(DAV, DavError.LOCK_TOKEN_SUBMITTED): WebDavLockError,
    PropertyTag(DAV, DavError.NO_CONFLICTING_LOCK): WebDavLockError,
    PropertyTag(DAV, DavError.LOCK_TOKEN_MATCHES_REQUEST_URI): WebDavLockError,
    PropertyTag(
        DAV, DavError.CANNOT_MODIFY_PROTECTED_PROPERTY
    ): WebDavProtectedPropertyError,
    DAV_VALID_SYNC_TOKEN: WebDavSyncTokenError,
    DAV_SUPPORTED_REPORT: WebDavUnsupportedReportError,
    PropertyTag(DAV, DavError.PROPFIND_FINITE_DEPTH): WebDavPropfindDepthError,
    PropertyTag(DAV, DavError.NO_ACE_CONFLICT): WebDavPreconditionError,
    PropertyTag(DAV, DavError.NO_PROTECTED_ACE_CONFLICT): WebDavPreconditionError,
    PropertyTag(DAV, DavError.NO_INHERITED_ACE_CONFLICT): WebDavPreconditionError,
    PropertyTag(DAV, DavError.LIMITED_NUMBER_OF_ACES): WebDavPreconditionError,
    PropertyTag(DAV, DavError.DENY_BEFORE_GRANT): WebDavPreconditionError,
    PropertyTag(DAV, DavError.GRANT_ONLY): WebDavPreconditionError,
    PropertyTag(DAV, DavError.NO_INVERT): WebDavPreconditionError,
    PropertyTag(DAV, DavError.NO_ABSTRACT): WebDavPreconditionError,
    PropertyTag(DAV, DavError.NOT_SUPPORTED_PRIVILEGE): WebDavPreconditionError,
    PropertyTag(DAV, DavError.MISSING_REQUIRED_PRINCIPAL): WebDavPreconditionError,
    PropertyTag(DAV, DavError.RECOGNIZED_PRINCIPAL): WebDavPreconditionError,
    PropertyTag(DAV, DavError.ALLOWED_PRINCIPAL): WebDavPreconditionError,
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


__all__ = [
    "WEBDAV_ERROR_CLASSES",
    "WebDavAuthError",
    "WebDavError",
    "WebDavLockError",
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
]
