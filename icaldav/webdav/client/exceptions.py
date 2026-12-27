"""Client exception classes and WWW-Authenticate parsing for icaldav.

RFC References:
  - RFC 9110 Section 11.6.1: WWW-Authenticate Challenge Header Field.
  - RFC 9110 Section 11.2: Authentication Parameters and token68.
  - RFC 9110 Section 5.6.4: Quoted Strings.
  - RFC 7617: The 'Basic' HTTP Authentication Scheme.
  - RFC 6750: The OAuth 2.0 Authorization Framework: Bearer Token Usage.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.error import (
    DAV_NEED_PRIVILEGES,
    DAV_SUPPORTED_REPORT,
    DAV_VALID_SYNC_TOKEN,
    DavErrorCondition,
    MultiStatusErrorItem,
)
from icaldav.webdav.xml.namespaces import DAV

_TCHAR_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_TOKEN68_BODY_RE = re.compile(r"[0-9A-Za-z\-._~+/]+")


@dataclass(frozen=True)
class AuthChallenge:
    """Parsed HTTP authentication challenge (RFC 9110 §11.6.1).

    Attributes:
        scheme: Authentication scheme token as received on the wire.
        params: Lowercased authentication parameter names mapped to unquoted values.
        token: Optional `token68` credential string when the challenge uses token syntax.
    """

    scheme: str
    params: dict[str, str]
    token: str | None = None


def _is_qdtext_or_escaped(ch: str) -> bool:
    """Return True for a character allowed in RFC 9110 §5.6.4 qdtext/quoted-pair.

    Callers handle `"` and `\\` separately before invoking this check.
    """
    code = ord(ch)
    return ch == "\t" or 0x20 <= code <= 0x7E or 0x80 <= code <= 0xFF


def _skip_ows(header: str, pos: int) -> int:
    """Advance past RFC 9110 optional whitespace (SP / HTAB)."""
    n = len(header)
    while pos < n and header[pos] in " \t":
        pos += 1
    return pos


def _skip_to_comma(header: str, pos: int) -> int:
    """Advance to the next unquoted comma, or end-of-string if inside an open quote."""
    n = len(header)
    in_quotes = False
    while pos < n:
        ch = header[pos]
        if in_quotes:
            if ch == "\\":
                pos += 2
                continue
            if ch == '"':
                in_quotes = False
        elif ch == '"':
            in_quotes = True
        elif ch == ",":
            return pos
        pos += 1
    return n


def _read_quoted_string(header: str, pos: int) -> tuple[str, int] | None:
    """Read and unescape an RFC 9110 §5.6.4 quoted-string starting at pos."""
    n = len(header)
    pos += 1  # consume opening DQUOTE
    chars: list[str] = []
    while pos < n:
        ch = header[pos]
        if ch == '"':
            return ("".join(chars), pos + 1)
        if ch == "\\":
            if pos + 1 >= n or not _is_qdtext_or_escaped(header[pos + 1]):
                return None
            chars.append(header[pos + 1])
            pos += 2
            continue
        if not _is_qdtext_or_escaped(ch):
            return None
        chars.append(ch)
        pos += 1
    return None


def _read_param_value(header: str, pos: int) -> tuple[str, int] | None:
    """Read an auth-param value (token or quoted-string) starting at pos."""
    if pos >= len(header):
        return None
    if header[pos] == '"':
        return _read_quoted_string(header, pos)
    match = _TCHAR_RE.match(header, pos)
    if match is None:
        return None
    return (match.group(0), match.end())


def _try_read_token68(header: str, pos: int) -> tuple[str, int] | None:
    """Read an RFC 9110 §11.2 token68 value when it occupies the full challenge body."""
    match = _TOKEN68_BODY_RE.match(header, pos)
    if match is None:
        return None
    end = match.end()
    n = len(header)
    while end < n and header[end] == "=":
        end += 1
    after = _skip_ows(header, end)
    if after == n or header[after] == ",":
        return (header[pos:end], after)
    return None


def _skip_empty_list_items(header: str, pos: int) -> int:
    """Consume zero or more comma separators and any following OWS (RFC 9110 §5.6.1.2)."""
    n = len(header)
    while pos < n and header[pos] == ",":
        pos = _skip_ows(header, pos + 1)
    return pos


def _starts_auth_param(header: str, pos: int) -> bool:
    """Return True when pos begins `token BWS "="` (an auth-param, not a new scheme)."""
    match = _TCHAR_RE.match(header, pos)
    if match is None:
        return False
    eq_pos = _skip_ows(header, match.end())
    return eq_pos < len(header) and header[eq_pos] == "="


def _read_auth_params(header: str, pos: int) -> tuple[dict[str, str], int] | None:
    """Parse one or more comma-separated auth-params until a new challenge or end."""
    params: dict[str, str] = {}
    n = len(header)
    while True:
        name_match = _TCHAR_RE.match(header, pos)
        if name_match is None:
            return None
        eq_pos = _skip_ows(header, name_match.end())
        if eq_pos >= n or header[eq_pos] != "=":
            return None
        val_result = _read_param_value(header, _skip_ows(header, eq_pos + 1))
        if val_result is None:
            return None
        val, pos = val_result
        # First-wins avoids parameter-overwrite smuggling on duplicate names.
        params.setdefault(name_match.group(0).lower(), val)
        pos = _skip_ows(header, pos)
        if pos >= n:
            return (params, pos)
        if header[pos] != ",":
            return None
        pos = _skip_empty_list_items(header, pos)
        if pos >= n or not _starts_auth_param(header, pos):
            return (params, pos)


def _parse_single_challenge(header: str, pos: int) -> tuple[AuthChallenge | None, int]:
    """Parse one challenge starting at pos, returning `(challenge, next_pos)`."""
    n = len(header)
    scheme_match = _TCHAR_RE.match(header, pos)
    if scheme_match is None:
        return (None, _skip_to_comma(header, pos) + 1)
    scheme = scheme_match.group(0)
    pos = scheme_match.end()
    after_ows = _skip_ows(header, pos)
    if after_ows == n or header[after_ows] == ",":
        return (AuthChallenge(scheme=scheme, params={}), after_ows + 1)
    if header[pos] != " ":
        return (None, _skip_to_comma(header, pos) + 1)
    while pos < n and header[pos] == " ":
        pos += 1
    token_result = _try_read_token68(header, pos)
    if token_result is not None:
        token, pos = token_result
        return (AuthChallenge(scheme=scheme, params={}, token=token), pos)
    params_result = _read_auth_params(header, pos)
    if params_result is None:
        return (None, _skip_to_comma(header, pos) + 1)
    params, pos = params_result
    return (AuthChallenge(scheme=scheme, params=params), pos)


def parse_www_authenticate(headers: Sequence[str]) -> list[AuthChallenge]:
    """Parse one or more `WWW-Authenticate` header values per RFC 9110 §11.6.1.

    Preserves challenge order and repeated schemes across combined and separate
    header lines. Parameter names are lowercased; duplicate parameter names keep
    their first value. Malformed challenge segments are skipped.
    """
    results: list[AuthChallenge] = []
    for header in headers:
        pos = 0
        n = len(header)
        while pos < n:
            while pos < n and header[pos] in " \t,":
                pos += 1
            if pos >= n:
                break
            challenge, pos = _parse_single_challenge(header, pos)
            if challenge is not None:
                results.append(challenge)
    return results


class WebDavError(Exception):
    """Base exception class for all icaldav client errors."""


class WebDavResponseTooLargeError(WebDavError):
    """Exception raised when an HTTP response body exceeds the configured size limit."""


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
