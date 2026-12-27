"""Clean-room RFC 4918 §8.3 / RFC 3986 URI percent-encoding predicates."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote, urlsplit

from ..invariant_schema import InvariantExample
from ..oracle_policy import PolicyConfig
from .common import InvariantPredicate

# RFC 3986 §3.3 path-absolute characters allowed without percent-encoding (no space, %, ?, #, or non-ASCII).
_VALID_HREF_PATH_RE = re.compile(
    r"^/(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9\-._~:/@!$&'()*+,;=])*\Z"
)
_ABSOLUTE_HREF_RE = re.compile(
    r"^[A-Za-z][A-Za-z0-9+.\-]*://(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9\-._~:\[\]@!$&'()*+,;=])+"
    r"/(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9\-._~:/@!$&'()*+,;=])*\Z"
)


def _is_absolute_uri(href: str) -> bool:
    try:
        parsed = urlsplit(href)
    except ValueError:
        return False
    return bool(parsed.scheme and parsed.netloc)


def _check_href_format_consistency(hrefs: list[str]) -> list[str]:
    formats = {"absolute" if _is_absolute_uri(h) else "relative" for h in hrefs}
    if len(formats) > 1:
        return [
            f"Multi-Status mixes relative and absolute <DAV:href> formats: {hrefs!r}"
        ]
    return []


def _validate_href_syntax_and_decode(href: object) -> tuple[str | None, list[str]]:
    if not isinstance(href, str) or not href:
        return None, [f"Missing or empty <DAV:href>: {href!r}"]
    if not (_VALID_HREF_PATH_RE.fullmatch(href) or _ABSOLUTE_HREF_RE.fullmatch(href)):
        return None, [
            f"<DAV:href> contains unencoded or disallowed URI characters: {href!r}"
        ]
    try:
        decoded = unquote(href, errors="strict")
    except UnicodeDecodeError as err:
        return None, [
            f"<DAV:href> contains invalid UTF-8 percent-encoding {href!r}: {err}"
        ]
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in decoded):
        return None, [
            f"<DAV:href> contains control characters after decoding: {href!r}"
        ]
    try:
        path_part = urlsplit(href).path
    except ValueError as err:
        return None, [f"<DAV:href> is not a valid URI {href!r}: {err}"]
    for raw_seg in path_part.split("/"):
        if unquote(raw_seg, errors="strict") in (".", ".."):
            return None, [f"<DAV:href> MUST NOT contain dot-segments: {href!r}"]
    return decoded, []


def _check_single_href(
    href: object,
    *,
    expected_href: object,
    expected_decoded: object,
    expected_prefix: object,
) -> list[str]:
    decoded, violations = _validate_href_syntax_and_decode(href)
    if violations or not isinstance(href, str):
        return violations
    if isinstance(expected_href, str) and href != expected_href:
        violations.append(f"Expected <DAV:href> {expected_href!r}, got {href!r}")
    if isinstance(expected_decoded, str) and decoded != expected_decoded:
        violations.append(
            f"Expected single-decoded <DAV:href> {expected_decoded!r}, got {decoded!r} (wire: {href!r})"
        )
    if isinstance(expected_prefix, str) and not urlsplit(href).path.startswith(
        expected_prefix
    ):
        violations.append(
            f"<DAV:href> {href!r} does not match Request-URI prefix {expected_prefix!r}"
        )
    return violations


def _check_href_list(hrefs: list[str], op: dict[str, Any]) -> list[str]:
    # RFC 4918 §14.16 allows zero <DAV:response> entries (`response*`).
    if not hrefs and "expected_hrefs" not in op:
        raise ValueError(
            "Expected at least one <DAV:href> in Multi-Status or operation.expected_hrefs"
        )
    violations = _check_href_format_consistency(hrefs)
    expected_prefix = op.get("expected_prefix")
    for h in hrefs:
        violations.extend(
            _check_single_href(
                h,
                expected_href=None,
                expected_decoded=None,
                expected_prefix=expected_prefix,
            )
        )
    expected_hrefs = op.get("expected_hrefs")
    if isinstance(expected_hrefs, list) and sorted(hrefs) != sorted(expected_hrefs):
        violations.append(
            f"Expected Multi-Status hrefs {sorted(expected_hrefs)!r}, got {sorted(hrefs)!r}"
        )
    return violations


def _check_uri_percent_encoding(
    example: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """Validate RFC 4918 §8.3 percent-encoding, single-decoding, and format consistency."""
    op: dict[str, Any] = example.operation or {}
    resp: dict[str, Any] = example.response or {}
    violations: list[str] = []

    expected_status = op.get("expected_status")
    actual_status = resp.get("status")
    if expected_status is not None and actual_status != expected_status:
        violations.append(
            f"Expected HTTP status {expected_status}, got {actual_status}"
        )

    hrefs = resp.get("hrefs")
    if isinstance(hrefs, list):
        return [*violations, *_check_href_list(hrefs, op)]
    if "href" in resp:
        return [
            *violations,
            *_check_single_href(
                resp.get("href"),
                expected_href=op.get("expected_href"),
                expected_decoded=op.get("expected_decoded"),
                expected_prefix=op.get("expected_prefix"),
            ),
        ]
    if expected_status is None:
        raise ValueError("Response must include 'href' or 'hrefs' or 'expected_status'")
    return violations


URI_PREDICATES: dict[str, InvariantPredicate] = {
    "uri_percent_encoding_roundtrip": _check_uri_percent_encoding,
}
