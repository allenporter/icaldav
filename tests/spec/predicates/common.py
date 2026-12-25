"""Shared predicate primitives and XML/ETag/URI validators for `tests/spec/predicates/`."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

from ..invariant_schema import InvariantExample
from ..oracle_policy import FailedMutationSyncTokenMode, PolicyConfig

InvariantPredicate = Callable[[InvariantExample, PolicyConfig], list[str]]

DAV_ERROR_TAG = "{DAV:}error"
DAV_MULTISTATUS_TAG = "{DAV:}multistatus"
DAV_RESPONSE_TAG = "{DAV:}response"
DAV_HREF_TAG = "{DAV:}href"
DAV_PROPSTAT_TAG = "{DAV:}propstat"
DAV_PROP_TAG = "{DAV:}prop"
DAV_STATUS_TAG = "{DAV:}status"


def parse_http_status_code(status_line: str | None) -> int | None:
    """Strictly parse a 3-digit HTTP status code from a WebDAV `<DAV:status>` line.

    Requires an `HTTP/` version prefix followed by a 3-digit ASCII status code
    (e.g. `HTTP/1.1 200 OK`). Returns `None` for missing or malformed lines.
    """
    if not isinstance(status_line, str):
        return None
    parts = status_line.split()
    if (
        len(parts) >= 2
        and parts[0].startswith("HTTP/")
        and len(parts[1]) == 3
        and parts[1].isascii()
        and parts[1].isdigit()
    ):
        return int(parts[1])
    return None


# RFC 3986 §4.3 absolute-URI (required for RFC 4918 §10.4.2 Coded-URL `<absolute-URI>`):
# scheme ":" 1*( pct-encoded / unreserved / gen-delims-without-# / sub-delims )
_ABSOLUTE_URI_RE = re.compile(
    r"^[A-Za-z][A-Za-z0-9+.\-]*:(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9\-._~:/?\[\]@!$&'()*+,;=])+\Z"
)


def _is_valid_etagc(ch: str) -> bool:
    """RFC 9110 §8.8.3: etagc = %x21 / %x23-7E / %x80-FF."""
    code = ord(ch)
    return code == 0x21 or 0x23 <= code <= 0x7E or 0x80 <= code <= 0xFF


def is_strong_etag(value: object) -> bool:
    """Return True iff `value` is a syntactically valid strong quoted ETag (RFC 9110 §8.8.3)."""
    if not isinstance(value, str):
        return False
    if len(value) < 2 or not (value.startswith('"') and value.endswith('"')):
        return False
    return all(_is_valid_etagc(ch) for ch in value[1:-1])


def is_weak_etag(value: object) -> bool:
    """Return True iff `value` is a syntactically valid weak ETag `W/"..."` (RFC 9110 §8.8.3)."""
    return (
        isinstance(value, str) and value.startswith("W/") and is_strong_etag(value[2:])
    )


def is_valid_uri(value: object) -> bool:
    """Return True iff `value` is a valid RFC 3986 §4.3 absolute-URI (safe for Coded-URL)."""
    return isinstance(value, str) and bool(_ABSOLUTE_URI_RE.fullmatch(value))


def normalize_href_path(href: str) -> str:
    """Extract the path component of a relative or absolute `<DAV:href>` (RFC 4918 §8.3)."""
    return urlparse(href).path


def is_http_status_code(status: object, code: str) -> bool:
    """Return True iff `status` is a valid HTTP status line with 3-digit status `code`."""
    if not isinstance(status, str):
        return False
    parsed = parse_http_status_code(status)
    return parsed is not None and str(parsed) == code


def is_valid_http_status(status: object) -> bool:
    """Return True iff `status` is a valid HTTP status line with a 3-digit status code."""
    return isinstance(status, str) and parse_http_status_code(status) is not None


def parse_xml_root(
    xml_data: object, expected_tag: str
) -> tuple[ET.Element | None, list[str]]:
    """Parse an XML string or bytes payload and verify its root Clark-notation tag."""
    if isinstance(xml_data, bytes):
        if not xml_data.strip():
            return None, [f"Missing XML for {expected_tag}"]
    elif not isinstance(xml_data, str) or not xml_data.strip():
        return None, [f"Missing XML for {expected_tag}"]
    try:
        root = ET.fromstring(xml_data)
    except ET.ParseError as err:
        return None, [f"Invalid XML for {expected_tag}: {err}"]
    if root.tag != expected_tag:
        return None, [f"Expected {expected_tag}, got {root.tag!r}"]
    return root, []


def check_body_pair(
    first: object, second: object, first_name: str, second_name: str
) -> list[str]:
    """Validate two representation bodies are both `bytes` or both `str`."""
    if not isinstance(first, (bytes, str)):
        return [f"{first_name} must be bytes or str, got {type(first).__name__}"]
    if not isinstance(second, (bytes, str)):
        return [f"{second_name} must be bytes or str, got {type(second).__name__}"]
    if type(first) is not type(second):
        return [
            f"Type mismatch between {first_name} ({type(first).__name__}) "
            f"and {second_name} ({type(second).__name__})"
        ]
    return []


def check_sync_token_unchanged(
    before: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
    label: str,
) -> list[str]:
    """Verify sync_token is present and non-empty on both sides and unchanged under UNCHANGED."""
    if policy.failed_mutation_sync_token_mode != FailedMutationSyncTokenMode.UNCHANGED:
        return []
    if "sync_token" not in before and "sync_token" not in after:
        return []
    b_tok = before.get("sync_token")
    a_tok = after.get("sync_token")
    if (
        not isinstance(b_tok, str)
        or not b_tok
        or not isinstance(a_tok, str)
        or not a_tok
    ):
        return [
            f"{label}: sync_token must be non-empty str on both before and after "
            f"({b_tok!r} -> {a_tok!r})"
        ]
    if b_tok != a_tok:
        return [f"{label} advanced sync_token: {b_tok!r} -> {a_tok!r}"]
    return []


def check_dav_error_body(body: object, expected_error_tag: str) -> list[str]:
    """Verify response body is a top-level `<DAV:error>` containing `expected_error_tag`."""
    root, errors = parse_xml_root(body, DAV_ERROR_TAG)
    if root is None:
        return errors
    child_tags = [child.tag for child in root]
    if expected_error_tag not in child_tags:
        return [
            f"Expected precondition element {expected_error_tag!r} inside <DAV:error>, "
            f"found {child_tags!r}"
        ]
    return []
