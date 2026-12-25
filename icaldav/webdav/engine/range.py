"""HTTP single byte-range parsing and If-Range evaluation (RFC 9110 §13.1.5, §14.1.2, §14.2)."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from icaldav.webdav.protocol import format_etag

_BYTES_RANGE_RE = re.compile(r"^bytes=([0-9]{0,20})-([0-9]{0,20})\Z")


class RangeNotSatisfiableError(ValueError):
    """Raised when a valid single byte-range specification cannot be satisfied (HTTP 416)."""

    def __init__(self, total_size: int) -> None:
        super().__init__(f"Requested range not satisfiable for size {total_size}")
        self.total_size = total_size


def format_content_range(first: int, last: int, total_size: int) -> str:
    """Format an HTTP `Content-Range: bytes <first>-<last>/<total>` header value."""
    return f"bytes {first}-{last}/{total_size}"


def format_unsatisfiable_content_range(total_size: int) -> str:
    """Format an HTTP `Content-Range: bytes */<total>` header value for 416 responses."""
    return f"bytes */{total_size}"


def _parse_range_bounds(
    start_str: str,
    end_str: str,
    total_size: int,
) -> tuple[int, int] | None:
    if not start_str:
        suffix = int(end_str)
        if suffix <= 0:
            raise RangeNotSatisfiableError(total_size)
        return max(0, total_size - suffix), total_size - 1
    first = int(start_str)
    if not end_str:
        if first >= total_size:
            raise RangeNotSatisfiableError(total_size)
        return first, total_size - 1
    raw_last = int(end_str)
    # RFC 9110 §14.1.2: last-pos < first-pos is syntactically invalid -> ignore header.
    if raw_last < first:
        return None
    if first >= total_size:
        raise RangeNotSatisfiableError(total_size)
    return first, min(raw_last, total_size - 1)


def parse_byte_range(
    raw_header: str | None,
    total_size: int,
) -> tuple[int, int] | None:
    """Parse a single RFC 9110 §14.1.2 `Range: bytes=...` header into inclusive `(first, last)`.

    Returns `None` when the header is absent, uses an unsupported unit, specifies
    multiple ranges, or is syntactically invalid (RFC 9110 §14.2 permits ignoring
    such headers and returning the full 200 representation). Raises
    `RangeNotSatisfiableError` when a valid single range selects zero bytes.
    """
    if raw_header is None:
        return None
    match = _BYTES_RANGE_RE.fullmatch(raw_header.strip())
    if match is None:
        return None
    start_str, end_str = match.group(1), match.group(2)
    if not start_str and not end_str:
        return None
    if total_size <= 0:
        raise RangeNotSatisfiableError(total_size)
    return _parse_range_bounds(start_str, end_str, total_size)


def _is_strong_quoted_etag(value: str) -> bool:
    return (
        len(value) >= 2
        and value[0] == '"'
        and value[-1] == '"'
        and '"' not in value[1:-1]
    )


def _etag_matches_if_range(candidate: str, etag: str) -> bool:
    if not _is_strong_quoted_etag(candidate):
        return False
    try:
        formatted = format_etag(etag)
    except ValueError:
        return False
    return _is_strong_quoted_etag(formatted) and candidate == formatted


def _date_matches_if_range(candidate: str, last_modified: datetime | None) -> bool:
    if last_modified is None:
        return False
    try:
        parsed_dt = parsedate_to_datetime(candidate)
    except (TypeError, ValueError, IndexError):
        return False
    if parsed_dt.tzinfo is None:
        return False
    actual = (
        last_modified.replace(tzinfo=UTC)
        if last_modified.tzinfo is None
        else last_modified.astimezone(UTC)
    )
    return parsed_dt.astimezone(UTC).replace(microsecond=0) == actual.replace(
        microsecond=0
    )


def evaluate_if_range(
    raw_header: str | None,
    etag: str,
    last_modified: datetime | None,
) -> bool:
    """Return `True` if `Range` may be applied under RFC 9110 §13.1.5 `If-Range`.

    When absent, returns `True`. For entity-tags, uses strong comparison (weak
    tags never match). For HTTP-dates, requires exact second match against
    `last_modified`. Unrecognized values fail closed (`False`, serve full 200).
    """
    if raw_header is None:
        return True
    candidate = raw_header.strip()
    if not candidate:
        return False
    if candidate.startswith(('"', "W/")):
        return _etag_matches_if_range(candidate, etag)
    return _date_matches_if_range(candidate, last_modified)
