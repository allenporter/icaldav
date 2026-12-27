"""Unit tests for HTTP single byte-range parsing and If-Range evaluation."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from icaldav.webdav.engine.range import (
    RangeNotSatisfiableError,
    evaluate_if_range,
    format_content_range,
    format_unsatisfiable_content_range,
    parse_byte_range,
)
from icaldav.webdav.protocol import format_http_date


@pytest.mark.parametrize(
    ("header", "total", "expected"),
    [
        (None, 100, None),
        ("bytes=0-9", 100, (0, 9)),
        ("bytes=10-19", 100, (10, 19)),
        ("bytes=90-", 100, (90, 99)),
        ("bytes=0-999", 100, (0, 99)),
        ("bytes=-10", 100, (90, 99)),
        ("bytes=-500", 100, (0, 99)),
        ("bytes=0-0", 1, (0, 0)),
        ("items=0-5", 100, None),
        ("bytes=0-1, 4-5", 100, None),
        ("bytes=-", 100, None),
        ("bytes=10-5", 100, None),
        ("bytes=abc-def", 100, None),
        (f"bytes=0-{'9' * 5000}", 100, None),
    ],
)
def test_parse_byte_range(
    header: str | None,
    total: int,
    expected: tuple[int, int] | None,
) -> None:
    assert parse_byte_range(header, total) == expected


@pytest.mark.parametrize(
    ("header", "total"),
    [
        ("bytes=0-0", 0),
        ("bytes=0-", 0),
        ("bytes=-1", 0),
        ("bytes=-0", 100),
        ("bytes=100-", 100),
        ("bytes=100-120", 100),
    ],
)
def test_parse_byte_range_unsatisfiable(header: str, total: int) -> None:
    with pytest.raises(RangeNotSatisfiableError) as exc_info:
        parse_byte_range(header, total)
    assert exc_info.value.total_size == total


def test_format_content_range_headers() -> None:
    assert format_content_range(5, 14, 100) == "bytes 5-14/100"
    assert format_unsatisfiable_content_range(100) == "bytes */100"
    assert format_unsatisfiable_content_range(0) == "bytes */0"


def test_evaluate_if_range_absent_returns_true() -> None:
    assert evaluate_if_range(None, '"abc"', None) is True


@pytest.mark.parametrize(
    ("header", "etag", "expected"),
    [
        ('"abc"', '"abc"', True),
        ('"abc"', "abc", True),
        ('"xyz"', '"abc"', False),
        ('W/"abc"', '"abc"', False),
        ('"abc"', 'W/"abc"', False),
        ("", '"abc"', False),
        ("not-a-date", '"abc"', False),
    ],
)
def test_evaluate_if_range_etag(header: str, etag: str, expected: bool) -> None:
    assert evaluate_if_range(header, etag, None) is expected


def test_evaluate_if_range_http_date_matching_and_mismatch() -> None:
    lm = datetime(2026, 5, 1, 12, 30, 45, 987654, tzinfo=UTC)
    http_date = format_http_date(lm)
    earlier = format_http_date(datetime(2026, 5, 1, 12, 30, 44, tzinfo=UTC))
    assert evaluate_if_range(http_date, '"abc"', lm) is True
    assert evaluate_if_range(earlier, '"abc"', lm) is False
    assert evaluate_if_range(http_date, '"abc"', None) is False
