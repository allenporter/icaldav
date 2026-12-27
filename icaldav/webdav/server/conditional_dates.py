"""RFC 9110 §5.6.7 / §13.1.3 / §13.1.4 HTTP-date conditional request helpers."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from aiohttp import web

from icaldav.webdav.protocol import HttpHeader, HttpMethod
from icaldav.webdav.store.types import CollectionMeta, ResourceMeta

__all__ = [
    "is_not_modified_since",
    "is_unmodified_since_violated",
    "parse_http_date",
]

_DAY_ABBR = r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)"
_DAY_LONG = r"(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday)"
_MONTH = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
_TIME = r"[0-9]{2}:[0-9]{2}:[0-9]{2}"
# parsedate_to_datetime accepts RFC 5322 offsets, lowercase gmt, trailing tokens, and
# comma-separated multi-date headers; restrict to exact case-sensitive ASCII RFC 9110 §5.6.7 shapes.
_HTTP_DATE_RE = re.compile(
    rf"(?:{_DAY_ABBR}, [0-9]{{2}} {_MONTH} (?P<imf_year>[0-9]{{4}}) {_TIME} GMT"
    rf"|(?P<r850_day>{_DAY_LONG}), (?P<r850_dd>[0-9]{{2}})-(?P<r850_mon>{_MONTH})-(?P<r850_yy>[0-9]{{2}}) (?P<r850_time>{_TIME}) GMT"
    rf"|{_DAY_ABBR} {_MONTH} (?: [1-9]|[12][0-9]|3[01]) {_TIME} (?P<asc_year>[0-9]{{4}}))\Z"
)


def _utc_seconds(dt: datetime) -> datetime:
    utc = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return utc.replace(microsecond=0)


def _shift_years(dt: datetime, delta: int) -> datetime:
    try:
        return dt.replace(year=dt.year + delta)
    except ValueError:
        return dt.replace(year=dt.year + delta, month=2, day=28)


def _parse_imf_or_asctime(to_parse: str, expected_year: int) -> datetime | None:
    if expected_year < 1:
        return None
    try:
        parsed = parsedate_to_datetime(to_parse)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    # parsedate_to_datetime shifts 4-digit years < 100 (0001..0068 by +2000,
    # 0069..0099 by +1900); leap-year rules match across those shifts.
    if parsed.year != expected_year:
        parsed = parsed.replace(year=expected_year)
    return _utc_seconds(parsed)


def _parse_rfc850_date(match: re.Match[str], r850_yy: str) -> datetime | None:
    """Parse obsolete rfc850-date using RFC 9110 §5.6.7's rolling 50-year rule."""
    now = datetime.now(UTC).replace(microsecond=0)
    expected_year = (now.year // 100) * 100 + int(r850_yy)
    day_abbr = match.group("r850_day")[:3]
    dd = match.group("r850_dd")
    mon = match.group("r850_mon")
    hms = match.group("r850_time")
    # Rewrite to IMF-fixdate so parsedate_to_datetime validates leap years for expected_year.
    parsed = _parse_imf_or_asctime(
        f"{day_abbr}, {dd} {mon} {expected_year:04d} {hms} GMT", expected_year
    )
    if parsed is None:
        return None
    if parsed > _shift_years(now, 50):
        expected_year -= 100
        return _parse_imf_or_asctime(
            f"{day_abbr}, {dd} {mon} {expected_year:04d} {hms} GMT", expected_year
        )
    if parsed < _shift_years(now, -50):
        expected_year += 100
        return _parse_imf_or_asctime(
            f"{day_abbr}, {dd} {mon} {expected_year:04d} {hms} GMT", expected_year
        )
    return parsed


def parse_http_date(raw: str) -> datetime | None:
    """Parse an RFC 9110 §5.6.7 HTTP-date into UTC whole seconds, or return `None`."""
    candidate = raw.strip(" \t")
    match = _HTTP_DATE_RE.fullmatch(candidate)
    if match is None:
        return None
    r850_yy = match.group("r850_yy")
    if r850_yy is not None:
        return _parse_rfc850_date(match, r850_yy)
    expected_year = int(match.group("imf_year") or match.group("asc_year"))
    return _parse_imf_or_asctime(candidate, expected_year)


def _parse_conditional_http_date(
    request: web.Request,
    header: HttpHeader,
) -> datetime | None:
    values = request.headers.getall(header, [])
    if len(values) != 1:
        return None
    return parse_http_date(values[0])


def is_unmodified_since_violated(
    request: web.Request,
    existing: ResourceMeta | CollectionMeta | None,
) -> bool:
    """Return `True` when RFC 9110 §13.1.4 `If-Unmodified-Since` fails (expect HTTP 412)."""
    if (
        existing is None
        or existing.last_modified is None
        or HttpHeader.IF_MATCH in request.headers
    ):
        return False
    header_dt = _parse_conditional_http_date(request, HttpHeader.IF_UNMODIFIED_SINCE)
    return header_dt is not None and _utc_seconds(existing.last_modified) > header_dt


def is_not_modified_since(
    request: web.Request,
    existing: ResourceMeta | CollectionMeta,
) -> bool:
    """Return `True` when RFC 9110 §13.1.3 `If-Modified-Since` yields HTTP 304."""
    if (
        request.method not in (HttpMethod.GET, HttpMethod.HEAD)
        or existing.last_modified is None
        or HttpHeader.IF_NONE_MATCH in request.headers
    ):
        return False
    header_dt = _parse_conditional_http_date(request, HttpHeader.IF_MODIFIED_SINCE)
    return header_dt is not None and _utc_seconds(existing.last_modified) <= header_dt
