"""Unit tests for RFC 5545 §3.3.6 DURATION parsing and DST-aware arithmetic."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta, tzinfo
from zoneinfo import ZoneInfo

import pytest
from ical.event import Event
from ical.parsing.component import parse_content
from ical.timezone import IcsTimezoneInfo, Timezone

from icaldav.engine.duration import (
    MAX_DT,
    MIN_DT,
    ParsedDuration,
    add_duration,
    add_duration_utc,
    needs_duration_window_pad,
    pad_time_window,
    parse_duration,
)

NY_TZ = ZoneInfo("America/New_York")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("P", ParsedDuration(days=0, exact=timedelta(0))),
        ("P1D", ParsedDuration(days=1, exact=timedelta(0))),
        ("+P2D", ParsedDuration(days=2, exact=timedelta(0))),
        ("P1W", ParsedDuration(days=7, exact=timedelta(0))),
        ("-P1W", ParsedDuration(days=-7, exact=timedelta(0))),
        ("PT24H", ParsedDuration(days=0, exact=timedelta(hours=24))),
        (
            "P1DT2H30M15S",
            ParsedDuration(days=1, exact=timedelta(hours=2, minutes=30, seconds=15)),
        ),
        ("-P1DT2H", ParsedDuration(days=-1, exact=-timedelta(hours=2))),
        ("PT0S", ParsedDuration(days=0, exact=timedelta(0))),
        ("P0D", ParsedDuration(days=0, exact=timedelta(0))),
    ],
)
def test_parse_duration_valid(raw: str, expected: ParsedDuration) -> None:
    """parse_duration preserves nominal days separately from exact elapsed time."""
    assert parse_duration(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "+P",
        "-P",
        "PT",
        "+PT",
        "-PT",
        "P1DT",
        "-P1DT",
        "P1W1D",
        "P1WT2H",
        "p1d",
        "P١D",
        "PT999999999999H",
        f"P{'9' * 5000}D",
        f"PT{'9' * 5000}H",
        "P10000000000000000000D",
    ],
)
def test_parse_duration_rejects_invalid_and_overflow(raw: str) -> None:
    """parse_duration returns None for malformed, mixed-week, Unicode, or overflowing inputs."""
    assert parse_duration(raw) is None


def test_add_duration_preserves_date_and_orders_nominal_before_exact() -> None:
    """Nominal days shift local calendar date before exact elapsed seconds are added."""
    assert add_duration(
        date(2026, 3, 8), ParsedDuration(1, timedelta(0)), NY_TZ
    ) == date(2026, 3, 9)
    assert add_duration_utc(
        date(2026, 3, 8), ParsedDuration(1, timedelta(0)), NY_TZ
    ) == datetime(2026, 3, 9, 4, 0, tzinfo=UTC)
    floating_start = datetime(2026, 3, 8, 0, 0, tzinfo=UTC).replace(tzinfo=None)
    assert add_duration_utc(
        floating_start, ParsedDuration(1, timedelta(hours=2)), NY_TZ
    ) == datetime(2026, 3, 9, 6, 0, tzinfo=UTC)
    assert add_duration_utc(
        floating_start, ParsedDuration(0, timedelta(hours=3)), NY_TZ
    ) == datetime(2026, 3, 8, 8, 0, tzinfo=UTC)
    assert add_duration_utc(
        datetime(2026, 3, 8, 0, 0, tzinfo=NY_TZ),
        ParsedDuration(0, timedelta(hours=24)),
        NY_TZ,
    ) == datetime(2026, 3, 9, 5, 0, tzinfo=UTC)


def test_pad_time_window_clamps_near_min_and_max_dt() -> None:
    """pad_time_window clamps without overflowing near MIN_DT and MAX_DT."""
    start, end = pad_time_window(
        MIN_DT + timedelta(hours=12),
        MAX_DT - timedelta(hours=12),
        timedelta(days=2),
    )
    assert start == MIN_DT
    assert end == MAX_DT


@pytest.mark.parametrize(
    ("dtstart", "raw_duration", "default_tz", "rdate", "expected"),
    [
        (
            datetime(2026, 1, 1, 0, 0, tzinfo=ZoneInfo("Europe/London")),
            ParsedDuration(1, timedelta(0)),
            UTC,
            [],
            True,
        ),
        (
            datetime(2026, 1, 1, 0, 0, tzinfo=UTC),
            ParsedDuration(1, timedelta(0)),
            UTC,
            [],
            False,
        ),
        (
            datetime(2026, 1, 1, 0, 0, tzinfo=ZoneInfo("UTC")),
            ParsedDuration(1, timedelta(0)),
            UTC,
            [],
            False,
        ),
        (date(2026, 3, 8), ParsedDuration(0, timedelta(hours=3)), UTC, [], True),
        (date(2026, 3, 8), ParsedDuration(0, timedelta(hours=24)), NY_TZ, [], True),
        (date(2026, 3, 8), ParsedDuration(1, timedelta(0)), UTC, [], False),
        (date(2026, 3, 8), ParsedDuration(1, timedelta(0)), NY_TZ, [], True),
        (
            datetime(2026, 3, 8, 0, 0, tzinfo=NY_TZ),
            ParsedDuration(0, timedelta(minutes=15)),
            NY_TZ,
            [],
            False,
        ),
        (
            datetime(2026, 3, 8, 0, 0, tzinfo=UTC).replace(tzinfo=None),
            ParsedDuration(0, timedelta(hours=3)),
            UTC,
            [],
            False,
        ),
        (
            datetime(2026, 3, 8, 0, 0, tzinfo=UTC).replace(tzinfo=None),
            ParsedDuration(0, timedelta(hours=3)),
            NY_TZ,
            [],
            True,
        ),
        (
            datetime(2026, 3, 8, 0, 0, tzinfo=NY_TZ),
            ParsedDuration(0, timedelta(0)),
            NY_TZ,
            [],
            False,
        ),
        (
            datetime(2026, 1, 1, 0, 0, tzinfo=UTC),
            ParsedDuration(1, timedelta(0)),
            UTC,
            [datetime(2026, 11, 1, 0, 0, tzinfo=NY_TZ)],
            True,
        ),
    ],
)
def test_needs_duration_window_pad(
    dtstart: date | datetime,
    raw_duration: ParsedDuration,
    default_tz: tzinfo,
    rdate: list[date | datetime],
    expected: bool,
) -> None:
    """needs_duration_window_pad pads whenever ical's elapsed timeline can diverge."""
    ev = Event(uid="pad-test", dtstart=dtstart, rdate=rdate)
    assert needs_duration_window_pad([ev], raw_duration, default_tz) is expected


def test_needs_duration_window_pad_embedded_vtimezone() -> None:
    """Embedded VTIMEZONE (IcsTimezoneInfo) with nominal day duration always pads."""
    vtz_ics = (
        "BEGIN:VTIMEZONE\r\nTZID:Custom/DST\r\n"
        "BEGIN:STANDARD\r\nDTSTART:19701025T020000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\n"
        "BEGIN:DAYLIGHT\r\nDTSTART:19700329T010000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0100\r\nEND:DAYLIGHT\r\n"
        "END:VTIMEZONE\r\n"
    )
    tz = Timezone.model_validate(parse_content(vtz_ics)[0].as_dict())
    ev = Event(
        uid="pad-vtz",
        dtstart=datetime(2026, 1, 1, 0, 0, tzinfo=IcsTimezoneInfo.from_timezone(tz)),
    )
    assert needs_duration_window_pad([ev], ParsedDuration(1, timedelta(0)), UTC) is True
