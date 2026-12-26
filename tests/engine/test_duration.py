"""Unit tests for `icaldav.engine.duration` window clamping and UTC duration helpers."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from zoneinfo import ZoneInfo

from ical.types.duration import Duration

from icaldav.engine.duration import (
    MAX_DT,
    MIN_DT,
    add_duration_utc,
    pad_time_window,
)

NY_TZ = ZoneInfo("America/New_York")


def test_add_duration_utc_orders_nominal_before_exact() -> None:
    """Nominal days shift local calendar date before exact elapsed seconds are added."""
    assert add_duration_utc(date(2026, 3, 8), Duration(1, 0), NY_TZ) == datetime(
        2026, 3, 9, 4, 0, tzinfo=UTC
    )
    floating_start = datetime(2026, 3, 8, 0, 0, tzinfo=UTC).replace(tzinfo=None)
    assert add_duration_utc(floating_start, Duration(1, 2 * 3600), NY_TZ) == datetime(
        2026, 3, 9, 6, 0, tzinfo=UTC
    )
    assert add_duration_utc(floating_start, Duration(0, 3 * 3600), NY_TZ) == datetime(
        2026, 3, 8, 8, 0, tzinfo=UTC
    )
    assert add_duration_utc(
        datetime(2026, 3, 8, 0, 0, tzinfo=NY_TZ),
        Duration(0, 24 * 3600),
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
