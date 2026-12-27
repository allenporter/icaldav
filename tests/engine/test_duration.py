"""Unit tests for `icaldav.engine.duration` window clamping and UTC duration helpers."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from zoneinfo import ZoneInfo

from ical.event import Event
from ical.types.duration import Duration
from ical.types.recur import Frequency, Recur

from icaldav.engine.duration import (
    MAX_DT,
    MIN_DT,
    add_duration_utc,
    index_masters_by_uid,
    pad_time_window,
    with_override_exdates,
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


def test_with_override_exdates_anchors_floating_rid_to_fold_zero() -> None:
    """Floating RECURRENCE-ID on an aware fall-back hour excludes only fold=0 (matching ical 16)."""
    master = Event(
        uid="fold-1",
        summary="Master",
        dtstart=datetime(2026, 11, 1, 0, 30, tzinfo=NY_TZ),
        duration=timedelta(minutes=30),
    )
    override = Event(
        uid="fold-1",
        summary="Override",
        recurrence_id="20261101T013000",
        dtstart=datetime(2026, 11, 1, 5, 0, tzinfo=NY_TZ),
        duration=timedelta(minutes=30),
    )
    updated = with_override_exdates(master, [master, override])
    assert updated.exdate == [datetime(2026, 11, 1, 1, 30, tzinfo=NY_TZ, fold=0)]
    assert isinstance(updated.exdate[0], datetime)
    assert updated.exdate[0].fold == 0


def test_index_masters_by_uid_preserves_empty_string_uid() -> None:
    """index_masters_by_uid indexes uid='' matching ical.recur_adapter.items_by_uid, skipping uid=None."""
    empty_uid_master = Event(
        uid="",
        dtstart=datetime(2026, 3, 1, 9, 0, tzinfo=UTC),
        rrule=Recur(freq=Frequency.DAILY, count=2),
    )
    no_uid_master = Event.model_construct(
        uid=None, dtstart=datetime(2026, 3, 2, 9, 0, tzinfo=UTC)
    )
    non_recurring = Event(uid="plain", dtstart=datetime(2026, 3, 3, 9, 0, tzinfo=UTC))

    all_masters = index_masters_by_uid([empty_uid_master, no_uid_master, non_recurring])
    assert all_masters == {"": empty_uid_master, "plain": non_recurring}
    recurring_masters = index_masters_by_uid(
        [empty_uid_master, no_uid_master, non_recurring], recurring_only=True
    )
    assert recurring_masters == {"": empty_uid_master}
