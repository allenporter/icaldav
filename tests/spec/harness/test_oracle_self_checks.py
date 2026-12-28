"""Self-checks and clean-room guardrails for query and free-busy spec oracles."""

from __future__ import annotations

import ast
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from .. import freebusy_oracle
from ..calendar_query_oracle import (
    DtSpec,
    DurationSpec,
    FreeBusyPeriodSpec,
    FreeBusySpec,
    TimeRangeSpec,
    add_duration_utc,
    oracle_prop_text_match,
    oracle_text_match,
    oracle_vfreebusy_overlaps,
)
from ..freebusy_helpers import wall_dt as _wall_dt
from ..freebusy_oracle import (
    CollectionGroupSpec,
    EventSpec,
    ResourceSpec,
    RRuleSpec,
    TimeSpec,
    evaluate_expected_busy,
    sweep_coalesce,
)

_TZ_LOOKUP = {"America/New_York": ZoneInfo("America/New_York")}


def test_oracle_self_checks() -> None:
    """Pin key RFC 4790 / §9.9 boundary semantics directly on the clean-room oracle."""
    # RFC 4790 i;ascii-casemap folds ASCII A-Z only, never non-ASCII UTF-8 letters like É/é.
    assert oracle_text_match("Café", "cAFé", "i;ascii-casemap", False) is True
    assert oracle_text_match("CAFÉ", "café", "i;ascii-casemap", False) is False
    assert oracle_text_match("Café", "café", "i;octet", False) is False
    assert oracle_text_match("café", "café", "i;octet", False) is True
    assert oracle_text_match("abc", "b", "i;octet", True) is False
    assert oracle_prop_text_match([], "x", "i;ascii-casemap", True) is False

    # RFC 4791 §9.9 VFREEBUSY: row 1 allows start == DTEND, row 2 requires start < period-end.
    t0 = datetime(2026, 7, 15, 10, 0, tzinfo=UTC)
    t1 = datetime(2026, 7, 15, 11, 0, tzinfo=UTC)
    tr_touch_end = TimeRangeSpec(t1, t1 + timedelta(hours=1))
    fb_row1 = FreeBusySpec(uid="fb1", dtstart=t0, dtend=t1)
    fb_row2 = FreeBusySpec(
        uid="fb2", periods=(FreeBusyPeriodSpec(start=t0, end=t1, fbtype="FREE"),)
    )
    assert oracle_vfreebusy_overlaps(fb_row1, tr_touch_end) is True
    assert oracle_vfreebusy_overlaps(fb_row2, tr_touch_end) is False

    # RFC 5545 §3.3.6: nominal P1D crosses NY spring-forward as 23h; exact PT24H stays 24h.
    ny = _TZ_LOOKUP["America/New_York"]
    ny_day = DtSpec(
        datetime(2026, 3, 8, 0, 0, tzinfo=UTC).replace(tzinfo=None), "America/New_York"
    )
    assert add_duration_utc(ny_day, DurationSpec(days=1), ny, _TZ_LOOKUP) == datetime(
        2026, 3, 9, 4, 0, tzinfo=UTC
    )
    assert add_duration_utc(
        ny_day, DurationSpec(seconds=24 * 3600), ny, _TZ_LOOKUP
    ) == datetime(2026, 3, 9, 5, 0, tzinfo=UTC)


def test_freebusy_oracle_is_clean_room() -> None:
    """Guardrail: freebusy_oracle.py MUST NOT import icaldav or ical."""
    oracle_path = Path(freebusy_oracle.__file__)
    tree = ast.parse(oracle_path.read_text(encoding="utf-8"), filename=str(oracle_path))
    forbidden: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                if root in ("icaldav", "ical"):
                    forbidden.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            root = node.module.split(".", 1)[0]
            if root in ("icaldav", "ical"):
                forbidden.append(node.module)
    assert forbidden == []


def test_freebusy_oracle_sweep_coalesce_and_dst_self_check() -> None:
    """Self-test oracle endpoint sweep coalescing and DST-aware local-day arithmetic."""
    w0 = datetime(2026, 3, 8, 0, 0, tzinfo=UTC)
    w1 = datetime(2026, 3, 10, 0, 0, tzinfo=UTC)
    merged = sweep_coalesce(
        [
            (
                datetime(2026, 3, 7, 23, 0, tzinfo=UTC),
                datetime(2026, 3, 8, 2, 0, tzinfo=UTC),
            ),
            (
                datetime(2026, 3, 8, 2, 0, tzinfo=UTC),
                datetime(2026, 3, 8, 3, 0, tzinfo=UTC),
            ),
            (
                datetime(2026, 3, 8, 2, 30, tzinfo=UTC),
                datetime(2026, 3, 8, 4, 0, tzinfo=UTC),
            ),
            (
                datetime(2026, 3, 9, 23, 0, tzinfo=UTC),
                datetime(2026, 3, 10, 5, 0, tzinfo=UTC),
            ),
            (
                datetime(2026, 3, 8, 10, 0, tzinfo=UTC),
                datetime(2026, 3, 8, 10, 0, tzinfo=UTC),
            ),
        ],
        w0,
        w1,
    )
    assert merged == [
        (
            datetime(2026, 3, 8, 0, 0, tzinfo=UTC),
            datetime(2026, 3, 8, 4, 0, tzinfo=UTC),
        ),
        (
            datetime(2026, 3, 9, 23, 0, tzinfo=UTC),
            datetime(2026, 3, 10, 0, 0, tzinfo=UTC),
        ),
    ]

    # US spring-forward all-day event (2026-03-08) is 23h; fall-back (2026-11-01) is 25h.
    spring_group = CollectionGroupSpec(
        default_tz_name="America/New_York",
        resources=(
            ResourceSpec(
                events=(
                    EventSpec(
                        uid="dst-spring-allday",
                        dtstart=TimeSpec(kind="date", value=date(2026, 3, 8)),
                    ),
                )
            ),
        ),
    )
    assert evaluate_expected_busy([spring_group], w0, w1) == [
        {"fbtype": "BUSY", "start": "20260308T050000Z", "end": "20260309T040000Z"}
    ]
    fall_group = CollectionGroupSpec(
        default_tz_name="America/New_York",
        resources=(
            ResourceSpec(
                events=(
                    EventSpec(
                        uid="dst-fall-allday",
                        dtstart=TimeSpec(kind="date", value=date(2026, 11, 1)),
                    ),
                    EventSpec(
                        uid="dst-spring-p1d",
                        dtstart=TimeSpec(
                            kind="tzid",
                            value=_wall_dt(date(2026, 3, 8), 0, 30),
                            tz_name="America/New_York",
                        ),
                        duration_days=1,
                        duration_seconds=0,
                    ),
                    EventSpec(
                        uid="dst-spring-pt24h",
                        dtstart=TimeSpec(
                            kind="tzid",
                            value=_wall_dt(date(2026, 3, 8), 0, 30),
                            tz_name="America/New_York",
                        ),
                        duration_days=0,
                        duration_seconds=86400,
                    ),
                )
            ),
        ),
    )
    assert evaluate_expected_busy(
        [fall_group],
        datetime(2026, 11, 1, 0, 0, tzinfo=UTC),
        datetime(2026, 11, 3, 0, 0, tzinfo=UTC),
    ) == [{"fbtype": "BUSY", "start": "20261101T040000Z", "end": "20261102T050000Z"}]
    # Nominal P1D (23h -> 04:30Z) and elapsed PT24H (24h -> 05:30Z) coalesce to 05:30Z.
    assert evaluate_expected_busy([fall_group], w0, w1) == [
        {"fbtype": "BUSY", "start": "20260308T053000Z", "end": "20260309T053000Z"}
    ]
    # RRULE + EXDATE + RECURRENCE-ID override changing STATUS to TENTATIVE.
    recur_group = CollectionGroupSpec(
        default_tz_name="UTC",
        resources=(
            ResourceSpec(
                events=(
                    EventSpec(
                        uid="r-self",
                        dtstart=TimeSpec(
                            kind="utc", value=_wall_dt(date(2026, 6, 1), 9)
                        ),
                        duration_days=0,
                        duration_seconds=3600,
                        rrule=RRuleSpec(freq="DAILY", count=3),
                        exdates=(
                            TimeSpec(kind="utc", value=_wall_dt(date(2026, 6, 2), 9)),
                        ),
                    ),
                    EventSpec(
                        uid="r-self",
                        recurrence_id=TimeSpec(
                            kind="utc", value=_wall_dt(date(2026, 6, 3), 9)
                        ),
                        dtstart=TimeSpec(
                            kind="utc", value=_wall_dt(date(2026, 6, 3), 11)
                        ),
                        duration_days=0,
                        duration_seconds=3600,
                        status="TENTATIVE",
                    ),
                )
            ),
        ),
    )
    assert evaluate_expected_busy(
        [recur_group],
        datetime(2026, 6, 1, 0, 0, tzinfo=UTC),
        datetime(2026, 6, 4, 0, 0, tzinfo=UTC),
    ) == [
        {"fbtype": "BUSY", "start": "20260601T090000Z", "end": "20260601T100000Z"},
        {
            "fbtype": "BUSY-TENTATIVE",
            "start": "20260603T110000Z",
            "end": "20260603T120000Z",
        },
    ]
