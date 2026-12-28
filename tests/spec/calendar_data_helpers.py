"""Shared ICS builders and expansion assertions for `calendar-data` spec tests."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta, timezone, tzinfo
from zoneinfo import ZoneInfo

from .calendar_data_oracle import (
    ExpectedInstance,
    format_utc,
    is_valid_utc_token,
    parse_ics_tree,
    summarize_expanded_wire_tree,
)

CUSTOM_TZ_ID = "Spec/Plus0530"
PLUS_0530 = timezone(timedelta(hours=5, minutes=30))
NY_TZ = ZoneInfo("America/New_York")
BERLIN_TZ = ZoneInfo("Europe/Berlin")
CALDATA_TZ_MAP: dict[str, tzinfo] = {
    CUSTOM_TZ_ID: PLUS_0530,
    "America/New_York": NY_TZ,
    "Europe/Berlin": BERLIN_TZ,
    "UTC": UTC,
}
NY_VTIMEZONE = (
    "BEGIN:VTIMEZONE",
    "TZID:America/New_York",
    "BEGIN:DAYLIGHT",
    "DTSTART:20070311T020000",
    "RRULE:FREQ=YEARLY;BYDAY=2SU;BYMONTH=3",
    "TZNAME:EDT",
    "TZOFFSETFROM:-0500",
    "TZOFFSETTO:-0400",
    "END:DAYLIGHT",
    "BEGIN:STANDARD",
    "DTSTART:20071104T020000",
    "RRULE:FREQ=YEARLY;BYDAY=1SU;BYMONTH=11",
    "TZNAME:EST",
    "TZOFFSETFROM:-0400",
    "TZOFFSETTO:-0500",
    "END:STANDARD",
    "END:VTIMEZONE",
)


def vcal(*body_lines: str) -> str:
    """Wrap raw iCalendar component lines in a `VCALENDAR` envelope."""
    return (
        "\r\n".join(
            [
                "BEGIN:VCALENDAR",
                "VERSION:2.0",
                "PRODID:-//Diff//Spec//EN",
                *body_lines,
                "END:VCALENDAR",
            ]
        )
        + "\r\n"
    )


def vevent(uid: str, summary: str, *extra: str) -> tuple[str, ...]:
    """Build a minimal `VEVENT` line tuple."""
    return (
        "BEGIN:VEVENT",
        f"UID:{uid}",
        "DTSTAMP:20260101T000000Z",
        *extra,
        f"SUMMARY:{summary}",
        "END:VEVENT",
    )


def _opt_temporal(val: date | datetime | None) -> str | None:
    if val is None:
        return None
    if isinstance(val, datetime):
        return format_utc(val)
    return val.strftime("%Y%m%d")


def _is_valid_date_token(token: str) -> bool:
    if len(token) != 8 or not token.isdigit():
        return False
    try:
        date.fromisoformat(token)
    except ValueError:
        return False
    return True


def _check_rid_contract(actual_rid: object, exp: ExpectedInstance) -> None:
    if not exp.is_recurring:
        assert (
            actual_rid is None
        ), f"Non-recurring component leaked RECURRENCE-ID: {actual_rid!r}"
        return
    exp_rid = _opt_temporal(exp.recurrence_id)
    assert exp_rid is not None
    if not exp.is_initial:
        assert (
            actual_rid == exp_rid
        ), f"Non-initial RECURRENCE-ID {actual_rid!r} != {exp_rid!r}"
        return
    assert actual_rid in (
        None,
        exp_rid,
    ), f"Initial RECURRENCE-ID {actual_rid!r} != {exp_rid!r}"


def assert_expand_matches(actual_ics: str, expected: list[ExpectedInstance]) -> None:
    """Assert `<C:expand>` wire output matches the oracle's expected instances."""
    tree = parse_ics_tree(actual_ics)
    assert tree is not None
    has_vtz, actual_items = summarize_expanded_wire_tree(tree)
    assert has_vtz is False, f"Expanded payload retained VTIMEZONE:\n{actual_ics}"
    assert (
        len(actual_items) == len(expected)
    ), f"Instance count mismatch: actual={actual_items!r}\nexpected={expected!r}\nics={actual_ics}"
    actual_sorted = sorted(
        actual_items,
        key=lambda item: (
            str(item["comp"]),
            str(item["dtstart"] or ""),
            str(item["summary"]),
            item["recurrence_id"] is not None,
            str(item["recurrence_id"] or ""),
        ),
    )
    exp_sorted = sorted(
        expected,
        key=lambda item: (
            item.comp,
            _opt_temporal(item.dtstart) or "",
            item.summary,
            item.recurrence_id is not None,
            _opt_temporal(item.recurrence_id) or "",
        ),
    )
    for actual, exp in zip(actual_sorted, exp_sorted, strict=True):
        assert actual["forbidden_props"] == [], f"Retained recurrence props: {actual!r}"
        assert actual["has_tzid_param"] is False, f"Retained TZID param: {actual!r}"
        assert actual["has_range_param"] is False, f"Retained RANGE param: {actual!r}"
        assert (
            actual["has_value_date_mismatch"] is False
        ), f"VALUE=DATE param mismatch: {actual!r}"
        tvals = actual["temporal_values"]
        assert isinstance(tvals, list)
        assert all(
            is_valid_utc_token(str(tv)) or _is_valid_date_token(str(tv)) for tv in tvals
        ), f"Invalid temporal token: {tvals!r}"
        assert actual["has_value_date_param"] is any(
            _is_valid_date_token(str(tv)) for tv in tvals
        ), f"VALUE=DATE presence mismatch: {actual!r}"
        assert (actual["comp"], actual["dtstart"], actual["summary"]) == (
            exp.comp,
            _opt_temporal(exp.dtstart),
            exp.summary,
        )
        if exp.requires_dtend:
            assert actual["dtend"] == _opt_temporal(
                exp.dtend
            ), f"Expected DTEND {_opt_temporal(exp.dtend)!r}, got {actual['dtend']!r}"
        elif actual["dtend"] is not None:
            assert actual["dtend"] == _opt_temporal(exp.dtend)
        _check_rid_contract(actual["recurrence_id"], exp)
