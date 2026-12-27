"""Unit tests for VTODO, recurrence override, THISANDFUTURE, and DST/duration content filtering."""

from zoneinfo import ZoneInfo

import pytest

from icaldav.engine.filter import matches_comp_filter
from icaldav.engine.filter_spec import (
    CompFilter,
    PropFilter,
    TextMatch,
    validate_comp_filter,
)
from icaldav.engine.time_range import TimeRange


def test_folded_lines_and_duration() -> None:
    """RFC 5545 folded lines and DURATION properties are evaluated via ical."""
    folded_duration_ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//Test//Test//EN\r\n"
        "BEGIN:VEV\r\n"
        " ENT\r\n"
        "UID:folded-1@example.com\r\n"
        "DTSTART:202607\r\n"
        " 15T100000Z\r\n"
        "DURATION:PT2H\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR"
    )
    overlap_second_hour = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(
                    start="20260715T110000Z",
                    end="20260715T130000Z",
                ),
            )
        ],
    )
    assert matches_comp_filter(folded_duration_ics, overlap_second_hour) is True


def test_recurring_vevent_recurrence_id_override_with_prop_filter_and_time_range() -> (
    None
):
    """RFC 4791 §9.7.1: moved RECURRENCE-ID override does not falsely match master in old slot."""
    override_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:rec-1\r\n"
        "DTSTART:20260701T100000Z\r\nDTEND:20260701T110000Z\r\n"
        "RRULE:FREQ=DAILY;COUNT=5\r\n"
        "SUMMARY:Daily Standup\r\nEND:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:rec-1\r\n"
        "RECURRENCE-ID:20260703T100000Z\r\n"
        "DTSTART:20260703T150000Z\r\nDTEND:20260703T160000Z\r\n"
        "SUMMARY:Moved Standup\r\nEND:VEVENT\r\n"
        "END:VCALENDAR"
    )
    # July 3 10:00Z was moved to 15:00Z -> master MUST NOT match in [10:00Z, 11:00Z)
    old_slot_master = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(start="20260703T100000Z", end="20260703T110000Z"),
                prop_filters=[
                    PropFilter(
                        name="SUMMARY", text_match=TextMatch(text="Daily Standup")
                    )
                ],
            )
        ],
    )
    assert matches_comp_filter(override_ics, old_slot_master) is False

    # Override DOES match in its new slot [15:00Z, 16:00Z) with SUMMARY="Moved Standup"
    new_slot_override = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(start="20260703T150000Z", end="20260703T160000Z"),
                prop_filters=[
                    PropFilter(
                        name="SUMMARY", text_match=TextMatch(text="Moved Standup")
                    )
                ],
            )
        ],
    )
    assert matches_comp_filter(override_ics, new_slot_override) is True

    # Unmodified July 4 10:00Z master instance still matches
    july4_master = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(start="20260704T100000Z", end="20260704T110000Z"),
                prop_filters=[
                    PropFilter(
                        name="SUMMARY", text_match=TextMatch(text="Daily Standup")
                    )
                ],
            )
        ],
    )
    assert matches_comp_filter(override_ics, july4_master) is True


@pytest.mark.parametrize(
    ("props", "start", "end", "expected"),
    [
        # Row 1: DTSTART + DURATION
        (
            "DTSTART:20260715T100000Z\r\nDURATION:PT1H",
            "20260715T110000Z",
            "20260715T120000Z",
            True,
        ),
        (
            "DTSTART:20260715T100000Z\r\nDURATION:PT1H",
            "20260715T110001Z",
            "20260715T120000Z",
            False,
        ),
        # Row 2: DTSTART + DUE
        (
            "DTSTART:20260715T100000Z\r\nDUE:20260715T120000Z",
            "20260715T110000Z",
            "20260715T113000Z",
            True,
        ),
        (
            "DTSTART:20260715T100000Z\r\nDUE:20260715T120000Z",
            "20260715T120000Z",
            "20260715T130000Z",
            False,
        ),
        # Row 3: DTSTART only
        ("DTSTART:20260715T100000Z", "20260715T100000Z", "20260715T100001Z", True),
        ("DTSTART:20260715T100000Z", "20260715T090000Z", "20260715T100000Z", False),
        # Row 4: DUE only -> (start < DUE) AND (end >= DUE)
        ("DUE:20260715T120000Z", "20260715T110000Z", "20260715T120000Z", True),
        ("DUE:20260715T120000Z", "20260715T120000Z", "20260715T130000Z", False),
        ("DUE;VALUE=DATE:20260715", "20260714T000000Z", "20260715T000000Z", True),
        ("DUE;VALUE=DATE:20260715", "20260715T000000Z", "20260716T000000Z", False),
        # Row 5: COMPLETED + CREATED
        (
            "CREATED:20260710T000000Z\r\nCOMPLETED:20260720T000000Z",
            "20260715T000000Z",
            "20260716T000000Z",
            True,
        ),
        (
            "CREATED:20260710T000000Z\r\nCOMPLETED:20260720T000000Z",
            "20260721T000000Z",
            "20260722T000000Z",
            False,
        ),
        # Row 6: COMPLETED only -> (start <= COMPLETED) AND (end >= COMPLETED)
        ("COMPLETED:20260715T120000Z", "20260715T120000Z", "20260715T130000Z", True),
        ("COMPLETED:20260715T120000Z", "20260715T120001Z", "20260715T130000Z", False),
        # Row 7: CREATED only -> (end > CREATED)
        ("CREATED:20260715T120000Z", "20260701T000000Z", "20260715T120001Z", True),
        ("CREATED:20260715T120000Z", "20260701T000000Z", "20260715T120000Z", False),
        # Row 8: Undated -> TRUE
        ("", "20260701T000000Z", "20260801T000000Z", True),
    ],
    ids=[
        "row1-dtstart-duration-edge-hit",
        "row1-dtstart-duration-miss",
        "row2-dtstart-due-hit",
        "row2-dtstart-due-miss",
        "row3-dtstart-only-hit",
        "row3-dtstart-only-miss",
        "row4-due-only-end-eq-hit",
        "row4-due-only-start-eq-miss",
        "row4-date-due-hit",
        "row4-date-due-miss",
        "row5-completed-created-span-hit",
        "row5-completed-created-after-miss",
        "row6-completed-only-eq-hit",
        "row6-completed-only-after-miss",
        "row7-created-only-end-gt-hit",
        "row7-created-only-end-eq-miss",
        "row8-undated-always-true",
    ],
)
def test_vtodo_time_range_rfc4791_table(
    props: str, start: str, end: str, expected: bool
) -> None:
    """RFC 4791 §9.9: all 8 rows of the VTODO time-range overlap table."""
    prop_block = f"{props}\r\n" if props else ""
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        f"BEGIN:VTODO\r\nUID:todo-row\r\n{prop_block}SUMMARY:T\r\n"
        "END:VTODO\r\nEND:VCALENDAR"
    )
    f = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(name="VTODO", time_range=TimeRange(start=start, end=end))
        ],
    )
    assert matches_comp_filter(ics, f) is expected


def test_vtodo_recurring_row3_and_open_ended_ranges() -> None:
    """RFC 4791 §9.9: Row 3 DTSTART-only RRULE VTODO and open-ended start/end ranges."""
    row3_rrule = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTODO\r\nUID:todo-r3\r\n"
        "DTSTART:20260701T100000Z\r\nRRULE:FREQ=DAILY;COUNT=3\r\n"
        "SUMMARY:Daily\r\nEND:VTODO\r\nEND:VCALENDAR"
    )
    hit = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VTODO",
                time_range=TimeRange(start="20260703T100000Z", end="20260703T100001Z"),
            )
        ],
    )
    miss = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VTODO",
                time_range=TimeRange(start="20260703T090000Z", end="20260703T100000Z"),
            )
        ],
    )
    open_start = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(name="VTODO", time_range=TimeRange(end="20260702T000000Z"))
        ],
    )
    open_end = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(name="VTODO", time_range=TimeRange(start="20260702T000000Z"))
        ],
    )
    validate_comp_filter(open_start)
    validate_comp_filter(open_end)
    assert matches_comp_filter(row3_rrule, hit) is True
    assert matches_comp_filter(row3_rrule, miss) is False
    assert matches_comp_filter(row3_rrule, open_start) is True
    assert matches_comp_filter(row3_rrule, open_end) is True


def test_vtodo_rdate_and_recurrence_id_override() -> None:
    """RFC 4791 §9.9: RDATE recurring VTODO and RECURRENCE-ID override moving an occurrence."""
    rdate_todo = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTODO\r\nUID:todo-rdate\r\n"
        "DTSTART:20260701T100000Z\r\nDURATION:PT1H\r\n"
        "RDATE:20260710T100000Z\r\n"
        "SUMMARY:RDate\r\nEND:VTODO\r\nEND:VCALENDAR"
    )
    assert (
        matches_comp_filter(
            rdate_todo,
            CompFilter(
                name="VCALENDAR",
                comp_filters=[
                    CompFilter(
                        name="VTODO",
                        time_range=TimeRange(
                            start="20260710T103000Z", end="20260710T110000Z"
                        ),
                    )
                ],
            ),
        )
        is True
    )

    override_todo = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTODO\r\nUID:todo-ov\r\n"
        "DTSTART:20260701T100000Z\r\nDURATION:PT1H\r\n"
        "RRULE:FREQ=DAILY;COUNT=3\r\nSUMMARY:Rec\r\nEND:VTODO\r\n"
        "BEGIN:VTODO\r\nUID:todo-ov\r\n"
        "RECURRENCE-ID:20260702T100000Z\r\n"
        "DTSTART:20260710T100000Z\r\nDURATION:PT1H\r\n"
        "SUMMARY:Moved\r\nEND:VTODO\r\nEND:VCALENDAR"
    )
    assert (
        matches_comp_filter(
            override_todo,
            CompFilter(
                name="VCALENDAR",
                comp_filters=[
                    CompFilter(
                        name="VTODO",
                        time_range=TimeRange(
                            start="20260702T100000Z", end="20260702T110000Z"
                        ),
                    )
                ],
            ),
        )
        is False
    )
    assert (
        matches_comp_filter(
            override_todo,
            CompFilter(
                name="VCALENDAR",
                comp_filters=[
                    CompFilter(
                        name="VTODO",
                        time_range=TimeRange(
                            start="20260710T100000Z", end="20260710T110000Z"
                        ),
                    )
                ],
            ),
        )
        is True
    )


def test_prop_filter_date_time_range_dst_boundaries_with_default_tz() -> None:
    """RFC 4791 §5.2.2 & §9.9: DATE prop-filter time-range uses local calendar day across DST transitions."""
    ny_tz = ZoneInfo("America/New_York")
    # 2026-03-08 is US spring-forward (23-hour day: 05:00Z to 2026-03-09T04:00Z)
    spring_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:dst-spring\r\n"
        "DTSTART;VALUE=DATE:20260308\r\nSUMMARY:Spring\r\nEND:VEVENT\r\nEND:VCALENDAR"
    )
    after_23h = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                prop_filters=[
                    PropFilter(
                        name="DTSTART",
                        time_range=TimeRange(
                            start="20260309T040000Z", end="20260309T050000Z"
                        ),
                    )
                ],
            )
        ],
    )
    assert matches_comp_filter(spring_ics, after_23h, default_tz=ny_tz) is False

    # 2026-11-01 is US fall-back (25-hour day: 04:00Z to 2026-11-02T05:00Z)
    fall_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:dst-fall\r\n"
        "DTSTART;VALUE=DATE:20261101\r\nSUMMARY:Fall\r\nEND:VEVENT\r\nEND:VCALENDAR"
    )
    hour_25 = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                prop_filters=[
                    PropFilter(
                        name="DTSTART",
                        time_range=TimeRange(
                            start="20261102T043000Z", end="20261102T050000Z"
                        ),
                    )
                ],
            )
        ],
    )
    assert matches_comp_filter(fall_ics, hour_25, default_tz=ny_tz) is True


def test_recurrence_id_thisandfuture_excludes_anchor_slot() -> None:
    """Master excludes the RANGE=THISANDFUTURE anchor slot without crashing on EXDATE."""
    taf_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:taf-1\r\n"
        "DTSTART:20260701T100000Z\r\nDTEND:20260701T110000Z\r\n"
        "RRULE:FREQ=DAILY;COUNT=4\r\nSUMMARY:Series\r\nEND:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:taf-1\r\n"
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20260703T100000Z\r\n"
        "DTSTART:20260703T150000Z\r\nDTEND:20260703T160000Z\r\n"
        "SUMMARY:Override\r\nEND:VEVENT\r\n"
        "END:VCALENDAR"
    )
    overridden_slot = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(start="20260703T100000Z", end="20260703T110000Z"),
                prop_filters=[
                    PropFilter(name="SUMMARY", text_match=TextMatch(text="Series"))
                ],
            )
        ],
    )
    prior_slot = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(start="20260702T100000Z", end="20260702T110000Z"),
                prop_filters=[
                    PropFilter(name="SUMMARY", text_match=TextMatch(text="Series"))
                ],
            )
        ],
    )
    assert matches_comp_filter(taf_ics, overridden_slot) is False
    assert matches_comp_filter(taf_ics, prior_slot) is True


def test_vtodo_recurrence_id_thisandfuture_matches_shifted_anchor() -> None:
    """Recurring VTODO with RANGE=THISANDFUTURE matches its shifted anchor occurrence."""
    taf_todo_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTODO\r\nUID:todo-taf-1\r\n"
        "DTSTART:20260301T090000Z\r\nDURATION:PT1H\r\n"
        "RRULE:FREQ=DAILY;COUNT=5\r\nSUMMARY:Series\r\nEND:VTODO\r\n"
        "BEGIN:VTODO\r\nUID:todo-taf-1\r\n"
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20260303T090000Z\r\n"
        "DTSTART:20260303T140000Z\r\nDURATION:PT1H\r\n"
        "SUMMARY:Shifted\r\nEND:VTODO\r\n"
        "END:VCALENDAR"
    )
    shifted_anchor = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VTODO",
                time_range=TimeRange(start="20260303T140000Z", end="20260303T150000Z"),
            )
        ],
    )
    assert matches_comp_filter(taf_todo_ics, shifted_anchor) is True


@pytest.mark.parametrize(
    ("master_dtstart", "master_dtend", "override_rid", "check_slot", "check_expected"),
    [
        # Valid RFC 5545 §3.8.4.4: aware UTC master + America/New_York override (06:00 EDT == 10:00Z)
        (
            "DTSTART:20260701T100000Z",
            "DTEND:20260701T110000Z",
            "RECURRENCE-ID;TZID=America/New_York:20260703T060000",
            ("20260703T100000Z", "20260703T110000Z"),
            False,
        ),
        # Valid RFC 5545 §3.8.4.4: DATE master + DATE override
        (
            "DTSTART;VALUE=DATE:20260701",
            "DTEND;VALUE=DATE:20260702",
            "RECURRENCE-ID;VALUE=DATE:20260703",
            ("20260703T040000Z", "20260703T120000Z"),
            False,
        ),
        # Different-wall-time floating override does not match UTC master via default_tz
        (
            "DTSTART:20260701T140000Z",
            "DTEND:20260701T150000Z",
            "RECURRENCE-ID:20260703T100000",
            ("20260703T140000Z", "20260703T150000Z"),
            True,
        ),
        # Same-wall-time floating override matches aware master in series zone (ical parity)
        (
            "DTSTART;TZID=America/New_York:20260701T100000",
            "DTEND;TZID=America/New_York:20260701T110000",
            "RECURRENCE-ID:20260703T100000",
            ("20260703T140000Z", "20260703T150000Z"),
            False,
        ),
        # Aware UTC master + VALUE=DATE override does not match July 3 or crash
        (
            "DTSTART:20260701T140000Z",
            "DTEND:20260701T150000Z",
            "RECURRENCE-ID;VALUE=DATE:20260703",
            ("20260703T140000Z", "20260703T150000Z"),
            True,
        ),
        # Different-wall-time UTC override does not match floating master via default_tz
        (
            "DTSTART:20260701T100000",
            "DTEND:20260701T110000",
            "RECURRENCE-ID:20260703T140000Z",
            ("20260703T140000Z", "20260703T150000Z"),
            True,
        ),
        # Same-wall-time UTC override matches floating master by wall time (ical parity)
        (
            "DTSTART:20260701T100000",
            "DTEND:20260701T110000",
            "RECURRENCE-ID:20260703T100000Z",
            ("20260703T140000Z", "20260703T150000Z"),
            False,
        ),
        # Extreme-date override does not raise OverflowError on astimezone()
        (
            "DTSTART;TZID=Pacific/Kiritimati:20260701T100000",
            "DTEND;TZID=Pacific/Kiritimati:20260701T110000",
            "RECURRENCE-ID:99991231T230000Z",
            ("20260702T200000Z", "20260702T210000Z"),
            True,
        ),
    ],
    ids=[
        "aware-master-tzid-override",
        "date-master-date-override",
        "aware-master-floating-diff-wall",
        "aware-master-floating-same-wall",
        "aware-master-date-override",
        "floating-master-aware-diff-wall",
        "floating-master-aware-same-wall",
        "extreme-date-astimezone-overflow",
    ],
)
def test_recurrence_id_tz_and_value_mismatch_normalization(
    master_dtstart: str,
    master_dtend: str,
    override_rid: str,
    check_slot: tuple[str, str],
    check_expected: bool,
) -> None:
    """Single-component EXDATE exclusion matches `ical` timeline semantics without `default_tz` coercion."""
    ny_tz = ZoneInfo("America/New_York")
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        f"BEGIN:VEVENT\r\nUID:mismatch-1\r\n{master_dtstart}\r\n{master_dtend}\r\n"
        "RRULE:FREQ=DAILY;COUNT=4\r\nSUMMARY:Series\r\nEND:VEVENT\r\n"
        f"BEGIN:VEVENT\r\nUID:mismatch-1\r\n{override_rid}\r\n"
        "DTSTART:20260703T180000Z\r\nDTEND:20260703T190000Z\r\n"
        "SUMMARY:Override\r\nEND:VEVENT\r\n"
        "END:VCALENDAR"
    )
    target_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(start=check_slot[0], end=check_slot[1]),
                prop_filters=[
                    PropFilter(name="SUMMARY", text_match=TextMatch(text="Series"))
                ],
            )
        ],
    )
    comp_only_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(start=check_slot[0], end=check_slot[1]),
            )
        ],
    )
    unaffected_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(start="20260630T000000Z", end="20260702T000000Z"),
                prop_filters=[
                    PropFilter(name="SUMMARY", text_match=TextMatch(text="Series"))
                ],
            )
        ],
    )
    assert matches_comp_filter(ics, target_filter, default_tz=ny_tz) is check_expected
    assert (
        matches_comp_filter(ics, comp_only_filter, default_tz=ny_tz) is check_expected
    )
    assert matches_comp_filter(ics, unaffected_filter, default_tz=ny_tz) is True


def test_vtodo_undated_sibling_of_recurring_master_matches_any_range() -> None:
    """RFC 4791 §9.9 Row 8: undated VTODO sharing a UID with a recurring VTODO still matches."""
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTODO\r\nUID:todo-mix\r\n"
        "DTSTART:20260701T100000Z\r\nDURATION:PT1H\r\n"
        "RRULE:FREQ=DAILY;COUNT=2\r\nSUMMARY:Recurring\r\nEND:VTODO\r\n"
        "BEGIN:VTODO\r\nUID:todo-mix\r\n"
        "SUMMARY:Undated\r\nEND:VTODO\r\n"
        "END:VCALENDAR"
    )
    far_past = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VTODO",
                time_range=TimeRange(start="20200101T000000Z", end="20200201T000000Z"),
            )
        ],
    )
    assert matches_comp_filter(ics, far_past) is True


@pytest.mark.parametrize(
    ("bounds_prop", "start", "end", "expected"),
    [
        ("DURATION:PT1H", "20260702T110000Z", "20260702T120000Z", True),
        ("DURATION:PT1H", "20260702T110001Z", "20260702T120000Z", False),
        ("DUE:20260701T100000Z", "20260702T090000Z", "20260702T100000Z", True),
    ],
    ids=[
        "row1-start-eq-dtstart-plus-duration",
        "row1-start-1s-after-end",
        "row2-zero-dur-end-eq-due",
    ],
)
def test_vtodo_recurring_row1_and_row2_exact_boundaries(
    bounds_prop: str, start: str, end: str, expected: bool
) -> None:
    """Recurring VTODO time-range preserves RFC 4791 §9.9 row 1-2 boundary equality."""
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTODO\r\nUID:todo-edge\r\n"
        f"DTSTART:20260701T100000Z\r\n{bounds_prop}\r\n"
        "RRULE:FREQ=DAILY;COUNT=3\r\nEND:VTODO\r\nEND:VCALENDAR"
    )
    tr_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(name="VTODO", time_range=TimeRange(start=start, end=end))
        ],
    )
    assert matches_comp_filter(ics, tr_filter) is expected


def test_matches_comp_filter_handles_malformed_recurrence_without_crashing() -> None:
    """Malformed recurrence rules on stored resources evaluate as False instead of raising."""
    bad_rrule_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:e-bad\r\n"
        "DTSTART:20260701T100000Z\r\nRRULE:FREQ=DAILY;INTERVAL=0\r\n"
        "SUMMARY:Bad interval\r\nEND:VEVENT\r\n"
        "END:VCALENDAR"
    )
    event_tr = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(start="20260701T000000Z", end="20260801T000000Z"),
            )
        ],
    )
    assert matches_comp_filter(bad_rrule_ics, event_tr) is False


@pytest.mark.parametrize(
    ("comp_name", "prop_name", "ics_data"),
    [
        (
            "VEVENT",
            "DTEND",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VEVENT\r\nUID:eff-dtend@example.com\r\n"
            "DTSTART:20260715T100000Z\r\nDURATION:PT2H\r\n"
            "END:VEVENT\r\nEND:VCALENDAR",
        ),
        (
            "VTODO",
            "DUE",
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VTODO\r\nUID:eff-due@example.com\r\n"
            "DTSTART:20260715T100000Z\r\nDURATION:PT2H\r\n"
            "END:VTODO\r\nEND:VCALENDAR",
        ),
    ],
    ids=["vevent-effective-dtend", "vtodo-effective-due"],
)
def test_prop_filter_time_range_uses_effective_end_from_duration(
    comp_name: str, prop_name: str, ics_data: str
) -> None:
    """RFC 4791 §9.9: DTEND/DUE prop-filter time-range uses DTSTART + DURATION when absent."""
    hit = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name=comp_name,
                prop_filters=[
                    PropFilter(
                        name=prop_name,
                        time_range=TimeRange(
                            start="20260715T120000Z", end="20260715T123000Z"
                        ),
                    )
                ],
            )
        ],
    )
    miss = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name=comp_name,
                prop_filters=[
                    PropFilter(
                        name=prop_name,
                        time_range=TimeRange(
                            start="20260715T100000Z", end="20260715T110000Z"
                        ),
                    )
                ],
            )
        ],
    )
    assert matches_comp_filter(ics_data, hit) is True
    assert matches_comp_filter(ics_data, miss) is False


def _vcal(body: str) -> str:
    return (
        f"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n{body}END:VCALENDAR"
    )


@pytest.mark.parametrize(
    ("comp", "dtstart_line", "duration", "tr_start", "tr_end", "expected"),
    [
        (
            "VTODO",
            "DTSTART;VALUE=DATE:20260308",
            "P1D",
            "20260309T043000Z",
            "20260309T053000Z",
            False,
        ),
        (
            "VTODO",
            "DTSTART;VALUE=DATE:20261101",
            "P1D",
            "20261102T043000Z",
            "20261102T053000Z",
            True,
        ),
        (
            "VTODO",
            "DTSTART:20260308T000000",
            "P1D",
            "20260309T043000Z",
            "20260309T053000Z",
            False,
        ),
        (
            "VTODO",
            "DTSTART;TZID=America/New_York:20260308T000000",
            "P1D",
            "20260309T043000Z",
            "20260309T053000Z",
            False,
        ),
        (
            "VTODO",
            "DTSTART:20260308T000000",
            "PT3H",
            "20260308T073000Z",
            "20260308T083000Z",
            True,
        ),
        (
            "VEVENT",
            "DTSTART;TZID=America/New_York:20260308T000000",
            "P1D",
            "20260309T043000Z",
            "20260309T053000Z",
            False,
        ),
        (
            "VEVENT",
            "DTSTART;TZID=America/New_York:20261101T000000",
            "P1D",
            "20261102T043000Z",
            "20261102T053000Z",
            True,
        ),
        (
            "VEVENT",
            "DTSTART;TZID=America/New_York:20260308T000000",
            "PT24H",
            "20260309T043000Z",
            "20260309T053000Z",
            True,
        ),
        (
            "VEVENT",
            "DTSTART:20260308T000000",
            "PT3H",
            "20260308T073000Z",
            "20260308T083000Z",
            True,
        ),
        (
            "VEVENT",
            "DTSTART;TZID=America/New_York:20260307T000000",
            "P1W",
            "20260314T043000Z",
            "20260314T053000Z",
            False,
        ),
        (
            "VEVENT",
            "DTSTART:20260308T000000",
            "P1DT2H",
            "20260309T053000Z",
            "20260309T063000Z",
            True,
        ),
        (
            "VEVENT",
            "DTSTART;VALUE=DATE:20260308",
            "P0D",
            "20260308T060000Z",
            "20260308T070000Z",
            False,
        ),
        (
            "VEVENT",
            "DTSTART;TZID=America/New_York:20260308T000000",
            "PT0S",
            "20260308T050000Z",
            "20260308T050100Z",
            True,
        ),
        (
            "VEVENT",
            "DTSTART;TZID=Europe/London:20260101T000000\r\nRRULE:FREQ=DAILY;COUNT=300",
            "P1D",
            "20261025T233000Z",
            "20261025T234500Z",
            True,
        ),
        (
            "VEVENT",
            "DTSTART:20260308T000000",
            "PT24H",
            "20260309T043000Z",
            "20260309T044500Z",
            True,
        ),
    ],
)
def test_dst_duration_comp_filter_nominal_vs_exact(
    comp: str,
    dtstart_line: str,
    duration: str,
    tr_start: str,
    tr_end: str,
    expected: bool,
) -> None:
    """RFC 5545 §3.3.6: comp-filter distinguishes nominal day/week vs exact time DURATION across DST."""
    ics = _vcal(
        f"BEGIN:{comp}\r\nUID:dst-dur\r\n{dtstart_line}\r\nDURATION:{duration}\r\nEND:{comp}\r\n"
    )
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[CompFilter(name=comp, time_range=TimeRange(tr_start, tr_end))],
    )
    assert (
        matches_comp_filter(ics, cf, default_tz=ZoneInfo("America/New_York"))
        is expected
    )


def test_recurring_vtodo_date_p1d_dst() -> None:
    """Recurring VTODO VALUE=DATE + P1D ends at local midnight across fall-back."""
    rec_todo = _vcal(
        "BEGIN:VTODO\r\nUID:rec-todo\r\nDTSTART;VALUE=DATE:20261031\r\n"
        "DURATION:P1D\r\nRRULE:FREQ=DAILY;COUNT=2\r\nEND:VTODO\r\n"
    )
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VTODO",
                time_range=TimeRange("20261102T043000Z", "20261102T053000Z"),
            )
        ],
    )
    assert (
        matches_comp_filter(rec_todo, cf, default_tz=ZoneInfo("America/New_York"))
        is True
    )


@pytest.mark.parametrize("comp", ["VEVENT", "VTODO"])
def test_differing_override_duration_dst(comp: str) -> None:
    """Override DURATION:PT24H stays distinct from master DURATION:P1D across spring-forward."""
    ics = _vcal(
        f"BEGIN:{comp}\r\nUID:split\r\nDTSTART;TZID=America/New_York:20260307T000000\r\n"
        f"DURATION:P1D\r\nRRULE:FREQ=DAILY;COUNT=2\r\nEND:{comp}\r\n"
        f"BEGIN:{comp}\r\nUID:split\r\nRECURRENCE-ID;TZID=America/New_York:20260308T000000\r\n"
        f"DTSTART;TZID=America/New_York:20260308T000000\r\nDURATION:PT24H\r\nEND:{comp}\r\n"
    )
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name=comp, time_range=TimeRange("20260309T043000Z", "20260309T053000Z")
            )
        ],
    )
    assert matches_comp_filter(ics, cf, default_tz=ZoneInfo("America/New_York")) is True


def test_thisandfuture_differing_duration_override() -> None:
    """RANGE=THISANDFUTURE override with DURATION:PT24H preserves ical's elapsed series split."""
    ics = _vcal(
        "BEGIN:VEVENT\r\nUID:taf-dur\r\nDTSTART;TZID=America/New_York:20260307T000000\r\n"
        "DURATION:P1D\r\nRRULE:FREQ=DAILY;COUNT=3\r\nEND:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:taf-dur\r\n"
        "RECURRENCE-ID;TZID=America/New_York;RANGE=THISANDFUTURE:20260308T000000\r\n"
        "DTSTART;TZID=America/New_York:20260308T000000\r\nDURATION:PT24H\r\nEND:VEVENT\r\n"
    )
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange("20260309T043000Z", "20260309T050000Z"),
            )
        ],
    )
    assert matches_comp_filter(ics, cf, default_tz=ZoneInfo("America/New_York")) is True


def test_rdate_period_not_clobbered_by_master_duration() -> None:
    """RDATE;VALUE=PERIOD retains its explicit period end even with master DURATION and VALARM."""
    ics = _vcal(
        "BEGIN:VEVENT\r\nUID:rdate-p\r\n"
        "DTSTART;TZID=America/New_York:20260307T000000\r\nDURATION:P1D\r\n"
        "RDATE;VALUE=PERIOD:20260310T100000Z/20260310T110000Z\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER;RELATED=END:PT0S\r\nEND:VALARM\r\n"
        "END:VEVENT\r\n"
    )
    ny_tz = ZoneInfo("America/New_York")
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange("20260310T120000Z", "20260310T130000Z"),
            )
        ],
    )
    assert matches_comp_filter(ics, cf, default_tz=ny_tz) is False
    valarm_cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                comp_filters=[
                    CompFilter(
                        name="VALARM",
                        time_range=TimeRange("20260310T110000Z", "20260310T110100Z"),
                    )
                ],
            )
        ],
    )
    assert matches_comp_filter(ics, valarm_cf, default_tz=ny_tz) is True


@pytest.mark.parametrize(
    ("comp", "prop", "dtstart_line", "duration", "tr_start", "tr_end", "expected"),
    [
        (
            "VEVENT",
            "DTEND",
            "DTSTART;VALUE=DATE:20260308",
            "P1D",
            "20260309T120000Z",
            "20260309T130000Z",
            True,
        ),
        (
            "VTODO",
            "DUE",
            "DTSTART;VALUE=DATE:20260308",
            "P1D",
            "20260309T120000Z",
            "20260309T130000Z",
            True,
        ),
        (
            "VTODO",
            "DUE",
            "DTSTART;TZID=America/New_York:20260308T000000",
            "P1D",
            "20260309T040000Z",
            "20260309T040100Z",
            True,
        ),
        (
            "VTODO",
            "DUE",
            "DTSTART;TZID=America/New_York:20260308T000000",
            "PT24H",
            "20260309T040000Z",
            "20260309T040100Z",
            False,
        ),
    ],
)
def test_prop_filter_effective_end_dst(
    comp: str,
    prop: str,
    dtstart_line: str,
    duration: str,
    tr_start: str,
    tr_end: str,
    expected: bool,
) -> None:
    """prop-filter effective DTEND/DUE preserves VALUE=DATE and nominal vs exact DST semantics."""
    ics = _vcal(
        f"BEGIN:{comp}\r\nUID:eff\r\n{dtstart_line}\r\nDURATION:{duration}\r\nEND:{comp}\r\n"
    )
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name=comp,
                prop_filters=[
                    PropFilter(name=prop, time_range=TimeRange(tr_start, tr_end))
                ],
            )
        ],
    )
    assert (
        matches_comp_filter(ics, cf, default_tz=ZoneInfo("America/New_York"))
        is expected
    )


@pytest.mark.parametrize(
    ("dtstart_line", "duration", "expected_comp", "expected_due"),
    [
        ("DTSTART;VALUE=DATE:99991231", "P1D", True, False),
        ("DTSTART;VALUE=DATE:99991231", "P0D", False, True),
        ("DTSTART:99991231T120000Z", "PT0S", True, True),
    ],
)
def test_duration_overflow_near_max_year_does_not_crash(
    dtstart_line: str, duration: str, expected_comp: bool, expected_due: bool
) -> None:
    """Year-9999 DTSTART with P1D/P0D/PT0S evaluates cleanly without OverflowError."""
    ics = _vcal(
        f"BEGIN:VTODO\r\nUID:ovf-todo\r\n{dtstart_line}\r\nDURATION:{duration}\r\nEND:VTODO\r\n"
    )
    tr = TimeRange("99991231T120000Z", "99991231T235959Z")
    assert (
        matches_comp_filter(
            ics,
            CompFilter(
                name="VCALENDAR", comp_filters=[CompFilter(name="VTODO", time_range=tr)]
            ),
        )
        is expected_comp
    )
    assert (
        matches_comp_filter(
            ics,
            CompFilter(
                name="VCALENDAR",
                comp_filters=[
                    CompFilter(
                        name="VTODO",
                        prop_filters=[PropFilter(name="DUE", time_range=tr)],
                    )
                ],
            ),
        )
        is expected_due
    )


def test_prop_filter_huge_digit_duration_does_not_crash() -> None:
    """Malformed >4300-digit DURATION returns False instead of raising ValueError."""
    ics = _vcal(
        f"BEGIN:VEVENT\r\nUID:dos-dur\r\nDTSTART:20260715T100000Z\r\nDURATION:P{'9' * 5000}D\r\nEND:VEVENT\r\n"
    )
    cf = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                prop_filters=[
                    PropFilter(
                        name="DTEND",
                        time_range=TimeRange("20260715T100000Z", "20260716T000000Z"),
                    )
                ],
            )
        ],
    )
    assert matches_comp_filter(ics, cf) is False
