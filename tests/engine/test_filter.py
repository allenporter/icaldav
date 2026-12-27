"""Unit tests for iCalendar content filtering."""

from datetime import UTC, datetime, timedelta
from unittest.mock import patch
from zoneinfo import ZoneInfo

import pytest
from ical.calendar_stream import IcsCalendarStream

from icaldav.engine import alarm_filter
from icaldav.engine.filter import (
    CompFilter,
    ExpansionLimitError,
    InvalidFilterError,
    ParamFilter,
    PropFilter,
    TextMatch,
    TimeRange,
    UnsupportedCollationError,
    UnsupportedFilterError,
    matches_comp_filter,
    parse_time_range,
    validate_comp_filter,
)

VEVENT_ICS = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//Test//Test//EN\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:event-1@example.com\r\n"
    "DTSTART:20260715T100000Z\r\n"
    "DTEND:20260715T110000Z\r\n"
    "SUMMARY:Team Meeting\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR"
)

VTODO_ICS = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//Test//Test//EN\r\n"
    "BEGIN:VTODO\r\n"
    "UID:todo-1@example.com\r\n"
    "SUMMARY:Buy groceries\r\n"
    "END:VTODO\r\n"
    "END:VCALENDAR"
)

VJOURNAL_ICS = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//Test//Test//EN\r\n"
    "BEGIN:VJOURNAL\r\n"
    "UID:journal-1@example.com\r\n"
    "DTSTART:20260715T100000Z\r\n"
    "SUMMARY:Daily notes\r\n"
    "END:VJOURNAL\r\n"
    "END:VCALENDAR"
)

VJOURNAL_DATE_ICS = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//Test//Test//EN\r\n"
    "BEGIN:VJOURNAL\r\n"
    "UID:journal-date@example.com\r\n"
    "DTSTART;VALUE=DATE:20260715\r\n"
    "SUMMARY:All-day journal\r\n"
    "END:VJOURNAL\r\n"
    "END:VCALENDAR"
)

VJOURNAL_UNDATED_ICS = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//Test//Test//EN\r\n"
    "BEGIN:VJOURNAL\r\n"
    "UID:journal-2@example.com\r\n"
    "SUMMARY:Undated notes\r\n"
    "END:VJOURNAL\r\n"
    "END:VCALENDAR"
)


def test_matches_comp_filter_vevent() -> None:
    filter_tree = CompFilter(name="VCALENDAR", comp_filters=[CompFilter(name="VEVENT")])
    assert matches_comp_filter(VEVENT_ICS, filter_tree) is True
    assert matches_comp_filter(VTODO_ICS, filter_tree) is False


def test_matches_comp_filter_vtodo() -> None:
    filter_tree = CompFilter(name="VCALENDAR", comp_filters=[CompFilter(name="VTODO")])
    assert matches_comp_filter(VTODO_ICS, filter_tree) is True
    assert matches_comp_filter(VEVENT_ICS, filter_tree) is False


def test_matches_comp_filter_with_time_range() -> None:
    hit_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(
                    start="20260701T000000Z",
                    end="20260801T000000Z",
                ),
            )
        ],
    )
    miss_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(
                    start="20260801T000000Z",
                    end="20260901T000000Z",
                ),
            )
        ],
    )
    assert matches_comp_filter(VEVENT_ICS, hit_filter) is True
    assert matches_comp_filter(VEVENT_ICS, miss_filter) is False


def test_vtimezone_does_not_clobber_vevent_time_range() -> None:
    """VTIMEZONE placed after VEVENT must not clobber VEVENT's DTSTART."""
    ics_with_tz_after = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//Test//Test//EN\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:event-tz@example.com\r\n"
        "DTSTART:20260715T100000Z\r\n"
        "DTEND:20260715T110000Z\r\n"
        "SUMMARY:Event Before Timezone\r\n"
        "END:VEVENT\r\n"
        "BEGIN:VTIMEZONE\r\n"
        "TZID:America/New_York\r\n"
        "BEGIN:STANDARD\r\n"
        "DTSTART:19701101T020000\r\n"
        "TZOFFSETFROM:-0400\r\n"
        "TZOFFSETTO:-0500\r\n"
        "END:STANDARD\r\n"
        "END:VTIMEZONE\r\n"
        "END:VCALENDAR"
    )
    july_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(
                    start="20260701T000000Z",
                    end="20260801T000000Z",
                ),
            )
        ],
    )
    assert matches_comp_filter(ics_with_tz_after, july_filter) is True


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


def test_all_day_and_recurring_events() -> None:
    """All-day VALUE=DATE events and RRULE recurring events are evaluated via ical."""
    all_day_ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//Test//Test//EN\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:allday@example.com\r\n"
        "DTSTART;VALUE=DATE:20260715\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR"
    )
    rrule_ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//Test//Test//EN\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:rrule-1@example.com\r\n"
        "DTSTART:20260701T090000Z\r\n"
        "DTEND:20260701T100000Z\r\n"
        "RRULE:FREQ=DAILY;COUNT=5\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR"
    )
    july_15_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(
                    start="20260715T100000Z",
                    end="20260715T110000Z",
                ),
            )
        ],
    )
    july_3_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(
                    start="20260703T000000Z",
                    end="20260704T000000Z",
                ),
            )
        ],
    )
    assert matches_comp_filter(all_day_ics, july_15_filter) is True
    assert matches_comp_filter(rrule_ics, july_3_filter) is True


def test_matches_comp_filter_vjournal() -> None:
    """VJOURNAL matches component filters and RFC 4791 §9.9 time-range rules."""
    journal_filter = CompFilter(
        name="VCALENDAR", comp_filters=[CompFilter(name="VJOURNAL")]
    )
    assert matches_comp_filter(VJOURNAL_ICS, journal_filter) is True
    assert matches_comp_filter(VJOURNAL_DATE_ICS, journal_filter) is True
    assert matches_comp_filter(VJOURNAL_UNDATED_ICS, journal_filter) is True
    assert matches_comp_filter(VEVENT_ICS, journal_filter) is False

    july_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VJOURNAL",
                time_range=TimeRange(
                    start="20260701T000000Z",
                    end="20260801T000000Z",
                ),
            )
        ],
    )
    aug_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VJOURNAL",
                time_range=TimeRange(
                    start="20260801T000000Z",
                    end="20260901T000000Z",
                ),
            )
        ],
    )
    assert matches_comp_filter(VJOURNAL_ICS, july_filter) is True
    assert matches_comp_filter(VJOURNAL_ICS, aug_filter) is False
    assert matches_comp_filter(VJOURNAL_DATE_ICS, july_filter) is True
    assert matches_comp_filter(VJOURNAL_DATE_ICS, aug_filter) is False
    # Per RFC 4791 §9.9, VJOURNAL without DTSTART does not match a time-range filter
    assert matches_comp_filter(VJOURNAL_UNDATED_ICS, july_filter) is False


@pytest.mark.parametrize(
    ("ics", "start", "end", "expected"),
    [
        # DATE-TIME DTSTART=20260715T100000Z: (start <= DTSTART) AND (end > DTSTART)
        (VJOURNAL_ICS, "20260715T100000Z", "20260715T100001Z", True),
        (VJOURNAL_ICS, "20260715T090000Z", "20260715T100000Z", False),
        (VJOURNAL_ICS, "20260715T100001Z", "20260715T120000Z", False),
        (VJOURNAL_ICS, "20260715T103000Z", "20260715T120000Z", False),
        # DATE DTSTART=20260715: (start < DTSTART+P1D) AND (end > DTSTART)
        (VJOURNAL_DATE_ICS, "20260714T000000Z", "20260715T000000Z", False),
        (VJOURNAL_DATE_ICS, "20260715T235959Z", "20260716T120000Z", True),
        (VJOURNAL_DATE_ICS, "20260716T000000Z", "20260717T000000Z", False),
    ],
    ids=[
        "datetime-start-eq-dtstart",
        "datetime-end-eq-dtstart",
        "datetime-start-1s-after",
        "datetime-start-30m-after",
        "date-end-eq-dtstart",
        "date-start-1s-before-end",
        "date-start-eq-dtstart-plus-1d",
    ],
)
def test_vjournal_time_range_exact_boundaries(
    ics: str, start: str, end: str, expected: bool
) -> None:
    """VJOURNAL time-range filtering obeys RFC 4791 §9.9 exact boundary rules."""
    f = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(name="VJOURNAL", time_range=TimeRange(start=start, end=end))
        ],
    )
    assert matches_comp_filter(ics, f) is expected


def test_vjournal_recurring_and_tzid() -> None:
    """Recurring and TZID VJOURNAL components expand and obey 0-second duration."""
    rrule_journal = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//Test//Test//EN\r\n"
        "BEGIN:VJOURNAL\r\n"
        "UID:rrule-journal@example.com\r\n"
        "DTSTART:20260701T100000Z\r\n"
        "RRULE:FREQ=DAILY;COUNT=5\r\n"
        "SUMMARY:Daily log\r\n"
        "END:VJOURNAL\r\n"
        "END:VCALENDAR"
    )
    hit = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VJOURNAL",
                time_range=TimeRange(start="20260703T100000Z", end="20260703T100001Z"),
            )
        ],
    )
    miss_after = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VJOURNAL",
                time_range=TimeRange(start="20260703T103000Z", end="20260703T120000Z"),
            )
        ],
    )
    assert matches_comp_filter(rrule_journal, hit) is True
    assert matches_comp_filter(rrule_journal, miss_after) is False

    # 2026-07-15 10:00 America/New_York == 2026-07-15 14:00 UTC (EDT, UTC-4)
    tz_journal = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//Test//Test//EN\r\n"
        "BEGIN:VJOURNAL\r\n"
        "UID:tz-journal@example.com\r\n"
        "DTSTART;TZID=America/New_York:20260715T100000\r\n"
        "SUMMARY:NYC log\r\n"
        "END:VJOURNAL\r\n"
        "END:VCALENDAR"
    )
    tz_hit = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VJOURNAL",
                time_range=TimeRange(start="20260715T140000Z", end="20260715T140001Z"),
            )
        ],
    )
    tz_miss = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VJOURNAL",
                time_range=TimeRange(start="20260715T100000Z", end="20260715T110000Z"),
            )
        ],
    )
    assert matches_comp_filter(tz_journal, tz_hit) is True
    assert matches_comp_filter(tz_journal, tz_miss) is False


def test_validate_comp_filter_rejects_non_standard_targets_and_collations() -> None:
    """RFC 4791 §7.5 & §7.7: X-* targets raise UnsupportedFilterError; unknown collations raise UnsupportedCollationError."""
    # Valid standard targets + supported collations pass
    for collation in ("i;ascii-casemap", "i;octet", "default"):
        validate_comp_filter(
            CompFilter(
                name="VCALENDAR",
                comp_filters=[
                    CompFilter(
                        name="VEVENT",
                        prop_filters=[
                            PropFilter(
                                name="ATTENDEE",
                                text_match=TextMatch(text="alice", collation=collation),
                                param_filters=[
                                    ParamFilter(
                                        name="PARTSTAT",
                                        text_match=TextMatch(
                                            text="ACCEPTED", collation=collation
                                        ),
                                    )
                                ],
                            )
                        ],
                    )
                ],
            )
        )

    with pytest.raises(UnsupportedFilterError):
        validate_comp_filter(
            CompFilter(name="VCALENDAR", comp_filters=[CompFilter(name="X-CUSTOM")])
        )
    with pytest.raises(UnsupportedFilterError):
        validate_comp_filter(
            CompFilter(
                name="VCALENDAR",
                comp_filters=[
                    CompFilter(name="VEVENT", prop_filters=[PropFilter(name="X-GUID")])
                ],
            )
        )
    with pytest.raises(UnsupportedFilterError):
        validate_comp_filter(
            CompFilter(
                name="VCALENDAR",
                comp_filters=[
                    CompFilter(
                        name="VEVENT",
                        prop_filters=[
                            PropFilter(
                                name="ATTENDEE",
                                param_filters=[ParamFilter(name="X-ROLE")],
                            )
                        ],
                    )
                ],
            )
        )
    with pytest.raises(UnsupportedCollationError):
        validate_comp_filter(
            CompFilter(
                name="VCALENDAR",
                comp_filters=[
                    CompFilter(
                        name="VEVENT",
                        prop_filters=[
                            PropFilter(
                                name="SUMMARY",
                                text_match=TextMatch(
                                    text="hi", collation="i;unicode-casemap"
                                ),
                            )
                        ],
                    )
                ],
            )
        )


_RICH_EVENT_ICS = (
    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
    "BEGIN:VEVENT\r\nUID:u-1\r\n"
    "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
    "SUMMARY:Team Meeting\r\n"
    "ATTENDEE;PARTSTAT=ACCEPTED;CN=Alice:mailto:alice@example.com\r\n"
    "ATTENDEE;PARTSTAT=DECLINED;CN=Bob:mailto:bob@example.com\r\n"
    "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nDESCRIPTION:Rem\r\nEND:VALARM\r\n"
    "END:VEVENT\r\nEND:VCALENDAR"
)


@pytest.mark.parametrize(
    ("prop_filter", "expected"),
    [
        (PropFilter(name="SUMMARY"), True),
        (PropFilter(name="LOCATION"), False),
        (PropFilter(name="LOCATION", is_not_defined=True), True),
        (PropFilter(name="SUMMARY", is_not_defined=True), False),
    ],
    ids=[
        "defined-present",
        "defined-absent",
        "is-not-defined-absent",
        "is-not-defined-present",
    ],
)
def test_prop_filter_existence_and_is_not_defined(
    prop_filter: PropFilter, expected: bool
) -> None:
    """RFC 4791 §9.7.2 & §9.7.4: prop-filter presence and is-not-defined."""
    f = CompFilter(
        name="VCALENDAR",
        comp_filters=[CompFilter(name="VEVENT", prop_filters=[prop_filter])],
    )
    assert matches_comp_filter(_RICH_EVENT_ICS, f) is expected


@pytest.mark.parametrize(
    ("text_match", "expected"),
    [
        (TextMatch(text="team", collation="i;ascii-casemap"), True),
        (TextMatch(text="team", collation="i;octet"), False),
        (TextMatch(text="Team", collation="i;octet"), True),
        (TextMatch(text="Cancelled", negate_condition=True), True),
        (TextMatch(text="team", negate_condition=True), False),
    ],
    ids=[
        "ascii-casemap-hit",
        "octet-miss",
        "octet-hit",
        "negate-hit",
        "negate-miss",
    ],
)
def test_prop_filter_text_match_collations_and_negation(
    text_match: TextMatch, expected: bool
) -> None:
    """RFC 4791 §9.7.5: text-match collations and negate-condition."""
    f = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                prop_filters=[PropFilter(name="SUMMARY", text_match=text_match)],
            )
        ],
    )
    assert matches_comp_filter(_RICH_EVENT_ICS, f) is expected


def test_param_filter_and_nested_comp_filter() -> None:
    """RFC 4791 §9.7.1 & §9.7.3: param-filter binds to matching property and nested VALARM matches."""
    hit = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                prop_filters=[
                    PropFilter(
                        name="ATTENDEE",
                        text_match=TextMatch(text="bob@example.com"),
                        param_filters=[
                            ParamFilter(
                                name="PARTSTAT",
                                text_match=TextMatch(text="DECLINED"),
                            ),
                            ParamFilter(name="ROLE", is_not_defined=True),
                        ],
                    )
                ],
                comp_filters=[CompFilter(name="VALARM")],
            )
        ],
    )
    cross_prop_miss = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                prop_filters=[
                    PropFilter(
                        name="ATTENDEE",
                        text_match=TextMatch(text="bob@example.com"),
                        param_filters=[
                            ParamFilter(
                                name="PARTSTAT",
                                text_match=TextMatch(text="ACCEPTED"),
                            )
                        ],
                    )
                ],
            )
        ],
    )
    assert matches_comp_filter(_RICH_EVENT_ICS, hit) is True
    assert matches_comp_filter(_RICH_EVENT_ICS, cross_prop_miss) is False


def test_prop_filter_time_range_respects_tzid() -> None:
    """RFC 4791 §9.7.2 & §9.9: prop-filter time-range converts TZID-qualified DATE-TIME to UTC."""
    tz_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:tz-prop@example.com\r\n"
        "DTSTART;TZID=America/New_York:20260715T100000\r\n"
        "DTEND;TZID=America/New_York:20260715T110000\r\n"
        "SUMMARY:NYC\r\nEND:VEVENT\r\nEND:VCALENDAR"
    )
    # 10:00 America/New_York in July (EDT, UTC-4) == 14:00 UTC
    utc_hit = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                prop_filters=[
                    PropFilter(
                        name="DTSTART",
                        time_range=TimeRange(
                            start="20260715T140000Z", end="20260715T143000Z"
                        ),
                    )
                ],
            )
        ],
    )
    naive_miss = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                prop_filters=[
                    PropFilter(
                        name="DTSTART",
                        time_range=TimeRange(
                            start="20260715T100000Z", end="20260715T103000Z"
                        ),
                    )
                ],
            )
        ],
    )
    assert matches_comp_filter(tz_ics, utc_hit) is True
    assert matches_comp_filter(tz_ics, naive_miss) is False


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
    ("start", "end"),
    [
        (None, None),
        ("20260715T120000Z", "20260715T120000Z"),
        ("20260715T120000Z", "20260715T100000Z"),
        ("20260715T100000", "20260715T120000Z"),
        ("20260715", "20260716T000000Z"),
        ("2026-07-15T10:00:00Z", "20260716T000000Z"),
        ("20260230T000000Z", "20260301T000000Z"),
        (" 20260715T100000Z", "20260716T000000Z"),
        ("", "20260716T000000Z"),
    ],
    ids=[
        "missing-both",
        "end-eq-start",
        "end-lt-start",
        "floating",
        "date-only",
        "iso-dashes",
        "invalid-calendar-date",
        "leading-whitespace",
        "empty-string-start",
    ],
)
def test_validate_comp_filter_rejects_invalid_time_range(
    start: str | None, end: str | None
) -> None:
    """RFC 4791 §9.9: invalid time-range raises InvalidFilterError on both comp-filter and prop-filter."""
    with pytest.raises(InvalidFilterError):
        validate_comp_filter(
            CompFilter(
                name="VCALENDAR",
                comp_filters=[
                    CompFilter(
                        name="VEVENT", time_range=TimeRange(start=start, end=end)
                    )
                ],
            )
        )
    with pytest.raises(InvalidFilterError):
        validate_comp_filter(
            CompFilter(
                name="VCALENDAR",
                comp_filters=[
                    CompFilter(
                        name="VEVENT",
                        prop_filters=[
                            PropFilter(
                                name="DTSTART",
                                time_range=TimeRange(start=start, end=end),
                            )
                        ],
                    )
                ],
            )
        )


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


def test_multi_component_time_range_and_prop_filter_no_split_brain() -> None:
    """RFC 4791 §9.7.1: time-range and prop-filter MUST match the same component instance."""
    two_events_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:ev-july\r\n"
        "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
        "SUMMARY:July Event\r\nEND:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:ev-aug\r\n"
        "DTSTART:20260815T100000Z\r\nDTEND:20260815T110000Z\r\n"
        "SUMMARY:Target Summary\r\nEND:VEVENT\r\n"
        "END:VCALENDAR"
    )
    # Event A matches July time-range, Event B matches SUMMARY=Target Summary -> MUST NOT match
    split_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(start="20260701T000000Z", end="20260801T000000Z"),
                prop_filters=[
                    PropFilter(
                        name="SUMMARY", text_match=TextMatch(text="Target Summary")
                    )
                ],
            )
        ],
    )
    assert matches_comp_filter(two_events_ics, split_filter) is False

    # Same event (Event B) matches August time-range AND SUMMARY=Target Summary -> MUST match
    same_comp_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(start="20260801T000000Z", end="20260901T000000Z"),
                prop_filters=[
                    PropFilter(
                        name="SUMMARY", text_match=TextMatch(text="Target Summary")
                    )
                ],
            )
        ],
    )
    assert matches_comp_filter(two_events_ics, same_comp_filter) is True


@pytest.mark.parametrize(
    "tr",
    [
        TimeRange(start=None, end="00010101T000000Z"),
        TimeRange(start="99991231T235959Z", end=None),
    ],
)
def test_parse_time_range_allows_open_ended_sentinel_boundaries(tr: TimeRange) -> None:
    """Open-ended time ranges at min/max UTC boundaries remain valid per RFC 4791 §9.9."""
    start_dt, end_dt = parse_time_range(tr)
    assert start_dt <= end_dt


def test_parse_time_range_enforces_max_span_only_when_bounded() -> None:
    """max_span allows exact boundary and open-ended ranges, rejects longer spans, keeps InvalidFilterError."""
    start_dt, end_dt = parse_time_range(
        TimeRange(start="20260101T000000Z", end="20260102T000000Z"),
        max_span=timedelta(days=1),
    )
    assert end_dt - start_dt == timedelta(days=1)

    with pytest.raises(ExpansionLimitError, match="maximum allowed duration"):
        parse_time_range(
            TimeRange(start="20260101T000000Z", end="20260102T000001Z"),
            max_span=timedelta(days=1),
        )

    with pytest.raises(InvalidFilterError, match="greater than"):
        parse_time_range(
            TimeRange(start="20260101T000000Z", end="20260101T000000Z"),
            max_span=timedelta(days=1),
        )

    parse_time_range(TimeRange(start="20260101T000000Z"), max_span=timedelta(days=1))
    parse_time_range(TimeRange(end="20260101T000000Z"), max_span=timedelta(days=1))


def test_validate_comp_filter_recurses_max_span_and_skips_prop_filter() -> None:
    """validate_comp_filter enforces max_span on nested comp-filters, honors custom max_span, ignores prop-filters."""
    wide_tr = TimeRange(start="20200101T000000Z", end="20300101T000000Z")
    nested_comp = CompFilter(
        name="VCALENDAR",
        comp_filters=[CompFilter(name="VEVENT", time_range=wide_tr)],
    )
    with pytest.raises(ExpansionLimitError):
        validate_comp_filter(nested_comp)

    validate_comp_filter(nested_comp, max_span=None)

    prop_only = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                prop_filters=[PropFilter(name="DTSTART", time_range=wide_tr)],
            )
        ],
    )
    validate_comp_filter(prop_only)


def test_matches_comp_filter_propagates_expansion_limit_error() -> None:
    """ExpansionLimitError is re-raised rather than swallowed as a non-match."""
    wide_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(start="20200101T000000Z", end="20300101T000000Z"),
            )
        ],
    )
    with pytest.raises(ExpansionLimitError):
        matches_comp_filter(VEVENT_ICS, wide_filter)
    # Also raised when the target component type is absent.
    with pytest.raises(ExpansionLimitError):
        matches_comp_filter(VTODO_ICS, wide_filter)


@pytest.mark.parametrize(
    "bad_filter",
    [
        CompFilter(
            name="VCALENDAR",
            comp_filters=[
                CompFilter(
                    name="VEVENT",
                    time_range=TimeRange(
                        start="20260715T120000Z", end="20260715T100000Z"
                    ),
                )
            ],
        ),
        CompFilter(
            name="VCALENDAR",
            comp_filters=[
                CompFilter(
                    name="VEVENT",
                    prop_filters=[
                        PropFilter(
                            name="DTSTART",
                            time_range=TimeRange(start="not-a-timestamp"),
                        )
                    ],
                )
            ],
        ),
    ],
    ids=["invalid-comp-time-range", "invalid-prop-time-range"],
)
def test_matches_comp_filter_propagates_invalid_filter_error(
    bad_filter: CompFilter,
) -> None:
    """InvalidFilterError propagates from matches_comp_filter even when the target component is absent."""
    with pytest.raises(InvalidFilterError):
        matches_comp_filter(VEVENT_ICS, bad_filter)
    with pytest.raises(InvalidFilterError):
        matches_comp_filter(VTODO_ICS, bad_filter)


def test_matches_comp_filter_allows_wide_prop_time_range() -> None:
    """prop-filter time-range is not restricted by MAX_EXPANSION_RANGE."""
    wide_prop_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                prop_filters=[
                    PropFilter(
                        name="DTSTART",
                        time_range=TimeRange(
                            start="20200101T000000Z", end="20300101T000000Z"
                        ),
                    )
                ],
            )
        ],
    )
    assert matches_comp_filter(VEVENT_ICS, wide_prop_filter) is True


def test_matches_comp_filter_lazy_calendar_skips_validation_when_unneeded() -> None:
    """Calendar.model_validate is deferred until a matching component needs time-range evaluation."""
    ics_with_invalid_vtodo = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTODO\r\nUID:bad-todo\r\nDTSTART:NOT-A-DATE\r\nEND:VTODO\r\n"
        "BEGIN:VEVENT\r\nUID:good-ev\r\n"
        "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
        "SUMMARY:Still Matches\r\nEND:VEVENT\r\n"
        "END:VCALENDAR"
    )
    event_prop_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                prop_filters=[
                    PropFilter(
                        name="SUMMARY", text_match=TextMatch(text="Still Matches")
                    )
                ],
            )
        ],
    )
    assert matches_comp_filter(ics_with_invalid_vtodo, event_prop_filter) is True

    missing_journal_tr = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VJOURNAL",
                time_range=TimeRange(start="20260701T000000Z", end="20260801T000000Z"),
            )
        ],
    )
    assert matches_comp_filter(ics_with_invalid_vtodo, missing_journal_tr) is False


def test_prop_filter_time_range_resolves_embedded_vtimezone() -> None:
    """prop-filter time-range resolves non-IANA TZIDs using embedded VTIMEZONE definitions."""
    custom_tz_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTIMEZONE\r\nTZID:Custom/Plus0530\r\n"
        "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n"
        "TZOFFSETFROM:+0530\r\nTZOFFSETTO:+0530\r\nEND:STANDARD\r\n"
        "END:VTIMEZONE\r\n"
        "BEGIN:VEVENT\r\nUID:custom-tz-1\r\n"
        "DTSTART;TZID=Custom/Plus0530:20260715T100000\r\n"
        "DTEND;TZID=Custom/Plus0530:20260715T110000\r\n"
        "SUMMARY:Custom Zone\r\nEND:VEVENT\r\n"
        "END:VCALENDAR"
    )
    # 10:00 at UTC+05:30 == 04:30 UTC
    utc_hit = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                prop_filters=[
                    PropFilter(
                        name="DTSTART",
                        time_range=TimeRange(
                            start="20260715T043000Z", end="20260715T043100Z"
                        ),
                    )
                ],
            )
        ],
    )
    naive_miss = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                prop_filters=[
                    PropFilter(
                        name="DTSTART",
                        time_range=TimeRange(
                            start="20260715T100000Z", end="20260715T103000Z"
                        ),
                    )
                ],
            )
        ],
    )
    assert matches_comp_filter(custom_tz_ics, utc_hit) is True
    assert matches_comp_filter(custom_tz_ics, naive_miss) is False


def test_prop_filter_time_range_ignores_malformed_vtimezone() -> None:
    """A malformed embedded VTIMEZONE falls back cleanly to default_tz."""
    malformed_tz_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTIMEZONE\r\nTZID:Custom/Broken\r\nEND:VTIMEZONE\r\n"
        "BEGIN:VEVENT\r\nUID:broken-tz-1\r\n"
        "DTSTART;TZID=Custom/Broken:20260715T100000\r\n"
        "END:VEVENT\r\nEND:VCALENDAR"
    )
    utc_fallback = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                prop_filters=[
                    PropFilter(
                        name="DTSTART",
                        time_range=TimeRange(
                            start="20260715T100000Z", end="20260715T100100Z"
                        ),
                    )
                ],
            )
        ],
    )
    assert matches_comp_filter(malformed_tz_ics, utc_fallback) is True


def test_prop_filter_param_filter_unaffected_by_calendar_parse_order() -> None:
    """Evaluating a comp-filter time-range before a floating prop/param filter does not leak TZID."""
    ics_with_x_wr_tz = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "X-WR-TIMEZONE:America/New_York\r\n"
        "BEGIN:VEVENT\r\nUID:float-1\r\n"
        "DTSTART:20260715T100000\r\nDTEND:20260715T110000\r\n"
        "SUMMARY:Floating\r\nEND:VEVENT\r\n"
        "END:VCALENDAR"
    )
    # 10:00 America/New_York (X-WR-TIMEZONE, EDT UTC-4) == 14:00 UTC
    filter_tree = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                time_range=TimeRange(start="20260715T140000Z", end="20260715T150000Z"),
            ),
            CompFilter(
                name="VEVENT",
                prop_filters=[
                    PropFilter(
                        name="DTSTART",
                        param_filters=[ParamFilter(name="TZID", is_not_defined=True)],
                    )
                ],
            ),
        ],
    )
    assert matches_comp_filter(ics_with_x_wr_tz, filter_tree) is True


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


def test_prop_filter_time_range_does_not_match_absent_dtstamp() -> None:
    """RFC 4791 §9.7.2: synthesized DTSTAMP on parsed models must not match when absent."""
    dtstamp_filter = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VEVENT",
                prop_filters=[
                    PropFilter(
                        name="DTSTAMP",
                        time_range=TimeRange(start="20200101T000000Z"),
                    )
                ],
            )
        ],
    )
    assert matches_comp_filter(VEVENT_ICS, dtstamp_filter) is False


@pytest.mark.parametrize(
    "bad_filter",
    [
        CompFilter(name="VEVENT"),
        CompFilter(name="VTODO", is_not_defined=True),
        CompFilter(name="VUNKNOWN"),
        CompFilter(name="VCALENDAR", comp_filters=[CompFilter(name="VCALENDAR")]),
        CompFilter(
            name="VCALENDAR",
            comp_filters=[
                CompFilter(name="VTODO", comp_filters=[CompFilter(name="VEVENT")])
            ],
        ),
        CompFilter(
            name="VCALENDAR",
            comp_filters=[
                CompFilter(
                    name="VTODO",
                    comp_filters=[CompFilter(name="VEVENT", is_not_defined=True)],
                )
            ],
        ),
        CompFilter(
            name="VCALENDAR",
            comp_filters=[
                CompFilter(name="VEVENT", comp_filters=[CompFilter(name="VEVENT")])
            ],
        ),
        CompFilter(name="VCALENDAR", comp_filters=[CompFilter(name="VALARM")]),
        CompFilter(name="VCALENDAR", comp_filters=[CompFilter(name="STANDARD")]),
        CompFilter(name="VCALENDAR", comp_filters=[CompFilter(name="DAYLIGHT")]),
        CompFilter(
            name="VCALENDAR",
            comp_filters=[
                CompFilter(name="VJOURNAL", comp_filters=[CompFilter(name="VALARM")])
            ],
        ),
        CompFilter(
            name="VCALENDAR",
            comp_filters=[
                CompFilter(name="VEVENT", comp_filters=[CompFilter(name="VTIMEZONE")])
            ],
        ),
        CompFilter(
            name="VCALENDAR",
            comp_filters=[
                CompFilter(
                    name="VEVENT",
                    comp_filters=[
                        CompFilter(name="VFOO", comp_filters=[CompFilter(name="VTODO")])
                    ],
                )
            ],
        ),
        CompFilter(name="VCALENDAR", comp_filters=[CompFilter(name="VFOO")]),
    ],
    ids=[
        "root-vevent",
        "root-vtodo-is-not-defined",
        "root-unknown",
        "vcalendar-in-vcalendar",
        "vevent-in-vtodo",
        "vevent-is-not-defined-in-vtodo",
        "vevent-in-vevent",
        "valarm-in-vcalendar",
        "standard-in-vcalendar",
        "daylight-in-vcalendar",
        "valarm-in-vjournal",
        "vtimezone-in-vevent",
        "unknown-wrapper-in-vevent",
        "unknown-in-vcalendar",
    ],
)
def test_validate_comp_filter_rejects_invalid_nesting_and_root(
    bad_filter: CompFilter,
) -> None:
    """RFC 4791 §7.8 / §9.7.1: invalid component nesting and non-VCALENDAR roots raise InvalidFilterError."""
    with pytest.raises(InvalidFilterError):
        validate_comp_filter(bad_filter)


def test_validate_comp_filter_allows_valid_hierarchy_and_x_precedence() -> None:
    """Valid RFC 5545 nesting and VCALENDAR is-not-defined pass; X-* still raises UnsupportedFilterError."""
    tr = TimeRange(start="20260701T000000Z", end="20260801T000000Z")
    validate_comp_filter(CompFilter(name="vcalendar", is_not_defined=True))
    validate_comp_filter(
        CompFilter(
            name="VCALENDAR",
            comp_filters=[
                CompFilter(
                    name="VEVENT",
                    time_range=tr,
                    comp_filters=[CompFilter(name="VALARM", time_range=tr)],
                ),
                CompFilter(
                    name="VTODO",
                    time_range=tr,
                    comp_filters=[CompFilter(name="VALARM")],
                ),
                CompFilter(name="VJOURNAL", time_range=tr),
                CompFilter(name="VFREEBUSY", time_range=tr),
                CompFilter(
                    name="VTIMEZONE",
                    comp_filters=[
                        CompFilter(name="STANDARD"),
                        CompFilter(name="DAYLIGHT"),
                    ],
                ),
            ],
        )
    )
    with pytest.raises(UnsupportedFilterError):
        validate_comp_filter(CompFilter(name="X-CUSTOM"))
    with pytest.raises(UnsupportedFilterError):
        validate_comp_filter(
            CompFilter(
                name="VCALENDAR",
                comp_filters=[
                    CompFilter(name="VJOURNAL", comp_filters=[CompFilter(name="X-SUB")])
                ],
            )
        )
    with pytest.raises(UnsupportedFilterError):
        validate_comp_filter(
            CompFilter(
                name="VCALENDAR",
                comp_filters=[
                    CompFilter(
                        name="VEVENT",
                        prop_filters=[PropFilter(name="X-DATE", time_range=tr)],
                    )
                ],
            )
        )


@pytest.mark.parametrize(
    "prop_name", ["SUMMARY", "UID", "DESCRIPTION", "LOCATION", "STATUS", "DURATION"]
)
def test_validate_comp_filter_rejects_time_range_on_non_date_prop(
    prop_name: str,
) -> None:
    """RFC 4791 §7.8 / §9.9: time-range on non-date properties raises InvalidFilterError."""
    tr = TimeRange(start="20260701T000000Z", end="20260801T000000Z")
    with pytest.raises(InvalidFilterError):
        validate_comp_filter(
            CompFilter(
                name="VCALENDAR",
                comp_filters=[
                    CompFilter(
                        name="VEVENT",
                        prop_filters=[PropFilter(name=prop_name, time_range=tr)],
                    )
                ],
            )
        )


@pytest.mark.parametrize(
    "bad_filter",
    [
        CompFilter(
            name="VCALENDAR",
            time_range=TimeRange(start="20260701T000000Z", end="20260801T000000Z"),
        ),
        CompFilter(
            name="VCALENDAR",
            comp_filters=[
                CompFilter(
                    name="VTIMEZONE",
                    time_range=TimeRange(
                        start="20260701T000000Z", end="20260801T000000Z"
                    ),
                )
            ],
        ),
        CompFilter(
            name="VCALENDAR",
            comp_filters=[
                CompFilter(
                    name="VTIMEZONE",
                    comp_filters=[
                        CompFilter(
                            name="STANDARD",
                            time_range=TimeRange(
                                start="20260701T000000Z", end="20260801T000000Z"
                            ),
                        )
                    ],
                )
            ],
        ),
    ],
    ids=["vcalendar", "vtimezone", "standard"],
)
def test_validate_comp_filter_rejects_time_range_on_non_time_components(
    bad_filter: CompFilter,
) -> None:
    """RFC 4791 §9.9: time-range on components without defined semantics raises InvalidFilterError."""
    with pytest.raises(InvalidFilterError):
        validate_comp_filter(bad_filter)


@pytest.mark.parametrize(
    "prop_name",
    ["COMPLETED", "CREATED", "DTEND", "DTSTAMP", "DTSTART", "DUE", "LAST-MODIFIED"],
)
def test_validate_comp_filter_allows_time_range_on_rfc4791_props(
    prop_name: str,
) -> None:
    """All seven RFC 4791 §9.9 date/date-time properties accept time-range."""
    validate_comp_filter(
        CompFilter(
            name="VCALENDAR",
            comp_filters=[
                CompFilter(
                    name="VEVENT",
                    prop_filters=[
                        PropFilter(
                            name=prop_name,
                            time_range=TimeRange(
                                start="20260701T000000Z", end="20260801T000000Z"
                            ),
                        )
                    ],
                )
            ],
        )
    )


@pytest.mark.parametrize(
    ("props", "start", "end", "expected"),
    [
        # Row 1: DTSTART + DTEND -> (start <= DTEND) AND (end > DTSTART)
        (
            "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z",
            "20260715T110000Z",
            "20260715T120000Z",
            True,
        ),
        (
            "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z",
            "20260715T110001Z",
            "20260715T120000Z",
            False,
        ),
        (
            "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z",
            "20260715T090000Z",
            "20260715T100000Z",
            False,
        ),
        (
            "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z",
            "20260715T090000Z",
            "20260715T100001Z",
            True,
        ),
        # Row 1 precedence over FREEBUSY and DURATION ignored
        (
            "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
            "FREEBUSY:20260715T150000Z/20260715T160000Z",
            "20260715T150000Z",
            "20260715T160000Z",
            False,
        ),
        (
            "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\nDURATION:PT5H",
            "20260715T120000Z",
            "20260715T130000Z",
            False,
        ),
        # Row 2: FREEBUSY only -> (start < period-end) AND (end > period-start)
        (
            "FREEBUSY:20260715T100000Z/20260715T110000Z",
            "20260715T110000Z",
            "20260715T120000Z",
            False,
        ),
        (
            "FREEBUSY:20260715T100000Z/20260715T110000Z",
            "20260715T105959Z",
            "20260715T120000Z",
            True,
        ),
        (
            "FREEBUSY:20260715T100000Z/20260715T110000Z",
            "20260715T090000Z",
            "20260715T100000Z",
            False,
        ),
        (
            "FREEBUSY:20260715T100000Z/20260715T110000Z",
            "20260715T090000Z",
            "20260715T100001Z",
            True,
        ),
        # Row 2: DTSTART + DURATION (no DTEND) falls back to FREEBUSY; all FBTYPEs and period durations match
        (
            "DTSTART:20260715T080000Z\r\nDURATION:PT2H\r\n"
            "FREEBUSY;FBTYPE=FREE:20260715T140000Z/PT30M",
            "20260715T141500Z",
            "20260715T142000Z",
            True,
        ),
        (
            "FREEBUSY;FBTYPE=BUSY-UNAVAILABLE:20260715T100000Z/20260715T110000Z,"
            "20260715T140000Z/PT30M",
            "20260715T140000Z",
            "20260715T141000Z",
            True,
        ),
        (
            "FREEBUSY;FBTYPE=BUSY-TENTATIVE:20260715T100000Z/20260715T110000Z",
            "20260715T103000Z",
            "20260715T104500Z",
            True,
        ),
        # Row 2: duration overflowing past year 9999 matches without OverflowError
        (
            "FREEBUSY:99991231T230000Z/P10D",
            "99991231T233000Z",
            "99991231T235959Z",
            True,
        ),
        # Row 3: neither DTSTART+DTEND nor FREEBUSY -> FALSE
        ("", "20260701T000000Z", "20260801T000000Z", False),
        (
            "DTSTART:20260715T100000Z\r\nDURATION:PT2H",
            "20260715T100000Z",
            "20260715T110000Z",
            False,
        ),
    ],
    ids=[
        "row1-start-eq-dtend-hit",
        "row1-start-after-dtend-miss",
        "row1-end-eq-dtstart-miss",
        "row1-end-after-dtstart-hit",
        "row1-precedence-over-freebusy",
        "row1-duration-ignored",
        "row2-start-eq-period-end-miss",
        "row2-start-before-period-end-hit",
        "row2-end-eq-period-start-miss",
        "row2-end-after-period-start-hit",
        "row2-start-duration-falls-back-to-fbtype-free",
        "row2-multi-period-busy-unavailable",
        "row2-busy-tentative",
        "row2-year-9999-duration-no-overflow",
        "row3-empty-false",
        "row3-start-duration-only-false",
    ],
)
def test_vfreebusy_time_range_rfc4791_table(
    props: str, start: str, end: str, expected: bool
) -> None:
    """RFC 4791 §9.9: all 3 rows and boundary rules of the VFREEBUSY overlap table."""
    prop_block = f"{props}\r\n" if props else ""
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        f"BEGIN:VFREEBUSY\r\nUID:fb-row\r\nDTSTAMP:20260701T000000Z\r\n{prop_block}"
        "END:VFREEBUSY\r\nEND:VCALENDAR"
    )
    f = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(name="VFREEBUSY", time_range=TimeRange(start=start, end=end))
        ],
    )
    assert matches_comp_filter(ics, f) is expected


def test_vfreebusy_open_ended_and_multi_component_no_split_brain() -> None:
    """VFREEBUSY supports open-ended ranges and scopes prop-filter and time-range to the same component."""
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VFREEBUSY\r\nUID:fb-july\r\nDTSTAMP:20260701T000000Z\r\n"
        "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
        "END:VFREEBUSY\r\n"
        "BEGIN:VFREEBUSY\r\nUID:fb-aug\r\nDTSTAMP:20260701T000000Z\r\n"
        "DTSTART:20260815T100000Z\r\nDTEND:20260815T110000Z\r\n"
        "END:VFREEBUSY\r\nEND:VCALENDAR"
    )
    split = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VFREEBUSY",
                time_range=TimeRange(start="20260701T000000Z", end="20260801T000000Z"),
                prop_filters=[
                    PropFilter(name="UID", text_match=TextMatch(text="fb-aug"))
                ],
            )
        ],
    )
    same = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VFREEBUSY",
                time_range=TimeRange(start="20260801T000000Z"),
                prop_filters=[
                    PropFilter(name="UID", text_match=TextMatch(text="fb-aug"))
                ],
            )
        ],
    )
    open_end = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name="VFREEBUSY",
                time_range=TimeRange(end="20260715T100001Z"),
            )
        ],
    )
    assert matches_comp_filter(ics, split) is False
    assert matches_comp_filter(ics, same) is True
    assert matches_comp_filter(ics, open_end) is True


@pytest.mark.parametrize(
    ("comp_name", "parent_props", "alarm_props", "start", "end", "expected"),
    [
        # Relative START on VEVENT: exact inclusive start / exclusive end
        (
            "VEVENT",
            "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z",
            "TRIGGER:-PT15M",
            "20260715T094500Z",
            "20260715T094501Z",
            True,
        ),
        (
            "VEVENT",
            "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z",
            "TRIGGER:-PT15M",
            "20260715T094400Z",
            "20260715T094500Z",
            False,
        ),
        # Relative END on VEVENT (DTEND, DURATION, 0s DATE-TIME)
        (
            "VEVENT",
            "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z",
            "TRIGGER;RELATED=END:PT10M",
            "20260715T111000Z",
            "20260715T111100Z",
            True,
        ),
        (
            "VEVENT",
            "DTSTART:20260715T100000Z\r\nDURATION:PT2H",
            "TRIGGER;RELATED=END:-PT15M",
            "20260715T114500Z",
            "20260715T114600Z",
            True,
        ),
        (
            "VEVENT",
            "DTSTART:20260715T100000Z",
            "TRIGGER;RELATED=END:PT0S",
            "20260715T100000Z",
            "20260715T100001Z",
            True,
        ),
        # Relative END on VTODO (DUE, DTSTART+DURATION, missing end)
        (
            "VTODO",
            "DUE:20260715T120000Z",
            "TRIGGER;RELATED=END:-PT30M",
            "20260715T113000Z",
            "20260715T113100Z",
            True,
        ),
        (
            "VTODO",
            "DTSTART:20260715T100000Z\r\nDURATION:PT2H",
            "TRIGGER;RELATED=END:-PT15M",
            "20260715T114500Z",
            "20260715T114600Z",
            True,
        ),
        (
            "VTODO",
            "DTSTART:20260715T100000Z",
            "TRIGGER;RELATED=END:-PT15M",
            "20260715T090000Z",
            "20260715T120000Z",
            False,
        ),
        # Undated VTODO: relative START misses, absolute DATE-TIME matches
        (
            "VTODO",
            "",
            "TRIGGER:-PT15M",
            "20260701T000000Z",
            "20260801T000000Z",
            False,
        ),
        (
            "VTODO",
            "",
            "TRIGGER;VALUE=DATE-TIME:20260715T080000Z",
            "20260715T080000Z",
            "20260715T080001Z",
            True,
        ),
        # Repeating VALARM (trigger 0=09:45, 1=09:50, 2=09:55)
        (
            "VEVENT",
            "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z",
            "TRIGGER:-PT15M\r\nREPEAT:2\r\nDURATION:PT5M",
            "20260715T095500Z",
            "20260715T095501Z",
            True,
        ),
        (
            "VEVENT",
            "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z",
            "TRIGGER:-PT15M\r\nREPEAT:2\r\nDURATION:PT5M",
            "20260715T095100Z",
            "20260715T095500Z",
            False,
        ),
        (
            "VEVENT",
            "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z",
            "TRIGGER:-PT15M\r\nREPEAT:2\r\nDURATION:PT5M",
            "20260715T100000Z",
            "20260715T100500Z",
            False,
        ),
        # Zero, negative DURATION, and negative REPEAT ignore repeats (initial trigger only)
        (
            "VEVENT",
            "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z",
            "TRIGGER:-PT15M\r\nREPEAT:2\r\nDURATION:-PT5M",
            "20260715T094000Z",
            "20260715T094100Z",
            False,
        ),
        (
            "VEVENT",
            "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z",
            "TRIGGER:-PT15M\r\nREPEAT:2\r\nDURATION:PT0S",
            "20260715T094500Z",
            "20260715T094501Z",
            True,
        ),
        (
            "VEVENT",
            "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z",
            "TRIGGER:-PT15M\r\nREPEAT:-1\r\nDURATION:PT5M",
            "20260715T094500Z",
            "20260715T094501Z",
            True,
        ),
        # Extreme trigger/boundary offsets never raise OverflowError
        (
            "VEVENT",
            "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\nRRULE:FREQ=DAILY;COUNT=2",
            "TRIGGER:-P4000000D",
            "20260715T000000Z",
            "20260716T000000Z",
            False,
        ),
        (
            "VEVENT",
            "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\nRRULE:FREQ=DAILY;COUNT=2",
            "TRIGGER:P4000000D",
            "20260715T000000Z",
            "20260716T000000Z",
            False,
        ),
        (
            "VEVENT",
            "DTSTART:00010101T000000Z\r\nDTEND:00010101T010000Z",
            "TRIGGER:-PT15M",
            "00010101T000000Z",
            "00010101T010000Z",
            False,
        ),
        (
            "VEVENT",
            "DTSTART:99991231T230000Z\r\nDURATION:PT1H",
            "TRIGGER:P10D",
            "20260715T000000Z",
            "20260716T000000Z",
            False,
        ),
    ],
    ids=[
        "vevent-rel-start-hit",
        "vevent-rel-start-end-eq-miss",
        "vevent-rel-end-dtend-hit",
        "vevent-rel-end-duration-hit",
        "vevent-rel-end-zero-dur-hit",
        "vtodo-rel-end-due-hit",
        "vtodo-rel-end-duration-hit",
        "vtodo-rel-end-no-end-miss",
        "vtodo-undated-rel-miss",
        "vtodo-undated-abs-hit",
        "repeat-last-hit",
        "repeat-gap-miss",
        "repeat-after-last-miss",
        "repeat-negative-duration-ignored",
        "repeat-zero-duration-initial-hit",
        "repeat-negative-count-initial-hit",
        "overflow-huge-negative-trigger",
        "overflow-huge-positive-trigger",
        "overflow-year-0001-minus-15m",
        "overflow-year-9999-plus-10d",
    ],
)
def test_valarm_time_range_rfc4791(
    comp_name: str,
    parent_props: str,
    alarm_props: str,
    start: str,
    end: str,
    expected: bool,
) -> None:
    """RFC 4791 §9.9: VALARM single, relative, absolute, repeating, and boundary trigger evaluation."""
    parent_block = f"{parent_props}\r\n" if parent_props else ""
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        f"BEGIN:{comp_name}\r\nUID:alarm-1\r\n{parent_block}"
        f"BEGIN:VALARM\r\nACTION:AUDIO\r\n{alarm_props}\r\nEND:VALARM\r\n"
        f"END:{comp_name}\r\nEND:VCALENDAR"
    )
    f = CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name=comp_name,
                comp_filters=[
                    CompFilter(
                        name="VALARM", time_range=TimeRange(start=start, end=end)
                    )
                ],
            )
        ],
    )
    assert matches_comp_filter(ics, f) is expected


def _valarm_filter(
    comp_name: str,
    start: str | None = None,
    end: str | None = None,
    *,
    prop_filters: list[PropFilter] | None = None,
    parent_prop_filters: list[PropFilter] | None = None,
) -> CompFilter:
    return CompFilter(
        name="VCALENDAR",
        comp_filters=[
            CompFilter(
                name=comp_name,
                prop_filters=parent_prop_filters or [],
                comp_filters=[
                    CompFilter(
                        name="VALARM",
                        time_range=TimeRange(start=start, end=end),
                        prop_filters=prop_filters or [],
                    )
                ],
            )
        ],
    )


def test_valarm_recurring_vevent_vtodo_and_override() -> None:
    """Recurring VEVENT/VTODO VALARMs expand outside the event window and honor RECURRENCE-ID overrides."""
    rec_event = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:rec-a\r\n"
        "DTSTART:20260701T100000Z\r\nDTEND:20260701T110000Z\r\n"
        "RRULE:FREQ=DAILY;COUNT=5\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n"
        "END:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:rec-a\r\n"
        "RECURRENCE-ID:20260703T100000Z\r\n"
        "DTSTART:20260703T150000Z\r\nDTEND:20260703T160000Z\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n"
        "END:VEVENT\r\nEND:VCALENDAR"
    )
    # Trigger window [09:40Z, 09:50Z) is strictly before the July 4 event [10:00Z, 11:00Z).
    assert (
        matches_comp_filter(
            rec_event,
            _valarm_filter("VEVENT", "20260704T094000Z", "20260704T095000Z"),
        )
        is True
    )
    # July 3 10:00Z was overridden to 15:00Z, so 09:45Z MUST NOT fire and 14:45Z MUST fire.
    assert (
        matches_comp_filter(
            rec_event,
            _valarm_filter("VEVENT", "20260703T094000Z", "20260703T095000Z"),
        )
        is False
    )
    assert (
        matches_comp_filter(
            rec_event,
            _valarm_filter("VEVENT", "20260703T144000Z", "20260703T145000Z"),
        )
        is True
    )

    rec_todo = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTODO\r\nUID:rec-t\r\n"
        "DTSTART:20260701T100000Z\r\nDUE:20260701T120000Z\r\n"
        "RRULE:FREQ=DAILY;COUNT=4\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER;RELATED=END:-PT30M\r\nEND:VALARM\r\n"
        "END:VTODO\r\nEND:VCALENDAR"
    )
    assert (
        matches_comp_filter(
            rec_todo,
            _valarm_filter("VTODO", "20260703T113000Z", "20260703T113100Z"),
        )
        is True
    )


@pytest.mark.parametrize(
    ("start", "end", "expected"),
    [
        ("20260702T094000Z", "20260702T095000Z", True),
        ("20260703T094000Z", "20260703T095000Z", False),
        ("20260704T094000Z", "20260704T095000Z", False),
    ],
    ids=["before-anchor", "at-anchor", "after-anchor"],
)
def test_valarm_thisandfuture_removes_master_alarm(
    start: str, end: str, expected: bool
) -> None:
    """RANGE=THISANDFUTURE without VALARM suppresses master alarms at and after the anchor."""
    ics = _vcal(
        "BEGIN:VEVENT\r\nUID:taf-rm\r\n"
        "DTSTART:20260701T100000Z\r\nDTEND:20260701T110000Z\r\n"
        "RRULE:FREQ=DAILY;COUNT=5\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n"
        "END:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:taf-rm\r\n"
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20260703T100000Z\r\n"
        "DTSTART:20260703T100000Z\r\nDTEND:20260703T110000Z\r\n"
        "END:VEVENT\r\n"
    )
    assert matches_comp_filter(ics, _valarm_filter("VEVENT", start, end)) is expected


@pytest.mark.parametrize(
    ("start", "end", "summary", "expected"),
    [
        ("20260702T094000Z", "20260702T095000Z", None, True),
        ("20260704T094000Z", "20260704T095000Z", None, False),
        ("20260704T142500Z", "20260704T143500Z", "Master", False),
        ("20260704T142500Z", "20260704T143500Z", "Shifted", True),
    ],
    ids=["before-anchor", "old-slot-after-anchor", "master-owner", "shifted-owner"],
)
def test_valarm_thisandfuture_shifts_and_changes_trigger(
    start: str, end: str, summary: str | None, expected: bool
) -> None:
    """Shifted RANGE=THISANDFUTURE overrides use their own alarm and bind SUMMARY to the owner."""
    ics = _vcal(
        "BEGIN:VEVENT\r\nUID:taf-shift\r\n"
        "DTSTART:20260701T100000Z\r\nDTEND:20260701T110000Z\r\n"
        "RRULE:FREQ=DAILY;COUNT=5\r\nSUMMARY:Master\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n"
        "END:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:taf-shift\r\n"
        "RECURRENCE-ID;RANGE=THISANDFUTURE;TZID=America/New_York:20260703T060000\r\n"
        "DTSTART:20260703T150000Z\r\nDTEND:20260703T160000Z\r\n"
        "SUMMARY:Shifted\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT30M\r\nEND:VALARM\r\n"
        "END:VEVENT\r\n"
    )
    parent_filters = (
        [PropFilter(name="SUMMARY", text_match=TextMatch(text=summary))]
        if summary is not None
        else None
    )
    f = _valarm_filter("VEVENT", start, end, parent_prop_filters=parent_filters)
    assert matches_comp_filter(ics, f) is expected


@pytest.mark.parametrize(
    ("start", "end", "expected"),
    [
        # Superseded SEQUENCE:1 override (14:30Z) must NOT match; SEQUENCE:2 fires at 13:30Z.
        ("20260703T142500Z", "20260703T143500Z", False),
        ("20260703T132500Z", "20260703T133500Z", True),
        # July 4 single-instance override replaces TAF1: 13:30Z must NOT fire, 17:50Z MUST fire.
        ("20260704T132500Z", "20260704T133500Z", False),
        ("20260704T174500Z", "20260704T175500Z", True),
        # July 5+ uses TAF2 (11:55Z), not TAF1 (13:30Z).
        ("20260705T132500Z", "20260705T133500Z", False),
        ("20260706T115000Z", "20260706T120000Z", True),
    ],
    ids=[
        "seq1-superseded",
        "seq2-wins",
        "single-replaces-taf1",
        "single-fires",
        "taf2-supersedes-taf1",
        "taf2-fires",
    ],
)
def test_valarm_multiple_thisandfuture_and_single_override(
    start: str, end: str, expected: bool
) -> None:
    """Multiple RANGE=THISANDFUTURE overrides partition the series and preserve single overrides."""
    ics = _vcal(
        "BEGIN:VEVENT\r\nUID:taf-multi\r\n"
        "DTSTART:20260701T100000Z\r\nDTEND:20260701T110000Z\r\n"
        "RRULE:FREQ=DAILY;COUNT=6\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n"
        "END:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:taf-multi\r\n"
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20260703T100000Z\r\n"
        "SEQUENCE:1\r\n"
        "DTSTART:20260703T150000Z\r\nDTEND:20260703T160000Z\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT30M\r\nEND:VALARM\r\n"
        "END:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:taf-multi\r\n"
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20260703T100000Z\r\n"
        "SEQUENCE:2\r\n"
        "DTSTART:20260703T140000Z\r\nDTEND:20260703T150000Z\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT30M\r\nEND:VALARM\r\n"
        "END:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:taf-multi\r\n"
        "RECURRENCE-ID:20260704T100000Z\r\n"
        "DTSTART:20260704T180000Z\r\nDTEND:20260704T190000Z\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT10M\r\nEND:VALARM\r\n"
        "END:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:taf-multi\r\n"
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20260705T100000Z\r\n"
        "DTSTART:20260705T120000Z\r\nDTEND:20260705T130000Z\r\n"
        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Later\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\n"
        "END:VEVENT\r\n"
    )
    assert matches_comp_filter(ics, _valarm_filter("VEVENT", start, end)) is expected


def test_valarm_thisandfuture_vtodo_removes_master_alarm() -> None:
    """VTODO RANGE=THISANDFUTURE without VALARM suppresses master RELATED=END alarms from anchor onward."""
    taf_todo = _vcal(
        "BEGIN:VTODO\r\nUID:todo-taf-alarm\r\n"
        "DTSTART:20260701T100000Z\r\nDUE:20260701T120000Z\r\n"
        "RRULE:FREQ=DAILY;COUNT=4\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER;RELATED=END:-PT30M\r\nEND:VALARM\r\n"
        "END:VTODO\r\n"
        "BEGIN:VTODO\r\nUID:todo-taf-alarm\r\n"
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20260703T100000Z\r\n"
        "DTSTART:20260703T100000Z\r\nDUE:20260703T120000Z\r\n"
        "END:VTODO\r\n"
    )
    assert (
        matches_comp_filter(
            taf_todo, _valarm_filter("VTODO", "20260702T112500Z", "20260702T113500Z")
        )
        is True
    )
    assert (
        matches_comp_filter(
            taf_todo, _valarm_filter("VTODO", "20260704T112500Z", "20260704T113500Z")
        )
        is False
    )


@pytest.mark.parametrize(
    ("start", "end", "summary", "expected"),
    [
        ("20260702T144000Z", "20260702T145000Z", "Master", False),
        ("20260702T144000Z", "20260702T145000Z", "RecTAF", True),
        ("20260704T094000Z", "20260704T095000Z", None, False),
    ],
    ids=["master-excludes-rectaf", "rectaf-owns-pre-anchor", "master-stopped"],
)
def test_valarm_thisandfuture_recurring_override_starting_before_anchor(
    start: str, end: str, summary: str | None, expected: bool
) -> None:
    """Recurring RANGE=THISANDFUTURE override starting before its anchor owns its pre-anchor alarms."""
    rec_taf = _vcal(
        "BEGIN:VEVENT\r\nUID:rec-taf-early\r\n"
        "DTSTART:20260701T100000Z\r\nDTEND:20260701T110000Z\r\n"
        "RRULE:FREQ=DAILY;COUNT=5\r\nSUMMARY:Master\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n"
        "END:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:rec-taf-early\r\n"
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20260703T100000Z\r\n"
        "DTSTART:20260702T150000Z\r\nDTEND:20260702T160000Z\r\n"
        "RRULE:FREQ=DAILY;COUNT=3\r\nSUMMARY:RecTAF\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n"
        "END:VEVENT\r\n"
    )
    parent_filters = (
        [PropFilter(name="SUMMARY", text_match=TextMatch(text=summary))]
        if summary is not None
        else None
    )
    f = _valarm_filter("VEVENT", start, end, parent_prop_filters=parent_filters)
    assert matches_comp_filter(rec_taf, f) is expected


@pytest.mark.parametrize(
    ("master_alarm", "override_alarm", "start", "end", "expected"),
    [
        # Alarm-free master + undated TAF with DUE/RELATED=END: fires on override DUE, not Jul 4.
        (
            "",
            "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER;RELATED=END:-PT15M\r\nEND:VALARM\r\n",
            "20260703T144000Z",
            "20260703T145000Z",
            True,
        ),
        (
            "",
            "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER;RELATED=END:-PT15M\r\nEND:VALARM\r\n",
            "20260704T094000Z",
            "20260704T095000Z",
            False,
        ),
        # Master alarm + alarm-free undated TAF: excludes Jul 3 slot only, keeping Jul 4.
        (
            "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n",
            "",
            "20260703T094000Z",
            "20260703T095000Z",
            False,
        ),
        (
            "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n",
            "",
            "20260704T094000Z",
            "20260704T095000Z",
            True,
        ),
    ],
    ids=[
        "undated-override-fires-due",
        "undated-override-no-synthetic-jul4",
        "master-excludes-undated-anchor",
        "master-keeps-jul4",
    ],
)
def test_valarm_thisandfuture_undated_vtodo_stays_standalone(
    master_alarm: str,
    override_alarm: str,
    start: str,
    end: str,
    expected: bool,
) -> None:
    """Undated VTODO RANGE=THISANDFUTURE overrides stay standalone, matching time_range/calendar_expand."""
    ics = _vcal(
        "BEGIN:VTODO\r\nUID:todo-undated-taf\r\n"
        "DTSTART:20260701T100000Z\r\nDUE:20260701T110000Z\r\n"
        "RRULE:FREQ=DAILY;COUNT=4\r\n"
        f"{master_alarm}"
        "END:VTODO\r\n"
        "BEGIN:VTODO\r\nUID:todo-undated-taf\r\n"
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20260703T100000Z\r\n"
        "DUE:20260703T150000Z\r\n"
        f"{override_alarm}"
        "END:VTODO\r\n"
    )
    assert matches_comp_filter(ics, _valarm_filter("VTODO", start, end)) is expected


def test_valarm_thisandfuture_adds_alarm_to_alarm_free_master() -> None:
    """A RANGE=THISANDFUTURE override with a VALARM matches at/after anchor when master has none."""
    ics = _vcal(
        "BEGIN:VEVENT\r\nUID:taf-add\r\n"
        "DTSTART:20260701T100000Z\r\nDTEND:20260701T110000Z\r\n"
        "RRULE:FREQ=DAILY;COUNT=4\r\n"
        "END:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:taf-add\r\n"
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20260703T100000Z\r\n"
        "DTSTART:20260703T100000Z\r\nDTEND:20260703T110000Z\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT20M\r\nEND:VALARM\r\n"
        "END:VEVENT\r\n"
    )
    assert (
        matches_comp_filter(
            ics, _valarm_filter("VEVENT", "20260702T093500Z", "20260702T094500Z")
        )
        is False
    )
    assert (
        matches_comp_filter(
            ics, _valarm_filter("VEVENT", "20260704T093500Z", "20260704T094500Z")
        )
        is True
    )


def test_alarm_timeline_yields_resolved_occurrences_across_thisandfuture() -> None:
    """alarm_timeline yields resolved AlarmOccurrence timestamps across master, override, and repeats."""
    ics = _vcal(
        "BEGIN:VEVENT\r\nUID:tl-1\r\n"
        "DTSTART:20260701T100000Z\r\nDTEND:20260701T110000Z\r\n"
        "RRULE:FREQ=DAILY;COUNT=4\r\nSUMMARY:Master\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT15M\r\n"
        "REPEAT:1\r\nDURATION:PT5M\r\nEND:VALARM\r\n"
        "END:VEVENT\r\n"
        "BEGIN:VEVENT\r\nUID:tl-1\r\n"
        "RECURRENCE-ID;RANGE=THISANDFUTURE:20260703T100000Z\r\n"
        "DTSTART:20260703T150000Z\r\nDTEND:20260703T160000Z\r\n"
        "SUMMARY:Shifted\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT30M\r\nEND:VALARM\r\n"
        "END:VEVENT\r\n"
    )
    cal = IcsCalendarStream.calendar_from_ics(ics)
    occurrences = sorted(
        alarm_filter.alarm_timeline(cal.events, UTC).overlapping(
            datetime(2026, 7, 2, 0, 0, tzinfo=UTC),
            datetime(2026, 7, 5, 0, 0, tzinfo=UTC),
        ),
        key=lambda occ: occ.time,
    )
    assert [(occ.time, occ.item.summary) for occ in occurrences] == [
        (datetime(2026, 7, 2, 9, 45, tzinfo=UTC), "Master"),
        (datetime(2026, 7, 2, 9, 50, tzinfo=UTC), "Master"),
        (datetime(2026, 7, 3, 14, 30, tzinfo=UTC), "Shifted"),
        (datetime(2026, 7, 4, 14, 30, tzinfo=UTC), "Shifted"),
    ]


def test_valarm_date_default_tz_and_vtodo_dst_duration() -> None:
    """VALARM anchors respect default_tz for VALUE=DATE and elapsed duration across DST fall-back."""
    ny_tz = ZoneInfo("America/New_York")
    # 2026-07-15 00:00 EDT == 04:00Z -> -PT1H == 03:00Z
    date_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:date-a\r\nDTSTART;VALUE=DATE:20260715\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT1H\r\nEND:VALARM\r\n"
        "END:VEVENT\r\nEND:VCALENDAR"
    )
    assert (
        matches_comp_filter(
            date_ics,
            _valarm_filter("VEVENT", "20260715T030000Z", "20260715T030100Z"),
            default_tz=ny_tz,
        )
        is True
    )

    # 2026-11-01 00:30 EDT (04:30Z) + PT2H elapsed == 06:30Z (01:30 EST, not 07:30Z)
    dst_todo = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTODO\r\nUID:dst-t\r\n"
        "DTSTART;TZID=America/New_York:20261101T003000\r\nDURATION:PT2H\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER;RELATED=END:PT0S\r\nEND:VALARM\r\n"
        "END:VTODO\r\nEND:VCALENDAR"
    )
    assert (
        matches_comp_filter(
            dst_todo,
            _valarm_filter("VTODO", "20261101T063000Z", "20261101T063100Z"),
            default_tz=ny_tz,
        )
        is True
    )
    assert (
        matches_comp_filter(
            dst_todo,
            _valarm_filter("VTODO", "20261101T073000Z", "20261101T073100Z"),
            default_tz=ny_tz,
        )
        is False
    )


def test_valarm_multi_alarm_no_split_brain() -> None:
    """VALARM prop-filter and time-range bind to the same alarm instance."""
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:multi-a\r\n"
        "DTSTART:20260715T100000Z\r\nDTEND:20260715T110000Z\r\n"
        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nDESCRIPTION:D\r\nEND:VALARM\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:-PT60M\r\nEND:VALARM\r\n"
        "END:VEVENT\r\nEND:VCALENDAR"
    )
    audio = [PropFilter(name="ACTION", text_match=TextMatch(text="AUDIO"))]
    assert (
        matches_comp_filter(
            ics,
            _valarm_filter(
                "VEVENT", "20260715T094500Z", "20260715T094600Z", prop_filters=audio
            ),
        )
        is False
    )
    assert (
        matches_comp_filter(
            ics,
            _valarm_filter(
                "VEVENT", "20260715T090000Z", "20260715T090100Z", prop_filters=audio
            ),
        )
        is True
    )


@pytest.mark.parametrize(
    ("ics", "filter_tree"),
    [
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER;VALUE=DATE-TIME:20260715T090000Z\r\nEND:VALARM\r\n"
            "END:VCALENDAR",
            CompFilter(
                name="VCALENDAR",
                comp_filters=[
                    CompFilter(
                        name="VALARM",
                        time_range=TimeRange(
                            start="20260715T090000Z", end="20260715T090100Z"
                        ),
                    )
                ],
            ),
        ),
        (
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VJOURNAL\r\nUID:j-a\r\nDTSTART:20260715T100000Z\r\n"
            "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER;VALUE=DATE-TIME:20260715T090000Z\r\nEND:VALARM\r\n"
            "END:VJOURNAL\r\nEND:VCALENDAR",
            _valarm_filter("VJOURNAL", "20260715T090000Z", "20260715T090100Z"),
        ),
    ],
    ids=["under-vcalendar", "under-vjournal"],
)
def test_valarm_misplaced_parent_returns_false(
    ics: str, filter_tree: CompFilter
) -> None:
    """VALARM time-range filters under components other than VEVENT/VTODO return False."""
    assert matches_comp_filter(ics, filter_tree) is False


def test_valarm_unanchored_recurring_todo_returns_false() -> None:
    """Unanchored recurring VTODO RELATED=END returns False promptly on open-ended queries."""
    unanchored_todo = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTODO\r\nUID:unanchored\r\n"
        "DTSTART:20260701T100000Z\r\nRRULE:FREQ=DAILY\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER;RELATED=END:PT0S\r\nEND:VALARM\r\n"
        "END:VTODO\r\nEND:VCALENDAR"
    )
    assert (
        matches_comp_filter(
            unanchored_todo, _valarm_filter("VTODO", start="20260715T000000Z")
        )
        is False
    )


def test_valarm_expansion_limit_guard_raises() -> None:
    """Runaway alarm repeat expansion raises ExpansionLimitError at MAX_ALARM_INSTANCES."""
    runaway_repeat = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:dos-alarm\r\n"
        "DTSTART:20260101T000000Z\r\nDURATION:PT1M\r\n"
        "RRULE:FREQ=MINUTELY\r\n"
        "BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER:PT0S\r\n"
        "REPEAT:100000\r\nDURATION:P365D\r\nEND:VALARM\r\n"
        "END:VEVENT\r\nEND:VCALENDAR"
    )
    with (
        patch.object(alarm_filter, "MAX_ALARM_INSTANCES", 50),
        pytest.raises(ExpansionLimitError),
    ):
        matches_comp_filter(
            runaway_repeat,
            _valarm_filter("VEVENT", "20260715T000000Z", "20260715T000100Z"),
        )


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
    assert (
        matches_comp_filter(
            ics,
            _valarm_filter("VEVENT", "20260310T110000Z", "20260310T110100Z"),
            default_tz=ny_tz,
        )
        is True
    )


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
    ("comp", "body", "tr_start", "tr_end", "expected"),
    [
        (
            "VEVENT",
            "DTSTART;TZID=America/New_York:20260308T000000\r\nDURATION:P1D\r\n",
            "20260309T040000Z",
            "20260309T040100Z",
            True,
        ),
        (
            "VEVENT",
            "DTSTART;TZID=America/New_York:20260308T000000\r\nDURATION:P1D\r\n",
            "20260309T050000Z",
            "20260309T050100Z",
            False,
        ),
        (
            "VEVENT",
            "DTSTART:20260308T000000\r\nDURATION:PT3H\r\n",
            "20260308T080000Z",
            "20260308T080100Z",
            True,
        ),
        (
            "VTODO",
            "DTSTART;TZID=America/New_York:20260308T000000\r\nDURATION:P1D\r\n",
            "20260309T040000Z",
            "20260309T040100Z",
            True,
        ),
        (
            "VEVENT",
            "DTSTART;TZID=America/New_York:20261031T000000\r\nDURATION:P1D\r\nRRULE:FREQ=DAILY;COUNT=2\r\n",
            "20261102T050000Z",
            "20261102T050100Z",
            True,
        ),
    ],
)
def test_valarm_related_end_dst_duration(
    comp: str, body: str, tr_start: str, tr_end: str, expected: bool
) -> None:
    """VALARM RELATED=END anchors honor nominal P1D and floating exact PT3H across DST."""
    ics = _vcal(
        f"BEGIN:{comp}\r\nUID:alarm-dst\r\n{body}"
        f"BEGIN:VALARM\r\nACTION:AUDIO\r\nTRIGGER;RELATED=END:PT0S\r\nEND:VALARM\r\nEND:{comp}\r\n"
    )
    assert (
        matches_comp_filter(
            ics,
            _valarm_filter(comp, tr_start, tr_end),
            default_tz=ZoneInfo("America/New_York"),
        )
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
