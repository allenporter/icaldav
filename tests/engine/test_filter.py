"""Unit tests for iCalendar content filtering, validation, and VEVENT/VJOURNAL/VFREEBUSY time-range matching."""

from datetime import timedelta

import pytest

from icaldav.engine.duration import ExpansionLimitError
from icaldav.engine.filter import matches_comp_filter
from icaldav.engine.filter_spec import (
    CompFilter,
    ParamFilter,
    PropFilter,
    TextMatch,
    UnsupportedCollationError,
    UnsupportedFilterError,
    validate_comp_filter,
)
from icaldav.engine.time_range import InvalidFilterError, TimeRange, parse_time_range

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
