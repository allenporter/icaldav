"""Unit tests for VALARM time-range, recurrence, and THISANDFUTURE content filtering."""

from unittest.mock import patch
from zoneinfo import ZoneInfo

import pytest

from icaldav.engine import alarm_filter
from icaldav.engine.duration import ExpansionLimitError
from icaldav.engine.filter import matches_comp_filter
from icaldav.engine.filter_spec import (
    CompFilter,
    PropFilter,
    TextMatch,
)
from icaldav.engine.time_range import TimeRange


def _vcal(body: str) -> str:
    return (
        f"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n{body}END:VCALENDAR"
    )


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


def test_valarm_matches_resolved_occurrences_across_thisandfuture() -> None:
    """VALARM time-range matches resolved triggers across master, THISANDFUTURE override, and repeats."""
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
    # Master day 2 fires at 09:45 and repeat at 09:50; day 3+ shifted to 14:30.
    assert matches_comp_filter(
        ics, _valarm_filter("VEVENT", "20260702T094900Z", "20260702T095100Z")
    )
    assert not matches_comp_filter(
        ics, _valarm_filter("VEVENT", "20260703T094000Z", "20260703T095500Z")
    )
    assert matches_comp_filter(
        ics, _valarm_filter("VEVENT", "20260703T142500Z", "20260703T143500Z")
    )
    assert matches_comp_filter(
        ics, _valarm_filter("VEVENT", "20260704T142500Z", "20260704T143500Z")
    )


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
