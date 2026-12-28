"""Shared ICS resource rendering and oracle evaluation helpers for free-busy spec tests."""

from __future__ import annotations

from datetime import UTC, date, datetime, time

from ical.calendar_stream import IcsCalendarStream

from .freebusy_oracle import (
    CollectionGroupSpec,
    EventSpec,
    FreeBusyComponentSpec,
    InputFbType,
    NoiseComponentSpec,
    ResourceSpec,
    RRuleSpec,
    TimeSpec,
    evaluate_expected_busy,
    format_utc,
)
from .invariant_registry import evaluate_raw
from .oracle_policy import ICALDAV_SERVER_POLICY

_VTIMEZONES: dict[str, str] = {
    "America/New_York": (
        "BEGIN:VTIMEZONE\r\n"
        "TZID:America/New_York\r\n"
        "BEGIN:DAYLIGHT\r\n"
        "TZOFFSETFROM:-0500\r\n"
        "TZOFFSETTO:-0400\r\n"
        "TZNAME:EDT\r\n"
        "DTSTART:19700308T020000\r\n"
        "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n"
        "END:DAYLIGHT\r\n"
        "BEGIN:STANDARD\r\n"
        "TZOFFSETFROM:-0400\r\n"
        "TZOFFSETTO:-0500\r\n"
        "TZNAME:EST\r\n"
        "DTSTART:19701101T020000\r\n"
        "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n"
        "END:STANDARD\r\n"
        "END:VTIMEZONE"
    ),
    "Europe/London": (
        "BEGIN:VTIMEZONE\r\n"
        "TZID:Europe/London\r\n"
        "BEGIN:DAYLIGHT\r\n"
        "TZOFFSETFROM:+0000\r\n"
        "TZOFFSETTO:+0100\r\n"
        "TZNAME:BST\r\n"
        "DTSTART:19700329T010000\r\n"
        "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU\r\n"
        "END:DAYLIGHT\r\n"
        "BEGIN:STANDARD\r\n"
        "TZOFFSETFROM:+0100\r\n"
        "TZOFFSETTO:+0000\r\n"
        "TZNAME:GMT\r\n"
        "DTSTART:19701025T020000\r\n"
        "RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\n"
        "END:STANDARD\r\n"
        "END:VTIMEZONE"
    ),
    "Asia/Tokyo": (
        "BEGIN:VTIMEZONE\r\n"
        "TZID:Asia/Tokyo\r\n"
        "BEGIN:STANDARD\r\n"
        "TZOFFSETFROM:+0900\r\n"
        "TZOFFSETTO:+0900\r\n"
        "TZNAME:JST\r\n"
        "DTSTART:19700101T000000\r\n"
        "END:STANDARD\r\n"
        "END:VTIMEZONE"
    ),
}


def wall_dt(day: date, hour: int, minute: int = 0) -> datetime:
    """Build a naive wall-clock datetime for `TimeSpec` values (no host tz implied)."""
    return datetime.combine(day, time(hour, minute))


def _format_time_prop(prop_name: str, spec: TimeSpec) -> str:
    if spec.kind == "date":
        assert isinstance(spec.value, date) and not isinstance(spec.value, datetime)
        return f"{prop_name};VALUE=DATE:{spec.value.strftime('%Y%m%d')}"
    assert isinstance(spec.value, datetime)
    stamp = spec.value.strftime("%Y%m%dT%H%M%S")
    if spec.kind == "utc":
        return f"{prop_name}:{stamp}Z"
    if spec.kind == "tzid":
        assert spec.tz_name is not None
        return f"{prop_name};TZID={spec.tz_name}:{stamp}"
    return f"{prop_name}:{stamp}"


def _format_duration(days: int, seconds: int) -> str:
    parts = ["P"]
    if days:
        parts.append(f"{days}D")
    if seconds or not days:
        hours, rem = divmod(seconds, 3600)
        mins, secs = divmod(rem, 60)
        parts.append("T")
        if hours:
            parts.append(f"{hours}H")
        if mins:
            parts.append(f"{mins}M")
        if secs or (not hours and not mins):
            parts.append(f"{secs}S")
    return "".join(parts)


def _format_rrule(rrule: RRuleSpec) -> str:
    parts = [f"FREQ={rrule.freq}"]
    if rrule.interval != 1:
        parts.append(f"INTERVAL={rrule.interval}")
    if rrule.byday:
        parts.append(f"BYDAY={','.join(rrule.byday)}")
    if rrule.count is not None:
        parts.append(f"COUNT={rrule.count}")
    elif rrule.until_date is not None:
        parts.append(f"UNTIL={rrule.until_date.strftime('%Y%m%d')}")
    elif rrule.until_local is not None:
        parts.append(f"UNTIL={rrule.until_local.strftime('%Y%m%dT%H%M%S')}")
    elif rrule.until_utc is not None:
        parts.append(f"UNTIL={format_utc(rrule.until_utc)}")
    return "RRULE:" + ";".join(parts)


def _render_event(ev: EventSpec) -> list[str]:
    lines = ["BEGIN:VEVENT", f"UID:{ev.uid}", "DTSTAMP:20260101T000000Z"]
    if ev.recurrence_id is not None:
        lines.append(_format_time_prop("RECURRENCE-ID", ev.recurrence_id))
    lines.append(_format_time_prop("DTSTART", ev.dtstart))
    if ev.dtend is not None:
        lines.append(_format_time_prop("DTEND", ev.dtend))
    elif ev.duration_days is not None or ev.duration_seconds is not None:
        lines.append(
            f"DURATION:{_format_duration(ev.duration_days or 0, ev.duration_seconds or 0)}"
        )
    lines.extend(
        f"{name}:{val}"
        for name, val in (("TRANSP", ev.transp), ("STATUS", ev.status))
        if val is not None
    )
    if ev.rrule is not None:
        lines.append(_format_rrule(ev.rrule))
    lines.extend(_format_time_prop("RDATE", rdate) for rdate in ev.rdates)
    lines.extend(_format_time_prop("EXDATE", exdate) for exdate in ev.exdates)
    lines.append("END:VEVENT")
    return lines


def _render_freebusy(comp: FreeBusyComponentSpec) -> list[str]:
    lines = [
        "BEGIN:VFREEBUSY",
        f"UID:{comp.uid}",
        "DTSTAMP:20260101T000000Z",
    ]
    if comp.dtstart is not None:
        lines.append(_format_time_prop("DTSTART", comp.dtstart))
    if comp.dtend is not None:
        lines.append(_format_time_prop("DTEND", comp.dtend))
    grouped: dict[InputFbType | None, list[str]] = {}
    for period in comp.periods:
        assert isinstance(period.start.value, datetime)
        start_tok = format_utc(period.start.to_utc(UTC))
        if period.end is not None:
            end_tok = format_utc(period.end.to_utc(UTC))
        else:
            assert period.duration_seconds is not None
            end_tok = _format_duration(0, period.duration_seconds)
        grouped.setdefault(period.fbtype, []).append(f"{start_tok}/{end_tok}")
    for fbtype, tokens in grouped.items():
        param = f";FBTYPE={fbtype}" if fbtype is not None else ""
        lines.append(f"FREEBUSY{param}:{','.join(tokens)}")
    lines.append("END:VFREEBUSY")
    return lines


def _render_noise(comp: NoiseComponentSpec) -> list[str]:
    lines = [
        f"BEGIN:{comp.kind}",
        f"UID:{comp.uid}",
        "DTSTAMP:20260101T000000Z",
        _format_time_prop("DTSTART", comp.dtstart),
    ]
    if comp.kind == "VTODO" and comp.end is not None:
        lines.append(_format_time_prop("DUE", comp.end))
    lines.append(f"END:{comp.kind}")
    return lines


def render_resource(resource: ResourceSpec) -> str:
    """Render a `ResourceSpec` into valid RFC 5545 ICS and verify `ical` parses it."""
    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//SpecPBT//EN",
    ]
    for tz_name in sorted(set(resource.include_vtimezone_for)):
        if tz_name in _VTIMEZONES:
            lines.append(_VTIMEZONES[tz_name])
    for ev in resource.events:
        lines.extend(_render_event(ev))
    for fb in resource.freebusy:
        lines.extend(_render_freebusy(fb))
    for noise in resource.noise:
        lines.extend(_render_noise(noise))
    lines.append("END:VCALENDAR")
    ics = "\r\n".join(lines) + "\r\n"
    IcsCalendarStream.calendar_from_ics(ics)
    return ics


def eval_oracle_rollup(
    groups: list[CollectionGroupSpec],
    win_start: datetime,
    win_end: datetime,
    ics_out: str,
) -> list[str]:
    """Compare raw VFREEBUSY output against `evaluate_expected_busy` via `I-FREEBUSY-001`."""
    expected = evaluate_expected_busy(groups, win_start, win_end)
    return evaluate_raw(
        "free_busy_query_rollup_and_bounds",
        policy=ICALDAV_SERVER_POLICY,
        operation={
            "kind": "rollup",
            "query_start": format_utc(win_start),
            "query_end": format_utc(win_end),
            "expected_busy": expected,
        },
        response={
            "status": 200,
            "content_type": "text/calendar; charset=utf-8",
            "body": ics_out,
        },
    )
