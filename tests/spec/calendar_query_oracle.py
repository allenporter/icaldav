"""Clean-room brute-force reference evaluator for RFC 4791 §7.3–§7.5, §9.7.5, §9.8, and §9.9.

Zero `icaldav` and zero `ical` imports. Generates canonical RFC 5545 iCalendar
strings from semantic component specs and evaluates valid-input `CALDAV:time-range`,
floating/`DATE` timezone resolution, and `CALDAV:text-match` directly from the
verbatim RFC truth tables. (Invalid-input precondition/error rejection is tested in the
`test_caldav_query*_compliance.py` suites.)
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta, tzinfo
from typing import Literal

FbType = Literal["FREE", "BUSY", "BUSY-UNAVAILABLE", "BUSY-TENTATIVE"]
AlarmRelated = Literal["START", "END"]

FIXED_TZ_OFFSETS: dict[str, str] = {
    "-//Spec//Minus0500": "-0500",
    "-//Spec//Plus0530": "+0530",
    "-//Spec//Plus0900": "+0900",
}

NY_VTIMEZONE_BLOCK = (
    "BEGIN:VTIMEZONE\r\n"
    "TZID:America/New_York\r\n"
    "BEGIN:STANDARD\r\n"
    "DTSTART:19701101T020000\r\n"
    "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n"
    "TZOFFSETFROM:-0400\r\n"
    "TZOFFSETTO:-0500\r\n"
    "TZNAME:EST\r\n"
    "END:STANDARD\r\n"
    "BEGIN:DAYLIGHT\r\n"
    "DTSTART:19700308T020000\r\n"
    "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n"
    "TZOFFSETFROM:-0500\r\n"
    "TZOFFSETTO:-0400\r\n"
    "TZNAME:EDT\r\n"
    "END:DAYLIGHT\r\n"
    "END:VTIMEZONE\r\n"
)

BERLIN_VTIMEZONE_BLOCK = (
    "BEGIN:VTIMEZONE\r\n"
    "TZID:Europe/Berlin\r\n"
    "BEGIN:STANDARD\r\n"
    "DTSTART:19701025T030000\r\n"
    "RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\n"
    "TZOFFSETFROM:+0200\r\n"
    "TZOFFSETTO:+0100\r\n"
    "TZNAME:CET\r\n"
    "END:STANDARD\r\n"
    "BEGIN:DAYLIGHT\r\n"
    "DTSTART:19700329T020000\r\n"
    "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU\r\n"
    "TZOFFSETFROM:+0100\r\n"
    "TZOFFSETTO:+0200\r\n"
    "TZNAME:CEST\r\n"
    "END:DAYLIGHT\r\n"
    "END:VTIMEZONE\r\n"
)


def _vtimezone_block_for(tzid: str) -> str:
    """Return the bare RFC 5545 `VTIMEZONE` component text for `tzid`."""
    if tzid == "UTC":
        return (
            "BEGIN:VTIMEZONE\r\n"
            "TZID:UTC\r\n"
            "BEGIN:STANDARD\r\n"
            "DTSTART:19700101T000000\r\n"
            "TZOFFSETFROM:+0000\r\n"
            "TZOFFSETTO:+0000\r\n"
            "END:STANDARD\r\n"
            "END:VTIMEZONE\r\n"
        )
    if tzid in FIXED_TZ_OFFSETS:
        offset = FIXED_TZ_OFFSETS[tzid]
        return (
            "BEGIN:VTIMEZONE\r\n"
            f"TZID:{tzid}\r\n"
            "BEGIN:STANDARD\r\n"
            "DTSTART:19700101T000000\r\n"
            f"TZOFFSETFROM:{offset}\r\n"
            f"TZOFFSETTO:{offset}\r\n"
            "END:STANDARD\r\n"
            "END:VTIMEZONE\r\n"
        )
    if tzid == "America/New_York":
        return NY_VTIMEZONE_BLOCK
    if tzid == "Europe/Berlin":
        return BERLIN_VTIMEZONE_BLOCK
    raise ValueError(f"Unknown test TZID: {tzid!r}")


def build_vtimezone_vcal(tzid: str) -> str:
    """Wrap a single `VTIMEZONE` component for `tzid` inside a minimal `VCALENDAR`."""
    return (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//Spec//EN\r\n"
        f"{_vtimezone_block_for(tzid)}"
        "END:VCALENDAR\r\n"
    )


def strip_fold_naive(dt: datetime) -> datetime:
    """Return a naive wall-clock copy with `fold=0` (matching iCalendar wire syntax)."""
    return datetime(
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second, tzinfo=UTC
    ).replace(tzinfo=None)


def is_ambiguous_or_nonexistent(naive_dt: datetime, tz: tzinfo) -> bool:
    """Return True if `naive_dt` falls in a DST gap or fall-back fold in `tz`."""
    wall = strip_fold_naive(naive_dt)
    f0_utc = wall.replace(tzinfo=tz, fold=0).astimezone(UTC)
    f1_utc = wall.replace(tzinfo=tz, fold=1).astimezone(UTC)
    if f0_utc != f1_utc:
        return True
    round_trip = strip_fold_naive(f0_utc.astimezone(tz))
    return round_trip != wall


@dataclass(frozen=True)
class DurationSpec:
    """RFC 5545 §3.3.6 duration preserving nominal day vs exact time units."""

    days: int = 0
    seconds: int = 0

    def is_positive(self) -> bool:
        return self.days > 0 or (self.days == 0 and self.seconds > 0)

    def as_timedelta(self) -> timedelta:
        return timedelta(days=self.days, seconds=self.seconds)

    def format_ical(self, dtstart: DtSpec | None = None) -> str:
        """Serialize as RFC 5545 `DUR-VALUE`, keeping `P1D` distinct from `PT24H`."""
        total_sec = self.seconds
        sign = "-" if self.days < 0 or (self.days == 0 and total_sec < 0) else ""
        days = abs(self.days)
        rem = abs(total_sec)
        if not rem and (days or (dtstart is not None and dtstart.is_date)):
            return f"{sign}P{days}D"
        hours, rem = divmod(rem, 3_600)
        minutes, seconds = divmod(rem, 60)
        parts = [f"{sign}P"]
        if days:
            parts.append(f"{days}D")
        parts.append("T")
        if hours:
            parts.append(f"{hours}H")
        if minutes:
            parts.append(f"{minutes}M")
        if seconds or not (days or hours or minutes):
            parts.append(f"{seconds}S")
        return "".join(parts)


@dataclass(frozen=True)
class TimeRangeSpec:
    """Open- or closed-ended UTC interval; `None` denotes `-infinity` / `+infinity`."""

    start: datetime | None
    end: datetime | None

    def format_attrs(self) -> tuple[str | None, str | None]:
        """Format bounds as RFC 4791 §9.9 UTC DATE-TIME attribute strings."""
        return (
            None if self.start is None else format_utc(self.start),
            None if self.end is None else format_utc(self.end),
        )


@dataclass(frozen=True)
class DtSpec:
    """Semantic representation of an iCalendar `DATE` or `DATE-TIME` value."""

    value: date | datetime
    tzid: str | None = None

    @property
    def is_date(self) -> bool:
        return not isinstance(self.value, datetime)

    def _is_utc(self) -> bool:
        return isinstance(self.value, datetime) and (
            self.tzid == "UTC" or self.value.tzinfo is not None
        )

    def _as_utc(self) -> datetime:
        assert isinstance(self.value, datetime)
        if self.value.tzinfo is None:
            return self.value.replace(tzinfo=UTC)
        return self.value.astimezone(UTC)

    def resolve_utc(self, default_tz: tzinfo, tz_map: Mapping[str, tzinfo]) -> datetime:
        """Convert to UTC using `tzid` (or `default_tz` for floating/`DATE`)."""
        if isinstance(self.value, datetime):
            if self._is_utc():
                return self._as_utc()
            tz = tz_map[self.tzid] if self.tzid is not None else default_tz
            return strip_fold_naive(self.value).replace(tzinfo=tz).astimezone(UTC)
        return datetime(
            self.value.year, self.value.month, self.value.day, tzinfo=default_tz
        ).astimezone(UTC)

    def shift(self, delta: timedelta) -> DtSpec:
        """Advance a `DATE` by whole calendar days or a `DATE-TIME` in wall time."""
        if isinstance(self.value, datetime):
            shifted = self.value + delta
            if not self._is_utc():
                shifted = strip_fold_naive(shifted)
            return DtSpec(shifted, self.tzid)
        if delta.seconds or delta.microseconds:
            raise ValueError(f"Non-day delta {delta!r} applied to DATE {self.value!r}")
        return DtSpec(self.value + timedelta(days=delta.days), None)

    def format_prop(self, name: str) -> str:
        """Serialize as an RFC 5545 property line without trailing CRLF."""
        if isinstance(self.value, datetime):
            if self._is_utc():
                return f"{name}:{format_utc(self._as_utc())}"
            naive_str = self.value.strftime("%Y%m%dT%H%M%S")
            if self.tzid is not None:
                return f"{name};TZID={self.tzid}:{naive_str}"
            return f"{name}:{naive_str}"
        return f"{name};VALUE=DATE:{self.value.strftime('%Y%m%d')}"


@dataclass(frozen=True)
class AlarmSpec:
    """Semantic representation of a `VALARM` subcomponent."""

    trigger_rel: timedelta | None = None
    trigger_abs: datetime | None = None
    related: AlarmRelated = "START"
    repeat: int = 0
    repeat_duration: timedelta | None = None


@dataclass(frozen=True)
class RecurrenceSpec:
    """Simple `DAILY`/`WEEKLY` recurrence rule with optional RDATE/EXDATE/override."""

    freq: Literal["DAILY", "WEEKLY"]
    count: int
    interval: int = 1
    rdates: tuple[DtSpec, ...] = ()
    exdates: tuple[DtSpec, ...] = ()
    override_index: int | None = None
    override_shift: timedelta = timedelta(0)
    override_tzid: str | None = None


@dataclass(frozen=True)
class AttendeeSpec:
    """Semantic `ATTENDEE` property (optional `CN` and optional multi-valued `MEMBER`)."""

    cn: str | None = None
    members: tuple[str, ...] = ()


@dataclass(frozen=True)
class EventSpec:
    """Semantic `VEVENT` spec (supports all 5 RFC 4791 §9.9 rows)."""

    uid: str
    dtstart: DtSpec
    dtend: DtSpec | None = None
    duration: DurationSpec | None = None
    recurrence: RecurrenceSpec | None = None
    alarms: tuple[AlarmSpec, ...] = ()
    comments: tuple[str, ...] = ()
    attendees: tuple[AttendeeSpec, ...] = ()
    created: DtSpec | None = None
    last_modified: DtSpec | None = None
    dtstamp: datetime = datetime(2026, 7, 1, 0, 0, 0, tzinfo=UTC)


@dataclass(frozen=True)
class TodoSpec:
    """Semantic `VTODO` spec (supports all 8 RFC 4791 §9.9 rows)."""

    uid: str
    dtstart: DtSpec | None = None
    duration: DurationSpec | None = None
    due: DtSpec | None = None
    completed: DtSpec | None = None
    created: DtSpec | None = None
    recurrence: RecurrenceSpec | None = None
    alarms: tuple[AlarmSpec, ...] = ()
    comments: tuple[str, ...] = ()
    attendees: tuple[AttendeeSpec, ...] = ()
    last_modified: DtSpec | None = None
    dtstamp: datetime = datetime(2026, 7, 1, 0, 0, 0, tzinfo=UTC)


@dataclass(frozen=True)
class JournalSpec:
    """Semantic `VJOURNAL` spec (supports all 3 RFC 4791 §9.9 rows)."""

    uid: str
    dtstart: DtSpec | None = None
    recurrence: RecurrenceSpec | None = None
    comments: tuple[str, ...] = ()
    attendees: tuple[AttendeeSpec, ...] = ()
    dtstamp: datetime = datetime(2026, 7, 1, 0, 0, 0, tzinfo=UTC)


@dataclass(frozen=True)
class FreeBusyPeriodSpec:
    """A single RFC 5545 `FREEBUSY` period (`start/end` or `start/duration`)."""

    start: datetime
    end: datetime | None = None
    duration: timedelta | None = None
    fbtype: FbType | None = None


@dataclass(frozen=True)
class FreeBusySpec:
    """Semantic `VFREEBUSY` spec (supports all 3 RFC 4791 §9.9 rows)."""

    uid: str
    dtstart: datetime | None = None
    dtend: datetime | None = None
    duration: timedelta | None = None
    periods: tuple[FreeBusyPeriodSpec, ...] = ()
    dtstamp: datetime = datetime(2026, 7, 1, 0, 0, 0, tzinfo=UTC)


def format_utc(dt: datetime) -> str:
    """Format an aware datetime as RFC 5545 UTC `YYYYMMDDTHHMMSSZ`."""
    return dt.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


def format_duration(delta: timedelta) -> str:
    """Format a timedelta as an RFC 5545 exact/day `DUR-VALUE` string."""
    total_seconds = int(delta.total_seconds())
    days, rem = divmod(abs(total_seconds), 86_400)
    sign = -1 if total_seconds < 0 else 1
    if days and not rem:
        return DurationSpec(days=sign * days).format_ical()
    return DurationSpec(seconds=total_seconds).format_ical()


def _after_start(start: datetime | None, value: datetime, *, inclusive: bool) -> bool:
    if start is None:
        return True
    return start <= value if inclusive else start < value


def _before_end(end: datetime | None, value: datetime, *, inclusive: bool) -> bool:
    if end is None:
        return True
    return end >= value if inclusive else end > value


def add_duration_utc(
    base: DtSpec,
    dur: DurationSpec,
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> datetime:
    """Compute `base + dur` in UTC per RFC 5545 §3.3.6 (nominal days first, then exact seconds)."""
    shifted = base.shift(timedelta(days=dur.days)) if dur.days else base
    return shifted.resolve_utc(default_tz, tz_map) + timedelta(seconds=dur.seconds)


def oracle_vevent_instance_overlaps(
    s_utc: datetime,
    e_utc: datetime | None,
    has_positive_dur: bool,
    is_date_default: bool,
    date_end_utc: datetime | None,
    tr: TimeRangeSpec,
) -> bool:
    """RFC 4791 §9.9 VEVENT overlap truth table (all 5 rows)."""
    if e_utc is not None and has_positive_dur:
        return _after_start(tr.start, e_utc, inclusive=False) and _before_end(
            tr.end, s_utc, inclusive=False
        )
    if is_date_default:
        assert date_end_utc is not None
        return _after_start(tr.start, date_end_utc, inclusive=False) and _before_end(
            tr.end, s_utc, inclusive=False
        )
    return _after_start(tr.start, s_utc, inclusive=True) and _before_end(
        tr.end, s_utc, inclusive=False
    )


def _oracle_vtodo_undated_overlaps(
    due: DtSpec | None,
    completed: DtSpec | None,
    created: DtSpec | None,
    tr: TimeRangeSpec,
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> bool:
    """RFC 4791 §9.9 VTODO rows 4–8 (when DTSTART is absent)."""
    if due is not None:
        due_utc = due.resolve_utc(default_tz, tz_map)
        return _after_start(tr.start, due_utc, inclusive=False) and _before_end(
            tr.end, due_utc, inclusive=True
        )
    if completed is not None and created is not None:
        comp_utc = completed.resolve_utc(default_tz, tz_map)
        cre_utc = created.resolve_utc(default_tz, tz_map)
        cond_start = _after_start(tr.start, cre_utc, inclusive=True) or _after_start(
            tr.start, comp_utc, inclusive=True
        )
        cond_end = _before_end(tr.end, cre_utc, inclusive=True) or _before_end(
            tr.end, comp_utc, inclusive=True
        )
        return cond_start and cond_end
    if completed is not None:
        comp_utc = completed.resolve_utc(default_tz, tz_map)
        return _after_start(tr.start, comp_utc, inclusive=True) and _before_end(
            tr.end, comp_utc, inclusive=True
        )
    if created is not None:
        cre_utc = created.resolve_utc(default_tz, tz_map)
        return _before_end(tr.end, cre_utc, inclusive=False)
    return True


def oracle_vtodo_instance_overlaps(
    s_utc: datetime | None,
    dur_end_utc: datetime | None,
    due_utc: datetime | None,
    undated_args: tuple[DtSpec | None, DtSpec | None, DtSpec | None],
    tr: TimeRangeSpec,
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> bool:
    """RFC 4791 §9.9 VTODO overlap truth table (all 8 rows)."""
    if s_utc is None:
        due, completed, created = undated_args
        return _oracle_vtodo_undated_overlaps(
            due, completed, created, tr, default_tz, tz_map
        )
    if dur_end_utc is not None:
        return _after_start(tr.start, dur_end_utc, inclusive=True) and (
            _before_end(tr.end, s_utc, inclusive=False)
            or _before_end(tr.end, dur_end_utc, inclusive=True)
        )
    if due_utc is not None:
        cond_start = _after_start(tr.start, due_utc, inclusive=False) or _after_start(
            tr.start, s_utc, inclusive=True
        )
        cond_end = _before_end(tr.end, s_utc, inclusive=False) or _before_end(
            tr.end, due_utc, inclusive=True
        )
        return cond_start and cond_end
    return _after_start(tr.start, s_utc, inclusive=True) and _before_end(
        tr.end, s_utc, inclusive=False
    )


def oracle_vjournal_instance_overlaps(
    dtstart: DtSpec | None,
    tr: TimeRangeSpec,
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> bool:
    """RFC 4791 §9.9 VJOURNAL overlap truth table (all 3 rows)."""
    if dtstart is None:
        return False
    s_utc = dtstart.resolve_utc(default_tz, tz_map)
    if not dtstart.is_date:
        return _after_start(tr.start, s_utc, inclusive=True) and _before_end(
            tr.end, s_utc, inclusive=False
        )
    e_utc = dtstart.shift(timedelta(days=1)).resolve_utc(default_tz, tz_map)
    return _after_start(tr.start, e_utc, inclusive=False) and _before_end(
        tr.end, s_utc, inclusive=False
    )


def oracle_vfreebusy_overlaps(spec: FreeBusySpec, tr: TimeRangeSpec) -> bool:
    """RFC 4791 §9.9 VFREEBUSY overlap truth table (all 3 rows, DURATION ignored)."""
    if spec.dtstart is not None and spec.dtend is not None:
        return _after_start(tr.start, spec.dtend, inclusive=True) and _before_end(
            tr.end, spec.dtstart, inclusive=False
        )
    for period in spec.periods:
        p_end = (
            period.end
            if period.end is not None
            else (
                period.start + period.duration if period.duration is not None else None
            )
        )
        if p_end is None:
            continue
        if _after_start(tr.start, p_end, inclusive=False) and _before_end(
            tr.end, period.start, inclusive=False
        ):
            return True
    return False


def expand_starts(
    dtstart: DtSpec,
    rec: RecurrenceSpec | None,
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> tuple[list[DtSpec], tuple[DtSpec, DtSpec] | None]:
    """Expand a recurrence spec into surviving master starts and an optional `(anchor, moved)` override."""
    if rec is None:
        return [dtstart], None
    step_days = 1 if rec.freq == "DAILY" else 7
    rule_starts = [
        dtstart.shift(timedelta(days=i * step_days * rec.interval))
        for i in range(rec.count)
    ]
    override_pair: tuple[DtSpec, DtSpec] | None = None
    excluded_keys = {d.resolve_utc(default_tz, tz_map) for d in rec.exdates}
    if rec.override_index is not None and 0 <= rec.override_index < len(rule_starts):
        anchor = rule_starts[rec.override_index]
        excluded_keys.add(anchor.resolve_utc(default_tz, tz_map))
        moved = anchor.shift(rec.override_shift)
        if rec.override_tzid is not None and not moved.is_date:
            moved_utc = moved.resolve_utc(default_tz, tz_map)
            if rec.override_tzid == "UTC":
                moved = DtSpec(moved_utc, "UTC")
            else:
                local = strip_fold_naive(
                    moved_utc.astimezone(tz_map[rec.override_tzid])
                )
                moved = DtSpec(local, rec.override_tzid)
        override_pair = (anchor, moved)
    surviving = [
        s
        for s in (*rule_starts, *rec.rdates)
        if s.resolve_utc(default_tz, tz_map) not in excluded_keys
    ]
    return surviving, override_pair


def all_instance_starts(
    dtstart: DtSpec,
    rec: RecurrenceSpec | None,
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> list[DtSpec]:
    """Return all active instance starts (surviving master instances plus optional override)."""
    starts, override = expand_starts(dtstart, rec, default_tz, tz_map)
    return starts if override is None else [*starts, override[1]]


def _instance_end_utc(
    master_end: DtSpec,
    master_start: DtSpec,
    inst_start: DtSpec,
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> datetime:
    """RFC 5545 §3.8.5.3: explicit `DTEND`/`DUE` applies the master's exact elapsed duration."""
    if master_end.is_date and master_start.is_date and inst_start.is_date:
        day_span = master_end.value - master_start.value
        return inst_start.shift(day_span).resolve_utc(default_tz, tz_map)
    elapsed = master_end.resolve_utc(default_tz, tz_map) - master_start.resolve_utc(
        default_tz, tz_map
    )
    return inst_start.resolve_utc(default_tz, tz_map) + elapsed


def _shifted_wire_dt(
    prop: DtSpec,
    master_start: DtSpec,
    inst_start: DtSpec,
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> DtSpec:
    """Compute wire `DTEND`/`DUE` on an override component matching exact elapsed duration."""
    if prop.is_date and master_start.is_date and inst_start.is_date:
        return prop.shift(inst_start.value - master_start.value)
    end_utc = _instance_end_utc(prop, master_start, inst_start, default_tz, tz_map)
    if inst_start.tzid == "UTC":
        return DtSpec(end_utc, "UTC")
    tz = tz_map[inst_start.tzid] if inst_start.tzid is not None else default_tz
    return DtSpec(strip_fold_naive(end_utc.astimezone(tz)), inst_start.tzid)


def _alarm_triggers_utc(
    alarm: AlarmSpec,
    anchor_utc: datetime | None,
) -> list[datetime]:
    """Return every trigger timestamp for `alarm` via explicit brute-force loop."""
    if alarm.trigger_abs is not None:
        base = alarm.trigger_abs.astimezone(UTC)
    elif anchor_utc is not None and alarm.trigger_rel is not None:
        base = anchor_utc + alarm.trigger_rel
    else:
        return []
    count = (
        alarm.repeat
        if (
            alarm.repeat > 0
            and alarm.repeat_duration is not None
            and alarm.repeat_duration > timedelta(0)
        )
        else 0
    )
    step = (
        alarm.repeat_duration if count > 0 and alarm.repeat_duration else timedelta(0)
    )
    return [base + step * k for k in range(count + 1)]


def _trigger_list_overlaps(triggers: Sequence[datetime], tr: TimeRangeSpec) -> bool:
    return any(
        _after_start(tr.start, trig, inclusive=True)
        and _before_end(tr.end, trig, inclusive=False)
        for trig in triggers
    )


def oracle_vevent_overlaps(
    spec: EventSpec,
    tr: TimeRangeSpec,
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> bool:
    """Evaluate RFC 4791 §9.9 VEVENT overlap across all recurrence instances and override."""
    for inst_start in all_instance_starts(
        spec.dtstart, spec.recurrence, default_tz, tz_map
    ):
        s_utc = inst_start.resolve_utc(default_tz, tz_map)
        if spec.dtend is not None:
            e_utc = _instance_end_utc(
                spec.dtend, spec.dtstart, inst_start, default_tz, tz_map
            )
            matched = oracle_vevent_instance_overlaps(
                s_utc, e_utc, True, False, None, tr
            )
        elif spec.duration is not None:
            e_utc = (
                add_duration_utc(inst_start, spec.duration, default_tz, tz_map)
                if spec.duration.is_positive()
                else None
            )
            matched = oracle_vevent_instance_overlaps(
                s_utc, e_utc, spec.duration.is_positive(), False, None, tr
            )
        elif inst_start.is_date:
            date_end = inst_start.shift(timedelta(days=1)).resolve_utc(
                default_tz, tz_map
            )
            matched = oracle_vevent_instance_overlaps(
                s_utc, None, False, True, date_end, tr
            )
        else:
            matched = oracle_vevent_instance_overlaps(
                s_utc, None, False, False, None, tr
            )
        if matched:
            return True
    return False


def oracle_vtodo_overlaps(
    spec: TodoSpec,
    tr: TimeRangeSpec,
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> bool:
    """Evaluate RFC 4791 §9.9 VTODO overlap across all recurrence instances and override."""
    if spec.dtstart is None:
        return oracle_vtodo_instance_overlaps(
            None,
            None,
            None,
            (spec.due, spec.completed, spec.created),
            tr,
            default_tz,
            tz_map,
        )
    for inst_start in all_instance_starts(
        spec.dtstart, spec.recurrence, default_tz, tz_map
    ):
        s_utc = inst_start.resolve_utc(default_tz, tz_map)
        dur_end = (
            add_duration_utc(inst_start, spec.duration, default_tz, tz_map)
            if spec.duration is not None
            else None
        )
        due_utc = (
            _instance_end_utc(spec.due, spec.dtstart, inst_start, default_tz, tz_map)
            if spec.due is not None
            else None
        )
        if oracle_vtodo_instance_overlaps(
            s_utc,
            dur_end,
            due_utc,
            (spec.due, spec.completed, spec.created),
            tr,
            default_tz,
            tz_map,
        ):
            return True
    return False


def oracle_vjournal_overlaps(
    spec: JournalSpec,
    tr: TimeRangeSpec,
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> bool:
    """Evaluate RFC 4791 §9.9 VJOURNAL overlap across all recurrence instances."""
    if spec.dtstart is None:
        return False
    return any(
        oracle_vjournal_instance_overlaps(s, tr, default_tz, tz_map)
        for s in all_instance_starts(spec.dtstart, spec.recurrence, default_tz, tz_map)
    )


def _event_alarm_anchor_utc(
    spec: EventSpec,
    alarm: AlarmSpec,
    inst_start: DtSpec,
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> datetime:
    if alarm.related == "START":
        return inst_start.resolve_utc(default_tz, tz_map)
    if spec.dtend is not None:
        return _instance_end_utc(
            spec.dtend, spec.dtstart, inst_start, default_tz, tz_map
        )
    if spec.duration is not None:
        return add_duration_utc(inst_start, spec.duration, default_tz, tz_map)
    if inst_start.is_date:
        return inst_start.shift(timedelta(days=1)).resolve_utc(default_tz, tz_map)
    return inst_start.resolve_utc(default_tz, tz_map)


def oracle_event_valarm_overlaps(
    spec: EventSpec,
    tr: TimeRangeSpec,
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> bool:
    """Evaluate RFC 4791 §9.9 VALARM overlap for a VEVENT (master instances and override)."""
    all_starts = all_instance_starts(spec.dtstart, spec.recurrence, default_tz, tz_map)
    for alarm in spec.alarms:
        if alarm.trigger_abs is not None:
            if _trigger_list_overlaps(_alarm_triggers_utc(alarm, None), tr):
                return True
            continue
        for inst_start in all_starts:
            anchor_utc = _event_alarm_anchor_utc(
                spec, alarm, inst_start, default_tz, tz_map
            )
            if _trigger_list_overlaps(_alarm_triggers_utc(alarm, anchor_utc), tr):
                return True
    return False


def _todo_alarm_anchor_utc(
    spec: TodoSpec,
    alarm: AlarmSpec,
    inst_start: DtSpec,
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> datetime | None:
    if alarm.related == "START":
        return inst_start.resolve_utc(default_tz, tz_map)
    if spec.due is not None:
        assert spec.dtstart is not None
        return _instance_end_utc(spec.due, spec.dtstart, inst_start, default_tz, tz_map)
    if spec.duration is not None:
        return add_duration_utc(inst_start, spec.duration, default_tz, tz_map)
    return None


def _todo_relative_alarm_overlaps(
    spec: TodoSpec,
    alarm: AlarmSpec,
    tr: TimeRangeSpec,
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> bool:
    if spec.dtstart is None:
        if alarm.related != "END" or spec.due is None:
            return False
        anchor_utc = spec.due.resolve_utc(default_tz, tz_map)
        return _trigger_list_overlaps(_alarm_triggers_utc(alarm, anchor_utc), tr)
    return any(
        _trigger_list_overlaps(
            _alarm_triggers_utc(
                alarm, _todo_alarm_anchor_utc(spec, alarm, s, default_tz, tz_map)
            ),
            tr,
        )
        for s in all_instance_starts(spec.dtstart, spec.recurrence, default_tz, tz_map)
    )


def oracle_todo_valarm_overlaps(
    spec: TodoSpec,
    tr: TimeRangeSpec,
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> bool:
    """Evaluate RFC 4791 §9.9 VALARM overlap for a VTODO."""
    for alarm in spec.alarms:
        if alarm.trigger_abs is not None:
            if _trigger_list_overlaps(_alarm_triggers_utc(alarm, None), tr):
                return True
        elif _todo_relative_alarm_overlaps(spec, alarm, tr, default_tz, tz_map):
            return True
    return False


def oracle_prop_time_range_overlaps(
    prop_value: DtSpec | None,
    tr: TimeRangeSpec,
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> bool:
    """Evaluate RFC 4791 §9.9 property-level time-range overlap (`DATE-TIME` 0s, `DATE` +P1D)."""
    if prop_value is None:
        return False
    s_utc = prop_value.resolve_utc(default_tz, tz_map)
    if not prop_value.is_date:
        return _after_start(tr.start, s_utc, inclusive=True) and _before_end(
            tr.end, s_utc, inclusive=False
        )
    e_utc = prop_value.shift(timedelta(days=1)).resolve_utc(default_tz, tz_map)
    return _after_start(tr.start, e_utc, inclusive=False) and _before_end(
        tr.end, s_utc, inclusive=False
    )


def oracle_effective_end_overlaps(
    end_utc: datetime | None,
    is_date: bool,
    date_end_utc: datetime | None,
    tr: TimeRangeSpec,
) -> bool:
    """Evaluate RFC 4791 §9.9 property-level time-range overlap on a pre-computed end instant."""
    if end_utc is None:
        return False
    if is_date:
        assert date_end_utc is not None
        return _after_start(tr.start, date_end_utc, inclusive=False) and _before_end(
            tr.end, end_utc, inclusive=False
        )
    return _after_start(tr.start, end_utc, inclusive=True) and _before_end(
        tr.end, end_utc, inclusive=False
    )


def _ascii_casemap_bytes(value: str) -> bytes:
    """RFC 4790 i;ascii-casemap: fold ASCII A-Z (0x41-0x5A) only, leaving UTF-8 bytes >= 0x80 intact."""
    return bytes(b + 32 if 0x41 <= b <= 0x5A else b for b in value.encode("utf-8"))


def oracle_text_match(
    value: str,
    needle: str,
    collation: str | None,
    negate_condition: bool,
) -> bool:
    """Evaluate RFC 4791 §7.5 / §9.7.5 substring text-match using RFC 4790 byte semantics."""
    eff_coll = "i;ascii-casemap" if collation is None else collation
    if eff_coll == "i;octet":
        matched = needle.encode("utf-8") in value.encode("utf-8")
    elif eff_coll in ("i;ascii-casemap", "default"):
        matched = _ascii_casemap_bytes(needle) in _ascii_casemap_bytes(value)
    else:
        raise ValueError(f"Unsupported collation: {eff_coll!r}")
    return (not matched) if negate_condition else matched


def oracle_prop_text_match(
    prop_values: Sequence[str],
    needle: str,
    collation: str | None,
    negate_condition: bool,
) -> bool:
    """RFC 4791 §9.7.2: property must exist and at least one instance must match."""
    return any(
        oracle_text_match(val, needle, collation, negate_condition)
        for val in prop_values
    )


def oracle_param_text_match(
    attendees: Sequence[AttendeeSpec],
    param_name: Literal["CN", "MEMBER"],
    needle: str,
    collation: str | None,
    negate_condition: bool,
) -> bool:
    """RFC 4791 §9.7.3: parameter must exist and at least one parameter value must match."""
    for att in attendees:
        values: tuple[str, ...] = (
            ()
            if param_name == "CN" and att.cn is None
            else (
                (att.cn,) if param_name == "CN" and att.cn is not None else att.members
            )
        )
        if any(
            oracle_text_match(val, needle, collation, negate_condition)
            for val in values
        ):
            return True
    return False


def _append_dt_tzid(target: set[str], dt: DtSpec | None) -> None:
    if dt is not None and dt.tzid is not None and dt.tzid != "UTC":
        target.add(dt.tzid)


def _append_optional_dt_prop(lines: list[str], name: str, dt: DtSpec | None) -> None:
    if dt is not None:
        lines.append(dt.format_prop(name))


def _append_recurrence_lines(
    lines: list[str], tzids: set[str], rec: RecurrenceSpec | None
) -> None:
    if rec is None:
        return
    for d in (*rec.rdates, *rec.exdates):
        _append_dt_tzid(tzids, d)
    if rec.override_tzid and rec.override_tzid != "UTC":
        tzids.add(rec.override_tzid)
    lines.append(f"RRULE:FREQ={rec.freq};INTERVAL={rec.interval};COUNT={rec.count}")
    lines.extend(rd.format_prop("RDATE") for rd in rec.rdates)
    lines.extend(ex.format_prop("EXDATE") for ex in rec.exdates)


def _format_alarms(alarms: Sequence[AlarmSpec]) -> list[str]:
    lines: list[str] = []
    for alarm in alarms:
        lines.extend(["BEGIN:VALARM", "ACTION:DISPLAY", "DESCRIPTION:Reminder"])
        if alarm.trigger_abs is not None:
            lines.append(f"TRIGGER;VALUE=DATE-TIME:{format_utc(alarm.trigger_abs)}")
        else:
            assert alarm.trigger_rel is not None
            rel_param = ";RELATED=END" if alarm.related == "END" else ""
            lines.append(f"TRIGGER{rel_param}:{format_duration(alarm.trigger_rel)}")
        if alarm.repeat > 0:
            lines.append(f"REPEAT:{alarm.repeat}")
        if alarm.repeat_duration is not None:
            lines.append(f"DURATION:{format_duration(alarm.repeat_duration)}")
        lines.append("END:VALARM")
    return lines


def _append_text_props(
    lines: list[str],
    comments: Sequence[str],
    attendees: Sequence[AttendeeSpec],
) -> None:
    lines.extend(f"COMMENT:{c}" for c in comments)
    for idx, att in enumerate(attendees):
        params: list[str] = []
        if att.cn is not None:
            params.append(f'CN="{att.cn}"')
        if att.members:
            joined = ",".join(f'"{m}"' for m in att.members)
            params.append(f"MEMBER={joined}")
        param_str = (";" + ";".join(params)) if params else ""
        lines.append(f"ATTENDEE{param_str}:mailto:u{idx}@example.com")


def _append_override_if_any(
    lines: list[str],
    kind: Literal["VEVENT", "VTODO", "VJOURNAL"],
    uid: str,
    dtstamp: datetime,
    master_start: DtSpec | None,
    rec: RecurrenceSpec | None,
    master_dtend: DtSpec | None,
    master_due: DtSpec | None,
    duration: DurationSpec | None,
    alarms: Sequence[AlarmSpec],
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> None:
    if master_start is None or rec is None:
        return
    _, override = expand_starts(master_start, rec, default_tz, tz_map)
    if override is None:
        return
    anchor, moved = override
    lines.extend(
        [
            f"BEGIN:{kind}",
            f"UID:{uid}",
            f"DTSTAMP:{format_utc(dtstamp)}",
            anchor.format_prop("RECURRENCE-ID"),
            moved.format_prop("DTSTART"),
        ]
    )
    if master_dtend is not None:
        lines.append(
            _shifted_wire_dt(
                master_dtend, master_start, moved, default_tz, tz_map
            ).format_prop("DTEND")
        )
    if master_due is not None:
        lines.append(
            _shifted_wire_dt(
                master_due, master_start, moved, default_tz, tz_map
            ).format_prop("DUE")
        )
    if duration is not None:
        lines.append(f"DURATION:{duration.format_ical(moved)}")
    lines.extend(_format_alarms(alarms))
    lines.append(f"END:{kind}")


def wrap_vcalendar(tzids: set[str], body_lines: Sequence[str]) -> str:
    """Wrap raw component lines and required `VTIMEZONE` blocks in a `VCALENDAR`."""
    header = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Spec//EN"]
    tz_text = "".join(_vtimezone_block_for(tzid) for tzid in sorted(tzids))
    return (
        "\r\n".join(header)
        + "\r\n"
        + tz_text
        + "\r\n".join(body_lines)
        + "\r\nEND:VCALENDAR\r\n"
    )


def event_body_lines(
    spec: EventSpec,
    tzids: set[str],
    default_tz: tzinfo,
    tz_map: Mapping[str, tzinfo],
) -> list[str]:
    """Serialize an `EventSpec` to raw component lines (and record needed TZIDs)."""
    for prop in (spec.dtstart, spec.dtend, spec.created, spec.last_modified):
        _append_dt_tzid(tzids, prop)
    lines = [
        "BEGIN:VEVENT",
        f"UID:{spec.uid}",
        f"DTSTAMP:{format_utc(spec.dtstamp)}",
        spec.dtstart.format_prop("DTSTART"),
    ]
    _append_optional_dt_prop(lines, "DTEND", spec.dtend)
    if spec.duration is not None:
        lines.append(f"DURATION:{spec.duration.format_ical(spec.dtstart)}")
    _append_optional_dt_prop(lines, "CREATED", spec.created)
    _append_optional_dt_prop(lines, "LAST-MODIFIED", spec.last_modified)
    _append_text_props(lines, spec.comments, spec.attendees)
    _append_recurrence_lines(lines, tzids, spec.recurrence)
    lines.extend(_format_alarms(spec.alarms))
    lines.append("END:VEVENT")
    _append_override_if_any(
        lines,
        "VEVENT",
        spec.uid,
        spec.dtstamp,
        spec.dtstart,
        spec.recurrence,
        spec.dtend,
        None,
        spec.duration,
        spec.alarms,
        default_tz,
        tz_map,
    )
    return lines


def serialize_event(
    spec: EventSpec, default_tz: tzinfo, tz_map: Mapping[str, tzinfo]
) -> str:
    """Serialize an `EventSpec` into RFC 5545 iCalendar text."""
    tzids: set[str] = set()
    return wrap_vcalendar(tzids, event_body_lines(spec, tzids, default_tz, tz_map))


def serialize_todo(
    spec: TodoSpec, default_tz: tzinfo, tz_map: Mapping[str, tzinfo]
) -> str:
    """Serialize a `TodoSpec` into RFC 5545 iCalendar text."""
    tzids: set[str] = set()
    for prop in (
        spec.dtstart,
        spec.due,
        spec.completed,
        spec.created,
        spec.last_modified,
    ):
        _append_dt_tzid(tzids, prop)
    lines = ["BEGIN:VTODO", f"UID:{spec.uid}", f"DTSTAMP:{format_utc(spec.dtstamp)}"]
    _append_optional_dt_prop(lines, "DTSTART", spec.dtstart)
    if spec.duration is not None:
        lines.append(f"DURATION:{spec.duration.format_ical(spec.dtstart)}")
    _append_optional_dt_prop(lines, "DUE", spec.due)
    _append_optional_dt_prop(lines, "COMPLETED", spec.completed)
    _append_optional_dt_prop(lines, "CREATED", spec.created)
    _append_optional_dt_prop(lines, "LAST-MODIFIED", spec.last_modified)
    _append_text_props(lines, spec.comments, spec.attendees)
    _append_recurrence_lines(lines, tzids, spec.recurrence)
    lines.extend(_format_alarms(spec.alarms))
    lines.append("END:VTODO")
    _append_override_if_any(
        lines,
        "VTODO",
        spec.uid,
        spec.dtstamp,
        spec.dtstart,
        spec.recurrence,
        None,
        spec.due,
        spec.duration,
        spec.alarms,
        default_tz,
        tz_map,
    )
    return wrap_vcalendar(tzids, lines)


def serialize_journal(
    spec: JournalSpec, default_tz: tzinfo, tz_map: Mapping[str, tzinfo]
) -> str:
    """Serialize a `JournalSpec` into RFC 5545 iCalendar text."""
    tzids: set[str] = set()
    _append_dt_tzid(tzids, spec.dtstart)
    lines = ["BEGIN:VJOURNAL", f"UID:{spec.uid}", f"DTSTAMP:{format_utc(spec.dtstamp)}"]
    _append_optional_dt_prop(lines, "DTSTART", spec.dtstart)
    _append_text_props(lines, spec.comments, spec.attendees)
    _append_recurrence_lines(lines, tzids, spec.recurrence)
    lines.append("END:VJOURNAL")
    _append_override_if_any(
        lines,
        "VJOURNAL",
        spec.uid,
        spec.dtstamp,
        spec.dtstart,
        spec.recurrence,
        None,
        None,
        None,
        (),
        default_tz,
        tz_map,
    )
    return wrap_vcalendar(tzids, lines)


def serialize_freebusy(spec: FreeBusySpec) -> str:
    """Serialize a `FreeBusySpec` into RFC 5545 iCalendar text."""
    lines = [
        "BEGIN:VFREEBUSY",
        f"UID:{spec.uid}",
        f"DTSTAMP:{format_utc(spec.dtstamp)}",
    ]
    if spec.dtstart is not None:
        lines.append(f"DTSTART:{format_utc(spec.dtstart)}")
    if spec.dtend is not None:
        lines.append(f"DTEND:{format_utc(spec.dtend)}")
    if spec.duration is not None:
        lines.append(f"DURATION:{format_duration(spec.duration)}")
    for period in spec.periods:
        fbtype_param = f";FBTYPE={period.fbtype}" if period.fbtype is not None else ""
        if period.end is not None:
            rhs = format_utc(period.end)
        else:
            assert period.duration is not None
            rhs = format_duration(period.duration)
        lines.append(f"FREEBUSY{fbtype_param}:{format_utc(period.start)}/{rhs}")
    lines.append("END:VFREEBUSY")
    return wrap_vcalendar(set(), lines)
