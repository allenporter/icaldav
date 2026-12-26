"""Clean-room brute-force reference oracle for RFC 4791 §7.10 VFREEBUSY calculation.

Zero `icaldav` or `ical` imports: uses only Python stdlib types and computes
expected busy intervals via explicit calendar-day stepping and a
coordinate-compressed endpoint sweep (structurally asymmetric from `ical`'s
timeline iterator and sorted interval merge).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta, tzinfo
from typing import Literal
from zoneinfo import ZoneInfo

TimeKind = Literal["utc", "tzid", "floating", "date"]
FbType = Literal["BUSY", "BUSY-TENTATIVE", "BUSY-UNAVAILABLE"]
InputFbType = Literal["FREE", "BUSY", "BUSY-TENTATIVE", "BUSY-UNAVAILABLE"]
FreqKind = Literal["DAILY", "WEEKLY"]

WEEKDAYS = ("MO", "TU", "WE", "TH", "FR", "SA", "SU")
_WEEKDAY_TO_INDEX = {code: idx for idx, code in enumerate(WEEKDAYS)}

_ZONES: dict[str, tzinfo] = {
    "UTC": UTC,
    "America/New_York": ZoneInfo("America/New_York"),
    "Europe/London": ZoneInfo("Europe/London"),
    "Asia/Tokyo": ZoneInfo("Asia/Tokyo"),
}
SUPPORTED_TZ_NAMES: tuple[str, ...] = tuple(_ZONES)


def resolve_tz(tz_name: str) -> tzinfo:
    """Return the stdlib tzinfo for a supported oracle timezone name."""
    return _ZONES[tz_name]


@dataclass(frozen=True)
class TimeSpec:
    """Typed representation of an iCalendar DATE or DATE-TIME value.

    For `kind` in `("utc", "tzid", "floating")`, `value` is a naive `datetime`
    interpreted in UTC, `tz_name`, or `default_tz` respectively.
    """

    kind: TimeKind
    value: datetime | date
    tz_name: str | None = None

    def to_utc(self, default_tz: tzinfo) -> datetime:
        """Convert this value to an aware UTC datetime using `default_tz` for floating/DATE."""
        if self.kind == "date":
            assert isinstance(self.value, date) and not isinstance(self.value, datetime)
            return datetime(
                self.value.year, self.value.month, self.value.day, tzinfo=default_tz
            ).astimezone(UTC)
        assert isinstance(self.value, datetime)
        if self.kind == "utc":
            return self.value.replace(tzinfo=UTC)
        if self.kind == "tzid":
            assert self.tz_name is not None
            return self.value.replace(tzinfo=resolve_tz(self.tz_name)).astimezone(UTC)
        return self.value.replace(tzinfo=default_tz).astimezone(UTC)

    def shift_to_date(self, target_date: date, default_tz: tzinfo) -> datetime:
        """Place this anchor's local wall-clock time on `target_date` and convert to UTC."""
        if self.kind == "date":
            return datetime(
                target_date.year, target_date.month, target_date.day, tzinfo=default_tz
            ).astimezone(UTC)
        assert isinstance(self.value, datetime)
        wall = time(self.value.hour, self.value.minute, self.value.second)
        local_dt = datetime.combine(target_date, wall)
        if self.kind == "utc":
            return local_dt.replace(tzinfo=UTC)
        if self.kind == "tzid":
            assert self.tz_name is not None
            return local_dt.replace(tzinfo=resolve_tz(self.tz_name)).astimezone(UTC)
        return local_dt.replace(tzinfo=default_tz).astimezone(UTC)

    def add_duration_utc(
        self,
        anchor_date: date,
        duration_days: int,
        duration_seconds: int,
        default_tz: tzinfo,
    ) -> datetime:
        """Compute end UTC datetime for `duration_days` nominal days plus elapsed seconds."""
        if duration_days and self.kind in ("date", "tzid", "floating"):
            end_date = anchor_date + timedelta(days=duration_days)
            base_utc = self.shift_to_date(end_date, default_tz)
            return base_utc + timedelta(seconds=duration_seconds)
        start_utc = self.shift_to_date(anchor_date, default_tz)
        return start_utc + timedelta(days=duration_days, seconds=duration_seconds)

    def local_anchor_date(self) -> date:
        """Return the calendar date in this value's own local (or UTC) frame."""
        if isinstance(self.value, datetime):
            return self.value.date()
        return self.value


@dataclass(frozen=True)
class RRuleSpec:
    """Subset of RFC 5545 RRULE supported by the clean-room free-busy oracle."""

    freq: FreqKind
    interval: int = 1
    byday: tuple[str, ...] = ()
    count: int | None = None
    until_utc: datetime | None = None
    until_local: datetime | None = None
    until_date: date | None = None


@dataclass(frozen=True)
class EventSpec:
    """Abstract VEVENT specification for clean-room free-busy evaluation."""

    uid: str
    dtstart: TimeSpec
    dtend: TimeSpec | None = None
    duration_days: int | None = None
    duration_seconds: int | None = None
    transp: str | None = None
    status: str | None = None
    rrule: RRuleSpec | None = None
    rdates: tuple[TimeSpec, ...] = ()
    exdates: tuple[TimeSpec, ...] = ()
    recurrence_id: TimeSpec | None = None


@dataclass(frozen=True)
class FreeBusyPeriodSpec:
    """Single period inside a VFREEBUSY component's FREEBUSY property."""

    start: TimeSpec
    end: TimeSpec | None = None
    duration_seconds: int | None = None
    fbtype: InputFbType | None = None


@dataclass(frozen=True)
class FreeBusyComponentSpec:
    """Abstract VFREEBUSY component specification."""

    uid: str
    periods: tuple[FreeBusyPeriodSpec, ...]
    dtstart: TimeSpec | None = None
    dtend: TimeSpec | None = None


@dataclass(frozen=True)
class NoiseComponentSpec:
    """Non-free-busy component (VTODO or VJOURNAL) that RFC 4791 §7.10 ignores."""

    kind: Literal["VTODO", "VJOURNAL"]
    uid: str
    dtstart: TimeSpec
    end: TimeSpec | None = None


@dataclass(frozen=True)
class ResourceSpec:
    """Abstract calendar object resource containing one or more components."""

    events: tuple[EventSpec, ...] = ()
    freebusy: tuple[FreeBusyComponentSpec, ...] = ()
    noise: tuple[NoiseComponentSpec, ...] = ()
    include_vtimezone_for: tuple[str, ...] = ()


@dataclass(frozen=True)
class CollectionGroupSpec:
    """A collection's resources paired with its CALDAV:calendar-timezone name."""

    default_tz_name: str
    resources: tuple[ResourceSpec, ...]


def event_fbtype(transp: str | None, status: str | None) -> FbType | None:
    """Map VEVENT TRANSP and STATUS to FBTYPE per RFC 4791 §7.10 (None means FREE).

    CONFIRMED (and any fallback value) maps to "BUSY"; RFC 5545 §3.8.1.11
    restricts VEVENT STATUS to TENTATIVE, CONFIRMED, and CANCELLED.
    """
    effective_transp = (transp or "OPAQUE").upper()
    if effective_transp == "TRANSPARENT":
        return None
    effective_status = (status or "CONFIRMED").upper()
    if effective_status == "CANCELLED":
        return None
    if effective_status == "TENTATIVE":
        return "BUSY-TENTATIVE"
    return "BUSY"


def _resolve_end_utc(
    event: EventSpec,
    start_spec: TimeSpec,
    anchor_date: date,
    start_utc: datetime,
    default_tz: tzinfo,
) -> datetime:
    """Compute the end UTC datetime for an occurrence starting at `(start_spec, anchor_date)`."""
    if event.dtend is not None:
        if event.dtstart.kind == "date" and event.dtend.kind == "date":
            span_days = (
                event.dtend.local_anchor_date() - event.dtstart.local_anchor_date()
            ).days
            return start_spec.add_duration_utc(anchor_date, span_days, 0, default_tz)
        orig_delta = event.dtend.to_utc(default_tz) - event.dtstart.to_utc(default_tz)
        return start_utc + orig_delta
    if event.duration_days is not None or event.duration_seconds is not None:
        if event.dtstart.kind != start_spec.kind:
            orig_end = event.dtstart.add_duration_utc(
                event.dtstart.local_anchor_date(),
                event.duration_days or 0,
                event.duration_seconds or 0,
                default_tz,
            )
            return start_utc + (orig_end - event.dtstart.to_utc(default_tz))
        return start_spec.add_duration_utc(
            anchor_date,
            event.duration_days or 0,
            event.duration_seconds or 0,
            default_tz,
        )
    if event.dtstart.kind == "date":
        return start_spec.add_duration_utc(anchor_date, 1, 0, default_tz)
    return start_utc


def _event_span_utc(
    event: EventSpec,
    anchor_date: date | None,
    default_tz: tzinfo,
) -> tuple[datetime, datetime]:
    """Compute `[start_utc, end_utc]` for either a single event or one expanded instance."""
    resolved_date = (
        event.dtstart.local_anchor_date() if anchor_date is None else anchor_date
    )
    start_utc = event.dtstart.shift_to_date(resolved_date, default_tz)
    end_utc = _resolve_end_utc(
        event, event.dtstart, resolved_date, start_utc, default_tz
    )
    return start_utc, end_utc


def _rrule_matches_date(
    current: date,
    anchor_date: date,
    anchor_week_start: date,
    allowed_weekdays: frozenset[int],
    rrule: RRuleSpec,
) -> bool:
    if rrule.freq == "DAILY":
        return (current - anchor_date).days % rrule.interval == 0
    week_idx = (current - anchor_week_start).days // 7
    return week_idx % rrule.interval == 0 and current.weekday() in allowed_weekdays


def _rrule_exceeds_until(
    master: EventSpec,
    rrule: RRuleSpec,
    current: date,
    occ_utc: datetime,
) -> bool:
    if rrule.until_utc is not None and occ_utc > rrule.until_utc:
        return True
    if rrule.until_local is not None:
        assert isinstance(master.dtstart.value, datetime)
        wall = time(
            master.dtstart.value.hour,
            master.dtstart.value.minute,
            master.dtstart.value.second,
        )
        return datetime.combine(current, wall) > rrule.until_local
    return False


def _expand_rrule_dates(
    master: EventSpec,
    rrule: RRuleSpec,
    default_tz: tzinfo,
    win_end: datetime,
) -> list[tuple[date, datetime]]:
    """Brute-force step calendar days from DTSTART to generate `(local_date, start_utc)` slots."""
    anchor_date = master.dtstart.local_anchor_date()
    anchor_week_start = anchor_date - timedelta(days=anchor_date.weekday())
    allowed_weekdays = (
        frozenset(_WEEKDAY_TO_INDEX[d] for d in rrule.byday)
        if rrule.byday
        else frozenset({anchor_date.weekday()})
    )
    # Give a 2-day margin past win_end so DST shifts and long events cannot stop early.
    stop_after = win_end + timedelta(days=2)
    slots: list[tuple[date, datetime]] = []
    current = anchor_date

    while (current - anchor_date).days <= 4000:
        if rrule.count is not None and len(slots) >= rrule.count:
            break
        if rrule.until_date is not None and current > rrule.until_date:
            break
        if _rrule_matches_date(
            current, anchor_date, anchor_week_start, allowed_weekdays, rrule
        ):
            occ_utc = master.dtstart.shift_to_date(current, default_tz)
            if (
                _rrule_exceeds_until(master, rrule, current, occ_utc)
                or occ_utc > stop_after
            ):
                break
            slots.append((current, occ_utc))
        current += timedelta(days=1)

    return slots


def _expand_recurring_master(
    ev: EventSpec,
    overridden_utcs: set[datetime],
    default_tz: tzinfo,
    win_end: datetime,
) -> list[tuple[datetime, datetime]]:
    exdate_utcs = {ex.to_utc(default_tz) for ex in ev.exdates}
    seen_starts: set[datetime] = set()
    candidate_spans: list[tuple[datetime, datetime]] = []

    if ev.rrule is not None:
        for local_d, start_utc in _expand_rrule_dates(
            ev, ev.rrule, default_tz, win_end
        ):
            if start_utc not in seen_starts:
                seen_starts.add(start_utc)
                _, end_utc = _event_span_utc(ev, local_d, default_tz)
                candidate_spans.append((start_utc, end_utc))
    else:
        start_utc, end_utc = _event_span_utc(ev, None, default_tz)
        seen_starts.add(start_utc)
        candidate_spans.append((start_utc, end_utc))

    for rdate in ev.rdates:
        r_utc = rdate.to_utc(default_tz)
        if r_utc not in seen_starts:
            seen_starts.add(r_utc)
            end_utc = _resolve_end_utc(
                ev, rdate, rdate.local_anchor_date(), r_utc, default_tz
            )
            candidate_spans.append((r_utc, end_utc))

    return [
        (start_utc, end_utc)
        for start_utc, end_utc in candidate_spans
        if start_utc not in exdate_utcs and start_utc not in overridden_utcs
    ]


def _collect_event_instances(
    events: Sequence[EventSpec],
    default_tz: tzinfo,
    win_end: datetime,
) -> list[tuple[FbType, datetime, datetime]]:
    """Expand masters, apply EXDATEs and RECURRENCE-ID overrides, and emit raw busy spans."""
    overrides_by_uid: dict[str, set[datetime]] = {}
    for ev in events:
        if ev.recurrence_id is not None:
            overrides_by_uid.setdefault(ev.uid, set()).add(
                ev.recurrence_id.to_utc(default_tz)
            )

    emitted: list[tuple[FbType, datetime, datetime]] = []
    for ev in events:
        fbtype = event_fbtype(ev.transp, ev.status)
        if fbtype is None:
            continue
        if ev.recurrence_id is not None or (ev.rrule is None and not ev.rdates):
            start_utc, end_utc = _event_span_utc(ev, None, default_tz)
            emitted.append((fbtype, start_utc, end_utc))
            continue
        for start_utc, end_utc in _expand_recurring_master(
            ev, overrides_by_uid.get(ev.uid, set()), default_tz, win_end
        ):
            emitted.append((fbtype, start_utc, end_utc))
    return emitted


def _collect_vfreebusy_spans(
    components: Sequence[FreeBusyComponentSpec],
    default_tz: tzinfo,
) -> list[tuple[FbType, datetime, datetime]]:
    """Emit raw non-FREE spans from VFREEBUSY components."""
    emitted: list[tuple[FbType, datetime, datetime]] = []
    for comp in components:
        for period in comp.periods:
            fbtype: InputFbType = period.fbtype or "BUSY"
            if fbtype == "FREE":
                continue
            start_utc = period.start.to_utc(default_tz)
            if period.end is not None:
                end_utc = period.end.to_utc(default_tz)
            elif period.duration_seconds is not None:
                end_utc = start_utc + timedelta(seconds=period.duration_seconds)
            else:
                continue
            emitted.append((fbtype, start_utc, end_utc))
    return emitted


def sweep_coalesce(
    intervals: Sequence[tuple[datetime, datetime]],
    win_start: datetime,
    win_end: datetime,
) -> list[tuple[datetime, datetime]]:
    """Clamp intervals to `[win_start, win_end)` and union via endpoint sweep.

    Uses coordinate compression over all boundary timestamps rather than sorted
    interval merging so coalescing logic is structurally independent of production.
    """
    clipped = [
        (max(s, win_start), min(e, win_end))
        for s, e in intervals
        if min(e, win_end) > max(s, win_start)
    ]
    if not clipped:
        return []
    points = sorted({pt for pair in clipped for pt in pair})
    merged: list[tuple[datetime, datetime]] = []
    run_start: datetime | None = None
    run_end: datetime | None = None
    for idx in range(len(points)):
        if idx < len(points) - 1:
            seg_start, seg_end = points[idx], points[idx + 1]
            if any(s <= seg_start and seg_end <= e for s, e in clipped):
                run_start = seg_start if run_start is None else run_start
                run_end = seg_end
                continue
        if run_start is not None and run_end is not None:
            merged.append((run_start, run_end))
            run_start = None
            run_end = None
    return merged


def format_utc(dt: datetime) -> str:
    """Format an aware datetime as an RFC 5545 UTC DATE-TIME string."""
    return dt.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


def evaluate_expected_busy(
    groups: Sequence[CollectionGroupSpec],
    win_start: datetime,
    win_end: datetime,
) -> list[dict[str, str]]:
    """Compute canonical coalesced `expected_busy` dicts for `I-FREEBUSY-001`."""
    if win_end <= win_start:
        raise ValueError("win_end must be greater than win_start")
    buckets: dict[FbType, list[tuple[datetime, datetime]]] = {}
    for group in groups:
        default_tz = resolve_tz(group.default_tz_name)
        for resource in group.resources:
            for fbtype, start_utc, end_utc in _collect_event_instances(
                resource.events, default_tz, win_end
            ):
                buckets.setdefault(fbtype, []).append((start_utc, end_utc))
            for fbtype, start_utc, end_utc in _collect_vfreebusy_spans(
                resource.freebusy, default_tz
            ):
                buckets.setdefault(fbtype, []).append((start_utc, end_utc))

    results: list[tuple[datetime, datetime, FbType]] = []
    for fbtype, raw_intervals in buckets.items():
        for start_utc, end_utc in sweep_coalesce(raw_intervals, win_start, win_end):
            results.append((start_utc, end_utc, fbtype))
    results.sort(key=lambda item: (item[0], item[1], item[2]))
    return [
        {"fbtype": fbtype, "start": format_utc(s), "end": format_utc(e)}
        for s, e, fbtype in results
    ]
