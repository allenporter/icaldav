"""RFC 4791 §9.6.6 `<CALDAV:limit-recurrence-set>` override filtering."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date, datetime, timedelta, tzinfo

from ical.calendar_stream import IcsCalendarStream
from ical.event import Event
from ical.exceptions import CalendarError
from ical.journal import Journal
from ical.parsing.component import ParsedComponent
from ical.timeline import generic_timeline
from ical.todo import Todo
from ical.types.duration import Duration
from ical.types.period import Period
from ical.types.recur import RecurrenceId

from icaldav.engine.calendar_expand import (
    COMP_LIST_ATTRS,
    ExpansionBudget,
    has_range_this_and_future,
)
from icaldav.engine.duration import (
    check_pre_window_recurrence,
    pad_time_window,
)
from icaldav.engine.recurrence_overlap import (
    RecurringItem,
    item_overlaps_window,
    to_utc_clamped,
)
from icaldav.engine.time_range import (
    MAX_DT_US,
    MAX_EXPANSION_RANGE,
    MIN_DT,
    ExpansionLimitError,
    TimeRange,
    parse_time_range,
    to_micros,
)


def _model_duration(ref: RecurringItem, default_tz: tzinfo) -> timedelta | None:
    if isinstance(ref, Event):
        if ref.duration is not None:
            return ref.duration
        if ref.dtstart is not None and ref.dtend is not None:
            return to_utc_clamped(ref.dtend, default_tz) - to_utc_clamped(
                ref.dtstart, default_tz
            )
    elif isinstance(ref, Todo):
        if ref.duration is not None:
            return ref.duration
        if ref.dtstart is not None and ref.due is not None:
            return to_utc_clamped(ref.due, default_tz) - to_utc_clamped(
                ref.dtstart, default_tz
            )
    return None


def _pair_slot_duration(
    base_start: date | datetime,
    base_end: date | datetime,
    orig_start: date | datetime,
    default_tz: tzinfo,
) -> tuple[date | datetime | None, timedelta | None]:
    # Preserve nominal calendar-day spans for VALUE=DATE pairs across DST.
    if (
        not isinstance(base_start, datetime)
        and not isinstance(base_end, datetime)
        and not isinstance(orig_start, datetime)
    ):
        day_span = (base_end - base_start).days
        try:
            return orig_start + timedelta(days=day_span), None
        except OverflowError:
            return None, Duration(nominal_days=day_span)
    delta = to_utc_clamped(base_end, default_tz) - to_utc_clamped(
        base_start, default_tz
    )
    return None, delta


def _original_slot_duration(
    master: RecurringItem | None,
    override: RecurringItem,
    orig_start: date | datetime,
    default_tz: tzinfo,
) -> tuple[date | datetime | None, timedelta | None]:
    """Compute `(explicit_end, duration)` for an override's original slot."""
    if master is not None:
        orig_utc = to_utc_clamped(orig_start, default_tz)
        for rdate in master.rdate:
            if (
                isinstance(rdate, Period)
                and to_utc_clamped(rdate.start, default_tz) == orig_utc
            ):
                try:
                    return rdate.end_value_in(default_tz), None
                except OverflowError:
                    return rdate.end_value, None
    ref = master if master is not None else override
    if not isinstance(ref, (Event, Todo)):
        return None, None
    if ref.duration is not None:
        return None, ref.duration
    end_val = ref.dtend if isinstance(ref, Event) else ref.due
    if ref.dtstart is not None and end_val is not None:
        return _pair_slot_duration(ref.dtstart, end_val, orig_start, default_tz)
    return None, None


def _original_slot_overlaps(
    master: RecurringItem | None,
    override: RecurringItem,
    orig_start: date | datetime,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    explicit_end, duration = _original_slot_duration(
        master, override, orig_start, default_tz
    )
    if isinstance(override, Event):
        updates: dict[str, object] = {
            "dtstart": orig_start,
            "dtend": explicit_end,
            "duration": duration,
        }
    elif isinstance(override, Todo):
        updates = {"dtstart": orig_start, "due": explicit_end, "duration": duration}
    else:
        updates = {"dtstart": orig_start}
    return item_overlaps_window(
        override.model_copy(update=updates),
        start_dt,
        end_dt,
        default_tz,
    )


def _effective_duration(ref: RecurringItem, default_tz: tzinfo) -> timedelta:
    dur = _model_duration(ref, default_tz)
    if dur is not None:
        return dur
    if (
        isinstance(ref, (Event, Journal))
        and ref.dtstart is not None
        and not isinstance(ref.dtstart, datetime)
    ):
        return timedelta(days=1)
    return timedelta(0)


def _min_base_duration(master: RecurringItem, default_tz: tzinfo) -> timedelta:
    """Return shortest duration among `master` and any `RDATE;VALUE=PERIOD` entries."""
    best = _effective_duration(master, default_tz)
    for rdate in master.rdate:
        if not isinstance(rdate, Period):
            continue
        p_dur = (
            to_utc_clamped(rdate.end, default_tz)
            - to_utc_clamped(rdate.start, default_tz)
            if rdate.end is not None
            else (rdate.duration or timedelta(0))
        )
        if p_dur < best:
            best = p_dur
    return best


def _shift_occurrence_start(
    inst_orig: date | datetime,
    override_dtstart: date | datetime | None,
    shift: timedelta,
    day_shift: int | None,
    default_tz: tzinfo,
) -> date | datetime:
    if (
        day_shift is not None
        and isinstance(inst_orig, date)
        and not isinstance(inst_orig, datetime)
    ):
        clamped_ord = max(
            date.min.toordinal(),
            min(date.max.toordinal(), inst_orig.toordinal() + day_shift),
        )
        return date.fromordinal(clamped_ord)
    base = to_utc_clamped(inst_orig, default_tz)
    shifted_us = to_micros(base - MIN_DT) + to_micros(shift)
    shifted_utc = MIN_DT + timedelta(microseconds=max(0, min(MAX_DT_US, shifted_us)))
    # Preserve the override's TZID or floating semantics so nominal DURATION (e.g. P1D) uses local days.
    if isinstance(override_dtstart, datetime):
        try:
            if override_dtstart.tzinfo is not None:
                return shifted_utc.astimezone(override_dtstart.tzinfo)
            return shifted_utc.astimezone(default_tz).replace(tzinfo=None)
        except OverflowError:
            return shifted_utc
    return shifted_utc


def _clamp_shifted_window(
    start_dt: datetime,
    end_dt: datetime,
    shift: timedelta,
    extra_back: timedelta,
    extra_fwd: timedelta,
) -> tuple[datetime, datetime] | None:
    shift_us = to_micros(shift)
    s_us = max(
        0,
        min(
            MAX_DT_US,
            to_micros(start_dt - MIN_DT) - shift_us - to_micros(extra_back),
        ),
    )
    e_us = max(
        0,
        min(
            MAX_DT_US,
            to_micros(end_dt - MIN_DT) - shift_us + to_micros(extra_fwd),
        ),
    )
    if e_us <= s_us:
        return None
    return pad_time_window(
        MIN_DT + timedelta(microseconds=s_us),
        MIN_DT + timedelta(microseconds=e_us),
        timedelta(seconds=1),
    )


def _occurrence_matches_future_override(
    master: RecurringItem,
    override: RecurringItem,
    inst_orig: date | datetime,
    orig_utc: datetime,
    shift: timedelta,
    day_shift: int | None,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    if to_utc_clamped(inst_orig, default_tz) < orig_utc:
        return False
    if _original_slot_overlaps(
        master,
        override,
        inst_orig,
        start_dt,
        end_dt,
        default_tz,
    ):
        return True
    shifted_start = _shift_occurrence_start(
        inst_orig, override.dtstart, shift, day_shift, default_tz
    )
    return _original_slot_overlaps(
        None,
        override,
        shifted_start,
        start_dt,
        end_dt,
        default_tz,
    )


def _has_nominal_duration(item: RecurringItem) -> bool:
    """Return True if `item` (or a Period RDATE on it) carries nominal calendar days."""
    if (
        isinstance(item, (Event, Todo))
        and isinstance(item.duration, Duration)
        and item.duration.nominal_days != 0
    ):
        return True
    return any(
        isinstance(r, Period)
        and isinstance(r.duration, Duration)
        and r.duration.nominal_days != 0
        for r in item.rdate
    )


def _this_and_future_impacts(
    master: RecurringItem | None,
    override: RecurringItem,
    orig_start: date | datetime,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    budget: ExpansionBudget,
) -> bool:
    orig_utc = to_utc_clamped(orig_start, default_tz)
    cur_utc = (
        to_utc_clamped(override.dtstart, default_tz)
        if override.dtstart is not None
        else orig_utc
    )
    if master is None or (master.rrule is None and not master.rdate):
        return min(orig_utc, cur_utc) < end_dt

    # Preserve calendar-day deltas for all-day VALUE=DATE overrides across DST transitions.
    is_date_shift = (
        isinstance(orig_start, date)
        and not isinstance(orig_start, datetime)
        and override.dtstart is not None
        and not isinstance(override.dtstart, datetime)
    )
    day_shift = (override.dtstart - orig_start).days if is_date_shift else None
    shift = cur_utc - orig_utc
    extra_back = max(
        timedelta(0),
        _effective_duration(override, default_tz)
        - _min_base_duration(master, default_tz),
    )
    window_shift = timedelta(days=day_shift) if day_shift is not None else shift
    # Nominal-day durations (P1D/P1W) on either master or override can differ from
    # timedelta(days=N) by ±1h..2h across DST transitions.
    dst_margin = (
        timedelta(days=1)
        if day_shift is not None
        or _has_nominal_duration(master)
        or _has_nominal_duration(override)
        else timedelta(0)
    )
    window_back = extra_back + dst_margin
    windows = [pad_time_window(start_dt, end_dt, timedelta(seconds=1))]
    if (
        window_shift != timedelta(0)
        or window_back > timedelta(0)
        or dst_margin > timedelta(0)
    ) and (
        shifted := _clamp_shifted_window(
            start_dt, end_dt, window_shift, window_back, dst_margin
        )
    ):
        windows.append(shifted)

    # Check both replaced original slots and shifted/resized override slots.
    for w_start, w_end in windows:
        try:
            check_pre_window_recurrence([master], w_start, default_tz)
            for inst in generic_timeline([master], default_tz).overlapping(
                w_start, w_end
            ):
                budget.consume()
                if inst.dtstart is not None and _occurrence_matches_future_override(
                    master,
                    override,
                    inst.dtstart,
                    orig_utc,
                    shift,
                    day_shift,
                    start_dt,
                    end_dt,
                    default_tz,
                ):
                    return True
        except ExpansionLimitError:
            raise
        except (OverflowError, ValueError):
            continue
    return False


def _override_impacts_range(
    raw_comp: ParsedComponent,
    master: RecurringItem | None,
    override: RecurringItem,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    budget: ExpansionBudget,
) -> bool:
    if item_overlaps_window(override, start_dt, end_dt, default_tz):
        return True
    assert override.recurrence_id is not None
    try:
        orig_start = RecurrenceId.to_value(override.recurrence_id)
    except ValueError:
        return True
    if _original_slot_overlaps(
        master,
        override,
        orig_start,
        start_dt,
        end_dt,
        default_tz,
    ):
        return True
    if has_range_this_and_future(raw_comp):
        return _this_and_future_impacts(
            master,
            override,
            orig_start,
            start_dt,
            end_dt,
            default_tz,
            budget,
        )
    return False


def apply_limit_recurrence_set(
    ics_data: str,
    root_comp: ParsedComponent,
    time_range: TimeRange,
    default_tz: tzinfo,
    budget: ExpansionBudget,
) -> ParsedComponent:
    """Keep master components and only RECURRENCE-ID overrides impacting `time_range`."""
    start_dt, end_dt = parse_time_range(
        time_range, require_both=True, max_span=MAX_EXPANSION_RANGE
    )
    try:
        calendar = IcsCalendarStream.calendar_from_ics(ics_data)
    except (CalendarError, ValueError):
        return root_comp

    keep_ids: set[int] = set()
    for comp_name, attr in COMP_LIST_ATTRS.items():
        raw_comps = [c for c in root_comp.components if c.name.upper() == comp_name]
        models: Sequence[RecurringItem] = getattr(calendar, attr)
        if len(raw_comps) != len(models):
            keep_ids.update(id(c) for c in raw_comps)
            continue
        masters_by_uid: dict[str, RecurringItem] = {
            item.uid: item
            for item in models
            if item.recurrence_id is None and item.uid is not None
        }
        for raw_comp, item in zip(raw_comps, models, strict=True):
            if item.recurrence_id is None:
                keep_ids.add(id(raw_comp))
                continue
            master = masters_by_uid.get(item.uid) if item.uid is not None else None
            if _override_impacts_range(
                raw_comp,
                master,
                item,
                start_dt,
                end_dt,
                default_tz,
                budget,
            ):
                keep_ids.add(id(raw_comp))

    kept_components = [
        comp
        for comp in root_comp.components
        if comp.name.upper() not in COMP_LIST_ATTRS or id(comp) in keep_ids
    ]
    return ParsedComponent(
        name=root_comp.name,
        properties=list(root_comp.properties),
        components=kept_components,
    )
