"""RFC 4791 §9.6.6 `<CALDAV:limit-recurrence-set>` override filtering."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date, datetime, timedelta, tzinfo

from ical.calendar_stream import IcsCalendarStream
from ical.event import Event
from ical.exceptions import CalendarError
from ical.parsing.component import ParsedComponent
from ical.timeline import generic_timeline
from ical.todo import Todo
from ical.types.duration import Duration
from ical.types.period import Period
from ical.types.recur import RecurrenceId

from icaldav.engine.calendar_expand import (
    COMP_LIST_ATTRS,
    ExpansionBudget,
)
from icaldav.engine.duration import (
    MAX_DT,
    check_pre_window_recurrence,
    is_this_and_future,
    pad_time_window,
)
from icaldav.engine.recurrence_overlap import (
    RecurringItem,
    item_overlaps_window,
    to_utc_clamped,
)
from icaldav.engine.time_range import (
    MAX_EXPANSION_RANGE,
    ExpansionLimitError,
    TimeRange,
    parse_time_range,
)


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

    # Delegate RANGE=THISANDFUTURE slicing, DST wall-clock shifting, and nominal-day
    # lookback to ical's native generic_timeline across both original and shifted slots.
    w_start, w_end = pad_time_window(start_dt, end_dt, timedelta(seconds=1))
    # Backward-shifted THISANDFUTURE overrides scan master occurrences up to w_start + |shift|.
    back_shift = orig_utc - cur_utc
    override_cutoff = (
        (w_start + back_shift if MAX_DT - w_start > back_shift else MAX_DT)
        if back_shift > timedelta(0)
        else w_start
    )
    for items, check_rid, pre_cutoff in (
        ([master], False, w_start),
        ([master, override], True, override_cutoff),
    ):
        try:
            check_pre_window_recurrence(items, pre_cutoff, default_tz)
            for inst in generic_timeline(items, default_tz).overlapping(w_start, w_end):
                budget.consume()
                if not item_overlaps_window(inst, start_dt, end_dt, default_tz):
                    continue
                anchor = (
                    RecurrenceId.to_value(inst.recurrence_id)
                    if check_rid and inst.recurrence_id is not None
                    else (None if check_rid else inst.dtstart)
                )
                if (
                    anchor is not None
                    and to_utc_clamped(anchor, default_tz) >= orig_utc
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
    if is_this_and_future(override):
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
