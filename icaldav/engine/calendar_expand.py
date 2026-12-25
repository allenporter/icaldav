"""RFC 4791 §9.6.5 `<CALDAV:expand>` recurrence expansion and UTC normalization."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ical.calendar import Calendar
from ical.event import Event
from ical.exceptions import CalendarError
from ical.journal import Journal
from ical.parsing.component import ParsedComponent
from ical.parsing.property import ParsedProperty, ParsedPropertyParameter
from ical.timeline import generic_timeline
from ical.todo import Todo
from ical.types.recur import RecurrenceId

from icaldav.engine.time_range import (
    MAX_DT,
    MAX_EXPANSION_RANGE,
    MIN_DT,
    ExpansionLimitError,
    TimeRange,
    journal_overlaps,
    needs_snapshot,
    parse_time_range,
    resolve_vtimezones,
    snapshot_component,
    to_micros,
    to_utc,
    todo_overlaps,
    with_override_exdates,
)
from icaldav.protocol import (
    ICAL_RANGE_THISANDFUTURE,
    ICalComponent,
    ICalParam,
    ICalProp,
)

MAX_EXPAND_INSTANCES = 50_000
"""Maximum total recurrence instances expanded across a single REPORT request."""


@dataclass
class ExpansionBudget:
    """Shared remaining recurrence-instance budget across one REPORT request."""

    remaining: int = field(default_factory=lambda: MAX_EXPAND_INSTANCES)

    def consume(self) -> None:
        """Decrement the remaining instance budget or raise `ExpansionLimitError`."""
        self.remaining -= 1
        if self.remaining < 0:
            raise ExpansionLimitError(
                f"Recurrence expansion exceeds limit of {MAX_EXPAND_INSTANCES} instances"
            )


_RECURRENCE_PROPS = frozenset(
    {ICalProp.RRULE, ICalProp.RDATE, ICalProp.EXDATE, ICalProp.EXRULE}
)
_UTC_CONVERT_PROPS = frozenset(
    {
        ICalProp.DTSTART,
        ICalProp.DTEND,
        ICalProp.DUE,
        ICalProp.RECURRENCE_ID,
        ICalProp.COMPLETED,
        ICalProp.CREATED,
        ICalProp.DTSTAMP,
        ICalProp.LAST_MODIFIED,
    }
)
COMP_LIST_ATTRS: dict[str, str] = {
    ICalComponent.VEVENT: "events",
    ICalComponent.VTODO: "todos",
    ICalComponent.VJOURNAL: "journal",
}
type RecurringItem = Event | Todo | Journal


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


def parse_ical_temporal(raw: str) -> date | datetime | None:
    """Parse an iCalendar DATE or DATE-TIME string, returning None if malformed or empty."""
    text = raw.strip()
    if not text:
        return None
    try:
        if "T" in text.upper():
            return datetime.fromisoformat(text)
        return date.fromisoformat(text)
    except ValueError:
        return None


def to_utc_clamped(val: date | datetime, default_tz: tzinfo) -> datetime:
    """Convert `val` to UTC, clamping boundary year 0001/9999 overflows."""
    try:
        return to_utc(val, default_tz)
    except OverflowError:
        return MIN_DT if val.year < 5000 else MAX_DT


def _date_day_bounds_utc(d: date, default_tz: tzinfo) -> tuple[datetime, datetime]:
    local_start = datetime(d.year, d.month, d.day, tzinfo=default_tz)
    try:
        start_utc = local_start.astimezone(UTC)
    except OverflowError:
        start_utc = MIN_DT
    try:
        end_utc = (local_start + timedelta(days=1)).astimezone(UTC)
    except OverflowError:
        end_utc = MAX_DT
    return start_utc, end_utc


def event_overlaps_window(
    event: Event, start_dt: datetime, end_dt: datetime, default_tz: tzinfo
) -> bool:
    """Evaluate RFC 4791 §9.9 time-range overlap for a single VEVENT instance."""
    if event.dtstart is None:
        return False
    dtstart_utc = to_utc_clamped(event.dtstart, default_tz)
    if event.dtend is not None:
        return (
            start_dt < to_utc_clamped(event.dtend, default_tz) and end_dt > dtstart_utc
        )
    if event.duration is not None and event.duration > timedelta(0):
        return (
            to_micros(start_dt - dtstart_utc) < to_micros(event.duration)
            and end_dt > dtstart_utc
        )
    if isinstance(event.dtstart, datetime):
        return start_dt <= dtstart_utc < end_dt
    d_start, d_end = _date_day_bounds_utc(event.dtstart, default_tz)
    return start_dt < d_end and end_dt > d_start


def todo_overlaps_safe(
    todo: Todo, start_dt: datetime, end_dt: datetime, default_tz: tzinfo
) -> bool:
    """Evaluate RFC 4791 §9.9 VTODO overlap guarding huge positive durations from overflow."""
    if todo.dtstart is not None and todo.due is None and todo.duration is not None:
        dtstart_utc = to_utc_clamped(todo.dtstart, default_tz)
        dur_us = to_micros(todo.duration)
        return to_micros(start_dt - dtstart_utc) <= dur_us and (
            end_dt > dtstart_utc or to_micros(end_dt - dtstart_utc) >= dur_us
        )
    try:
        return todo_overlaps(todo, start_dt, end_dt, default_tz)
    except OverflowError:
        return False


def item_overlaps_window(
    item: RecurringItem, start_dt: datetime, end_dt: datetime, default_tz: tzinfo
) -> bool:
    """Evaluate RFC 4791 §9.9 time-range overlap for an Event, Todo, or Journal instance."""
    try:
        if isinstance(item, Event):
            return event_overlaps_window(item, start_dt, end_dt, default_tz)
        if isinstance(item, Todo):
            return todo_overlaps_safe(item, start_dt, end_dt, default_tz)
        return journal_overlaps(item, start_dt, end_dt, default_tz)
    except OverflowError:
        return False


def padded_window(start_dt: datetime, end_dt: datetime) -> tuple[datetime, datetime]:
    """Return `[start_dt, end_dt]` padded by ±1s (clamped to `[MIN_DT, MAX_DT]`)."""
    # ical's overlapping() is strictly half-open; ±1s preserves VTODO boundary equality.
    w_start = start_dt - timedelta(seconds=1) if start_dt > MIN_DT else MIN_DT
    w_end = end_dt + timedelta(seconds=1) if end_dt < MAX_DT else MAX_DT
    return w_start, w_end


def has_range_this_and_future(raw_comp: ParsedComponent) -> bool:
    """Return True if `raw_comp` has a `RECURRENCE-ID;RANGE=THISANDFUTURE` parameter."""
    for prop in raw_comp.properties:
        if prop.name.upper() != ICalProp.RECURRENCE_ID:
            continue
        for param in prop.params or ():
            if param.name.upper() == ICalParam.RANGE and any(
                v.upper() == ICAL_RANGE_THISANDFUTURE for v in param.values
            ):
                return True
    return False


def _prop_tz(
    prop: ParsedProperty, vtimezones: dict[str, tzinfo], default_tz: tzinfo
) -> tzinfo:
    for param in prop.params or ():
        if param.name.upper() == ICalParam.TZID and param.values:
            tzid = str(param.values[0])
            # Match filter.py / ical native-TZID precedence so filter and expand agree.
            try:
                return ZoneInfo(tzid)
            except (ZoneInfoNotFoundError, ValueError):
                return vtimezones.get(tzid, default_tz)
    return default_tz


def _filter_params(
    params: Sequence[ParsedPropertyParameter] | None, drop: frozenset[str]
) -> list[ParsedPropertyParameter] | None:
    if not params:
        return None
    kept = [p for p in params if p.name.upper() not in drop]
    return kept or None


def _convert_prop_to_utc(
    prop: ParsedProperty,
    *,
    model_val: date | datetime | None,
    vtimezones: dict[str, tzinfo],
    default_tz: tzinfo,
    strip_range: bool,
) -> ParsedProperty:
    pname = prop.name.upper()
    drop_base = (
        frozenset({ICalParam.TZID, ICalParam.VALUE, ICalParam.RANGE})
        if strip_range and pname == ICalProp.RECURRENCE_ID
        else frozenset({ICalParam.TZID, ICalParam.VALUE})
    )
    if model_val is not None:
        return ParsedProperty(
            name=prop.name,
            value=_format_utc(to_utc_clamped(model_val, default_tz)),
            params=_filter_params(prop.params, drop_base),
        )
    has_tzid = any(p.name.upper() == ICalParam.TZID for p in (prop.params or ()))
    if pname not in _UTC_CONVERT_PROPS and not has_tzid:
        return prop
    tz = _prop_tz(prop, vtimezones, default_tz)
    parsed = parse_ical_temporal(prop.value)
    if parsed is None:
        return ParsedProperty(
            name=prop.name,
            value=prop.value,
            params=_filter_params(prop.params, frozenset({ICalParam.TZID})),
        )
    return ParsedProperty(
        name=prop.name,
        value=_format_utc(to_utc_clamped(parsed, tz)),
        params=_filter_params(prop.params, drop_base),
    )


def _model_temporal_map(
    item: RecurringItem | None,
) -> dict[str, date | datetime | None]:
    if item is None:
        return {}
    mapping: dict[str, date | datetime | None] = {
        ICalProp.DTSTART: item.dtstart,
        ICalProp.DTSTAMP: item.dtstamp,
        ICalProp.CREATED: item.created,
        ICalProp.LAST_MODIFIED: item.last_modified,
    }
    if item.recurrence_id is not None:
        try:
            mapping[ICalProp.RECURRENCE_ID] = RecurrenceId.to_value(item.recurrence_id)
        except ValueError:
            mapping[ICalProp.RECURRENCE_ID] = None
    if isinstance(item, Event):
        mapping[ICalProp.DTEND] = item.dtend
    elif isinstance(item, Todo):
        mapping[ICalProp.DUE] = item.due
        mapping[ICalProp.COMPLETED] = item.completed
    return mapping


def _normalize_expanded_component(
    comp: ParsedComponent,
    item: RecurringItem | None,
    vtimezones: dict[str, tzinfo],
    default_tz: tzinfo,
) -> ParsedComponent:
    """Strip recurrence rules and convert date/zoned date-time properties to UTC."""
    temporal_map = _model_temporal_map(item)
    props: list[ParsedProperty] = []
    for prop in comp.properties:
        pname = prop.name.upper()
        if pname in _RECURRENCE_PROPS:
            continue
        props.append(
            _convert_prop_to_utc(
                prop,
                model_val=temporal_map.get(pname),
                vtimezones=vtimezones,
                default_tz=default_tz,
                strip_range=True,
            )
        )
    if (
        isinstance(item, Event)
        and item.dtstart is not None
        and not isinstance(item.dtstart, datetime)
        and item.dtend is None
        and item.duration is None
    ):
        _, day_end_utc = _date_day_bounds_utc(item.dtstart, default_tz)
        props.append(
            ParsedProperty(name=ICalProp.DTEND, value=_format_utc(day_end_utc))
        )
    sub_comps = [
        _normalize_expanded_component(sub, None, vtimezones, default_tz)
        for sub in comp.components
        if sub.name.upper() != ICalComponent.VTIMEZONE
    ]
    return ParsedComponent(name=comp.name, properties=props, components=sub_comps)


def _merge_x_metadata(encoded: ParsedComponent, source: ParsedComponent) -> None:
    """Preserve `X-*` subcomponents and `X-*` parameters dropped by `ical` model validation."""
    encoded.components.extend(
        sub for sub in source.components if sub.name.upper().startswith("X-")
    )
    source_by_name: dict[str, list[ParsedProperty]] = {}
    for prop in source.properties:
        source_by_name.setdefault(prop.name.upper(), []).append(prop)
    seen: dict[str, int] = {}
    for prop in encoded.properties:
        pname = prop.name.upper()
        idx = seen.get(pname, 0)
        seen[pname] = idx + 1
        candidates = source_by_name.get(pname)
        if not candidates or idx >= len(candidates):
            continue
        x_params = [
            p for p in (candidates[idx].params or ()) if p.name.upper().startswith("X-")
        ]
        if not x_params:
            continue
        existing_names = {p.name.upper() for p in (prop.params or ())}
        missing = [p for p in x_params if p.name.upper() not in existing_names]
        if missing:
            prop.params = [*(prop.params or ()), *missing]


def _pick_source_raw(
    inst: RecurringItem,
    master_raw: ParsedComponent | None,
    override_by_rid: dict[datetime, ParsedComponent],
    future_overrides: list[tuple[datetime, ParsedComponent]],
    default_tz: tzinfo,
) -> ParsedComponent | None:
    if inst.recurrence_id is not None:
        try:
            rid_key = to_utc_clamped(
                RecurrenceId.to_value(inst.recurrence_id), default_tz
            )
            if rid_key in override_by_rid:
                return override_by_rid[rid_key]
            for anchor_utc, raw_ov in reversed(future_overrides):
                if rid_key >= anchor_utc:
                    return raw_ov
        except ValueError:
            pass
    return master_raw


def _index_group_sources(
    group: Sequence[tuple[ParsedComponent, RecurringItem]], default_tz: tzinfo
) -> tuple[
    ParsedComponent | None,
    dict[datetime, ParsedComponent],
    list[tuple[datetime, ParsedComponent]],
]:
    master_raw: ParsedComponent | None = None
    override_by_rid: dict[datetime, ParsedComponent] = {}
    future_overrides: list[tuple[datetime, ParsedComponent]] = []
    for raw_comp, item in group:
        if item.recurrence_id is None:
            master_raw = raw_comp
            continue
        try:
            rid_key = to_utc_clamped(
                RecurrenceId.to_value(item.recurrence_id), default_tz
            )
        except ValueError:
            continue
        override_by_rid[rid_key] = raw_comp
        if has_range_this_and_future(raw_comp):
            future_overrides.append((rid_key, raw_comp))
    future_overrides.sort(key=lambda entry: entry[0])
    return master_raw, override_by_rid, future_overrides


def _is_excluded_standalone(item: RecurringItem, default_tz: tzinfo) -> bool:
    if item.dtstart is None or not item.exdate:
        return False
    start_utc = to_utc_clamped(item.dtstart, default_tz)
    return any(to_utc_clamped(ex, default_tz) == start_utc for ex in item.exdate)


def _expand_dated_items(
    comp_name: str,
    dated_items: Sequence[RecurringItem],
    master_raw: ParsedComponent | None,
    override_by_rid: dict[datetime, ParsedComponent],
    future_overrides: list[tuple[datetime, ParsedComponent]],
    start_dt: datetime,
    end_dt: datetime,
    vtimezones: dict[str, tzinfo],
    default_tz: tzinfo,
    budget: ExpansionBudget,
) -> list[ParsedComponent]:
    out: list[ParsedComponent] = []
    w_start, w_end = padded_window(start_dt, end_dt)
    try:
        timeline_iter = iter(
            generic_timeline(list(dated_items), default_tz).overlapping(w_start, w_end)
        )
        for inst in timeline_iter:
            budget.consume()
            if not item_overlaps_window(inst, start_dt, end_dt, default_tz):
                continue
            encoded = inst.__encode_component__(comp_name)
            source = _pick_source_raw(
                inst, master_raw, override_by_rid, future_overrides, default_tz
            )
            if source is not None:
                _merge_x_metadata(encoded, source)
            out.append(
                _normalize_expanded_component(encoded, inst, vtimezones, default_tz)
            )
    except ExpansionLimitError:
        raise
    except (OverflowError, ValueError):
        return out
    return out


def _prepare_dated_items(
    group: Sequence[tuple[ParsedComponent, RecurringItem]], default_tz: tzinfo
) -> list[RecurringItem]:
    all_todos = [item for _, item in group if isinstance(item, Todo)]
    dated: list[RecurringItem] = []
    for _, item in group:
        if isinstance(item, Todo) and item.dtstart is None:
            continue
        # Inject undated VTODO override anchors onto recurring masters so they are not re-emitted.
        if (
            isinstance(item, Todo)
            and item.recurrence_id is None
            and (item.rrule is not None or item.rdate)
        ):
            dated.append(with_override_exdates(item, all_todos, default_tz))
        else:
            dated.append(item)
    return dated


def _expand_group(
    comp_name: str,
    group: Sequence[tuple[ParsedComponent, RecurringItem]],
    start_dt: datetime,
    end_dt: datetime,
    vtimezones: dict[str, tzinfo],
    default_tz: tzinfo,
    budget: ExpansionBudget,
) -> list[ParsedComponent]:
    has_recur = any(
        item.rrule is not None or bool(item.rdate) or item.recurrence_id is not None
        for _, item in group
    )
    if not has_recur:
        return [
            _normalize_expanded_component(raw_comp, item, vtimezones, default_tz)
            for raw_comp, item in group
            if not _is_excluded_standalone(item, default_tz)
            and item_overlaps_window(item, start_dt, end_dt, default_tz)
        ]

    master_raw, override_by_rid, future_overrides = _index_group_sources(
        group, default_tz
    )
    out = [
        _normalize_expanded_component(raw_comp, item, vtimezones, default_tz)
        for raw_comp, item in group
        if isinstance(item, Todo)
        and item.dtstart is None
        and item_overlaps_window(item, start_dt, end_dt, default_tz)
    ]
    dated_items = _prepare_dated_items(group, default_tz)
    if dated_items:
        out.extend(
            _expand_dated_items(
                comp_name,
                dated_items,
                master_raw,
                override_by_rid,
                future_overrides,
                start_dt,
                end_dt,
                vtimezones,
                default_tz,
                budget,
            )
        )
    return out


def _group_components(
    root_comp: ParsedComponent, calendar: Calendar
) -> dict[str, list[list[tuple[ParsedComponent, RecurringItem]]]] | None:
    """Group paired `(raw_comp, model)` entries by `(comp_name, uid)` preserving order."""
    grouped: dict[str, list[list[tuple[ParsedComponent, RecurringItem]]]] = {}
    for comp_name, attr in COMP_LIST_ATTRS.items():
        raw_comps = [c for c in root_comp.components if c.name.upper() == comp_name]
        models: Sequence[RecurringItem] = getattr(calendar, attr)
        if len(raw_comps) != len(models):
            return None
        by_uid: dict[str, list[tuple[ParsedComponent, RecurringItem]]] = {}
        buckets: list[list[tuple[ParsedComponent, RecurringItem]]] = []
        for raw_comp, item in zip(raw_comps, models, strict=True):
            uid = item.uid
            if uid is None:
                buckets.append([(raw_comp, item)])
                continue
            if uid not in by_uid:
                by_uid[uid] = []
                buckets.append(by_uid[uid])
            by_uid[uid].append((raw_comp, item))
        grouped[comp_name] = buckets
    return grouped


def _collect_expanded_components(
    root_comp: ParsedComponent,
    grouped: dict[str, list[list[tuple[ParsedComponent, RecurringItem]]]],
    start_dt: datetime,
    end_dt: datetime,
    vtimezones: dict[str, tzinfo],
    default_tz: tzinfo,
    budget: ExpansionBudget,
) -> list[ParsedComponent]:
    new_components: list[ParsedComponent] = []
    emitted_types: set[str] = set()
    for comp in root_comp.components:
        cname = comp.name.upper()
        if cname == ICalComponent.VTIMEZONE:
            continue
        if cname in COMP_LIST_ATTRS:
            if cname in emitted_types:
                continue
            emitted_types.add(cname)
            for group in grouped[cname]:
                new_components.extend(
                    _expand_group(
                        cname, group, start_dt, end_dt, vtimezones, default_tz, budget
                    )
                )
        elif cname == ICalComponent.VFREEBUSY:
            new_components.append(comp)
        else:
            new_components.append(
                _normalize_expanded_component(comp, None, vtimezones, default_tz)
            )
    return new_components


def apply_expand(
    root_comp: ParsedComponent,
    time_range: TimeRange,
    default_tz: tzinfo,
    budget: ExpansionBudget,
) -> ParsedComponent:
    """Expand recurring components in `root_comp` within `time_range` and normalize to UTC."""
    start_dt, end_dt = parse_time_range(
        time_range, require_both=True, max_span=MAX_EXPANSION_RANGE
    )
    vtimezones = resolve_vtimezones(root_comp)
    source = snapshot_component(root_comp) if needs_snapshot(root_comp) else root_comp
    try:
        calendar = Calendar.model_validate(source.as_dict())
    except (CalendarError, ValueError):
        return root_comp
    grouped = _group_components(root_comp, calendar)
    if grouped is None:
        return root_comp
    return ParsedComponent(
        name=root_comp.name,
        properties=list(root_comp.properties),
        components=_collect_expanded_components(
            root_comp, grouped, start_dt, end_dt, vtimezones, default_tz, budget
        ),
    )
