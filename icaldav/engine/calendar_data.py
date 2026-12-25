"""RFC 4791 §7.6 / §9.6 partial retrieval for `CALDAV:calendar-data`."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ical.calendar import Calendar
from ical.event import Event
from ical.exceptions import CalendarError
from ical.journal import Journal
from ical.parsing.component import ParsedComponent, encode_content, parse_content
from ical.parsing.property import ParsedProperty, ParsedPropertyParameter
from ical.timeline import generic_timeline
from ical.timezone import IcsTimezoneInfo, Timezone
from ical.todo import Todo
from ical.types.duration import DurationEncoder
from ical.types.period import Period
from ical.types.recur import RecurrenceId

from icaldav.engine.filter import (
    _MAX_DT,
    _MAX_DT_US,
    _MIN_DT,
    MAX_EXPANSION_RANGE,
    ExpansionLimitError,
    TimeRange,
    _journal_overlaps,
    _needs_snapshot,
    _snapshot_component,
    _to_micros,
    _todo_overlaps,
    _with_override_exdates,
    parse_time_range,
    to_utc,
)

MAX_EXPAND_INSTANCES = 50_000
"""Maximum total recurrence instances expanded across a single REPORT request."""


@dataclass
class ExpansionBudget:
    """Shared remaining recurrence-instance budget across one REPORT request."""

    remaining: int = MAX_EXPAND_INSTANCES

    def consume(self) -> None:
        """Decrement the remaining instance budget or raise `ExpansionLimitError`."""
        self.remaining -= 1
        if self.remaining < 0:
            raise ExpansionLimitError(
                f"Recurrence expansion exceeds limit of {MAX_EXPAND_INSTANCES} instances"
            )


_RECURRENCE_PROPS = frozenset({"RRULE", "RDATE", "EXDATE", "EXRULE"})
_UTC_CONVERT_PROPS = frozenset(
    {
        "DTSTART",
        "DTEND",
        "DUE",
        "RECURRENCE-ID",
        "COMPLETED",
        "CREATED",
        "DTSTAMP",
        "LAST-MODIFIED",
    }
)
_COMP_LIST_ATTRS: dict[str, str] = {
    "VEVENT": "events",
    "VTODO": "todos",
    "VJOURNAL": "journal",
}
type _RecurringItem = Event | Todo | Journal


@dataclass(frozen=True)
class CalendarPropSpec:
    """Requested calendar property inside `<CALDAV:comp>` (RFC 4791 §9.6.4)."""

    name: str
    novalue: bool = False


@dataclass(frozen=True)
class CalendarCompSpec:
    """Requested calendar component subtree inside `<CALDAV:calendar-data>` (RFC 4791 §9.6.1)."""

    name: str
    all_prop: bool = False
    props: tuple[CalendarPropSpec, ...] = ()
    all_comp: bool = False
    comps: tuple[CalendarCompSpec, ...] = ()

    @property
    def is_empty(self) -> bool:
        """Return True when no property or sub-component constraints are specified."""
        return (
            not self.all_prop
            and not self.props
            and not self.all_comp
            and not self.comps
        )


@dataclass(frozen=True)
class CalendarDataSpec:
    """Partial-retrieval directives inside `<CALDAV:calendar-data>` (RFC 4791 §9.6)."""

    comp: CalendarCompSpec | None = None
    expand: TimeRange | None = None
    limit_recurrence_set: TimeRange | None = None
    limit_freebusy_set: TimeRange | None = None

    @property
    def is_empty(self) -> bool:
        """Return True when the full calendar object resource should be returned verbatim."""
        return (
            self.comp is None
            and self.expand is None
            and self.limit_recurrence_set is None
            and self.limit_freebusy_set is None
        )

    @property
    def needs_timezone(self) -> bool:
        """Return True when temporal evaluation may resolve floating or DATE values."""
        return (
            self.expand is not None
            or self.limit_recurrence_set is not None
            or self.limit_freebusy_set is not None
        )


def validate_calendar_data_spec(
    spec: CalendarDataSpec | None,
    *,
    max_span: timedelta | None = MAX_EXPANSION_RANGE,
) -> None:
    """Validate UTC time-range attributes on `<C:expand>`, `<C:limit-recurrence-set>`, and `<C:limit-freebusy-set>`.

    Raises:
        ExpansionLimitError: If `<C:expand>` exceeds `max_span`.
        ValueError: If any required `start`/`end` attribute is missing, malformed, or `end <= start`.
    """
    if spec is None:
        return
    if spec.expand is not None:
        parse_time_range(spec.expand, require_both=True, max_span=max_span)
    if spec.limit_recurrence_set is not None:
        parse_time_range(spec.limit_recurrence_set, require_both=True)
    if spec.limit_freebusy_set is not None:
        parse_time_range(spec.limit_freebusy_set, require_both=True)


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


def _parse_ical_temporal(raw: str, tz: tzinfo) -> date | datetime | None:
    text = raw.strip()
    if not text:
        return None
    try:
        if "T" in text.upper():
            return datetime.fromisoformat(text)
        return date.fromisoformat(text)
    except ValueError:
        return None


def _to_utc_clamped(val: date | datetime, default_tz: tzinfo) -> datetime:
    """Convert `val` to UTC, clamping boundary year 0001/9999 overflows."""
    try:
        return to_utc(val, default_tz)
    except OverflowError:
        return _MIN_DT if val.year < 5000 else _MAX_DT


def _date_day_bounds_utc(d: date, default_tz: tzinfo) -> tuple[datetime, datetime]:
    local_start = datetime(d.year, d.month, d.day, tzinfo=default_tz)
    try:
        start_utc = local_start.astimezone(UTC)
    except OverflowError:
        start_utc = _MIN_DT
    try:
        end_utc = (local_start + timedelta(days=1)).astimezone(UTC)
    except OverflowError:
        end_utc = _MAX_DT
    return start_utc, end_utc


def _event_overlaps_window(
    event: Event, start_dt: datetime, end_dt: datetime, default_tz: tzinfo
) -> bool:
    """Evaluate RFC 4791 §9.9 time-range overlap for a single VEVENT instance."""
    if event.dtstart is None:
        return False
    dtstart_utc = _to_utc_clamped(event.dtstart, default_tz)
    if event.dtend is not None:
        return (
            start_dt < _to_utc_clamped(event.dtend, default_tz) and end_dt > dtstart_utc
        )
    if event.duration is not None and event.duration > timedelta(0):
        return (
            _to_micros(start_dt - dtstart_utc) < _to_micros(event.duration)
            and end_dt > dtstart_utc
        )
    if isinstance(event.dtstart, datetime):
        return start_dt <= dtstart_utc < end_dt
    d_start, d_end = _date_day_bounds_utc(event.dtstart, default_tz)
    return start_dt < d_end and end_dt > d_start


def _todo_overlaps_safe(
    todo: Todo, start_dt: datetime, end_dt: datetime, default_tz: tzinfo
) -> bool:
    """Evaluate RFC 4791 §9.9 VTODO overlap guarding huge positive durations from overflow."""
    if todo.dtstart is not None and todo.due is None and todo.duration is not None:
        dtstart_utc = _to_utc_clamped(todo.dtstart, default_tz)
        dur_us = _to_micros(todo.duration)
        return _to_micros(start_dt - dtstart_utc) <= dur_us and (
            end_dt > dtstart_utc or _to_micros(end_dt - dtstart_utc) >= dur_us
        )
    try:
        return _todo_overlaps(todo, start_dt, end_dt, default_tz)
    except OverflowError:
        return False


def _item_overlaps_window(
    item: _RecurringItem, start_dt: datetime, end_dt: datetime, default_tz: tzinfo
) -> bool:
    try:
        if isinstance(item, Event):
            return _event_overlaps_window(item, start_dt, end_dt, default_tz)
        if isinstance(item, Todo):
            return _todo_overlaps_safe(item, start_dt, end_dt, default_tz)
        return _journal_overlaps(item, start_dt, end_dt, default_tz)
    except OverflowError:
        return False


def _padded_window(start_dt: datetime, end_dt: datetime) -> tuple[datetime, datetime]:
    # ical's overlapping() is strictly half-open; ±1s preserves VTODO boundary equality.
    w_start = start_dt - timedelta(seconds=1) if start_dt > _MIN_DT else _MIN_DT
    w_end = end_dt + timedelta(seconds=1) if end_dt < _MAX_DT else _MAX_DT
    return w_start, w_end


def _resolve_vtimezones(vcal: ParsedComponent) -> dict[str, tzinfo]:
    tzinfos: dict[str, tzinfo] = {}
    for comp in vcal.components:
        if comp.name.upper() != "VTIMEZONE":
            continue
        try:
            tz = Timezone.model_validate(comp.as_dict())
        except (CalendarError, ValueError):
            continue
        tzinfos[tz.tz_id] = IcsTimezoneInfo.from_timezone(tz)
    return tzinfos


def _prop_tz(
    prop: ParsedProperty, vtimezones: dict[str, tzinfo], default_tz: tzinfo
) -> tzinfo:
    for param in prop.params or ():
        if param.name.upper() == "TZID" and param.values:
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
        frozenset({"TZID", "VALUE", "RANGE"})
        if strip_range and pname == "RECURRENCE-ID"
        else frozenset({"TZID", "VALUE"})
    )
    if model_val is not None:
        return ParsedProperty(
            name=prop.name,
            value=_format_utc(_to_utc_clamped(model_val, default_tz)),
            params=_filter_params(prop.params, drop_base),
        )
    has_tzid = any(p.name.upper() == "TZID" for p in (prop.params or ()))
    if pname not in _UTC_CONVERT_PROPS and not has_tzid:
        return prop
    tz = _prop_tz(prop, vtimezones, default_tz)
    parsed = _parse_ical_temporal(prop.value, tz)
    if parsed is None:
        return ParsedProperty(
            name=prop.name,
            value=prop.value,
            params=_filter_params(prop.params, frozenset({"TZID"})),
        )
    return ParsedProperty(
        name=prop.name,
        value=_format_utc(_to_utc_clamped(parsed, tz)),
        params=_filter_params(prop.params, drop_base),
    )


def _model_temporal_map(
    item: _RecurringItem | None,
) -> dict[str, date | datetime | None]:
    if item is None:
        return {}
    mapping: dict[str, date | datetime | None] = {
        "DTSTART": item.dtstart,
        "DTSTAMP": item.dtstamp,
        "CREATED": item.created,
        "LAST-MODIFIED": item.last_modified,
    }
    if item.recurrence_id is not None:
        try:
            mapping["RECURRENCE-ID"] = RecurrenceId.to_value(item.recurrence_id)
        except ValueError:
            mapping["RECURRENCE-ID"] = None
    if isinstance(item, Event):
        mapping["DTEND"] = item.dtend
    elif isinstance(item, Todo):
        mapping["DUE"] = item.due
        mapping["COMPLETED"] = item.completed
    return mapping


def _normalize_expanded_component(
    comp: ParsedComponent,
    item: _RecurringItem | None,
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
        props.append(ParsedProperty(name="DTEND", value=_format_utc(day_end_utc)))
    sub_comps = [
        _normalize_expanded_component(sub, None, vtimezones, default_tz)
        for sub in comp.components
        if sub.name.upper() != "VTIMEZONE"
    ]
    return ParsedComponent(name=comp.name, properties=props, components=sub_comps)


def _has_range_this_and_future(raw_comp: ParsedComponent) -> bool:
    for prop in raw_comp.properties:
        if prop.name.upper() != "RECURRENCE-ID":
            continue
        for param in prop.params or ():
            if param.name.upper() == "RANGE" and any(
                v.upper() == "THISANDFUTURE" for v in param.values
            ):
                return True
    return False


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
    inst: _RecurringItem,
    master_raw: ParsedComponent | None,
    override_by_rid: dict[datetime, ParsedComponent],
    future_overrides: list[tuple[datetime, ParsedComponent]],
    default_tz: tzinfo,
) -> ParsedComponent | None:
    if inst.recurrence_id is not None:
        try:
            rid_key = _to_utc_clamped(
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
    group: Sequence[tuple[ParsedComponent, _RecurringItem]], default_tz: tzinfo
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
            rid_key = _to_utc_clamped(
                RecurrenceId.to_value(item.recurrence_id), default_tz
            )
        except ValueError:
            continue
        override_by_rid[rid_key] = raw_comp
        if _has_range_this_and_future(raw_comp):
            future_overrides.append((rid_key, raw_comp))
    future_overrides.sort(key=lambda entry: entry[0])
    return master_raw, override_by_rid, future_overrides


def _is_excluded_standalone(item: _RecurringItem, default_tz: tzinfo) -> bool:
    if item.dtstart is None or not item.exdate:
        return False
    start_utc = _to_utc_clamped(item.dtstart, default_tz)
    return any(_to_utc_clamped(ex, default_tz) == start_utc for ex in item.exdate)


def _expand_dated_items(
    comp_name: str,
    dated_items: Sequence[_RecurringItem],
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
    w_start, w_end = _padded_window(start_dt, end_dt)
    try:
        timeline_iter = iter(
            generic_timeline(list(dated_items), default_tz).overlapping(w_start, w_end)
        )
        for inst in timeline_iter:
            budget.consume()
            if not _item_overlaps_window(inst, start_dt, end_dt, default_tz):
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
    group: Sequence[tuple[ParsedComponent, _RecurringItem]], default_tz: tzinfo
) -> list[_RecurringItem]:
    all_todos = [item for _, item in group if isinstance(item, Todo)]
    dated: list[_RecurringItem] = []
    for _, item in group:
        if isinstance(item, Todo) and item.dtstart is None:
            continue
        # Inject undated VTODO override anchors onto recurring masters so they are not re-emitted.
        if (
            isinstance(item, Todo)
            and item.recurrence_id is None
            and (item.rrule is not None or item.rdate)
        ):
            dated.append(_with_override_exdates(item, all_todos, default_tz))
        else:
            dated.append(item)
    return dated


def _expand_group(
    comp_name: str,
    group: Sequence[tuple[ParsedComponent, _RecurringItem]],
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
            and _item_overlaps_window(item, start_dt, end_dt, default_tz)
        ]

    master_raw, override_by_rid, future_overrides = _index_group_sources(
        group, default_tz
    )
    out = [
        _normalize_expanded_component(raw_comp, item, vtimezones, default_tz)
        for raw_comp, item in group
        if isinstance(item, Todo)
        and item.dtstart is None
        and _item_overlaps_window(item, start_dt, end_dt, default_tz)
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
) -> dict[str, list[list[tuple[ParsedComponent, _RecurringItem]]]] | None:
    """Group paired `(raw_comp, model)` entries by `(comp_name, uid)` preserving order."""
    grouped: dict[str, list[list[tuple[ParsedComponent, _RecurringItem]]]] = {}
    for comp_name, attr in _COMP_LIST_ATTRS.items():
        raw_comps = [c for c in root_comp.components if c.name.upper() == comp_name]
        models: Sequence[_RecurringItem] = getattr(calendar, attr)
        if len(raw_comps) != len(models):
            return None
        by_uid: dict[str, list[tuple[ParsedComponent, _RecurringItem]]] = {}
        buckets: list[list[tuple[ParsedComponent, _RecurringItem]]] = []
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
    grouped: dict[str, list[list[tuple[ParsedComponent, _RecurringItem]]]],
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
        if cname == "VTIMEZONE":
            continue
        if cname in _COMP_LIST_ATTRS:
            if cname in emitted_types:
                continue
            emitted_types.add(cname)
            for group in grouped[cname]:
                new_components.extend(
                    _expand_group(
                        cname, group, start_dt, end_dt, vtimezones, default_tz, budget
                    )
                )
        elif cname == "VFREEBUSY":
            new_components.append(comp)
        else:
            new_components.append(
                _normalize_expanded_component(comp, None, vtimezones, default_tz)
            )
    return new_components


def _apply_expand(
    root_comp: ParsedComponent,
    time_range: TimeRange,
    default_tz: tzinfo,
    budget: ExpansionBudget,
) -> ParsedComponent:
    start_dt, end_dt = parse_time_range(
        time_range, require_both=True, max_span=MAX_EXPANSION_RANGE
    )
    vtimezones = _resolve_vtimezones(root_comp)
    source = _snapshot_component(root_comp) if _needs_snapshot(root_comp) else root_comp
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


def _model_duration(ref: _RecurringItem, default_tz: tzinfo) -> timedelta | None:
    if isinstance(ref, Event):
        if ref.duration is not None:
            return ref.duration
        if ref.dtstart is not None and ref.dtend is not None:
            return _to_utc_clamped(ref.dtend, default_tz) - _to_utc_clamped(
                ref.dtstart, default_tz
            )
    elif isinstance(ref, Todo):
        if ref.duration is not None:
            return ref.duration
        if ref.dtstart is not None and ref.due is not None:
            return _to_utc_clamped(ref.due, default_tz) - _to_utc_clamped(
                ref.dtstart, default_tz
            )
    return None


def _original_slot_duration(
    master: _RecurringItem | None,
    override: _RecurringItem,
    orig_start: date | datetime,
    default_tz: tzinfo,
) -> tuple[date | datetime | None, timedelta | None]:
    """Compute `(explicit_end, duration)` for an override's original recurrence slot."""
    if master is not None:
        orig_utc = _to_utc_clamped(orig_start, default_tz)
        for rdate in master.rdate:
            if (
                isinstance(rdate, Period)
                and _to_utc_clamped(rdate.start, default_tz) == orig_utc
            ):
                return rdate.end_value, None
    return None, _model_duration(master if master is not None else override, default_tz)


def _original_slot_overlaps(
    master: _RecurringItem | None,
    override: _RecurringItem,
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
        return _event_overlaps_window(
            override.model_copy(update=updates), start_dt, end_dt, default_tz
        )
    if isinstance(override, Todo):
        updates = {"dtstart": orig_start, "due": explicit_end, "duration": duration}
        return _todo_overlaps_safe(
            override.model_copy(update=updates), start_dt, end_dt, default_tz
        )
    try:
        return _journal_overlaps(
            override.model_copy(update={"dtstart": orig_start}),
            start_dt,
            end_dt,
            default_tz,
        )
    except OverflowError:
        return False


def _effective_duration(ref: _RecurringItem, default_tz: tzinfo) -> timedelta:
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


def _min_base_duration(master: _RecurringItem, default_tz: tzinfo) -> timedelta:
    """Return shortest duration among `master` and any `RDATE;VALUE=PERIOD` entries."""
    best = _effective_duration(master, default_tz)
    for rdate in master.rdate:
        if not isinstance(rdate, Period):
            continue
        p_dur = (
            _to_utc_clamped(rdate.end, default_tz)
            - _to_utc_clamped(rdate.start, default_tz)
            if rdate.end is not None
            else (rdate.duration or timedelta(0))
        )
        if p_dur < best:
            best = p_dur
    return best


def _shift_occurrence_start(
    inst_orig: date | datetime,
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
    base = (
        inst_orig
        if isinstance(inst_orig, datetime)
        else _to_utc_clamped(inst_orig, default_tz)
    )
    shifted_us = _to_micros(base - _MIN_DT) + _to_micros(shift)
    return _MIN_DT + timedelta(microseconds=max(0, min(_MAX_DT_US, shifted_us)))


def _clamp_shifted_window(
    start_dt: datetime,
    end_dt: datetime,
    shift: timedelta,
    extra_back: timedelta,
    extra_fwd: timedelta,
) -> tuple[datetime, datetime] | None:
    shift_us = _to_micros(shift)
    s_us = max(
        0,
        min(
            _MAX_DT_US,
            _to_micros(start_dt - _MIN_DT) - shift_us - _to_micros(extra_back),
        ),
    )
    e_us = max(
        0,
        min(
            _MAX_DT_US,
            _to_micros(end_dt - _MIN_DT) - shift_us + _to_micros(extra_fwd),
        ),
    )
    if e_us <= s_us:
        return None
    return _padded_window(
        _MIN_DT + timedelta(microseconds=s_us),
        _MIN_DT + timedelta(microseconds=e_us),
    )


def _occurrence_matches_future_override(
    master: _RecurringItem,
    override: _RecurringItem,
    inst_orig: date | datetime,
    orig_utc: datetime,
    shift: timedelta,
    day_shift: int | None,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
) -> bool:
    if _to_utc_clamped(inst_orig, default_tz) < orig_utc:
        return False
    if _original_slot_overlaps(
        master, override, inst_orig, start_dt, end_dt, default_tz
    ):
        return True
    shifted_start = _shift_occurrence_start(inst_orig, shift, day_shift, default_tz)
    return _original_slot_overlaps(
        override, override, shifted_start, start_dt, end_dt, default_tz
    )


def _this_and_future_impacts(
    master: _RecurringItem | None,
    override: _RecurringItem,
    orig_start: date | datetime,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    budget: ExpansionBudget,
) -> bool:
    orig_utc = _to_utc_clamped(orig_start, default_tz)
    cur_utc = (
        _to_utc_clamped(override.dtstart, default_tz)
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
    # Use calendar-day delta + ±1d DST margin for all-day shifts across fall-back/spring-forward.
    window_shift = timedelta(days=day_shift) if day_shift is not None else shift
    dst_margin = timedelta(days=1) if day_shift is not None else timedelta(0)
    window_back = extra_back + dst_margin
    windows = [_padded_window(start_dt, end_dt)]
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
    master: _RecurringItem | None,
    override: _RecurringItem,
    start_dt: datetime,
    end_dt: datetime,
    default_tz: tzinfo,
    budget: ExpansionBudget,
) -> bool:
    if _item_overlaps_window(override, start_dt, end_dt, default_tz):
        return True
    assert override.recurrence_id is not None
    try:
        orig_start = RecurrenceId.to_value(override.recurrence_id)
    except ValueError:
        return True
    if _original_slot_overlaps(
        master, override, orig_start, start_dt, end_dt, default_tz
    ):
        return True
    if _has_range_this_and_future(raw_comp):
        return _this_and_future_impacts(
            master, override, orig_start, start_dt, end_dt, default_tz, budget
        )
    return False


def _apply_limit_recurrence_set(
    root_comp: ParsedComponent,
    time_range: TimeRange,
    default_tz: tzinfo,
    budget: ExpansionBudget,
) -> ParsedComponent:
    start_dt, end_dt = parse_time_range(time_range, require_both=True)
    source = _snapshot_component(root_comp) if _needs_snapshot(root_comp) else root_comp
    try:
        calendar = Calendar.model_validate(source.as_dict())
    except (CalendarError, ValueError):
        return root_comp

    keep_ids: set[int] = set()
    for comp_name, attr in _COMP_LIST_ATTRS.items():
        raw_comps = [c for c in root_comp.components if c.name.upper() == comp_name]
        models: Sequence[_RecurringItem] = getattr(calendar, attr)
        if len(raw_comps) != len(models):
            keep_ids.update(id(c) for c in raw_comps)
            continue
        masters_by_uid: dict[str, _RecurringItem] = {
            item.uid: item
            for item in models
            if item.recurrence_id is None and item.uid is not None
        }
        for raw_comp, item in zip(raw_comps, models, strict=True):
            if item.recurrence_id is None or _override_impacts_range(
                raw_comp,
                masters_by_uid.get(item.uid) if item.uid is not None else None,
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
        if comp.name.upper() not in _COMP_LIST_ATTRS or id(comp) in keep_ids
    ]
    return ParsedComponent(
        name=root_comp.name,
        properties=list(root_comp.properties),
        components=kept_components,
    )


def _parse_utc_safe(raw: str, default_tz: tzinfo) -> datetime | None:
    parsed = _parse_ical_temporal(raw, default_tz)
    if parsed is None:
        return None
    try:
        return to_utc(parsed, default_tz)
    except OverflowError:
        return None


def _raw_period_overlaps(
    token: str, start_dt: datetime, end_dt: datetime, default_tz: tzinfo
) -> bool:
    parts = token.strip().split("/")
    if len(parts) != 2:
        return False
    p_start = _parse_utc_safe(parts[0], default_tz)
    if p_start is None or end_dt <= p_start:
        return False
    rhs = parts[1].strip()
    if rhs.upper().startswith(("P", "+P", "-P")):
        try:
            duration = DurationEncoder.__parse_property_value__(
                ParsedProperty(name="DURATION", value=rhs)
            )
        except ValueError:
            return False
        # Compare in integer microseconds so durations past year 9999 never overflow.
        return _to_micros(start_dt - p_start) < _to_micros(duration)
    p_end = _parse_utc_safe(rhs, default_tz)
    return p_end is not None and start_dt < p_end


def _filter_freebusy_component(
    comp: ParsedComponent, start_dt: datetime, end_dt: datetime, default_tz: tzinfo
) -> ParsedComponent:
    props: list[ParsedProperty] = []
    for prop in comp.properties:
        if prop.name.upper() != "FREEBUSY":
            props.append(prop)
            continue
        kept = [
            tok.strip()
            for tok in prop.value.split(",")
            if tok.strip() and _raw_period_overlaps(tok, start_dt, end_dt, default_tz)
        ]
        if kept:
            props.append(
                ParsedProperty(name=prop.name, value=",".join(kept), params=prop.params)
            )
    return ParsedComponent(
        name=comp.name, properties=props, components=list(comp.components)
    )


def _apply_limit_freebusy_set(
    root_comp: ParsedComponent, time_range: TimeRange, default_tz: tzinfo
) -> ParsedComponent:
    start_dt, end_dt = parse_time_range(time_range, require_both=True)
    components = [
        _filter_freebusy_component(comp, start_dt, end_dt, default_tz)
        if comp.name.upper() == "VFREEBUSY"
        else comp
        for comp in root_comp.components
    ]
    return ParsedComponent(
        name=root_comp.name,
        properties=list(root_comp.properties),
        components=components,
    )


def _project_component(
    comp: ParsedComponent, spec: CalendarCompSpec
) -> ParsedComponent:
    if spec.is_empty:
        return comp
    prop_rules = {p.name.upper(): p.novalue for p in spec.props}
    if spec.all_prop:
        props = list(comp.properties)
    else:
        props = [
            ParsedProperty(
                name=prop.name,
                value="" if prop_rules[prop.name.upper()] else prop.value,
                params=prop.params,
            )
            for prop in comp.properties
            if prop.name.upper() in prop_rules
        ]
    comp_rules = {c.name.upper(): c for c in spec.comps}
    if spec.all_comp:
        sub_comps = list(comp.components)
    else:
        sub_comps = [
            _project_component(child, comp_rules[child.name.upper()])
            for child in comp.components
            if child.name.upper() in comp_rules
        ]
    return ParsedComponent(name=comp.name, properties=props, components=sub_comps)


def _transform_root_component(
    root_comp: ParsedComponent,
    spec: CalendarDataSpec,
    default_tz: tzinfo,
    budget: ExpansionBudget,
) -> ParsedComponent | None:
    if spec.expand is not None:
        root_comp = _apply_expand(root_comp, spec.expand, default_tz, budget)
    elif spec.limit_recurrence_set is not None:
        root_comp = _apply_limit_recurrence_set(
            root_comp, spec.limit_recurrence_set, default_tz, budget
        )
    if spec.limit_freebusy_set is not None:
        root_comp = _apply_limit_freebusy_set(
            root_comp, spec.limit_freebusy_set, default_tz
        )
    if spec.comp is not None:
        if root_comp.name.upper() != spec.comp.name.upper():
            return None
        root_comp = _project_component(root_comp, spec.comp)
    return root_comp


def apply_calendar_data_spec(
    ics_data: str,
    spec: CalendarDataSpec | None,
    *,
    default_tz: tzinfo = UTC,
    budget: ExpansionBudget | None = None,
) -> str:
    """Apply RFC 4791 §7.6 / §9.6 partial retrieval directives to an iCalendar payload.

    Returns `ics_data` verbatim when `spec` is `None` or empty.

    Raises:
        ExpansionLimitError: If `<C:expand>` exceeds `MAX_EXPANSION_RANGE` or `budget`.
        ValueError: If any required `start`/`end` attribute is missing, malformed, or `end <= start`.
    """
    if spec is None or spec.is_empty:
        return ics_data
    validate_calendar_data_spec(spec)
    try:
        parsed = parse_content(ics_data)
    except (CalendarError, ValueError):
        return ics_data
    if not parsed:
        return ics_data
    active_budget = ExpansionBudget() if budget is None else budget
    result = _transform_root_component(parsed[0], spec, default_tz, active_budget)
    if result is None:
        return ""
    encoded = encode_content([result])
    return f"{encoded}\n" if encoded else ""
