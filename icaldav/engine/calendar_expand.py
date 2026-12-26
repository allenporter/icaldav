"""RFC 4791 §9.6.5 `<CALDAV:expand>` recurrence expansion and UTC normalization."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ical.calendar import Calendar
from ical.calendar_stream import IcsCalendarStream
from ical.event import Event
from ical.exceptions import CalendarError
from ical.journal import Journal
from ical.parsing.component import ParsedComponent
from ical.parsing.property import ParsedProperty, ParsedPropertyParameter
from ical.timeline import generic_timeline
from ical.todo import Todo
from ical.types.recur import RecurrenceId

from icaldav.engine.duration import (
    DURATION_WINDOW_PAD,
    ParsedDuration,
    check_pre_window_recurrence,
    extract_component_duration,
    needs_duration_window_pad,
    pad_time_window,
)
from icaldav.engine.recurrence_overlap import (
    RecurringItem,
    date_day_bounds_utc,
    item_overlaps_window,
    to_utc_clamped,
)
from icaldav.engine.time_range import (
    MAX_EXPANSION_RANGE,
    ExpansionLimitError,
    TimeRange,
    parse_time_range,
    resolve_vtimezones,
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
            # TODO(allenporter/ical#1057): Match ical's native-TZID precedence until
            # ical prefers embedded VTIMEZONE definitions per RFC 5545 §3.2.19.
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
        _, day_end_utc = date_day_bounds_utc(item.dtstart, default_tz)
        props.append(
            ParsedProperty(name=ICalProp.DTEND, value=_format_utc(day_end_utc))
        )
    sub_comps = [
        _normalize_expanded_component(sub, None, vtimezones, default_tz)
        for sub in comp.components
        if sub.name.upper() != ICalComponent.VTIMEZONE
    ]
    return ParsedComponent(name=comp.name, properties=props, components=sub_comps)


# Preserves non-RFC-5545 nested X-* subcomponents and non-text X-* params across <C:expand>.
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


type _RidKey = tuple[bool, bool, datetime]


def _rid_source_key(rid: RecurrenceId, default_tz: tzinfo) -> _RidKey:
    """Key a RECURRENCE-ID by `(is_datetime, is_floating, utc_dt)` so mismatched kinds cannot collide."""
    val = RecurrenceId.to_value(rid)
    is_dt = isinstance(val, datetime)
    is_floating = is_dt and val.tzinfo is None
    return is_dt, is_floating, to_utc_clamped(val, default_tz)


def _pick_source_raw(
    inst: RecurringItem,
    master_raw: ParsedComponent | None,
    override_by_rid: dict[_RidKey, ParsedComponent],
    future_overrides: list[tuple[datetime, ParsedComponent]],
    default_tz: tzinfo,
) -> ParsedComponent | None:
    if inst.recurrence_id is not None:
        try:
            rid_key = _rid_source_key(inst.recurrence_id, default_tz)
            if rid_key in override_by_rid:
                return override_by_rid[rid_key]
            for anchor_utc, raw_ov in reversed(future_overrides):
                if rid_key[2] >= anchor_utc:
                    return raw_ov
        except ValueError:
            pass
    return master_raw


def _index_group_sources(
    group: Sequence[tuple[ParsedComponent, RecurringItem]], default_tz: tzinfo
) -> tuple[
    ParsedComponent | None,
    dict[_RidKey, ParsedComponent],
    list[tuple[datetime, ParsedComponent]],
]:
    master_raw: ParsedComponent | None = None
    override_by_rid: dict[_RidKey, ParsedComponent] = {}
    future_overrides: list[tuple[datetime, ParsedComponent]] = []
    for raw_comp, item in group:
        if item.recurrence_id is None:
            master_raw = raw_comp
            continue
        try:
            rid_key = _rid_source_key(item.recurrence_id, default_tz)
        except ValueError:
            continue
        override_by_rid[rid_key] = raw_comp
        if has_range_this_and_future(raw_comp):
            future_overrides.append((rid_key[2], raw_comp))
    future_overrides.sort(key=lambda entry: entry[0])
    return master_raw, override_by_rid, future_overrides


def _is_excluded_standalone(item: RecurringItem, default_tz: tzinfo) -> bool:
    if item.dtstart is None or not item.exdate:
        return False
    start_utc = to_utc_clamped(item.dtstart, default_tz)
    return any(to_utc_clamped(ex, default_tz) == start_utc for ex in item.exdate)


def _group_needs_duration_pad(
    group: Sequence[tuple[ParsedComponent, RecurringItem]],
    dur_by_raw_id: dict[int, ParsedDuration | None],
    default_tz: tzinfo,
) -> bool:
    for raw_comp, item in group:
        if isinstance(item, Journal):
            continue
        raw_dur = dur_by_raw_id[id(raw_comp)]
        if raw_dur is not None and needs_duration_window_pad(
            [item], raw_dur, default_tz
        ):
            return True
    return False


def _expand_dated_items(
    comp_name: str,
    dated_items: Sequence[RecurringItem],
    master_raw: ParsedComponent | None,
    override_by_rid: dict[_RidKey, ParsedComponent],
    future_overrides: list[tuple[datetime, ParsedComponent]],
    dur_by_raw_id: dict[int, ParsedDuration | None],
    needs_pad: bool,
    start_dt: datetime,
    end_dt: datetime,
    vtimezones: dict[str, tzinfo],
    default_tz: tzinfo,
    budget: ExpansionBudget,
) -> list[ParsedComponent]:
    out: list[ParsedComponent] = []
    # TODO(allenporter/ical#1051, #1057): Drop timeline window padding once ical handles
    # nominal/exact DURATION across DST and inclusive VTODO boundary overlap.
    w_start, w_end = pad_time_window(
        start_dt,
        end_dt,
        DURATION_WINDOW_PAD if needs_pad else timedelta(seconds=1),
    )
    try:
        check_pre_window_recurrence(dated_items, w_start, default_tz)
        timeline_iter = iter(
            generic_timeline(list(dated_items), default_tz).overlapping(w_start, w_end)
        )
        for inst in timeline_iter:
            budget.consume()
            source = _pick_source_raw(
                inst, master_raw, override_by_rid, future_overrides, default_tz
            )
            raw_dur = dur_by_raw_id.get(id(source)) if source is not None else None
            if not item_overlaps_window(inst, start_dt, end_dt, default_tz, raw_dur):
                continue
            encoded = inst.__encode_component__(comp_name)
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
    group: Sequence[tuple[ParsedComponent, RecurringItem]],
) -> list[RecurringItem]:
    all_todos = [item for _, item in group if isinstance(item, Todo)]
    dated: list[RecurringItem] = []
    for _, item in group:
        if isinstance(item, Todo) and item.dtstart is None:
            continue
        # TODO(allenporter/ical#1057): Drop undated VTODO filtering and override EXDATE
        # injection once ical handles undated VTODOs without substituting today's date.
        if (
            isinstance(item, Todo)
            and item.recurrence_id is None
            and (item.rrule is not None or item.rdate)
        ):
            dated.append(with_override_exdates(item, all_todos))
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
    dur_by_raw_id = {
        id(raw_comp): extract_component_duration(raw_comp) for raw_comp, _ in group
    }
    has_recur = any(
        item.rrule is not None or bool(item.rdate) or item.recurrence_id is not None
        for _, item in group
    )
    if not has_recur:
        return [
            _normalize_expanded_component(raw_comp, item, vtimezones, default_tz)
            for raw_comp, item in group
            if not _is_excluded_standalone(item, default_tz)
            and item_overlaps_window(
                item, start_dt, end_dt, default_tz, dur_by_raw_id[id(raw_comp)]
            )
        ]

    master_raw, override_by_rid, future_overrides = _index_group_sources(
        group, default_tz
    )
    out = [
        _normalize_expanded_component(raw_comp, item, vtimezones, default_tz)
        for raw_comp, item in group
        if isinstance(item, Todo)
        and item.dtstart is None
        and item_overlaps_window(
            item, start_dt, end_dt, default_tz, dur_by_raw_id[id(raw_comp)]
        )
    ]
    dated_items = _prepare_dated_items(group)
    if dated_items:
        out.extend(
            _expand_dated_items(
                comp_name,
                dated_items,
                master_raw,
                override_by_rid,
                future_overrides,
                dur_by_raw_id,
                _group_needs_duration_pad(group, dur_by_raw_id, default_tz),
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
    ics_data: str,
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
    try:
        calendar = IcsCalendarStream.calendar_from_ics(ics_data)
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
