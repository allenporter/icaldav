"""RFC 4791 §5.2.6–§5.2.9 optional calendar collection limits and §5.3.2.1 checks."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, tzinfo

from ical.calendar_stream import IcsCalendarStream
from ical.event import Event
from ical.exceptions import RecurrenceError
from ical.parsing.component import ParsedComponent, parse_content
from ical.parsing.property import ParsedProperty
from ical.recur_adapter import (
    FilteredRecurrenceIterable,
    find_stray_rrule_override_ids,
    is_single_instance_override,
    is_this_and_future_override,
    items_by_uid,
    plan_this_and_future_uid,
    rule_is_expandable,
)
from ical.todo import Todo
from ical.types.recur import RecurrenceId

from icaldav.engine.duration import (
    MAX_TIMELINE_INSTANCES,
    ExpansionLimitError,
    RecurringItem,
    check_recurrence_bounds,
    to_utc,
)
from icaldav.engine.time_range import (
    parse_ical_temporal,
    resolve_prop_tz,
    resolve_vtimezones,
)
from icaldav.protocol import (
    ICAL_VALUE_DATE,
    ICAL_VALUE_DATE_TIME,
    ICAL_VALUE_PERIOD,
    CalDavError,
    ICalComponent,
    ICalParam,
    ICalProp,
)

# RRULE UNTIL is deliberately omitted: RFC 4791 §5.2.6/§5.2.7 require accepting
# recurring components generating un-overridden instances beyond the limit.
_EXPLICIT_TEMPORAL_PROPS = frozenset(
    {
        ICalProp.DTSTART,
        ICalProp.DTEND,
        ICalProp.DUE,
        ICalProp.COMPLETED,
        ICalProp.RECURRENCE_ID,
        ICalProp.RDATE,
        ICalProp.EXDATE,
        ICalProp.DTSTAMP,
        ICalProp.CREATED,
        ICalProp.LAST_MODIFIED,
    }
)


def _validate_positive_int(name: str, value: int | None) -> None:
    if value is None:
        return
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValueError(f"{name} must be a positive integer or None, got {value!r}")


def _normalize_utc_datetime(name: str, value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(
            f"{name} must be a timezone-aware datetime or None, got {value!r}"
        )
    if value.microsecond != 0:
        raise ValueError(
            f"{name} must have whole-second precision (no microseconds), got {value!r}"
        )
    return value.astimezone(UTC)


def format_utc_datetime(dt: datetime) -> str:
    """Format an aware datetime as an RFC 5545 §3.3.5 UTC DATE-TIME (`YYYYMMDDTHHMMSSZ`)."""
    utc = dt.astimezone(UTC)
    return (
        f"{utc.year:04d}{utc.month:02d}{utc.day:02d}"
        f"T{utc.hour:02d}{utc.minute:02d}{utc.second:02d}Z"
    )


@dataclass(frozen=True)
class CalendarLimits:
    """Optional RFC 4791 §5.2.6–§5.2.9 calendar collection constraint settings."""

    min_date_time: datetime | None = None
    max_date_time: datetime | None = None
    max_instances: int | None = None
    max_attendees_per_instance: int | None = None

    def __post_init__(self) -> None:
        min_dt = _normalize_utc_datetime("min_date_time", self.min_date_time)
        max_dt = _normalize_utc_datetime("max_date_time", self.max_date_time)
        if min_dt is not None and max_dt is not None and min_dt > max_dt:
            raise ValueError(
                f"min_date_time ({format_utc_datetime(min_dt)}) must not exceed "
                f"max_date_time ({format_utc_datetime(max_dt)})"
            )
        _validate_positive_int("max_instances", self.max_instances)
        _validate_positive_int(
            "max_attendees_per_instance", self.max_attendees_per_instance
        )
        object.__setattr__(self, "min_date_time", min_dt)
        object.__setattr__(self, "max_date_time", max_dt)

    def has_any(self) -> bool:
        """Return True if at least one optional calendar limit is configured."""
        return (
            self.min_date_time is not None
            or self.max_date_time is not None
            or self.max_instances is not None
            or self.max_attendees_per_instance is not None
        )


def _get_value_type(prop: ParsedProperty) -> str | None:
    for param in prop.params or ():
        if param.name.upper() == ICalParam.VALUE and param.values:
            return str(param.values[0]).upper()
    return None


def _iter_temporal_tokens(prop: ParsedProperty) -> Iterable[str]:
    if not prop.value:
        return
    name = prop.name.upper()
    value_type = _get_value_type(prop)
    is_period = name == ICalProp.FREEBUSY or value_type == ICAL_VALUE_PERIOD
    is_date_or_dt = name in _EXPLICIT_TEMPORAL_PROPS or value_type in (
        ICAL_VALUE_DATE,
        ICAL_VALUE_DATE_TIME,
    )
    if not (is_period or is_date_or_dt):
        return
    for raw_part in prop.value.split(","):
        part = raw_part.strip()
        if not part:
            continue
        if is_period and "/" in part:
            start_raw, end_raw = part.split("/", 1)
            yield start_raw.strip()
            end_stripped = end_raw.strip()
            if end_stripped and not end_stripped.upper().startswith(("P", "+P", "-P")):
                yield end_stripped
        else:
            yield part


def _overflow_limit_error(year: int, limits: CalendarLimits) -> CalDavError | None:
    if year < 5000 and limits.min_date_time is not None:
        return CalDavError.MIN_DATE_TIME
    if year >= 5000 and limits.max_date_time is not None:
        return CalDavError.MAX_DATE_TIME
    return None


def _check_prop_dates(
    prop: ParsedProperty,
    vtimezones: dict[str, tzinfo],
    limits: CalendarLimits,
) -> CalDavError | None:
    prop_tz = resolve_prop_tz(prop, vtimezones, UTC)
    for token in _iter_temporal_tokens(prop):
        parsed = parse_ical_temporal(token)
        if parsed is None:
            continue
        try:
            # RFC 4791 §5.2.6/§5.2.7 are inclusive bounds (DATE uses midnight in prop_tz).
            instant = to_utc(parsed, prop_tz)
        except OverflowError:
            err = _overflow_limit_error(parsed.year, limits)
            if err is not None:
                return err
            continue
        if limits.min_date_time is not None and instant < limits.min_date_time:
            return CalDavError.MIN_DATE_TIME
        if limits.max_date_time is not None and instant > limits.max_date_time:
            return CalDavError.MAX_DATE_TIME
    return None


def _check_component_dates(
    comp: ParsedComponent,
    vtimezones: dict[str, tzinfo],
    limits: CalendarLimits,
) -> CalDavError | None:
    if comp.name.upper() == ICalComponent.VTIMEZONE:
        # VTIMEZONE rule DTSTARTs are historical epoch anchors (e.g. 1970/1601).
        return None
    for prop in comp.properties:
        err = _check_prop_dates(prop, vtimezones, limits)
        if err is not None:
            return err
    for child in comp.components:
        err = _check_component_dates(child, vtimezones, limits)
        if err is not None:
            return err
    return None


def _check_max_attendees(
    vcal: ParsedComponent, max_attendees: int
) -> CalDavError | None:
    for comp in vcal.components:
        if comp.name.upper() == ICalComponent.VTIMEZONE:
            continue
        # Count direct ATTENDEE properties per instance component, excluding VALARM recipients.
        count = sum(
            1 for prop in comp.properties if prop.name.upper() == ICalProp.ATTENDEE
        )
        if count > max_attendees:
            return CalDavError.MAX_ATTENDEES_PER_INSTANCE
    return None


def _count_bounded(source: Iterable[object], count: int, max_instances: int) -> int:
    try:
        for _ in source:
            count += 1
            if count > max_instances:
                return count
    except RecurrenceError as err:
        raise ExpansionLimitError(str(err)) from err
    return count


def _has_unexpandable_master(uid_items: Sequence[RecurringItem]) -> bool:
    return any(
        item.recurrence_id is None
        and item.rrule is not None
        and not rule_is_expandable(item.rrule)
        for item in uid_items
    )


def _has_unbounded_rrule(
    items: Sequence[RecurringItem], stray_rrule_ids: set[int]
) -> bool:
    return any(
        id(item) not in stray_rrule_ids
        and item.rrule is not None
        and item.rrule.count is None
        and item.rrule.until is None
        for item in items
    )


def _count_this_and_future_instances(
    dated: list[RecurringItem],
    stray_rrule_ids: set[int],
    exclude_ids: list[RecurrenceId],
    count: int,
    max_instances: int,
) -> int:
    slices, standalone = plan_this_and_future_uid(dated, stray_rrule_ids)
    count += len(standalone)
    if count > max_instances:
        return count
    for recur_slice in slices:
        count = _count_bounded(
            FilteredRecurrenceIterable(recur_slice.dates, exclude_ids),
            count,
            max_instances,
        )
        if count > max_instances:
            return count
    return count


def _count_standard_instances(
    dated: list[RecurringItem],
    stray_rrule_ids: set[int],
    exclude_ids: list[RecurrenceId],
    count: int,
    max_instances: int,
) -> int:
    for item in dated:
        if id(item) in stray_rrule_ids or (recur := item.as_rrule()) is None:
            count += 1
        else:
            count = _count_bounded(
                FilteredRecurrenceIterable(recur, exclude_ids),
                count,
                max_instances,
            )
        if count > max_instances:
            return count
    return count


def _partition_uid_items(
    uid_items: list[RecurringItem],
) -> tuple[list[RecurringItem], list[RecurringItem], list[RecurringItem]]:
    """Return `(effective_items, dated, undated_todos)` for a single-UID component group."""
    effective = (
        [item for item in uid_items if item.recurrence_id is None]
        if _has_unexpandable_master(uid_items)
        else uid_items
    )
    dated: list[RecurringItem] = []
    undated_todos: list[RecurringItem] = []
    for item in effective:
        if isinstance(item, Todo) and item.dtstart is None:
            undated_todos.append(item)
        elif not (isinstance(item, Event) and item.dtstart is None):
            dated.append(item)
    return effective, dated, undated_todos


def _collect_exclude_ids(
    uid_items: Sequence[RecurringItem], stray_rrule_ids: set[int]
) -> list[RecurrenceId]:
    return [
        item.recurrence_id
        for item in uid_items
        if item.recurrence_id is not None
        and (is_single_instance_override(item) or id(item) in stray_rrule_ids)
    ]


def _count_uid_instances(
    uid_items: list[RecurringItem],
    count: int,
    max_instances: int,
) -> int:
    effective, dated, undated_todos = _partition_uid_items(uid_items)
    # Reject unbounded DUE-only VTODO RRULEs fail-closed; bounded DUE-only VTODOs
    # count as 1 instance since ical requires DTSTART to expand VTODO recurrences.
    if _has_unbounded_rrule(undated_todos, set()):
        return max_instances + 1
    count += len(undated_todos)
    if count > max_instances or not dated:
        return count
    stray_rrule_ids = find_stray_rrule_override_ids(dated)
    if _has_unbounded_rrule(dated, stray_rrule_ids):
        return max_instances + 1
    exclude_ids = _collect_exclude_ids(effective, stray_rrule_ids)
    # Keep DoS step cap decoupled from limits.max_instances so small limits do not
    # falsely reject valid low-COUNT rules; ExpansionLimitError propagates as HTTP 507.
    check_recurrence_bounds(
        dated, UTC, max_steps=max(MAX_TIMELINE_INSTANCES, max_instances)
    )
    if any(is_this_and_future_override(item) for item in dated):
        return _count_this_and_future_instances(
            dated, stray_rrule_ids, exclude_ids, count, max_instances
        )
    return _count_standard_instances(
        dated, stray_rrule_ids, exclude_ids, count, max_instances
    )


def _check_max_instances(ics_data: str, max_instances: int) -> CalDavError | None:
    cal = IcsCalendarStream.calendar_from_ics(ics_data)
    count = 0
    for items in (cal.events, cal.todos, cal.journal):
        if not items:
            continue
        for uid_items in items_by_uid(list(items)).values():
            count = _count_uid_instances(uid_items, count, max_instances)
            if count > max_instances:
                return CalDavError.MAX_INSTANCES
    return None


def validate_calendar_limits(
    ics_data: str, limits: CalendarLimits
) -> CalDavError | None:
    """Evaluate configured RFC 4791 §5.2.6–§5.2.9 limits against a validated calendar object.

    Assumes `ics_data` has already passed `validate_calendar_object`. Returns the
    violated `CalDavError` precondition token, or `None` if all configured limits pass.
    """
    if not limits.has_any():
        return None
    vcal = parse_content(ics_data)[0]
    if limits.min_date_time is not None or limits.max_date_time is not None:
        vtimezones = resolve_vtimezones(vcal)
        date_err = _check_component_dates(vcal, vtimezones, limits)
        if date_err is not None:
            return date_err
    if limits.max_instances is not None:
        inst_err = _check_max_instances(ics_data, limits.max_instances)
        if inst_err is not None:
            return inst_err
    if limits.max_attendees_per_instance is not None:
        return _check_max_attendees(vcal, limits.max_attendees_per_instance)
    return None
