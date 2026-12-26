"""Shared single-UID iCalendar parsing, mutation, URI, and ETag helpers for `icaldav.client`."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timezone
from typing import Any, Literal
from urllib.parse import urljoin

from ical.calendar import Calendar
from ical.calendar_stream import IcsCalendarStream
from ical.event import Event
from ical.exceptions import CalendarError
from ical.journal import Journal
from ical.parse_context import CompatOptions, with_compat_options, with_timezones
from ical.parsing.component import EncodeOptions, ParsedComponent, parse_content
from ical.store import EventStore, TodoStore
from ical.timezone import IcsTimezoneInfo, Timezone
from ical.todo import Todo, TodoStatus
from ical.types import Period, Range, RecurrenceId
from ical.tzif.timezoneinfo import TimezoneInfoError

from icaldav.client.exceptions import CalDavError
from icaldav.protocol import ICAL_VERSION, ICalComponent, ICalParam, ICalProp
from icaldav.webdav.engine.acl import normalized_origin, parse_safe_href
from icaldav.webdav.protocol import decode_wire_path_segments

type CalendarComponent = Event | Todo | Journal
type Origin = tuple[str, str, int]

_BAD_PERCENT_ESCAPE_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_JOURNAL_UPDATE_EXCLUDED_FIELDS = frozenset(
    {"dtstamp", "uid", "sequence", "created", "last_modified", "recurrence_id"}
)
_COMPONENT_ATTR: dict[ICalComponent, str] = {
    ICalComponent.VEVENT: "events",
    ICalComponent.VTODO: "todos",
    ICalComponent.VJOURNAL: "journal",
}
_CRLF_OPTIONS = EncodeOptions(crlf=True)


@dataclass(frozen=True)
class SerializedItem[T: (Event, Todo, Journal)]:
    """A serialized single-UID iCalendar payload with its typed component."""

    uid: str
    ics_data: str
    item: T


@dataclass(frozen=True)
class EditPlan[T: (Event, Todo, Journal)]:
    """Result of applying an edit to a single-UID calendar resource.

    `split` is populated only when a `THIS_AND_FUTURE` edit forks a recurring
    series into a second single-UID resource.
    """

    primary: SerializedItem[T]
    split: SerializedItem[T] | None = None


def validate_uid(uid: str) -> str:
    """Validate a caller-supplied UID string for exact single-resource lookups."""
    if not uid or uid != uid.strip():
        raise ValueError(
            f"uid must be non-empty without leading or trailing whitespace: {uid!r}"
        )
    return uid


def format_query_timestamp(dt: datetime | None, *, name: str) -> str | None:
    """Format a timezone-aware `datetime` as UTC `YYYYMMDDTHHMMSSZ` (RFC 4791 §9.9)."""
    if dt is None:
        return None
    if type(dt) is not datetime or dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"{name} must be a timezone-aware datetime")
    return dt.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


def format_time_range(
    start: datetime | None, end: datetime | None
) -> tuple[str | None, str | None]:
    """Validate and format optional timezone-aware `[start, end)` query bounds."""
    if start is not None and end is not None:
        start_str = format_query_timestamp(start, name="start")
        end_str = format_query_timestamp(end, name="end")
        if start >= end:
            raise ValueError("start must be earlier than end")
        return start_str, end_str
    return (
        format_query_timestamp(start, name="start"),
        format_query_timestamp(end, name="end"),
    )


def _format_origin(origin: Origin) -> str:
    """Format `(scheme, host, port)` omitting default ports and bracketing IPv6."""
    scheme, host, port = origin
    host_part = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    netloc = host_part if port == default_port else f"{host_part}:{port}"
    return f"{scheme}://{netloc}"


def _has_valid_wire_path(path: str, *, allow_empty: bool) -> bool:
    """Return True if `path` has valid percent-escapes and safe decoded segments."""
    if _BAD_PERCENT_ESCAPE_RE.search(path):
        return False
    return decode_wire_path_segments(path, allow_empty=allow_empty) is not None


def parse_collection_url(collection_url: str) -> tuple[str, Origin | None, str]:
    """Validate and normalize a collection URL to `(url_with_slash, origin, path_with_slash)`."""
    parsed = parse_safe_href(collection_url)
    if parsed is None:
        raise ValueError(f"Invalid collection_url: {collection_url!r}")
    raw_path = parsed.path or "/"
    if not raw_path.startswith("/"):
        raw_path = f"/{raw_path}"
    if not _has_valid_wire_path(raw_path, allow_empty=False):
        raise ValueError(
            f"collection_url contains invalid path segments: {collection_url!r}"
        )
    path = f"{raw_path.rstrip('/')}/" if raw_path != "/" else "/"

    if parsed.scheme or parsed.netloc:
        origin = normalized_origin(parsed.scheme, parsed.hostname, parsed.port)
        if origin is None or origin[0] not in ("http", "https"):
            raise ValueError(
                f"collection_url must use http:// or https:// with a host: {collection_url!r}"
            )
        return f"{_format_origin(origin)}{path}", origin, path
    return path, None, path


def resolve_resource_url(
    collection_url: str,
    origin: Origin | None,
    collection_path: str,
    raw_href: str,
) -> str:
    """Resolve a server- or caller-supplied href strictly within a calendar collection."""
    parsed_raw = parse_safe_href(raw_href)
    if parsed_raw is None:
        raise CalDavError(f"Invalid resource href: {raw_href!r}")
    if origin is None and (parsed_raw.scheme or parsed_raw.netloc):
        raise CalDavError(
            f"Resource href must be relative when collection_url is relative: {raw_href!r}"
        )
    if not _has_valid_wire_path(
        parsed_raw.path, allow_empty=not parsed_raw.path.startswith("/")
    ):
        raise CalDavError(f"Resource href contains invalid path segments: {raw_href!r}")

    joined = urljoin(collection_url, raw_href)
    parsed_joined = parse_safe_href(joined)
    if parsed_joined is None or not _has_valid_wire_path(
        parsed_joined.path, allow_empty=False
    ):
        raise CalDavError(f"Invalid resolved resource URL: {joined!r}")
    if origin is not None and (
        normalized_origin(
            parsed_joined.scheme, parsed_joined.hostname, parsed_joined.port
        )
        != origin
    ):
        raise CalDavError(
            f"Resource href {raw_href!r} resolves outside collection origin"
        )
    path = parsed_joined.path
    if not path.startswith(collection_path):
        raise CalDavError(
            f"Resource href {raw_href!r} resolves outside collection {collection_path!r}"
        )
    segment = path[len(collection_path) :]
    if not segment or "/" in segment:
        raise CalDavError(
            f"Resource href {raw_href!r} is not a direct child of {collection_path!r}"
        )
    return joined


def validate_etag_arg(etag: str | None) -> str | None:
    """Reject empty, whitespace-only, or wildcard (`*`) caller-supplied ETags."""
    if etag is None:
        return None
    cleaned = etag.strip()
    if not cleaned:
        raise ValueError("etag must be non-empty when provided")
    if cleaned == "*":
        raise ValueError("etag must be a specific entity tag, not '*'")
    return cleaned


def require_non_empty_etag(etag: str, *, context: str) -> str:
    """Refuse unconditional overwrites/deletes when no ETag is available."""
    cleaned = etag.strip()
    if not cleaned:
        raise CalDavError(
            f"Server did not return an ETag for {context}; refusing unconditional write"
        )
    return cleaned


def is_weak_etag(etag: str) -> bool:
    """Return True if `etag` uses weak ETag syntax (`W/...`, RFC 9110 §8.8.3)."""
    return etag.lstrip().startswith("W/")


def _component_list(calendar: Calendar, component_type: ICalComponent) -> list[Any]:
    return getattr(calendar, _COMPONENT_ATTR[component_type])


# TODO(allenporter/ical#1055): Drop raw VERSION pre-check once ical enforces explicit
# VERSION:2.0 under strict=True.
def _validate_raw_version_and_uid(ics_data: str) -> str:
    """Parse once to require a single VCALENDAR with VERSION:2.0 and one consistent UID."""
    try:
        parsed = parse_content(ics_data)
    except (CalendarError, ValueError) as err:
        raise CalDavError(f"Invalid calendar resource payload: {err}") from err
    if len(parsed) != 1 or parsed[0].name.upper() != ICalComponent.VCALENDAR:
        raise CalDavError("Calendar resource must contain a single VCALENDAR")
    vcal = parsed[0]
    versions = [
        prop.value for prop in vcal.properties if prop.name.upper() == ICalProp.VERSION
    ]
    if versions != [ICAL_VERSION]:
        raise CalDavError(
            f"Calendar resource must declare a single VERSION:{ICAL_VERSION}"
        )
    uids: list[str] = []
    for comp in vcal.components:
        if comp.name.upper() == ICalComponent.VTIMEZONE:
            continue
        vals = [
            p.value.strip()
            for p in comp.properties
            if p.name.upper() == ICalProp.UID and p.value and p.value.strip()
        ]
        if len(vals) != 1:
            raise CalDavError("Calendar resource does not contain a single valid UID")
        uids.append(vals[0])
    if not uids or len(set(uids)) != 1:
        raise CalDavError("Calendar resource does not contain a single valid UID")
    return uids[0]


def _require_single_component_calendar(
    ics_data: str,
    component_type: ICalComponent,
    expected_uid: str | None = None,
) -> tuple[Calendar, str]:
    """Strictly parse `ics_data`, requiring RFC 4791 §4.1 version, no METHOD, single UID, and `component_type`."""
    uid = _validate_raw_version_and_uid(ics_data)
    if expected_uid is not None and uid != expected_uid:
        raise CalDavError(
            f"Calendar resource UID {uid!r} does not match expected {expected_uid!r}"
        )
    try:
        with with_compat_options(CompatOptions(allow_missing_uid=False)):
            calendar = IcsCalendarStream.calendar_from_ics(ics_data, strict=True)
    except (CalendarError, ValueError) as err:
        raise CalDavError(f"Invalid calendar resource payload: {err}") from err
    if calendar.method is not None:
        raise CalDavError("Calendar object resource must not contain METHOD")

    present_types: set[str] = {
        ctype for ctype in _COMPONENT_ATTR if _component_list(calendar, ctype)
    }
    if calendar.freebusy:
        present_types.add(ICalComponent.VFREEBUSY)
    if calendar.extra_components:
        present_types.update(comp.name.upper() for comp in calendar.extra_components)
    if present_types != {component_type}:
        found = ", ".join(sorted(present_types)) or "none"
        raise CalDavError(
            f"Expected {component_type} resource, found component type(s): {found}"
        )
    return calendar, uid


def _timezone_map(timezones: Sequence[Timezone]) -> dict[str, IcsTimezoneInfo]:
    """Build a TZID lookup map from embedded `VTIMEZONE` components."""
    return {tz.tz_id: IcsTimezoneInfo.from_timezone(tz) for tz in timezones}


def parse_resource_components(
    ics_data: str,
    component_type: ICalComponent,
    *,
    expected_uid: str | None = None,
) -> tuple[list[Any], list[Timezone]]:
    """Parse a calendar resource returning `(components, embedded_timezones)`."""
    calendar, _ = _require_single_component_calendar(
        ics_data, component_type, expected_uid=expected_uid
    )
    return list(_component_list(calendar, component_type)), list(calendar.timezones)


def _parse_recurrence_id_value(
    raw_rid: str,
    tz_map: dict[str, IcsTimezoneInfo],
    fallback_tz: timezone | Any = None,
) -> date | datetime:
    """Parse a RECURRENCE-ID string using embedded `VTIMEZONE` definitions."""
    try:
        with with_timezones(tz_map):
            return RecurrenceId.to_value(raw_rid, tzinfo=fallback_tz)
    except (CalendarError, ValueError) as err:
        raise CalDavError(f"Invalid RECURRENCE-ID {raw_rid!r}: {err}") from err


def _recurrence_id_key(
    raw_rid: str,
    tz_map: dict[str, IcsTimezoneInfo],
    fallback_tz: timezone | Any = None,
) -> tuple[str, date | datetime]:
    """Normalize a RECURRENCE-ID string to a comparable `(kind, value)` key."""
    parsed = _parse_recurrence_id_value(raw_rid, tz_map, fallback_tz)
    if isinstance(parsed, datetime):
        if parsed.tzinfo is not None and parsed.utcoffset() is not None:
            return ("aware", parsed.astimezone(UTC))
        return ("naive", parsed)
    return ("date", parsed)


def select_component[T: (Event, Todo, Journal)](
    components: Sequence[T],
    *,
    recurrence_id: str | None = None,
    timezones: Sequence[Timezone] = (),
) -> T | None:
    """Select the master component (`recurrence_id is None`) or matching explicit override."""
    if recurrence_id is None:
        return next((comp for comp in components if comp.recurrence_id is None), None)
    master = next((comp for comp in components if comp.recurrence_id is None), None)
    fallback_tz = (
        master.dtstart.tzinfo
        if master is not None and isinstance(master.dtstart, datetime)
        else None
    )
    tz_map = _timezone_map(timezones)
    target_key = _recurrence_id_key(recurrence_id, tz_map, fallback_tz)
    for comp in components:
        if comp.recurrence_id is None:
            continue
        if _recurrence_id_key(comp.recurrence_id, tz_map, fallback_tz) == target_key:
            return comp
    return None


def _collect_component_time_values(
    item: CalendarComponent, tz_map: dict[str, IcsTimezoneInfo]
) -> list[date | datetime]:
    """Collect date/datetime fields that may carry non-UTC TZIDs on `item`."""
    values: list[date | datetime] = []
    if item.dtstart is not None:
        values.append(item.dtstart)
    if isinstance(item, Event) and item.dtend is not None:
        values.append(item.dtend)
    elif isinstance(item, Todo) and item.due is not None:
        values.append(item.due)
    if item.recurrence_id is not None:
        values.append(_parse_recurrence_id_value(item.recurrence_id, tz_map))
    for rd in item.rdate:
        if isinstance(rd, Period):
            values.append(rd.start)
            if rd.end is not None:
                values.append(rd.end)
        else:
            values.append(rd)
    values.extend(item.exdate)
    return values


# TODO(allenporter/ical#1054): Replace manual timezone collection once ical.store
# supports Journal and exposes public timezone syncing.
def _ensure_timezones(
    items: Sequence[CalendarComponent], existing: list[Timezone]
) -> list[Timezone]:
    """Return `existing` plus any `VTIMEZONE`s required by `items`."""
    result = list(existing)
    seen_ids = {tz.tz_id for tz in result}
    tz_map = _timezone_map(existing)
    for item in items:
        for dtvalue in _collect_component_time_values(item, tz_map):
            if (
                not isinstance(dtvalue, datetime)
                or dtvalue.tzinfo is None
                or (isinstance(dtvalue.tzinfo, timezone) and dtvalue.tzinfo == UTC)
            ):
                continue
            tzinfo = dtvalue.tzinfo
            key = (
                tzinfo.timezone.tz_id
                if isinstance(tzinfo, IcsTimezoneInfo)
                else str(tzinfo)
            )
            # Always convert fixed-offset datetime.timezone so it fails loudly.
            if not isinstance(tzinfo, timezone) and key and key in seen_ids:
                continue
            try:
                tz = Timezone.from_tzinfo(tzinfo)
            except TimezoneInfoError as err:
                raise CalDavError(
                    f"No timezone information available for {key}: {err}"
                ) from err
            result.append(tz)
            seen_ids.add(tz.tz_id)
    return result


def _referenced_tzids(comp: ParsedComponent) -> set[str]:
    """Recursively collect all `TZID` parameter values in an encoded component tree."""
    tzids: set[str] = set()
    for prop in comp.properties:
        for param in prop.params or ():
            if param.name.upper() == ICalParam.TZID:
                tzids.update(val for val in param.values if val)
    for child in comp.components:
        tzids.update(_referenced_tzids(child))
    return tzids


def _serialize_segment[T: (Event, Todo, Journal)](
    component_type: ICalComponent,
    items: Sequence[T],
    existing_timezones: list[Timezone],
) -> str:
    """Serialize a single-UID component list with exactly the required `VTIMEZONE`s."""
    cal = Calendar()
    _component_list(cal, component_type).extend(items)
    cal.timezones = _ensure_timezones(items, existing_timezones)
    ics_text = IcsCalendarStream.calendar_to_ics(cal, options=_CRLF_OPTIONS)
    if not cal.timezones:
        return ics_text
    # TODO(allenporter/ical#1054): Drop double-serialization VTIMEZONE pruning once
    # ical.store / Calendar prunes unreferenced VTIMEZONE components.
    parsed = parse_content(ics_text)
    used_tzids = _referenced_tzids(parsed[0]) if parsed else set()
    filtered_tzs = [tz for tz in cal.timezones if tz.tz_id in used_tzids]
    if len(filtered_tzs) != len(cal.timezones):
        cal.timezones = filtered_tzs
        ics_text = IcsCalendarStream.calendar_to_ics(cal, options=_CRLF_OPTIONS)
    return ics_text


def _utc_datetime(value: date | datetime) -> datetime:
    """Convert a date or datetime stamp to a UTC-aware datetime (RFC 5545 §3.8.7)."""
    if isinstance(value, datetime):
        return (
            value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
        )
    return datetime(value.year, value.month, value.day, tzinfo=UTC)


# TODO(allenporter/ical#1054): Delegate to EventStore.add / TodoStore.add / JournalStore.add
# once TodoStore stops fabricating dtstart on undated VTODOs.
def build_new_resource[T: (Event, Todo, Journal)](
    component_type: ICalComponent,
    item: T,
) -> SerializedItem[T]:
    """Build a single-UID RFC 4791 calendar resource without inventing `Todo.dtstart`."""
    uid = validate_uid(item.uid)
    update: dict[str, Any] = {"dtstamp": _utc_datetime(item.dtstamp)}
    if item.created is None:
        update["created"] = update["dtstamp"]
    else:
        update["created"] = _utc_datetime(item.created)
    if item.sequence is None:
        update["sequence"] = 0
    if isinstance(item, Todo) and item.completed is not None:
        update["completed"] = _utc_datetime(item.completed)
    elif (
        isinstance(item, Todo)
        and item.completed is None
        and item.status == TodoStatus.COMPLETED
    ):
        update["completed"] = update["dtstamp"]
    created_item = item.copy_and_validate(update=update)
    ics_text = _serialize_segment(component_type, [created_item], [])
    return SerializedItem(uid=uid, ics_data=ics_text, item=created_item)


def _select_edited_component[T: (Event, Todo)](
    components: Sequence[T],
    *,
    recurrence_id: str | None,
    timezones: Sequence[Timezone],
) -> T:
    """Pick the primary edited component after an `EventStore` / `TodoStore` mutation."""
    selected = select_component(
        components, recurrence_id=recurrence_id, timezones=timezones
    )
    return selected if selected is not None else components[0]


def apply_edit[T: (Event, Todo)](
    ics_data: str,
    component_type: Literal[ICalComponent.VEVENT, ICalComponent.VTODO],
    uid: str,
    updated_item: T,
    *,
    recurrence_id: str | None = None,
    recurrence_range: Range = Range.NONE,
) -> EditPlan[T]:
    """Apply an `ical.store` edit to a single-UID VEVENT or VTODO resource."""
    cal, resolved_uid = _require_single_component_calendar(
        ics_data, component_type, expected_uid=uid
    )
    if isinstance(updated_item, Event):
        EventStore(cal).edit(
            resolved_uid,
            updated_item,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
        )
    else:
        # TODO(allenporter/ical#1054): Remove tzinfo=UTC once TodoStore handles fixed-offset
        # host timezones safely.
        TodoStore(cal, tzinfo=UTC).edit(
            resolved_uid,
            updated_item,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
        )

    by_uid: dict[str, list[Any]] = {}
    for comp in _component_list(cal, component_type):
        by_uid.setdefault(comp.uid, []).append(comp)

    orig_comps = by_uid.pop(resolved_uid, None)
    if not orig_comps:
        raise CalDavError(f"Edit unexpectedly removed UID {resolved_uid!r}")
    orig_ics = _serialize_segment(component_type, orig_comps, cal.timezones)
    orig_item = _select_edited_component(
        orig_comps,
        recurrence_id=(
            recurrence_id if recurrence_range == Range.NONE and not by_uid else None
        ),
        timezones=cal.timezones,
    )
    primary = SerializedItem(uid=resolved_uid, ics_data=orig_ics, item=orig_item)

    if not by_uid:
        return EditPlan(primary=primary)
    if len(by_uid) != 1:
        raise CalDavError(
            f"THIS_AND_FUTURE edit produced unexpected UID count: {sorted(by_uid)}"
        )
    split_uid, split_comps = next(iter(by_uid.items()))
    split_ics = _serialize_segment(component_type, split_comps, cal.timezones)
    split_item = _select_edited_component(
        split_comps, recurrence_id=None, timezones=cal.timezones
    )
    return EditPlan(
        primary=primary,
        split=SerializedItem(uid=split_uid, ics_data=split_ics, item=split_item),
    )


# TODO(allenporter/ical#1054): Replace hand-rolled VJOURNAL edit once ical.store
# provides JournalStore.
def apply_journal_edit(
    ics_data: str,
    uid: str,
    updated_journal: Journal,
) -> SerializedItem[Journal]:
    """Apply a partial update to a single-UID VJOURNAL resource, preserving sibling overrides."""
    cal, resolved_uid = _require_single_component_calendar(
        ics_data, ICalComponent.VJOURNAL, expected_uid=uid
    )
    journals = cal.journal
    masters = [
        (idx, comp) for idx, comp in enumerate(journals) if comp.recurrence_id is None
    ]
    if len(masters) == 1:
        target_idx, existing = masters[0]
    elif not masters and len(journals) == 1:
        target_idx, existing = 0, journals[0]
    else:
        raise CalDavError(
            f"Cannot unambiguously select VJOURNAL component to edit for UID {resolved_uid!r}"
        )

    partial_update = {
        field: getattr(updated_journal, field)
        for field in updated_journal.model_fields_set
        if field not in _JOURNAL_UPDATE_EXCLUDED_FIELDS
    }
    stamp = _utc_datetime(updated_journal.dtstamp)
    update: dict[str, Any] = {
        "created": _utc_datetime(existing.created or existing.dtstamp),
        "sequence": (existing.sequence + 1) if existing.sequence else 1,
        "last_modified": stamp,
        **partial_update,
        "dtstamp": stamp,
    }
    new_journal = existing.copy_and_validate(update=update)
    updated_list = list(journals)
    updated_list[target_idx] = new_journal
    ics_text = _serialize_segment(ICalComponent.VJOURNAL, updated_list, cal.timezones)
    return SerializedItem(uid=resolved_uid, ics_data=ics_text, item=new_journal)


def apply_delete(
    ics_data: str,
    component_type: Literal[ICalComponent.VEVENT, ICalComponent.VTODO],
    uid: str,
    *,
    recurrence_id: str | None = None,
    recurrence_range: Range = Range.NONE,
) -> str | None:
    """Apply an `ical.store` delete; return updated ICS or `None` to DELETE the resource."""
    cal, resolved_uid = _require_single_component_calendar(
        ics_data, component_type, expected_uid=uid
    )
    if component_type is ICalComponent.VEVENT:
        EventStore(cal).delete(
            resolved_uid,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
        )
    else:
        # TODO(allenporter/ical#1054): Remove tzinfo=UTC once TodoStore handles fixed-offset
        # host timezones safely.
        TodoStore(cal, tzinfo=UTC).delete(
            resolved_uid,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
        )
    remaining = _component_list(cal, component_type)
    if not remaining:
        return None
    return _serialize_segment(component_type, remaining, cal.timezones)
