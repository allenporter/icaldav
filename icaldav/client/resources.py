"""Shared single-UID iCalendar parsing, mutation, URI, and ETag helpers for `icaldav.client`."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timezone
from typing import Any, Literal, cast
from urllib.parse import SplitResult, urljoin

from ical.calendar import Calendar
from ical.calendar_stream import IcsCalendarStream
from ical.event import Event
from ical.exceptions import CalendarError, StoreError
from ical.journal import Journal
from ical.parse_context import CompatOptions, with_compat_options, with_timezones
from ical.parsing.component import EncodeOptions, ParsedComponent, parse_content
from ical.store import EventStore, JournalStore, TodoStore
from ical.timezone import IcsTimezoneInfo, Timezone
from ical.todo import Todo
from ical.types import Range, RecurrenceId

from icaldav.client.exceptions import CalDavError
from icaldav.protocol import ICalComponent, ICalParam
from icaldav.webdav.client.redirects import is_same_or_trusted_origin
from icaldav.webdav.engine.paths import (
    format_origin,
    normalized_origin,
    parse_safe_href,
)
from icaldav.webdav.protocol import decode_wire_path_segments

type CalendarComponent = Event | Todo | Journal
type Origin = tuple[str, str, int]
type MutableComponentType = Literal[
    ICalComponent.VEVENT, ICalComponent.VTODO, ICalComponent.VJOURNAL
]

_BAD_PERCENT_ESCAPE_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_COMPONENT_ATTR: dict[ICalComponent, str] = {
    ICalComponent.VEVENT: "events",
    ICalComponent.VTODO: "todos",
    ICalComponent.VJOURNAL: "journal",
}
_CRLF_OPTIONS = EncodeOptions(crlf=True)
# Allow missing, duplicate, or empty VTIMEZONE/TZID (matching sync() and ical
# defaults) and missing DISPLAY alarm DESCRIPTION from real-world clients/servers.
_READ_COMPAT_OPTIONS = CompatOptions.strict().merge(
    CompatOptions(
        allow_missing_vtimezone=True,
        allow_missing_alarm_description=True,
    )
)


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


def coerce_query_timestamp(value: str | datetime, *, name: str) -> str:
    """Normalize a raw UTC timestamp string or timezone-aware `datetime` for REPORT queries."""
    if isinstance(value, str):
        return value
    formatted = format_query_timestamp(value, name=name)
    if formatted is None:
        raise ValueError(
            f"{name} must be a non-empty string or timezone-aware datetime"
        )
    return formatted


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
        return f"{format_origin(*origin)}{path}", origin, path
    return path, None, path


def _normalize_resource_origin(
    parsed_joined: SplitResult,
    origin: Origin,
    raw_href: str,
) -> str:
    """Validate `parsed_joined` against `origin` and canonicalize onto `origin`."""
    joined_origin = normalized_origin(
        parsed_joined.scheme, parsed_joined.hostname, parsed_joined.port
    )
    if joined_origin is None or not is_same_or_trusted_origin(origin, joined_origin):
        raise CalDavError(
            f"Resource href {raw_href!r} resolves outside collection origin"
        )
    return f"{format_origin(*origin)}{parsed_joined.path}"


def resolve_resource_url(
    collection_url: str,
    origin: Origin | None,
    collection_path: str,
    raw_href: str,
) -> str:
    """Resolve a server- or caller-supplied href strictly within a calendar collection.

    Mixed HTTPS:443 front-door and partition hrefs belonging to the same trusted
    partition group (for example `caldav.icloud.com` and `pNN-caldav.icloud.com`)
    are accepted and rewritten onto `origin`.
    """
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
    path = parsed_joined.path
    if origin is not None:
        joined = _normalize_resource_origin(parsed_joined, origin, raw_href)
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


def present_component_types(calendar: Calendar) -> set[str]:
    """Return the uppercase component type names present on a parsed `Calendar`."""
    present_types: set[str] = {
        ctype for ctype in _COMPONENT_ATTR if _component_list(calendar, ctype)
    }
    if calendar.freebusy:
        present_types.add(ICalComponent.VFREEBUSY)
    if calendar.extra_components:
        present_types.update(comp.name.upper() for comp in calendar.extra_components)
    return present_types


def parse_resource_calendar(ics_data: str) -> Calendar:
    """Parse a calendar resource allowing missing, duplicate, or empty VTIMEZONE/TZID and missing DISPLAY alarm DESCRIPTION."""
    try:
        with with_compat_options(_READ_COMPAT_OPTIONS):
            return IcsCalendarStream.calendar_from_ics(ics_data)
    except (CalendarError, ValueError) as err:
        raise CalDavError(f"Invalid calendar resource payload: {err}") from err


def extract_validated_components(
    calendar: Calendar,
    component_type: ICalComponent,
    *,
    expected_uid: str | None = None,
) -> tuple[list[Any], str]:
    """Validate RFC 4791 §4.1 no-METHOD, component-type, and single-UID rules on `calendar`."""
    if calendar.method is not None:
        raise CalDavError("Calendar object resource must not contain METHOD")

    present_types = present_component_types(calendar)
    if present_types != {component_type}:
        found = ", ".join(sorted(present_types)) or "none"
        raise CalDavError(
            f"Expected {component_type} resource, found component type(s): {found}"
        )

    components = list(_component_list(calendar, component_type))
    uids = {comp.uid.strip() for comp in components}
    if len(uids) != 1:
        raise CalDavError("Calendar resource does not contain a single valid UID")
    uid = next(iter(uids))
    if expected_uid is not None and uid != expected_uid:
        raise CalDavError(
            f"Calendar resource UID {uid!r} does not match expected {expected_uid!r}"
        )
    return components, uid


def _require_single_component_calendar(
    ics_data: str,
    component_type: ICalComponent,
    expected_uid: str | None = None,
) -> tuple[Calendar, str]:
    """Parse `ics_data` enforcing RFC 4791 §4.1 rules while allowing missing/duplicate/empty VTIMEZONE/TZID and missing DISPLAY alarm DESCRIPTION."""
    calendar = parse_resource_calendar(ics_data)
    _, uid = extract_validated_components(
        calendar, component_type, expected_uid=expected_uid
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
    available_timezones: Sequence[Timezone],
) -> str:
    """Serialize a single-UID split segment with only its referenced `VTIMEZONE`s."""
    cal = Calendar()
    _component_list(cal, component_type).extend(items)
    cal.timezones = list(available_timezones)
    ics_text = IcsCalendarStream.calendar_to_ics(cal, options=_CRLF_OPTIONS)
    if not cal.timezones:
        return ics_text
    parsed = parse_content(ics_text)
    used_tzids = _referenced_tzids(parsed[0]) if parsed else set()
    filtered = [tz for tz in cal.timezones if tz.tz_id in used_tzids]
    if len(filtered) != len(cal.timezones):
        cal.timezones = filtered
        ics_text = IcsCalendarStream.calendar_to_ics(cal, options=_CRLF_OPTIONS)
    return ics_text


def _store_for(
    cal: Calendar, component_type: MutableComponentType
) -> EventStore | TodoStore | JournalStore:
    """Return the component store bound to `cal` without synthesizing `Todo.dtstart`."""
    if component_type is ICalComponent.VEVENT:
        return EventStore(cal)
    if component_type is ICalComponent.VTODO:
        return TodoStore(cal, synthesize_dtstart=False)
    return JournalStore(cal)


def _utc_datetime(value: date | datetime) -> datetime:
    """Convert a date or datetime stamp to a UTC-aware datetime (RFC 5545 §3.8.7)."""
    if isinstance(value, datetime):
        return (
            value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
        )
    return datetime(value.year, value.month, value.day, tzinfo=UTC)


def _normalize_utc_stamps[T: (Event, Todo, Journal)](item: T) -> T:
    """Normalize `DTSTAMP`, `CREATED`, and `COMPLETED` to UTC while preserving `model_fields_set`."""
    update: dict[str, Any] = {"dtstamp": _utc_datetime(item.dtstamp)}
    if item.created is not None:
        update["created"] = _utc_datetime(item.created)
    if isinstance(item, Todo) and item.completed is not None:
        update["completed"] = _utc_datetime(item.completed)
    return item.model_copy(update=update)


def build_new_resource[T: (Event, Todo, Journal)](
    component_type: MutableComponentType,
    item: T,
) -> SerializedItem[T]:
    """Build a single-UID RFC 4791 calendar resource without synthesizing `Todo.dtstart`."""
    uid = validate_uid(item.uid)
    normalized = _normalize_utc_stamps(item)
    cal = Calendar()
    store: Any = _store_for(cal, component_type)
    try:
        created_item = cast(T, store.add(normalized))
    except StoreError as err:
        raise CalDavError(str(err)) from err
    ics_text = IcsCalendarStream.calendar_to_ics(cal, options=_CRLF_OPTIONS)
    return SerializedItem(uid=uid, ics_data=ics_text, item=created_item)


def _select_edited_component[T: (Event, Todo, Journal)](
    components: Sequence[T],
    *,
    recurrence_id: str | None,
    timezones: Sequence[Timezone],
) -> T:
    """Pick the primary edited component after a single-UID resource mutation."""
    selected = select_component(
        components, recurrence_id=recurrence_id, timezones=timezones
    )
    return selected if selected is not None else components[0]


def apply_edit[T: (Event, Todo, Journal)](
    ics_data: str,
    component_type: MutableComponentType,
    uid: str,
    updated_item: T,
    *,
    recurrence_id: str | None = None,
    recurrence_range: Range = Range.NONE,
) -> EditPlan[T]:
    """Apply an update to a single-UID VEVENT, VTODO, or VJOURNAL resource."""
    cal, resolved_uid = _require_single_component_calendar(
        ics_data, component_type, expected_uid=uid
    )
    normalized = _normalize_utc_stamps(updated_item)
    store: Any = _store_for(cal, component_type)
    try:
        store.edit(
            resolved_uid,
            normalized,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
        )
    except StoreError as err:
        raise CalDavError(str(err)) from err

    by_uid: dict[str, list[Any]] = {}
    for comp in _component_list(cal, component_type):
        by_uid.setdefault(comp.uid, []).append(comp)

    orig_comps = by_uid.pop(resolved_uid, None)
    if not orig_comps:
        raise CalDavError(f"Edit unexpectedly removed UID {resolved_uid!r}")
    orig_item = _select_edited_component(
        orig_comps,
        recurrence_id=(
            recurrence_id if recurrence_range == Range.NONE and not by_uid else None
        ),
        timezones=cal.timezones,
    )

    if not by_uid:
        orig_ics = IcsCalendarStream.calendar_to_ics(cal, options=_CRLF_OPTIONS)
        return EditPlan(
            primary=SerializedItem(uid=resolved_uid, ics_data=orig_ics, item=orig_item)
        )
    if len(by_uid) != 1:
        raise CalDavError(
            f"THIS_AND_FUTURE edit produced unexpected UID count: {sorted(by_uid)}"
        )
    orig_ics = _serialize_segment(component_type, orig_comps, cal.timezones)
    primary = SerializedItem(uid=resolved_uid, ics_data=orig_ics, item=orig_item)
    split_uid, split_comps = next(iter(by_uid.items()))
    split_ics = _serialize_segment(component_type, split_comps, cal.timezones)
    split_item = _select_edited_component(
        split_comps, recurrence_id=None, timezones=cal.timezones
    )
    return EditPlan(
        primary=primary,
        split=SerializedItem(uid=split_uid, ics_data=split_ics, item=split_item),
    )


def apply_delete(
    ics_data: str,
    component_type: MutableComponentType,
    uid: str,
    *,
    recurrence_id: str | None = None,
    recurrence_range: Range = Range.NONE,
) -> str | None:
    """Delete a component or recurrence slice; return updated ICS or `None` to remove the resource."""
    cal, resolved_uid = _require_single_component_calendar(
        ics_data, component_type, expected_uid=uid
    )
    try:
        _store_for(cal, component_type).delete(
            resolved_uid,
            recurrence_id=recurrence_id,
            recurrence_range=recurrence_range,
        )
    except StoreError as err:
        raise CalDavError(str(err)) from err
    if not _component_list(cal, component_type):
        return None
    return IcsCalendarStream.calendar_to_ics(cal, options=_CRLF_OPTIONS)
