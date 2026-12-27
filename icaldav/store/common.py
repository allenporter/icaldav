"""Backend-neutral CalDAV/WebDAV storage validation and iCalendar helpers."""

from __future__ import annotations

from ical.exceptions import CalendarError
from ical.parsing.component import parse_content

from icaldav.protocol import (
    CALENDAR_CONTENT_TYPE,
    DEFAULT_CALENDAR_CONTENT_TYPE,
    ICalComponent,
    ICalProp,
)
from icaldav.store.types import CollectionKind
from icaldav.webdav.protocol import Depth
from icaldav.webdav.store.types import CollectionPath


def extract_calendar_uid_raw(ics_data: str) -> str | None:
    """Extract a shared non-empty UID from raw iCalendar text without synthesizing defaults."""
    if not ics_data or not ics_data.strip():
        return None
    try:
        parsed = parse_content(ics_data)
    except (CalendarError, ValueError):
        return None
    if len(parsed) != 1 or parsed[0].name.upper() != ICalComponent.VCALENDAR:
        return None
    uids: list[str | None] = []
    for comp in parsed[0].components:
        if comp.name.upper() == ICalComponent.VTIMEZONE:
            continue
        vals = [
            p.value.strip()
            for p in comp.properties
            if p.name.upper() == ICalProp.UID and p.value and p.value.strip()
        ]
        uids.append(vals[0] if len(vals) == 1 else None)
    if not uids or any(u is None for u in uids) or len(set(uids)) != 1:
        return None
    return uids[0]


def normalize_calendar_content_type(
    normalized_type: str, coll_kind: CollectionKind | None
) -> str:
    """Normalize `text/calendar` uploads in calendar collections to UTF-8."""
    if coll_kind == CollectionKind.CALENDAR and (
        normalized_type.split(";", 1)[0].strip().lower() == CALENDAR_CONTENT_TYPE
    ):
        return DEFAULT_CALENDAR_CONTENT_TYPE
    return normalized_type


def validate_collection_pair(
    source: CollectionPath | str,
    destination: CollectionPath | str,
    *,
    depth: str,
    is_move: bool,
) -> tuple[str, str]:
    """Validate and return canonical non-root `(src_str, dst_str)` collection paths."""
    src_str = CollectionPath.parse(source).canonical
    dst_str = CollectionPath.parse(destination).canonical
    if src_str == "/" or dst_str == "/":
        raise ValueError("Cannot copy or move root collection '/'")
    if src_str != dst_str and (
        dst_str.startswith(f"{src_str}/") or src_str.startswith(f"{dst_str}/")
    ):
        raise ValueError(
            "Cannot copy or move collection across ancestor/descendant boundary: "
            f"{src_str!r} -> {dst_str!r}"
        )
    if not is_move and depth not in (Depth.ZERO, Depth.INFINITY):
        raise ValueError(f"Invalid collection COPY depth: {depth!r}")
    return src_str, dst_str
