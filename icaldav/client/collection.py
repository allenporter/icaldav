"""CalDAV collection-creation property helpers for MKCALENDAR and Extended MKCOL."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from icaldav.protocol import CALDAV, CalDavProp, CalDavTag
from icaldav.webdav.protocol import DAV, DavProp, DavTag
from icaldav.webdav.store.types import PropertyTag
from icaldav.xml.codec import normalize_component_name
from icaldav.xml.proppatch import encode_supported_calendar_component_set

__all__ = ["CALENDAR_RESOURCETYPES", "build_mkcalendar_props"]

CALENDAR_RESOURCETYPES: tuple[PropertyTag, ...] = (
    PropertyTag(DAV, DavTag.COLLECTION),
    PropertyTag(CALDAV, CalDavTag.CALENDAR),
)
"""RFC 5689 §4.1.1 `DAV:resourcetype` entries for creating a CalDAV calendar collection."""

_CALDAV_DESCRIPTION_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_DESCRIPTION)
_CALDAV_TIMEZONE_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE)
_CALDAV_TIMEZONE_ID_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE_ID)
_CALDAV_COMPONENT_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)
_DAV_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)


def _normalize_supported_components(components: Sequence[str]) -> tuple[str, ...]:
    """Validate and uppercase non-empty ASCII calendar component names preserving order."""
    if isinstance(components, (str, bytes)):
        raise TypeError(
            "supported_components must be a sequence of strings, not str or bytes"
        )
    if not components:
        raise ValueError("supported_components must contain at least one component")
    return tuple(dict.fromkeys(normalize_component_name(raw) for raw in components))


def build_mkcalendar_props(
    *,
    displayname: str | None,
    description: str | None,
    supported_components: Sequence[str] | None,
    timezone: str | None,
    timezone_id: str | None,
    set_props: Mapping[PropertyTag, str] | None,
) -> dict[PropertyTag, str]:
    """Merge convenience MKCALENDAR properties with `set_props`, rejecting duplicates."""
    if timezone_id is not None and (
        not timezone_id or timezone_id != timezone_id.strip()
    ):
        raise ValueError(
            "timezone_id must be non-empty without leading or trailing whitespace"
        )
    convenience: dict[PropertyTag, str] = {
        tag: value
        for tag, value in (
            (_DAV_DISPLAYNAME_TAG, displayname),
            (_CALDAV_DESCRIPTION_TAG, description),
            (_CALDAV_TIMEZONE_TAG, timezone),
            (_CALDAV_TIMEZONE_ID_TAG, timezone_id),
        )
        if value is not None
    }
    if supported_components is not None:
        convenience[_CALDAV_COMPONENT_SET_TAG] = (
            encode_supported_calendar_component_set(
                _normalize_supported_components(supported_components)
            )
        )
    merged = convenience if set_props is None else {**convenience, **set_props}
    if set_props is not None and (overlap := convenience.keys() & set_props.keys()):
        tags = ", ".join(f"{{{t.namespace}}}{t.name}" for t in overlap)
        raise ValueError(
            f"Duplicate MKCALENDAR properties in kwargs and set_props: {tags}"
        )
    if {_CALDAV_TIMEZONE_TAG, _CALDAV_TIMEZONE_ID_TAG} <= merged.keys():
        raise ValueError("Cannot specify both timezone and timezone_id on MKCALENDAR")
    return merged
