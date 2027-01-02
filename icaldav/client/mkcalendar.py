"""CalDAV `MKCALENDAR` request building and client helper (RFC 4791 §5.3.1)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from icaldav.protocol import CALDAV, CalDavProp
from icaldav.webdav.client.transport import WebDavTransport, apply_precondition_headers
from icaldav.webdav.protocol import DAV, DavProp, HttpHeader, HttpMethod, MediaType
from icaldav.webdav.store.types import PropertyTag
from icaldav.xml.codec import normalize_component_name
from icaldav.xml.proppatch import (
    build_mkcalendar_xml,
    encode_supported_calendar_component_set,
)

__all__ = ["mkcalendar_resource"]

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


def _build_mkcalendar_props(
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


async def mkcalendar_resource(
    transport: WebDavTransport,
    url: str,
    *,
    displayname: str | None = None,
    description: str | None = None,
    supported_components: Sequence[str] | None = None,
    timezone: str | None = None,
    timezone_id: str | None = None,
    set_props: Mapping[PropertyTag, str] | None = None,
    if_header: str | None = None,
) -> int:
    """Create a new calendar collection via MKCALENDAR (RFC 4791 §5.3.1), returning HTTP 201."""
    props = _build_mkcalendar_props(
        displayname=displayname,
        description=description,
        supported_components=supported_components,
        timezone=timezone,
        timezone_id=timezone_id,
        set_props=set_props,
    )
    headers: dict[str, str] = {}
    body: bytes | None = None
    if props:
        body = build_mkcalendar_xml(props)
        headers[HttpHeader.CONTENT_TYPE] = MediaType.XML_UTF8
    apply_precondition_headers(headers, if_header=if_header)
    async with transport.request(
        HttpMethod.MKCALENDAR,
        url,
        data=body,
        headers=headers,
        expected_status=201,
    ) as resp:
        return resp.status
