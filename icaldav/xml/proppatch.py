"""CalDAV MKCALENDAR XML helpers."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence

from icaldav.protocol import CALDAV, CalDavAttr, CalDavDataTag, CalDavProp, CalDavTag
from icaldav.webdav.protocol import DAV, DavTag
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import encode_infoset, serialize_xml
from icaldav.webdav.xml.dom import Ns, el
from icaldav.webdav.xml.namespaces import DAV_PROP
from icaldav.webdav.xml.proppatch import build_property_element, parse_property_update

_C = Ns(CALDAV)
_D = Ns(DAV)


def build_mkcalendar_xml(set_props: Mapping[PropertyTag, str]) -> bytes:
    """Build an RFC 4791 §5.3.1 `<CALDAV:mkcalendar>` XML request body.

    Accepts plain text values or encoded XML Infoset property payloads (whose root
    tag must match the corresponding `PropertyTag`). Raises `ValueError` if
    `set_props` is empty, contains a null-namespace tag, or has a mismatched
    Infoset root tag.
    """
    if not set_props:
        raise ValueError("CALDAV:mkcalendar requires at least one property in DAV:set")
    children: list[ET.Element] = []
    for tag, val in set_props.items():
        if not tag.namespace:
            raise ValueError(
                f"CALDAV:mkcalendar property tag must have a namespace: {tag!r}"
            )
        children.append(build_property_element(tag, val))
    return serialize_xml(
        el(_C(CalDavTag.MKCALENDAR), el(_D(DavTag.SET), el(DAV_PROP, *children)))
    )


def parse_mkcalendar_request(xml_bytes: bytes) -> dict[PropertyTag, str]:
    """Parse an optional RFC 4791 §5.3.1 <CALDAV:mkcalendar> XML request body."""
    set_props, _ = parse_property_update(
        xml_bytes,
        expected_root=_C(CalDavTag.MKCALENDAR),
        allow_remove=False,
        allow_null_namespace=False,
        reserved_namespaces=(DAV, CALDAV),
    )
    return set_props


def build_supported_calendar_component_set_element(
    components: Sequence[str],
) -> ET.Element:
    """Build a `<CALDAV:supported-calendar-component-set>` XML element."""
    return el(
        _C(CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET),
        *(el(_C(CalDavDataTag.COMP), attrib={CalDavAttr.NAME: c}) for c in components),
    )


def encode_supported_calendar_component_set(components: Sequence[str]) -> str:
    """Encode component names as a canonical XML Infoset property value."""
    return encode_infoset(build_supported_calendar_component_set_element(components))
