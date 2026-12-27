"""CalDAV MKCALENDAR XML helpers and compatibility re-exports of `icaldav.webdav.xml.proppatch`."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence

from icaldav.protocol import CalDavAttr, CalDavDataTag, CalDavTag
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import (
    decode_infoset,
    encode_infoset,
    is_infoset_value,
    qname_tag,
    serialize_xml,
)
from icaldav.webdav.xml.namespaces import DAV, DAV_PROP, DavTag, qname
from icaldav.webdav.xml.proppatch import (
    parse_property_update,
)
from icaldav.xml.codec import (
    parse_supported_calendar_component_set as parse_supported_calendar_component_set,
)
from icaldav.xml.namespaces import CALDAV, CalDavProp

_CALDAV_MKCALENDAR = qname(CALDAV, CalDavTag.MKCALENDAR)
_CALDAV_COMP = qname(CALDAV, CalDavDataTag.COMP)
_CALDAV_SUPPORTED_COMPONENT_SET = qname(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)
_DAV_SET = qname(DAV, DavTag.SET)


def build_mkcalendar_xml(set_props: Mapping[PropertyTag, str]) -> bytes:
    """Build an RFC 4791 §5.3.1 `<CALDAV:mkcalendar>` XML request body.

    Accepts plain text values or encoded XML Infoset property payloads (whose root
    tag must match the corresponding `PropertyTag`). Raises `ValueError` if
    `set_props` is empty, contains a null-namespace tag, or has a mismatched
    Infoset root tag.
    """
    if not set_props:
        raise ValueError("CALDAV:mkcalendar requires at least one property in DAV:set")
    root = ET.Element(_CALDAV_MKCALENDAR)
    set_elem = ET.SubElement(root, _DAV_SET)
    prop_elem = ET.SubElement(set_elem, DAV_PROP)
    for tag, val in set_props.items():
        if not tag.namespace:
            raise ValueError(
                f"CALDAV:mkcalendar property tag must have a namespace: {tag!r}"
            )
        expected_tag = qname_tag(tag)
        if is_infoset_value(val):
            decoded = decode_infoset(val)
            if decoded.tag != expected_tag:
                raise ValueError(
                    f"Infoset root tag {decoded.tag!r} does not match {expected_tag!r}"
                )
            prop_elem.append(decoded)
        else:
            ET.SubElement(prop_elem, expected_tag).text = val
    return serialize_xml(root)


def parse_mkcalendar_request(xml_bytes: bytes) -> dict[PropertyTag, str]:
    """Parse an optional RFC 4791 §5.3.1 <CALDAV:mkcalendar> XML request body."""
    set_props, _ = parse_property_update(
        xml_bytes,
        expected_root=_CALDAV_MKCALENDAR,
        allow_remove=False,
        allow_null_namespace=False,
        reserved_namespaces=(DAV, CALDAV),
    )
    return set_props


def build_supported_calendar_component_set_element(
    components: Sequence[str],
) -> ET.Element:
    """Build a `<CALDAV:supported-calendar-component-set>` XML element."""
    sccs = ET.Element(_CALDAV_SUPPORTED_COMPONENT_SET)
    for comp in components:
        ET.SubElement(sccs, _CALDAV_COMP, attrib={CalDavAttr.NAME: comp})
    return sccs


def encode_supported_calendar_component_set(components: Sequence[str]) -> str:
    """Encode component names as a canonical XML Infoset property value."""
    return encode_infoset(build_supported_calendar_component_set_element(components))
