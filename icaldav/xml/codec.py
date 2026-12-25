"""CalDAV XML codec extensions and re-exports of `icaldav.webdav.xml.codec`."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from icaldav.protocol import (
    CalDavAttr,
    CalDavDataTag,
    register_supported_calendar_component_set_decoder,
)
from icaldav.webdav.xml.codec import (
    assert_element_only,
    assert_empty_element,
    decode_infoset,
    is_infoset_value,
)
from icaldav.webdav.xml.namespaces import XML_LANG, qname
from icaldav.xml.namespaces import CALDAV, CalDavProp

_CALDAV_COMP = qname(CALDAV, CalDavDataTag.COMP)
_CALDAV_SUPPORTED_COMPONENT_SET = qname(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)


def normalize_component_name(raw_name: str) -> str:
    """Validate and uppercase a non-blank, unpadded ASCII iCalendar component name."""
    # Require ASCII before uppercasing so non-ASCII lookalikes (e.g. U+017F) do not fold.
    if not raw_name or not raw_name.isascii() or raw_name != raw_name.strip():
        raise ValueError(f"Invalid CALDAV:comp name attribute: {raw_name!r}")
    return raw_name.upper()


def _parse_comp_name(child: ET.Element) -> str:
    """Extract and validate a single empty `<CALDAV:comp name="..."/>` element."""
    if child.tag != _CALDAV_COMP:
        raise ValueError(
            f"Expected {_CALDAV_COMP} inside CALDAV:supported-calendar-component-set, got {child.tag!r}"
        )
    assert_empty_element(child, "CALDAV:comp")
    if set(child.attrib) != {CalDavAttr.NAME}:
        raise ValueError("CALDAV:comp must specify only a name attribute")
    return normalize_component_name(child.attrib[CalDavAttr.NAME])


def parse_supported_calendar_component_set(raw_value: str) -> tuple[str, ...]:
    """Parse an incoming or stored RFC 4791 §5.2.3 `<CALDAV:supported-calendar-component-set>` Infoset value.

    Allows inherited `xml:lang` on the root element and returns uppercased,
    deduplicated component names in document order.
    """
    if not is_infoset_value(raw_value):
        raise ValueError(
            "CALDAV:supported-calendar-component-set must contain at least one CALDAV:comp element"
        )
    elem = decode_infoset(raw_value)
    if elem.tag != _CALDAV_SUPPORTED_COMPONENT_SET:
        raise ValueError(
            f"Expected {_CALDAV_SUPPORTED_COMPONENT_SET}, got {elem.tag!r}"
        )
    if set(elem.attrib) - {XML_LANG}:
        raise ValueError(
            "CALDAV:supported-calendar-component-set contains unexpected attributes"
        )
    assert_element_only(elem, "CALDAV:supported-calendar-component-set")
    if len(elem) == 0:
        raise ValueError(
            "CALDAV:supported-calendar-component-set must contain at least one CALDAV:comp element"
        )
    return tuple(dict.fromkeys(_parse_comp_name(child) for child in elem))


register_supported_calendar_component_set_decoder(
    parse_supported_calendar_component_set
)
