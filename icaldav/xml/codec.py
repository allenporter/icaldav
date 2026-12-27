"""CalDAV XML codec extensions and re-exports of `icaldav.webdav.xml.codec`."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from icaldav.protocol import (
    CalDavAttr,
    CalDavDataTag,
    register_supported_calendar_component_set_decoder,
)
from icaldav.webdav.xml.codec import (
    assert_empty_reserved_element,
    decode_infoset,
    is_infoset_value,
    parse_clark_tag,
)
from icaldav.webdav.xml.dom import XmlReader
from icaldav.webdav.xml.namespaces import DAV, qname
from icaldav.xml.namespaces import CALDAV, CalDavProp

_CALDAV_COMP = qname(CALDAV, CalDavDataTag.COMP)
_CALDAV_SUPPORTED_COMPONENT_SET = qname(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)
_RESERVED_NS = (DAV, CALDAV)
_ALLOWED_COMPONENT_SET_CHILDREN = frozenset({_CALDAV_COMP})
_ALLOWED_COMP_ATTRS = frozenset({CalDavAttr.NAME})


def _reject_disallowed_attrs(
    elem: ET.Element, label: str, *, allowed: frozenset[str]
) -> None:
    """Reject unexpected bare and reserved-namespace attributes while ignoring foreign extensions."""
    for attr in elem.attrib:
        if attr in allowed:
            continue
        # parse_clark_tag rejects unqualified attributes while permitting foreign-namespace attrs and xml:lang.
        tag = parse_clark_tag(attr)
        if tag.namespace in _RESERVED_NS:
            raise ValueError(f"{label} contains unexpected attribute: {attr!r}")


def normalize_component_name(raw_name: str) -> str:
    """Validate and uppercase a non-blank, unpadded ASCII iCalendar component name."""
    # Require ASCII before uppercasing so non-ASCII lookalikes (e.g. U+017F) do not fold.
    if not raw_name or not raw_name.isascii() or raw_name != raw_name.strip():
        raise ValueError(f"Invalid CALDAV:comp name attribute: {raw_name!r}")
    return raw_name.upper()


def _parse_comp_name(child: ET.Element) -> str:
    """Extract and validate a `<CALDAV:comp name="..."/>` element, ignoring foreign extensions."""
    assert_empty_reserved_element(child, "CALDAV:comp", _RESERVED_NS)
    _reject_disallowed_attrs(child, "CALDAV:comp", allowed=_ALLOWED_COMP_ATTRS)
    if CalDavAttr.NAME not in child.attrib:
        raise ValueError("CALDAV:comp must specify a name attribute")
    return normalize_component_name(child.attrib[CalDavAttr.NAME])


def parse_supported_calendar_component_set(raw_value: str) -> tuple[str, ...]:
    """Parse an incoming or stored RFC 4791 §5.2.3 `<CALDAV:supported-calendar-component-set>` Infoset value.

    Allows inherited `xml:lang` and ignores foreign-namespace extension elements
    and attributes (RFC 4918 §17); returns uppercased, deduplicated component
    names in document order.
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
    _reject_disallowed_attrs(
        elem,
        "CALDAV:supported-calendar-component-set",
        allowed=frozenset(),
    )
    reader = XmlReader(
        elem,
        "CALDAV:supported-calendar-component-set",
        allowed=_ALLOWED_COMPONENT_SET_CHILDREN,
        reserved=_RESERVED_NS,
    )
    comp_children = reader.many(_CALDAV_COMP)
    if not comp_children:
        raise ValueError(
            "CALDAV:supported-calendar-component-set must contain at least one CALDAV:comp element"
        )
    return tuple(dict.fromkeys(_parse_comp_name(child) for child in comp_children))


register_supported_calendar_component_set_decoder(
    parse_supported_calendar_component_set
)
