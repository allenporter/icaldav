"""CalDAV MKCALENDAR XML helpers and compatibility re-exports of `icaldav.webdav.xml.proppatch`."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence

from icaldav.protocol import CalDavAttr, CalDavDataTag, CalDavTag
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import encode_infoset
from icaldav.webdav.xml.namespaces import qname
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


def parse_mkcalendar_request(xml_bytes: bytes) -> dict[PropertyTag, str]:
    """Parse an optional RFC 4791 §5.3.1 <CALDAV:mkcalendar> XML request body."""
    set_props, _ = parse_property_update(
        xml_bytes,
        expected_root=_CALDAV_MKCALENDAR,
        allow_remove=False,
        allow_null_namespace=False,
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
