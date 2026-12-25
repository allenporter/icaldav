"""CalDAV MKCALENDAR XML helpers and compatibility re-exports of `icaldav.webdav.xml.proppatch`."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence

from icaldav.store.types import PropertyTag
from icaldav.webdav.xml.proppatch import (
    build_proppatch_response_xml as build_proppatch_response_xml,
)
from icaldav.webdav.xml.proppatch import (
    build_proppatch_xml as build_proppatch_xml,
)
from icaldav.webdav.xml.proppatch import (
    parse_property_update,
)
from icaldav.webdav.xml.proppatch import (
    parse_proppatch_request as parse_proppatch_request,
)
from icaldav.webdav.xml.proppatch import (
    parse_proppatch_response as parse_proppatch_response,
)
from icaldav.xml.codec import encode_infoset
from icaldav.xml.codec import (
    parse_supported_calendar_component_set as parse_supported_calendar_component_set,
)
from icaldav.xml.namespaces import CALDAV, CalDavProp, qname

_CALDAV_MKCALENDAR = qname(CALDAV, "mkcalendar")
_CALDAV_COMP = qname(CALDAV, "comp")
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
        ET.SubElement(sccs, _CALDAV_COMP, attrib={"name": comp})
    return sccs


def encode_supported_calendar_component_set(components: Sequence[str]) -> str:
    """Encode component names as a canonical XML Infoset property value."""
    return encode_infoset(build_supported_calendar_component_set_element(components))
