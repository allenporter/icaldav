"""CalDAV XML codec extensions and re-exports of `icaldav.webdav.xml.codec`."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from icaldav.protocol import (
    register_supported_calendar_component_set_decoder,
)
from icaldav.webdav.xml.codec import (
    MAX_XML_DEPTH as MAX_XML_DEPTH,
)
from icaldav.webdav.xml.codec import (
    append_href as append_href,
)
from icaldav.webdav.xml.codec import (
    append_prop_elements as append_prop_elements,
)
from icaldav.webdav.xml.codec import (
    append_propstat as append_propstat,
)
from icaldav.webdav.xml.codec import (
    assert_element_only as assert_element_only,
)
from icaldav.webdav.xml.codec import (
    assert_empty_element as assert_empty_element,
)
from icaldav.webdav.xml.codec import (
    decode_infoset as decode_infoset,
)
from icaldav.webdav.xml.codec import (
    effective_xml_lang as effective_xml_lang,
)
from icaldav.webdav.xml.codec import (
    encode_infoset as encode_infoset,
)
from icaldav.webdav.xml.codec import (
    extract_infoset_hrefs as extract_infoset_hrefs,
)
from icaldav.webdav.xml.codec import (
    extract_plain_text_property_value as extract_plain_text_property_value,
)
from icaldav.webdav.xml.codec import (
    format_etag as format_etag,
)
from icaldav.webdav.xml.codec import (
    format_http_date as format_http_date,
)
from icaldav.webdav.xml.codec import (
    format_http_status as format_http_status,
)
from icaldav.webdav.xml.codec import (
    is_infoset_value as is_infoset_value,
)
from icaldav.webdav.xml.codec import (
    optional_single_child as optional_single_child,
)
from icaldav.webdav.xml.codec import (
    parse_clark_tag as parse_clark_tag,
)
from icaldav.webdav.xml.codec import (
    parse_http_status as parse_http_status,
)
from icaldav.webdav.xml.codec import (
    parse_prop_tag_list as parse_prop_tag_list,
)
from icaldav.webdav.xml.codec import (
    parse_root_tag as parse_root_tag,
)
from icaldav.webdav.xml.codec import (
    parse_xml as parse_xml,
)
from icaldav.webdav.xml.codec import (
    parse_xml_tolerant as parse_xml_tolerant,
)
from icaldav.webdav.xml.codec import (
    peek_root_tag as peek_root_tag,
)
from icaldav.webdav.xml.codec import (
    qname_tag as qname_tag,
)
from icaldav.webdav.xml.codec import (
    require_single_child as require_single_child,
)
from icaldav.webdav.xml.codec import (
    serialize_xml as serialize_xml,
)
from icaldav.webdav.xml.codec import (
    strip_infoset_prefix as strip_infoset_prefix,
)
from icaldav.webdav.xml.codec import (
    unquote_etag as unquote_etag,
)
from icaldav.xml.namespaces import CALDAV, XML_LANG, CalDavProp, qname

_CALDAV_COMP = qname(CALDAV, "comp")
_CALDAV_SUPPORTED_COMPONENT_SET = qname(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)


def _parse_comp_name(child: ET.Element) -> str:
    """Extract and validate a single empty `<CALDAV:comp name="..."/>` element."""
    if child.tag != _CALDAV_COMP:
        raise ValueError(
            f"Expected {_CALDAV_COMP} inside CALDAV:supported-calendar-component-set, got {child.tag!r}"
        )
    assert_empty_element(child, "CALDAV:comp")
    if set(child.attrib) != {"name"}:
        raise ValueError("CALDAV:comp must specify only a name attribute")
    raw_name = child.attrib["name"]
    # Require ASCII before uppercasing so non-ASCII lookalikes (e.g. U+017F) do not fold.
    if not raw_name or not raw_name.isascii() or raw_name != raw_name.strip():
        raise ValueError(f"Invalid CALDAV:comp name attribute: {raw_name!r}")
    return raw_name.upper()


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
