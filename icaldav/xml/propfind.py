"""CalDAV PROPFIND XML extensions layered over `icaldav.webdav.xml.propfind`."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass
from functools import partial
from typing import Any

from icaldav.protocol import CalDavAttr, CalDavTag
from icaldav.webdav.engine.expand import (
    extract_property_hrefs as extract_property_hrefs,
)
from icaldav.webdav.engine.models import WebDavMultiStatus
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import append_href, parse_http_status, parse_xml
from icaldav.webdav.xml.namespaces import (
    DAV,
    DAV_HREF,
    DAV_MULTISTATUS,
    DAV_PROP,
    DAV_PROPSTAT,
    DAV_RESPONSE,
    DAV_STATUS,
    DavProp,
    DavTag,
    qname,
)
from icaldav.webdav.xml.propfind import (
    PropfindItem as WebDavPropfindItem,
)
from icaldav.webdav.xml.propfind import (
    Propstat,
    build_resourcetype_element,
    extract_hrefs,
)
from icaldav.webdav.xml.propfind import (
    build_propfind_response_xml as _build_webdav_propfind_response_xml,
)
from icaldav.webdav.xml.propfind import (
    build_resolved_property_element as _build_webdav_resolved_property_element,
)
from icaldav.webdav.xml.propfind import (
    parse_multistatus_xml as _parse_webdav_multistatus_xml,
)
from icaldav.xml.namespaces import CALDAV, CALSERVER, CalDavProp, CalServerProp
from icaldav.xml.proppatch import build_supported_calendar_component_set_element

_DAV_RESOURCETYPE_TAG = PropertyTag(DAV, DavProp.RESOURCETYPE)
_DAV_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)
_DAV_COLLECTION_TAG = PropertyTag(DAV, DavTag.COLLECTION)
_CALDAV_CALENDAR_TAG = PropertyTag(CALDAV, CalDavTag.CALENDAR)
_DAV_CURRENT_USER_PRINCIPAL_TAG = PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL)
_CALDAV_HOME_SET_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_HOME_SET)
_CALDAV_DESCRIPTION_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_DESCRIPTION)
_CALDAV_SUPPORTED_COLLATION = qname(CALDAV, CalDavTag.SUPPORTED_COLLATION)
_CALDAV_CALENDAR = qname(CALDAV, CalDavTag.CALENDAR)
CALDAV_HREF_SET_PROPS = frozenset(
    {
        qname(CALDAV, CalDavProp.CALENDAR_HOME_SET),
        qname(CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET),
    }
)


@dataclass
class PropfindItem(WebDavPropfindItem):
    """Represents a single `<DAV:response>` element with CalDAV helpers."""

    @property
    def is_calendar(self) -> bool:
        """Return True if any 200 propstat identifies this resource as a CalDAV calendar."""
        return any(
            ps.status_code == 200
            and _CALDAV_CALENDAR_TAG in ps.properties.get(_DAV_RESOURCETYPE_TAG, ())
            for ps in self.propstats
        )


def parse_multistatus_xml(xml_bytes: bytes) -> list[PropfindItem]:
    """Parse a WebDAV `<DAV:multistatus>` XML response body into CalDAV `PropfindItem` instances."""
    items = _parse_webdav_multistatus_xml(
        xml_bytes, extra_href_set_props=CALDAV_HREF_SET_PROPS
    )
    return [PropfindItem(href=item.href, propstats=item.propstats) for item in items]


def _build_caldav_property(
    name: str, val: Any, *, base_path: str = ""
) -> ET.Element | None:
    if name in (CalDavProp.CALENDAR_HOME_SET, CalDavProp.CALENDAR_USER_ADDRESS_SET):
        elem = ET.Element(qname(CALDAV, name))
        append_href(elem, val, base_path=base_path)
        return elem

    if name == CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET:
        return build_supported_calendar_component_set_element(val)

    if name == CalDavProp.SUPPORTED_CALENDAR_DATA:
        scd = ET.Element(qname(CALDAV, CalDavProp.SUPPORTED_CALENDAR_DATA))
        for content_type, version in val:
            ET.SubElement(
                scd,
                qname(CALDAV, CalDavProp.CALENDAR_DATA),
                attrib={
                    CalDavAttr.CONTENT_TYPE: content_type,
                    CalDavAttr.VERSION: version,
                },
            )
        return scd

    if name == CalDavProp.MAX_RESOURCE_SIZE:
        mrs = ET.Element(qname(CALDAV, CalDavProp.MAX_RESOURCE_SIZE))
        mrs.text = str(val)
        return mrs

    if name == CalDavProp.SUPPORTED_COLLATION_SET:
        scs = ET.Element(qname(CALDAV, CalDavProp.SUPPORTED_COLLATION_SET))
        for collation in val:
            ET.SubElement(scs, _CALDAV_SUPPORTED_COLLATION).text = collation
        return scs
    return None


def build_caldav_extension_property(
    tag: PropertyTag, val: Any, *, base_path: str = ""
) -> ET.Element | None:
    """Build XML elements for `CALDAV:` and `CALSERVER:` properties (and calendar resourcetype)."""
    if tag == _DAV_RESOURCETYPE_TAG:
        return build_resourcetype_element(
            val, extra_types={CalDavTag.CALENDAR: _CALDAV_CALENDAR}
        )
    if tag.namespace == CALDAV:
        return _build_caldav_property(tag.name, val, base_path=base_path)
    if tag.namespace == CALSERVER and tag.name == CalServerProp.GETCTAG:
        ctag_elem = ET.Element(qname(CALSERVER, CalServerProp.GETCTAG))
        ctag_elem.text = val
        return ctag_elem
    return None


def _build_resolved_property_element(tag: PropertyTag, val: Any) -> ET.Element:
    """Construct an XML element including CalDAV and CalendarServer live properties."""
    return _build_webdav_resolved_property_element(
        tag, val, extra_property_builder=build_caldav_extension_property
    )


def build_propfind_response_xml(
    multistatus: WebDavMultiStatus, *, base_path: str = ""
) -> bytes:
    """Build a `<DAV:multistatus>` XML response body including CalDAV properties."""
    builder = (
        partial(build_caldav_extension_property, base_path=base_path)
        if base_path
        else build_caldav_extension_property
    )
    return _build_webdav_propfind_response_xml(
        multistatus, extra_property_builder=builder, base_path=base_path
    )


_DAV_RESOURCETYPE = qname(DAV, DavProp.RESOURCETYPE)
_DAV_COLLECTION = qname(DAV, DavTag.COLLECTION)
_DAV_CURRENT_USER_PRINCIPAL = qname(DAV, DavProp.CURRENT_USER_PRINCIPAL)
_DAV_UNAUTHENTICATED = qname(DAV, DavTag.UNAUTHENTICATED)
_DAV_DISPLAYNAME = qname(DAV, DavProp.DISPLAYNAME)
_CALDAV_HOME_SET = qname(CALDAV, CalDavProp.CALENDAR_HOME_SET)
_CALDAV_DESCRIPTION = qname(CALDAV, CalDavProp.CALENDAR_DESCRIPTION)


def _parse_strict_current_user_principal(prop: ET.Element) -> str:
    """Parse `<DAV:current-user-principal>` per RFC 5397 §3 (`unauthenticated | href`)."""
    if len(prop) != 1:
        raise ValueError(
            "DAV:current-user-principal must contain exactly one child element"
        )
    child = prop[0]
    if child.tag == _DAV_UNAUTHENTICATED and len(child) == 0:
        return ""
    if child.tag == DAV_HREF and len(child) == 0 and child.text:
        href = child.text.strip()
        if href:
            return href
    raise ValueError(f"Invalid DAV:current-user-principal child element: {child.tag!r}")


def _parse_strict_discovery_prop(prop: ET.Element) -> tuple[PropertyTag, Any] | None:
    """Parse one Clark-verified discovery property, or return None for ignored tags."""
    if prop.tag == _DAV_RESOURCETYPE:
        rt_tags: list[PropertyTag] = []
        if any(c.tag == _DAV_COLLECTION for c in prop):
            rt_tags.append(_DAV_COLLECTION_TAG)
        if any(c.tag == _CALDAV_CALENDAR for c in prop):
            rt_tags.append(_CALDAV_CALENDAR_TAG)
        return (_DAV_RESOURCETYPE_TAG, rt_tags)
    if prop.tag == _DAV_CURRENT_USER_PRINCIPAL:
        return (
            _DAV_CURRENT_USER_PRINCIPAL_TAG,
            _parse_strict_current_user_principal(prop),
        )
    if prop.tag == _CALDAV_HOME_SET:
        return (_CALDAV_HOME_SET_TAG, extract_hrefs(prop))
    if prop.tag == _DAV_DISPLAYNAME:
        return (
            _DAV_DISPLAYNAME_TAG,
            prop.text.strip() if len(prop) == 0 and prop.text else "",
        )
    if prop.tag == _CALDAV_DESCRIPTION:
        return (
            _CALDAV_DESCRIPTION_TAG,
            prop.text.strip() if len(prop) == 0 and prop.text else "",
        )
    return None


def _parse_strict_discovery_props(propstat_elem: ET.Element) -> dict[PropertyTag, Any]:
    """Extract Clark-verified discovery properties from `<DAV:prop>` children."""
    parsed_props: dict[PropertyTag, Any] = {}
    seen_tags: set[str] = set()
    for ps_child in propstat_elem:
        if ps_child.tag != DAV_PROP:
            continue
        for prop in ps_child:
            entry = _parse_strict_discovery_prop(prop)
            if entry is None:
                continue
            if prop.tag in seen_tags:
                raise ValueError(f"Duplicate property {prop.tag} in DAV:prop")
            seen_tags.add(prop.tag)
            key, val = entry
            parsed_props[key] = val
    return parsed_props


def _parse_strict_discovery_propstat(propstat_elem: ET.Element) -> Propstat:
    """Parse a `<DAV:propstat>` strictly, requiring exactly one valid `<DAV:status>`."""
    status_elems = [c for c in propstat_elem if c.tag == DAV_STATUS]
    status_code = (
        parse_http_status(status_elems[0].text, default=0)
        if len(status_elems) == 1
        else 0
    )
    if status_code != 200:
        return Propstat(status_code=status_code, properties={})
    return Propstat(
        status_code=status_code,
        properties=_parse_strict_discovery_props(propstat_elem),
    )


def parse_discovery_multistatus_xml(xml_bytes: bytes) -> list[PropfindItem]:
    """Strictly parse a `<DAV:multistatus>` response using Clark-notation matching.

    Unlike `parse_multistatus_xml`, this rejects empty, malformed, or wrong-root XML,
    ignores non-standard-namespace elements, requires exactly one valid `<DAV:status>`
    per `<DAV:propstat>` (defaulting to 0 rather than 200), and enforces RFC 5397 §3
    cardinality on `<DAV:current-user-principal>`.

    Raises:
        ValueError: If XML is empty, unsafe, malformed, has a non-`DAV:multistatus` root,
            contains duplicate discovery properties in a `<DAV:prop>`, or has an invalid
            `<DAV:current-user-principal>` value.
    """
    root = parse_xml(xml_bytes, expected_root=DAV_MULTISTATUS)
    items: list[PropfindItem] = []
    for resp_elem in root:
        if resp_elem.tag != DAV_RESPONSE:
            continue
        href = ""
        propstats: list[Propstat] = []
        for child in resp_elem:
            if child.tag == DAV_HREF and len(child) == 0 and child.text:
                href = child.text.strip()
            elif child.tag == DAV_PROPSTAT:
                propstats.append(_parse_strict_discovery_propstat(child))
        if href:
            items.append(PropfindItem(href=href, propstats=propstats))
    return items
