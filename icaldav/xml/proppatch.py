"""WebDAV PROPPATCH and MKCALENDAR XML request/response building and parsing.

RFC Reference:
    - RFC 4918 Section 9.2: PROPPATCH Method.
    - RFC 4918 Section 13: DAV:multistatus Response Schema.
    - RFC 4918 Section 14.19: DAV:propertyupdate Element.
    - RFC 4791 Section 5.3.1: MKCALENDAR Method.
"""

from __future__ import annotations

import copy
import xml.etree.ElementTree as ET
from collections.abc import Sequence

from icaldav.store.types import PropertyTag
from icaldav.xml.codec import (
    append_propstat,
    assert_element_only,
    assert_empty_element,
    decode_infoset,
    effective_xml_lang,
    encode_infoset,
    is_infoset_value,
    parse_clark_tag,
    parse_http_status,
    parse_xml,
    parse_xml_tolerant,
    qname_tag,
    serialize_xml,
)
from icaldav.xml.namespaces import (
    CALDAV,
    DAV,
    DAV_HREF,
    DAV_MULTISTATUS,
    DAV_PROP,
    DAV_RESPONSE,
    DAV_STATUS,
    XML_LANG,
    CalDavProp,
    DavTag,
    qname,
    strip_ns,
)

_CALDAV_MKCALENDAR = qname(CALDAV, "mkcalendar")
_CALDAV_COMP = qname(CALDAV, "comp")
_CALDAV_SUPPORTED_COMPONENT_SET = qname(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)
_DAV_PROPERTYUPDATE = qname(DAV, DavTag.PROPERTYUPDATE)
_DAV_SET = qname(DAV, DavTag.SET)
_DAV_REMOVE = qname(DAV, DavTag.REMOVE)


def build_proppatch_xml(
    set_props: dict[PropertyTag, str] | None = None,
    remove_props: Sequence[PropertyTag] | None = None,
) -> bytes:
    """Build a <DAV:propertyupdate> XML request body."""
    root = ET.Element(_DAV_PROPERTYUPDATE)

    if set_props:
        set_elem = ET.SubElement(root, _DAV_SET)
        prop_elem = ET.SubElement(set_elem, DAV_PROP)
        for tag, val in set_props.items():
            ET.SubElement(prop_elem, qname_tag(tag)).text = val

    if remove_props:
        remove_elem = ET.SubElement(root, _DAV_REMOVE)
        prop_elem = ET.SubElement(remove_elem, DAV_PROP)
        for tag in remove_props:
            ET.SubElement(prop_elem, qname_tag(tag))

    return serialize_xml(root)


def _extract_property_value(elem: ET.Element, inherited_lang: str | None) -> str:
    """Extract a dead-property value, preserving full XML Infoset and `xml:lang` when needed."""
    effective_lang = effective_xml_lang(elem, inherited_lang)
    needs_infoset = len(elem) > 0 or bool(elem.attrib) or effective_lang is not None
    if not needs_infoset:
        return elem.text or ""

    elem_copy = copy.deepcopy(elem)
    elem_copy.tail = None
    if XML_LANG not in elem_copy.attrib and effective_lang is not None:
        elem_copy.set(XML_LANG, effective_lang)
    return encode_infoset(elem_copy)


def _apply_prop_element(
    action_tag: str,
    prop_elem: ET.Element,
    inherited_lang: str | None,
    set_props: dict[PropertyTag, str],
    remove_props: list[PropertyTag],
) -> None:
    """Fold a single `<DAV:set>` or `<DAV:remove>` property instruction in document order."""
    tag = parse_clark_tag(prop_elem.tag, default_ns=DAV)
    if action_tag == _DAV_SET:
        set_props[tag] = _extract_property_value(prop_elem, inherited_lang)
        if tag in remove_props:
            remove_props.remove(tag)
    elif action_tag == _DAV_REMOVE:
        if len(prop_elem) > 0 or bool(prop_elem.text):
            raise ValueError(
                f"RFC 4918 §14.23: property {tag} inside DAV:remove must be empty"
            )
        set_props.pop(tag, None)
        if tag not in remove_props:
            remove_props.append(tag)


def _parse_property_update(
    xml_bytes: bytes,
    *,
    expected_root: str,
    allow_remove: bool,
) -> tuple[dict[PropertyTag, str], list[PropertyTag]]:
    """Parse `<DAV:propertyupdate>` or `<CALDAV:mkcalendar>` property instructions in document order."""
    root = parse_xml(xml_bytes, expected_root=expected_root, allow_empty=True)
    if root is None:
        return {}, []

    root_lang = effective_xml_lang(root, None)
    set_props: dict[PropertyTag, str] = {}
    remove_props: list[PropertyTag] = []
    for action in root:
        if action.tag == _DAV_REMOVE and not allow_remove:
            raise ValueError("CALDAV:mkcalendar does not permit DAV:remove")
        if action.tag not in (_DAV_SET, _DAV_REMOVE):
            continue
        action_lang = effective_xml_lang(action, root_lang)
        for prop_wrapper in action:
            if prop_wrapper.tag != DAV_PROP:
                continue
            wrapper_lang = effective_xml_lang(prop_wrapper, action_lang)
            for prop_elem in prop_wrapper:
                _apply_prop_element(
                    action.tag, prop_elem, wrapper_lang, set_props, remove_props
                )
    return set_props, remove_props


def parse_proppatch_request(
    xml_bytes: bytes,
) -> tuple[dict[PropertyTag, str], list[PropertyTag]]:
    """Parse a <DAV:propertyupdate> XML request body in document order (RFC 4918 §9.2)."""
    return _parse_property_update(
        xml_bytes, expected_root=_DAV_PROPERTYUPDATE, allow_remove=True
    )


def parse_mkcalendar_request(xml_bytes: bytes) -> dict[PropertyTag, str]:
    """Parse an optional RFC 4791 §5.3.1 <CALDAV:mkcalendar> XML request body."""
    set_props, _ = _parse_property_update(
        xml_bytes, expected_root=_CALDAV_MKCALENDAR, allow_remove=False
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


def build_proppatch_response_xml(
    href: str,
    ok_props: Sequence[PropertyTag],
    failed_props: dict[PropertyTag, int] | None = None,
    error_conditions: dict[PropertyTag, tuple[str, str]] | None = None,
) -> bytes:
    """Build a <DAV:multistatus> 207 response XML for a PROPPATCH request (RFC 4918 §9.2.1)."""
    root = ET.Element(DAV_MULTISTATUS)
    response = ET.SubElement(root, DAV_RESPONSE)
    ET.SubElement(response, DAV_HREF).text = href

    if failed_props:
        for tag, status_code in failed_props.items():
            err_cond = (
                (error_conditions or {}).get(
                    tag, (DAV, "cannot-modify-protected-property")
                )
                if status_code == 403
                else None
            )
            append_propstat(
                response,
                [ET.Element(qname_tag(tag))],
                status_code,
                error_condition=err_cond,
            )

        if ok_props:
            append_propstat(response, [ET.Element(qname_tag(t)) for t in ok_props], 424)
    elif ok_props:
        append_propstat(response, [ET.Element(qname_tag(t)) for t in ok_props], 200)

    return serialize_xml(root)


def _process_propstat(
    propstat: ET.Element,
    result: dict[PropertyTag, int],
) -> None:
    if strip_ns(propstat.tag) != DavTag.PROPSTAT:
        return
    status_elem = propstat.find(DAV_STATUS)
    status_code = parse_http_status(
        status_elem.text if status_elem is not None else None, default=200
    )
    prop_elem = propstat.find(DAV_PROP)
    if prop_elem is None:
        return
    for child in prop_elem:
        result[parse_clark_tag(child.tag, default_ns=DAV)] = status_code


def parse_proppatch_response(xml_bytes: bytes) -> dict[PropertyTag, int]:
    """Parse a <DAV:multistatus> PROPPATCH response into a PropertyTag -> status code mapping."""
    root = parse_xml_tolerant(xml_bytes, expected_root=DavTag.MULTISTATUS)
    if root is None:
        return {}

    result: dict[PropertyTag, int] = {}
    for resp in root:
        if strip_ns(resp.tag) == DavTag.RESPONSE:
            for propstat in resp:
                _process_propstat(propstat, result)
    return result
