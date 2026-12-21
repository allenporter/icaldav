"""WebDAV PROPPATCH XML request building and parsing.

RFC Reference:
    - RFC 4918 Section 9.2: PROPPATCH Method.
    - RFC 4918 Section 14.20: DAV:propertyupdate Element.
"""

import copy
import logging
import xml.etree.ElementTree as ET
from collections.abc import Sequence

from icaldav.store.types import PropertyTag
from icaldav.xml.namespaces import CALDAV, DAV, XML_INFOSET_PREFIX, XML_NS, qname

_LOGGER = logging.getLogger(__name__)

_CALDAV_MKCALENDAR = qname(CALDAV, "mkcalendar")
_DAV_PROPERTYUPDATE = qname(DAV, "propertyupdate")
_DAV_SET = qname(DAV, "set")
_DAV_REMOVE = qname(DAV, "remove")
_DAV_PROP = qname(DAV, "prop")
_XML_LANG = qname(XML_NS, "lang")


def build_proppatch_xml(
    set_props: dict[PropertyTag, str] | None = None,
    remove_props: Sequence[PropertyTag] | None = None,
) -> bytes:
    """Build a <DAV:propertyupdate> XML request body.

    Args:
        set_props: Mapping of PropertyTag to string values to set.
        remove_props: Sequence of PropertyTag items to remove.

    Returns:
        UTF-8 encoded XML byte string.
    """
    root = ET.Element(_DAV_PROPERTYUPDATE)

    if set_props:
        set_elem = ET.SubElement(root, _DAV_SET)
        prop_elem = ET.SubElement(set_elem, _DAV_PROP)
        for tag, val in set_props.items():
            p_child = ET.SubElement(prop_elem, qname(tag.namespace, tag.name))
            p_child.text = val

    if remove_props:
        remove_elem = ET.SubElement(root, _DAV_REMOVE)
        prop_elem = ET.SubElement(remove_elem, _DAV_PROP)
        for tag in remove_props:
            ET.SubElement(prop_elem, qname(tag.namespace, tag.name))

    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _parse_tag(tag_str: str) -> PropertyTag:
    if tag_str.startswith("{") and "}" in tag_str:
        ns, name = tag_str[1:].split("}", 1)
    else:
        ns, name = DAV, tag_str
    return PropertyTag(namespace=ns, name=name)


def _effective_xml_lang(elem: ET.Element, inherited_lang: str | None) -> str | None:
    """Resolve `xml:lang` on `elem`, respecting explicit `xml:lang=""` reset (XML 1.0 §2.12)."""
    if _XML_LANG in elem.attrib:
        return elem.attrib[_XML_LANG] or None
    return inherited_lang


def _extract_property_value(elem: ET.Element, inherited_lang: str | None) -> str:
    """Extract a dead-property value, preserving full XML Infoset and `xml:lang` when needed."""
    effective_lang = _effective_xml_lang(elem, inherited_lang)
    needs_infoset = len(elem) > 0 or bool(elem.attrib) or effective_lang is not None
    if not needs_infoset:
        return elem.text or ""

    elem_copy = copy.deepcopy(elem)
    elem_copy.tail = None
    if _XML_LANG not in elem_copy.attrib and effective_lang is not None:
        elem_copy.set(_XML_LANG, effective_lang)
    return f"{XML_INFOSET_PREFIX}{ET.tostring(elem_copy, encoding='unicode')}"


def _apply_prop_element(
    action_tag: str,
    prop_elem: ET.Element,
    inherited_lang: str | None,
    set_props: dict[PropertyTag, str],
    remove_props: list[PropertyTag],
) -> None:
    """Fold a single `<DAV:set>` or `<DAV:remove>` property instruction in document order."""
    tag = _parse_tag(prop_elem.tag)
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


def _process_action_element(
    action: ET.Element,
    inherited_lang: str | None,
    set_props: dict[PropertyTag, str],
    remove_props: list[PropertyTag],
) -> None:
    if action.tag not in (_DAV_SET, _DAV_REMOVE):
        return
    action_lang = _effective_xml_lang(action, inherited_lang)

    for prop_wrapper in action:
        if prop_wrapper.tag != _DAV_PROP:
            continue
        wrapper_lang = _effective_xml_lang(prop_wrapper, action_lang)
        for prop_elem in prop_wrapper:
            _apply_prop_element(
                action.tag, prop_elem, wrapper_lang, set_props, remove_props
            )


def parse_proppatch_request(
    xml_bytes: bytes,
) -> tuple[dict[PropertyTag, str], list[PropertyTag]]:
    """Parse a <DAV:propertyupdate> XML request body in document order (RFC 4918 §9.2).

    Args:
        xml_bytes: Raw XML byte string from HTTP request.

    Returns:
        Tuple of disjoint (set_properties dict, remove_properties list) representing
        the net document-order effect of all instructions.

    Raises:
        ValueError: If XML is invalid or root is not <DAV:propertyupdate>.
    """
    if not xml_bytes or not xml_bytes.strip():
        return {}, []

    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as err:
        raise ValueError(f"Invalid XML payload: {err}") from err

    if root.tag != _DAV_PROPERTYUPDATE:
        raise ValueError(f"Expected root tag 'propertyupdate', got '{root.tag}'")

    root_lang = _effective_xml_lang(root, None)
    set_props: dict[PropertyTag, str] = {}
    remove_props: list[PropertyTag] = []
    for action in root:
        _process_action_element(action, root_lang, set_props, remove_props)

    return set_props, remove_props


def parse_mkcalendar_request(xml_bytes: bytes) -> dict[PropertyTag, str]:
    """Parse an optional RFC 4791 §5.3.1 <CALDAV:mkcalendar> XML request body.

    Returns:
        Mapping of PropertyTag to property value from `<DAV:set><DAV:prop>` elements.

    Raises:
        ValueError: If XML is invalid, root is not `<CALDAV:mkcalendar>`, or `<DAV:remove>` is present.
    """
    if not xml_bytes or not xml_bytes.strip():
        return {}

    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as err:
        raise ValueError(f"Invalid XML payload: {err}") from err

    if root.tag != _CALDAV_MKCALENDAR:
        raise ValueError(f"Expected root tag 'mkcalendar', got '{root.tag}'")

    root_lang = _effective_xml_lang(root, None)
    set_props: dict[PropertyTag, str] = {}
    remove_props: list[PropertyTag] = []
    for action in root:
        if action.tag == _DAV_REMOVE:
            raise ValueError("CALDAV:mkcalendar does not permit DAV:remove")
        _process_action_element(action, root_lang, set_props, remove_props)
    return set_props


def extract_plain_text_property_value(stored_value: str) -> str:
    """Extract plain PCDATA text from a stored dead-property value (unwrapping XML Infoset if needed).

    Raises:
        ValueError: If the stored XML Infoset element contains child XML elements.
    """
    if not stored_value.startswith(XML_INFOSET_PREFIX):
        return stored_value
    elem = ET.fromstring(stored_value[len(XML_INFOSET_PREFIX) :])
    if len(elem) > 0:
        raise ValueError(
            "Expected PCDATA-only property value, found child XML elements"
        )
    return elem.text or ""
