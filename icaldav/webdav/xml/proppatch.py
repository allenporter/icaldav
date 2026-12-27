"""WebDAV PROPPATCH XML request/response building and parsing.

RFC Reference:
    - RFC 4918 Section 9.2: PROPPATCH Method.
    - RFC 4918 Section 13: DAV:multistatus Response Schema.
    - RFC 4918 Section 14.19: DAV:propertyupdate Element.
"""

from __future__ import annotations

import copy
import xml.etree.ElementTree as ET
from collections.abc import Sequence

from icaldav.webdav.protocol import DavError
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import (
    append_href,
    append_prop_elements,
    append_propstat,
    assert_allowed_children,
    assert_element_only,
    effective_xml_lang,
    encode_infoset,
    parse_clark_tag,
    parse_property_tag,
    parse_xml,
    qname_tag,
    require_single_child,
    serialize_xml,
)
from icaldav.webdav.xml.multistatus import parse_multistatus
from icaldav.webdav.xml.namespaces import (
    DAV,
    DAV_MULTISTATUS,
    DAV_PROP,
    DAV_RESPONSE,
    XML_LANG,
    DavTag,
    qname,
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
        append_prop_elements(remove_elem, remove_props)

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
    *,
    allow_null_namespace: bool,
) -> None:
    """Fold a single `<DAV:set>` or `<DAV:remove>` property instruction in document order."""
    tag = (
        parse_property_tag(prop_elem.tag)
        if allow_null_namespace
        else parse_clark_tag(prop_elem.tag)
    )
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


_ALLOWED_PROPPATCH_CHILDREN = frozenset({_DAV_SET, _DAV_REMOVE})
_ALLOWED_SET_ONLY_CHILDREN = frozenset({_DAV_SET})
_ALLOWED_ACTION_CHILDREN = frozenset({DAV_PROP})


def _collect_update_actions(
    root: ET.Element,
    *,
    expected_root: str,
    allow_remove: bool,
    reserved_namespaces: tuple[str, ...],
) -> list[ET.Element]:
    """Validate direct children of `<DAV:propertyupdate>` or `<CALDAV:mkcalendar>`."""
    if not allow_remove and any(child.tag == _DAV_REMOVE for child in root):
        raise ValueError(f"{expected_root} does not permit DAV:remove")
    allowed_actions = (
        _ALLOWED_PROPPATCH_CHILDREN if allow_remove else _ALLOWED_SET_ONLY_CHILDREN
    )
    assert_allowed_children(root, expected_root, reserved_namespaces, allowed_actions)
    actions = [child for child in root if child.tag in allowed_actions]
    if not actions:
        allowed_desc = "DAV:set or DAV:remove" if allow_remove else "DAV:set"
        raise ValueError(f"{expected_root} must contain at least one {allowed_desc}")
    if not allow_remove and len(actions) != 1:
        raise ValueError(f"{expected_root} must contain exactly one DAV:set element")
    return actions


def parse_property_update(
    xml_bytes: bytes,
    *,
    expected_root: str,
    allow_remove: bool,
    allow_null_namespace: bool,
    reserved_namespaces: tuple[str, ...],
) -> tuple[dict[PropertyTag, str], list[PropertyTag]]:
    """Parse property set/remove instructions from an XML body in document order.

    When `allow_null_namespace` is `True`, bare local names (e.g. `xmlns=""`) map to
    `PropertyTag("", local)` instead of raising `ValueError`.
    """
    root = parse_xml(xml_bytes, expected_root=expected_root, allow_empty=True)
    if root is None:
        return {}, []

    actions = _collect_update_actions(
        root,
        expected_root=expected_root,
        allow_remove=allow_remove,
        reserved_namespaces=reserved_namespaces,
    )

    root_lang = effective_xml_lang(root, None)
    set_props: dict[PropertyTag, str] = {}
    remove_props: list[PropertyTag] = []
    for action in actions:
        label = "DAV:set" if action.tag == _DAV_SET else "DAV:remove"
        # DAV:set and DAV:remove are DAV:-defined (RFC 4918 §14.23/§14.26), even inside CALDAV:mkcalendar.
        assert_allowed_children(action, label, (DAV,), _ALLOWED_ACTION_CHILDREN)
        prop_wrapper = require_single_child(
            action, DAV_PROP, "DAV:prop", parent_label=label
        )
        assert_element_only(prop_wrapper, "DAV:prop")
        action_lang = effective_xml_lang(action, root_lang)
        wrapper_lang = effective_xml_lang(prop_wrapper, action_lang)
        for prop_elem in prop_wrapper:
            _apply_prop_element(
                action.tag,
                prop_elem,
                wrapper_lang,
                set_props,
                remove_props,
                allow_null_namespace=allow_null_namespace,
            )
    return set_props, remove_props


def parse_proppatch_request(
    xml_bytes: bytes,
) -> tuple[dict[PropertyTag, str], list[PropertyTag]]:
    """Parse a <DAV:propertyupdate> XML request body in document order (RFC 4918 §9.2)."""
    return parse_property_update(
        xml_bytes,
        expected_root=_DAV_PROPERTYUPDATE,
        allow_remove=True,
        allow_null_namespace=True,
        reserved_namespaces=(DAV,),
    )


def build_proppatch_response_xml(
    href: str,
    ok_props: Sequence[PropertyTag],
    failed_props: dict[PropertyTag, int] | None = None,
    error_conditions: dict[PropertyTag, tuple[str, str]] | None = None,
    *,
    base_path: str = "",
) -> bytes:
    """Build a <DAV:multistatus> 207 response XML for a PROPPATCH request (RFC 4918 §9.2.1)."""
    root = ET.Element(DAV_MULTISTATUS)
    response = ET.SubElement(root, DAV_RESPONSE)
    append_href(response, href, base_path=base_path)

    if failed_props:
        for tag, status_code in failed_props.items():
            err_cond = (
                (error_conditions or {}).get(
                    tag, (DAV, DavError.CANNOT_MODIFY_PROTECTED_PROPERTY)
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


def parse_proppatch_response(xml_bytes: bytes) -> dict[PropertyTag, int]:
    """Parse a single-resource <DAV:multistatus> PROPPATCH response into a PropertyTag -> status code mapping."""
    multistatus = parse_multistatus(xml_bytes)
    # RFC 4918 §9.2 & §14.24: PROPPATCH targets one resource and responses require DAV:href.
    if len(multistatus.responses) != 1 or not multistatus.responses[0].href:
        return {}

    result: dict[PropertyTag, int] = {}
    for propstat in multistatus.responses[0].propstats:
        status_code = propstat.status_code(default=0)
        for prop_elem in propstat.props:
            for child in prop_elem:
                try:
                    tag = parse_clark_tag(child.tag)
                except ValueError:
                    continue
                result[tag] = status_code
    return result
