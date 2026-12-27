"""WebDAV PROPPATCH XML request/response building and parsing (RFC 4918 §9.2, §13, §14.19)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence

from icaldav.webdav.protocol import DAV, DavError, DavTag
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import (
    append_prop_elements,
    append_propstat,
    assert_element_only,
    assert_empty_element,
    effective_xml_lang,
    parse_clark_tag,
    parse_property_tag,
    parse_xml,
    qname_tag,
    serialize_xml,
)
from icaldav.webdav.xml.dom import Ns, XmlReader, el, snapshot_element_infoset
from icaldav.webdav.xml.multistatus import (
    build_multistatus_xml,
    build_response_element,
    parse_multistatus,
)
from icaldav.webdav.xml.namespaces import DAV_PROP

_D = Ns(DAV)


def build_proppatch_xml(
    set_props: dict[PropertyTag, str] | None = None,
    remove_props: Sequence[PropertyTag] | None = None,
) -> bytes:
    """Build a <DAV:propertyupdate> XML request body."""
    set_el = (
        el(
            _D(DavTag.SET),
            el(DAV_PROP, *(el(qname_tag(t), text=v) for t, v in set_props.items())),
        )
        if set_props
        else None
    )
    remove_el = el(_D(DavTag.REMOVE)) if remove_props else None
    if remove_el is not None and remove_props:
        append_prop_elements(remove_el, remove_props)
    return serialize_xml(el(_D(DavTag.PROPERTYUPDATE), set_el, remove_el))


def _extract_property_value(elem: ET.Element, inherited_lang: str | None) -> str:
    """Extract a dead-property value, preserving full XML Infoset and `xml:lang` when needed."""
    effective_lang = effective_xml_lang(elem, inherited_lang)
    if len(elem) == 0 and not elem.attrib and effective_lang is None:
        return elem.text or ""
    return snapshot_element_infoset(elem, inherited_lang)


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
    if action_tag == _D(DavTag.SET):
        set_props[tag] = _extract_property_value(prop_elem, inherited_lang)
        if tag in remove_props:
            remove_props.remove(tag)
    elif action_tag == _D(DavTag.REMOVE):
        assert_empty_element(
            prop_elem, f"RFC 4918 §14.23: property {tag} inside DAV:remove"
        )
        set_props.pop(tag, None)
        if tag not in remove_props:
            remove_props.append(tag)


def parse_property_update(
    xml_bytes: bytes,
    *,
    expected_root: str,
    allow_remove: bool,
    allow_null_namespace: bool,
    reserved_namespaces: tuple[str, ...],
) -> tuple[dict[PropertyTag, str], list[PropertyTag]]:
    """Parse property set/remove instructions from an XML body in document order."""
    root = parse_xml(xml_bytes, expected_root=expected_root, allow_empty=True)
    if root is None:
        return {}, []
    set_tag, remove_tag = _D(DavTag.SET), _D(DavTag.REMOVE)
    if not allow_remove and any(c.tag == remove_tag for c in root):
        raise ValueError(f"{expected_root} does not permit DAV:remove")
    allowed = {set_tag, remove_tag} if allow_remove else {set_tag}
    XmlReader(root, expected_root, allowed=allowed, reserved=reserved_namespaces)
    actions = [c for c in root if c.tag in allowed]
    if not actions:
        desc = "DAV:set or DAV:remove" if allow_remove else "DAV:set"
        raise ValueError(f"{expected_root} must contain at least one {desc}")
    if not allow_remove and len(actions) != 1:
        raise ValueError(f"{expected_root} must contain exactly one DAV:set element")

    root_lang = effective_xml_lang(root, None)
    set_props: dict[PropertyTag, str] = {}
    remove_props: list[PropertyTag] = []
    for action in actions:
        label = "DAV:set" if action.tag == set_tag else "DAV:remove"
        prop_wrapper = XmlReader(action, label, allowed=(DAV_PROP,)).one(
            DAV_PROP, "DAV:prop"
        )
        assert_element_only(prop_wrapper, "DAV:prop")
        wrapper_lang = effective_xml_lang(
            prop_wrapper, effective_xml_lang(action, root_lang)
        )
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
        expected_root=_D(DavTag.PROPERTYUPDATE),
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
    response = build_response_element(href, base_path=base_path)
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
                response, [el(qname_tag(tag))], status_code, error_condition=err_cond
            )
        if ok_props:
            append_propstat(response, [el(qname_tag(t)) for t in ok_props], 424)
    elif ok_props:
        append_propstat(response, [el(qname_tag(t)) for t in ok_props], 200)
    return build_multistatus_xml([response])


def parse_proppatch_response(xml_bytes: bytes) -> dict[PropertyTag, int]:
    """Parse a single-resource <DAV:multistatus> PROPPATCH response into a PropertyTag -> status code mapping.

    Raises:
        ValueError: If the XML is empty, malformed, unsafe, non-`DAV:multistatus`,
            does not contain exactly one `<DAV:response>`, or does not contain
            exactly one `<DAV:href>`.
    """
    multistatus = parse_multistatus(xml_bytes)
    # RFC 4918 §9.2 & §14.24: PROPPATCH targets one resource; propstat responses allow one DAV:href.
    if len(multistatus.responses) != 1 or len(multistatus.responses[0].hrefs) != 1:
        raise ValueError(
            "PROPPATCH Multi-Status response must contain exactly one DAV:response with exactly one DAV:href"
        )
    result: dict[PropertyTag, int] = {}
    for propstat in multistatus.responses[0].propstats:
        status_code = propstat.status_code(default=0)
        for prop_elem in propstat.props:
            for child in prop_elem:
                try:
                    result[parse_property_tag(child.tag)] = status_code
                except ValueError:
                    continue
    return result
