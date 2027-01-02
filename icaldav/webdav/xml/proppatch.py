"""WebDAV PROPPATCH XML request/response building and parsing (RFC 4918 §9.2, §13, §14.19)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from icaldav.webdav.protocol import DAV, DavError, DavProp, DavTag
from icaldav.webdav.protocol.infoset import is_infoset_value
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import (
    XML_WHITESPACE,
    append_prop_elements,
    append_propstat,
    assert_element_only,
    assert_empty_element,
    decode_infoset,
    effective_xml_lang,
    parse_clark_tag,
    parse_http_status,
    parse_prop_tag_list,
    parse_property_tag,
    parse_xml,
    qname_tag,
    serialize_xml,
)
from icaldav.webdav.xml.dom import Ns, XmlReader, el, snapshot_element_infoset
from icaldav.webdav.xml.error import DavErrorCondition, parse_error_element
from icaldav.webdav.xml.multistatus import (
    build_multistatus_xml,
    build_response_element,
    parse_multistatus,
)
from icaldav.webdav.xml.namespaces import DAV_ERROR, DAV_PROP, DAV_STATUS

_D = Ns(DAV)
_RESOURCETYPE_TAG = PropertyTag(DAV, DavProp.RESOURCETYPE)


@dataclass(frozen=True)
class MkcolPropstat:
    """Parsed `<DAV:propstat>` entry from an RFC 5689 `<DAV:mkcol-response>` body."""

    status: int
    props: tuple[PropertyTag, ...]
    error_conditions: tuple[DavErrorCondition, ...] = ()
    description: str | None = None


def build_property_element(tag: PropertyTag, value: str) -> ET.Element:
    """Build a property XML element from plain text or an encoded XML Infoset payload."""
    if not tag.name:
        raise ValueError(f"XML property tag must have a non-empty name: {tag!r}")
    if "}" in tag.namespace:
        raise ValueError(f"XML namespace URI must not contain '}}': {tag!r}")
    expected_tag = qname_tag(tag)
    if is_infoset_value(value):
        decoded = decode_infoset(value)
        if decoded.tag != expected_tag:
            raise ValueError(
                f"Infoset root tag {decoded.tag!r} does not match {expected_tag!r}"
            )
        return decoded
    return el(expected_tag, text=value)


def _build_resourcetype_element(resourcetypes: Sequence[PropertyTag]) -> ET.Element:
    """Validate `resourcetypes` tags and build `<DAV:resourcetype>`."""
    seen: set[PropertyTag] = set()
    rt_children: list[ET.Element] = []
    for rt in resourcetypes:
        if not rt.namespace or not rt.name:
            raise ValueError(
                f"DAV:resourcetype entry must have non-empty namespace and name: {rt!r}"
            )
        if "}" in rt.namespace:
            raise ValueError(f"XML namespace URI must not contain '}}': {rt!r}")
        if rt in seen:
            raise ValueError(f"Duplicate DAV:resourcetype entry: {rt!r}")
        seen.add(rt)
        rt_children.append(el(qname_tag(rt)))
    return el(_D(DavProp.RESOURCETYPE), *rt_children)


def build_mkcol_xml(
    *,
    resourcetypes: Sequence[PropertyTag] | None = None,
    set_props: Mapping[PropertyTag, str] | None = None,
) -> bytes:
    """Build an RFC 5689 §3, §5.1 `<DAV:mkcol>` XML request body.

    Include `PropertyTag(DAV, DavTag.COLLECTION)` in `resourcetypes` when creating
    a collection. `set_props` accepts plain text values or encoded XML Infoset
    payloads whose root tag matches the corresponding `PropertyTag`.
    """
    if resourcetypes is None and not set_props:
        raise ValueError("DAV:mkcol requires at least one property in DAV:set")
    children: list[ET.Element] = []
    if resourcetypes is not None:
        if set_props and _RESOURCETYPE_TAG in set_props:
            raise ValueError(
                "DAV:resourcetype cannot be specified in both resourcetypes and set_props"
            )
        children.append(_build_resourcetype_element(resourcetypes))
    if set_props:
        children.extend(
            build_property_element(tag, val) for tag, val in set_props.items()
        )
    return serialize_xml(
        el(_D(DavTag.MKCOL), el(_D(DavTag.SET), el(DAV_PROP, *children)))
    )


def build_proppatch_xml(
    set_props: Mapping[PropertyTag, str] | None = None,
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
    max_sets: int | None = 1,
    allow_empty_body: bool = True,
) -> tuple[dict[PropertyTag, str], list[PropertyTag]]:
    """Parse property set/remove instructions from an XML body in document order."""
    root = parse_xml(
        xml_bytes, expected_root=expected_root, allow_empty=allow_empty_body
    )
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
    if not allow_remove and max_sets is not None and len(actions) > max_sets:
        raise ValueError(
            f"{expected_root} must contain at most {max_sets} DAV:set element(s)"
        )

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


def _extract_resourcetype_tags(raw_value: str) -> tuple[str, ...]:
    """Extract unique empty child Clark tags from a stored `DAV:resourcetype` Infoset value."""
    if not is_infoset_value(raw_value):
        return ()
    elem = decode_infoset(raw_value)
    if (elem.text and elem.text.strip(XML_WHITESPACE)) or any(
        child.tail and child.tail.strip(XML_WHITESPACE) for child in elem
    ):
        return ()
    tags: list[str] = []
    for child in elem:
        if len(child) != 0 or (child.text and child.text.strip(XML_WHITESPACE)):
            return ()
        tags.append(child.tag)
    if len(tags) != len(set(tags)):
        return ()
    return tuple(tags)


def parse_mkcol_request(
    xml_bytes: bytes,
) -> tuple[dict[PropertyTag, str], tuple[str, ...] | None]:
    """Parse an extended `MKCOL` `<DAV:mkcol>` XML request body (RFC 5689 §3, §5.1).

    Returns `(set_props, resourcetypes)` where `DAV:resourcetype` (when present)
    is popped from `set_props` and returned as a tuple of child Clark tags (or
    `None` when `DAV:resourcetype` was omitted).
    """
    set_props, _ = parse_property_update(
        xml_bytes,
        expected_root=_D(DavTag.MKCOL),
        allow_remove=False,
        allow_null_namespace=True,
        reserved_namespaces=(DAV,),
        max_sets=None,
        allow_empty_body=False,
    )
    resourcetypes: tuple[str, ...] | None = None
    if _RESOURCETYPE_TAG in set_props:
        resourcetypes = _extract_resourcetype_tags(set_props.pop(_RESOURCETYPE_TAG))
    return set_props, resourcetypes


def _append_propstat_results(
    container: ET.Element,
    ok_props: Sequence[PropertyTag],
    failed_props: dict[PropertyTag, int] | None,
    error_conditions: dict[PropertyTag, tuple[str, str]] | None,
) -> None:
    if failed_props:
        for tag, status_code in failed_props.items():
            err_cond = (
                (error_conditions or {}).get(
                    tag, (DAV, DavError.CANNOT_MODIFY_PROTECTED_PROPERTY)
                )
                if status_code == 403
                else (error_conditions or {}).get(tag)
            )
            append_propstat(
                container, [el(qname_tag(tag))], status_code, error_condition=err_cond
            )
        if ok_props:
            append_propstat(container, [el(qname_tag(t)) for t in ok_props], 424)
    elif ok_props:
        append_propstat(container, [el(qname_tag(t)) for t in ok_props], 200)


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
    _append_propstat_results(response, ok_props, failed_props, error_conditions)
    return build_multistatus_xml([response])


def build_mkcol_response_xml(
    ok_props: Sequence[PropertyTag],
    failed_props: dict[PropertyTag, int] | None = None,
    error_conditions: dict[PropertyTag, tuple[str, str]] | None = None,
) -> bytes:
    """Build a `<DAV:mkcol-response>` XML body for extended `MKCOL` (RFC 5689 §3, §5.2)."""
    root = el(_D(DavTag.MKCOL_RESPONSE))
    _append_propstat_results(root, ok_props, failed_props, error_conditions)
    return serialize_xml(root)


def parse_mkcol_response(xml_bytes: bytes) -> tuple[MkcolPropstat, ...]:
    """Parse an RFC 5689 §3, §5.2 `<DAV:mkcol-response>` XML body into `MkcolPropstat` entries.

    Raises:
        ValueError: If the XML is empty, malformed, unsafe, has a root other than
            `<DAV:mkcol-response>`, contains no `<DAV:propstat>`, or violates
            RFC 4918 §14.22 `<DAV:propstat>` structure.
    """
    root = parse_xml(xml_bytes, expected_root=_D(DavTag.MKCOL_RESPONSE))
    propstat_tag = _D(DavTag.PROPSTAT)
    desc_tag = _D(DavTag.RESPONSEDESCRIPTION)
    propstat_elems = XmlReader(
        root, "DAV:mkcol-response", allowed=(propstat_tag,)
    ).many(propstat_tag)
    if not propstat_elems:
        raise ValueError(
            "DAV:mkcol-response must contain at least one DAV:propstat element"
        )
    results: list[MkcolPropstat] = []
    for propstat_elem in propstat_elems:
        reader = XmlReader(
            propstat_elem,
            "DAV:propstat",
            allowed=(DAV_PROP, DAV_STATUS, DAV_ERROR, desc_tag),
        )
        prop_elem = reader.one(DAV_PROP, "DAV:prop")
        props = parse_prop_tag_list(prop_elem, "DAV:prop", allow_null_namespace=True)
        status_code = parse_http_status(
            reader.text(DAV_STATUS, label="DAV:status"), default=0
        )
        err_elem = reader.opt(DAV_ERROR, "DAV:error")
        error_conditions = parse_error_element(err_elem) if err_elem is not None else ()
        description = reader.opt_text(desc_tag, label="DAV:responsedescription") or None
        results.append(
            MkcolPropstat(
                status=status_code,
                props=props,
                error_conditions=error_conditions,
                description=description,
            )
        )
    return tuple(results)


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
