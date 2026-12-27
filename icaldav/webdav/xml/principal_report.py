"""XML request/response codecs for RFC 3744 §9.2–§9.5 principal REPORTs."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass

from icaldav.webdav.engine.models import PrincipalSearchQuery, SearchCriteria
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import (
    append_prop_elements,
    assert_allowed_children,
    assert_element_only,
    assert_empty_reserved_element,
    parse_clark_tag,
    parse_prop_tag_list,
    parse_xml,
    require_single_child,
    serialize_xml,
)
from icaldav.webdav.xml.namespaces import (
    DAV,
    DAV_ACL_PRINCIPAL_PROP_SET,
    DAV_PRINCIPAL_MATCH,
    DAV_PRINCIPAL_PROPERTY_SEARCH,
    DAV_PRINCIPAL_SEARCH_PROPERTY_SET,
    DAV_PROP,
    XML_LANG,
    DavProp,
    DavTag,
    qname,
)

_DAV_PREFIX = f"{{{DAV}}}"
_DAV_PRINCIPAL_PROPERTY = qname(DAV, DavTag.PRINCIPAL_PROPERTY)
_DAV_SELF = qname(DAV, DavTag.SELF)
_DAV_PROPERTY_SEARCH = qname(DAV, DavTag.PROPERTY_SEARCH)
_DAV_MATCH = qname(DAV, DavTag.MATCH)
_DAV_APPLY_TO_PRINCIPAL_COLLECTION_SET = qname(
    DAV, DavTag.APPLY_TO_PRINCIPAL_COLLECTION_SET
)
_DAV_PRINCIPAL_SEARCH_PROPERTY = qname(DAV, DavTag.PRINCIPAL_SEARCH_PROPERTY)
_DAV_DESCRIPTION = qname(DAV, DavTag.DESCRIPTION)
_DAV_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)


@dataclass(frozen=True)
class PrincipalMatchSpec:
    """Parsed `<DAV:principal-match>` request criteria and optional requested properties."""

    self_match: bool
    principal_property: PropertyTag | None
    props: tuple[PropertyTag, ...] | None


def parse_acl_principal_prop_set(xml_bytes: bytes) -> tuple[PropertyTag, ...] | None:
    """Parse an RFC 3744 §9.2 `<DAV:acl-principal-prop-set>` REPORT request body.

    Returns the deduplicated property tags from `<DAV:prop>`, or `None` when only
    non-`DAV:` extension elements are present.
    """
    root = parse_xml(xml_bytes, expected_root=DAV_ACL_PRINCIPAL_PROP_SET)
    assert_element_only(root, "DAV:acl-principal-prop-set")
    children = list(root)
    if not children:
        raise ValueError(
            "DAV:acl-principal-prop-set must contain at least one child element"
        )
    prop_elem: ET.Element | None = None
    for child in children:
        if child.tag == DAV_PROP:
            if prop_elem is not None:
                raise ValueError(
                    "DAV:acl-principal-prop-set allows at most one DAV:prop element"
                )
            prop_elem = child
        elif child.tag.startswith(_DAV_PREFIX):
            raise ValueError(
                f"Unexpected element in DAV:acl-principal-prop-set: {child.tag!r}"
            )
    return parse_prop_tag_list(prop_elem, "DAV:prop") if prop_elem is not None else None


def _parse_principal_match_property(pp_elem: ET.Element) -> PropertyTag:
    """Parse `<DAV:principal-property><ns:prop/></DAV:principal-property>` into a PropertyTag."""
    assert_element_only(pp_elem, "DAV:principal-property")
    children = list(pp_elem)
    if len(children) != 1:
        raise ValueError(
            "DAV:principal-property must contain exactly one property element"
        )
    assert_empty_reserved_element(children[0], children[0].tag, (DAV,))
    return parse_clark_tag(children[0].tag)


def _collect_principal_match_children(
    root: ET.Element,
) -> tuple[ET.Element | None, ET.Element | None, ET.Element | None]:
    """Collect and validate direct `DAV:` children of `<DAV:principal-match>`."""
    by_tag: dict[str, ET.Element] = {}
    allowed = {_DAV_SELF, _DAV_PRINCIPAL_PROPERTY, DAV_PROP}
    for child in root:
        if child.tag in allowed:
            if child.tag in by_tag:
                raise ValueError(
                    f"Duplicate {child.tag} element in DAV:principal-match"
                )
            by_tag[child.tag] = child
        elif child.tag.startswith(_DAV_PREFIX):
            raise ValueError(
                f"Unexpected element in DAV:principal-match: {child.tag!r}"
            )
    return (
        by_tag.get(_DAV_SELF),
        by_tag.get(_DAV_PRINCIPAL_PROPERTY),
        by_tag.get(DAV_PROP),
    )


_ALLOWED_PROPERTY_SEARCH_CHILDREN = frozenset({DAV_PROP, _DAV_MATCH})
_ALLOWED_PPS_CHILDREN = frozenset(
    {_DAV_PROPERTY_SEARCH, DAV_PROP, _DAV_APPLY_TO_PRINCIPAL_COLLECTION_SET}
)


def parse_principal_match(xml_bytes: bytes) -> PrincipalMatchSpec:
    """Parse an RFC 3744 §9.3 `<DAV:principal-match>` REPORT request body."""
    root = parse_xml(xml_bytes, expected_root=DAV_PRINCIPAL_MATCH)
    assert_element_only(root, "DAV:principal-match")
    self_elem, pp_elem, prop_elem = _collect_principal_match_children(root)

    if (self_elem is None) == (pp_elem is None):
        raise ValueError(
            "DAV:principal-match must contain exactly one of DAV:self or DAV:principal-property"
        )
    if self_elem is not None:
        assert_empty_reserved_element(self_elem, "DAV:self", (DAV,))

    props = (
        parse_prop_tag_list(prop_elem, "DAV:prop") if prop_elem is not None else None
    )
    return PrincipalMatchSpec(
        self_match=(self_elem is not None),
        principal_property=(
            _parse_principal_match_property(pp_elem) if pp_elem is not None else None
        ),
        props=props,
    )


def build_principal_property_search_xml(
    match: str,
    prop_tag: PropertyTag = _DAV_DISPLAYNAME_TAG,
) -> bytes:
    """Build a `<DAV:principal-property-search>` REPORT request XML body (RFC 3744 §9.4)."""
    root = ET.Element(DAV_PRINCIPAL_PROPERTY_SEARCH)
    ps_elem = ET.SubElement(root, _DAV_PROPERTY_SEARCH)
    append_prop_elements(ps_elem, (prop_tag,))
    ET.SubElement(ps_elem, _DAV_MATCH).text = match
    return serialize_xml(root)


def _parse_property_search_elem(elem: ET.Element) -> list[SearchCriteria]:
    """Parse one `<DAV:property-search>` `(prop, match)` element into per-property criteria."""
    assert_allowed_children(
        elem, "DAV:property-search", (DAV,), _ALLOWED_PROPERTY_SEARCH_CHILDREN
    )
    prop_elem = require_single_child(
        elem, DAV_PROP, "DAV:prop", parent_label="DAV:property-search"
    )
    match_elem = require_single_child(
        elem, _DAV_MATCH, "DAV:match", parent_label="DAV:property-search"
    )
    search_tags = parse_prop_tag_list(prop_elem, "DAV:prop")
    if not search_tags:
        raise ValueError(
            "DAV:property-search/DAV:prop must contain at least one property"
        )
    if len(match_elem) != 0:
        raise ValueError("DAV:match must contain only character data")
    match_text = match_elem.text or ""
    return [SearchCriteria(prop_tag=tag, match=match_text) for tag in search_tags]


def parse_principal_property_search(xml_bytes: bytes) -> PrincipalSearchQuery:
    """Parse and validate an RFC 3744 §9.4 `<DAV:principal-property-search>` request body."""
    root = parse_xml(xml_bytes, expected_root=DAV_PRINCIPAL_PROPERTY_SEARCH)
    assert_allowed_children(
        root, "DAV:principal-property-search", (DAV,), _ALLOWED_PPS_CHILDREN
    )

    criteria: list[SearchCriteria] = []
    props: tuple[PropertyTag, ...] | None = None
    apply_to_pcs = False
    for child in root:
        if child.tag == _DAV_PROPERTY_SEARCH:
            criteria.extend(_parse_property_search_elem(child))
        elif child.tag == DAV_PROP:
            if props is not None:
                raise ValueError(
                    "Duplicate DAV:prop element in DAV:principal-property-search"
                )
            props = parse_prop_tag_list(child, "DAV:prop")
        elif child.tag == _DAV_APPLY_TO_PRINCIPAL_COLLECTION_SET:
            if apply_to_pcs:
                raise ValueError(
                    "Duplicate DAV:apply-to-principal-collection-set element in DAV:principal-property-search"
                )
            assert_empty_reserved_element(
                child, "DAV:apply-to-principal-collection-set", (DAV,)
            )
            apply_to_pcs = True
    if not criteria:
        raise ValueError(
            "DAV:principal-property-search must contain at least one DAV:property-search element"
        )
    return PrincipalSearchQuery(
        criteria=criteria,
        props=props,
        apply_to_principal_collection_set=apply_to_pcs,
    )


def parse_principal_search_property_set(xml_bytes: bytes) -> None:
    """Parse and validate an empty RFC 3744 §9.5 `<DAV:principal-search-property-set>` body."""
    root = parse_xml(xml_bytes, expected_root=DAV_PRINCIPAL_SEARCH_PROPERTY_SET)
    assert_empty_reserved_element(root, "DAV:principal-search-property-set", (DAV,))


def build_principal_search_property_set_xml(
    specs: Sequence[tuple[PropertyTag, str]],
    *,
    lang: str = "en",
) -> bytes:
    """Build an RFC 3744 §9.5 `<DAV:principal-search-property-set>` 200 OK XML response."""
    root = ET.Element(DAV_PRINCIPAL_SEARCH_PROPERTY_SET)
    for tag, description in specs:
        entry = ET.SubElement(root, _DAV_PRINCIPAL_SEARCH_PROPERTY)
        append_prop_elements(entry, (tag,))
        desc_elem = ET.SubElement(entry, _DAV_DESCRIPTION, attrib={XML_LANG: lang})
        desc_elem.text = description
    return serialize_xml(root)
