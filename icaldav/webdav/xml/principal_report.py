"""XML request/response codecs for RFC 3744 §9.2–§9.5 and RFC 3253 §3.8 REPORTs."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass

from icaldav.webdav.engine.models import (
    PrincipalSearchQuery,
    PropertyExpandSpec,
    SearchCriteria,
)
from icaldav.webdav.protocol import DavAttr
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import (
    append_prop_elements,
    assert_empty_reserved_element,
    parse_prop_tag_list,
    parse_xml,
    serialize_xml,
)
from icaldav.webdav.xml.dom import Ns, RecursionBudget, XmlReader, el
from icaldav.webdav.xml.namespaces import (
    DAV,
    DAV_ACL_PRINCIPAL_PROP_SET,
    DAV_EXPAND_PROPERTY,
    DAV_PRINCIPAL_MATCH,
    DAV_PRINCIPAL_PROPERTY_SEARCH,
    DAV_PRINCIPAL_SEARCH_PROPERTY_SET,
    DAV_PROP,
    XML_LANG,
    DavProp,
    DavTag,
)

MAX_EXPAND_PROPERTY_DEPTH = 8
"""Maximum allowed nesting depth for recursive `<D:property>` elements in expand-property."""

MAX_EXPAND_PROPERTY_NODES = 256
"""Maximum total `<D:property>` elements allowed in a single expand-property REPORT request."""

_D = Ns(DAV)
_PROPERTY_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*\Z")
_DAV_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)


@dataclass(frozen=True)
class PrincipalMatchSpec:
    """Parsed `<DAV:principal-match>` request criteria and optional requested properties."""

    self_match: bool
    principal_property: PropertyTag | None
    props: tuple[PropertyTag, ...] | None


def _parse_expand_property_tag(elem: ET.Element) -> PropertyTag:
    """Validate `name` and optional `namespace` attributes on a `<DAV:property>` element."""
    name = elem.get(DavAttr.NAME)
    if name is None or not _PROPERTY_NAME_RE.fullmatch(name):
        raise ValueError(
            f"DAV:property requires a valid 'name' attribute, got {name!r}"
        )
    if DavAttr.NAMESPACE not in elem.attrib:
        return PropertyTag(DAV, name)
    namespace = elem.attrib[DavAttr.NAMESPACE]
    if not namespace or any(
        ord(c) < 0x21 or ord(c) >= 0x7F or c in "{}" for c in namespace
    ):
        raise ValueError(
            f"DAV:property 'namespace' attribute must be a non-empty URI, got {namespace!r}"
        )
    return PropertyTag(namespace, name)


def _merge_expand_specs(
    specs: Sequence[PropertyExpandSpec],
) -> tuple[PropertyExpandSpec, ...]:
    """Merge duplicate `<DAV:property>` entries with the same tag, preserving order."""
    merged: dict[PropertyTag, list[PropertyExpandSpec]] = {}
    for spec in specs:
        merged.setdefault(spec.tag, []).extend(spec.children)
    return tuple(
        PropertyExpandSpec(tag=tag, children=_merge_expand_specs(children))
        for tag, children in merged.items()
    )


def _parse_expand_children(
    parent: ET.Element, *, depth: int, budget: RecursionBudget
) -> tuple[PropertyExpandSpec, ...]:
    prop_t = _D(DavTag.PROPERTY)
    specs: list[PropertyExpandSpec] = []
    for child in XmlReader(parent, parent.tag, allowed=(prop_t,)).many(prop_t):
        budget.enter(depth)
        specs.append(
            PropertyExpandSpec(
                tag=_parse_expand_property_tag(child),
                children=_parse_expand_children(child, depth=depth + 1, budget=budget),
            )
        )
    return _merge_expand_specs(specs)


def parse_expand_property(xml_bytes: bytes) -> tuple[PropertyExpandSpec, ...]:
    """Parse an RFC 3253 §3.8 `<DAV:expand-property>` REPORT request body."""
    root = parse_xml(xml_bytes, expected_root=DAV_EXPAND_PROPERTY)
    budget = RecursionBudget(
        max_depth=MAX_EXPAND_PROPERTY_DEPTH,
        max_nodes=MAX_EXPAND_PROPERTY_NODES,
        label="DAV:expand-property",
    )
    return _parse_expand_children(root, depth=1, budget=budget)


def parse_acl_principal_prop_set(xml_bytes: bytes) -> tuple[PropertyTag, ...] | None:
    """Parse an RFC 3744 §9.2 `<DAV:acl-principal-prop-set>` REPORT request body."""
    root = parse_xml(xml_bytes, expected_root=DAV_ACL_PRINCIPAL_PROP_SET)
    reader = XmlReader(root, "DAV:acl-principal-prop-set", allowed=(DAV_PROP,))
    if len(root) == 0:
        raise ValueError(
            "DAV:acl-principal-prop-set must contain at least one child element"
        )
    prop_el = reader.opt(DAV_PROP, "DAV:prop")
    return parse_prop_tag_list(prop_el, "DAV:prop") if prop_el is not None else None


def parse_principal_match(xml_bytes: bytes) -> PrincipalMatchSpec:
    """Parse an RFC 3744 §9.3 `<DAV:principal-match>` REPORT request body."""
    root = parse_xml(xml_bytes, expected_root=DAV_PRINCIPAL_MATCH)
    self_t, pp_t = _D(DavTag.SELF), _D(DavTag.PRINCIPAL_PROPERTY)
    reader = XmlReader(root, "DAV:principal-match", allowed=(self_t, pp_t, DAV_PROP))
    which, matched = reader.one_of(self_t, pp_t)
    self_match = which == self_t
    if self_match:
        assert_empty_reserved_element(matched, "DAV:self", (DAV,))
    prop_el = reader.opt(DAV_PROP, "DAV:prop")
    return PrincipalMatchSpec(
        self_match=self_match,
        principal_property=(
            None
            if self_match
            else XmlReader(matched, "DAV:principal-property").prop_tag()
        ),
        props=parse_prop_tag_list(prop_el, "DAV:prop") if prop_el is not None else None,
    )


def build_principal_property_search_xml(
    match: str, prop_tag: PropertyTag = _DAV_DISPLAYNAME_TAG
) -> bytes:
    """Build a `<DAV:principal-property-search>` REPORT request XML body (RFC 3744 §9.4)."""
    ps = el(_D(DavTag.PROPERTY_SEARCH))
    append_prop_elements(ps, (prop_tag,))
    ps.append(el(_D(DavTag.MATCH), text=match))
    return serialize_xml(el(DAV_PRINCIPAL_PROPERTY_SEARCH, ps))


def _parse_property_search_elem(elem: ET.Element) -> list[SearchCriteria]:
    match_t = _D(DavTag.MATCH)
    reader = XmlReader(elem, "DAV:property-search", allowed=(DAV_PROP, match_t))
    search_tags = parse_prop_tag_list(reader.one(DAV_PROP, "DAV:prop"), "DAV:prop")
    if not search_tags:
        raise ValueError(
            "DAV:property-search/DAV:prop must contain at least one property"
        )
    match_text = reader.text(match_t, strip=False, label="DAV:match")
    return [SearchCriteria(prop_tag=tag, match=match_text) for tag in search_tags]


def parse_principal_property_search(xml_bytes: bytes) -> PrincipalSearchQuery:
    """Parse and validate an RFC 3744 §9.4 `<DAV:principal-property-search>` request body."""
    root = parse_xml(xml_bytes, expected_root=DAV_PRINCIPAL_PROPERTY_SEARCH)
    ps_t, pcs_t = (
        _D(DavTag.PROPERTY_SEARCH),
        _D(DavTag.APPLY_TO_PRINCIPAL_COLLECTION_SET),
    )
    reader = XmlReader(
        root, "DAV:principal-property-search", allowed=(ps_t, DAV_PROP, pcs_t)
    )
    criteria = [c for ps in reader.many(ps_t) for c in _parse_property_search_elem(ps)]
    if not criteria:
        raise ValueError(
            "DAV:principal-property-search must contain at least one DAV:property-search element"
        )
    prop_el = reader.opt(DAV_PROP, "DAV:prop")
    return PrincipalSearchQuery(
        criteria=criteria,
        props=parse_prop_tag_list(prop_el, "DAV:prop") if prop_el is not None else None,
        apply_to_principal_collection_set=reader.opt_empty(
            pcs_t, "DAV:apply-to-principal-collection-set"
        ),
    )


def parse_principal_search_property_set(xml_bytes: bytes) -> None:
    """Parse and validate an empty RFC 3744 §9.5 `<DAV:principal-search-property-set>` body."""
    root = parse_xml(xml_bytes, expected_root=DAV_PRINCIPAL_SEARCH_PROPERTY_SET)
    assert_empty_reserved_element(root, "DAV:principal-search-property-set", (DAV,))


def build_principal_search_property_set_xml(
    specs: Sequence[tuple[PropertyTag, str]], *, lang: str = "en"
) -> bytes:
    """Build an RFC 3744 §9.5 `<DAV:principal-search-property-set>` 200 OK XML response."""
    entries: list[ET.Element] = []
    for tag, description in specs:
        entry = el(_D(DavTag.PRINCIPAL_SEARCH_PROPERTY))
        append_prop_elements(entry, (tag,))
        entry.append(
            el(_D(DavTag.DESCRIPTION), text=description, attrib={XML_LANG: lang})
        )
        entries.append(entry)
    return serialize_xml(el(DAV_PRINCIPAL_SEARCH_PROPERTY_SET, *entries))
