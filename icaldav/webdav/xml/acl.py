"""RFC 3744 ACL XML request parsing and Section 5 ACL property serialization.

RFC References:
    - RFC 3744 Section 5: Access Control Properties.
    - RFC 3744 Section 5.5: DAV:acl, DAV:ace, DAV:principal, DAV:grant, DAV:deny.
    - RFC 3744 Section 8.1: ACL Method.
    - RFC 3744 Section 8.1.5: Malformed ACE syntax (400 Bad Request).
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Callable, Sequence
from typing import Any, Literal

from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
    SupportedPrivilege,
)
from icaldav.webdav.engine.models import SpecialPropertyValue
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import (
    append_href,
    assert_element_only,
    parse_clark_tag,
    parse_xml,
    qname_tag,
)
from icaldav.webdav.xml.namespaces import (
    DAV,
    DAV_HREF,
    XML_LANG,
    DavProp,
    DavTag,
    qname,
)

_DAV_PREFIX = f"{{{DAV}}}"
_DAV_ACL = qname(DAV, DavProp.ACL)
_DAV_ACE = qname(DAV, DavTag.ACE)
_DAV_PRINCIPAL = qname(DAV, DavProp.PRINCIPAL)
_DAV_INVERT = qname(DAV, DavTag.INVERT)
_DAV_GRANT = qname(DAV, DavTag.GRANT)
_DAV_DENY = qname(DAV, DavTag.DENY)
_DAV_PRIVILEGE = qname(DAV, DavTag.PRIVILEGE)
_DAV_PROPERTY = qname(DAV, DavTag.PROPERTY)

_EMPTY_PRINCIPAL_MAP: dict[str, PrincipalMatchKind] = {
    qname(DAV, PrincipalMatchKind.ALL): PrincipalMatchKind.ALL,
    qname(DAV, PrincipalMatchKind.AUTHENTICATED): PrincipalMatchKind.AUTHENTICATED,
    qname(DAV, PrincipalMatchKind.UNAUTHENTICATED): PrincipalMatchKind.UNAUTHENTICATED,
    qname(DAV, PrincipalMatchKind.SELF): PrincipalMatchKind.SELF,
}

_ALLOWED_CLIENT_ACE_CHILDREN = frozenset(
    {_DAV_PRINCIPAL, _DAV_INVERT, _DAV_GRANT, _DAV_DENY}
)


def _assert_empty_dav_element(elem: ET.Element, label: str) -> None:
    """Ensure a DTD-EMPTY `DAV:` element has no character data or `DAV:` children (RFC 4918 §17)."""
    assert_element_only(elem, label)
    if _dav_children(elem):
        raise ValueError(f"{label} must not contain DAV: child elements")


def _parse_principal_property(prop_elem: ET.Element) -> PropertyTag:
    """Parse `<DAV:property><ns:prop/></DAV:property>` into a PropertyTag."""
    assert_element_only(prop_elem, "DAV:property")
    prop_children = list(prop_elem)
    if len(prop_children) != 1:
        raise ValueError("DAV:property must contain exactly one property element")
    _assert_empty_dav_element(prop_children[0], prop_children[0].tag)
    return parse_clark_tag(prop_children[0].tag)


def _dav_children(elem: ET.Element) -> list[ET.Element]:
    """Return direct children in the `DAV:` namespace, ignoring foreign extensions (RFC 3744 §10)."""
    return [c for c in elem if c.tag.startswith(_DAV_PREFIX)]


def _parse_principal(
    principal_elem: ET.Element,
) -> tuple[PrincipalMatchKind, str | None, PropertyTag | None]:
    """Parse `<DAV:principal>` per RFC 3744 §5.5.1 DTD."""
    assert_element_only(principal_elem, "DAV:principal")
    children = _dav_children(principal_elem)
    if len(children) != 1:
        raise ValueError("DAV:principal must contain exactly one child element")
    child = children[0]
    if child.tag == DAV_HREF:
        if len(child) != 0 or not (href := (child.text or "").strip()):
            raise ValueError("DAV:principal <DAV:href> must contain a non-empty URI")
        return PrincipalMatchKind.HREF, href, None
    if child.tag in _EMPTY_PRINCIPAL_MAP:
        _assert_empty_dav_element(child, child.tag)
        return _EMPTY_PRINCIPAL_MAP[child.tag], None, None
    if child.tag == _DAV_PROPERTY:
        return PrincipalMatchKind.PROPERTY, None, _parse_principal_property(child)
    raise ValueError(f"Unsupported DAV:principal child element: {child.tag!r}")


def _parse_privileges(action_elem: ET.Element) -> tuple[PropertyTag, ...]:
    """Parse `<DAV:grant>` or `<DAV:deny>` into a non-empty tuple of PropertyTags."""
    assert_element_only(action_elem, action_elem.tag)
    children = _dav_children(action_elem)
    if not children:
        raise ValueError(f"{action_elem.tag} must contain at least one DAV:privilege")
    privs: list[PropertyTag] = []
    for child in children:
        if child.tag != _DAV_PRIVILEGE or len(child) != 1:
            raise ValueError(
                "Each child of DAV:grant/DAV:deny must be <DAV:privilege> with one element"
            )
        assert_element_only(child, "DAV:privilege")
        _assert_empty_dav_element(child[0], child[0].tag)
        privs.append(parse_clark_tag(child[0].tag))
    return tuple(privs)


def _extract_ace_principal(ace_elem: ET.Element) -> tuple[ET.Element, bool]:
    """Extract `(principal_elem, is_inverted)` from a validated `<DAV:ace>`."""
    invert_elem = ace_elem.find(_DAV_INVERT)
    principal_elem = ace_elem.find(_DAV_PRINCIPAL)
    if invert_elem is not None and principal_elem is None:
        assert_element_only(invert_elem, "DAV:invert")
        inv_children = _dav_children(invert_elem)
        if len(inv_children) != 1 or inv_children[0].tag != _DAV_PRINCIPAL:
            raise ValueError("DAV:invert must contain exactly one DAV:principal")
        return inv_children[0], True
    if principal_elem is not None and invert_elem is None:
        return principal_elem, False
    raise ValueError("DAV:ace must contain exactly one DAV:principal or DAV:invert")


def _extract_ace_action(
    ace_elem: ET.Element,
) -> tuple[tuple[PropertyTag, ...], tuple[PropertyTag, ...]]:
    """Extract `(grant_privs, deny_privs)` from a validated `<DAV:ace>`."""
    grant_elem = ace_elem.find(_DAV_GRANT)
    deny_elem = ace_elem.find(_DAV_DENY)
    if grant_elem is not None and deny_elem is None:
        return _parse_privileges(grant_elem), ()
    if deny_elem is not None and grant_elem is None:
        return (), _parse_privileges(deny_elem)
    raise ValueError("DAV:ace must contain exactly one DAV:grant or DAV:deny")


def _parse_ace(ace_elem: ET.Element) -> AccessControlEntry:
    """Parse a single `<DAV:ace>` element into an AccessControlEntry."""
    if ace_elem.tag != _DAV_ACE:
        raise ValueError(f"Expected DAV:ace inside DAV:acl, got {ace_elem.tag!r}")
    assert_element_only(ace_elem, "DAV:ace")
    tags = [c.tag for c in _dav_children(ace_elem)]
    if not set(tags).issubset(_ALLOWED_CLIENT_ACE_CHILDREN) or len(tags) != len(
        set(tags)
    ):
        raise ValueError(f"Invalid or duplicate child elements in DAV:ace: {tags!r}")

    principal_elem, inverted = _extract_ace_principal(ace_elem)
    grant_privs, deny_privs = _extract_ace_action(ace_elem)
    kind, href, prop = _parse_principal(principal_elem)
    return AccessControlEntry(
        principal_kind=kind,
        principal_href=href,
        principal_property=prop,
        invert=inverted,
        grant=grant_privs,
        deny=deny_privs,
    )


def parse_acl_request(xml_bytes: bytes) -> list[AccessControlEntry]:
    """Parse an RFC 3744 §8.1 `<DAV:acl>` request body into AccessControlEntry objects.

    Raises:
        ValueError: If the body is empty, invalid XML, wrong root element, or malformed ACE syntax.
    """
    root = parse_xml(xml_bytes, expected_root=_DAV_ACL)
    assert_element_only(root, "DAV:acl")
    return [_parse_ace(child) for child in _dav_children(root)]


def _append_supported_privilege(parent: ET.Element, node: SupportedPrivilege) -> None:
    """Recursively serialize a SupportedPrivilege node (RFC 3744 §5.3)."""
    sp = ET.SubElement(parent, qname(DAV, DavTag.SUPPORTED_PRIVILEGE))
    priv = ET.SubElement(sp, _DAV_PRIVILEGE)
    ET.SubElement(priv, qname_tag(node.tag))
    if node.abstract:
        ET.SubElement(sp, qname(DAV, DavTag.ABSTRACT))
    desc = ET.SubElement(sp, qname(DAV, DavTag.DESCRIPTION), attrib={XML_LANG: "en"})
    desc.text = node.description
    for child in node.children:
        _append_supported_privilege(sp, child)


def _build_optional_href_element(
    name: str,
    val: str | Literal[SpecialPropertyValue.EMPTY_HREF],
    *,
    base_path: str = "",
) -> ET.Element:
    """Serialize an optional-href DAV element such as DAV:owner or DAV:group (RFC 3744 §5.1/§5.2)."""
    elem = ET.Element(qname(DAV, name))
    if val is SpecialPropertyValue.EMPTY_HREF:
        return elem
    if not isinstance(val, str) or not val:
        raise ValueError(
            f"{name} requires a non-empty href string or EMPTY_HREF, got {val!r}"
        )
    append_href(elem, val, base_path=base_path)
    return elem


def _build_supported_privilege_set_element(
    nodes: Sequence[SupportedPrivilege],
) -> ET.Element:
    """Serialize `<DAV:supported-privilege-set>` (RFC 3744 §5.3)."""
    sps = ET.Element(qname(DAV, DavProp.SUPPORTED_PRIVILEGE_SET))
    for node in nodes:
        _append_supported_privilege(sps, node)
    return sps


def _build_current_user_privilege_set_element(
    priv_tags: Sequence[PropertyTag],
) -> ET.Element:
    """Serialize `<DAV:current-user-privilege-set>` with separate `<DAV:privilege>` elements (RFC 3744 §5.4)."""
    cups = ET.Element(qname(DAV, DavProp.CURRENT_USER_PRIVILEGE_SET))
    for p_tag in priv_tags:
        priv = ET.SubElement(cups, _DAV_PRIVILEGE)
        ET.SubElement(priv, qname_tag(p_tag))
    return cups


def _append_ace_principal(
    ace_elem: ET.Element, ace: AccessControlEntry, *, base_path: str = ""
) -> None:
    """Append `<DAV:principal>` (optionally wrapped in `<DAV:invert>`) to `ace_elem`."""
    container = ET.SubElement(ace_elem, _DAV_INVERT) if ace.invert else ace_elem
    principal = ET.SubElement(container, _DAV_PRINCIPAL)
    if ace.principal_kind == PrincipalMatchKind.HREF and ace.principal_href:
        append_href(principal, ace.principal_href, base_path=base_path)
    elif ace.principal_kind == PrincipalMatchKind.PROPERTY and ace.principal_property:
        prop_elem = ET.SubElement(principal, _DAV_PROPERTY)
        ET.SubElement(prop_elem, qname_tag(ace.principal_property))
    else:
        ET.SubElement(principal, qname(DAV, ace.principal_kind.value))


def _build_acl_element(
    aces: Sequence[AccessControlEntry], *, base_path: str = ""
) -> ET.Element:
    """Serialize `<DAV:acl>` from AccessControlEntry items (RFC 3744 §5.5)."""
    acl = ET.Element(_DAV_ACL)
    for ace in aces:
        ace_elem = ET.SubElement(acl, _DAV_ACE)
        _append_ace_principal(ace_elem, ace, base_path=base_path)
        action_elem = ET.SubElement(ace_elem, _DAV_GRANT if ace.grant else _DAV_DENY)
        for p_tag in ace.grant or ace.deny:
            priv = ET.SubElement(action_elem, _DAV_PRIVILEGE)
            ET.SubElement(priv, qname_tag(p_tag))
        if ace.protected:
            ET.SubElement(ace_elem, qname(DAV, DavTag.PROTECTED))
        if ace.inherited_href:
            inherited_elem = ET.SubElement(ace_elem, qname(DAV, DavTag.INHERITED))
            append_href(inherited_elem, ace.inherited_href, base_path=base_path)
    return acl


def _build_acl_restrictions_element(restrictions: Sequence[str]) -> ET.Element:
    """Serialize `<DAV:acl-restrictions>` (RFC 3744 §5.6)."""
    restr = ET.Element(qname(DAV, DavProp.ACL_RESTRICTIONS))
    for r_name in restrictions:
        ET.SubElement(restr, qname(DAV, r_name))
    return restr


def _build_href_list_element(
    name: str, hrefs: Sequence[str], *, base_path: str = ""
) -> ET.Element:
    """Serialize a DAV property containing zero or more `<DAV:href>` children."""
    container = ET.Element(qname(DAV, name))
    for href in hrefs:
        append_href(container, href, base_path=base_path)
    return container


_DAV_ACL_BUILDERS: dict[str, Callable[[Any, str], ET.Element]] = {
    DavProp.OWNER: lambda v, bp: _build_optional_href_element(
        DavProp.OWNER, v, base_path=bp
    ),
    DavProp.GROUP: lambda v, bp: _build_optional_href_element(
        DavProp.GROUP, v, base_path=bp
    ),
    DavProp.SUPPORTED_PRIVILEGE_SET: lambda v,
    _bp: _build_supported_privilege_set_element(v),
    DavProp.CURRENT_USER_PRIVILEGE_SET: lambda v,
    _bp: _build_current_user_privilege_set_element(v),
    DavProp.ACL: lambda v, bp: _build_acl_element(v, base_path=bp),
    DavProp.ACL_RESTRICTIONS: lambda v, _bp: _build_acl_restrictions_element(v),
    DavProp.INHERITED_ACL_SET: lambda v, bp: _build_href_list_element(
        DavProp.INHERITED_ACL_SET, v, base_path=bp
    ),
    DavProp.PRINCIPAL_COLLECTION_SET: lambda v, bp: _build_href_list_element(
        DavProp.PRINCIPAL_COLLECTION_SET, v, base_path=bp
    ),
    DavProp.ALTERNATE_URI_SET: lambda v, bp: _build_href_list_element(
        DavProp.ALTERNATE_URI_SET, v, base_path=bp
    ),
    DavProp.GROUP_MEMBER_SET: lambda v, bp: _build_href_list_element(
        DavProp.GROUP_MEMBER_SET, v, base_path=bp
    ),
    DavProp.GROUP_MEMBERSHIP: lambda v, bp: _build_href_list_element(
        DavProp.GROUP_MEMBERSHIP, v, base_path=bp
    ),
}


def build_dav_acl_property(
    name: str, val: Any, *, base_path: str = ""
) -> ET.Element | None:
    """Build RFC 3744 Section 5 ACL property XML elements."""
    builder = _DAV_ACL_BUILDERS.get(name)
    return builder(val, base_path) if builder is not None else None
