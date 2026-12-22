"""RFC 3744 §8.1 ACL request XML parsing.

RFC References:
    - RFC 3744 Section 5.5: DAV:acl, DAV:ace, DAV:principal, DAV:grant, DAV:deny.
    - RFC 3744 Section 8.1: ACL Method.
    - RFC 3744 Section 8.1.5: Malformed ACE syntax (400 Bad Request).
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

from icaldav.engine.acl import AccessControlEntry, PrincipalMatchKind
from icaldav.store.types import PropertyTag
from icaldav.xml.namespaces import DAV, DavProp, qname

_DAV_ACL = qname(DAV, DavProp.ACL)
_DAV_ACE = qname(DAV, "ace")
_DAV_PRINCIPAL = qname(DAV, "principal")
_DAV_INVERT = qname(DAV, "invert")
_DAV_GRANT = qname(DAV, "grant")
_DAV_DENY = qname(DAV, "deny")
_DAV_PRIVILEGE = qname(DAV, "privilege")
_DAV_HREF = qname(DAV, "href")
_DAV_PROPERTY = qname(DAV, "property")

_EMPTY_PRINCIPAL_MAP: dict[str, PrincipalMatchKind] = {
    qname(DAV, "all"): PrincipalMatchKind.ALL,
    qname(DAV, "authenticated"): PrincipalMatchKind.AUTHENTICATED,
    qname(DAV, "unauthenticated"): PrincipalMatchKind.UNAUTHENTICATED,
    qname(DAV, "self"): PrincipalMatchKind.SELF,
}

_ALLOWED_CLIENT_ACE_CHILDREN = frozenset(
    {_DAV_PRINCIPAL, _DAV_INVERT, _DAV_GRANT, _DAV_DENY}
)


def _split_clark_tag(clark_tag: str) -> PropertyTag:
    """Split Clark-notation `{ns}local` into a PropertyTag, rejecting unnamespaced tags."""
    if clark_tag.startswith("{") and "}" in clark_tag:
        ns, local = clark_tag[1:].split("}", 1)
        if ns and local:
            return PropertyTag(ns, local)
    raise ValueError(f"Expected namespace-qualified XML tag, got {clark_tag!r}")


def _assert_element_only(elem: ET.Element, label: str) -> None:
    """Ensure `elem` contains only child elements and whitespace text."""
    if (elem.text or "").strip() or any((c.tail or "").strip() for c in elem):
        raise ValueError(f"{label} must not contain character data")


def _assert_empty_element(elem: ET.Element, label: str) -> None:
    """Ensure `elem` has no child elements and no non-whitespace text."""
    if len(elem) != 0 or (elem.text or "").strip():
        raise ValueError(f"{label} must be an empty element")


def _parse_principal_property(prop_elem: ET.Element) -> PropertyTag:
    """Parse `<DAV:property><ns:prop/></DAV:property>` into a PropertyTag."""
    _assert_element_only(prop_elem, "DAV:property")
    prop_children = list(prop_elem)
    if len(prop_children) != 1:
        raise ValueError("DAV:property must contain exactly one property element")
    _assert_empty_element(prop_children[0], prop_children[0].tag)
    return _split_clark_tag(prop_children[0].tag)


def _parse_principal(
    principal_elem: ET.Element,
) -> tuple[PrincipalMatchKind, str | None, PropertyTag | None]:
    """Parse `<DAV:principal>` per RFC 3744 §5.5.1 DTD."""
    _assert_element_only(principal_elem, "DAV:principal")
    children = list(principal_elem)
    if len(children) != 1:
        raise ValueError("DAV:principal must contain exactly one child element")
    child = children[0]
    if child.tag == _DAV_HREF:
        if len(child) != 0 or not (href := (child.text or "").strip()):
            raise ValueError("DAV:principal <DAV:href> must contain a non-empty URI")
        return PrincipalMatchKind.HREF, href, None
    if child.tag in _EMPTY_PRINCIPAL_MAP:
        _assert_empty_element(child, child.tag)
        return _EMPTY_PRINCIPAL_MAP[child.tag], None, None
    if child.tag == _DAV_PROPERTY:
        return PrincipalMatchKind.PROPERTY, None, _parse_principal_property(child)
    raise ValueError(f"Unsupported DAV:principal child element: {child.tag!r}")


def _parse_privileges(action_elem: ET.Element) -> tuple[PropertyTag, ...]:
    """Parse `<DAV:grant>` or `<DAV:deny>` into a non-empty tuple of PropertyTags."""
    _assert_element_only(action_elem, action_elem.tag)
    children = list(action_elem)
    if not children:
        raise ValueError(f"{action_elem.tag} must contain at least one DAV:privilege")
    privs: list[PropertyTag] = []
    for child in children:
        if child.tag != _DAV_PRIVILEGE or len(child) != 1:
            raise ValueError(
                "Each child of DAV:grant/DAV:deny must be <DAV:privilege> with one element"
            )
        _assert_element_only(child, "DAV:privilege")
        _assert_empty_element(child[0], child[0].tag)
        privs.append(_split_clark_tag(child[0].tag))
    return tuple(privs)


def _extract_ace_principal(ace_elem: ET.Element) -> tuple[ET.Element, bool]:
    """Extract `(principal_elem, is_inverted)` from a validated `<DAV:ace>`."""
    invert_elem = ace_elem.find(_DAV_INVERT)
    principal_elem = ace_elem.find(_DAV_PRINCIPAL)
    if (invert_elem is None) == (principal_elem is None):
        raise ValueError("DAV:ace must contain exactly one DAV:principal or DAV:invert")
    if invert_elem is not None:
        _assert_element_only(invert_elem, "DAV:invert")
        inv_children = list(invert_elem)
        if len(inv_children) != 1 or inv_children[0].tag != _DAV_PRINCIPAL:
            raise ValueError("DAV:invert must contain exactly one DAV:principal")
        return inv_children[0], True
    assert principal_elem is not None
    return principal_elem, False


def _extract_ace_action(
    ace_elem: ET.Element,
) -> tuple[tuple[PropertyTag, ...], tuple[PropertyTag, ...]]:
    """Extract `(grant_privs, deny_privs)` from a validated `<DAV:ace>`."""
    grant_elem = ace_elem.find(_DAV_GRANT)
    deny_elem = ace_elem.find(_DAV_DENY)
    if (grant_elem is None) == (deny_elem is None):
        raise ValueError("DAV:ace must contain exactly one DAV:grant or DAV:deny")
    if grant_elem is not None:
        return _parse_privileges(grant_elem), ()
    assert deny_elem is not None
    return (), _parse_privileges(deny_elem)


def _parse_ace(ace_elem: ET.Element) -> AccessControlEntry:
    """Parse a single `<DAV:ace>` element into an AccessControlEntry."""
    if ace_elem.tag != _DAV_ACE:
        raise ValueError(f"Expected DAV:ace inside DAV:acl, got {ace_elem.tag!r}")
    _assert_element_only(ace_elem, "DAV:ace")
    tags = [c.tag for c in ace_elem]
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
    if not xml_bytes or not xml_bytes.strip():
        raise ValueError("ACL request requires a non-empty <DAV:acl> XML body")
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as err:
        raise ValueError(f"Invalid XML in ACL request: {err}") from err
    if root.tag != _DAV_ACL:
        raise ValueError(f"ACL request root must be DAV:acl, got {root.tag!r}")
    _assert_element_only(root, "DAV:acl")
    return [_parse_ace(child) for child in root]
