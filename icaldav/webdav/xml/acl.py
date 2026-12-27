"""RFC 3744 ACL XML request parsing and Section 5 ACL property serialization."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence
from typing import Any, Literal

from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
    SupportedPrivilege,
)
from icaldav.webdav.engine.models import SpecialPropertyValue
from icaldav.webdav.protocol import DAV, DavProp, DavTag
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import parse_xml, qname_tag
from icaldav.webdav.xml.dom import Ns, XmlReader, el, href_el
from icaldav.webdav.xml.namespaces import DAV_HREF, XML_LANG

_D = Ns(DAV)
_EMPTY_PRINCIPAL_MAP: dict[str, PrincipalMatchKind] = {
    _D(k): k
    for k in (
        PrincipalMatchKind.ALL,
        PrincipalMatchKind.AUTHENTICATED,
        PrincipalMatchKind.UNAUTHENTICATED,
        PrincipalMatchKind.SELF,
    )
}
_OPTIONAL_HREF_PROPS = frozenset({DavProp.OWNER, DavProp.GROUP})
_HREF_LIST_PROPS = frozenset(
    {
        DavProp.INHERITED_ACL_SET,
        DavProp.PRINCIPAL_COLLECTION_SET,
        DavProp.ALTERNATE_URI_SET,
        DavProp.GROUP_MEMBER_SET,
        DavProp.GROUP_MEMBERSHIP,
    }
)


def _parse_principal(
    principal_elem: ET.Element,
) -> tuple[PrincipalMatchKind, str | None, PropertyTag | None]:
    """Parse `<DAV:principal>` per RFC 3744 §5.5.1 DTD."""
    prop_tag = _D(DavTag.PROPERTY)
    reader = XmlReader(
        principal_elem,
        "DAV:principal",
        allowed=(DAV_HREF, prop_tag, *_EMPTY_PRINCIPAL_MAP),
    )
    tag, child = reader.one_of(DAV_HREF, prop_tag, *_EMPTY_PRINCIPAL_MAP)
    if tag == DAV_HREF:
        return (
            PrincipalMatchKind.HREF,
            reader.text(DAV_HREF, non_empty=True, label="DAV:href"),
            None,
        )
    if tag == prop_tag:
        return (
            PrincipalMatchKind.PROPERTY,
            None,
            XmlReader(child, "DAV:property").prop_tag(),
        )
    return reader.enum_child(_EMPTY_PRINCIPAL_MAP), None, None


def _parse_privileges(action_elem: ET.Element) -> tuple[PropertyTag, ...]:
    """Parse `<DAV:grant>` or `<DAV:deny>` into a non-empty tuple of PropertyTags."""
    priv_tag = _D(DavTag.PRIVILEGE)
    priv_elems = XmlReader(action_elem, action_elem.tag, allowed=(priv_tag,)).many(
        priv_tag
    )
    if not priv_elems:
        raise ValueError(f"{action_elem.tag} must contain at least one DAV:privilege")
    return tuple(XmlReader(p, "DAV:privilege").prop_tag() for p in priv_elems)


def _parse_ace(ace_elem: ET.Element) -> AccessControlEntry:
    """Parse a single `<DAV:ace>` element into an AccessControlEntry."""
    p_tag, inv_tag = _D(DavProp.PRINCIPAL), _D(DavTag.INVERT)
    grant_tag, deny_tag = _D(DavTag.GRANT), _D(DavTag.DENY)
    reader = XmlReader(
        ace_elem, "DAV:ace", allowed=(p_tag, inv_tag, grant_tag, deny_tag)
    )
    which_p, p_or_inv = reader.one_of(
        p_tag, inv_tag, label="DAV:principal or DAV:invert"
    )
    inverted = which_p == inv_tag
    principal_elem = (
        XmlReader(p_or_inv, "DAV:invert", allowed=(p_tag,)).one(p_tag, "DAV:principal")
        if inverted
        else p_or_inv
    )
    which_act, act_elem = reader.one_of(
        grant_tag, deny_tag, label="DAV:grant or DAV:deny"
    )
    privs = _parse_privileges(act_elem)
    kind, href, prop = _parse_principal(principal_elem)
    return AccessControlEntry(
        principal_kind=kind,
        principal_href=href,
        principal_property=prop,
        invert=inverted,
        grant=privs if which_act == grant_tag else (),
        deny=privs if which_act == deny_tag else (),
    )


def parse_acl_request(xml_bytes: bytes) -> list[AccessControlEntry]:
    """Parse an RFC 3744 §8.1 `<DAV:acl>` request body into AccessControlEntry objects."""
    root = parse_xml(xml_bytes, expected_root=_D(DavProp.ACL))
    ace_tag = _D(DavTag.ACE)
    return [
        _parse_ace(c)
        for c in XmlReader(root, "DAV:acl", allowed=(ace_tag,)).many(ace_tag)
    ]


def _build_supported_privilege(node: SupportedPrivilege) -> ET.Element:
    return el(
        _D(DavTag.SUPPORTED_PRIVILEGE),
        el(_D(DavTag.PRIVILEGE), el(qname_tag(node.tag))),
        el(_D(DavTag.ABSTRACT)) if node.abstract else None,
        el(_D(DavTag.DESCRIPTION), text=node.description, attrib={XML_LANG: "en"}),
        *(_build_supported_privilege(c) for c in node.children),
    )


def _build_optional_href_element(
    name: str,
    val: str | Literal[SpecialPropertyValue.EMPTY_HREF],
    *,
    base_path: str = "",
) -> ET.Element:
    if val is SpecialPropertyValue.EMPTY_HREF:
        return el(_D(name))
    if not isinstance(val, str) or not val:
        raise ValueError(
            f"{name} requires a non-empty href string or EMPTY_HREF, got {val!r}"
        )
    return el(_D(name), href_el(val, base_path=base_path))


def _build_ace_principal(ace: AccessControlEntry, *, base_path: str = "") -> ET.Element:
    if ace.principal_kind == PrincipalMatchKind.HREF and ace.principal_href:
        inner = href_el(ace.principal_href, base_path=base_path)
    elif ace.principal_kind == PrincipalMatchKind.PROPERTY and ace.principal_property:
        inner = el(_D(DavTag.PROPERTY), el(qname_tag(ace.principal_property)))
    else:
        inner = el(_D(ace.principal_kind.value))
    principal = el(_D(DavProp.PRINCIPAL), inner)
    return el(_D(DavTag.INVERT), principal) if ace.invert else principal


def _build_acl_element(
    aces: Sequence[AccessControlEntry], *, base_path: str = ""
) -> ET.Element:
    return el(
        _D(DavProp.ACL),
        *(
            el(
                _D(DavTag.ACE),
                _build_ace_principal(ace, base_path=base_path),
                el(
                    _D(DavTag.GRANT if ace.grant else DavTag.DENY),
                    *(
                        el(_D(DavTag.PRIVILEGE), el(qname_tag(p)))
                        for p in (ace.grant or ace.deny)
                    ),
                ),
                el(_D(DavTag.PROTECTED)) if ace.protected else None,
                el(
                    _D(DavTag.INHERITED),
                    href_el(ace.inherited_href, base_path=base_path),
                )
                if ace.inherited_href
                else None,
            )
            for ace in aces
        ),
    )


def build_dav_acl_property(
    name: str, val: Any, *, base_path: str = ""
) -> ET.Element | None:
    """Build RFC 3744 Section 5 ACL property XML elements."""
    if name in _OPTIONAL_HREF_PROPS:
        return _build_optional_href_element(name, val, base_path=base_path)
    if name in _HREF_LIST_PROPS:
        return el(_D(name), *(href_el(h, base_path=base_path) for h in val))
    if name == DavProp.SUPPORTED_PRIVILEGE_SET:
        return el(_D(name), *(_build_supported_privilege(n) for n in val))
    if name == DavProp.CURRENT_USER_PRIVILEGE_SET:
        return el(_D(name), *(el(_D(DavTag.PRIVILEGE), el(qname_tag(p))) for p in val))
    if name == DavProp.ACL:
        return _build_acl_element(val, base_path=base_path)
    if name == DavProp.ACL_RESTRICTIONS:
        return el(_D(name), *(el(_D(r)) for r in val))
    return None
