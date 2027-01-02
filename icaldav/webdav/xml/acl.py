"""RFC 3744 Section 5 ACL property and Section 8.1 ACL request XML codecs."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from typing import Any, Literal
from urllib.parse import quote

from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
    SupportedPrivilege,
)
from icaldav.webdav.engine.models import SpecialPropertyValue
from icaldav.webdav.protocol import DAV, DavProp, DavTag
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import parse_xml, qname_tag, serialize_xml
from icaldav.webdav.xml.dom import Ns, RecursionBudget, XmlReader, el, href_el
from icaldav.webdav.xml.namespaces import DAV_HREF, XML_LANG

_MAX_SUPPORTED_PRIVILEGE_DEPTH = 32
_MAX_SUPPORTED_PRIVILEGE_NODES = 10_000
_BARE_PCT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")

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


def _parse_ace(
    ace_elem: ET.Element, *, allow_metadata: bool = False
) -> AccessControlEntry:
    """Parse a single `<DAV:ace>` element into an AccessControlEntry."""
    p_tag, inv_tag = _D(DavProp.PRINCIPAL), _D(DavTag.INVERT)
    grant_tag, deny_tag = _D(DavTag.GRANT), _D(DavTag.DENY)
    prot_tag, inh_tag = _D(DavTag.PROTECTED), _D(DavTag.INHERITED)
    allowed = (
        (p_tag, inv_tag, grant_tag, deny_tag, prot_tag, inh_tag)
        if allow_metadata
        else (p_tag, inv_tag, grant_tag, deny_tag)
    )
    reader = XmlReader(ace_elem, "DAV:ace", allowed=allowed)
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
    protected = reader.opt_empty(prot_tag, "DAV:protected") if allow_metadata else False
    inherited_href = (
        reader.opt_href(inh_tag, "DAV:inherited") if allow_metadata else None
    )
    return AccessControlEntry(
        principal_kind=kind,
        principal_href=href,
        principal_property=prop,
        invert=inverted,
        grant=privs if which_act == grant_tag else (),
        deny=privs if which_act == deny_tag else (),
        protected=protected,
        inherited_href=inherited_href,
    )


def parse_acl_element(elem: ET.Element) -> list[AccessControlEntry]:
    """Parse an RFC 3744 §5.5 `<DAV:acl>` property element (allowing protected/inherited ACEs)."""
    ace_tag = _D(DavTag.ACE)
    return [
        _parse_ace(c, allow_metadata=True)
        for c in XmlReader(elem, "DAV:acl", allowed=(ace_tag,)).many(ace_tag)
    ]


def parse_acl_request(xml_bytes: bytes) -> list[AccessControlEntry]:
    """Parse an RFC 3744 §8.1 `<DAV:acl>` request body into AccessControlEntry objects."""
    root = parse_xml(xml_bytes, expected_root=_D(DavProp.ACL))
    ace_tag = _D(DavTag.ACE)
    return [
        _parse_ace(c)
        for c in XmlReader(root, "DAV:acl", allowed=(ace_tag,)).many(ace_tag)
    ]


def parse_current_user_privilege_set_element(elem: ET.Element) -> list[PropertyTag]:
    """Parse an RFC 3744 §5.4 `<DAV:current-user-privilege-set>` element into unique privilege tags."""
    priv_tag = _D(DavTag.PRIVILEGE)
    priv_elems = XmlReader(
        elem, "DAV:current-user-privilege-set", allowed=(priv_tag,)
    ).many(priv_tag)
    return list(
        dict.fromkeys(XmlReader(p, "DAV:privilege").prop_tag() for p in priv_elems)
    )


def _parse_supported_privilege(
    elem: ET.Element, *, budget: RecursionBudget, depth: int
) -> SupportedPrivilege:
    budget.enter(depth)
    priv_tag = _D(DavTag.PRIVILEGE)
    abstract_tag = _D(DavTag.ABSTRACT)
    desc_tag = _D(DavTag.DESCRIPTION)
    child_tag = _D(DavTag.SUPPORTED_PRIVILEGE)
    reader = XmlReader(
        elem,
        "DAV:supported-privilege",
        allowed=(priv_tag, abstract_tag, desc_tag, child_tag),
    )
    tag = XmlReader(reader.one(priv_tag, "DAV:privilege"), "DAV:privilege").prop_tag()
    abstract = reader.opt_empty(abstract_tag, "DAV:abstract")
    description = (
        reader.opt_text(desc_tag, strip=True, non_empty=False, label="DAV:description")
        or ""
    )
    children = tuple(
        _parse_supported_privilege(child, budget=budget, depth=depth + 1)
        for child in reader.many(child_tag)
    )
    return SupportedPrivilege(
        tag=tag,
        description=description,
        children=children,
        abstract=abstract,
    )


def parse_supported_privilege_set_element(elem: ET.Element) -> list[SupportedPrivilege]:
    """Parse an RFC 3744 §5.3 `<DAV:supported-privilege-set>` element into a privilege tree."""
    child_tag = _D(DavTag.SUPPORTED_PRIVILEGE)
    budget = RecursionBudget(
        max_depth=_MAX_SUPPORTED_PRIVILEGE_DEPTH,
        max_nodes=_MAX_SUPPORTED_PRIVILEGE_NODES,
        label="DAV:supported-privilege-set",
    )
    return [
        _parse_supported_privilege(child, budget=budget, depth=1)
        for child in XmlReader(
            elem, "DAV:supported-privilege-set", allowed=(child_tag,)
        ).many(child_tag)
    ]


def parse_dav_acl_property(
    prop: ET.Element, *, status_code: int
) -> list[AccessControlEntry] | list[SupportedPrivilege] | list[PropertyTag] | None:
    """Parse structured RFC 3744 §5 ACL properties (`acl`, `current-user-privilege-set`, `supported-privilege-set`).

    Returns `None` for non-matching property tags (simple href properties such as `DAV:owner`
    are parsed directly in `propfind.py`), and `[]` when `status_code != 200`.
    """
    if prop.tag == _D(DavProp.ACL):
        return parse_acl_element(prop) if status_code == 200 else []
    if prop.tag == _D(DavProp.CURRENT_USER_PRIVILEGE_SET):
        return (
            parse_current_user_privilege_set_element(prop) if status_code == 200 else []
        )
    if prop.tag == _D(DavProp.SUPPORTED_PRIVILEGE_SET):
        return parse_supported_privilege_set_element(prop) if status_code == 200 else []
    return None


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


def _client_href_el(href: str) -> ET.Element:
    """Build a client `<DAV:href>` preserving valid `%XX` escapes while encoding bare `%`."""
    if not href or href != href.strip():
        raise ValueError(
            f"ACE principal_href must be non-empty without surrounding whitespace, got {href!r}"
        )
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in href):
        raise ValueError(
            f"ACE principal_href must not contain control characters: {href!r}"
        )
    # Escape bare `%` not followed by two hex digits, then keep valid `%XX` escapes intact.
    escaped = _BARE_PCT_RE.sub("%25", href)
    return el(DAV_HREF, text=quote(escaped, safe="/:@!$&'()*+,;=-._~%?#[]"))


def _build_ace_principal(
    ace: AccessControlEntry, *, base_path: str = "", raw_hrefs: bool = False
) -> ET.Element:
    if ace.principal_kind == PrincipalMatchKind.HREF and ace.principal_href:
        inner = (
            _client_href_el(ace.principal_href)
            if raw_hrefs
            else href_el(ace.principal_href, base_path=base_path)
        )
    elif ace.principal_kind == PrincipalMatchKind.PROPERTY and ace.principal_property:
        inner = el(_D(DavTag.PROPERTY), el(qname_tag(ace.principal_property)))
    else:
        inner = el(_D(ace.principal_kind.value))
    principal = el(_D(DavProp.PRINCIPAL), inner)
    return el(_D(DavTag.INVERT), principal) if ace.invert else principal


def _build_acl_element(
    aces: Sequence[AccessControlEntry],
    *,
    base_path: str = "",
    raw_hrefs: bool = False,
) -> ET.Element:
    return el(
        _D(DavProp.ACL),
        *(
            el(
                _D(DavTag.ACE),
                _build_ace_principal(ace, base_path=base_path, raw_hrefs=raw_hrefs),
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


def build_acl_request_xml(aces: Sequence[AccessControlEntry]) -> bytes:
    """Serialize mutable ACEs into an RFC 3744 §8.1 `<DAV:acl>` request body.

    Rejects protected or inherited ACEs (`protected=True` or `inherited_href is not None`);
    callers must filter those out after reading `DAV:acl` before submitting an `ACL` request.
    Preserves already percent-encoded principal hrefs without double-encoding.
    """
    for ace in aces:
        if ace.protected:
            raise ValueError(
                "Cannot submit protected ACE in ACL request; filter out protected ACEs first"
            )
        if ace.inherited_href is not None:
            raise ValueError(
                "Cannot submit inherited ACE in ACL request; filter out inherited ACEs first"
            )
    return serialize_xml(_build_acl_element(aces, raw_hrefs=True))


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
