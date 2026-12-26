"""RFC 3744 privilege tree, CUPS, live properties, and OPTIONS predicates.

Covers `I-ACL-001` and `I-ACL-002`.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import AclAllpropMode, PolicyConfig
from .common import InvariantPredicate, parse_xml_root

_XML_LANG_ATTR = "{http://www.w3.org/XML/1998/namespace}lang"
_CALDAV_READ_FREE_BUSY = "{urn:ietf:params:xml:ns:caldav}read-free-busy"

_ACL_FORBIDDEN_CONTAINMENT: dict[str, frozenset[str]] = {
    "{DAV:}read-acl": frozenset(
        {
            "{DAV:}read",
            "{DAV:}write",
            "{DAV:}write-acl",
            "{DAV:}write-properties",
            "{DAV:}write-content",
            "{DAV:}read-current-user-privilege-set",
        }
    ),
    "{DAV:}write-acl": frozenset(
        {
            "{DAV:}write",
            "{DAV:}read",
            "{DAV:}read-acl",
            "{DAV:}read-current-user-privilege-set",
        }
    ),
    "{DAV:}read-current-user-privilege-set": frozenset(
        {"{DAV:}write", "{DAV:}read", "{DAV:}read-acl", "{DAV:}write-acl"}
    ),
    "{DAV:}write": frozenset(
        {"{DAV:}read", "{DAV:}read-acl", "{DAV:}read-current-user-privilege-set"}
    ),
    "{DAV:}read": frozenset(
        {
            "{DAV:}write",
            "{DAV:}write-acl",
            "{DAV:}write-properties",
            "{DAV:}write-content",
        }
    ),
}

_ACL_REQUIRED_WRITE_CHILDREN = frozenset(
    {"{DAV:}bind", "{DAV:}unbind", "{DAV:}write-properties", "{DAV:}write-content"}
)

_ACL_SECTION5_PROPS = frozenset(
    {
        "{DAV:}owner",
        "{DAV:}group",
        "{DAV:}supported-privilege-set",
        "{DAV:}current-user-privilege-set",
        "{DAV:}acl",
        "{DAV:}acl-restrictions",
        "{DAV:}inherited-acl-set",
        "{DAV:}principal-collection-set",
    }
)

_ACL_RESTRICTION_TAGS = frozenset(
    {
        "{DAV:}grant-only",
        "{DAV:}no-invert",
        "{DAV:}deny-before-grant",
        "{DAV:}required-principal",
    }
)

_ACL_ACE_CHILDREN = frozenset(
    {
        "{DAV:}principal",
        "{DAV:}invert",
        "{DAV:}grant",
        "{DAV:}deny",
        "{DAV:}protected",
        "{DAV:}inherited",
    }
)


def _resolve_xml_lang(elem: ET.Element, inherited_lang: str) -> str:
    """Resolve effective `xml:lang` on `elem`, honoring explicit `xml:lang=""` reset."""
    if _XML_LANG_ATTR in elem.attrib:
        return (elem.get(_XML_LANG_ATTR) or "").strip()
    return inherited_lang


def _walk_supported_privilege(
    sp_elem: ET.Element,
    ancestors: tuple[str, ...],
    descendants: dict[str, set[str]],
    abstract_privs: set[str],
    all_privs: set[str],
    violations: list[str],
    inherited_lang: str = "",
) -> None:
    """Recursively validate a `<DAV:supported-privilege>` node (RFC 3744 §5.3)."""
    current_lang = _resolve_xml_lang(sp_elem, inherited_lang)
    priv_elems = [c for c in sp_elem if c.tag == "{DAV:}privilege"]
    if len(priv_elems) != 1 or len(priv_elems[0]) != 1:
        violations.append(
            "Each <DAV:supported-privilege> must have one <DAV:privilege> with one child"
        )
        return
    priv_tag = priv_elems[0][0].tag
    if priv_tag in ancestors:
        violations.append(f"RFC 3744 §3: privilege containment cycle on {priv_tag}")
        return
    all_privs.add(priv_tag)
    descendants.setdefault(priv_tag, set())
    for ancestor in ancestors:
        descendants.setdefault(ancestor, set()).add(priv_tag)

    if any(c.tag == "{DAV:}abstract" for c in sp_elem):
        abstract_privs.add(priv_tag)

    descs = [c for c in sp_elem if c.tag == "{DAV:}description"]
    effective_lang = (
        _resolve_xml_lang(descs[0], current_lang) if len(descs) == 1 else ""
    )
    if len(descs) != 1 or not effective_lang:
        violations.append(
            f"RFC 3744 §5.3: {priv_tag} <DAV:description> must specify xml:lang"
        )

    for child in sp_elem:
        if child.tag == "{DAV:}supported-privilege":
            _walk_supported_privilege(
                child,
                (*ancestors, priv_tag),
                descendants,
                abstract_privs,
                all_privs,
                violations,
                inherited_lang=current_lang,
            )


def _parse_supported_privilege_tree(
    xml_str: object,
) -> tuple[dict[str, set[str]], set[str], set[str], list[str]]:
    """Parse `<DAV:supported-privilege-set>` and return (descendants, abstract, all, violations)."""
    descendants: dict[str, set[str]] = {}
    abstract_privs: set[str] = set()
    all_privs: set[str] = set()
    root, violations = parse_xml_root(xml_str, "{DAV:}supported-privilege-set")
    if root is None:
        return descendants, abstract_privs, all_privs, violations
    if not list(root):
        return (
            descendants,
            abstract_privs,
            all_privs,
            ["RFC 3744 §5.3: DAV:supported-privilege-set must not be empty"],
        )
    root_lang = (root.get(_XML_LANG_ATTR) or "").strip()
    for child in root:
        if child.tag != "{DAV:}supported-privilege":
            violations.append(
                f"Unexpected child in supported-privilege-set: {child.tag}"
            )
            continue
        _walk_supported_privilege(
            child,
            (),
            descendants,
            abstract_privs,
            all_privs,
            violations,
            inherited_lang=root_lang,
        )
    return descendants, abstract_privs, all_privs, violations


def _check_privilege_tree_rules(
    descendants: dict[str, set[str]],
    abstract_privs: set[str],
    all_privs: set[str],
) -> list[str]:
    """Validate RFC 3744 §3.11/§3.12 and RFC 4791 §6.1.1 aggregation constraints."""
    violations = [
        f"RFC 3744 §3.12: {parent} MUST NOT contain {sorted(bad)}"
        for parent, forbidden in _ACL_FORBIDDEN_CONTAINMENT.items()
        if (bad := descendants.get(parent, set()) & forbidden)
    ]
    if "{DAV:}all" in all_privs and (
        missing_all := (all_privs - {"{DAV:}all"}) - descendants.get("{DAV:}all", set())
    ):
        violations.append(
            f"RFC 3744 §3.11: DAV:all MUST aggregate all privileges, missing {sorted(missing_all)}"
        )
    if "{DAV:}write" in all_privs and (
        missing_write := _ACL_REQUIRED_WRITE_CHILDREN
        - descendants.get("{DAV:}write", set())
    ):
        violations.append(
            f"RFC 3744 §3.12: DAV:write MUST contain {sorted(missing_write)}"
        )
    if _CALDAV_READ_FREE_BUSY not in descendants.get("{DAV:}read", set()):
        violations.append(
            "RFC 4791 §6.1.1: CALDAV:read-free-busy MUST be aggregated in DAV:read"
        )
    if _CALDAV_READ_FREE_BUSY in abstract_privs:
        violations.append(
            "RFC 4791 §6.1.1: CALDAV:read-free-busy MUST be non-abstract (grantable independently)"
        )
    return violations


def _check_cups_privilege_child(
    child: ET.Element, all_privs: set[str], abstract_privs: set[str]
) -> list[str]:
    """Validate a single child of `<DAV:current-user-privilege-set>` (RFC 3744 §5.4)."""
    if child.tag != "{DAV:}privilege":
        return [f"Unexpected child in current-user-privilege-set: {child.tag}"]
    if len(child) != 1:
        return [
            f"RFC 3744 §5.4: <DAV:privilege> must contain exactly 1 privilege element, got {len(child)}"
        ]
    priv_tag = child[0].tag
    if priv_tag not in all_privs:
        return [f"RFC 3744 §5.4: {priv_tag} not in DAV:supported-privilege-set"]
    if priv_tag in abstract_privs:
        return [
            f"RFC 3744 §5.4: abstract privilege {priv_tag} forbidden in current-user-privilege-set"
        ]
    return []


def _check_current_user_privilege_set(
    cups_xml: object,
    all_privs: set[str],
    abstract_privs: set[str],
) -> list[str]:
    """Validate `<DAV:current-user-privilege-set>` against RFC 3744 §5.4."""
    root, violations = parse_xml_root(cups_xml, "{DAV:}current-user-privilege-set")
    if root is None:
        return violations
    for child in root:
        violations.extend(_check_cups_privilege_child(child, all_privs, abstract_privs))
    return violations


def _check_acl_privilege_tree_and_current_user_set(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-001: RFC 3744 §3.12/§5.3/§5.4 & RFC 4791 §6.1.1 privilege tree and CUPS."""
    _ = policy
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    descendants, abstract_privs, all_privs, violations = (
        _parse_supported_privilege_tree(resp.get("supported_privilege_set_xml"))
    )
    if kind == "privilege_tree":
        violations.extend(
            _check_privilege_tree_rules(descendants, abstract_privs, all_privs)
        )
        return violations
    if kind == "current_user_privileges":
        violations.extend(
            _check_current_user_privilege_set(
                resp.get("current_user_privilege_set_xml"), all_privs, abstract_privs
            )
        )
        return violations
    return [f"Unknown I-ACL-001 operation kind: {kind!r}"]


def _check_acl_ace(ace_elem: ET.Element) -> list[str]:
    """Validate a single `<DAV:ace>` element per RFC 3744 §5.5 DTD."""
    tags = [c.tag for c in ace_elem]
    unknown = [t for t in tags if t not in _ACL_ACE_CHILDREN]
    if unknown:
        return [f"RFC 3744 §5.5: unexpected children in DAV:ace: {unknown}"]
    who = [c for c in ace_elem if c.tag in ("{DAV:}principal", "{DAV:}invert")]
    action = [c for c in ace_elem if c.tag in ("{DAV:}grant", "{DAV:}deny")]
    if len(who) != 1 or len(action) != 1:
        return [
            "RFC 3744 §5.5: DAV:ace requires exactly one principal/invert and one grant/deny"
        ]
    privs = list(action[0])
    if not privs or any(p.tag != "{DAV:}privilege" or len(p) != 1 for p in privs):
        return [
            "RFC 3744 §5.5.2: DAV:grant/DAV:deny must contain >=1 single-child <DAV:privilege>"
        ]
    return []


def _check_acl_restrictions_elem(root: ET.Element) -> list[str]:
    """Validate `<DAV:acl-restrictions>` children and uniqueness (RFC 3744 §5.6)."""
    tags = [c.tag for c in root]
    bad = [t for t in tags if t not in _ACL_RESTRICTION_TAGS]
    if bad:
        return [f"Unexpected child in DAV:acl-restrictions: {bad}"]
    if len(tags) != len(set(tags)):
        return [f"Duplicate restriction elements in DAV:acl-restrictions: {tags}"]
    return []


def _check_acl_elem(root: ET.Element) -> list[str]:
    """Validate `<DAV:acl>` children are valid `<DAV:ace>` elements (RFC 3744 §5.5)."""
    violations: list[str] = []
    for child in root:
        if child.tag != "{DAV:}ace":
            violations.append(f"Unexpected child in DAV:acl: {child.tag}")
        else:
            violations.extend(_check_acl_ace(child))
    return violations


def _check_acl_prop_xml(tag: str, xml_str: object) -> list[str]:
    """Validate XML root and direct child structure for an RFC 3744 §5.1-§5.8 property."""
    root, violations = parse_xml_root(xml_str, tag)
    if root is None:
        return violations
    if tag == "{DAV:}acl":
        return _check_acl_elem(root)
    if tag == "{DAV:}acl-restrictions":
        return _check_acl_restrictions_elem(root)
    if tag in ("{DAV:}owner", "{DAV:}group"):
        children = list(root)
        if len(children) > 1 or any(c.tag != "{DAV:}href" for c in children):
            return [f"RFC 3744 §5.1/§5.2: {tag} allows at most one <DAV:href> child"]
        return []
    if tag in ("{DAV:}inherited-acl-set", "{DAV:}principal-collection-set"):
        bad = [c.tag for c in root if c.tag != "{DAV:}href"]
        return [f"Unexpected child in {tag}: {bad}"] if bad else []
    return []


def _check_acl_explicit_props(resp: dict[str, Any]) -> list[str]:
    """Validate explicit PROPFIND for all RFC 3744 Section 5 ACL properties."""
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected 207 Multi-Status, got {resp.get('status')!r}")
    statuses = resp.get("prop_statuses") or {}
    for req_tag in sorted(_ACL_SECTION5_PROPS):
        if statuses.get(req_tag) != 200:
            violations.append(
                f"RFC 3744 §5: expected 200 OK for {req_tag}, got {statuses.get(req_tag)!r}"
            )
    prop_xml = resp.get("prop_xml") or {}
    for xml_tag in (
        "{DAV:}owner",
        "{DAV:}group",
        "{DAV:}acl",
        "{DAV:}acl-restrictions",
        "{DAV:}inherited-acl-set",
        "{DAV:}principal-collection-set",
    ):
        if statuses.get(xml_tag) == 200:
            violations.extend(_check_acl_prop_xml(xml_tag, prop_xml.get(xml_tag)))
    return violations


def _check_acl_allprop(resp: dict[str, Any], policy: PolicyConfig) -> list[str]:
    """Validate PROPFIND DAV:allprop against policy.acl_allprop_mode (RFC 3744 §5)."""
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected 207 Multi-Status, got {resp.get('status')!r}")
    returned = set(resp.get("returned_props") or [])
    leaked = returned & _ACL_SECTION5_PROPS
    if policy.acl_allprop_mode == AclAllpropMode.EXCLUDE and leaked:
        violations.append(
            f"RFC 3744 §5 (AclAllpropMode.EXCLUDE): allprop leaked ACL props {sorted(leaked)}"
        )
    return violations


def _check_acl_options(resp: dict[str, Any]) -> list[str]:
    """Validate OPTIONS DAV header includes 'access-control' (RFC 3744 §7.2)."""
    violations: list[str] = []
    if resp.get("status") != 200:
        violations.append(f"Expected 200 OK for OPTIONS, got {resp.get('status')!r}")
    tokens = {str(t).strip().lower() for t in (resp.get("dav_tokens") or [])}
    if "access-control" not in tokens:
        violations.append(
            f"RFC 3744 §7.2: OPTIONS DAV header missing 'access-control', got {sorted(tokens)}"
        )
    return violations


def _check_acl_live_properties_and_discovery(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-002: RFC 3744 §5 ACL live properties, allprop policy, and §7.2 OPTIONS."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "explicit_props":
        return _check_acl_explicit_props(resp)
    if kind == "allprop":
        return _check_acl_allprop(resp, policy)
    if kind == "options":
        return _check_acl_options(resp)
    return [f"Unknown I-ACL-002 operation kind: {kind!r}"]


ACL_PREDICATES: dict[str, InvariantPredicate] = {
    "acl_privilege_tree_and_current_user_set": _check_acl_privilege_tree_and_current_user_set,
    "acl_live_properties_and_discovery": _check_acl_live_properties_and_discovery,
}
