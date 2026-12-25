"""RFC 3744 WebDAV ACL invariant predicates (`I-ACL-001` .. `I-ACL-008`)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    AclAllpropMode,
    AclDeniedExistenceMode,
    AclDenySupportMode,
    AclInvertSupportMode,
    NonGroupMemberSetMode,
    PolicyConfig,
    PrincipalGroupPropsAllpropMode,
    PrincipalPropsAllpropMode,
    UnauthenticatedDeniedMode,
)
from .common import (
    DAV_ERROR_TAG,
    DAV_HREF_TAG,
    DAV_MULTISTATUS_TAG,
    DAV_PROP_TAG,
    DAV_PROPSTAT_TAG,
    DAV_RESPONSE_TAG,
    DAV_STATUS_TAG,
    InvariantPredicate,
    check_dav_error_body,
    normalize_href_path,
    parse_http_status_code,
    parse_xml_root,
)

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


def _check_acl_replace_success(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
) -> list[str]:
    """Verify successful ACL invocation returned 200/204, persisted requested ACEs, and kept immutable ACEs."""
    violations: list[str] = []
    if resp.get("status") not in (200, 204):
        violations.append(
            f"Expected 200 OK or 204 No Content for ACL, got {resp.get('status')!r}"
        )
    requested = op.get("requested_aces")
    if not isinstance(requested, list) or after.get("acl_aces") != requested:
        violations.append(
            f"RFC 3744 §8.1: ACL must exactly match requested ACEs: expected {requested!r}, got {after.get('acl_aces')!r}"
        )
    if after.get("immutable_aces") != before.get("immutable_aces"):
        violations.append(
            "RFC 3744 §8.1/§5.5.3: ACL must preserve protected and inherited ACEs unchanged"
        )
    return violations


def _check_acl_syntax_error(
    before: dict[str, Any], resp: dict[str, Any], after: dict[str, Any]
) -> list[str]:
    """Verify malformed ACL syntax returns 400 Bad Request and preserves existing ACEs."""
    violations: list[str] = []
    if resp.get("status") != 400:
        violations.append(
            f"RFC 3744 §8.1.5: expected 400 Bad Request, got {resp.get('status')!r}"
        )
    if after.get("acl_aces") != before.get("acl_aces") or after.get(
        "immutable_aces"
    ) != before.get("immutable_aces"):
        violations.append("Rejected malformed ACL must preserve existing ACEs")
    return violations


def _check_acl_precondition_rejection(
    expected_errors: tuple[str, ...],
    before: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    """Verify violated RFC 3744 §8.1.1 precondition returns 403/409 + DAV:error and preserves ACL."""
    violations: list[str] = []
    if resp.get("status") not in policy.caldav_precondition_statuses:
        violations.append(
            f"RFC 3744 §8.1.1: expected 403 or 409, got {resp.get('status')!r}"
        )
    body = resp.get("body")
    if not any(check_dav_error_body(body, tag) == [] for tag in expected_errors):
        violations.append(
            f"RFC 3744 §8.1.1: expected <DAV:error> containing one of {list(expected_errors)}, got {body!r}"
        )
    if after.get("acl_aces") != before.get("acl_aces") or after.get(
        "immutable_aces"
    ) != before.get("immutable_aces"):
        violations.append("RFC 3744 §8.1: rejected ACL must preserve existing ACEs")
    return violations


def _has_deny_ace(aces: object) -> bool:
    """Return True if any ACE in `aces` has action == 'deny'."""
    return isinstance(aces, list) and any(
        isinstance(ace, dict) and ace.get("action") == "deny" for ace in aces
    )


def _has_invert_ace(aces: object) -> bool:
    """Return True if any ACE in `aces` has invert == True."""
    return isinstance(aces, list) and any(
        isinstance(ace, dict) and bool(ace.get("invert")) for ace in aces
    )


def _has_grant_before_deny(aces: object) -> bool:
    """Return True if any grant ACE precedes a deny ACE in `aces`."""
    if not isinstance(aces, list):
        return False
    seen_grant = False
    for ace in aces:
        action = ace.get("action") if isinstance(ace, dict) else None
        if action == "grant":
            seen_grant = True
        elif action == "deny" and seen_grant:
            return True
    return False


def _violated_acl_policy_errors(aces: object, policy: PolicyConfig) -> tuple[str, ...]:
    """Return any RFC 3744 §8.1.1 policy precondition error tags violated by `aces`."""
    errors: list[str] = []
    if policy.acl_deny_support_mode == AclDenySupportMode.GRANT_ONLY and _has_deny_ace(
        aces
    ):
        errors.append("{DAV:}grant-only")
    elif (
        policy.acl_deny_support_mode == AclDenySupportMode.DENY_BEFORE_GRANT
        and _has_grant_before_deny(aces)
    ):
        errors.append("{DAV:}deny-before-grant")
    if (
        policy.acl_invert_support_mode == AclInvertSupportMode.NO_INVERT
        and _has_invert_ace(aces)
    ):
        errors.append("{DAV:}no-invert")
    return tuple(errors)


def _dispatch_acl_kind(
    inv_id: str,
    handlers: dict[str, Callable[[], list[str]]],
    kind: object,
) -> list[str]:
    handler = handlers.get(kind) if isinstance(kind, str) else None
    if handler is None:
        return [f"Unknown {inv_id} operation kind: {kind!r}"]
    return handler()


def _check_acl_method_replace_and_preconditions(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-003: RFC 3744 §8.1 ACL replacement, atomicity, syntax, and preconditions."""
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}

    def _replace() -> list[str]:
        policy_errors = _violated_acl_policy_errors(op.get("requested_aces"), policy)
        if policy_errors:
            return _check_acl_precondition_rejection(
                policy_errors, before, resp, after, policy
            )
        return _check_acl_replace_success(before, op, resp, after)

    return _dispatch_acl_kind(
        "I-ACL-003",
        {
            "replace_aces": _replace,
            "syntax_error": lambda: _check_acl_syntax_error(before, resp, after),
            "precondition_failure": lambda: _check_acl_precondition_rejection(
                (str(op.get("expected_error") or ""),), before, resp, after, policy
            ),
        },
        op.get("kind"),
    )


def _check_acl_method_deny_and_invert_policies(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-013: RFC 3744 §8.1.1 ACL deny and invert ACE policy enforcement."""
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}

    def _apply() -> list[str]:
        policy_errors = _violated_acl_policy_errors(op.get("requested_aces"), policy)
        if policy_errors:
            return _check_acl_precondition_rejection(
                policy_errors, before, resp, after, policy
            )
        return _check_acl_replace_success(before, op, resp, after)

    return _dispatch_acl_kind(
        "I-ACL-013",
        {"deny_ace": _apply, "invert_ace": _apply},
        op.get("kind"),
    )


def _parse_need_privileges_resource(
    res: ET.Element,
) -> tuple[tuple[str, str] | None, str | None]:
    """Parse one `<DAV:resource>` (`<!ELEMENT resource (href, privilege)>`, order-independent per RFC 4918 §17)."""
    href_elems = [c for c in res if c.tag == "{DAV:}href"]
    priv_elems = [c for c in res if c.tag == "{DAV:}privilege"]
    if len(href_elems) != 1 or len(priv_elems) != 1:
        return (
            None,
            "RFC 3744 §7.1.1: <DAV:resource> MUST contain one <DAV:href> and one <DAV:privilege>",
        )
    href_el, priv_el = href_elems[0], priv_elems[0]
    if not href_el.text or href_el.text != href_el.text.strip() or len(priv_el) != 1:
        return (
            None,
            "RFC 3744 §7.1.1: <DAV:resource> MUST contain trimmed non-empty <DAV:href> and single-child <DAV:privilege>",
        )
    return (href_el.text, priv_el[0].tag), None


def _parse_need_privileges_resources(
    body: object,
) -> tuple[list[tuple[str, str]], list[str]]:
    """Parse `<DAV:error><DAV:need-privileges><DAV:resource>...` into `(href, priv)` pairs."""
    root, errors = parse_xml_root(body, DAV_ERROR_TAG)
    if root is None:
        return [], [f"RFC 3744 §7.1.1: {err}" for err in errors]
    need_privs = root.find("{DAV:}need-privileges")
    if need_privs is None:
        return [], ["RFC 3744 §7.1.1: missing <DAV:need-privileges> inside <DAV:error>"]
    resources = need_privs.findall("{DAV:}resource")
    if not resources:
        return [], [
            "RFC 3744 §7.1.1: <DAV:need-privileges> MUST contain at least one <DAV:resource>"
        ]
    pairs: list[tuple[str, str]] = []
    for res in resources:
        pair, err_msg = _parse_need_privileges_resource(res)
        if err_msg is not None or pair is None:
            return [], [err_msg or "Invalid <DAV:resource>"]
        pairs.append(pair)
    return pairs, []


def _check_need_privileges_body(
    body: object, required_privilege: str | None, target_href: str | None
) -> list[str]:
    """Validate `<DAV:error><DAV:need-privileges>` body and optional required privilege/href."""
    pairs, errors = _parse_need_privileges_resources(body)
    if errors:
        return errors
    if required_privilege is not None or target_href is not None:
        target_path = (
            normalize_href_path(target_href) if target_href is not None else None
        )
        matched = any(
            (required_privilege is None or priv == required_privilege)
            and (target_path is None or normalize_href_path(href) == target_path)
            for href, priv in pairs
        )
        if not matched:
            msg = f"RFC 3744 §7.1.1: expected lacking privilege {required_privilege!r} (href={target_href!r}) in need-privileges, got {pairs!r}"
            return [msg]
    return []


def _check_acl_method_access(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """Verify RFC 3744 §6/§7.1.1 allowed vs denied HTTP method execution."""
    status = resp.get("status")
    if op.get("expected_allowed"):
        allowed = op.get("allowed_statuses") or [200]
        if status not in allowed:
            return [
                f"RFC 3744 §6: expected allowed status in {allowed!r}, got {status!r}"
            ]
        return []
    authenticated = op.get("authenticated", True)
    if (
        not authenticated
        and policy.unauthenticated_denied_mode
        == UnauthenticatedDeniedMode.CHALLENGE_401
    ):
        if status != 401:
            return [
                f"Policy CHALLENGE_401: expected 401 for unauthenticated denial, got {status!r}"
            ]
        return []
    if (
        policy.acl_denied_existence_mode == AclDeniedExistenceMode.MAY_RETURN_404
        and status == 404
    ):
        return []
    if status != 403:
        return [
            f"RFC 3744 §3/§7.1.1: expected 403 Forbidden when denied, got {status!r}"
        ]
    return _check_need_privileges_body(
        resp.get("body"),
        op.get("required_privilege"),
        op.get("target_href"),
    )


def _check_acl_free_busy_access(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    """Verify RFC 4791 §7.10 CALDAV:free-busy-query 403/404/200 access control."""
    status = resp.get("status")
    if not op.get("target_is_collection", True):
        if status != 403:
            return [
                f"RFC 4791 §7.10: free-busy-query on calendar object resource MUST return 403, got {status!r}"
            ]
        return []
    if not op.get("expected_allowed"):
        if status != 404:
            return [
                f"RFC 4791 §7.10: free-busy-query without CALDAV:read-free-busy/DAV:read MUST return 404, got {status!r}"
            ]
        return []
    violations: list[str] = []
    if status != 200:
        violations.append(
            f"RFC 4791 §7.10: authorized free-busy-query MUST return 200, got {status!r}"
        )
    if resp.get("has_vfreebusy") is not True:
        violations.append(
            "RFC 4791 §7.10: authorized free-busy-query MUST return a VFREEBUSY component"
        )
    expected_count = op.get("expected_busy_count")
    if expected_count is not None and resp.get("freebusy_prop_count") != expected_count:
        violations.append(
            f"RFC 4791 §7.10: expected {expected_count} FREEBUSY properties, got {resp.get('freebusy_prop_count')!r}"
        )
    return violations


def _check_acl_copy_move(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
) -> list[str]:
    """Verify RFC 3744 §7.3 MOVE ACL preservation and §7.4 COPY ACL reset."""
    violations: list[str] = []
    if resp.get("status") not in (201, 204):
        violations.append(
            f"RFC 3744 §7.3/§7.4: expected 201 or 204, got {resp.get('status')!r}"
        )
    method = op.get("method")
    dest_aces = after.get("dest_acl_aces")
    if not isinstance(dest_aces, list):
        violations.append("Missing or non-list after.dest_acl_aces")
        return violations
    if method == "MOVE":
        src_aces = before.get("source_acl_aces")
        if not isinstance(src_aces, list) or dest_aces != src_aces:
            violations.append(
                f"RFC 3744 §7.3: MOVE MUST preserve non-inherited, non-protected ACEs: expected {src_aces!r}, got {dest_aces!r}"
            )
    elif method == "COPY":
        default_aces = after.get("default_acl_aces")
        if not isinstance(default_aces, list) or dest_aces != default_aces:
            violations.append(
                f"RFC 3744 §7.4: COPY MUST reset destination ACL to newly-created default: expected {default_aces!r}, got {dest_aces!r}"
            )
    else:
        violations.append(f"Unknown copy_move_acl method: {method!r}")
    return violations


def _check_acl_evaluation_and_enforcement(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-004: RFC 3744 §6/§7 ACL evaluation, method enforcement, and COPY/MOVE ACL."""
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    return _dispatch_acl_kind(
        "I-ACL-004",
        {
            "method_access": lambda: _check_acl_method_access(op, resp, policy),
            "copy_move_acl": lambda: _check_acl_copy_move(before, op, resp, after),
        },
        op.get("kind"),
    )


def _check_acl_free_busy_query_access(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-ACL-019: RFC 4791 §6.1.1/§7.10 CALDAV:read-free-busy and free-busy-query access."""
    op = ex.operation or {}
    resp = ex.response or {}
    return _dispatch_acl_kind(
        "I-ACL-019",
        {"free_busy_query_access": lambda: _check_acl_free_busy_access(op, resp)},
        op.get("kind"),
    )


_DAV_PRINCIPAL_URL = "{DAV:}principal-URL"


def _is_valid_principal_href(raw: object) -> bool:
    """Return True for non-empty trimmed ASCII http(s) or path-absolute (`/…`) URIs."""
    if not isinstance(raw, str) or not raw:
        return False
    if any(ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in raw):
        return False
    parsed = urlsplit(raw)
    if parsed.scheme:
        return parsed.scheme.lower() in ("http", "https") and bool(parsed.netloc)
    return not parsed.netloc and raw.startswith("/")


def _check_principal_url_explicit(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    """Validate explicit PROPFIND for `DAV:principal-URL` (RFC 3744 §4.2)."""
    expected_href = op.get("expected_href")
    if not isinstance(expected_href, str) or not expected_href:
        return ["operation.expected_href must be a non-empty str"]
    if resp.get("status") != 207 or resp.get("prop_status") != 200:
        return [
            f"RFC 3744 §4.2: DAV:principal-URL PROPFIND must return 207/200, "
            f"got {resp.get('status')!r}/{resp.get('prop_status')!r}"
        ]
    root, errors = parse_xml_root(resp.get("principal_url_xml"), _DAV_PRINCIPAL_URL)
    if root is None:
        return errors
    children = list(root)
    if len(children) != 1 or children[0].tag != "{DAV:}href":
        return [
            f"RFC 3744 §4.2: DAV:principal-URL MUST contain exactly one <DAV:href>, "
            f"got {[c.tag for c in children]!r}"
        ]
    href_elem = children[0]
    if list(href_elem):
        return [
            f"RFC 3744 §4.2: DAV:principal-URL <DAV:href> must not contain child elements, "
            f"got {[c.tag for c in href_elem]!r}"
        ]
    href_text = href_elem.text
    if not isinstance(href_text, str) or not _is_valid_principal_href(href_text):
        return [
            f"RFC 3744 §4.2: DAV:principal-URL <DAV:href> must be a valid URI, got {href_text!r}"
        ]
    if normalize_href_path(href_text) != normalize_href_path(expected_href):
        return [
            f"RFC 3744 §4.2: DAV:principal-URL href {href_text!r} does not match "
            f"expected principal URL {expected_href!r}"
        ]
    return []


def _check_principal_url_allprop(
    resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """Validate PROPFIND DAV:allprop for `DAV:principal-URL` against policy (RFC 3744 §4)."""
    if resp.get("status") != 207:
        return [f"Expected 207 Multi-Status, got {resp.get('status')!r}"]
    returned = resp.get("returned_props")
    if not isinstance(returned, list) or not all(isinstance(p, str) for p in returned):
        return ["response.returned_props must be list[str]"]
    if (
        policy.principal_props_allprop_mode == PrincipalPropsAllpropMode.EXCLUDE
        and _DAV_PRINCIPAL_URL in returned
    ):
        return [
            "RFC 3744 §4 (PrincipalPropsAllpropMode.EXCLUDE): allprop leaked DAV:principal-URL"
        ]
    return []


def _check_principal_url_proppatch(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
) -> list[str]:
    """Verify PROPPATCH on protected `DAV:principal-URL` is rejected and leaves value unchanged."""
    violations: list[str] = []
    status = resp.get("status")
    prop_status = resp.get("prop_status")
    rejected = status in (403, 405) or (status == 207 and prop_status == 403)
    if not rejected:
        violations.append(
            f"RFC 3744 §4.2: PROPPATCH on protected DAV:principal-URL must be rejected "
            f"(403/405 or 207/403), got {status!r}/{prop_status!r}"
        )
    if op.get("is_principal", True):
        before_url = before.get("principal_url")
        after_url = after.get("principal_url")
        if (
            not isinstance(before_url, str)
            or not before_url
            or not isinstance(after_url, str)
            or not after_url
        ):
            violations.append(
                "RFC 3744 §4.2: principal PROPPATCH check requires non-empty before.principal_url and after.principal_url"
            )
        elif normalize_href_path(after_url) != normalize_href_path(before_url):
            violations.append(
                f"RFC 3744 §4.2: protected DAV:principal-URL mutated from {before_url!r} to {after_url!r}"
            )
    return violations


def _check_acl_principal_url_property(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-005: RFC 3744 §4/§4.2 protected DAV:principal-URL property on principal resources."""
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    kind = op.get("kind")

    if kind == "explicit_propfind":
        return _check_principal_url_explicit(op, resp)
    if kind == "allprop":
        return _check_principal_url_allprop(resp, policy)
    if kind == "proppatch_protected":
        return _check_principal_url_proppatch(before, op, resp, after)
    if kind == "unmapped_principal":
        if resp.get("status") != 404:
            return [
                f"RFC 3744 §4.2: unmapped principal URL must return 404, got {resp.get('status')!r}"
            ]
        return []
    return [f"Unknown I-ACL-005 operation kind: {kind!r}"]


_DAV_ALTERNATE_URI_SET = "{DAV:}alternate-URI-set"
_DAV_GROUP_MEMBER_SET = "{DAV:}group-member-set"
_DAV_GROUP_MEMBERSHIP = "{DAV:}group-membership"
_PRINCIPAL_GROUP_PROPS = frozenset(
    {_DAV_ALTERNATE_URI_SET, _DAV_GROUP_MEMBER_SET, _DAV_GROUP_MEMBERSHIP}
)


def _is_valid_general_uri(raw: object) -> bool:
    """Return True for non-empty trimmed ASCII URIs (any scheme) or path-absolute `/...`."""
    if not isinstance(raw, str) or not raw:
        return False
    if any(ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in raw):
        return False
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return False
    if parsed.scheme:
        return bool(parsed.netloc or parsed.path or parsed.query)
    return not parsed.netloc and raw.startswith("/")


def _parse_href_set_xml(
    xml_str: object, expected_tag: str, *, principal_only: bool
) -> tuple[list[str], list[str]]:
    """Parse an href-set DAV property XML snippet into unique validated href strings."""
    root, errors = parse_xml_root(xml_str, expected_tag)
    if root is None:
        return [], errors
    hrefs: list[str] = []
    seen: set[str] = set()
    validator = _is_valid_principal_href if principal_only else _is_valid_general_uri
    for child in root:
        if child.tag != "{DAV:}href" or list(child):
            return [], [
                f"{expected_tag} MUST contain only leaf <DAV:href> elements, got {child.tag!r}"
            ]
        text = child.text
        if not isinstance(text, str) or not validator(text):
            return [], [f"{expected_tag} contains invalid <DAV:href>: {text!r}"]
        key = (normalize_href_path(text).rstrip("/") or "/") if principal_only else text
        if key in seen:
            return [], [f"{expected_tag} contains duplicate <DAV:href>: {text!r}"]
        seen.add(key)
        hrefs.append(text)
    return hrefs, []


def _check_non_group_member_set(
    status: object, xml_str: object, policy: PolicyConfig
) -> list[str]:
    """Validate `DAV:group-member-set` on a non-group principal per `NonGroupMemberSetMode`."""
    if (
        policy.non_group_member_set_mode == NonGroupMemberSetMode.MAY_OMIT_ON_NON_GROUP
        and status == 404
    ):
        return []
    if status != 200:
        return [
            f"RFC 3744 §4.3: expected 200 for DAV:group-member-set on non-group principal, got {status!r}"
        ]
    hrefs, errors = _parse_href_set_xml(
        xml_str, _DAV_GROUP_MEMBER_SET, principal_only=True
    )
    if errors:
        return errors
    return (
        []
        if not hrefs
        else [
            f"RFC 3744 §4.3: non-group principal DAV:group-member-set must be empty, got {hrefs!r}"
        ]
    )


def _check_member_canonical_urls(actual: set[str], member_urls: object) -> list[str]:
    """Verify each member href in `DAV:group-member-set` equals that member's `DAV:principal-URL`."""
    if not isinstance(member_urls, dict):
        return []
    canonical_by_href = {
        normalize_href_path(k): normalize_href_path(v)
        for k, v in member_urls.items()
        if isinstance(k, str) and isinstance(v, str)
    }
    non_canonical = sorted(
        h for h in actual if h not in canonical_by_href or canonical_by_href[h] != h
    )
    if non_canonical:
        return [
            f"RFC 3744 §4.3: DAV:group-member-set hrefs must be member DAV:principal-URLs, got {non_canonical!r}"
        ]
    return []


def _check_group_member_set_prop(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """Validate `DAV:group-member-set` on group and non-group principal resources (RFC 3744 §4.3)."""
    is_group = op.get("is_group")
    if not isinstance(is_group, bool):
        return ["operation.is_group must be a bool"]
    statuses = resp.get("prop_statuses") or {}
    prop_xml = resp.get("prop_xml") or {}
    status = statuses.get(_DAV_GROUP_MEMBER_SET)
    xml_str = prop_xml.get(_DAV_GROUP_MEMBER_SET)
    if not is_group:
        return _check_non_group_member_set(status, xml_str, policy)

    if status != 200:
        return [
            f"RFC 3744 §4.3: expected 200 for DAV:group-member-set on group principal, got {status!r}"
        ]
    hrefs, errors = _parse_href_set_xml(
        xml_str, _DAV_GROUP_MEMBER_SET, principal_only=True
    )
    if errors:
        return errors
    expected = {
        normalize_href_path(h) for h in (op.get("expected_direct_members") or [])
    }
    actual = {normalize_href_path(h) for h in hrefs}
    violations: list[str] = []
    if actual != expected:
        violations.append(
            f"RFC 3744 §4.3: DAV:group-member-set {sorted(actual)!r} != expected {sorted(expected)!r}"
        )
    violations.extend(
        _check_member_canonical_urls(actual, op.get("member_principal_urls"))
    )
    return violations


def _check_explicit_principal_group_props(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """Validate explicit PROPFIND for RFC 3744 §4.1, §4.3, and §4.4 on a principal resource."""
    if resp.get("status") != 207:
        return [f"Expected 207 Multi-Status, got {resp.get('status')!r}"]
    statuses = resp.get("prop_statuses") or {}
    prop_xml = resp.get("prop_xml") or {}
    violations: list[str] = []

    if statuses.get(_DAV_ALTERNATE_URI_SET) != 200:
        violations.append(
            f"RFC 3744 §4.1: expected 200 for DAV:alternate-URI-set, got {statuses.get(_DAV_ALTERNATE_URI_SET)!r}"
        )
    else:
        alt_hrefs, alt_errs = _parse_href_set_xml(
            prop_xml.get(_DAV_ALTERNATE_URI_SET),
            _DAV_ALTERNATE_URI_SET,
            principal_only=False,
        )
        violations.extend(alt_errs)
        expected_alt = set(op.get("expected_alternate_uris") or [])
        if not alt_errs and set(alt_hrefs) != expected_alt:
            violations.append(
                f"RFC 3744 §4.1: DAV:alternate-URI-set {sorted(alt_hrefs)!r} != expected {sorted(expected_alt)!r}"
            )

    if statuses.get(_DAV_GROUP_MEMBERSHIP) != 200:
        violations.append(
            f"RFC 3744 §4.4: expected 200 for DAV:group-membership, got {statuses.get(_DAV_GROUP_MEMBERSHIP)!r}"
        )
    else:
        grp_hrefs, grp_errs = _parse_href_set_xml(
            prop_xml.get(_DAV_GROUP_MEMBERSHIP),
            _DAV_GROUP_MEMBERSHIP,
            principal_only=True,
        )
        violations.extend(grp_errs)
        expected_grp = {
            normalize_href_path(h) for h in (op.get("expected_direct_groups") or [])
        }
        actual_grp = {normalize_href_path(h) for h in grp_hrefs}
        if not grp_errs and actual_grp != expected_grp:
            violations.append(
                f"RFC 3744 §4.4: DAV:group-membership {sorted(actual_grp)!r} != expected direct {sorted(expected_grp)!r}"
            )

    violations.extend(_check_group_member_set_prop(op, resp, policy))
    return violations


def _check_direct_bidirectionality(resp: dict[str, Any]) -> list[str]:
    """Verify `m in G.group-member-set <=> G in m.group-membership` across a principal graph."""
    principals = resp.get("principals")
    if not isinstance(principals, dict) or not principals:
        return ["response.principals must be a non-empty mapping"]
    members_map = {
        normalize_href_path(p): {
            normalize_href_path(m) for m in (info.get("direct_members") or [])
        }
        for p, info in principals.items()
    }
    groups_map = {
        normalize_href_path(p): {
            normalize_href_path(g) for g in (info.get("direct_groups") or [])
        }
        for p, info in principals.items()
    }
    violations = [
        f"RFC 3744 §4.3/§4.4: {m} listed in {g} group-member-set but missing {g} in group-membership"
        for g, members in members_map.items()
        for m in sorted(members)
        if g not in groups_map.get(m, set())
    ]
    violations.extend(
        f"RFC 3744 §4.3/§4.4: {g} listed in {m} group-membership but missing {m} in group-member-set"
        for m, groups in groups_map.items()
        for g in sorted(groups)
        if m not in members_map.get(g, set())
    )
    return violations


def _normalize_prop_href_set(prop_tag: object, hrefs: list[str]) -> set[str]:
    """Normalize an unordered href list as paths for principal props or verbatim strings otherwise."""
    if prop_tag in (_DAV_GROUP_MEMBER_SET, _DAV_GROUP_MEMBERSHIP):
        return {normalize_href_path(h) for h in hrefs}
    return set(hrefs)


def _check_principal_group_proppatch(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    *,
    must_reject: bool,
) -> list[str]:
    """Verify PROPPATCH rejection (required for §4.1/§4.4, optional for §4.3) and state integrity."""
    status = resp.get("status")
    prop_status = resp.get("prop_status")
    rejected = status in (403, 405) or (status == 207 and prop_status == 403)
    accepted = status == 207 and prop_status == 200
    before_hrefs = before.get("hrefs")
    after_hrefs = after.get("hrefs")
    if not isinstance(before_hrefs, list) or not isinstance(after_hrefs, list):
        return ["before.hrefs and after.hrefs must be lists"]
    if must_reject and not rejected:
        return [
            f"RFC 3744 §4.1/§4.4: protected {op.get('property')!r} PROPPATCH must be rejected "
            f"(403/405 or 207/403), got {status!r}/{prop_status!r}"
        ]
    if not rejected and not accepted:
        return [
            f"RFC 3744 §2/§4.3: unexpected PROPPATCH status {status!r}/{prop_status!r}"
        ]
    prop_tag = op.get("property")
    if rejected and _normalize_prop_href_set(
        prop_tag, after_hrefs
    ) != _normalize_prop_href_set(prop_tag, before_hrefs):
        return [
            f"Rejected PROPPATCH mutated property values from {before_hrefs!r} to {after_hrefs!r}"
        ]
    if accepted and _normalize_prop_href_set(
        prop_tag, after_hrefs
    ) != _normalize_prop_href_set(prop_tag, op.get("requested_hrefs") or []):
        return [
            f"Accepted PROPPATCH must persist requested hrefs {op.get('requested_hrefs')!r}, got {after_hrefs!r}"
        ]
    return []


def _check_principal_group_allprop(
    resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """Validate bare PROPFIND DAV:allprop for §4.1/§4.3/§4.4 against `PrincipalGroupPropsAllpropMode`."""
    if resp.get("status") != 207:
        return [f"Expected 207 Multi-Status, got {resp.get('status')!r}"]
    returned = resp.get("returned_props")
    if not isinstance(returned, list) or not all(isinstance(p, str) for p in returned):
        return ["response.returned_props must be list[str]"]
    leaked = sorted(set(returned) & _PRINCIPAL_GROUP_PROPS)
    if (
        policy.principal_group_props_allprop_mode
        == PrincipalGroupPropsAllpropMode.EXCLUDE
        and leaked
    ):
        return [
            f"RFC 3744 §4 (PrincipalGroupPropsAllpropMode.EXCLUDE): allprop leaked {leaked}"
        ]
    return []


def _check_non_principal_group_props(resp: dict[str, Any]) -> list[str]:
    """Verify non-principal resources return 404 propstats for §4.1, §4.3, and §4.4."""
    if resp.get("status") != 207:
        return [f"Expected 207 Multi-Status, got {resp.get('status')!r}"]
    statuses = resp.get("prop_statuses") or {}
    bad = {
        tag: statuses.get(tag)
        for tag in sorted(_PRINCIPAL_GROUP_PROPS)
        if statuses.get(tag) != 404
    }
    return (
        [f"RFC 3744 §4: non-principal resource must return 404 for {bad!r}"]
        if bad
        else []
    )


def _check_acl_principal_group_properties_read(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-006: RFC 3744 §4.1/§4.3/§4.4 read semantics and bidirectionality."""
    op = ex.operation or {}
    resp = ex.response or {}
    return _dispatch_acl_kind(
        "I-ACL-006",
        {
            "explicit_principal_props": lambda: _check_explicit_principal_group_props(
                op, resp, policy
            ),
            "direct_bidirectionality": lambda: _check_direct_bidirectionality(resp),
            "allprop": lambda: _check_principal_group_allprop(resp, policy),
        },
        op.get("kind"),
    )


def _check_acl_principal_group_properties_write(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-ACL-014: RFC 3744 §4.1/§4.3/§4.4 protection, PROPPATCH, and non-principal omission."""
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    return _dispatch_acl_kind(
        "I-ACL-014",
        {
            "proppatch_protected": lambda: _check_principal_group_proppatch(
                before, op, resp, after, must_reject=True
            ),
            "proppatch_group_member_set": lambda: _check_principal_group_proppatch(
                before, op, resp, after, must_reject=False
            ),
            "non_principal_props": lambda: _check_non_principal_group_props(resp),
        },
        op.get("kind"),
    )


def _check_group_cups(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    """Validate `DAV:current-user-privilege-set` reflects group grants and denials."""
    if resp.get("status") != 207 or resp.get("prop_status") != 200:
        return [
            f"Expected 207/200 for DAV:current-user-privilege-set, got {resp.get('status')!r}/{resp.get('prop_status')!r}"
        ]
    root, errors = parse_xml_root(
        resp.get("cups_xml"), "{DAV:}current-user-privilege-set"
    )
    if root is None:
        return errors
    granted: set[str] = set()
    for child in root:
        if child.tag != "{DAV:}privilege" or len(child) != 1:
            return [
                "RFC 3744 §5.4: each <DAV:privilege> must contain exactly one privilege element"
            ]
        granted.add(child[0].tag)
    violations: list[str] = []
    missing = sorted(set(op.get("expected_included") or []) - granted)
    unexpected = sorted(set(op.get("expected_excluded") or []) & granted)
    if missing:
        violations.append(
            f"RFC 3744 §2/§5.5.1: missing group-evaluated privileges {missing}"
        )
    if unexpected:
        violations.append(
            f"RFC 3744 §2/§5.5.1: unexpected privileges granted {unexpected}"
        )
    return violations


def _check_acl_group_membership_evaluation(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-007: RFC 3744 §2/§5.5.1/§6 recursive group matching in ACL evaluation."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "group_access":
        return _check_acl_method_access(op, resp, policy)
    if kind == "group_cups":
        return _check_group_cups(op, resp)
    return [f"Unknown I-ACL-007 operation kind: {kind!r}"]


_DAV_PRINCIPAL_SEARCH = "{DAV:}principal-property-search"
_DAV_PROPERTY_SEARCH = "{DAV:}property-search"
_DAV_MATCH = "{DAV:}match"
_DAV_APPLY_PCS = "{DAV:}apply-to-principal-collection-set"
_DAV_MATCHES_WITHIN_LIMITS = "{DAV:}number-of-matches-within-limits"


def _validate_property_search_child(
    elem: ET.Element,
) -> tuple[list[str], str | None, list[str]]:
    """Validate one `<DAV:property-search>` returning `(prop_tags, match_text, errors)`."""
    tags = [child.tag for child in elem]
    if tags != [DAV_PROP_TAG, _DAV_MATCH]:
        return [], None, [f"DAV:property-search must be (prop, match), got {tags!r}"]
    prop_elem, match_elem = elem[0], elem[1]
    prop_tags = [p.tag for p in prop_elem]
    if not prop_tags:
        return (
            [],
            None,
            ["DAV:property-search/DAV:prop must list at least one property"],
        )
    if list(match_elem):
        return [], None, ["DAV:match must contain only character data"]
    return prop_tags, match_elem.text or "", []


def _check_search_criteria_match(
    op: dict[str, Any], matched_criteria: list[tuple[list[str], str | None]]
) -> list[str]:
    exp_prop = op.get("expected_prop_tag")
    exp_match = op.get("expected_match")
    if exp_prop is None and exp_match is None:
        return []
    if any(
        (exp_prop is None or exp_prop in prop_tags)
        and (exp_match is None or match_text == exp_match)
        for prop_tags, match_text in matched_criteria
    ):
        return []
    return [
        f"No single property-search matched prop={exp_prop!r} and match={exp_match!r} "
        f"in {matched_criteria!r}"
    ]


def _parse_principal_search_children(
    root: ET.Element,
) -> tuple[list[tuple[list[str], str | None]], list[str]]:
    """Validate RFC 3744 §9.4 child sequence `(property-search+), prop?, apply-to-principal-collection-set?`."""
    phase = 0
    matched_criteria: list[tuple[list[str], str | None]] = []
    violations: list[str] = []
    for child in root:
        if child.tag == _DAV_PROPERTY_SEARCH and phase == 0:
            prop_tags, match_text, errs = _validate_property_search_child(child)
            violations.extend(errs)
            matched_criteria.append((prop_tags, match_text))
        elif child.tag == DAV_PROP_TAG and matched_criteria and phase < 1:
            phase = 1
            if not list(child):
                violations.append("Top-level DAV:prop must list at least one property")
        elif child.tag == _DAV_APPLY_PCS and matched_criteria and phase < 2:
            phase = 2
            if list(child) or (child.text or "").strip():
                violations.append("DAV:apply-to-principal-collection-set must be empty")
        else:
            violations.append(
                f"Invalid RFC 3744 §9.4 element order or tag: {child.tag!r}"
            )
    if not matched_criteria:
        violations.append("DAV:principal-property-search requires >=1 property-search")
    return matched_criteria, violations


def _validate_principal_search_request(op: dict[str, Any]) -> list[str]:
    """Validate HTTP method, Depth, and RFC 3744 §9.4 DTD order of request XML."""
    violations: list[str] = []
    if op.get("method") != "REPORT":
        violations.append(f"Expected HTTP REPORT, got {op.get('method')!r}")
    if op.get("depth") not in (None, "0"):
        violations.append(f"Depth MUST be '0' or omitted, got {op.get('depth')!r}")
    root, xml_errors = parse_xml_root(op.get("request_body"), _DAV_PRINCIPAL_SEARCH)
    if root is None:
        return violations + xml_errors
    matched_criteria, child_errors = _parse_principal_search_children(root)
    violations.extend(child_errors)
    violations.extend(_check_search_criteria_match(op, matched_criteria))
    return violations


def _extract_ok_props_from_propstat(
    ps: ET.Element,
) -> tuple[dict[str, str], list[str]]:
    """Extract simple text properties from a single 200 OK `<DAV:propstat>`."""
    status_els = [el for el in ps if el.tag == DAV_STATUS_TAG]
    if len(status_els) != 1 or list(status_els[0]):
        return {}, ["DAV:propstat must contain exactly one plain-text DAV:status"]
    status_code = parse_http_status_code(status_els[0].text)
    if status_code is None:
        return {}, [f"Invalid DAV:status line in DAV:propstat: {status_els[0].text!r}"]
    if status_code != 200:
        return {}, []
    ok_props: dict[str, str] = {}
    violations: list[str] = []
    for prop_container in (el for el in ps if el.tag == DAV_PROP_TAG):
        for prop_el in prop_container:
            if list(prop_el):
                violations.append(
                    f"Nested XML value not supported in principal prop check: {prop_el.tag!r}"
                )
            else:
                ok_props[prop_el.tag] = (prop_el.text or "").strip()
    return ok_props, violations


def _parse_single_principal_search_response(
    resp: ET.Element,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Parse one `<DAV:response>` element from a 207 principal search body."""
    href_els = [el for el in resp if el.tag == DAV_HREF_TAG]
    if len(href_els) != 1 or list(href_els[0]) or not (href_els[0].text or "").strip():
        return None, [
            "DAV:response in principal search must have one non-empty DAV:href"
        ]
    propstats = resp.findall(DAV_PROPSTAT_TAG)
    direct_statuses = [el for el in resp if el.tag == DAV_STATUS_TAG]
    if propstats and direct_statuses:
        return None, ["DAV:response cannot combine DAV:propstat and direct DAV:status"]
    if not propstats:
        if (
            len(direct_statuses) != 1
            or list(direct_statuses[0])
            or parse_http_status_code(direct_statuses[0].text) != 200
        ):
            return None, [
                "DAV:response without DAV:propstat must have one HTTP 200 DAV:status"
            ]
    ok_props: dict[str, str] = {}
    violations: list[str] = []
    for ps in propstats:
        ps_props, ps_errs = _extract_ok_props_from_propstat(ps)
        violations.extend(ps_errs)
        ok_props.update(ps_props)
    return {"href": (href_els[0].text or "").strip(), "ok_props": ok_props}, violations


def _extract_expected_principal_entries(
    xml_data: object,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse raw 207 multistatus extracting `(href, 200 OK props only)` entries."""
    root, xml_errors = parse_xml_root(xml_data, DAV_MULTISTATUS_TAG)
    if root is None:
        return [], xml_errors
    entries: list[dict[str, Any]] = []
    violations: list[str] = []
    for resp in root.findall(DAV_RESPONSE_TAG):
        entry, resp_errors = _parse_single_principal_search_response(resp)
        violations.extend(resp_errors)
        if entry is not None:
            entries.append(entry)
    return entries, violations


def _check_principal_search_error_status(
    server_status: object, resp: dict[str, Any]
) -> list[str]:
    error_kind = resp.get("error_kind")
    if server_status == 403 and not check_dav_error_body(
        resp.get("server_response_xml"), _DAV_MATCHES_WITHIN_LIMITS
    ):
        if error_kind == "postcondition_error":
            return []
        return [
            f"HTTP 403 with DAV:number-of-matches-within-limits MUST surface postcondition_error, got {error_kind!r}"
        ]
    if server_status in (401, 403):
        if error_kind == "auth_error":
            return []
        return [f"HTTP {server_status} MUST surface auth_error, got {error_kind!r}"]
    if error_kind == "http_error":
        return []
    return [
        f"Non-207 HTTP {server_status!r} MUST surface http_error, got {error_kind!r}"
    ]


def _check_acl_client_principal_property_search(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-ACL-008: RFC 3744 §9.4 client principal-property-search request & response."""
    op = ex.operation or {}
    resp = ex.response or {}
    violations = _validate_principal_search_request(op)

    server_status = resp.get("server_status")
    if server_status != 207:
        violations.extend(_check_principal_search_error_status(server_status, resp))
        return violations

    error_kind = resp.get("error_kind")
    expected, xml_errors = _extract_expected_principal_entries(
        resp.get("server_response_xml")
    )
    if xml_errors:
        if error_kind in ("xml_error", "http_error"):
            return violations
        return (
            violations
            + xml_errors
            + [
                f"Malformed/invalid 207 XML must fail loudly (xml_error/http_error), got error_kind={error_kind!r}"
            ]
        )
    if error_kind is not None:
        return violations + [
            f"Valid HTTP 207 MUST succeed, got error_kind={error_kind!r}"
        ]
    returned = resp.get("returned_entries")
    if returned != expected:
        violations.append(
            f"Parsed principals mismatch: expected {expected!r}, got {returned!r}"
        )
    return violations


ACL_PREDICATES: dict[str, InvariantPredicate] = {
    "acl_privilege_tree_and_current_user_set": _check_acl_privilege_tree_and_current_user_set,
    "acl_live_properties_and_discovery": _check_acl_live_properties_and_discovery,
    "acl_method_replace_and_preconditions": _check_acl_method_replace_and_preconditions,
    "acl_method_deny_and_invert_policies": _check_acl_method_deny_and_invert_policies,
    "acl_evaluation_and_enforcement": _check_acl_evaluation_and_enforcement,
    "acl_free_busy_query_access": _check_acl_free_busy_query_access,
    "acl_principal_url_property": _check_acl_principal_url_property,
    "acl_principal_group_properties_read": _check_acl_principal_group_properties_read,
    "acl_principal_group_properties_write": _check_acl_principal_group_properties_write,
    "acl_group_membership_evaluation": _check_acl_group_membership_evaluation,
    "acl_client_principal_property_search": _check_acl_client_principal_property_search,
}
