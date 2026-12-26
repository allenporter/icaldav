"""RFC 3744 ACL method, evaluation, COPY/MOVE, and free-busy access predicates.

Covers `I-ACL-003`, `I-ACL-004`, `I-ACL-007`, `I-ACL-013`, and `I-ACL-019`.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    AclDeniedExistenceMode,
    AclDenySupportMode,
    AclInvertSupportMode,
    PolicyConfig,
    UnauthenticatedDeniedMode,
)
from .common import (
    DAV_ERROR_TAG,
    InvariantPredicate,
    check_dav_error_body,
    normalize_href_path,
    parse_xml_root,
)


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


def dispatch_acl_kind(
    inv_id: str,
    handlers: dict[str, Callable[[], list[str]]],
    kind: object,
) -> list[str]:
    """Run the handler for `kind`, or return a violation when `kind` is unknown."""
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

    return dispatch_acl_kind(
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

    return dispatch_acl_kind(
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
    return dispatch_acl_kind(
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
    return dispatch_acl_kind(
        "I-ACL-019",
        {"free_busy_query_access": lambda: _check_acl_free_busy_access(op, resp)},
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


ACL_METHOD_PREDICATES: dict[str, InvariantPredicate] = {
    "acl_method_replace_and_preconditions": _check_acl_method_replace_and_preconditions,
    "acl_method_deny_and_invert_policies": _check_acl_method_deny_and_invert_policies,
    "acl_evaluation_and_enforcement": _check_acl_evaluation_and_enforcement,
    "acl_group_membership_evaluation": _check_acl_group_membership_evaluation,
    "acl_free_busy_query_access": _check_acl_free_busy_query_access,
}
