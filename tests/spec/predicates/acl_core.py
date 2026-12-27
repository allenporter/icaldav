"""RFC 3744 core principal, OPTIONS, null-resource, protected ACE, and XML predicates.

Covers `I-ACL-020` .. `I-ACL-024`.
"""

from __future__ import annotations

from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    AclDeniedExistenceMode,
    PolicyConfig,
    UnauthenticatedDeniedMode,
)
from .acl import _ACL_SECTION5_PROPS
from .acl_methods import (
    _check_acl_method_access,
    _check_acl_precondition_rejection,
    _check_acl_replace_success,
    _check_acl_syntax_error,
    dispatch_acl_kind,
)
from .common import InvariantPredicate, parse_xml_root


def _check_principal_props(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    """Validate principal DAV:resourcetype includes DAV:principal and non-empty DAV:displayname."""
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected 207 Multi-Status, got {resp.get('status')!r}")
    if resp.get("resourcetype_status") != 200:
        violations.append(
            f"RFC 3744 §4: expected 200 for DAV:resourcetype, got {resp.get('resourcetype_status')!r}"
        )
    else:
        rt_root, rt_errs = parse_xml_root(
            resp.get("resourcetype_xml"), "{DAV:}resourcetype"
        )
        violations.extend(rt_errs)
        if rt_root is not None and not any(
            child.tag == "{DAV:}principal" for child in rt_root
        ):
            violations.append(
                "RFC 3744 §4: DAV:resourcetype MUST contain <DAV:principal/>"
            )
    if resp.get("displayname_status") != 200:
        violations.append(
            f"RFC 3744 §4: expected 200 for DAV:displayname, got {resp.get('displayname_status')!r}"
        )
    else:
        displayname = resp.get("displayname")
        if not isinstance(displayname, str) or not displayname.strip():
            violations.append(
                f"RFC 3744 §4: DAV:displayname MUST be non-empty, got {displayname!r}"
            )
        elif "expected_displayname" in op and displayname != op["expected_displayname"]:
            violations.append(
                f"Expected DAV:displayname {op['expected_displayname']!r}, got {displayname!r}"
            )
    return violations


def _check_principal_search_parity(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    """Validate principal-property-search returns the expected principal href."""
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected 207 Multi-Status, got {resp.get('status')!r}")
    expected_href = op.get("expected_href")
    matched = resp.get("matched_hrefs") or []
    if expected_href not in matched:
        violations.append(
            f"RFC 3744 §4/§9.4: search did not return {expected_href!r}, got {matched!r}"
        )
    return violations


def _check_acl_principal_core_properties(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-ACL-020: RFC 3744 §2/§4 principal core properties and search parity."""
    op = ex.operation or {}
    resp = ex.response or {}
    return dispatch_acl_kind(
        "I-ACL-020",
        {
            "principal_props": lambda: _check_principal_props(op, resp),
            "search_parity": lambda: _check_principal_search_parity(op, resp),
        },
        op.get("kind"),
    )


def _check_acl_options_read_enforcement(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-021: RFC 3744 §3.1/Appendix B OPTIONS DAV:read privilege enforcement."""
    op = ex.operation or {}
    resp = ex.response or {}

    def _options_access() -> list[str]:
        violations = _check_acl_method_access(op, resp, policy)
        if op.get("expected_allowed") and not violations:
            tokens = {str(t).strip().lower() for t in (resp.get("dav_tokens") or [])}
            if "access-control" not in tokens:
                violations.append(
                    f"RFC 3744 §7.2: OPTIONS DAV header missing 'access-control', got {sorted(tokens)}"
                )
        return violations

    return dispatch_acl_kind(
        "I-ACL-021", {"options_access": _options_access}, op.get("kind")
    )


def _check_null_resource(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """Verify unmapped resources return 404 (or 403/401 when denied) without ACL properties."""
    violations: list[str] = []
    status = resp.get("status")
    leaked = set(resp.get("returned_props") or []) & _ACL_SECTION5_PROPS
    if leaked:
        violations.append(
            f"RFC 3744 §5: null resource MUST NOT expose ACL properties {sorted(leaked)}"
        )
    if op.get("authorized", True):
        if status != 404:
            violations.append(
                f"RFC 3744 §5: expected 404 for authorized null resource, got {status!r}"
            )
    else:
        if (
            policy.acl_denied_existence_mode == AclDeniedExistenceMode.MAY_RETURN_404
            and status == 404
        ):
            return violations
        expected = (
            401
            if policy.unauthenticated_denied_mode
            == UnauthenticatedDeniedMode.CHALLENGE_401
            and op.get("authenticated") is False
            else 403
        )
        if status != expected:
            violations.append(
                f"Expected {expected} for unauthorized null resource, got {status!r}"
            )
    return violations


def _check_mapped_resource(resp: dict[str, Any]) -> list[str]:
    """Verify mapped resources expose all eight RFC 3744 §5 ACL properties."""
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected 207 Multi-Status, got {resp.get('status')!r}")
    statuses = resp.get("prop_statuses") or {}
    for req_tag in sorted(_ACL_SECTION5_PROPS):
        if statuses.get(req_tag) != 200:
            violations.append(
                f"RFC 3744 §5: expected 200 for {req_tag}, got {statuses.get(req_tag)!r}"
            )
    return violations


def _check_acl_null_resource_exclusion(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-022: RFC 3744 §5 null-resource exclusion and mapped-resource completeness."""
    op = ex.operation or {}
    resp = ex.response or {}
    return dispatch_acl_kind(
        "I-ACL-022",
        {
            "null_resource": lambda: _check_null_resource(op, resp, policy),
            "mapped_resource": lambda: _check_mapped_resource(resp),
        },
        op.get("kind"),
    )


def _check_protected_preserved(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
) -> list[str]:
    """Verify protected ACEs remain unchanged and precede mutable ACEs."""
    violations = _check_acl_replace_success(before, op, resp, after)
    if after.get("protected_before_mutable") is not True:
        violations.append(
            "RFC 3744 §5.5.3/§6: protected ACEs MUST precede mutable ACEs"
        )
    return violations


def _check_acl_protected_ace_conflict(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-023: RFC 3744 §5.5.3/§8.1.1 protected ACE ordering and conflict rejection."""
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    return dispatch_acl_kind(
        "I-ACL-023",
        {
            "preserve_protected": lambda: _check_protected_preserved(
                before, op, resp, after
            ),
            "non_conflicting_accepted": lambda: _check_protected_preserved(
                before, op, resp, after
            ),
            "conflict_rejected": lambda: _check_acl_precondition_rejection(
                ("{DAV:}no-protected-ace-conflict",), before, resp, after, policy
            ),
        },
        op.get("kind"),
    )


def _check_acl_xml_ignore_extensions(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-ACL-024: RFC 3744 §10 XML foreign-namespace element ignore rule."""
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    return dispatch_acl_kind(
        "I-ACL-024",
        {
            "foreign_extension_ignored": lambda: _check_acl_replace_success(
                before, op, resp, after
            ),
            "unknown_dav_rejected": lambda: _check_acl_syntax_error(
                before, resp, after
            ),
        },
        op.get("kind"),
    )


def _check_read_free_busy_non_implication(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    if op.get("method") == "HEAD":
        violations: list[str] = []
        status = resp.get("status")
        expected = (
            401
            if policy.unauthenticated_denied_mode
            == UnauthenticatedDeniedMode.CHALLENGE_401
            and op.get("authenticated") is False
            else 403
        )
        allowed_404 = (
            policy.acl_denied_existence_mode == AclDeniedExistenceMode.MAY_RETURN_404
        )
        if status != expected and not (allowed_404 and status == 404):
            violations.append(
                f"RFC 4791 §6.1.1: expected denied HEAD status {expected}"
                f"{' or 404' if allowed_404 else ''}, got {status!r}"
            )
        if resp.get("body"):
            violations.append(
                "RFC 9110 §9.3.2: HEAD response MUST NOT contain a message body"
            )
        return violations
    return _check_acl_method_access({**op, "expected_allowed": False}, resp, policy)


def _check_read_free_busy_supported_target(resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("status") not in (200, 204):
        violations.append(
            f"RFC 4791 §6.1.1: ACL granting CALDAV:read-free-busy returned {resp.get('status')!r}"
        )
    if resp.get("grant_persisted") is not True:
        violations.append(
            "RFC 4791 §6.1.1: CALDAV:read-free-busy grant was not persisted on target"
        )
    return violations


def _check_caldav_acl_method_adherence(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-025: RFC 4791 §6.1/§6.1.1 read-free-busy targets and DAV:read non-implication."""
    op = ex.operation or {}
    resp = ex.response or {}
    return dispatch_acl_kind(
        "I-ACL-025",
        {
            "read_free_busy_non_implication": lambda: (
                _check_read_free_busy_non_implication(op, resp, policy)
            ),
            "read_free_busy_supported_target": lambda: (
                _check_read_free_busy_supported_target(resp)
            ),
        },
        op.get("kind"),
    )


ACL_CORE_PREDICATES: dict[str, InvariantPredicate] = {
    "acl_principal_core_properties": _check_acl_principal_core_properties,
    "acl_options_read_enforcement": _check_acl_options_read_enforcement,
    "acl_null_resource_exclusion": _check_acl_null_resource_exclusion,
    "acl_protected_ace_conflict": _check_acl_protected_ace_conflict,
    "acl_xml_ignore_extensions": _check_acl_xml_ignore_extensions,
    "caldav_acl_method_adherence": _check_caldav_acl_method_adherence,
}
