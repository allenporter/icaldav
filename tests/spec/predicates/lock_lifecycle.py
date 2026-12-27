"""RFC 4918 WebDAV Level 2 lock lifecycle and compatibility predicates (`I-LOCK-002`)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    LockDiscoveryTokenMode,
    LockSharedSupportMode,
    LockUnmappedUrlMode,
    PolicyConfig,
    UnlockNonCreatorMode,
)
from .common import InvariantPredicate, parse_xml_root
from .lock_xml import (
    _DAV_ACTIVELOCK,
    _DAV_EXCLUSIVE,
    _DAV_LOCKDISCOVERY,
    _DAV_SHARED,
    _VALID_LOCK_DEPTHS,
    _check_optional_dav_error,
    _parse_coded_url,
    _singleton_child,
    _validate_activelock_core,
    _validate_activelock_owner,
    _validate_activelock_token,
)

_DAV_PROP = "{DAV:}prop"
_DAV_NO_CONFLICTING_LOCK = "{DAV:}no-conflicting-lock"
_DAV_LOCK_TOKEN_MATCHES_URI = "{DAV:}lock-token-matches-request-uri"

_REJECT_UNMAPPED_STATUSES = frozenset({403, 404, 409, 412, 415, 422})
_EXCLUSIVE_ONLY_REJECT_STATUSES = frozenset({400, 403, 409, 412, 422})
_SCOPE_TAG_BY_NAME = {"exclusive": _DAV_EXCLUSIVE, "shared": _DAV_SHARED}


def _extract_lock_prop_activelocks(
    body_xml: object,
) -> tuple[list[ET.Element] | None, list[str]]:
    """Parse `<DAV:prop><DAV:lockdiscovery><DAV:activelock>...</DAV:lockdiscovery></DAV:prop>`."""
    prop_el, errs = parse_xml_root(body_xml, _DAV_PROP)
    if prop_el is None:
        return None, errs
    ld_el, ld_dup = _singleton_child(prop_el, _DAV_LOCKDISCOVERY)
    if ld_dup or ld_el is None:
        return None, [
            "LOCK response <DAV:prop> must contain single <DAV:lockdiscovery>"
        ]
    children = list(ld_el)
    if any(c.tag != _DAV_ACTIVELOCK for c in children):
        return None, [
            "LOCK response <DAV:lockdiscovery> may only contain <DAV:activelock>"
        ]
    if not children:
        return None, [
            "LOCK response <DAV:lockdiscovery> must contain at least one <DAV:activelock>"
        ]
    return children, []


def _check_granted_match(
    al: ET.Element,
    *,
    scope_tag: str | None,
    depth_val: str | None,
    expected_scope_tag: str | None,
    expected_depth: str,
    expected_owner: str | None,
) -> list[str]:
    """Validate depth, scope, and unconditional owner preservation on the granted activelock."""
    violations = _validate_activelock_owner(
        al,
        require_owner=expected_owner is not None,
        expected_owner_xml=expected_owner,
    )
    if depth_val != expected_depth:
        violations.append(
            f"Granted activelock depth {depth_val!r} != expected {expected_depth!r}"
        )
    if expected_scope_tag is not None and scope_tag != expected_scope_tag:
        violations.append(
            f"Granted activelock scope {scope_tag!r} != expected {expected_scope_tag!r}"
        )
    return violations


def _match_granted_activelocks(
    activelocks: list[ET.Element],
    *,
    header_token: str | None,
    expected_scope: str,
    expected_depth: str,
    expected_owner: str | None,
    policy: PolicyConfig,
) -> list[str]:
    """Validate all `<DAV:activelock>` entries and verify `header_token` matches exactly once."""
    violations: list[str] = []
    match_count = 0
    expected_scope_tag = _SCOPE_TAG_BY_NAME.get(expected_scope)
    req_sibling_tok = (
        policy.lock_discovery_token_mode == LockDiscoveryTokenMode.EXPOSE_LOCKTOKEN
    )
    for al in activelocks:
        scope_tag, depth_val, core_errs = _validate_activelock_core(al, policy)
        tok_uri, tok_errs = _validate_activelock_token(al, require_token=False)
        violations.extend([*core_errs, *tok_errs])
        if header_token is not None and tok_uri == header_token:
            match_count += 1
            violations.extend(
                _check_granted_match(
                    al,
                    scope_tag=scope_tag,
                    depth_val=depth_val,
                    expected_scope_tag=expected_scope_tag,
                    expected_depth=expected_depth,
                    expected_owner=expected_owner,
                )
            )
        elif tok_uri is None and req_sibling_tok:
            violations.append("Sibling activelock missing <DAV:locktoken>")
    if header_token is not None and match_count != 1:
        violations.append(
            f"Expected Lock-Token {header_token!r} exactly once in <DAV:lockdiscovery>, "
            f"found {match_count}"
        )
    return violations


def _validate_granted_lock_response(
    op: dict[str, Any],
    resp: dict[str, Any],
    *,
    expected_status: int,
    existing_tokens: set[str],
    policy: PolicyConfig,
) -> list[str]:
    """Validate a successful LOCK creation (200/201) response unconditionally per §9.10.1."""
    violations: list[str] = []
    if resp.get("status") != expected_status:
        violations.append(
            f"Expected status {expected_status}, got {resp.get('status')!r}"
        )
    header_token = _parse_coded_url(resp.get("lock_token_header"))
    if header_token is None:
        violations.append(
            f"LOCK creation response must include valid Coded-URL Lock-Token header, "
            f"got {resp.get('lock_token_header')!r}"
        )
    elif header_token in existing_tokens:
        violations.append(
            f"Lock token {header_token!r} is not unique (reused existing token)"
        )
    activelocks, parse_errs = _extract_lock_prop_activelocks(resp.get("body_xml"))
    if activelocks is None:
        return [*violations, *parse_errs]
    violations.extend(
        _match_granted_activelocks(
            activelocks,
            header_token=header_token,
            expected_scope=op.get("scope", "exclusive"),
            expected_depth=op.get("depth") or "infinity",
            expected_owner=op.get("owner_xml"),
            policy=policy,
        )
    )
    return violations


def _check_lock_create_rejection(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    policy: PolicyConfig,
) -> list[str] | None:
    """Return violation list if LOCK creation must be rejected, else None."""
    depth = op.get("depth")
    if depth is not None and depth not in _VALID_LOCK_DEPTHS:
        return (
            []
            if resp.get("status") == 400
            else [
                f"Invalid LOCK Depth {depth!r} must return 400, got {resp.get('status')!r}"
            ]
        )
    if before.get("parent_exists", True) is False:
        return (
            []
            if resp.get("status") == 409
            else [
                (
                    "LOCK with missing intermediate collection must return 409, "
                    f"got {resp.get('status')!r}"
                )
            ]
        )
    req_scope = op.get("scope", "exclusive")
    if (
        req_scope == "shared"
        and policy.lock_shared_support_mode == LockSharedSupportMode.EXCLUSIVE_ONLY
    ):
        status = resp.get("status")
        return (
            []
            if status in _EXCLUSIVE_ONLY_REJECT_STATUSES
            else [
                (
                    "Shared LOCK under EXCLUSIVE_ONLY must return 400/403/409/412/422, "
                    f"got {status!r}"
                )
            ]
        )
    if (
        req_scope == "exclusive"
        and policy.lock_shared_support_mode == LockSharedSupportMode.SHARED_ONLY
    ):
        status = resp.get("status")
        return (
            []
            if status in _EXCLUSIVE_ONLY_REJECT_STATUSES
            else [
                (
                    "Exclusive LOCK under SHARED_ONLY must return 400/403/409/412/422, "
                    f"got {status!r}"
                )
            ]
        )
    return None


def _check_lock_create(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    """I-LOCK-002 (lock_create): RFC 4918 §6.1, §6.2, §9.10.1, §9.10.3, §9.10.5, §9.10.6."""
    rejection = _check_lock_create_rejection(before, op, resp, policy)
    if rejection is not None:
        return rejection
    req_scope = op.get("scope", "exclusive")
    existing_scopes = set(before.get("existing_scopes") or [])
    conflicts = ("exclusive" in existing_scopes) or (
        req_scope == "exclusive" and bool(existing_scopes)
    )
    if conflicts:
        violations: list[str] = []
        if resp.get("status") != 423:
            violations.append(
                f"Conflicting LOCK must return 423, got {resp.get('status')!r}"
            )
        violations.extend(
            _check_optional_dav_error(
                resp.get("body_xml"), _DAV_NO_CONFLICTING_LOCK, policy
            )
        )
        return violations
    existing_tokens = set(before.get("existing_tokens") or [])
    return _validate_granted_lock_response(
        op, resp, expected_status=200, existing_tokens=existing_tokens, policy=policy
    )


def _check_lock_unmapped(
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    """I-LOCK-002 (lock_unmapped): RFC 4918 §7.3, §9.10.4 vs RFC 4791 §4.2(a)."""
    mode = policy.lock_unmapped_url_mode
    if mode == LockUnmappedUrlMode.REJECT_UNMAPPED:
        status = resp.get("status")
        if status not in _REJECT_UNMAPPED_STATUSES:
            return [
                (
                    "Unmapped LOCK under REJECT_UNMAPPED must return "
                    "403/404/409/412/415/422 (not 405 Method Not Allowed), "
                    f"got {status!r}"
                )
            ]
        return []
    if mode == LockUnmappedUrlMode.LOCK_NULL_RESOURCE:
        status = resp.get("status")
        expected = status if status in (200, 201) else 200
        violations = _validate_granted_lock_response(
            op, resp, expected_status=expected, existing_tokens=set(), policy=policy
        )
        if after.get("exists_after_unlock") is True:
            violations.append("LOCK_NULL_RESOURCE must disappear after UNLOCK")
        return violations
    violations = _validate_granted_lock_response(
        op, resp, expected_status=201, existing_tokens=set(), policy=policy
    )
    if after.get("exists_after_unlock") is False:
        violations.append(
            "CREATE_EMPTY_201 resource should persist after UNLOCK (RFC 4918 §9.10.4)"
        )
    return violations


def _validate_refreshed_activelocks(
    activelocks: list[ET.Element],
    *,
    submitted_token: str,
    expected_depth: str | None,
    policy: PolicyConfig,
) -> list[str]:
    """Validate `<DAV:activelock>` elements in a LOCK refresh response."""
    violations: list[str] = []
    match_count = 0
    req_sibling_tok = (
        policy.lock_discovery_token_mode == LockDiscoveryTokenMode.EXPOSE_LOCKTOKEN
    )
    for al in activelocks:
        _, depth_val, core_errs = _validate_activelock_core(al, policy)
        tok_uri, tok_errs = _validate_activelock_token(al, require_token=False)
        violations.extend([*core_errs, *tok_errs])
        if tok_uri == submitted_token:
            match_count += 1
            if expected_depth is not None and depth_val != expected_depth:
                violations.append(
                    f"Refreshed lock depth changed to {depth_val!r} "
                    f"(expected {expected_depth!r}; RFC 4918 §9.10.2 ignores Depth)"
                )
        elif tok_uri is None and req_sibling_tok:
            violations.append("Sibling activelock missing <DAV:locktoken>")
    if req_sibling_tok and match_count != 1:
        violations.append(
            f"Expected refreshed token {submitted_token!r} exactly once in "
            f"<DAV:lockdiscovery>, found {match_count}"
        )
    return violations


def _check_lock_refresh(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    """I-LOCK-002 (lock_refresh): RFC 4918 §7.7, §9.10.2, §9.10.6."""
    submitted_token = op.get("if_token")
    if not isinstance(submitted_token, str) or not submitted_token:
        return (
            []
            if resp.get("status") in (400, 412)
            else [
                (
                    "LOCK refresh without If lock token must return 400 or 412, "
                    f"got {resp.get('status')!r}"
                )
            ]
        )
    in_scope_tokens = set(before.get("in_scope_tokens") or [])
    if submitted_token not in in_scope_tokens:
        violations: list[str] = []
        if resp.get("status") != 412:
            violations.append(
                f"LOCK refresh with invalid/out-of-scope token must return 412, "
                f"got {resp.get('status')!r}"
            )
        violations.extend(
            _check_optional_dav_error(
                resp.get("body_xml"), _DAV_LOCK_TOKEN_MATCHES_URI, policy
            )
        )
        return violations
    violations = []
    if resp.get("status") != 200:
        violations.append(
            f"Valid LOCK refresh must return 200, got {resp.get('status')!r}"
        )
    if resp.get("lock_token_header") is not None:
        violations.append(
            "LOCK refresh response must not include Lock-Token header (RFC 4918 §9.10.2)"
        )
    activelocks, parse_errs = _extract_lock_prop_activelocks(resp.get("body_xml"))
    if activelocks is None:
        return [*violations, *parse_errs]
    violations.extend(
        _validate_refreshed_activelocks(
            activelocks,
            submitted_token=submitted_token,
            expected_depth=op.get("expected_depth"),
            policy=policy,
        )
    )
    return violations


def _is_unlock_authorized(op: dict[str, Any], policy: PolicyConfig) -> bool:
    """Return True iff the caller is authorized to UNLOCK per RFC 3744 §3.5."""
    if bool(op.get("is_creator", True)):
        return True
    return (
        bool(op.get("has_unlock_privilege"))
        and policy.unlock_non_creator_mode
        == UnlockNonCreatorMode.CREATOR_OR_UNLOCK_PRIVILEGE
    )


def _check_unlock(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    """I-LOCK-002 (unlock): RFC 4918 §9.11, §9.11.1, §10.5; RFC 3744 §3.5."""
    token = _parse_coded_url(op.get("lock_token_header"))
    if token is None:
        return (
            []
            if resp.get("status") == 400
            else [
                (
                    "UNLOCK without valid Lock-Token header must return 400, "
                    f"got {resp.get('status')!r}"
                )
            ]
        )
    if token not in set(before.get("in_scope_tokens") or []):
        violations: list[str] = []
        if resp.get("status") != 409:
            violations.append(
                f"UNLOCK with unknown/out-of-scope token must return 409, "
                f"got {resp.get('status')!r}"
            )
        violations.extend(
            _check_optional_dav_error(
                resp.get("body_xml"), _DAV_LOCK_TOKEN_MATCHES_URI, policy
            )
        )
        return violations
    if not _is_unlock_authorized(op, policy):
        return (
            []
            if resp.get("status") == 403
            else [f"Unauthorized UNLOCK must return 403, got {resp.get('status')!r}"]
        )
    violations = []
    if resp.get("status") not in (200, 204):
        violations.append(
            f"Valid UNLOCK must return 200 or 204, got {resp.get('status')!r}"
        )
    if token in set(after.get("active_tokens") or []):
        violations.append(f"Unlocked token {token!r} still active after UNLOCK")
    return violations


def _check_lock_lifecycle_and_compatibility(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-LOCK-002: LOCK creation, unmapped URLs, compatibility, refresh, and UNLOCK."""
    before = example.before or {}
    op = example.operation or {}
    resp = example.response or {}
    after = example.after or {}
    kind = op.get("kind")
    if kind == "lock_create":
        return _check_lock_create(before, op, resp, policy)
    if kind == "lock_unmapped":
        return _check_lock_unmapped(op, resp, after, policy)
    if kind == "lock_refresh":
        return _check_lock_refresh(before, op, resp, policy)
    if kind == "unlock":
        return _check_unlock(before, op, resp, after, policy)
    raise ValueError(f"Unknown I-LOCK-002 operation kind: {kind!r}")


LOCK_LIFECYCLE_PREDICATES: dict[str, InvariantPredicate] = {
    "lock_lifecycle_and_compatibility": _check_lock_lifecycle_and_compatibility,
}
