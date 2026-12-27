"""RFC 4918 WebDAV Level 2 lock discovery and capability predicates (`I-LOCK-001`)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    LockDiscoveryOwnerMode,
    LockDiscoveryTokenMode,
    LockSharedSupportMode,
    PolicyConfig,
)
from .common import InvariantPredicate, parse_xml_root
from .lock_xml import (
    _DAV_ACTIVELOCK,
    _DAV_EXCLUSIVE,
    _DAV_LOCKDISCOVERY,
    _DAV_LOCKSCOPE,
    _DAV_LOCKTYPE,
    _DAV_SHARED,
    _DAV_WRITE,
    _check_optional_dav_error,
    _is_empty_element,
    _singleton_child,
    _validate_activelock_core,
    _validate_activelock_owner,
    _validate_activelock_token,
)

_DAV_SUPPORTEDLOCK = "{DAV:}supportedlock"
_DAV_LOCKENTRY = "{DAV:}lockentry"
_DAV_CANNOT_MODIFY_PROTECTED = "{DAV:}cannot-modify-protected-property"


def _check_options_class2(resp: dict[str, Any]) -> list[str]:
    """I-LOCK-001 (options): RFC 4918 §18.2 Class 2 DAV and optional Allow headers."""
    violations: list[str] = []
    if resp.get("status") != 200:
        violations.append(f"OPTIONS must return 200, got {resp.get('status')!r}")
    dav_tokens = set(resp.get("dav_tokens") or [])
    for required in ("1", "2"):
        if required not in dav_tokens:
            violations.append(
                f"Class 2 OPTIONS DAV header missing {required!r}: {sorted(dav_tokens)}"
            )
    raw_allow = resp.get("allow_methods")
    if raw_allow is not None:
        allow_methods = set(raw_allow)
        for method in ("LOCK", "UNLOCK"):
            if method not in allow_methods:
                violations.append(
                    f"Class 2 OPTIONS Allow header missing {method!r}: {sorted(allow_methods)}"
                )
    return violations


def _parse_supportedlock_entries(
    root: ET.Element,
) -> tuple[set[tuple[str, str]], list[str]]:
    """Parse `(scope, type)` pairs from `<DAV:supportedlock>` children."""
    entries: set[tuple[str, str]] = set()
    violations: list[str] = []
    for child in root:
        if child.tag != _DAV_LOCKENTRY:
            violations.append(f"Unexpected child in <DAV:supportedlock>: {child.tag!r}")
            continue
        scope_el, scope_dup = _singleton_child(child, _DAV_LOCKSCOPE)
        type_el, type_dup = _singleton_child(child, _DAV_LOCKTYPE)
        if (
            scope_dup
            or type_dup
            or scope_el is None
            or len(scope_el) != 1
            or not _is_empty_element(scope_el[0])
            or type_el is None
            or len(type_el) != 1
            or not _is_empty_element(type_el[0])
        ):
            violations.append(
                "Malformed <DAV:lockentry>: requires single lockscope and locktype"
            )
            continue
        entries.add((scope_el[0].tag, type_el[0].tag))
    return entries, violations


def _check_supportedlock(resp: dict[str, Any], policy: PolicyConfig) -> list[str]:
    """I-LOCK-001 (supportedlock): RFC 4918 §6.7, §15.10, §6.3."""
    if resp.get("status") != 200:
        return [f"DAV:supportedlock propstat must be 200, got {resp.get('status')!r}"]
    root, errs = parse_xml_root(resp.get("supportedlock_xml"), _DAV_SUPPORTEDLOCK)
    if root is None:
        return errs
    entries, violations = _parse_supportedlock_entries(root)
    has_exclusive = (_DAV_EXCLUSIVE, _DAV_WRITE) in entries
    has_shared = (_DAV_SHARED, _DAV_WRITE) in entries
    if (
        policy.lock_shared_support_mode != LockSharedSupportMode.SHARED_ONLY
        and not has_exclusive
    ):
        violations.append("DAV:supportedlock must advertise exclusive write lock")
    if (
        policy.lock_shared_support_mode == LockSharedSupportMode.SHARED_ONLY
        and has_exclusive
    ):
        violations.append(
            "DAV:supportedlock must not advertise exclusive write lock under SHARED_ONLY"
        )
    if (
        policy.lock_shared_support_mode
        in (LockSharedSupportMode.SUPPORT_SHARED, LockSharedSupportMode.SHARED_ONLY)
        and not has_shared
    ):
        violations.append(
            f"DAV:supportedlock must advertise shared write lock under {policy.lock_shared_support_mode.value}"
        )
    if (
        policy.lock_shared_support_mode == LockSharedSupportMode.EXCLUSIVE_ONLY
        and has_shared
    ):
        violations.append(
            "DAV:supportedlock must not advertise shared write lock under EXCLUSIVE_ONLY"
        )
    return violations


def _check_lockdiscovery(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """I-LOCK-001 (lockdiscovery): RFC 4918 §6.8, §14.1, §15.8."""
    if resp.get("status") != 200:
        return [f"DAV:lockdiscovery propstat must be 200, got {resp.get('status')!r}"]
    root, errs = parse_xml_root(resp.get("lockdiscovery_xml"), _DAV_LOCKDISCOVERY)
    if root is None:
        return errs
    violations: list[str] = []
    activelocks = list(root)
    if any(el.tag != _DAV_ACTIVELOCK for el in activelocks):
        violations.append(
            "DAV:lockdiscovery may only contain <DAV:activelock> elements"
        )
    expected_count = op.get("expected_lock_count")
    if isinstance(expected_count, int) and len(activelocks) != expected_count:
        violations.append(
            f"Expected {expected_count} activelock(s), got {len(activelocks)}"
        )
    req_tok = (
        policy.lock_discovery_token_mode == LockDiscoveryTokenMode.EXPOSE_LOCKTOKEN
    )
    req_own = policy.lock_discovery_owner_mode == LockDiscoveryOwnerMode.INCLUDE_OWNER
    expected_owner_xml = op.get("expected_owner_xml")
    for al in activelocks:
        if al.tag != _DAV_ACTIVELOCK:
            continue
        _, _, core_errs = _validate_activelock_core(al, policy)
        _, tok_errs = _validate_activelock_token(al, require_token=req_tok)
        own_errs = _validate_activelock_owner(
            al, require_owner=req_own, expected_owner_xml=expected_owner_xml
        )
        violations.extend([*core_errs, *tok_errs, *own_errs])
    return violations


def _check_proppatch_lock_protected(
    resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """I-LOCK-001 (proppatch_protected): RFC 4918 §15.8/§15.10 protected lock props."""
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"PROPPATCH on protected lock prop must return 207, got {resp.get('status')!r}"
        )
    if resp.get("propstat_status") != 403:
        violations.append(
            f"Protected lock prop propstat must be 403, got {resp.get('propstat_status')!r}"
        )
    violations.extend(
        _check_optional_dav_error(
            resp.get("error_xml"), _DAV_CANNOT_MODIFY_PROTECTED, policy
        )
    )
    return violations


def _check_lock_discovery_and_capabilities(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-LOCK-001: Class 2 OPTIONS, DAV:supportedlock, DAV:lockdiscovery, protected PROPPATCH."""
    op = example.operation or {}
    resp = example.response or {}
    kind = op.get("kind")
    if kind == "options":
        return _check_options_class2(resp)
    if kind == "supportedlock":
        return _check_supportedlock(resp, policy)
    if kind == "lockdiscovery":
        return _check_lockdiscovery(op, resp, policy)
    if kind == "proppatch_protected":
        return _check_proppatch_lock_protected(resp, policy)
    raise ValueError(f"Unknown I-LOCK-001 operation kind: {kind!r}")


LOCK_DISCOVERY_PREDICATES: dict[str, InvariantPredicate] = {
    "lock_discovery_and_capabilities": _check_lock_discovery_and_capabilities,
}
