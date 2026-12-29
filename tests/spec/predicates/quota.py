"""Clean-room RFC 4331 WebDAV Quota predicates (`I-QUOTA-001` .. `I-QUOTA-002`)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import PolicyConfig, QuotaAllpropMode, QuotaInfiniteLimitMode
from .common import InvariantPredicate

_QUOTA_AVAILABLE = "{DAV:}quota-available-bytes"
_QUOTA_USED = "{DAV:}quota-used-bytes"
_CANNOT_MODIFY_PROTECTED = "{DAV:}cannot-modify-protected-property"
_QUOTA_NOT_EXCEEDED = "{DAV:}quota-not-exceeded"
_SUFFICIENT_DISK_SPACE = "{DAV:}sufficient-disk-space"
_WRITE_OK_STATUSES = frozenset({200, 201, 204})


def _parse_non_negative_arabic_int(
    text: str | None,
    has_children: bool,
    prop_name: str,
) -> tuple[int | None, list[str]]:
    if has_children:
        return None, [f"RFC 4331 §3/§4: {prop_name} must be #PCDATA-only"]
    if not text or not text.isascii() or not text.isdigit():
        return None, [
            f"RFC 4331 §9: {prop_name} must be a base-10 non-negative integer, got {text!r}"
        ]
    return int(text), []


def _check_quota_bounds(op: dict[str, Any], available: int, used: int) -> list[str]:
    violations: list[str] = []
    if "min_used_bytes" in op and used < op["min_used_bytes"]:
        violations.append(
            f"RFC 4331 §4: quota-used-bytes {used} < expected minimum sub-resource usage {op['min_used_bytes']}"
        )
    if "quota_limit_bytes" in op:
        expected_avail = max(0, op["quota_limit_bytes"] - used)
        if available != expected_avail:
            violations.append(
                f"RFC 4331 §3: quota-available-bytes {available} != expected {expected_avail}"
            )
    return violations


def _check_quota_values(
    op: dict[str, Any],
    resp: dict[str, Any],
    _after: dict[str, Any],
    _policy: PolicyConfig,
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 4331 §3/§4: PROPFIND must return 207 Multi-Status, got {resp.get('status')!r}"
        )
    if resp.get("available_status") != 200:
        violations.append(
            f"RFC 4331 §3: quota-available-bytes propstat must be 200, got {resp.get('available_status')!r}"
        )
    if resp.get("used_status") != 200:
        violations.append(
            f"RFC 4331 §4: quota-used-bytes propstat must be 200, got {resp.get('used_status')!r}"
        )
    if violations:
        return violations
    available, avail_errs = _parse_non_negative_arabic_int(
        resp.get("available_text"),
        bool(resp.get("available_has_child_elements")),
        "DAV:quota-available-bytes",
    )
    used, used_errs = _parse_non_negative_arabic_int(
        resp.get("used_text"),
        bool(resp.get("used_has_child_elements")),
        "DAV:quota-used-bytes",
    )
    violations.extend(avail_errs)
    violations.extend(used_errs)
    if available is None or used is None:
        return violations
    violations.extend(_check_quota_bounds(op, available, used))
    return violations


def _check_unlimited_single_prop(
    status: int | None,
    text: str | None,
    has_children: bool,
    prop_name: str,
    policy: PolicyConfig,
) -> list[str]:
    if policy.quota_infinite_limit_mode is QuotaInfiniteLimitMode.OMIT_404:
        if status != 404:
            return [
                f"RFC 4331 §3 (OMIT_404): {prop_name} under infinite limits must be 404, got {status!r}"
            ]
        return []
    if status == 404:
        return []
    if status != 200:
        return [
            f"RFC 4331 §3 (MAY_REPORT_VALUE): {prop_name} must be 404 or 200, got {status!r}"
        ]
    _, errs = _parse_non_negative_arabic_int(text, has_children, prop_name)
    return errs


def _check_quota_unlimited(
    _op: dict[str, Any],
    resp: dict[str, Any],
    _after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 4331 §3: PROPFIND must return 207 Multi-Status, got {resp.get('status')!r}"
        )
    violations.extend(
        _check_unlimited_single_prop(
            resp.get("available_status"),
            resp.get("available_text"),
            bool(resp.get("available_has_child_elements")),
            "DAV:quota-available-bytes",
            policy,
        )
    )
    violations.extend(
        _check_unlimited_single_prop(
            resp.get("used_status"),
            resp.get("used_text"),
            bool(resp.get("used_has_child_elements")),
            "DAV:quota-used-bytes",
            policy,
        )
    )
    return violations


def _check_allprop_exclusion(returned: set[str], policy: PolicyConfig) -> list[str]:
    if policy.quota_allprop_mode is not QuotaAllpropMode.EXCLUDE:
        return []
    return [
        f"RFC 4331 §2 (EXCLUDE): bare DAV:allprop must omit {tag}"
        for tag in (_QUOTA_AVAILABLE, _QUOTA_USED)
        if tag in returned
    ]


def _check_quota_discovery_modes(
    op: dict[str, Any],
    resp: dict[str, Any],
    _after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 4331 §2: PROPFIND must return 207 Multi-Status, got {resp.get('status')!r}"
        )
    returned = set(resp.get("returned_200_tags", []))
    mode = op.get("mode")
    if mode == "allprop":
        violations.extend(_check_allprop_exclusion(returned, policy))
        return violations
    if mode in ("allprop_include", "propname"):
        for tag in (_QUOTA_AVAILABLE, _QUOTA_USED):
            if tag not in returned:
                violations.append(
                    f"RFC 4331 §2: PROPFIND {mode} must include {tag} on quota-enabled collection"
                )
        return violations
    raise ValueError(f"Unknown quota_discovery_modes mode: {mode!r}")


def _check_quota_protected(
    _op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    _policy: PolicyConfig,
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 4331 §3/§4: PROPPATCH on protected quota property must return 207, got {resp.get('status')!r}"
        )
    if resp.get("prop_status") != 403:
        violations.append(
            f"RFC 4331 §3/§4: PROPPATCH on protected quota property must have propstat 403, got {resp.get('prop_status')!r}"
        )
    if _CANNOT_MODIFY_PROTECTED not in resp.get("error_conditions", []):
        violations.append(
            f"RFC 4331 §3/§4: PROPPATCH on protected quota property must emit {_CANNOT_MODIFY_PROTECTED}"
        )
    if after.get("unchanged") is not True:
        violations.append(
            "RFC 4331 §3/§4: rejected PROPPATCH on protected quota property must leave state unchanged"
        )
    return violations


_QUOTA_PROP_HANDLERS: dict[
    str,
    Callable[[dict[str, Any], dict[str, Any], dict[str, Any], PolicyConfig], list[str]],
] = {
    "quota_values": _check_quota_values,
    "quota_unlimited": _check_quota_unlimited,
    "quota_discovery_modes": _check_quota_discovery_modes,
    "quota_protected": _check_quota_protected,
}


def _check_quota_properties(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    op = example.operation or {}
    resp = example.response or {}
    after = example.after or {}
    kind = op.get("kind")
    handler = _QUOTA_PROP_HANDLERS.get(str(kind))
    if handler is None:
        raise ValueError(f"Unknown quota_properties kind: {kind!r}")
    return handler(op, resp, after, policy)


def _check_507_precondition(
    resp: dict[str, Any],
    after: dict[str, Any],
    expected_condition: str,
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 507:
        violations.append(
            f"RFC 4331 §6: storage rejection must return 507 Insufficient Storage, got {resp.get('status')!r}"
        )
    if expected_condition not in resp.get("error_conditions", []):
        violations.append(
            f"RFC 4331 §6: 507 response must include {expected_condition}"
        )
    if after.get("unchanged") is not True:
        violations.append(
            f"RFC 4331 §6: rejected write ({expected_condition}) must leave existing state unchanged"
        )
    return violations


def _check_quota_exceeded(
    _op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    _policy: PolicyConfig,
) -> list[str]:
    return _check_507_precondition(resp, after, _QUOTA_NOT_EXCEEDED)


def _check_sufficient_disk_space(
    _op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    _policy: PolicyConfig,
) -> list[str]:
    return _check_507_precondition(resp, after, _SUFFICIENT_DISK_SPACE)


def _check_quota_zero_overwrite(
    _op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    _policy: PolicyConfig,
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") not in _WRITE_OK_STATUSES:
        violations.append(
            f"RFC 4331 §3: equal-or-smaller overwrite at 0 available bytes must succeed (200/201/204), got {resp.get('status')!r}"
        )
    available = after.get("available_bytes")
    if available is None or available < 0:
        violations.append(
            f"RFC 4331 §3: post-overwrite quota-available-bytes must be >= 0, got {available!r}"
        )
    return violations


_QUOTA_ENFORCEMENT_HANDLERS: dict[
    str,
    Callable[[dict[str, Any], dict[str, Any], dict[str, Any], PolicyConfig], list[str]],
] = {
    "quota_exceeded_rejection": _check_quota_exceeded,
    "quota_zero_overwrite_allowed": _check_quota_zero_overwrite,
    "sufficient_disk_space_rejection": _check_sufficient_disk_space,
}


def _check_quota_enforcement(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    op = example.operation or {}
    resp = example.response or {}
    after = example.after or {}
    kind = op.get("kind")
    handler = _QUOTA_ENFORCEMENT_HANDLERS.get(str(kind))
    if handler is None:
        raise ValueError(f"Unknown quota_enforcement kind: {kind!r}")
    return handler(op, resp, after, policy)


QUOTA_PREDICATES: dict[str, InvariantPredicate] = {
    "quota_properties": _check_quota_properties,
    "quota_enforcement": _check_quota_enforcement,
}
