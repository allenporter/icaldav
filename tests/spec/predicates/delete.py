"""WebDAV DELETE invariant predicates (`I-DELETE-001`)."""

from __future__ import annotations

from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import PolicyConfig
from .common import InvariantPredicate


def _check_deleted_target(resp: dict[str, Any], after: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("status") not in (200, 202, 204):
        violations.append(
            f"Successful DELETE must return 200/202/204, got {resp.get('status')!r}"
        )
    for field_name in ("get_status", "head_status", "propfind_status"):
        if after.get(field_name) != 404:
            violations.append(
                f"RFC 4918 §9.6: post-DELETE {field_name} must be 404, got {after.get(field_name)!r}"
            )
    if after.get("lock_active") is not False:
        violations.append(
            "RFC 4918 §9.6: successful DELETE MUST destroy locks rooted on the deleted resource"
        )
    return violations


def _check_delete_collection(resp: dict[str, Any], after: dict[str, Any]) -> list[str]:
    violations = _check_deleted_target(resp, after)
    member_statuses = after.get("member_statuses") or []
    if not member_statuses or any(status != 404 for status in member_statuses):
        violations.append(
            f"RFC 4918 §9.6.1: all deleted collection members must return 404, got {member_statuses!r}"
        )
    return violations


def _check_delete_blocked_atomic(
    resp: dict[str, Any], after: dict[str, Any]
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") not in (207, 423):
        violations.append(
            f"Blocked collection DELETE must return 207 or 423, got {resp.get('status')!r}"
        )
    for field_name in ("collection_exists", "member_exists", "sibling_exists"):
        if after.get(field_name) is not True:
            violations.append(
                f"RFC 4918 §9.6.1: blocked DELETE must preserve {field_name}=True, got {after.get(field_name)!r}"
            )
    return violations


def _check_delete_semantics_and_atomicity(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-DELETE-001: RFC 4918 §9.6/§9.6.1 mapping removal, lock destruction, and atomicity."""
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    kind = op.get("kind")

    if kind == "delete_resource":
        return _check_deleted_target(resp, after)
    if kind == "delete_collection":
        return _check_delete_collection(resp, after)
    if kind == "delete_missing":
        if resp.get("status") != 404:
            return [
                f"DELETE on unmapped URL must return 404, got {resp.get('status')!r}"
            ]
        return []
    if kind == "delete_collection_blocked_atomic":
        return _check_delete_blocked_atomic(resp, after)
    raise ValueError(f"Unknown I-DELETE-001 operation kind: {kind!r}")


DELETE_PREDICATES: dict[str, InvariantPredicate] = {
    "delete_semantics_and_atomicity": _check_delete_semantics_and_atomicity,
}
