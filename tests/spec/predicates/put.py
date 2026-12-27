"""WebDAV PUT invariant predicates (`I-PUT-001`)."""

from __future__ import annotations

from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import CollectionPutMode, PolicyConfig
from .common import InvariantPredicate


def _check_put_create_and_replace(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
) -> list[str]:
    violations: list[str] = []
    existed = op.get("existed")
    allowed = (200, 204) if existed else (201,)
    if resp.get("status") not in allowed:
        violations.append(
            f"PUT with existed={existed!r} must return {allowed!r}, got {resp.get('status')!r}"
        )
    if after.get("get_status") != 200:
        violations.append(
            f"GET after PUT must return 200, got {after.get('get_status')!r}"
        )
    if after.get("get_body") != op.get("expected_body"):
        violations.append(
            f"GET body after PUT mismatch: expected {op.get('expected_body')!r}, got {after.get('get_body')!r}"
        )
    if existed and (
        "dead_props" not in before
        or "dead_props" not in after
        or before["dead_props"] != after["dead_props"]
    ):
        violations.append(
            f"RFC 4918 §9.7.1: PUT replace must preserve dead properties: "
            f"before={before.get('dead_props')!r}, after={after.get('dead_props')!r}"
        )
    return violations


def _check_put_missing_parent(resp: dict[str, Any], after: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 409:
        violations.append(
            f"RFC 4918 §9.7.1: PUT without parent collection must return 409, got {resp.get('status')!r}"
        )
    if after.get("parent_exists") is not False:
        violations.append(
            "RFC 4918 §9.7.1: rejected PUT 409 must not auto-create missing parent collection"
        )
    if after.get("target_exists") is not False:
        violations.append(
            "RFC 4918 §9.7.1: rejected PUT 409 must not create the target resource"
        )
    return violations


def _check_put_existing_collection(
    resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    status = resp.get("status")
    if policy.collection_put_mode == CollectionPutMode.REJECT_405:
        if status != 405:
            return [
                f"PUT on existing collection must return 405 under REJECT_405, got {status!r}"
            ]
        return []
    if (
        isinstance(status, bool)
        or not isinstance(status, int)
        or not (200 <= status < 500)
    ):
        return [
            f"PUT on existing collection must return 2xx-4xx under MAY_ALLOW, got {status!r}"
        ]
    return []


def _check_put_resource_and_collection_semantics(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PUT-001: RFC 4918 §9.7.1/§9.7.2 create/replace, missing parent 409, and collection PUT."""
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    kind = op.get("kind")

    if kind == "put_create_and_replace":
        return _check_put_create_and_replace(before, op, resp, after)
    if kind == "put_missing_parent":
        return _check_put_missing_parent(resp, after)
    if kind == "put_existing_collection":
        return _check_put_existing_collection(resp, policy)
    raise ValueError(f"Unknown I-PUT-001 operation kind: {kind!r}")


PUT_PREDICATES: dict[str, InvariantPredicate] = {
    "put_resource_and_collection_semantics": _check_put_resource_and_collection_semantics,
}
