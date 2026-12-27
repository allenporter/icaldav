"""WebDAV MKCOL invariant predicates (`I-MKCOL-001`, `I-MKCOL-002`)."""

from __future__ import annotations

from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    MkcolBodyMode,
    NestedCollectionMode,
    OrdinaryNestedCollectionMode,
    PolicyConfig,
)
from .common import InvariantPredicate

_NO_CACHE_DIRECTIVES = frozenset({"no-store", "no-cache"})


def _parse_cache_directives(raw: Any) -> set[str]:
    if not isinstance(raw, str):
        return set()
    return {
        part.split("=", 1)[0].strip().lower() for part in raw.split(",") if part.strip()
    }


def _check_cache_control(resp: dict[str, Any]) -> list[str]:
    directives = _parse_cache_directives(resp.get("cache_control"))
    if not (directives & _NO_CACHE_DIRECTIVES):
        return [
            "RFC 4918 §9.3: MKCOL response MUST NOT be cached "
            f"(got Cache-Control={resp.get('cache_control')!r})"
        ]
    return []


def _check_mkcol_create(
    resp: dict[str, Any], after: dict[str, Any], op: dict[str, Any]
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 201:
        violations.append(
            f"MKCOL on unmapped URL must return 201, got {resp.get('status')!r}"
        )
    if after.get("exists") is not True:
        violations.append("MKCOL 201 must map the target collection")
    resourcetype = after.get("resourcetype") or []
    if "{DAV:}collection" not in resourcetype:
        violations.append(
            f"MKCOL collection must expose DAV:collection resourcetype, got {resourcetype!r}"
        )
    if (
        op.get("expect_ordinary_collection")
        and "{urn:ietf:params:xml:ns:caldav}calendar" in resourcetype
    ):
        violations.append(
            f"Ordinary MKCOL collection must not report CALDAV:calendar resourcetype: {resourcetype!r}"
        )
    if after.get("members"):
        violations.append(
            f"MKCOL without body SHOULD create empty collection, got members {after.get('members')!r}"
        )
    return violations


def _check_mkcol_conflict(resp: dict[str, Any], after: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 409:
        violations.append(
            f"MKCOL with missing ancestor must return 409 Conflict, got {resp.get('status')!r}"
        )
    if after.get("exists") is True:
        violations.append("Rejected MKCOL 409 must not create the target collection")
    if after.get("ancestor_created") is True:
        violations.append(
            "RFC 4918 §9.3.1: MKCOL must not auto-create missing ancestors"
        )
    return violations


def _check_mkcol_nested(
    resp: dict[str, Any], after: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    status = resp.get("status")
    allowed = (
        (403, 201)
        if policy.nested_collection_mode == NestedCollectionMode.MAY_ALLOW_201
        else (403,)
    )
    violations: list[str] = []
    if status not in allowed:
        violations.append(
            f"MKCOL nested under existing collection returned {status!r}; allowed={allowed!r}"
        )
    if status == 403 and after.get("exists") is True:
        violations.append("Rejected nested MKCOL 403 must not create the collection")
    if status == 201 and after.get("exists") is not True:
        violations.append("Accepted nested MKCOL 201 must map the target collection")
    return violations


def _check_mkcol_nested_ordinary(
    resp: dict[str, Any], after: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    status = resp.get("status")
    allowed = (
        (201, 403)
        if policy.ordinary_nested_collection_mode
        == OrdinaryNestedCollectionMode.MAY_DISALLOW_403
        else (201,)
    )
    violations: list[str] = []
    if status not in allowed:
        violations.append(
            f"MKCOL nested under ordinary collection returned {status!r}; allowed={allowed!r}"
        )
    if status == 403 and after.get("exists") is True:
        violations.append(
            "Rejected nested ordinary MKCOL 403 must not create the collection"
        )
    if status == 201:
        if after.get("exists") is not True:
            violations.append(
                "Accepted nested ordinary MKCOL 201 must map the target collection"
            )
        resourcetype = after.get("resourcetype") or []
        if "{DAV:}collection" not in resourcetype:
            violations.append(
                f"Nested ordinary MKCOL must expose DAV:collection resourcetype, got {resourcetype!r}"
            )
        if "{urn:ietf:params:xml:ns:caldav}calendar" in resourcetype:
            violations.append(
                f"Nested ordinary MKCOL must not report CALDAV:calendar resourcetype: {resourcetype!r}"
            )
    return violations


def _check_mkcol_body(
    resp: dict[str, Any], after: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    status = resp.get("status")
    allowed = (
        (415, 201)
        if policy.mkcol_body_mode == MkcolBodyMode.MAY_SUPPORT_BODY
        else (415,)
    )
    violations: list[str] = []
    if status not in allowed:
        violations.append(
            f"MKCOL with non-empty body returned {status!r}; allowed={allowed!r}"
        )
    if status == 415 and after.get("exists") is True:
        violations.append("Rejected MKCOL 415 must not create the collection")
    if status == 201 and after.get("exists") is not True:
        violations.append("Accepted MKCOL 201 with body must map the target collection")
    return violations


def _check_mkcol_denied(resp: dict[str, Any], after: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 403:
        violations.append(
            f"MKCOL without DAV:bind must return 403 Forbidden, got {resp.get('status')!r}"
        )
    if resp.get("error_tag") != "{DAV:}need-privileges":
        violations.append(
            f"MKCOL 403 ACL denial must emit <DAV:need-privileges>, got {resp.get('error_tag')!r}"
        )
    if after.get("exists") is True:
        violations.append("Denied MKCOL 403 must not create the collection")
    return violations


def _check_mkcol_creation_and_access(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-MKCOL-001: RFC 4918 §9.3 creation, mapped-URL 405, ACL bind check, and no-cache."""
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    kind = op.get("kind")

    violations = _check_cache_control(resp)
    if kind == "create":
        return [*violations, *_check_mkcol_create(resp, after, op)]
    if kind == "already_mapped":
        if resp.get("status") != 405:
            violations.append(
                f"MKCOL on mapped URL must return 405, got {resp.get('status')!r}"
            )
        return violations
    if kind == "denied":
        return [*violations, *_check_mkcol_denied(resp, after)]
    raise ValueError(f"Unknown I-MKCOL-001 operation kind: {kind!r}")


def _check_mkcol_ancestors_and_body_validation(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-MKCOL-002: RFC 4918 §9.3 missing ancestor 409, nested collection, and body validation."""
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    kind = op.get("kind")

    violations = _check_cache_control(resp)
    if kind == "missing_ancestor":
        return [*violations, *_check_mkcol_conflict(resp, after)]
    if kind == "nested_collection":
        return [*violations, *_check_mkcol_nested(resp, after, policy)]
    if kind == "nested_ordinary_collection":
        return [*violations, *_check_mkcol_nested_ordinary(resp, after, policy)]
    if kind == "non_empty_body":
        return [*violations, *_check_mkcol_body(resp, after, policy)]
    raise ValueError(f"Unknown I-MKCOL-002 operation kind: {kind!r}")


MKCOL_PREDICATES: dict[str, InvariantPredicate] = {
    "mkcol_creation_and_access": _check_mkcol_creation_and_access,
    "mkcol_ancestors_and_body_validation": _check_mkcol_ancestors_and_body_validation,
}
