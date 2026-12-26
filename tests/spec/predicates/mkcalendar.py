"""Clean-room MKCALENDAR invariant predicates (`I-MKCALENDAR-001`)."""

from __future__ import annotations

from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import PolicyConfig
from .common import InvariantPredicate

_REQUIRED_RESOURCETYPE = frozenset(
    {"{DAV:}collection", "{urn:ietf:params:xml:ns:caldav}calendar"}
)
_DAV_RESOURCE_MUST_BE_NULL = "{DAV:}resource-must-be-null"


def _check_create_ok(resp: dict[str, Any], after: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 201:
        violations.append(
            f"RFC 4791 §5.3.1: unmapped MKCALENDAR must return 201, got {resp.get('status')!r}"
        )
    rt = after.get("resourcetype")
    if not isinstance(rt, list) or not _REQUIRED_RESOURCETYPE.issubset(rt):
        violations.append(
            f"RFC 4791 §5.3.1: calendar resourcetype must include DAV:collection and CALDAV:calendar, got {rt!r}"
        )
    if after.get("exists") is not True:
        violations.append(
            "RFC 4791 §5.3.1: created calendar collection must exist after 201"
        )
    return violations


def _check_mapped_target(resp: dict[str, Any], after: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 405:
        violations.append(
            f"RFC 4791 §5.3.1: MKCALENDAR on mapped target must return 405, got {resp.get('status')!r}"
        )
    if resp.get("error_tag") != _DAV_RESOURCE_MUST_BE_NULL:
        violations.append(
            f"RFC 4791 §5.3.1: mapped MKCALENDAR must emit {_DAV_RESOURCE_MUST_BE_NULL!r}, got {resp.get('error_tag')!r}"
        )
    if not resp.get("has_allow"):
        violations.append(
            "RFC 4791 §5.3.1: 405 MKCALENDAR response must include Allow header"
        )
    if after.get("unchanged") is not True:
        violations.append(
            "RFC 4791 §5.3.1: mapped target must remain unchanged after rejected MKCALENDAR"
        )
    return violations


def _check_rejected_create(
    op: dict[str, Any], resp: dict[str, Any], after: dict[str, Any]
) -> list[str]:
    expected_tag = op["expected_error_tag"]
    violations: list[str] = []
    if resp.get("status") != 403:
        violations.append(
            f"RFC 4791 §5.3.1: disallowed/unauthorized MKCALENDAR must return 403, got {resp.get('status')!r}"
        )
    if resp.get("error_tag") != expected_tag:
        violations.append(
            f"RFC 4791 §5.3.1: expected {expected_tag!r}, got {resp.get('error_tag')!r}"
        )
    if after.get("exists") is not False:
        violations.append(
            "RFC 4791 §5.3.1: rejected MKCALENDAR must not create a collection"
        )
    return violations


def _check_invalid_props_rollback(
    op: dict[str, Any], resp: dict[str, Any], after: dict[str, Any]
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 4791 §5.3.1: MKCALENDAR with invalid DAV:set property must return 207, got {resp.get('status')!r}"
        )
    exp_prop_status = op.get("expected_prop_status")
    if resp.get("prop_status") != exp_prop_status:
        violations.append(
            f"RFC 4791 §5.3.1: expected propstat status {exp_prop_status!r}, got {resp.get('prop_status')!r}"
        )
    exp_err = op.get("expected_error_tag")
    if exp_err is not None and resp.get("error_tag") != exp_err:
        violations.append(
            f"RFC 4791 §5.3.1: expected propstat error {exp_err!r}, got {resp.get('error_tag')!r}"
        )
    if after.get("exists") is not False:
        violations.append(
            "RFC 4791 §5.3.1: failed MKCALENDAR must roll back and leave collection absent"
        )
    return violations


def _check_mkcalendar_lifecycle_and_preconditions(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-MKCALENDAR-001: RFC 4791 §5.3.1 creation, no-cache, preconditions, and atomic rollback."""
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    kind = op.get("kind")
    violations: list[str] = []
    if resp.get("cache_control") != "no-cache":
        violations.append(
            f"RFC 4791 §5.3.1: MKCALENDAR response must include Cache-Control: no-cache, got {resp.get('cache_control')!r}"
        )
    if kind == "create_ok":
        violations.extend(_check_create_ok(resp, after))
    elif kind == "mapped_target":
        violations.extend(_check_mapped_target(resp, after))
    elif kind == "disallowed_location":
        violations.extend(_check_rejected_create(op, resp, after))
    elif kind == "invalid_props_rollback":
        violations.extend(_check_invalid_props_rollback(op, resp, after))
    else:
        raise ValueError(f"Unknown I-MKCALENDAR-001 operation kind: {kind!r}")
    return violations


MKCALENDAR_PREDICATES: dict[str, InvariantPredicate] = {
    "mkcalendar_lifecycle_and_preconditions": _check_mkcalendar_lifecycle_and_preconditions,
}
