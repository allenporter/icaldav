"""Precondition and ETag invariant predicates (`I-PRECOND-001` .. `I-PRECOND-005`)."""

from __future__ import annotations

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    IdenticalPutEtagMode,
    PolicyConfig,
    PutEtagMode,
)
from .common import (
    InvariantPredicate,
    check_body_pair,
    check_dav_error_body,
    check_sync_token_unchanged,
    is_strong_etag,
    is_weak_etag,
)


def _check_get_head_parity(
    op: dict[str, object], resp: dict[str, object], get_etag: object
) -> list[str]:
    violations: list[str] = []
    if "head_etag" in resp and resp["head_etag"] != get_etag:
        violations.append(
            f"HEAD ETag {resp['head_etag']!r} does not match GET ETag {get_etag!r}"
        )
    if "head_body_len" in resp and resp["head_body_len"] != 0:
        violations.append(
            f"RFC 4918 §9.4: HEAD response MUST NOT return a body, got {resp['head_body_len']!r} bytes"
        )
    for key in ("get_content_type", "head_content_type"):
        if key in resp:
            media = str(resp[key] or "").split(";", 1)[0].strip().lower()
            if media != "text/calendar":
                violations.append(f"{key} must be text/calendar, got {resp[key]!r}")
    if "expected_body" in op and resp.get("get_body") != op["expected_body"]:
        violations.append("GET response bytes do not match stored calendar resource")
    return violations


def _check_precond_strong_etag_and_getetag_consistency(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-PRECOND-001: strong ETag on GET/HEAD, raw bytes, and identical DAV:getetag on PROPFIND."""
    violations: list[str] = []
    resp = ex.response or {}
    op = ex.operation or {}
    get_etag = resp.get("get_etag")
    propfind_getetag = resp.get("propfind_getetag")

    get_strong = is_strong_etag(get_etag)
    pf_strong = is_strong_etag(propfind_getetag)
    if not get_strong:
        violations.append(
            f"GET ETag must be a strong quoted entity tag, got {get_etag!r}"
        )
    if not pf_strong:
        violations.append(
            f"DAV:getetag must be a strong quoted entity tag, got {propfind_getetag!r}"
        )
    if get_strong and pf_strong and get_etag != propfind_getetag:
        violations.append(
            f"GET ETag {get_etag!r} does not match DAV:getetag {propfind_getetag!r}"
        )
    violations.extend(_check_get_head_parity(op, resp, get_etag))
    return violations


def _check_precond_etag_not_reused_for_different_body(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PRECOND-002: ETag MUST NOT be reused for different GET representations."""
    before = ex.before or {}
    after = ex.after or {}
    op = ex.operation or {}
    if "body" not in before or "body" not in after:
        raise ValueError("Both before.body and after.body are required")

    violations = check_body_pair(
        before["body"], after["body"], "before.body", "after.body"
    )
    before_etag = before.get("etag")
    after_etag = after.get("etag")
    if not is_strong_etag(before_etag):
        violations.append(f"before.etag must be a strong ETag, got {before_etag!r}")
    if not is_strong_etag(after_etag):
        violations.append(f"after.etag must be a strong ETag, got {after_etag!r}")
    if violations:
        return violations

    if before["body"] != after["body"]:
        if before_etag == after_etag:
            violations.append(
                f"ETag {after_etag!r} was reused for a different representation"
            )
    elif (
        op.get("in_place", True)
        and policy.identical_put_etag_mode == IdenticalPutEtagMode.STABLE
        and before_etag != after_etag
    ):
        violations.append(
            f"Policy IdenticalPutEtagMode.STABLE forbids rotating ETag on "
            f"in-place identical-body PUT: {before_etag!r} -> {after_etag!r}"
        )
    return violations


def _check_put_etag_value(
    put_etag: object,
    get_etag: object,
    octet_equal: bool,
    policy: PolicyConfig,
) -> list[str]:
    """Validate the PUT response ETag against octet-equality and policy."""
    if is_strong_etag(put_etag):
        violations: list[str] = []
        if not octet_equal:
            violations.append(
                f"PUT returned strong ETag {put_etag!r} despite stored bytes "
                "differing from submitted body"
            )
        if put_etag != get_etag:
            violations.append(
                f"PUT ETag {put_etag!r} does not match subsequent GET ETag {get_etag!r}"
            )
        return violations

    if put_etag is not None and not is_weak_etag(put_etag):
        return [f"PUT returned malformed ETag {put_etag!r}"]

    if octet_equal and policy.put_etag_mode == PutEtagMode.RETURN_STRONG:
        return [
            f"Policy PutEtagMode.RETURN_STRONG requires a strong ETag on "
            f"octet-equal PUT, got {put_etag!r}"
        ]
    return []


def _check_precond_put_etag_octet_equality(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PRECOND-003: successful PUT strong ETag implies octet-equal stored bytes & GET ETag."""
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}

    if "request_body" not in op or "body" not in after or "etag" not in after:
        raise ValueError(
            "operation.request_body, after.body, and after.etag are required"
        )

    violations: list[str] = []
    status = resp.get("status")
    if status not in (200, 201, 204):
        violations.append(
            f"Expected successful PUT status (200/201/204), got {status!r}"
        )

    violations.extend(
        check_body_pair(
            op["request_body"], after["body"], "operation.request_body", "after.body"
        )
    )
    get_etag = after["etag"]
    if not is_strong_etag(get_etag):
        violations.append(f"after.etag must be a strong ETag, got {get_etag!r}")
    if violations:
        return violations

    return _check_put_etag_value(
        resp.get("put_etag"),
        get_etag,
        op["request_body"] == after["body"],
        policy,
    )


def _check_precond_failed_condition_returns_412_and_preserves_state(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PRECOND-004: failed HTTP precondition returns 412 (404 on missing DELETE) and preserves state."""
    violations: list[str] = []
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}

    expected_status = 412
    # RFC 9110 §13.2.1: ignore preconditions when unconditioned DELETE would return 404.
    if (
        op.get("method") == "DELETE"
        and op.get("header") in ("If-Match", "If-None-Match")
        and before.get("exists") is False
    ):
        expected_status = 404

    status = resp.get("status")
    if status != expected_status:
        violations.append(f"Expected HTTP {expected_status}, got {status!r}")

    for field in ("exists", "body", "etag"):
        if field not in before or field not in after:
            raise ValueError(f"Both before.{field} and after.{field} are required")
        if before[field] != after[field]:
            violations.append(
                f"Failed precondition mutated {field!r}: "
                f"{before[field]!r} -> {after[field]!r}"
            )

    violations.extend(
        check_sync_token_unchanged(before, after, policy, "Failed precondition")
    )
    return violations


def _check_precond_caldav_domain_rejection_preserves_collection(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PRECOND-005: CalDAV domain precondition failure returns 403/409 + DAV:error and preserves collection."""
    violations: list[str] = []
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}

    status = resp.get("status")
    if status not in policy.caldav_precondition_statuses:
        violations.append(
            f"Expected status in {sorted(policy.caldav_precondition_statuses)}, got {status!r}"
        )

    expected_error_tag = op.get("expected_error_tag")
    if expected_error_tag is not None:
        violations.extend(check_dav_error_body(resp.get("body"), expected_error_tag))

    if "resources" not in before or "resources" not in after:
        raise ValueError("Both before.resources and after.resources are required")
    if before["resources"] != after["resources"]:
        violations.append(
            f"Rejected PUT mutated collection resources: "
            f"{before['resources']!r} -> {after['resources']!r}"
        )

    violations.extend(check_sync_token_unchanged(before, after, policy, "Rejected PUT"))
    return violations


PRECOND_PREDICATES: dict[str, InvariantPredicate] = {
    "precond_strong_etag_and_getetag_consistency": _check_precond_strong_etag_and_getetag_consistency,
    "precond_etag_not_reused_for_different_body": _check_precond_etag_not_reused_for_different_body,
    "precond_put_etag_octet_equality": _check_precond_put_etag_octet_equality,
    "precond_failed_condition_returns_412_and_preserves_state": _check_precond_failed_condition_returns_412_and_preserves_state,
    "precond_caldav_domain_rejection_preserves_collection": _check_precond_caldav_domain_rejection_preserves_collection,
}
