"""Clean-room RFC 5689 Extended MKCOL predicates (`I-EXTMKCOL-001` .. `I-EXTMKCOL-004`)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    ExtendedMkcolOmittedResourcetypeMode,
    ExtendedMkcolSuccessBodyMode,
    PolicyConfig,
)
from .common import InvariantPredicate

_EXTENDED_MKCOL_TOKEN = "extended-mkcol"
_MKCOL_RESPONSE_TAG = "{DAV:}mkcol-response"
_DAV_COLLECTION_TAG = "{DAV:}collection"
_DAV_RESOURCETYPE_TAG = "{DAV:}resourcetype"
_VALID_RESOURCETYPE = "{DAV:}valid-resourcetype"
_CALDAV_CALENDAR_TAG = "{urn:ietf:params:xml:ns:caldav}calendar"

_ERROR_CLASS_STATUSES: dict[str, frozenset[int]] = {
    "non_xml": frozenset({415}),
    "malformed_xml": frozenset({400}),
    "empty_mkcol": frozenset({400, 422}),
    "wrong_root": frozenset({400, 415}),
}


def _check_options_capability(
    _op: dict[str, Any],
    resp: dict[str, Any],
    _after: dict[str, Any],
    _policy: PolicyConfig,
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 200:
        violations.append(
            f"RFC 5689 §3.1: OPTIONS must return 200 OK, got {resp.get('status')!r}"
        )
    if _EXTENDED_MKCOL_TOKEN not in resp.get("dav_tokens", []):
        violations.append(
            f"RFC 5689 §3.1: OPTIONS DAV header must include {_EXTENDED_MKCOL_TOKEN!r}"
        )
    return violations


def _check_reject_invalid_request_body(
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    _policy: PolicyConfig,
) -> list[str]:
    err_class = op.get("error_class")
    allowed = _ERROR_CLASS_STATUSES.get(str(err_class))
    if allowed is None:
        raise ValueError(f"Unknown error_class: {err_class!r}")
    violations: list[str] = []
    if resp.get("status") not in allowed:
        violations.append(
            f"RFC 5689 §3/§5.1: invalid MKCOL body ({err_class}) must return {sorted(allowed)}, got {resp.get('status')!r}"
        )
    if after.get("collection_exists") is not False:
        violations.append(
            f"RFC 5689 §3: rejected MKCOL ({err_class}) must not create the collection"
        )
    return violations


def _check_standard_mkcol_status_codes(
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    _policy: PolicyConfig,
) -> list[str]:
    expected = op.get("expected_status")
    if expected not in (405, 409):
        raise ValueError(f"Expected status must be 405 or 409, got {expected!r}")
    violations: list[str] = []
    if resp.get("status") != expected:
        violations.append(
            f"RFC 5689 §3.2: extended MKCOL must return {expected}, got {resp.get('status')!r}"
        )
    if after.get("unchanged") is not True:
        violations.append(
            "RFC 5689 §3.2: failed extended MKCOL must leave existing state unchanged"
        )
    return violations


_EXTMKCOL_001_HANDLERS: dict[
    str,
    Callable[[dict[str, Any], dict[str, Any], dict[str, Any], PolicyConfig], list[str]],
] = {
    "options_capability": _check_options_capability,
    "reject_invalid_request_body": _check_reject_invalid_request_body,
    "standard_mkcol_status_codes": _check_standard_mkcol_status_codes,
}


def _check_discovery_and_request_validation(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    op = example.operation or {}
    handler = _EXTMKCOL_001_HANDLERS.get(str(op.get("kind")))
    if handler is None:
        raise ValueError(
            f"Unknown extmkcol_discovery_and_request_validation kind: {op.get('kind')!r}"
        )
    return handler(op, example.response or {}, example.after or {}, policy)


def _check_success_propstats(op: dict[str, Any], statuses: dict[str, Any]) -> list[str]:
    if not statuses:
        return [
            "RFC 5689 §5.2: non-empty DAV:mkcol-response must contain at least one DAV:propstat"
        ]
    violations: list[str] = []
    for prop, status in statuses.items():
        if status != 200:
            violations.append(
                f"RFC 5689 §3: mkcol-response on 201 must report 200 OK for {prop}, got {status!r}"
            )
    for prop in op.get("requested_props", []):
        if prop not in statuses:
            violations.append(
                f"RFC 5689 §3: mkcol-response missing propstat for requested property {prop}"
            )
    return violations


def _check_success_body(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    is_empty = resp.get("body_is_empty") is True
    if (
        policy.extended_mkcol_success_body_mode
        is ExtendedMkcolSuccessBodyMode.EMPTY_BODY
    ):
        if not is_empty:
            return [
                "RFC 5689 §3 (EMPTY_BODY): successful extended MKCOL must return an empty body"
            ]
        return []
    if is_empty:
        return []
    violations: list[str] = []
    if resp.get("content_type_is_xml") is not True:
        violations.append(
            "RFC 5689 §3: non-empty extended MKCOL success body must have XML Content-Type"
        )
    if resp.get("root_tag") != _MKCOL_RESPONSE_TAG:
        violations.append(
            f"RFC 5689 §3/§5.2: non-empty success body root must be {_MKCOL_RESPONSE_TAG}, got {resp.get('root_tag')!r}"
        )
    violations.extend(_check_success_propstats(op, resp.get("propstat_statuses", {})))
    return violations


def _check_created_state(
    expected_types: list[str],
    expected_props: dict[str, str],
    after: dict[str, Any],
) -> list[str]:
    if after.get("collection_exists") is not True:
        return ["RFC 5689 §3: successful extended MKCOL must create the collection"]
    violations: list[str] = []
    expected_set = set(expected_types) | {_DAV_COLLECTION_TAG}
    actual_types = set(after.get("resourcetypes", []))
    if actual_types != expected_set:
        violations.append(
            f"RFC 5689 §3: created collection DAV:resourcetype {sorted(actual_types)!r} != expected {sorted(expected_set)!r}"
        )
    actual_props = after.get("props", {})
    for prop_tag, expected_val in expected_props.items():
        if actual_props.get(prop_tag) != expected_val:
            violations.append(
                f"RFC 5689 §3: persisted property {prop_tag} {actual_props.get(prop_tag)!r} != {expected_val!r}"
            )
    return violations


def _check_create_collection(
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 201:
        violations.append(
            f"RFC 5689 §3: successful extended MKCOL must return 201 Created, got {resp.get('status')!r}"
        )
    violations.extend(_check_success_body(op, resp, policy))
    violations.extend(
        _check_created_state(
            op.get("expected_resourcetypes") or [_DAV_COLLECTION_TAG],
            op.get("expected_props", {}),
            after,
        )
    )
    return violations


def _check_omitted_resourcetype(
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    if (
        policy.extended_mkcol_omitted_resourcetype_mode
        is ExtendedMkcolOmittedResourcetypeMode.ORDINARY_COLLECTION
    ):
        return _check_create_collection(op, resp, after, policy)
    if resp.get("status") == 201:
        return _check_create_collection(op, resp, after, policy)
    violations: list[str] = []
    if resp.get("status") not in (400, 403):
        violations.append(
            f"RFC 5689 §3 (MAY_REQUIRE_RESOURCETYPE): omitted resourcetype must return 201, 400, or 403, got {resp.get('status')!r}"
        )
    if after.get("collection_exists") is not False:
        violations.append(
            "RFC 5689 §3: rejected omitted-resourcetype MKCOL must not create the collection"
        )
    return violations


_EXTMKCOL_002_HANDLERS: dict[
    str,
    Callable[[dict[str, Any], dict[str, Any], dict[str, Any], PolicyConfig], list[str]],
] = {
    "create_collection_with_props": _check_create_collection,
    "create_collection_omitted_resourcetype": _check_omitted_resourcetype,
    "multiple_set_document_order": _check_create_collection,
}


def _check_collection_creation(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    op = example.operation or {}
    handler = _EXTMKCOL_002_HANDLERS.get(str(op.get("kind")))
    if handler is None:
        raise ValueError(
            f"Unknown extmkcol_collection_creation kind: {op.get('kind')!r}"
        )
    return handler(op, example.response or {}, example.after or {}, policy)


def _check_error_propstats(
    statuses: dict[str, Any],
    failing_prop: str,
    unaffected_props: list[str],
) -> list[str]:
    if not statuses:
        return [
            "RFC 5689 §5.2: DAV:mkcol-response must contain at least one DAV:propstat"
        ]
    violations: list[str] = []
    for prop, status in statuses.items():
        if isinstance(status, int) and 200 <= status < 300:
            violations.append(
                f"RFC 5689 §3: failed MKCOL must not report 2xx for {prop}, got {status!r}"
            )
    failing_status = statuses.get(failing_prop)
    if failing_status is None or not (400 <= failing_status < 500):
        violations.append(
            f"RFC 5689 §3: failing property {failing_prop} must have 4xx propstat, got {failing_status!r}"
        )
    for prop in unaffected_props:
        if statuses.get(prop) != 424:
            violations.append(
                f"RFC 5689 §3/§3.5: unaffected property {prop} must report 424 Failed Dependency, got {statuses.get(prop)!r}"
            )
    return violations


def _check_mkcol_error_response(
    resp: dict[str, Any],
    failing_prop: str,
    expected_condition: str | None,
    unaffected_props: list[str],
    after: dict[str, Any],
) -> list[str]:
    violations: list[str] = []
    if resp.get("content_type_is_xml") is not True:
        violations.append(
            "RFC 5689 §3: extended MKCOL property error response must have XML Content-Type"
        )
    if resp.get("root_tag") != _MKCOL_RESPONSE_TAG:
        violations.append(
            f"RFC 5689 §3/§5.2: property failure root must be {_MKCOL_RESPONSE_TAG}, got {resp.get('root_tag')!r}"
        )
    violations.extend(
        _check_error_propstats(
            resp.get("propstat_statuses", {}), failing_prop, unaffected_props
        )
    )
    if expected_condition and expected_condition not in resp.get(
        "failing_prop_errors", []
    ):
        violations.append(
            f"RFC 5689 §3/§3.3: failing property {failing_prop} must emit {expected_condition}"
        )
    if after.get("collection_exists") is not False:
        violations.append(
            "RFC 5689 §3: atomic rollback failure — collection must not be created"
        )
    return violations


def _check_property_failure_rollback(
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    _policy: PolicyConfig,
) -> list[str]:
    failing_prop = op.get("failing_prop")
    if not failing_prop:
        raise ValueError(
            "property_failure_atomic_rollback requires non-empty 'failing_prop'"
        )
    violations: list[str] = []
    status = resp.get("status")
    if status is None or not (400 <= status < 500):
        violations.append(
            f"RFC 5689 §3/§3.2: property failure must return non-207 4xx status, got {status!r}"
        )
    violations.extend(
        _check_mkcol_error_response(
            resp,
            str(failing_prop),
            op.get("expected_error_condition"),
            op.get("unaffected_props", []),
            after,
        )
    )
    return violations


def _check_invalid_resourcetype(
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") not in policy.caldav_precondition_statuses:
        violations.append(
            f"RFC 5689 §3.3: invalid resourcetype must return {sorted(policy.caldav_precondition_statuses)}, got {resp.get('status')!r}"
        )
    violations.extend(
        _check_mkcol_error_response(
            resp,
            _DAV_RESOURCETYPE_TAG,
            _VALID_RESOURCETYPE,
            op.get("unaffected_props", []),
            after,
        )
    )
    return violations


_EXTMKCOL_003_HANDLERS: dict[
    str,
    Callable[[dict[str, Any], dict[str, Any], dict[str, Any], PolicyConfig], list[str]],
] = {
    "property_failure_atomic_rollback": _check_property_failure_rollback,
    "invalid_resourcetype_precondition": _check_invalid_resourcetype,
}


def _check_atomicity_and_preconditions(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    op = example.operation or {}
    handler = _EXTMKCOL_003_HANDLERS.get(str(op.get("kind")))
    if handler is None:
        raise ValueError(
            f"Unknown extmkcol_atomicity_and_preconditions kind: {op.get('kind')!r}"
        )
    return handler(op, example.response or {}, example.after or {}, policy)


def _check_caldav_parity(example: InvariantExample, policy: PolicyConfig) -> list[str]:
    op = example.operation or {}
    if op.get("kind") != "create_calendar_collection":
        raise ValueError(f"Unknown extmkcol_caldav_parity kind: {op.get('kind')!r}")
    resp = example.response or {}
    after = example.after or {}
    violations: list[str] = []
    if resp.get("status") != 201:
        violations.append(
            f"RFC 5689 §4/§4.1: calendar creation via extended MKCOL must return 201 Created, got {resp.get('status')!r}"
        )
    violations.extend(_check_success_body(op, resp, policy))
    violations.extend(
        _check_created_state(
            [_DAV_COLLECTION_TAG, _CALDAV_CALENDAR_TAG],
            op.get("expected_props", {}),
            after,
        )
    )
    return violations


EXTMKCOL_PREDICATES: dict[str, InvariantPredicate] = {
    "extmkcol_discovery_and_request_validation": _check_discovery_and_request_validation,
    "extmkcol_collection_creation": _check_collection_creation,
    "extmkcol_atomicity_and_preconditions": _check_atomicity_and_preconditions,
    "extmkcol_caldav_parity": _check_caldav_parity,
}
