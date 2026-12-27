"""Clean-room RFC 4791 §9.6.5 `<CALDAV:expand>` invariant predicate (`I-QUERY-013`)."""

from __future__ import annotations

from datetime import UTC, date, datetime
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import ExpandValueDateMode, PolicyConfig
from .common import InvariantPredicate

_LIMIT_REJECTION_STATUSES = frozenset({403, 409, 507})


def _is_utc_datetime_token(value: object) -> bool:
    if not (isinstance(value, str) and len(value) == 16 and value.endswith("Z")):
        return False
    try:
        datetime.strptime(value, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    except ValueError:
        return False
    return True


def _is_date_token(value: object) -> bool:
    if not (isinstance(value, str) and len(value) == 8 and value.isdigit()):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _check_expand_recurrence_id(
    actual_rid: object, expected: dict[str, Any]
) -> list[str]:
    exp_rid = expected.get("recurrence_id")
    if not expected.get("is_recurring"):
        if actual_rid is not None:
            return [
                f"RFC 4791 §9.6.5: non-recurring component MUST omit RECURRENCE-ID, got {actual_rid!r}"
            ]
        return []
    if not expected.get("is_initial"):
        if actual_rid != exp_rid:
            return [
                f"RFC 4791 §9.6.5: non-initial recurring instance RECURRENCE-ID {actual_rid!r} != {exp_rid!r}"
            ]
        return []
    if actual_rid is not None and actual_rid != exp_rid:
        return [
            f"RFC 4791 §9.6.5: initial recurring instance RECURRENCE-ID {actual_rid!r} != {exp_rid!r}"
        ]
    return []


def _check_expand_value_date_flags(
    actual: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    if policy.expand_value_date_mode == ExpandValueDateMode.CONVERT_TO_UTC:
        if actual.get("has_value_date_param"):
            return [
                "RFC 4791 §9.6.5: expanded component MUST NOT retain VALUE=DATE parameter"
            ]
        return []
    violations: list[str] = []
    if actual.get("has_value_date_mismatch"):
        violations.append(
            "RFC 4791 §9.6.5: VALUE=DATE parameter MUST match DATE-valued temporal properties"
        )
    has_date_token = any(_is_date_token(tv) for tv in actual.get("temporal_values", []))
    has_vd_param = bool(actual.get("has_value_date_param"))
    if has_date_token and not has_vd_param:
        violations.append(
            "RFC 4791 §9.6.5: DATE-valued temporal property MUST declare VALUE=DATE"
        )
    if not has_date_token and has_vd_param:
        violations.append(
            "RFC 4791 §9.6.5: expanded UTC DATE-TIME component MUST NOT retain VALUE=DATE"
        )
    return violations


def _check_expand_instance_flags(
    actual: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    violations: list[str] = []
    if actual.get("forbidden_props"):
        violations.append(
            f"RFC 4791 §9.6.5: expanded component retains recurrence props {actual['forbidden_props']!r}"
        )
    if actual.get("has_tzid_param"):
        violations.append(
            "RFC 4791 §9.6.5: expanded component MUST NOT contain TZID parameters"
        )
    if actual.get("has_range_param"):
        violations.append(
            "RFC 4791 §9.6.5: expanded component MUST NOT contain RANGE parameter"
        )
    violations.extend(_check_expand_value_date_flags(actual, policy))
    return violations


def _check_expand_instance_match(
    actual: dict[str, Any], expected: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    violations = _check_expand_instance_flags(actual, policy)
    allow_date = (
        policy.expand_value_date_mode == ExpandValueDateMode.PRESERVE_VALUE_DATE
    )
    for tv in actual.get("temporal_values", []):
        if _is_utc_datetime_token(tv) or (allow_date and _is_date_token(tv)):
            continue
        violations.append(
            f"RFC 4791 §9.6.5: temporal value {tv!r} MUST be UTC DATE-TIME"
            + (" or DATE" if allow_date else "")
        )
    if (actual.get("comp"), actual.get("dtstart"), actual.get("summary")) != (
        expected.get("comp"),
        expected.get("dtstart"),
        expected.get("summary"),
    ):
        violations.append(
            f"RFC 4791 §9.6.5: expanded instance mismatch: {actual!r} vs {expected!r}"
        )
    violations.extend(
        _check_expand_recurrence_id(actual.get("recurrence_id"), expected)
    )
    return violations


def _expand_sort_key(item: dict[str, Any]) -> tuple[str, str, str, bool, str]:
    rid = item.get("recurrence_id")
    return (
        str(item.get("comp", "")),
        str(item.get("dtstart", "")),
        str(item.get("summary", "")),
        rid is not None,
        "" if rid is None else str(rid),
    )


def _check_temporal_expand(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    if resp.get("status") != 207:
        return [
            f"RFC 4791 §9.6.5: expected 207 Multi-Status, got {resp.get('status')!r}"
        ]
    violations: list[str] = []
    if resp.get("has_vtimezone") is not False:
        violations.append(
            "RFC 4791 §9.6.5: expanded VCALENDAR MUST NOT contain VTIMEZONE components"
        )
    actual_comps = resp.get("components")
    expected_comps = op.get("expected_instances")
    if not isinstance(actual_comps, list) or not isinstance(expected_comps, list):
        raise ValueError("expand components and expected_instances must be lists")
    if len(actual_comps) != len(expected_comps):
        return [
            *violations,
            f"RFC 4791 §9.6.5: expected {len(expected_comps)} instances, got {len(actual_comps)}",
        ]
    for actual, expected in zip(
        sorted(actual_comps, key=_expand_sort_key),
        sorted(expected_comps, key=_expand_sort_key),
        strict=True,
    ):
        violations.extend(_check_expand_instance_match(actual, expected, policy))
    return violations


def _check_temporal_invalid(resp: dict[str, Any]) -> list[str]:
    if resp.get("status") != 400:
        return [
            f"RFC 4791 §9.6.5–§9.6.7: invalid temporal bounds must return 400, got {resp.get('status')!r}"
        ]
    return []


def _check_temporal_expansion_limit(resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("status") not in _LIMIT_REJECTION_STATUSES:
        violations.append(
            f"RFC 4791 §7.8/§11: excessive expansion must return 403, 409, or 507, got {resp.get('status')!r}"
        )
    if "{DAV:}number-of-matches-within-limits" not in (
        resp.get("error_conditions") or []
    ):
        violations.append(
            "RFC 4791 §7.8: rejection must include <DAV:number-of-matches-within-limits/>"
        )
    return violations


def _check_query_calendar_data_expand(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-QUERY-013: CALDAV:expand, temporal bound validation, and instance count limits."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "expand":
        return _check_temporal_expand(op, resp, policy)
    if kind == "invalid_temporal":
        return _check_temporal_invalid(resp)
    if kind == "expansion_limit":
        return _check_temporal_expansion_limit(resp)
    raise ValueError(f"Unknown I-QUERY-013 operation kind: {kind!r}")


QUERY_EXPAND_PREDICATES: dict[str, InvariantPredicate] = {
    "query_calendar_data_expand": _check_query_calendar_data_expand,
}
