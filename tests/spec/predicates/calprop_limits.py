"""Clean-room CalDAV optional calendar limit predicates (`I-CALPROP-006`)."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import PolicyConfig
from .calprop import (
    _check_allprop_exclusion,
    _check_protected_property_rejection,
    _check_write_precondition,
    _dispatch_calprop,
    _KindHandler,
)
from .common import InvariantPredicate

_UTC_DATETIME_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z")
_VALID_VALUE_KINDS = frozenset({"utc_datetime", "positive_int"})


def _is_valid_limit_value(raw: Any, value_kind: str) -> bool:
    if not isinstance(raw, str):
        return False
    if value_kind == "positive_int":
        return raw.isascii() and raw.isdigit() and int(raw) > 0
    if not _UTC_DATETIME_RE.fullmatch(raw):
        return False
    try:
        datetime.strptime(raw, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    except ValueError:
        return False
    return True


def _check_limit_prop(
    op: dict[str, Any],
    resp: dict[str, Any],
    _after: dict[str, Any],
    _policy: PolicyConfig,
) -> list[str]:
    is_cal = op.get("is_calendar")
    value_kind = op.get("value_kind")
    if not isinstance(is_cal, bool) or value_kind not in _VALID_VALUE_KINDS:
        raise ValueError(
            "Test specification must provide boolean 'is_calendar' and value_kind in {'utc_datetime', 'positive_int'}"
        )
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 4791 §5.2.6–§5.2.9: PROPFIND must return 207 Multi-Status, got {resp.get('status')!r}"
        )
    if not is_cal:
        if resp.get("prop_status") != 404:
            violations.append(
                f"RFC 4791 §5.2.6–§5.2.9: limit property on non-calendar must be 404, got {resp.get('prop_status')!r}"
            )
        return violations
    if resp.get("prop_status") != 200:
        violations.append(
            f"RFC 4791 §5.2.6–§5.2.9: configured limit property on calendar must be 200, got {resp.get('prop_status')!r}"
        )
        return violations
    raw = resp.get("raw_value")
    if not _is_valid_limit_value(raw, str(value_kind)):
        violations.append(
            f"RFC 4791 §5.2.6–§5.2.9: invalid {value_kind} limit value {raw!r}"
        )
    elif "expected_value" in op and raw != op["expected_value"]:
        violations.append(
            f"RFC 4791 §5.2.6–§5.2.9: limit value {raw!r} != expected {op['expected_value']!r}"
        )
    return violations


_CALPROP_006_HANDLERS: dict[str, _KindHandler] = {
    "limit_prop": _check_limit_prop,
    "allprop_exclusion": _check_allprop_exclusion,
    "protected_property_rejection": _check_protected_property_rejection,
    "write_precondition": _check_write_precondition,
}


def check_calprop_calendar_limits(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-CALPROP-006: RFC 4791 §5.2.6–§5.2.9 & §5.3.2.1 optional calendar limits."""
    return _dispatch_calprop(
        "calprop_calendar_limits", _CALPROP_006_HANDLERS, example, policy
    )


CALPROP_LIMITS_PREDICATES: dict[str, InvariantPredicate] = {
    "calprop_calendar_limits": check_calprop_calendar_limits,
}
