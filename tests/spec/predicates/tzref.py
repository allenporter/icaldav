"""Clean-room RFC 7809 Time Zones by Reference predicates (`I-TZREF-001` .. `I-TZREF-002`)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import CalPropAllpropMode, PolicyConfig
from .common import InvariantPredicate

_CALENDAR_TIMEZONE_ID = "{urn:ietf:params:xml:ns:caldav}calendar-timezone-id"
_VALID_TIMEZONE = "{urn:ietf:params:xml:ns:caldav}valid-timezone"
_PRECOND_STATUSES = frozenset({403, 409, 412})


def _check_timezone_id_removed(resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("tzid_prop_status") != 404:
        violations.append(
            f"RFC 7809 §3.1.5: removed calendar-timezone-id must be 404, got {resp.get('tzid_prop_status')!r}"
        )
    if resp.get("tz_prop_status") != 404:
        violations.append(
            f"RFC 7809 §3.1.5: removed calendar-timezone must be 404, got {resp.get('tz_prop_status')!r}"
        )
    return violations


def _check_timezone_id_present(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    if "expected_tzid" not in op:
        raise ValueError("Test specification missing required 'expected_tzid'")
    expected = op["expected_tzid"]
    violations: list[str] = []
    if resp.get("tzid_prop_status") != 200:
        violations.append(
            f"RFC 7809 §3.1.5: calendar-timezone-id propstat must be 200, got {resp.get('tzid_prop_status')!r}"
        )
    if resp.get("tz_prop_status") != 200:
        violations.append(
            f"RFC 7809 §3.1.5: calendar-timezone propstat must be 200, got {resp.get('tz_prop_status')!r}"
        )
    if violations:
        return violations
    if resp.get("tzid_has_child_elements"):
        violations.append(
            "RFC 7809 §5.2: CALDAV:calendar-timezone-id must be #PCDATA-only"
        )
    if resp.get("tzid_text") != expected:
        violations.append(
            f"RFC 7809 §3.1.5: calendar-timezone-id {resp.get('tzid_text')!r} != {expected!r}"
        )
    if resp.get("tz_vtimezone_tzid") != expected:
        violations.append(
            f"RFC 7809 §3.1.5: calendar-timezone VTIMEZONE TZID {resp.get('tz_vtimezone_tzid')!r} != {expected!r}"
        )
    return violations


def _check_timezone_id_sync(
    op: dict[str, Any],
    resp: dict[str, Any],
    _after: dict[str, Any],
    _policy: PolicyConfig,
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 7809 §3.1.5: PROPFIND must return 207 Multi-Status, got {resp.get('status')!r}"
        )
    if op.get("removed"):
        violations.extend(_check_timezone_id_removed(resp))
    else:
        violations.extend(_check_timezone_id_present(op, resp))
    return violations


def _check_timezone_id_invalid(
    _op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    _policy: PolicyConfig,
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 7809 §3.1.5: rejected property update must return 207 Multi-Status, got {resp.get('status')!r}"
        )
    if resp.get("prop_status") not in _PRECOND_STATUSES:
        violations.append(
            f"RFC 7809 §3.1.5: unknown calendar-timezone-id propstat must be 403/409/412, got {resp.get('prop_status')!r}"
        )
    if _VALID_TIMEZONE not in resp.get("error_conditions", []):
        violations.append(
            f"RFC 7809 §3.1.5: unknown calendar-timezone-id must emit {_VALID_TIMEZONE}"
        )
    if after.get("unchanged") is not True:
        violations.append(
            "RFC 7809 §3.1.5: rejected calendar-timezone-id update must leave prior timezone unchanged"
        )
    return violations


def _check_timezone_id_allprop(
    op: dict[str, Any],
    resp: dict[str, Any],
    _after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 7809 §5.2: PROPFIND must return 207 Multi-Status, got {resp.get('status')!r}"
        )
    returned = set(resp.get("returned_200_tags", []))
    if op.get("bare_allprop"):
        if (
            policy.calprop_allprop_mode == CalPropAllpropMode.EXCLUDE
            and _CALENDAR_TIMEZONE_ID in returned
        ):
            violations.append(
                f"RFC 7809 §5.2: bare DAV:allprop must not return {_CALENDAR_TIMEZONE_ID}"
            )
    elif _CALENDAR_TIMEZONE_ID not in returned:
        violations.append(
            f"RFC 7809 §5.2: explicit DAV:include must return {_CALENDAR_TIMEZONE_ID}"
        )
    return violations


_TZID_PROP_HANDLERS: dict[
    str,
    Callable[[dict[str, Any], dict[str, Any], dict[str, Any], PolicyConfig], list[str]],
] = {
    "timezone_id_sync": _check_timezone_id_sync,
    "timezone_id_invalid": _check_timezone_id_invalid,
    "timezone_id_allprop": _check_timezone_id_allprop,
}


def check_tzref_calendar_timezone_id(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """Check RFC 7809 §3.1.5 / §5.2 CALDAV:calendar-timezone-id sync, allprop, and validation."""
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    kind = op.get("kind")
    handler = _TZID_PROP_HANDLERS.get(kind) if isinstance(kind, str) else None
    if handler is None:
        raise ValueError(f"Unknown tzref_calendar_timezone_id kind: {kind!r}")
    return handler(op, resp, after, policy)


def _check_query_timezone_id(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    if "expected_hrefs" not in op:
        raise ValueError("Test specification missing required 'expected_hrefs'")
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 7809 §3.1.6: calendar-query with valid timezone-id must return 207, got {resp.get('status')!r}"
        )
        return violations
    if sorted(resp.get("matched_hrefs", [])) != sorted(op["expected_hrefs"]):
        violations.append(
            f"RFC 7809 §3.1.6: matched hrefs {resp.get('matched_hrefs')!r} != {op['expected_hrefs']!r}"
        )
    return violations


def _check_query_timezone_id_invalid(
    _op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") not in _PRECOND_STATUSES:
        violations.append(
            f"RFC 7809 §3.1.6: unknown CALDAV:timezone-id must return 403/409/412, got {resp.get('status')!r}"
        )
    if _VALID_TIMEZONE not in resp.get("error_conditions", []):
        violations.append(
            f"RFC 7809 §3.1.6: unknown CALDAV:timezone-id must emit {_VALID_TIMEZONE}"
        )
    return violations


def _check_query_timezone_mutual_exclusion(
    _op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    if resp.get("status") != 400:
        return [
            f"RFC 7809 §6.1: calendar-query with both timezone and timezone-id must return 400, got {resp.get('status')!r}"
        ]
    return []


_QUERY_TZID_HANDLERS: dict[
    str, Callable[[dict[str, Any], dict[str, Any]], list[str]]
] = {
    "query_timezone_id": _check_query_timezone_id,
    "query_timezone_id_invalid": _check_query_timezone_id_invalid,
    "query_timezone_mutual_exclusion": _check_query_timezone_mutual_exclusion,
}


def check_tzref_query_timezone_id(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """Check RFC 7809 §3.1.6 / §6.1 / §6.2 CALDAV:timezone-id in calendar-query REPORT."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    handler = _QUERY_TZID_HANDLERS.get(kind) if isinstance(kind, str) else None
    if handler is None:
        raise ValueError(f"Unknown tzref_query_timezone_id kind: {kind!r}")
    return handler(op, resp)


TZREF_PREDICATES: dict[str, InvariantPredicate] = {
    "tzref_calendar_timezone_id": check_tzref_calendar_timezone_id,
    "tzref_query_timezone_id": check_tzref_query_timezone_id,
}
