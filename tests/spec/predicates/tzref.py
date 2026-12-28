"""Clean-room invariant predicates for RFC 7809 (`I-TZREF-001`..`I-TZREF-003`)."""

from __future__ import annotations

from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import PolicyConfig
from .common import InvariantPredicate


def _check_options_no_tz(resp: dict[str, Any]) -> list[str]:
    status = resp.get("status")
    if status != 200:
        return [f"RFC 7809 §3.1.1: expected OPTIONS 200, got {status}"]
    tokens = {str(t).strip().lower() for t in resp.get("dav_tokens", [])}
    if "calendar-no-timezone" not in tokens:
        return [
            f"RFC 7809 §3.1.1: DAV header missing 'calendar-no-timezone', got {sorted(tokens)}"
        ]
    return []


def _check_timezone_service_set(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    status = resp.get("status")
    if status != 207:
        return [f"RFC 7809 §5.1: expected PROPFIND 207, got {status}"]
    if resp.get("hrefs") != op.get("expected_hrefs"):
        return [
            f"RFC 7809 §5.1: expected hrefs {op.get('expected_hrefs')}, got {resp.get('hrefs')}"
        ]
    if resp.get("in_allprop") is True:
        return [
            "RFC 7809 §5.1: CALDAV:timezone-service-set must not be returned by DAV:allprop"
        ]
    return []


def _check_calendar_timezone_id_sync(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    status = resp.get("status")
    if status != 207:
        return [f"RFC 7809 §3.1.5: expected PROPFIND 207, got {status}"]
    expected_tzid = op.get("expected_tzid")
    if resp.get("tzid") != expected_tzid:
        return [
            f"RFC 7809 §3.1.5: expected TZID {expected_tzid!r}, got {resp.get('tzid')!r}"
        ]
    expect_vtz = expected_tzid is not None
    if bool(resp.get("has_vtimezone")) is not expect_vtz:
        return [
            f"RFC 7809 §3.1.5: expected has_vtimezone={expect_vtz}, got {resp.get('has_vtimezone')}"
        ]
    return []


def _check_tzref_discovery_and_properties(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    del policy
    op: dict[str, Any] = example.operation or {}
    resp: dict[str, Any] = example.response or {}
    kind = op.get("kind")

    if kind == "options_calendar_no_timezone":
        return _check_options_no_tz(resp)
    if kind == "timezone_service_set":
        return _check_timezone_service_set(op, resp)
    if kind == "calendar_timezone_id_sync":
        return _check_calendar_timezone_id_sync(op, resp)

    status = resp.get("status")
    if status not in (207, 403, 409):
        return [f"RFC 7809 §3.1.5: expected 207/403/409, got {status}"]
    if not resp.get("has_valid_timezone_error"):
        return [
            "RFC 7809 §3.1.5: unknown calendar-timezone-id must fail with CALDAV:valid-timezone"
        ]
    return []


def _check_response_timezones_false(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    status = resp.get("status")
    if status not in (200, 207):
        return [f"RFC 7809 §3.1.3: expected 200/207, got {status}"]
    if resp.get("has_standard_vtimezone"):
        return [
            "RFC 7809 §3.1.3: CalDAV-Timezones: F response must omit standard VTIMEZONE"
        ]
    if op.get("expect_custom_vtimezone") and not resp.get("has_custom_vtimezone"):
        return [
            "RFC 7809 §3.1.3: CalDAV-Timezones: F response must retain nonstandard VTIMEZONE"
        ]
    return []


def _check_tzref_request_and_response_timezones(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    del policy
    op: dict[str, Any] = example.operation or {}
    resp: dict[str, Any] = example.response or {}
    kind = op.get("kind")
    status = resp.get("status")

    if kind == "put_standard_without_vtimezone":
        if status not in (201, 204):
            return [f"RFC 7809 §3.1.4: expected PUT 201/204, got {status}"]
        return []
    if kind == "response_timezones_true":
        if status not in (200, 207):
            return [f"RFC 7809 §3.1.3: expected 200/207, got {status}"]
        if not resp.get("has_standard_vtimezone"):
            return [
                "RFC 7809 §3.1.3: CalDAV-Timezones: T response must include standard VTIMEZONE"
            ]
        return []
    if kind == "response_timezones_false":
        return _check_response_timezones_false(op, resp)
    if status != 400:
        return [
            f"RFC 7809 §7.1: invalid CalDAV-Timezones header must return 400, got {status}"
        ]
    return []


def _check_tzref_calendar_query_timezone_id(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    del policy
    op: dict[str, Any] = example.operation or {}
    resp: dict[str, Any] = example.response or {}
    kind = op.get("kind")
    status = resp.get("status")

    if kind == "query_timezone_id_match":
        if status != 207:
            return [f"RFC 7809 §3.1.6: expected REPORT 207, got {status}"]
        if sorted(resp.get("matched_uids", [])) != sorted(op.get("expected_uids", [])):
            return [
                f"RFC 7809 §3.1.6: expected UIDs {op.get('expected_uids')}, got {resp.get('matched_uids')}"
            ]
        return []

    if kind == "query_timezone_id_invalid":
        if status not in (403, 409):
            return [f"RFC 7809 §3.1.6: expected 403/409, got {status}"]
        if not resp.get("has_valid_timezone_error"):
            return [
                "RFC 7809 §3.1.6: unknown CALDAV:timezone-id must fail with CALDAV:valid-timezone"
            ]
        return []

    if status != 400:
        return [
            f"RFC 7809 §6.1: mutually exclusive timezone and timezone-id must return 400, got {status}"
        ]
    return []


TZREF_PREDICATES: dict[str, InvariantPredicate] = {
    "tzref_discovery_and_properties": _check_tzref_discovery_and_properties,
    "tzref_request_and_response_timezones": _check_tzref_request_and_response_timezones,
    "tzref_calendar_query_timezone_id": _check_tzref_calendar_query_timezone_id,
}
