"""Clean-room RFC 7809 Time Zones by Reference predicates (`I-TZREF-001` .. `I-TZREF-002`)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    CalPropAllpropMode,
    PolicyConfig,
    TzrefDefaultResponseMode,
    TzrefUnknownTimezoneWriteMode,
)
from .common import InvariantPredicate

_CALENDAR_TIMEZONE_ID = "{urn:ietf:params:xml:ns:caldav}calendar-timezone-id"
_TIMEZONE_SERVICE_SET = "{urn:ietf:params:xml:ns:caldav}timezone-service-set"
_VALID_TIMEZONE = "{urn:ietf:params:xml:ns:caldav}valid-timezone"
_PRECOND_STATUSES = frozenset({403, 409, 412})
_WRITE_OK_STATUSES = frozenset({200, 201, 204})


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


def _check_response_timezones_f(
    standard: set[str], custom: set[str], returned: set[str]
) -> list[str]:
    violations: list[str] = []
    leaked = standard & returned
    if leaked:
        violations.append(
            f"RFC 7809 §3.1.3: CalDAV-Timezones: F must omit standard VTIMEZONEs {sorted(leaked)}"
        )
    missing_custom = custom - returned
    if missing_custom:
        violations.append(
            f"RFC 7809 §3.1.3: CalDAV-Timezones: F must retain non-standard VTIMEZONEs {sorted(missing_custom)}"
        )
    return violations


def _check_response_timezones_absent(
    standard: set[str],
    custom: set[str],
    returned: set[str],
    policy: PolicyConfig,
) -> list[str]:
    if (
        policy.tzref_default_response_mode
        == TzrefDefaultResponseMode.INCLUDE_BY_DEFAULT
    ):
        missing = (standard | custom) - returned
        return (
            [
                f"RFC 7809 §3.1.3: absent header under INCLUDE_BY_DEFAULT must include {sorted(missing)}"
            ]
            if missing
            else []
        )
    missing_custom = custom - returned
    return (
        [
            f"RFC 7809 §3.1.3: absent header under MAY_OMIT_STANDARD must retain non-standard VTIMEZONEs {sorted(missing_custom)}"
        ]
        if missing_custom
        else []
    )


def _check_response_timezones(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    if resp.get("status") not in (200, 207):
        return [
            f"RFC 7809 §3.1.3: response must be 200 or 207, got {resp.get('status')!r}"
        ]
    returned = set(resp.get("returned_vtimezone_tzids", []))
    standard = set(op.get("standard_tzids", []))
    custom = set(op.get("custom_tzids", []))
    header = op.get("header_value")
    if header == "F":
        return _check_response_timezones_f(standard, custom, returned)
    if header == "T":
        missing = (standard | custom) - returned
        return (
            [
                f"RFC 7809 §3.1.3: CalDAV-Timezones: T must include VTIMEZONEs for {sorted(missing)}"
            ]
            if missing
            else []
        )
    return _check_response_timezones_absent(standard, custom, returned, policy)


def check_tzref_response_timezones(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """Check RFC 7809 §3.1.3 / §7.1 CalDAV-Timezones request header behavior."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "response_timezones":
        return _check_response_timezones(op, resp, policy)
    if kind == "response_timezones_invalid_header":
        if resp.get("status") != 400:
            return [
                f"RFC 7809 §7.1: invalid CalDAV-Timezones header must return 400, got {resp.get('status')!r}"
            ]
        return []
    raise ValueError(f"Unknown tzref_response_timezones kind: {kind!r}")


def check_tzref_request_timezones(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """Check RFC 7809 §3.1.4 omitted standard VTIMEZONEs and non-standard TZ write policy."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "request_omit_standard_vtimezone":
        if resp.get("status") not in _WRITE_OK_STATUSES:
            return [
                f"RFC 7809 §3.1.4: PUT omitting standard VTIMEZONE must succeed, got {resp.get('status')!r}"
            ]
        return []
    if kind == "request_nonstandard_vtimezone":
        if (
            policy.tzref_unknown_timezone_write_mode
            == TzrefUnknownTimezoneWriteMode.PRESERVE_SUPPLIED
        ):
            if resp.get("status") not in _WRITE_OK_STATUSES:
                return [
                    f"RFC 7809 §3.1.4: PRESERVE_SUPPLIED must accept supplied VTIMEZONE, got {resp.get('status')!r}"
                ]
            return []
        violations: list[str] = []
        if resp.get("status") not in _PRECOND_STATUSES:
            violations.append(
                f"RFC 7809 §3.1.4: REJECT_UNKNOWN must return 403/409/412, got {resp.get('status')!r}"
            )
        if _VALID_TIMEZONE not in resp.get("error_conditions", []):
            violations.append(
                f"RFC 7809 §3.1.4: REJECT_UNKNOWN must emit {_VALID_TIMEZONE}"
            )
        return violations
    raise ValueError(f"Unknown tzref_request_timezones kind: {kind!r}")


def _check_options_capability(resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 200:
        violations.append(
            f"RFC 7809 §3.1.1: OPTIONS must return 200, got {resp.get('status')!r}"
        )
    if "calendar-no-timezone" not in resp.get("dav_tokens", []):
        violations.append(
            "RFC 7809 §3.1.1: OPTIONS DAV header must include 'calendar-no-timezone'"
        )
    return violations


def _check_timezone_service_set(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 7809 §5.1: PROPFIND must return 207, got {resp.get('status')!r}"
        )
    if not op.get("is_calendar_home"):
        if resp.get("prop_status") != 404:
            violations.append(
                f"RFC 7809 §5.1: timezone-service-set must be 404 off calendar home, got {resp.get('prop_status')!r}"
            )
        return violations
    if resp.get("prop_status") != 200:
        violations.append(
            f"RFC 7809 §5.1: timezone-service-set must be 200 on calendar home, got {resp.get('prop_status')!r}"
        )
    if sorted(resp.get("service_urls", [])) != sorted(op.get("expected_urls", [])):
        violations.append(
            f"RFC 7809 §5.1: service URLs {resp.get('service_urls')!r} != {op.get('expected_urls')!r}"
        )
    return violations


def _check_timezone_service_set_allprop(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 7809 §5.1: PROPFIND must return 207, got {resp.get('status')!r}"
        )
    if (
        op.get("bare_allprop")
        and policy.calprop_allprop_mode == CalPropAllpropMode.EXCLUDE
        and _TIMEZONE_SERVICE_SET in resp.get("returned_200_tags", [])
    ):
        violations.append(
            f"RFC 7809 §5.1: bare DAV:allprop must not return {_TIMEZONE_SERVICE_SET}"
        )
    return violations


def check_tzref_discovery_and_service_set(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """Check RFC 7809 §3.1.1 OPTIONS capability and §3.1.2/§5.1 CALDAV:timezone-service-set."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "options_capability":
        return _check_options_capability(resp)
    if kind == "timezone_service_set":
        return _check_timezone_service_set(op, resp)
    if kind == "timezone_service_set_allprop":
        return _check_timezone_service_set_allprop(op, resp, policy)
    raise ValueError(f"Unknown tzref_discovery_and_service_set kind: {kind!r}")


def _check_client_capability_and_read(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    violations: list[str] = []
    if resp.get("supported") != op.get("expected_supported"):
        violations.append(
            f"RFC 7809 §3.1.1: client capability {resp.get('supported')!r} != {op.get('expected_supported')!r}"
        )
    if resp.get("sent_header") != op.get("expected_header"):
        violations.append(
            f"RFC 7809 §4: client sent CalDAV-Timezones {resp.get('sent_header')!r} != {op.get('expected_header')!r}"
        )
    if op.get("expected_header") == "F" and resp.get("received_vtimezone_tzids"):
        violations.append(
            f"RFC 7809 §4: read with CalDAV-Timezones: F should omit standard VTIMEZONEs, got {resp.get('received_vtimezone_tzids')!r}"
        )
    if resp.get("resolved_utc_iso") != op.get("expected_utc_iso"):
        violations.append(
            f"RFC 7809 §4: resolved UTC {resp.get('resolved_utc_iso')!r} != {op.get('expected_utc_iso')!r}"
        )
    return violations


def _check_client_upload_stripping(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    violations: list[str] = []
    uploaded = set(resp.get("uploaded_vtimezone_tzids", []))
    leaked = set(op.get("standard_tzids", [])) & uploaded
    if leaked:
        violations.append(
            f"RFC 7809 §4: client upload failed to strip standard VTIMEZONEs {sorted(leaked)}"
        )
    missing_custom = set(op.get("custom_tzids", [])) - uploaded
    if missing_custom:
        violations.append(
            f"RFC 7809 §4: client upload dropped non-standard VTIMEZONEs {sorted(missing_custom)}"
        )
    if resp.get("rejected_valid_timezone") != op.get("expect_rejected"):
        violations.append(
            f"RFC 7809 §4: rejected_valid_timezone {resp.get('rejected_valid_timezone')!r} != {op.get('expect_rejected')!r}"
        )
    return violations


def _check_client_timezone_id_usage(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    violations: list[str] = []
    if resp.get("collection_tzid") != op.get("expected_tzid"):
        violations.append(
            f"RFC 7809 §4: collection TZID {resp.get('collection_tzid')!r} != {op.get('expected_tzid')!r}"
        )
    if sorted(resp.get("matched_hrefs", [])) != sorted(op.get("expected_hrefs", [])):
        violations.append(
            f"RFC 7809 §4: query matched hrefs {resp.get('matched_hrefs')!r} != {op.get('expected_hrefs')!r}"
        )
    return violations


def check_tzref_client_behavior(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """Check RFC 7809 §3.1.1 / §4 client capability check, read/write VTIMEZONE handling, and TZID usage."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "client_capability_and_read":
        return _check_client_capability_and_read(op, resp)
    if kind == "client_upload_stripping":
        return _check_client_upload_stripping(op, resp)
    if kind == "client_timezone_id_usage":
        return _check_client_timezone_id_usage(op, resp)
    raise ValueError(f"Unknown tzref_client_behavior kind: {kind!r}")


TZREF_PREDICATES: dict[str, InvariantPredicate] = {
    "tzref_calendar_timezone_id": check_tzref_calendar_timezone_id,
    "tzref_query_timezone_id": check_tzref_query_timezone_id,
    "tzref_response_timezones": check_tzref_response_timezones,
    "tzref_request_timezones": check_tzref_request_timezones,
    "tzref_discovery_and_service_set": check_tzref_discovery_and_service_set,
    "tzref_client_behavior": check_tzref_client_behavior,
}
