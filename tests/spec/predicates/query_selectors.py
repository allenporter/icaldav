"""Clean-room predicates for REPORT selectors, `DAV:href+`, and `calendar-data` attrs (`I-QUERY-017`, `I-QUERY-018`)."""

from __future__ import annotations

from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import PolicyConfig
from .common import InvariantPredicate


def _check_allprop_or_propname_entry(
    entry: dict[str, Any],
    forbidden: set[str],
    expect_empty_values: bool,
    found_hrefs: list[str],
    missing_hrefs: list[str],
) -> list[str]:
    href = entry.get("href")
    if entry.get("direct_statuses"):
        missing_hrefs.append(str(href))
        if not any("404" in str(s) for s in entry["direct_statuses"]):
            return [
                f"RFC 4791 §7.9: missing href {href!r} must report 404, got {entry['direct_statuses']!r}"
            ]
        return []
    found_hrefs.append(str(href))
    ok_props = entry.get("ok_props") or {}
    violations: list[str] = []
    if "{DAV:}getetag" not in ok_props:
        violations.append(
            f"RFC 4791 §9.5/§9.10: {href!r} missing DAV:getetag in 200 propstat"
        )
    if "{urn:ietf:params:xml:ns:caldav}calendar-data" in ok_props:
        violations.append(
            f"RFC 4791 §9.6: {href!r} must not return CALDAV:calendar-data for allprop/propname"
        )
    if expect_empty_values:
        non_empty = sorted(k for k, v in ok_props.items() if v)
        if non_empty:
            violations.append(
                f"RFC 4791 §9.5/§9.10: DAV:propname on {href!r} leaked values for {non_empty!r}"
            )
    leaked = sorted(forbidden & set(ok_props))
    if leaked:
        violations.append(
            f"RFC 4791 §9.5/§9.10: {href!r} leaked unexpected property tag(s) {leaked!r}"
        )
    return violations


def _check_query_report_prop_selectors_and_hrefs(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-QUERY-017: DAV:allprop/DAV:propname selectors and non-empty DAV:href+ on query/multiget."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "invalid_selector_or_empty_hrefs":
        if resp.get("status") != 400:
            return [
                f"RFC 4791 §9.5/§9.10: invalid prop selector or empty DAV:href list must return 400, got {resp.get('status')!r}"
            ]
        return []
    if kind == "allprop_or_propname":
        if resp.get("status") != 207:
            return [
                f"RFC 4791 §9.5/§9.10: DAV:allprop/DAV:propname REPORT must return 207, got {resp.get('status')!r}"
            ]
        found_hrefs: list[str] = []
        missing_hrefs: list[str] = []
        forbidden = set(op.get("forbidden_tags") or [])
        expect_empty = bool(op.get("expect_empty_values"))
        violations: list[str] = []
        for entry in resp["entries"]:
            violations.extend(
                _check_allprop_or_propname_entry(
                    entry, forbidden, expect_empty, found_hrefs, missing_hrefs
                )
            )
        if found_hrefs != (op.get("expected_found_hrefs") or []):
            violations.append(
                f"RFC 4791 §9.5/§9.10: found hrefs {found_hrefs!r} != expected {op.get('expected_found_hrefs')!r}"
            )
        if missing_hrefs != (op.get("expected_missing_hrefs") or []):
            violations.append(
                f"RFC 4791 §7.9: missing hrefs {missing_hrefs!r} != expected {op.get('expected_missing_hrefs')!r}"
            )
        return violations
    raise ValueError(f"Unknown I-QUERY-017 operation kind: {kind!r}")


def _check_query_supported_calendar_data_attrs(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-QUERY-018: CALDAV:calendar-data content-type/version precondition on REPORT requests."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    status = resp.get("status")
    if kind == "supported_attrs":
        if status != 207:
            return [
                f"RFC 4791 §7.8/§7.9: supported calendar-data attributes must return 207, got {status!r}"
            ]
        return []
    if kind == "unsupported_attrs":
        violations: list[str] = []
        if status not in (403, 409):
            violations.append(
                f"RFC 4791 §7.8/§7.9: unsupported calendar-data attributes must return 403/409, got {status!r}"
            )
        if (
            resp.get("error_tag")
            != "{urn:ietf:params:xml:ns:caldav}supported-calendar-data"
        ):
            violations.append(
                f"RFC 4791 §7.8/§7.9: expected CALDAV:supported-calendar-data error, got {resp.get('error_tag')!r}"
            )
        return violations
    raise ValueError(f"Unknown I-QUERY-018 operation kind: {kind!r}")


QUERY_SELECTORS_PREDICATES: dict[str, InvariantPredicate] = {
    "query_report_prop_selectors_and_hrefs": _check_query_report_prop_selectors_and_hrefs,
    "query_supported_calendar_data_attrs": _check_query_supported_calendar_data_attrs,
}
