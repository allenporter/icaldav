"""CalDAV query and multiget invariant predicates (`I-QUERY-001` .. `I-QUERY-011`)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    AclDeniedExistenceMode,
    CalPropAllpropMode,
    MultigetOutOfScopeMode,
    NonStandardFilterSupportMode,
    OrdinaryCollectionReportMode,
    PolicyConfig,
)
from .common import (
    InvariantPredicate,
    check_dav_error_body,
    is_http_status_code,
    is_strong_etag,
)

_DAV_GETETAG_TAG = "{DAV:}getetag"
_CALDAV_DATA_TAG = "{urn:ietf:params:xml:ns:caldav}calendar-data"
_DAV_SYNC_COLLECTION_TAG = "{DAV:}sync-collection"
_DAV_PRINCIPAL_SEARCH_TAG = "{DAV:}principal-property-search"
_DAV_EXPAND_PROPERTY_TAG = "{DAV:}expand-property"
_DAV_SUPPORTED_REPORT_TAG = "{DAV:}supported-report"
_DAV_CANNOT_MODIFY_PROTECTED_TAG = "{DAV:}cannot-modify-protected-property"
_REQUIRED_COLLATIONS = frozenset({"i;ascii-casemap", "i;octet"})
_CALDAV_QUERY_TAG = "{urn:ietf:params:xml:ns:caldav}calendar-query"
_CALDAV_MULTIGET_TAG = "{urn:ietf:params:xml:ns:caldav}calendar-multiget"
_CALDAV_FREE_BUSY_TAG = "{urn:ietf:params:xml:ns:caldav}free-busy-query"
_CALDAV_SUPPORTED_FILTER_TAG = "{urn:ietf:params:xml:ns:caldav}supported-filter"
_CALDAV_VALID_FILTER_TAG = "{urn:ietf:params:xml:ns:caldav}valid-filter"
_CALDAV_SUPPORTED_COLLATION_TAG = "{urn:ietf:params:xml:ns:caldav}supported-collation"
_CALDAV_VALID_CALENDAR_DATA_TAG = "{urn:ietf:params:xml:ns:caldav}valid-calendar-data"


def _validate_multiget_prop_values(
    href: str, ok_props: dict[str, Any], expected_values: dict[str, str] | None
) -> list[str]:
    violations: list[str] = []
    if _DAV_GETETAG_TAG in ok_props and not is_strong_etag(ok_props[_DAV_GETETAG_TAG]):
        violations.append(
            f"Multiget {href!r} DAV:getetag must be a strong ETag, got {ok_props[_DAV_GETETAG_TAG]!r}"
        )
    if _CALDAV_DATA_TAG in ok_props:
        cal_val = ok_props[_CALDAV_DATA_TAG]
        if not isinstance(cal_val, str) or not cal_val.strip():
            violations.append(
                f"Multiget {href!r} CALDAV:calendar-data must be non-empty, got {cal_val!r}"
            )
    if expected_values is not None:
        for tag, exp_val in expected_values.items():
            if ok_props.get(tag) != exp_val:
                violations.append(
                    f"Multiget {href!r} {tag} value {ok_props.get(tag)!r} != expected {exp_val!r}"
                )
    return violations


def _validate_multiget_ok_entry(
    entry: object,
    expected_props: set[str],
    expected_by_href: dict[str, dict[str, str]],
) -> tuple[str | None, list[str]]:
    if not isinstance(entry, dict):
        return None, [f"Multiget entry must be dict, got {type(entry).__name__}"]
    href = entry.get("href")
    if not isinstance(href, str) or not href:
        return None, [f"Multiget entry missing href: {entry!r}"]
    violations: list[str] = []
    direct_statuses = entry.get("direct_statuses", [])
    if not isinstance(direct_statuses, list) or direct_statuses:
        violations.append(
            f"Successful multiget entry {href!r} must not have direct status: {direct_statuses!r}"
        )
    non_200 = entry.get("non_200_propstat_count", 0)
    if isinstance(non_200, bool) or not isinstance(non_200, int) or non_200 != 0:
        violations.append(
            f"Successful multiget entry {href!r} must have 0 non-200 propstats, got {non_200!r}"
        )
    ok_props = entry.get("ok_props")
    if not isinstance(ok_props, dict):
        violations.append(f"Multiget entry {href!r} ok_props must be dict")
        return href, violations
    if set(ok_props) != expected_props:
        violations.append(
            f"Multiget entry {href!r} returned props {sorted(ok_props)!r} != requested {sorted(expected_props)!r}"
        )
    violations.extend(
        _validate_multiget_prop_values(href, ok_props, expected_by_href.get(href))
    )
    return href, violations


def _check_query_multiget_depth_and_prop_projection(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-QUERY-001: calendar-multiget returns 207 with exact requested hrefs, props, and values."""
    op = ex.operation or {}
    resp = ex.response or {}
    req_hrefs = op.get("requested_hrefs")
    req_props = op.get("requested_props")
    entries = resp.get("entries")
    if (
        not isinstance(req_hrefs, list)
        or not isinstance(req_props, list)
        or not isinstance(entries, list)
        or not all(isinstance(h, str) for h in req_hrefs)
        or not all(isinstance(p, str) for p in req_props)
    ):
        return [
            "operation.requested_hrefs (list[str]), operation.requested_props (list[str]), and response.entries (list) are required"
        ]

    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected HTTP 207 Multi-Status, got {resp.get('status')!r}")

    expected_by_href = op.get("expected_values") or {}
    got_hrefs: list[str] = []
    expected_props = set(req_props)
    for entry in entries:
        href, errs = _validate_multiget_ok_entry(
            entry, expected_props, expected_by_href
        )
        violations.extend(errs)
        if href is not None:
            got_hrefs.append(href)

    if len(got_hrefs) != len(set(got_hrefs)):
        violations.append(f"Duplicate hrefs in multiget response: {got_hrefs!r}")
    if set(got_hrefs) != set(req_hrefs):
        violations.append(
            f"Multiget hrefs {sorted(set(got_hrefs))!r} != requested {sorted(set(req_hrefs))!r}"
        )
    return violations


def _expected_multiget_error_codes(
    href: str, missing_set: set[str], out_of_scope_set: set[str], policy: PolicyConfig
) -> tuple[str, ...] | None:
    if href in missing_set:
        return ("404",)
    if href in out_of_scope_set:
        if policy.multiget_out_of_scope_mode == MultigetOutOfScopeMode.RETURN_403:
            return ("403",)
        if (
            policy.multiget_out_of_scope_mode
            == MultigetOutOfScopeMode.MAY_REJECT_TOP_LEVEL
        ):
            return ("403", "404")
        return ("404",)
    return None


def _check_multiget_error_shape(
    href: str,
    expected_codes: tuple[str, ...],
    propstat_count: int,
    direct_statuses: list[Any],
) -> list[str]:
    if propstat_count != 0:
        return [
            f"Error entry {href!r} MUST have zero DAV:propstat, got {propstat_count!r}"
        ]
    if len(direct_statuses) != 1 or not any(
        is_http_status_code(direct_statuses[0], code) for code in expected_codes
    ):
        return [
            f"Error entry {href!r} expected single direct HTTP {expected_codes!r} DAV:status, "
            f"got {direct_statuses!r}"
        ]
    return []


def _validate_multiget_scoping_entry(
    entry: object,
    valid_set: set[str],
    missing_set: set[str],
    out_of_scope_set: set[str],
    policy: PolicyConfig,
) -> tuple[str | None, list[str]]:
    if not isinstance(entry, dict):
        return None, [f"Multiget entry must be dict, got {type(entry).__name__}"]
    href = entry.get("href")
    if not isinstance(href, str) or not href:
        return None, [f"Multiget entry missing href: {entry!r}"]

    propstat_count = entry.get("propstat_count", 0)
    direct_statuses = entry.get("direct_statuses", [])
    if isinstance(propstat_count, bool) or not isinstance(propstat_count, int):
        return href, [f"propstat_count must be int, got {propstat_count!r}"]
    if not isinstance(direct_statuses, list):
        return href, [f"direct_statuses must be list, got {direct_statuses!r}"]

    if href in valid_set:
        if propstat_count < 1 or direct_statuses:
            return href, [
                f"Valid in-scope entry {href!r} must have >=1 propstat and no direct status"
            ]
        return href, []

    expected_codes = _expected_multiget_error_codes(
        href, missing_set, out_of_scope_set, policy
    )
    if expected_codes is None:
        return href, [f"Unexpected href {href!r} in multiget response"]
    return href, _check_multiget_error_shape(
        href, expected_codes, propstat_count, direct_statuses
    )


def _check_query_multiget_scoping_and_error_format(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-QUERY-002: missing/out-of-scope multiget hrefs return direct 404/403 status (no propstat)."""
    op = ex.operation or {}
    resp = ex.response or {}
    valid = op.get("valid_hrefs", [])
    missing = op.get("missing_hrefs")
    out_of_scope = op.get("out_of_scope_hrefs")
    entries = resp.get("entries")
    if (
        not isinstance(valid, list)
        or not isinstance(missing, list)
        or not isinstance(out_of_scope, list)
        or not isinstance(entries, list)
    ):
        return [
            "operation.valid_hrefs, missing_hrefs, out_of_scope_hrefs, and response.entries must be lists"
        ]

    if (
        out_of_scope
        and policy.multiget_out_of_scope_mode
        == MultigetOutOfScopeMode.MAY_REJECT_TOP_LEVEL
        and resp.get("status") in (400, 403)
    ):
        return []

    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected HTTP 207 Multi-Status, got {resp.get('status')!r}")

    valid_set = set(valid)
    missing_set = set(missing)
    out_of_scope_set = set(out_of_scope)
    expected_all = valid_set | missing_set | out_of_scope_set
    seen: list[str] = []
    for entry in entries:
        href, errs = _validate_multiget_scoping_entry(
            entry, valid_set, missing_set, out_of_scope_set, policy
        )
        violations.extend(errs)
        if href is not None:
            seen.append(href)

    if len(seen) != len(set(seen)):
        violations.append(f"Duplicate hrefs in multiget response: {seen!r}")
    if set(seen) != expected_all:
        violations.append(
            f"Multiget hrefs {sorted(set(seen))!r} != expected {sorted(expected_all)!r}"
        )
    return violations


def _check_207_href_set(
    resp: dict[str, Any], expected_hrefs: list[str], label: str
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"{label}: expected HTTP 207 Multi-Status, got {resp.get('status')!r}"
        )
    matched = resp.get("matched_hrefs")
    if not isinstance(matched, list) or not all(isinstance(h, str) for h in matched):
        return violations + [f"{label}: response.matched_hrefs must be list[str]"]
    if len(matched) != len(set(matched)):
        violations.append(f"{label}: duplicate hrefs returned: {matched!r}")
    if set(matched) != set(expected_hrefs):
        violations.append(
            f"{label}: matched {sorted(set(matched))!r} != expected {sorted(set(expected_hrefs))!r}"
        )
    return violations


def _dispatch_query_kind(
    inv_id: str,
    handlers: dict[str, Callable[[], list[str]]],
    kind: object,
) -> list[str]:
    handler = handlers.get(kind) if isinstance(kind, str) else None
    if handler is None:
        return [f"Unknown {inv_id} operation kind: {kind!r}"]
    return handler()


def _check_query_calendar_depth_and_filters(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-QUERY-003: calendar-query Depth:0 collection scoping, comp-filter, and prop-filter."""
    op = ex.operation or {}
    resp = ex.response or {}

    def _filter_match() -> list[str]:
        expected = op.get("expected_hrefs")
        if not isinstance(expected, list):
            return ["operation.expected_hrefs must be a list"]
        return _check_207_href_set(resp, expected, "filter calendar-query")

    return _dispatch_query_kind(
        "I-QUERY-003",
        {
            "depth_zero_collection": lambda: _check_207_href_set(
                resp, [], "Depth:0 collection calendar-query"
            ),
            "filter_match": _filter_match,
        },
        op.get("kind"),
    )


def _check_query_non_standard_filter_policy(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-QUERY-016: RFC 4791 §7.7 non-standard X-* filter target policy."""
    op = ex.operation or {}
    resp = ex.response or {}

    def _non_standard() -> list[str]:
        if (
            policy.non_standard_filter_support_mode
            == NonStandardFilterSupportMode.REJECT_UNSUPPORTED
        ):
            violations: list[str] = []
            if resp.get("status") not in policy.caldav_precondition_statuses:
                violations.append(
                    f"Expected status in {sorted(policy.caldav_precondition_statuses)}, got {resp.get('status')!r}"
                )
            violations.extend(
                check_dav_error_body(resp.get("body"), _CALDAV_SUPPORTED_FILTER_TAG)
            )
            return violations
        expected = op.get("expected_hrefs")
        if not isinstance(expected, list):
            return ["operation.expected_hrefs must be a list"]
        return _check_207_href_set(resp, expected, "non-standard filter calendar-query")

    return _dispatch_query_kind(
        "I-QUERY-016", {"non_standard_filter": _non_standard}, op.get("kind")
    )


def _check_query_calendar_time_range_semantics(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-QUERY-004: UTC time-range overlap semantics and invalid range rejection."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")

    if kind == "valid_range":
        expected = op.get("expected_hrefs")
        if not isinstance(expected, list):
            return ["operation.expected_hrefs must be a list"]
        return _check_207_href_set(resp, expected, "time-range calendar-query")

    if kind == "invalid_range":
        allowed = policy.caldav_precondition_statuses | {400}
        status = resp.get("status")
        if status not in allowed:
            return [
                f"Invalid CALDAV:time-range must be rejected with status in {sorted(allowed)}, got {status!r}"
            ]
        if status in policy.caldav_precondition_statuses:
            return check_dav_error_body(resp.get("body"), _CALDAV_VALID_FILTER_TAG)
        return []

    return [f"Unknown I-QUERY-004 operation kind: {kind!r}"]


_DAV_EXPAND_PROPERTY_TAG = "{DAV:}expand-property"


def _check_expand_supported_report_set(resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected HTTP 207 Multi-Status, got {resp.get('status')!r}")
    reports = resp.get("supported_reports")
    if not isinstance(reports, list) or not all(isinstance(r, str) for r in reports):
        return violations + ["response.supported_reports must be list[str]"]
    if _DAV_EXPAND_PROPERTY_TAG not in reports:
        violations.append(
            f"DAV:supported-report-set missing {_DAV_EXPAND_PROPERTY_TAG!r}: {reports!r}"
        )
    return violations


def _index_expanded_responses(
    entries: list[Any],
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    seen: dict[str, dict[str, Any]] = {}
    violations: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("href"), str):
            violations.append(f"Invalid expanded_responses entry: {entry!r}")
            continue
        href = entry["href"]
        seen[href] = entry
        if entry.get("status") != 200:
            violations.append(
                f"Expanded response {href!r} expected status 200, got {entry.get('status')!r}"
            )
    return seen, violations


def _check_expanded_response_details(
    resp: dict[str, Any],
    expected_child_props: dict[str, list[str]],
) -> list[str]:
    entries = resp.get("expanded_responses")
    if not isinstance(entries, list):
        return ["response.expanded_responses must be list[dict]"]
    seen, violations = _index_expanded_responses(entries)
    for href, req_props in expected_child_props.items():
        entry = seen.get(href)
        if entry is None:
            violations.append(f"Missing expanded response details for {href!r}")
            continue
        ok_props = entry.get("ok_props")
        if not isinstance(ok_props, list) or not all(
            isinstance(p, str) for p in ok_props
        ):
            violations.append(f"Expanded response {href!r} ok_props must be list[str]")
            continue
        missing = sorted(set(req_props) - set(ok_props))
        if missing:
            violations.append(
                f"Expanded response {href!r} missing requested 200 props: {missing!r}"
            )
    return violations


def _check_expand_success(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    expected = op.get("expected_expanded_hrefs")
    if not isinstance(expected, list) or not all(isinstance(h, str) for h in expected):
        return ["operation.expected_expanded_hrefs must be list[str]"]
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected HTTP 207 Multi-Status, got {resp.get('status')!r}")
    got_expanded = resp.get("expanded_response_hrefs")
    if not isinstance(got_expanded, list) or not all(
        isinstance(h, str) for h in got_expanded
    ):
        return violations + ["response.expanded_response_hrefs must be list[str]"]
    if set(got_expanded) != set(expected):
        violations.append(
            f"Expanded DAV:response hrefs {sorted(set(got_expanded))!r} != expected {sorted(set(expected))!r}"
        )
    remaining = resp.get("remaining_hrefs", [])
    if not isinstance(remaining, list) or not all(
        isinstance(h, str) for h in remaining
    ):
        return violations + ["response.remaining_hrefs must be list[str]"]
    leftover = sorted(set(remaining) & set(expected))
    if leftover:
        violations.append(
            f"Expected expanded hrefs remained raw DAV:href: {leftover!r}"
        )
    expected_child_props = op.get("expected_child_props")
    if isinstance(expected_child_props, dict):
        violations.extend(_check_expanded_response_details(resp, expected_child_props))
    return violations


def _check_expand_denied(resp: dict[str, Any], policy: PolicyConfig) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected HTTP 207 Multi-Status, got {resp.get('status')!r}")
    allowed_statuses = (
        {403, 404}
        if policy.acl_denied_existence_mode == AclDeniedExistenceMode.MAY_RETURN_404
        else {403}
    )
    target_status = resp.get("target_status")
    if target_status not in allowed_statuses:
        violations.append(
            f"Denied expanded target status must be in {sorted(allowed_statuses)}, got {target_status!r}"
        )
    leaked = resp.get("leaked_ok_props", [])
    if not isinstance(leaked, list) or leaked:
        violations.append(
            f"Denied expanded target MUST NOT leak 200 OK properties: {leaked!r}"
        )
    return violations


def _check_query_expand_property_report(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-QUERY-005: DAV:expand-property advertisement, expansion, ACL denial, and 400 rejection."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")

    if kind == "supported_report_set":
        return _check_expand_supported_report_set(resp)
    if kind == "expand_success":
        return _check_expand_success(op, resp)
    if kind == "expand_denied":
        return _check_expand_denied(resp, policy)
    if kind == "invalid_request":
        if resp.get("status") != 400:
            return [
                f"Malformed DAV:expand-property must return 400 Bad Request, got {resp.get('status')!r}"
            ]
        return []
    return [f"Unknown I-QUERY-005 operation kind: {kind!r}"]


def _check_query_text_match_collations(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-QUERY-006: CALDAV:text-match collations, default collation, negation, and unsupported rejection."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")

    if kind == "collation_match":
        expected = op.get("expected_hrefs")
        if not isinstance(expected, list) or not all(
            isinstance(h, str) for h in expected
        ):
            return ["operation.expected_hrefs must be list[str]"]
        return _check_207_href_set(
            resp, expected, "text-match collation calendar-query"
        )

    if kind == "unsupported_collation":
        violations: list[str] = []
        if resp.get("status") not in policy.caldav_precondition_statuses:
            violations.append(
                f"RFC 4791 §7.5: unsupported collation must return status in "
                f"{sorted(policy.caldav_precondition_statuses)}, got {resp.get('status')!r}"
            )
        violations.extend(
            check_dav_error_body(resp.get("body"), _CALDAV_SUPPORTED_COLLATION_TAG)
        )
        return violations

    return [f"Unknown I-QUERY-006 operation kind: {kind!r}"]


def _check_query_calendar_timezone_override(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-QUERY-007: <CALDAV:timezone> override, collection fallback, and invalid payload rejection."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")

    if kind == "timezone_query_resolution":
        expected = op.get("expected_hrefs")
        if not isinstance(expected, list) or not all(
            isinstance(h, str) for h in expected
        ):
            return ["operation.expected_hrefs must be list[str]"]
        return _check_207_href_set(resp, expected, "timezone calendar-query")

    if kind == "invalid_timezone":
        violations: list[str] = []
        if resp.get("status") not in policy.caldav_precondition_statuses:
            violations.append(
                f"RFC 4791 §7.8: invalid CALDAV:timezone must return status in "
                f"{sorted(policy.caldav_precondition_statuses)}, got {resp.get('status')!r}"
            )
        violations.extend(
            check_dav_error_body(resp.get("body"), _CALDAV_VALID_CALENDAR_DATA_TAG)
        )
        return violations

    if kind == "invalid_timezone_xml":
        allowed = policy.caldav_precondition_statuses | {400}
        status = resp.get("status")
        if status not in allowed:
            return [
                f"Invalid CALDAV:timezone XML must be rejected with status in "
                f"{sorted(allowed)}, got {status!r}"
            ]
        if status in policy.caldav_precondition_statuses:
            return check_dav_error_body(
                resp.get("body"), _CALDAV_VALID_CALENDAR_DATA_TAG
            )
        return []

    return [f"Unknown I-QUERY-007 operation kind: {kind!r}"]


def _check_query_calendar_valid_filter_rules(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-QUERY-008: CALDAV:valid-filter rejects invalid nesting/roots/time-range targets."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")

    if kind == "invalid_filter":
        violations: list[str] = []
        if resp.get("status") not in policy.caldav_precondition_statuses:
            violations.append(
                f"RFC 4791 §7.8: invalid filter must return status in "
                f"{sorted(policy.caldav_precondition_statuses)}, got {resp.get('status')!r}"
            )
        violations.extend(
            check_dav_error_body(resp.get("body"), _CALDAV_VALID_FILTER_TAG)
        )
        return violations

    if kind == "valid_filter":
        expected = op.get("expected_hrefs")
        if not isinstance(expected, list) or not all(
            isinstance(h, str) for h in expected
        ):
            return ["operation.expected_hrefs must be list[str]"]
        return _check_207_href_set(resp, expected, "valid-filter calendar-query")

    return [f"Unknown I-QUERY-008 operation kind: {kind!r}"]


def _validate_propstat_maps(
    entry: dict[str, Any],
    expected_200: dict[str, Any],
    expected_404: list[str],
) -> list[str]:
    ok_props = entry.get("ok_props")
    not_found_props = entry.get("not_found_props")
    if (
        not isinstance(ok_props, dict)
        or not isinstance(not_found_props, list)
        or not all(isinstance(p, str) for p in not_found_props)
    ):
        return ["Entry ok_props (dict) and not_found_props (list[str]) required"]
    violations: list[str] = []
    duplicate_ok_props = entry.get("duplicate_ok_props", [])
    if not isinstance(duplicate_ok_props, list) or duplicate_ok_props:
        violations.append(f"Duplicate 200 props: {duplicate_ok_props!r}")
    if ok_props != expected_200:
        violations.append(f"200 OK props {ok_props!r} != expected {expected_200!r}")
    if len(not_found_props) != len(set(not_found_props)):
        violations.append(f"Duplicate 404 props: {not_found_props!r}")
    if set(not_found_props) != set(expected_404):
        violations.append(
            f"404 props {sorted(set(not_found_props))!r} != expected {sorted(set(expected_404))!r}"
        )
    return violations


def _validate_requested_props_entry(
    entry: object,
    expected_href: str,
    expected_200: dict[str, Any],
    expected_404: list[str],
) -> list[str]:
    if not isinstance(entry, dict):
        return [f"Expected dict entry for {expected_href!r}, got {entry!r}"]
    violations: list[str] = []
    if entry.get("href") != expected_href:
        violations.append(f"Expected href {expected_href!r}, got {entry.get('href')!r}")
    if entry.get("direct_statuses"):
        violations.append(
            f"Unexpected direct DAV:status on matched entry: {entry.get('direct_statuses')!r}"
        )
    if entry.get("other_propstat_statuses"):
        violations.append(
            f"Unexpected non-200/404 propstat statuses: {entry.get('other_propstat_statuses')!r}"
        )
    return violations + _validate_propstat_maps(entry, expected_200, expected_404)


def _check_query_calendar_requested_props(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-QUERY-009: calendar-query returns requested live/dead props (200) and missing props (404)."""
    op = ex.operation or {}
    resp = ex.response or {}
    expected_href = op.get("expected_href")
    expected_200 = op.get("expected_200_props")
    expected_404 = op.get("expected_404_props")
    entries = resp.get("entries")
    if (
        not isinstance(expected_href, str)
        or not isinstance(expected_200, dict)
        or not isinstance(expected_404, list)
        or not all(isinstance(p, str) for p in expected_404)
        or not isinstance(entries, list)
    ):
        return [
            "operation.expected_href (str), expected_200_props (dict), expected_404_props (list[str]), and response.entries (list) are required"
        ]

    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected HTTP 207 Multi-Status, got {resp.get('status')!r}")
    if len(entries) != 1:
        return violations + [
            f"Expected exactly 1 calendar-query entry for {expected_href!r}, got {entries!r}"
        ]
    return violations + _validate_requested_props_entry(
        entries[0], expected_href, expected_200, expected_404
    )


def _check_supported_report_set_common(
    resp: dict[str, Any],
    required: tuple[str, ...],
    forbidden: tuple[str, ...],
    label: str,
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected HTTP 207 Multi-Status, got {resp.get('status')!r}")
    reports = resp.get("supported_reports")
    if not isinstance(reports, list) or not all(isinstance(r, str) for r in reports):
        return violations + ["response.supported_reports must be list[str]"]
    if len(reports) != len(set(reports)):
        violations.append(
            f"{label} DAV:supported-report-set contains duplicates: {reports!r}"
        )
    report_set = set(reports)
    for tag in required:
        if tag not in report_set:
            violations.append(
                f"{label} DAV:supported-report-set missing {tag!r}: {reports!r}"
            )
    for tag in forbidden:
        if tag in report_set:
            violations.append(
                f"{label} DAV:supported-report-set must not advertise {tag!r}"
            )
    return violations


def _check_ordinary_collection_report(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    status = resp.get("status")
    if (
        policy.ordinary_collection_report_mode
        == OrdinaryCollectionReportMode.MAY_SUPPORT_ORDINARY
        and status == 207
    ):
        expected = op.get("expected_hrefs")
        if expected is not None:
            if not isinstance(expected, list) or not all(
                isinstance(h, str) for h in expected
            ):
                return ["operation.expected_hrefs must be list[str]"]
            return _check_207_href_set(resp, expected, "ordinary_collection_report")
        return []
    if status != 403:
        return [
            f"Ordinary collection report expected 403 <DAV:supported-report/>, got {status!r}"
        ]
    return check_dav_error_body(resp.get("body"), _DAV_SUPPORTED_REPORT_TAG)


def _check_query_report_advertisement_and_ordinary_collections(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-QUERY-010: collection/leaf DAV:supported-report-set and ordinary collection policy."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")

    if kind == "supported_report_set_collection":
        return _check_supported_report_set_common(
            resp,
            required=(
                _DAV_EXPAND_PROPERTY_TAG,
                _DAV_PRINCIPAL_SEARCH_TAG,
                _DAV_SYNC_COLLECTION_TAG,
                _CALDAV_QUERY_TAG,
                _CALDAV_MULTIGET_TAG,
                _CALDAV_FREE_BUSY_TAG,
            ),
            forbidden=(),
            label="Calendar collection",
        )
    if kind == "supported_report_set_resource":
        return _check_supported_report_set_common(
            resp,
            required=(_CALDAV_QUERY_TAG, _CALDAV_MULTIGET_TAG),
            forbidden=(
                _CALDAV_FREE_BUSY_TAG,
                _DAV_SYNC_COLLECTION_TAG,
                _DAV_PRINCIPAL_SEARCH_TAG,
            ),
            label="Calendar object resource",
        )
    if kind == "ordinary_collection_report":
        return _check_ordinary_collection_report(op, resp, policy)
    return [f"Unknown I-QUERY-010 operation kind: {kind!r}"]


def _check_query_leaf_resource_reports(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-QUERY-014: leaf calendar-query evaluation and single-href calendar-multiget rules."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")

    if kind in ("leaf_calendar_query", "leaf_calendar_multiget_valid"):
        expected = op.get("expected_hrefs")
        if not isinstance(expected, list) or not all(
            isinstance(h, str) for h in expected
        ):
            return ["operation.expected_hrefs must be list[str]"]
        return _check_207_href_set(resp, expected, kind)
    if kind == "leaf_calendar_multiget_invalid_href":
        status = resp.get("status")
        if status not in (400, 403, 409):
            return [
                f"Leaf calendar-multiget invalid href must return 400/403/409, got {status!r}"
            ]
        return []
    return [f"Unknown I-QUERY-014 operation kind: {kind!r}"]


def _validate_collation_entries(collations: object) -> list[str]:
    if not isinstance(collations, list) or not collations:
        return [
            f"RFC 4791 §7.5/§7.5.1: supported-collation-set must be a non-empty list, got {collations!r}"
        ]
    if not all(isinstance(c, str) and c and c == c.strip() for c in collations):
        return [
            f"RFC 4791 §7.5.1: each collation identifier must be non-empty unpadded text, got {collations!r}"
        ]
    violations: list[str] = []
    if len(collations) != len(set(collations)):
        violations.append(
            f"RFC 4791 §7.5.1: duplicate collation entries {collations!r}"
        )
    if "default" in collations:
        violations.append(
            "RFC 4791 §7.5: 'default' alias must not be advertised in supported-collation-set"
        )
    wildcards = [c for c in collations if "*" in c]
    if wildcards:
        violations.append(
            f"RFC 4791 §7.5: wildcard collations must not be advertised: {wildcards!r}"
        )
    missing = sorted(_REQUIRED_COLLATIONS - set(collations))
    if missing:
        violations.append(
            f"RFC 4791 §7.5: supported-collation-set missing required collations {missing!r}"
        )
    return violations


def _check_collation_set_prop(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    supports = op.get("supports_text_match_report")
    if not isinstance(supports, bool):
        return ["operation.supports_text_match_report must be bool"]
    if resp.get("status") != 207:
        return [
            f"RFC 4791 §7.5.1: PROPFIND must return 207 Multi-Status, got {resp.get('status')!r}"
        ]
    prop_status = resp.get("prop_status")
    if not supports and prop_status == 404:
        return []
    violations: list[str] = []
    if prop_status != 200:
        return [
            f"RFC 4791 §7.5.1: expected supported-collation-set propstat 200, got {prop_status!r}"
        ]
    if resp.get("root_attrs"):
        violations.append(
            f"RFC 4791 §7.5.1: unexpected attributes on supported-collation-set: {resp.get('root_attrs')!r}"
        )
    if resp.get("invalid_children"):
        violations.append(
            f"RFC 4791 §7.5.1: invalid child elements in supported-collation-set: {resp.get('invalid_children')!r}"
        )
    violations.extend(_validate_collation_entries(resp.get("collations")))
    return violations


def _check_collation_set_allprop(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    bare = op.get("bare_allprop")
    prop_tag = op.get("prop_tag")
    returned = resp.get("returned_200_tags")
    if (
        not isinstance(bare, bool)
        or not isinstance(prop_tag, str)
        or not isinstance(returned, list)
    ):
        return [
            "operation.bare_allprop (bool), operation.prop_tag (str), and response.returned_200_tags (list) are required"
        ]
    if resp.get("status") != 207:
        return [
            f"RFC 4791 §7.5.1: PROPFIND must return 207 Multi-Status, got {resp.get('status')!r}"
        ]
    if bare:
        if (
            policy.calprop_allprop_mode == CalPropAllpropMode.EXCLUDE
            and prop_tag in returned
        ):
            return [f"RFC 4791 §7.5.1 (EXCLUDE): bare DAV:allprop leaked {prop_tag!r}"]
        return []
    if returned.count(prop_tag) != 1:
        return [
            f"RFC 4791 §7.5.1: DAV:allprop+DAV:include must return {prop_tag!r} once, got {returned!r}"
        ]
    return []


def _check_collation_set_propname(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    supports = op.get("supports_text_match_report")
    prop_tag = op.get("prop_tag")
    returned = resp.get("returned_200_tags")
    if (
        not isinstance(supports, bool)
        or not isinstance(prop_tag, str)
        or not isinstance(returned, list)
    ):
        return [
            "operation.supports_text_match_report (bool), operation.prop_tag (str), and response.returned_200_tags (list) are required"
        ]
    if resp.get("status") != 207:
        return [
            f"RFC 4791 §7.5.1: PROPFIND DAV:propname must return 207, got {resp.get('status')!r}"
        ]
    count = returned.count(prop_tag)
    if supports and count != 1:
        return [
            f"RFC 4791 §7.5.1: DAV:propname must list {prop_tag!r} once on text-match-capable resources, got count={count}"
        ]
    if count > 1:
        return [
            f"RFC 4791 §7.5.1: DAV:propname listed duplicate {prop_tag!r} (count={count})"
        ]
    return []


def _check_collation_set_protected(
    op: dict[str, Any], resp: dict[str, Any], after: dict[str, Any]
) -> list[str]:
    prop_tag = op.get("property_tag")
    if not isinstance(prop_tag, str) or not prop_tag:
        return ["operation.property_tag must be a non-empty str"]
    errors = resp.get("error_conditions")
    if not isinstance(errors, list):
        return ["response.error_conditions must be a list"]
    status = resp.get("status")
    effective = resp.get("prop_status") if status == 207 else status
    violations: list[str] = []
    if effective != 403:
        violations.append(
            f"RFC 4791 §7.5.1: modifying protected {prop_tag!r} must fail with 403, got status={status!r}, prop_status={resp.get('prop_status')!r}"
        )
    # RFC 4918 §9.2.1 says SHOULD include cannot-modify-protected-property; reject mismatched tags if present.
    if errors and _DAV_CANNOT_MODIFY_PROTECTED_TAG not in errors:
        violations.append(
            f"RFC 4918 §9.2.1: unexpected error condition(s) for protected {prop_tag!r}: {errors!r}"
        )
    if after.get("unchanged") is not True:
        violations.append(
            f"RFC 4791 §7.5.1: protected {prop_tag!r} state changed after rejected write"
        )
    return violations


def _check_query_supported_collation_set(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-QUERY-011: CALDAV:supported-collation-set advertisement, allprop exclusion, propname, and protection."""
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    kind = op.get("kind")
    if kind == "collation_set_prop":
        return _check_collation_set_prop(op, resp)
    if kind == "allprop_exclusion":
        return _check_collation_set_allprop(op, resp, policy)
    if kind == "propname":
        return _check_collation_set_propname(op, resp)
    if kind == "protected_property_rejection":
        return _check_collation_set_protected(op, resp, after)
    return [f"Unknown I-QUERY-011 operation kind: {kind!r}"]


_LIMIT_REJECTION_STATUSES = frozenset({403, 409, 507})


def _is_utc_datetime_token(value: object) -> bool:
    if not (isinstance(value, str) and len(value) == 16 and value.endswith("Z")):
        return False
    try:
        datetime.strptime(value, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    except ValueError:
        return False
    return True


def _canonical_ics_node(node: object) -> object:
    """Normalize component tree into an order-independent canonical structure."""
    if not isinstance(node, dict):
        return node
    props = sorted(
        (
            str(p[0]),
            tuple(sorted((str(k), tuple(v)) for k, v in p[1].items())),
            str(p[2]),
        )
        for p in node.get("properties", [])
    )
    comps = sorted(
        (_canonical_ics_node(c) for c in node.get("components", [])),
        key=repr,
    )
    return (str(node.get("name")), tuple(props), tuple(comps))


def _check_subset_projection(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    missing_colons = resp.get("missing_colon_props") or []
    if missing_colons:
        violations.append(
            f"RFC 4791 §9.6.4: novalue='yes' property line(s) missing trailing ':': {missing_colons!r}"
        )
    if _canonical_ics_node(resp.get("tree")) != _canonical_ics_node(
        op.get("expected_tree")
    ):
        violations.append(
            f"RFC 4791 §7.7/§9.6: projected calendar-data tree mismatch: "
            f"{resp.get('tree')!r} != {op.get('expected_tree')!r}"
        )
    return violations


def _check_query_calendar_data_subsetting(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-QUERY-012: partial CALDAV:calendar-data comp/prop/allcomp/allprop/novalue/X-* projection."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    status = resp.get("status")
    if kind == "invalid_subset":
        return (
            []
            if status == 400
            else [
                f"RFC 4791 §9.6: malformed <C:calendar-data> subset XML must return 400, got {status!r}"
            ]
        )
    if status != 207:
        return [f"RFC 4791 §9.6: expected 207 Multi-Status, got {status!r}"]
    if kind == "full_object":
        return (
            []
            if resp.get("ics") == op.get("expected_ics")
            else [
                f"RFC 4791 §9.6: empty <C:calendar-data/> altered payload: "
                f"{resp.get('ics')!r} != {op.get('expected_ics')!r}"
            ]
        )
    if kind == "subset":
        return _check_subset_projection(op, resp)
    return [f"Unknown I-QUERY-012 operation kind: {kind!r}"]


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


def _check_expand_instance_flags(actual: dict[str, Any]) -> list[str]:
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
    if actual.get("has_value_date_param"):
        violations.append(
            "RFC 4791 §9.6.5: expanded component MUST NOT retain VALUE=DATE parameter"
        )
    return violations


def _check_expand_instance_match(
    actual: dict[str, Any], expected: dict[str, Any]
) -> list[str]:
    violations = _check_expand_instance_flags(actual)
    violations.extend(
        f"RFC 4791 §9.6.5: temporal value {tv!r} MUST be UTC DATE-TIME"
        for tv in actual.get("temporal_values", [])
        if not _is_utc_datetime_token(tv)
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


def _check_temporal_expand(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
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
        return [*violations, "expand components and expected_instances must be lists"]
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
        violations.extend(_check_expand_instance_match(actual, expected))
    return violations


def _override_sort_key(entry: dict[str, Any]) -> tuple[str, str, str, tuple[str, ...]]:
    return (
        str(entry.get("comp", "")),
        str(entry.get("recurrence_id", "")),
        str(entry.get("summary", "")),
        tuple(str(r) for r in (entry.get("range") or ())),
    )


def _check_temporal_limit_recurrence(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    if resp.get("status") != 207:
        return [
            f"RFC 4791 §9.6.6: expected 207 Multi-Status, got {resp.get('status')!r}"
        ]
    violations: list[str] = []
    if resp.get("has_vtimezone") != op.get("expect_vtimezone"):
        violations.append(
            f"RFC 4791 §9.6.6: has_vtimezone={resp.get('has_vtimezone')!r} != expected {op.get('expect_vtimezone')!r}"
        )
    if sorted(str(m) for m in (resp.get("masters") or [])) != sorted(
        str(m) for m in (op.get("expected_masters") or [])
    ):
        violations.append(
            f"RFC 4791 §9.6.6: masters {resp.get('masters')!r} != expected {op.get('expected_masters')!r}"
        )
    if sorted(resp.get("overrides") or [], key=_override_sort_key) != sorted(
        op.get("expected_overrides") or [], key=_override_sort_key
    ):
        violations.append(
            f"RFC 4791 §9.6.6: overrides {resp.get('overrides')!r} != expected {op.get('expected_overrides')!r}"
        )
    return violations


def _canonical_fb_lines(lines: list[Any]) -> list[tuple[str, tuple[str, ...]]]:
    return sorted(
        (str(entry[0]), tuple(sorted(str(p) for p in entry[1])))
        for entry in lines
        if isinstance(entry, list) and len(entry) == 2
    )


def _check_temporal_limit_freebusy(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    if resp.get("status") != 207:
        return [
            f"RFC 4791 §9.6.7: expected 207 Multi-Status, got {resp.get('status')!r}"
        ]
    violations: list[str] = []
    if sorted(tuple(p) for p in (resp.get("other_props") or [])) != sorted(
        tuple(p) for p in (op.get("expected_other_props") or [])
    ):
        violations.append(
            f"RFC 4791 §9.6.7: non-FREEBUSY props {resp.get('other_props')!r} != expected {op.get('expected_other_props')!r}"
        )
    fb_lines = resp.get("freebusy")
    if not isinstance(fb_lines, list):
        return [*violations, "freebusy must be a list"]
    for entry in fb_lines:
        if not isinstance(entry, list) or len(entry) != 2 or not entry[1]:
            violations.append(
                f"RFC 4791 §9.6.7: FREEBUSY line must not be emitted empty, got {entry!r}"
            )
    if _canonical_fb_lines(fb_lines) != _canonical_fb_lines(
        op.get("expected_freebusy") or []
    ):
        violations.append(
            f"RFC 4791 §9.6.7: FREEBUSY lines {fb_lines!r} != expected {op.get('expected_freebusy')!r}"
        )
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
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-QUERY-013: CALDAV:expand, temporal bound validation, and instance count limits."""
    op = ex.operation or {}
    resp = ex.response or {}
    return _dispatch_query_kind(
        "I-QUERY-013",
        {
            "expand": lambda: _check_temporal_expand(op, resp),
            "invalid_temporal": lambda: _check_temporal_invalid(resp),
            "expansion_limit": lambda: _check_temporal_expansion_limit(resp),
        },
        op.get("kind"),
    )


def _check_query_calendar_data_limit_sets(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-QUERY-015: CALDAV:limit-recurrence-set and CALDAV:limit-freebusy-set filtering."""
    op = ex.operation or {}
    resp = ex.response or {}
    return _dispatch_query_kind(
        "I-QUERY-015",
        {
            "limit_recurrence_set": lambda: _check_temporal_limit_recurrence(op, resp),
            "limit_freebusy_set": lambda: _check_temporal_limit_freebusy(op, resp),
        },
        op.get("kind"),
    )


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


QUERY_PREDICATES: dict[str, InvariantPredicate] = {
    "query_multiget_depth_and_prop_projection": _check_query_multiget_depth_and_prop_projection,
    "query_multiget_scoping_and_error_format": _check_query_multiget_scoping_and_error_format,
    "query_calendar_depth_and_filters": _check_query_calendar_depth_and_filters,
    "query_non_standard_filter_policy": _check_query_non_standard_filter_policy,
    "query_calendar_time_range_semantics": _check_query_calendar_time_range_semantics,
    "query_expand_property_report": _check_query_expand_property_report,
    "query_text_match_collations": _check_query_text_match_collations,
    "query_calendar_timezone_override": _check_query_calendar_timezone_override,
    "query_calendar_valid_filter_rules": _check_query_calendar_valid_filter_rules,
    "query_calendar_requested_props": _check_query_calendar_requested_props,
    "query_report_advertisement_and_ordinary_collections": _check_query_report_advertisement_and_ordinary_collections,
    "query_leaf_resource_reports": _check_query_leaf_resource_reports,
    "query_supported_collation_set": _check_query_supported_collation_set,
    "query_calendar_data_subsetting": _check_query_calendar_data_subsetting,
    "query_calendar_data_expand": _check_query_calendar_data_expand,
    "query_calendar_data_limit_sets": _check_query_calendar_data_limit_sets,
    "query_report_prop_selectors_and_hrefs": _check_query_report_prop_selectors_and_hrefs,
    "query_supported_calendar_data_attrs": _check_query_supported_calendar_data_attrs,
}
