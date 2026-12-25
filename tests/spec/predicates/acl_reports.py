"""RFC 3744 §9.2–§9.5 principal REPORT invariant predicates (`I-ACL-009` .. `I-ACL-012`)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    AclDeniedExistenceMode,
    AclPrincipalPropSetPrivilegeMode,
    AclPrincipalPropSetPropertyPrincipalMode,
    PolicyConfig,
    PrincipalSearchMatchingMode,
    UnauthenticatedDeniedMode,
)
from .common import (
    InvariantPredicate,
    check_dav_error_body,
    parse_xml_root,
)

_DAV_ACL_PRINCIPAL_PROP_SET_TAG = "{DAV:}acl-principal-prop-set"
_DAV_PRINCIPAL_MATCH_TAG = "{DAV:}principal-match"
_DAV_PRINCIPAL_PROPERTY_SEARCH_TAG = "{DAV:}principal-property-search"
_DAV_PRINCIPAL_SEARCH_PROPERTY_SET_TAG = "{DAV:}principal-search-property-set"
_DAV_NEED_PRIVILEGES_TAG = "{DAV:}need-privileges"
_DAV_SUPPORTED_REPORT_TAG = "{DAV:}supported-report"
_DAV_MATCHES_WITHIN_LIMITS_TAG = "{DAV:}number-of-matches-within-limits"
_XML_LANG_ATTR = "{http://www.w3.org/XML/1998/namespace}lang"


def _check_supported_report_presence(
    op: dict[str, Any], resp: dict[str, Any], report_tag: str
) -> list[str]:
    """Verify `report_tag` presence/absence in `DAV:supported-report-set` without duplicates."""
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected HTTP 207 Multi-Status, got {resp.get('status')!r}")
    reports = resp.get("supported_reports")
    if not isinstance(reports, list) or not all(isinstance(r, str) for r in reports):
        return [*violations, "response.supported_reports must be list[str]"]
    if len(reports) != len(set(reports)):
        violations.append(f"DAV:supported-report-set has duplicates: {reports!r}")
    expected_present = op.get("expected_present", True)
    if expected_present and report_tag not in reports:
        violations.append(
            f"DAV:supported-report-set missing {report_tag!r}: {reports!r}"
        )
    if not expected_present and report_tag in reports:
        violations.append(
            f"DAV:supported-report-set must not advertise {report_tag!r}: {reports!r}"
        )
    return violations


def _check_denied_access_response(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """Verify 403 <DAV:need-privileges> (or 401/404 per policy) on privilege denial."""
    authenticated = op.get("authenticated", True)
    status = resp.get("status")
    allowed: set[int] = {403}
    if policy.acl_denied_existence_mode == AclDeniedExistenceMode.MAY_RETURN_404:
        allowed.add(404)
    if (
        not authenticated
        and policy.unauthenticated_denied_mode
        == UnauthenticatedDeniedMode.CHALLENGE_401
    ):
        allowed.add(401)
    if status not in allowed:
        return [
            f"RFC 3744 §7.1.1: denied REPORT must return status in {sorted(allowed)}, got {status!r}"
        ]
    if status != 403:
        return []
    return check_dav_error_body(resp.get("body"), _DAV_NEED_PRIVILEGES_TAG)


def _index_multistatus_entries(
    entries: object,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Index `response.entries` by href, rejecting malformed or duplicate href entries."""
    if not isinstance(entries, list):
        return {}, ["response.entries must be list[dict]"]
    by_href: dict[str, dict[str, Any]] = {}
    violations: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("href"), str):
            violations.append(f"Invalid multistatus entry: {entry!r}")
            continue
        href = entry["href"]
        if href in by_href:
            violations.append(
                f"RFC 3744 §9: duplicate <DAV:response> for href {href!r}"
            )
            continue
        by_href[href] = entry
    return by_href, violations


def _check_entry_propstats(
    href: str,
    entry: dict[str, Any],
    expected_ok: dict[str, Any],
    expected_forbidden: list[str],
    expected_missing: list[str],
) -> list[str]:
    """Verify 200/403/404 propstats on a single multistatus entry."""
    violations: list[str] = []
    if entry.get("direct_statuses"):
        violations.append(
            f"Entry {href!r} must use propstats when DAV:prop requested, got direct {entry.get('direct_statuses')!r}"
        )
    ok_props = entry.get("ok_props", {})
    forbidden_props = entry.get("forbidden_props", [])
    missing_props = entry.get("missing_props", [])
    if not isinstance(ok_props, dict):
        return [*violations, f"Entry {href!r} ok_props must be dict"]
    if not isinstance(forbidden_props, list) or not isinstance(missing_props, list):
        return [
            *violations,
            f"Entry {href!r} forbidden_props and missing_props must be lists",
        ]
    if ok_props != expected_ok:
        violations.append(
            f"Entry {href!r} 200 props {ok_props!r} != expected {expected_ok!r}"
        )
    if set(forbidden_props) != set(expected_forbidden):
        violations.append(
            f"Entry {href!r} 403 props {sorted(set(forbidden_props))!r} != expected {sorted(set(expected_forbidden))!r}"
        )
    if set(missing_props) != set(expected_missing):
        violations.append(
            f"Entry {href!r} 404 props {sorted(set(missing_props))!r} != expected {sorted(set(expected_missing))!r}"
        )
    return violations


def _check_acl_prop_set_hrefs(
    got_hrefs: set[str], op: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """Verify required href principals, DAV:property principals per policy, and pseudo exclusions."""
    expected_hrefs = set(op.get("expected_href_principals") or [])
    prop_principals = set(op.get("expected_property_principals") or [])
    excluded = set(op.get("excluded_pseudo_principals") or [])
    violations: list[str] = []

    if missing := sorted(expected_hrefs - got_hrefs):
        violations.append(f"RFC 3744 §9.2: missing ACE href principals {missing!r}")
    if (
        policy.acl_principal_prop_set_property_principal_mode
        == AclPrincipalPropSetPropertyPrincipalMode.INCLUDE_PROPERTY_PRINCIPALS
        and (missing_prop := sorted(prop_principals - got_hrefs))
    ):
        violations.append(
            f"RFC 3744 §9.2: missing DAV:property ACE principals {missing_prop!r}"
        )
    if leaked := sorted(excluded & got_hrefs):
        violations.append(
            f"RFC 3744 §9.2: pseudo-principals must not appear in response: {leaked!r}"
        )
    allowed_extra = (
        prop_principals
        if policy.acl_principal_prop_set_property_principal_mode
        == AclPrincipalPropSetPropertyPrincipalMode.MAY_EXCLUDE_PROPERTY_PRINCIPALS
        else set()
    )
    if unexpected := sorted(
        got_hrefs - expected_hrefs - prop_principals - allowed_extra
    ):
        violations.append(f"Unexpected principals in response: {unexpected!r}")
    return violations


def _check_acl_prop_set_query(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """Verify 207 response href set, deduplication, pseudo-principal exclusion, and props."""
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected HTTP 207 Multi-Status, got {resp.get('status')!r}")
    by_href, index_errs = _index_multistatus_entries(resp.get("entries"))
    violations.extend(index_errs)
    violations.extend(_check_acl_prop_set_hrefs(set(by_href), op, policy))

    expected_props = op.get("expected_props_by_href") or {}
    for href, spec in expected_props.items():
        if href in by_href:
            violations.extend(
                _check_entry_propstats(
                    href,
                    by_href[href],
                    spec.get("ok_props", {}),
                    spec.get("forbidden_props", []),
                    spec.get("missing_props", []),
                )
            )
    return violations


def _check_acl_prop_set_denied_principal(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """Verify denied referenced principal does not leak 200 OK properties."""
    target_href = op.get("principal_href")
    if not isinstance(target_href, str):
        return ["operation.principal_href must be str"]
    if resp.get("status") == 403:
        return check_dav_error_body(resp.get("body"), _DAV_NEED_PRIVILEGES_TAG)
    if resp.get("status") != 207:
        return [f"Expected 207 or 403, got {resp.get('status')!r}"]
    by_href, violations = _index_multistatus_entries(resp.get("entries"))
    entry = by_href.get(target_href)
    if entry is None:
        return [*violations, f"Missing entry for denied principal {target_href!r}"]
    allowed_statuses = (
        {403, 404}
        if policy.acl_denied_existence_mode == AclDeniedExistenceMode.MAY_RETURN_404
        else {403}
    )
    direct = entry.get("direct_statuses") or []
    ok_props = entry.get("ok_props") or {}
    if ok_props:
        violations.append(
            f"Denied principal {target_href!r} MUST NOT leak 200 OK props: {ok_props!r}"
        )
    forbidden_props = entry.get("forbidden_props") or []
    if not (set(direct) & allowed_statuses) and not forbidden_props:
        violations.append(
            f"Denied principal {target_href!r} must report status in {sorted(allowed_statuses)} or 403 propstat"
        )
    return violations


def _dispatch_report_kind(
    inv_id: str,
    handlers: dict[str, Callable[[], list[str]]],
    kind: object,
) -> list[str]:
    handler = handlers.get(kind) if isinstance(kind, str) else None
    if handler is None:
        return [f"Unknown {inv_id} operation kind: {kind!r}"]
    return handler()


def _check_acl_principal_prop_set_query(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-009: RFC 3744 §9.2 DAV:acl-principal-prop-set advertisement, query, and validation."""
    op = ex.operation or {}
    resp = ex.response or {}
    return _dispatch_report_kind(
        "I-ACL-009",
        {
            "supported_report_set": lambda: _check_supported_report_presence(
                op, resp, _DAV_ACL_PRINCIPAL_PROP_SET_TAG
            ),
            "prop_set_query": lambda: _check_acl_prop_set_query(op, resp, policy),
            "invalid_request": lambda: (
                []
                if resp.get("status") == 400
                else [
                    f"RFC 3744 §9.2: invalid request / non-0 Depth must return 400, got {resp.get('status')!r}"
                ]
            ),
        },
        op.get("kind"),
    )


def _check_acl_principal_prop_set_access(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-015: RFC 3744 §9.2 DAV:acl-principal-prop-set target and referenced-principal ACL."""
    op = ex.operation or {}
    resp = ex.response or {}

    def _denied_target() -> list[str]:
        if (
            op.get("requires_privilege") == "{DAV:}read-acl"
            and policy.acl_principal_prop_set_privilege_mode
            == AclPrincipalPropSetPrivilegeMode.MAY_ALLOW_READ_ONLY
            and resp.get("status") == 207
        ):
            return []
        return _check_denied_access_response(op, resp, policy)

    return _dispatch_report_kind(
        "I-ACL-015",
        {
            "denied_target": _denied_target,
            "denied_referenced_principal": lambda: _check_acl_prop_set_denied_principal(
                op, resp, policy
            ),
        },
        op.get("kind"),
    )


def _check_principal_match_query(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    """Verify 207 response hrefs and propstats vs direct 200 status for DAV:principal-match."""
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected HTTP 207 Multi-Status, got {resp.get('status')!r}")
    by_href, index_errs = _index_multistatus_entries(resp.get("entries"))
    violations.extend(index_errs)

    expected_hrefs = op.get("expected_hrefs")
    if not isinstance(expected_hrefs, list) or not all(
        isinstance(h, str) for h in expected_hrefs
    ):
        return [*violations, "operation.expected_hrefs must be list[str]"]
    if set(by_href) != set(expected_hrefs):
        violations.append(
            f"Matched hrefs {sorted(by_href)!r} != expected {sorted(set(expected_hrefs))!r}"
        )

    prop_requested = bool(op.get("prop_requested", False))
    expected_props = op.get("expected_props_by_href") or {}
    for href, entry in by_href.items():
        if not prop_requested:
            if entry.get("direct_statuses") != [200] or entry.get("has_propstats"):
                violations.append(
                    f"RFC 3744 §9.3.1: entry {href!r} without DAV:prop must have direct status [200] and no propstats"
                )
        else:
            spec = expected_props.get(href, {})
            violations.extend(
                _check_entry_propstats(
                    href,
                    entry,
                    spec.get("ok_props", {}),
                    spec.get("forbidden_props", []),
                    spec.get("missing_props", []),
                )
            )
    return violations


def _check_principal_match_unsupported(resp: dict[str, Any]) -> list[str]:
    """Verify unsupported non-collection targets reject DAV:principal-match."""
    status = resp.get("status")
    if status == 403:
        return check_dav_error_body(resp.get("body"), _DAV_SUPPORTED_REPORT_TAG)
    if status in (400, 405):
        return []
    return [
        f"Unsupported target for DAV:principal-match must return 403 <DAV:supported-report/> (or 400/405), got {status!r}"
    ]


def _check_principal_match_query_report(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-ACL-010: RFC 3744 §9.3 DAV:principal-match advertisement, query, and validation."""
    op = ex.operation or {}
    resp = ex.response or {}
    return _dispatch_report_kind(
        "I-ACL-010",
        {
            "supported_report_set": lambda: _check_supported_report_presence(
                op, resp, _DAV_PRINCIPAL_MATCH_TAG
            ),
            "match_query": lambda: _check_principal_match_query(op, resp),
            "invalid_request": lambda: (
                []
                if resp.get("status") == 400
                else [
                    f"RFC 3744 §9.3: invalid request / non-0 Depth must return 400, got {resp.get('status')!r}"
                ]
            ),
        },
        op.get("kind"),
    )


def _check_principal_match_targets_and_access(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-016: RFC 3744 §9.3 DAV:principal-match target restrictions and access control."""
    op = ex.operation or {}
    resp = ex.response or {}
    return _dispatch_report_kind(
        "I-ACL-016",
        {
            "unsupported_target": lambda: _check_principal_match_unsupported(resp),
            "denied_target": lambda: _check_denied_access_response(op, resp, policy),
        },
        op.get("kind"),
    )


def _validate_search_property_item(
    item: ET.Element, seen_props: set[str]
) -> tuple[str | None, list[str]]:
    """Validate one `<DAV:principal-search-property>` element per RFC 3744 §9.5."""
    if item.tag != "{DAV:}principal-search-property":
        return None, [f"Unexpected child in principal-search-property-set: {item.tag}"]
    children = list(item)
    if len(children) != 2:
        return None, [
            f"RFC 3744 §9.5: principal-search-property must have (prop, description), got {len(children)} children"
        ]
    prop_el, desc_el = children
    if prop_el.tag != "{DAV:}prop" or len(prop_el) != 1 or len(prop_el[0]) != 0:
        return None, [
            "RFC 3744 §9.5: DAV:prop inside principal-search-property must contain exactly one empty property element"
        ]
    prop_tag = prop_el[0].tag
    violations: list[str] = []
    if prop_tag in seen_props:
        violations.append(
            f"Duplicate property {prop_tag!r} in principal-search-property-set"
        )
    seen_props.add(prop_tag)
    if desc_el.tag != "{DAV:}description":
        violations.append(f"Expected <DAV:description>, got {desc_el.tag!r}")
    else:
        lang = (desc_el.get(_XML_LANG_ATTR) or "").strip()
        if not lang:
            violations.append(
                f"RFC 3744 §9.5: <DAV:description> for {prop_tag!r} MUST specify non-empty xml:lang"
            )
        if not (desc_el.text or "").strip():
            violations.append(
                f"RFC 3744 §9.5: <DAV:description> for {prop_tag!r} must have non-empty text"
            )
    return prop_tag, violations


def _check_search_property_set_response(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    """Validate 200 OK `<DAV:principal-search-property-set>` XML structure and advertised properties."""
    if resp.get("status") != 200:
        return [
            f"RFC 3744 §9.5: principal-search-property-set MUST return 200 OK, got {resp.get('status')!r}"
        ]
    root, violations = parse_xml_root(
        resp.get("body"), _DAV_PRINCIPAL_SEARCH_PROPERTY_SET_TAG
    )
    if root is None:
        return violations
    seen_props: set[str] = set()
    for child in root:
        _, item_errs = _validate_search_property_item(child, seen_props)
        violations.extend(item_errs)
    expected_props = set(op.get("expected_properties") or [])
    missing = sorted(expected_props - seen_props)
    if missing:
        violations.append(
            f"RFC 3744 §9.5: principal-search-property-set missing expected searchable properties {missing!r}"
        )
    return violations


def _check_searchable_consistency(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    """Verify every property returned by §9.5 actually succeeds in §9.4 principal-property-search."""
    expected_hrefs = set(op.get("expected_hrefs") or [])
    if resp.get("status") != 207:
        return [
            f"Advertised searchable property {op.get('property')!r} failed §9.4 search with status {resp.get('status')!r}"
        ]
    got = resp.get("matched_hrefs")
    if not isinstance(got, list) or not all(isinstance(h, str) for h in got):
        return ["response.matched_hrefs must be list[str]"]
    if set(got) != expected_hrefs:
        return [
            f"Search on advertised {op.get('property')!r} returned {sorted(set(got))!r} != expected {sorted(expected_hrefs)!r}"
        ]
    return []


def _check_principal_search_property_set_query(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-ACL-011: RFC 3744 §9.5 DAV:principal-search-property-set advertisement and structure."""
    op = ex.operation or {}
    resp = ex.response or {}
    return _dispatch_report_kind(
        "I-ACL-011",
        {
            "supported_report_set": lambda: _check_supported_report_presence(
                op, resp, _DAV_PRINCIPAL_SEARCH_PROPERTY_SET_TAG
            ),
            "search_property_set": lambda: _check_search_property_set_response(
                op, resp
            ),
            "searchable_consistency": lambda: _check_searchable_consistency(op, resp),
        },
        op.get("kind"),
    )


def _check_principal_search_property_set_errors(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-017: RFC 3744 §9.5 DAV:principal-search-property-set access and validation."""
    op = ex.operation or {}
    resp = ex.response or {}
    return _dispatch_report_kind(
        "I-ACL-017",
        {
            "denied_target": lambda: _check_denied_access_response(op, resp, policy),
            "invalid_request": lambda: (
                []
                if resp.get("status") == 400
                else [
                    f"RFC 3744 §9.5: invalid request / non-0 Depth must return 400, got {resp.get('status')!r}"
                ]
            ),
        },
        op.get("kind"),
    )


def _check_principal_search_entry_props(
    by_href: dict[str, dict[str, Any]], op: dict[str, Any]
) -> list[str]:
    """Validate propstat vs direct-200 status shapes for matched principal entries."""
    violations: list[str] = []
    prop_requested = bool(op.get("prop_requested", False))
    expected_props = op.get("expected_props_by_href") or {}
    for href, entry in by_href.items():
        if not prop_requested:
            if entry.get("direct_statuses") != [200] or entry.get("has_propstats"):
                violations.append(
                    f"RFC 3744 §9.4: entry {href!r} without DAV:prop must have direct status [200] and no propstats"
                )
        else:
            spec = expected_props.get(href, {})
            violations.extend(
                _check_entry_propstats(
                    href,
                    entry,
                    spec.get("ok_props", {}),
                    spec.get("forbidden_props", []),
                    spec.get("missing_props", []),
                )
            )
    return violations


def _check_principal_search_query(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """Verify 207 response hrefs, matching policy, and propstat vs direct-200 status."""
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected HTTP 207 Multi-Status, got {resp.get('status')!r}")
    by_href, index_errs = _index_multistatus_entries(resp.get("entries"))
    violations.extend(index_errs)

    expected_hrefs = op.get("expected_hrefs")
    if not isinstance(expected_hrefs, list) or not all(
        isinstance(h, str) for h in expected_hrefs
    ):
        return [*violations, "operation.expected_hrefs must be list[str]"]

    got_hrefs = set(by_href)
    allowed_hrefs = set(expected_hrefs)
    if (
        policy.principal_search_matching_mode
        == PrincipalSearchMatchingMode.CASELESS_SUBSTRING
    ):
        if got_hrefs != allowed_hrefs:
            violations.append(
                f"Matched hrefs {sorted(got_hrefs)!r} != expected {sorted(allowed_hrefs)!r}"
            )
    else:
        exact_hrefs = set(op.get("exact_case_hrefs") or [])
        if missing := sorted(exact_hrefs - got_hrefs):
            violations.append(f"Missing exact-match principal hrefs {missing!r}")
        if unexpected := sorted(got_hrefs - allowed_hrefs):
            violations.append(f"Unexpected principal hrefs {unexpected!r}")

    violations.extend(_check_principal_search_entry_props(by_href, op))
    return violations


def _check_principal_search_denied(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """Verify denied access response and optional <DAV:need-privileges> target href."""
    violations = _check_denied_access_response(op, resp, policy)
    expected_href = op.get("expected_denied_href")
    if violations or resp.get("status") != 403 or not expected_href:
        return violations
    root, errs = parse_xml_root(resp.get("body"), "{DAV:}error")
    if root is None:
        return errs
    hrefs = [
        (el.text or "").strip()
        for el in root.findall(".//{DAV:}need-privileges/{DAV:}resource/{DAV:}href")
    ]
    if expected_href not in hrefs:
        return [
            f"RFC 3744 §7.1.1: <DAV:need-privileges> must identify {expected_href!r}, got {hrefs!r}"
        ]
    return []


def _check_principal_property_search_query(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-012: RFC 3744 §9.4 DAV:principal-property-search advertisement, query, and limits."""
    op = ex.operation or {}
    resp = ex.response or {}

    def _limit() -> list[str]:
        if resp.get("status") not in (403, 409, 507):
            return [
                f"RFC 3744 §9.4: limit exceeded must return 403/409/507, got {resp.get('status')!r}"
            ]
        return check_dav_error_body(resp.get("body"), _DAV_MATCHES_WITHIN_LIMITS_TAG)

    return _dispatch_report_kind(
        "I-ACL-012",
        {
            "supported_report_set": lambda: _check_supported_report_presence(
                op, resp, _DAV_PRINCIPAL_PROPERTY_SEARCH_TAG
            ),
            "search_query": lambda: _check_principal_search_query(op, resp, policy),
            "invalid_request": lambda: (
                []
                if resp.get("status") == 400
                else [
                    f"RFC 3744 §9.4: invalid request / non-0 Depth must return 400, got {resp.get('status')!r}"
                ]
            ),
            "limit_exceeded": _limit,
        },
        op.get("kind"),
    )


def _check_principal_property_search_targets_and_access(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-018: RFC 3744 §9.4 DAV:principal-property-search targets and access control."""
    op = ex.operation or {}
    resp = ex.response or {}
    return _dispatch_report_kind(
        "I-ACL-018",
        {
            "denied_target": lambda: _check_principal_search_denied(op, resp, policy),
            "unsupported_target": lambda: _check_principal_match_unsupported(resp),
            "missing_target": lambda: (
                []
                if resp.get("status") == 404
                else [
                    f"Missing target for DAV:principal-property-search must return 404, got {resp.get('status')!r}"
                ]
            ),
        },
        op.get("kind"),
    )


ACL_REPORT_PREDICATES: dict[str, InvariantPredicate] = {
    "acl_principal_prop_set_query": _check_acl_principal_prop_set_query,
    "acl_principal_prop_set_access": _check_acl_principal_prop_set_access,
    "principal_match_query": _check_principal_match_query_report,
    "principal_match_targets_and_access": _check_principal_match_targets_and_access,
    "principal_search_property_set_query": _check_principal_search_property_set_query,
    "principal_search_property_set_errors": _check_principal_search_property_set_errors,
    "principal_property_search_query": _check_principal_property_search_query,
    "principal_property_search_targets_and_access": _check_principal_property_search_targets_and_access,
}
