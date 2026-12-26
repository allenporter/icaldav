"""RFC 3744 §9.4 client principal-property-search predicate (`I-ACL-008`)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import PolicyConfig
from .common import (
    DAV_HREF_TAG,
    DAV_MULTISTATUS_TAG,
    DAV_PROP_TAG,
    DAV_PROPSTAT_TAG,
    DAV_RESPONSE_TAG,
    DAV_STATUS_TAG,
    InvariantPredicate,
    check_dav_error_body,
    parse_http_status_code,
    parse_xml_root,
)

_DAV_PRINCIPAL_SEARCH = "{DAV:}principal-property-search"
_DAV_PROPERTY_SEARCH = "{DAV:}property-search"
_DAV_MATCH = "{DAV:}match"
_DAV_APPLY_PCS = "{DAV:}apply-to-principal-collection-set"
_DAV_MATCHES_WITHIN_LIMITS = "{DAV:}number-of-matches-within-limits"


def _validate_property_search_child(
    elem: ET.Element,
) -> tuple[list[str], str | None, list[str]]:
    """Validate one `<DAV:property-search>` returning `(prop_tags, match_text, errors)`."""
    tags = [child.tag for child in elem]
    if tags != [DAV_PROP_TAG, _DAV_MATCH]:
        return [], None, [f"DAV:property-search must be (prop, match), got {tags!r}"]
    prop_elem, match_elem = elem[0], elem[1]
    prop_tags = [p.tag for p in prop_elem]
    if not prop_tags:
        return (
            [],
            None,
            ["DAV:property-search/DAV:prop must list at least one property"],
        )
    if list(match_elem):
        return [], None, ["DAV:match must contain only character data"]
    return prop_tags, match_elem.text or "", []


def _check_search_criteria_match(
    op: dict[str, Any], matched_criteria: list[tuple[list[str], str | None]]
) -> list[str]:
    exp_prop = op.get("expected_prop_tag")
    exp_match = op.get("expected_match")
    if exp_prop is None and exp_match is None:
        return []
    if any(
        (exp_prop is None or exp_prop in prop_tags)
        and (exp_match is None or match_text == exp_match)
        for prop_tags, match_text in matched_criteria
    ):
        return []
    return [
        f"No single property-search matched prop={exp_prop!r} and match={exp_match!r} "
        f"in {matched_criteria!r}"
    ]


def _parse_principal_search_children(
    root: ET.Element,
) -> tuple[list[tuple[list[str], str | None]], list[str]]:
    """Validate RFC 3744 §9.4 child sequence `(property-search+), prop?, apply-to-principal-collection-set?`."""
    phase = 0
    matched_criteria: list[tuple[list[str], str | None]] = []
    violations: list[str] = []
    for child in root:
        if child.tag == _DAV_PROPERTY_SEARCH and phase == 0:
            prop_tags, match_text, errs = _validate_property_search_child(child)
            violations.extend(errs)
            matched_criteria.append((prop_tags, match_text))
        elif child.tag == DAV_PROP_TAG and matched_criteria and phase < 1:
            phase = 1
            if not list(child):
                violations.append("Top-level DAV:prop must list at least one property")
        elif child.tag == _DAV_APPLY_PCS and matched_criteria and phase < 2:
            phase = 2
            if list(child) or (child.text or "").strip():
                violations.append("DAV:apply-to-principal-collection-set must be empty")
        else:
            violations.append(
                f"Invalid RFC 3744 §9.4 element order or tag: {child.tag!r}"
            )
    if not matched_criteria:
        violations.append("DAV:principal-property-search requires >=1 property-search")
    return matched_criteria, violations


def _validate_principal_search_request(op: dict[str, Any]) -> list[str]:
    """Validate HTTP method, Depth, and RFC 3744 §9.4 DTD order of request XML."""
    violations: list[str] = []
    if op.get("method") != "REPORT":
        violations.append(f"Expected HTTP REPORT, got {op.get('method')!r}")
    if op.get("depth") not in (None, "0"):
        violations.append(f"Depth MUST be '0' or omitted, got {op.get('depth')!r}")
    root, xml_errors = parse_xml_root(op.get("request_body"), _DAV_PRINCIPAL_SEARCH)
    if root is None:
        return violations + xml_errors
    matched_criteria, child_errors = _parse_principal_search_children(root)
    violations.extend(child_errors)
    violations.extend(_check_search_criteria_match(op, matched_criteria))
    return violations


def _extract_ok_props_from_propstat(
    ps: ET.Element,
) -> tuple[dict[str, str], list[str]]:
    """Extract simple text properties from a single 200 OK `<DAV:propstat>`."""
    status_els = [el for el in ps if el.tag == DAV_STATUS_TAG]
    if len(status_els) != 1 or list(status_els[0]):
        return {}, ["DAV:propstat must contain exactly one plain-text DAV:status"]
    status_code = parse_http_status_code(status_els[0].text)
    if status_code is None:
        return {}, [f"Invalid DAV:status line in DAV:propstat: {status_els[0].text!r}"]
    if status_code != 200:
        return {}, []
    ok_props: dict[str, str] = {}
    violations: list[str] = []
    for prop_container in (el for el in ps if el.tag == DAV_PROP_TAG):
        for prop_el in prop_container:
            if list(prop_el):
                violations.append(
                    f"Nested XML value not supported in principal prop check: {prop_el.tag!r}"
                )
            else:
                ok_props[prop_el.tag] = (prop_el.text or "").strip()
    return ok_props, violations


def _parse_single_principal_search_response(
    resp: ET.Element,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Parse one `<DAV:response>` element from a 207 principal search body."""
    href_els = [el for el in resp if el.tag == DAV_HREF_TAG]
    if len(href_els) != 1 or list(href_els[0]) or not (href_els[0].text or "").strip():
        return None, [
            "DAV:response in principal search must have one non-empty DAV:href"
        ]
    propstats = resp.findall(DAV_PROPSTAT_TAG)
    direct_statuses = [el for el in resp if el.tag == DAV_STATUS_TAG]
    if propstats and direct_statuses:
        return None, ["DAV:response cannot combine DAV:propstat and direct DAV:status"]
    if not propstats:
        if (
            len(direct_statuses) != 1
            or list(direct_statuses[0])
            or parse_http_status_code(direct_statuses[0].text) != 200
        ):
            return None, [
                "DAV:response without DAV:propstat must have one HTTP 200 DAV:status"
            ]
    ok_props: dict[str, str] = {}
    violations: list[str] = []
    for ps in propstats:
        ps_props, ps_errs = _extract_ok_props_from_propstat(ps)
        violations.extend(ps_errs)
        ok_props.update(ps_props)
    return {"href": (href_els[0].text or "").strip(), "ok_props": ok_props}, violations


def _extract_expected_principal_entries(
    xml_data: object,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse raw 207 multistatus extracting `(href, 200 OK props only)` entries."""
    root, xml_errors = parse_xml_root(xml_data, DAV_MULTISTATUS_TAG)
    if root is None:
        return [], xml_errors
    entries: list[dict[str, Any]] = []
    violations: list[str] = []
    for resp in root.findall(DAV_RESPONSE_TAG):
        entry, resp_errors = _parse_single_principal_search_response(resp)
        violations.extend(resp_errors)
        if entry is not None:
            entries.append(entry)
    return entries, violations


def _check_principal_search_error_status(
    server_status: object, resp: dict[str, Any]
) -> list[str]:
    error_kind = resp.get("error_kind")
    if server_status == 403 and not check_dav_error_body(
        resp.get("server_response_xml"), _DAV_MATCHES_WITHIN_LIMITS
    ):
        if error_kind == "postcondition_error":
            return []
        return [
            f"HTTP 403 with DAV:number-of-matches-within-limits MUST surface postcondition_error, got {error_kind!r}"
        ]
    if server_status in (401, 403):
        if error_kind == "auth_error":
            return []
        return [f"HTTP {server_status} MUST surface auth_error, got {error_kind!r}"]
    if error_kind == "http_error":
        return []
    return [
        f"Non-207 HTTP {server_status!r} MUST surface http_error, got {error_kind!r}"
    ]


def _check_acl_client_principal_property_search(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-ACL-008: RFC 3744 §9.4 client principal-property-search request & response."""
    op = ex.operation or {}
    resp = ex.response or {}
    violations = _validate_principal_search_request(op)

    server_status = resp.get("server_status")
    if server_status != 207:
        violations.extend(_check_principal_search_error_status(server_status, resp))
        return violations

    error_kind = resp.get("error_kind")
    expected, xml_errors = _extract_expected_principal_entries(
        resp.get("server_response_xml")
    )
    if xml_errors:
        if error_kind in ("xml_error", "http_error"):
            return violations
        return (
            violations
            + xml_errors
            + [
                f"Malformed/invalid 207 XML must fail loudly (xml_error/http_error), got error_kind={error_kind!r}"
            ]
        )
    if error_kind is not None:
        return violations + [
            f"Valid HTTP 207 MUST succeed, got error_kind={error_kind!r}"
        ]
    returned = resp.get("returned_entries")
    if returned != expected:
        violations.append(
            f"Parsed principals mismatch: expected {expected!r}, got {returned!r}"
        )
    return violations


ACL_SEARCH_PREDICATES: dict[str, InvariantPredicate] = {
    "acl_client_principal_property_search": _check_acl_client_principal_property_search,
}
