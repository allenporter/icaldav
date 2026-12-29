"""Clean-room RFC 5995 POST Add-Member invariant predicates (`I-ADDMEMBER-001` .. `I-ADDMEMBER-004`)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import unquote, urljoin, urlparse

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    AddMemberAllpropMode,
    PolicyConfig,
    SupportedLivePropertySetAllpropMode,
)
from .common import InvariantPredicate, check_dav_error_body

_DAV_NS = "DAV:"
_DAV_ADD_MEMBER = f"{{{_DAV_NS}}}add-member"
_DAV_HREF = f"{{{_DAV_NS}}}href"
_DAV_ERROR = f"{{{_DAV_NS}}}error"
_DAV_PROP = f"{{{_DAV_NS}}}prop"
_DAV_SUPPORTED_LIVE_PROPERTY_SET = f"{{{_DAV_NS}}}supported-live-property-set"
_DAV_SUPPORTED_LIVE_PROPERTY = f"{{{_DAV_NS}}}supported-live-property"
_PROTECTED_PROP_ERROR = f"{{{_DAV_NS}}}cannot-modify-protected-property"
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _allow_tokens(allow_header: object) -> set[str]:
    if not isinstance(allow_header, str):
        return set()
    return {tok.strip() for tok in allow_header.split(",") if tok.strip()}


def _normalized_origin(uri: str) -> tuple[str, str, int | None] | None:
    parsed = urlparse(uri)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme not in _DEFAULT_PORTS or not host:
        return None
    port = parsed.port if parsed.port is not None else _DEFAULT_PORTS[scheme]
    return (scheme, host, port)


def _is_same_server_add_member_uri(add_member_href: str, collection_uri: str) -> bool:
    if not add_member_href or any(ch.isspace() for ch in add_member_href):
        return False
    if "#" in add_member_href:
        return False
    col_origin = _normalized_origin(collection_uri)
    resolved = urljoin(collection_uri, add_member_href)
    resolved_origin = _normalized_origin(resolved)
    return (
        col_origin is not None
        and resolved_origin is not None
        and col_origin == resolved_origin
    )


def _is_direct_collection_member(location: str, collection_uri: str) -> bool:
    if not location or "?" in location or "#" in location:
        return False
    if any(ch.isspace() for ch in location):
        return False
    col_origin = _normalized_origin(collection_uri)
    resolved = urljoin(collection_uri, location)
    if col_origin is None or _normalized_origin(resolved) != col_origin:
        return False
    col_path = urlparse(collection_uri).path
    prefix = col_path if col_path.endswith("/") else f"{col_path}/"
    loc_path = urlparse(resolved).path
    if not loc_path.startswith(prefix):
        return False
    remainder = loc_path[len(prefix) :]
    decoded = unquote(remainder)
    return bool(remainder) and "/" not in remainder and decoded not in (".", "..")


def _parse_add_member_element(xml_text: object) -> tuple[str | None, list[str]]:
    if not isinstance(xml_text, str) or not xml_text.strip():
        return None, ["DAV:add-member XML must be a non-empty string"]
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as err:
        return None, [f"Invalid DAV:add-member XML: {err}"]
    if root.tag != _DAV_ADD_MEMBER:
        return None, [f"Expected root element {_DAV_ADD_MEMBER}, got {root.tag!r}"]
    violations: list[str] = []
    if root.text and root.text.strip():
        violations.append("DAV:add-member must not contain bare text outside DAV:href")
    dav_children = [c for c in root if c.tag.startswith(f"{{{_DAV_NS}}}")]
    if len(dav_children) != 1 or dav_children[0].tag != _DAV_HREF:
        violations.append(
            "DAV:add-member must contain exactly one DAV:href child (RFC 5995 §3.2.1)"
        )
        return None, violations
    href = (dav_children[0].text or "").strip()
    if not href:
        violations.append("DAV:add-member DAV:href child must be non-empty")
        return None, violations
    return href, violations


def _parse_error_tags(body: object) -> set[str] | None:
    if not isinstance(body, str) or not body.strip():
        return None
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return None
    if root.tag != _DAV_ERROR:
        return None
    return {child.tag for child in root}


def _parse_supported_live_property_set(
    xml_text: object,
) -> tuple[set[str], list[str]]:
    if not isinstance(xml_text, str) or not xml_text.strip():
        return set(), ["DAV:supported-live-property-set XML must be non-empty"]
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as err:
        return set(), [f"Invalid DAV:supported-live-property-set XML: {err}"]
    if root.tag != _DAV_SUPPORTED_LIVE_PROPERTY_SET:
        return set(), [f"Expected {_DAV_SUPPORTED_LIVE_PROPERTY_SET}, got {root.tag!r}"]
    return _extract_supported_live_props(root)


def _extract_supported_live_props(root: ET.Element) -> tuple[set[str], list[str]]:
    props: set[str] = set()
    violations: list[str] = []
    for child in root:
        if not child.tag.startswith(f"{{{_DAV_NS}}}"):
            continue
        if child.tag != _DAV_SUPPORTED_LIVE_PROPERTY:
            violations.append(
                f"Unexpected DAV child {child.tag!r} in DAV:supported-live-property-set"
            )
            continue
        dav_prop_children = [c for c in child if c.tag.startswith(f"{{{_DAV_NS}}}")]
        if len(dav_prop_children) != 1 or dav_prop_children[0].tag != _DAV_PROP:
            violations.append(
                "Each DAV:supported-live-property must contain exactly one DAV:prop child"
            )
            continue
        prop_elems = list(dav_prop_children[0])
        if len(prop_elems) != 1:
            violations.append(
                "Each DAV:supported-live-property/DAV:prop must wrap exactly one property element"
            )
            continue
        props.add(prop_elems[0].tag)
    return props, violations


def _check_add_member_uri_and_post_creation(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ADDMEMBER-001: RFC 5995 §3.1 same-server Add-Member URI & POST member creation."""
    del policy
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    kind = op.get("kind")

    collection_uri = op.get("collection_uri")
    add_member_href = op.get("add_member_href")
    violations: list[str] = []

    if (
        not isinstance(collection_uri, str)
        or not isinstance(add_member_href, str)
        or not _is_same_server_add_member_uri(add_member_href, collection_uri)
    ):
        violations.append(
            f"Add-Member URI {add_member_href!r} must identify a resource on the same server "
            f"(host and port) as collection {collection_uri!r}"
        )

    if kind == "validate_add_member_uri":
        if "POST" not in _allow_tokens(resp.get("allow_header")):
            violations.append("Allow header on Add-Member URI must advertise POST")
        return violations

    if kind == "post_add_member_create":
        return violations + _check_post_create_outcome(op, resp, after, collection_uri)

    raise ValueError(f"Unknown I-ADDMEMBER-001 operation kind: {kind!r}")


def _check_post_create_outcome(
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    collection_uri: object,
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 201:
        violations.append(
            f"POST to Add-Member URI must return 201 Created, got {resp.get('status')!r}"
        )
    location = resp.get("location")
    if (
        not isinstance(location, str)
        or not isinstance(collection_uri, str)
        or not _is_direct_collection_member(location, collection_uri)
    ):
        violations.append(
            f"POST Location {location!r} must be a direct internal member of {collection_uri!r}"
        )
    if after.get("get_status") != 200:
        violations.append(
            f"GET on created member must return 200, got {after.get('get_status')!r}"
        )
    if after.get("get_body") != op.get("expected_body"):
        violations.append(
            f"GET body mismatch: expected {op.get('expected_body')!r}, got {after.get('get_body')!r}"
        )
    return violations


def _check_collection_add_member_prop(
    op: dict[str, Any],
    resp: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    violations: list[str] = []
    if resp.get("propfind_prop_status") != 200:
        violations.append(
            f"PROPFIND/prop for DAV:add-member on collection must return 200, got {resp.get('propfind_prop_status')!r}"
        )
    href, xml_errors = _parse_add_member_element(resp.get("propfind_prop_xml"))
    violations.extend(xml_errors)
    collection_uri = op.get("collection_uri")
    if (
        href is not None
        and isinstance(collection_uri, str)
        and not _is_same_server_add_member_uri(href, collection_uri)
    ):
        violations.append(
            f"DAV:add-member href {href!r} must be on the same server as {collection_uri!r}"
        )
    if (
        policy.add_member_allprop_mode == AddMemberAllpropMode.EXCLUDE
        and resp.get("in_allprop") is not False
    ):
        violations.append(
            "DAV:add-member must be omitted from bare PROPFIND/allprop under EXCLUDE policy"
        )
    if resp.get("allprop_include_status") != 200:
        violations.append(
            f"PROPFIND allprop+include for DAV:add-member must return 200, got {resp.get('allprop_include_status')!r}"
        )
    if resp.get("in_propname") is not True:
        violations.append("PROPFIND/propname on collection must list DAV:add-member")
    violations.extend(_check_add_member_proppatch_protected(resp))
    return violations


def _check_add_member_proppatch_protected(resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("proppatch_set_status") != 403:
        violations.append(
            f"PROPPATCH set on DAV:add-member must return 403, got {resp.get('proppatch_set_status')!r}"
        )
    violations.extend(
        check_dav_error_body(resp.get("proppatch_set_error_xml"), _PROTECTED_PROP_ERROR)
    )
    if resp.get("proppatch_remove_status") != 403:
        violations.append(
            f"PROPPATCH remove on DAV:add-member must return 403, got {resp.get('proppatch_remove_status')!r}"
        )
    violations.extend(
        check_dav_error_body(
            resp.get("proppatch_remove_error_xml"), _PROTECTED_PROP_ERROR
        )
    )
    return violations


def _check_add_member_property_semantics(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ADDMEMBER-002: RFC 5995 §3.2.1 DAV:add-member DTD, PROPFIND matrix, protection, and omission."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")

    if kind == "collection_add_member_prop":
        return _check_collection_add_member_prop(op, resp, policy)

    if kind == "non_collection_add_member_omitted":
        violations: list[str] = []
        if resp.get("propfind_prop_status") != 404:
            violations.append(
                f"DAV:add-member on {op.get('resource_kind')!r} must return 404, got {resp.get('propfind_prop_status')!r}"
            )
        if resp.get("in_allprop") is not False:
            violations.append(
                f"DAV:add-member on {op.get('resource_kind')!r} must be absent from allprop"
            )
        if resp.get("in_propname") is not False:
            violations.append(
                f"DAV:add-member on {op.get('resource_kind')!r} must be absent from propname"
            )
        return violations

    raise ValueError(f"Unknown I-ADDMEMBER-002 operation kind: {kind!r}")


def _check_add_member_put_precondition_parity(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ADDMEMBER-003: RFC 5995 §3.1 PUT creation preconditions apply identically to POST."""
    del policy
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    if op.get("kind") != "put_post_precondition_parity":
        raise ValueError(f"Unknown I-ADDMEMBER-003 operation kind: {op.get('kind')!r}")

    violations: list[str] = []
    scenario = op.get("scenario")
    put_status = resp.get("put_status")
    post_status = resp.get("post_status")
    if not isinstance(put_status, int) or put_status < 400:
        violations.append(
            f"PUT baseline for precondition scenario {scenario!r} must fail (4xx/5xx), got {put_status!r}"
        )
    if post_status != put_status:
        violations.append(
            f"POST status {post_status!r} must match PUT precondition failure status {put_status!r}"
        )

    put_tags = _parse_error_tags(resp.get("put_body"))
    post_tags = _parse_error_tags(resp.get("post_body"))
    expected_tag = op.get("expected_error_tag")
    if isinstance(expected_tag, str) and (
        put_tags is None or expected_tag not in put_tags
    ):
        violations.append(
            f"PUT error body must include {expected_tag!r}, got {put_tags!r}"
        )
    if post_tags != put_tags:
        violations.append(
            f"POST <DAV:error> tags {post_tags!r} must match PUT tags {put_tags!r}"
        )
    if after.get("member_count_before") != after.get("member_count_after"):
        violations.append(
            f"Failed POST altered collection membership: "
            f"{after.get('member_count_before')!r} -> {after.get('member_count_after')!r}"
        )
    return violations


def _check_supported_live_property_set_semantics(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ADDMEMBER-004: RFC 5995 §3.2.1 / RFC 3253 §3.1.4 DAV:supported-live-property-set."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")

    if kind == "collection_supported_live_property_set":
        return _check_collection_slps(op, resp, policy)

    if kind == "non_collection_supported_live_property_set":
        violations: list[str] = []
        if resp.get("propfind_prop_status") != 200:
            violations.append(
                f"PROPFIND/prop for DAV:supported-live-property-set must return 200, got {resp.get('propfind_prop_status')!r}"
            )
        props, xml_errors = _parse_supported_live_property_set(
            resp.get("propfind_prop_xml")
        )
        violations.extend(xml_errors)
        forbidden = op.get("forbidden_properties") or []
        present_forbidden = [p for p in forbidden if p in props]
        if present_forbidden:
            violations.append(
                f"DAV:supported-live-property-set on {op.get('resource_kind')!r} must omit {present_forbidden!r}"
            )
        return violations

    raise ValueError(f"Unknown I-ADDMEMBER-004 operation kind: {kind!r}")


def _check_collection_slps(
    op: dict[str, Any],
    resp: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    violations: list[str] = []
    if resp.get("propfind_prop_status") != 200:
        violations.append(
            f"PROPFIND/prop for DAV:supported-live-property-set must return 200, got {resp.get('propfind_prop_status')!r}"
        )
    props, xml_errors = _parse_supported_live_property_set(
        resp.get("propfind_prop_xml")
    )
    violations.extend(xml_errors)
    expected = op.get("expected_properties") or []
    missing = [p for p in expected if p not in props]
    if missing:
        violations.append(
            f"DAV:supported-live-property-set on collection missing {missing!r}"
        )
    if (
        policy.supported_live_property_set_allprop_mode
        == SupportedLivePropertySetAllpropMode.EXCLUDE
        and resp.get("in_allprop") is not False
    ):
        violations.append(
            "DAV:supported-live-property-set must be omitted from bare PROPFIND/allprop under EXCLUDE policy"
        )
    if resp.get("allprop_include_status") != 200:
        violations.append(
            f"PROPFIND allprop+include for DAV:supported-live-property-set must return 200, got {resp.get('allprop_include_status')!r}"
        )
    if resp.get("in_propname") is not True:
        violations.append(
            "PROPFIND/propname on collection must list DAV:supported-live-property-set"
        )
    if resp.get("proppatch_status") != 403:
        violations.append(
            f"PROPPATCH on DAV:supported-live-property-set must return 403, got {resp.get('proppatch_status')!r}"
        )
    violations.extend(
        check_dav_error_body(resp.get("proppatch_error_xml"), _PROTECTED_PROP_ERROR)
    )
    return violations


ADD_MEMBER_PREDICATES: dict[str, InvariantPredicate] = {
    "add_member_uri_and_post_creation": _check_add_member_uri_and_post_creation,
    "add_member_property_semantics": _check_add_member_property_semantics,
    "add_member_put_precondition_parity": _check_add_member_put_precondition_parity,
    "supported_live_property_set_semantics": _check_supported_live_property_set_semantics,
}
