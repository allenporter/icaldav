"""Clean-room WebDAV PROPFIND and live metadata predicates (`I-PROPFIND-001` .. `I-PROPFIND-003`)."""

from __future__ import annotations

from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    CopyCreationdateMode,
    MoveCreationdateMode,
    PolicyConfig,
    PropnameRestrictedPropMode,
)
from .common import (
    InvariantPredicate,
    is_strong_etag,
    is_valid_http_date,
    is_valid_rfc3339_datetime,
    is_weak_etag,
    parse_rfc3339_timestamp,
)

_XML_MEDIA_TYPES = frozenset({"application/xml", "text/xml"})
_DAV_RESOURCETYPE = "{DAV:}resourcetype"
_DAV_GETETAG = "{DAV:}getetag"
_DAV_DISPLAYNAME = "{DAV:}displayname"
_DAV_CREATIONDATE = "{DAV:}creationdate"
_DAV_GETCONTENTLENGTH = "{DAV:}getcontentlength"
_DAV_GETCONTENTTYPE = "{DAV:}getcontenttype"
_DAV_GETLASTMODIFIED = "{DAV:}getlastmodified"


def _check_xml_207_envelope(resp: dict[str, Any], op: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 4918 §9.1: PROPFIND must return 207 Multi-Status, got {resp.get('status')!r}"
        )
    media = str(resp.get("content_type") or "").split(";", 1)[0].strip().lower()
    if media not in _XML_MEDIA_TYPES:
        violations.append(
            f"RFC 4918 §9.1: PROPFIND Content-Type must be application/xml or text/xml, "
            f"got {resp.get('content_type')!r}"
        )
    href = resp.get("href")
    if not isinstance(href, str) or not href:
        violations.append(
            f"RFC 4918 §9.1: response must contain non-empty href, got {href!r}"
        )
    elif "expected_href" in op and href != op["expected_href"]:
        violations.append(f"Response href {href!r} != expected {op['expected_href']!r}")
    return violations


def _index_propstats(
    resp: dict[str, Any],
) -> tuple[dict[int, dict[str, dict[str, Any]]], list[str]]:
    propstats = resp.get("propstats")
    if not isinstance(propstats, list) or not propstats:
        return {}, ["RFC 4918 §14.22: response must include at least one propstat"]
    by_status: dict[int, dict[str, dict[str, Any]]] = {}
    seen_tags: set[str] = set()
    violations: list[str] = []
    for ps in propstats:
        status = ps.get("status")
        props = ps.get("props")
        if not isinstance(status, int) or not isinstance(props, list) or not props:
            violations.append(f"Malformed propstat entry: {ps!r}")
            continue
        bucket = by_status.setdefault(status, {})
        for prop in props:
            tag = prop.get("tag")
            if not isinstance(tag, str) or not tag:
                violations.append(f"Malformed prop entry: {prop!r}")
                continue
            if tag in seen_tags:
                violations.append(
                    f"RFC 4918 §9.1: property {tag!r} appeared more than once in response"
                )
            seen_tags.add(tag)
            bucket[tag] = prop
    return by_status, violations


def _check_error_props_empty(
    by_status: dict[int, dict[str, dict[str, Any]]],
) -> list[str]:
    violations: list[str] = []
    for code, bucket in by_status.items():
        if 200 <= code < 300:
            continue
        for tag, prop in bucket.items():
            text = prop.get("text")
            children = prop.get("child_tags") or []
            if (isinstance(text, str) and text.strip()) or children:
                violations.append(
                    f"Non-200 ({code}) propstat for {tag!r} must not leak value: {prop!r}"
                )
    return violations


def _check_explicit_prop(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    violations = _check_xml_207_envelope(resp, op)
    by_status, ps_violations = _index_propstats(resp)
    violations.extend(ps_violations)
    violations.extend(_check_error_props_empty(by_status))
    for key, code in (
        ("expected_found", 200),
        ("expected_not_found", 404),
        ("expected_forbidden", 403),
    ):
        for tag in op.get(key, ()):
            if tag not in by_status.get(code, {}):
                violations.append(
                    f"Expected property {tag!r} in {code} propstat; got {sorted(by_status.get(code, {}))!r}"
                )
    return violations


def _check_propname_restricted(
    op: dict[str, Any],
    by_status: dict[int, dict[str, dict[str, Any]]],
    policy: PolicyConfig,
) -> list[str]:
    violations: list[str] = []
    all_tags = {tag for bucket in by_status.values() for tag in bucket}
    ok_props = by_status.get(200, {})
    for tag in op.get("must_omit", ()):
        if (
            policy.propname_restricted_prop_mode
            == PropnameRestrictedPropMode.OMIT_RESTRICTED
            and tag in all_tags
        ):
            violations.append(
                f"DAV:propname (OMIT_RESTRICTED) leaked restricted property {tag!r}"
            )
        elif tag in ok_props:
            violations.append(f"DAV:propname 200 leaked restricted property {tag!r}")
    return violations


def _check_propname(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    violations = _check_xml_207_envelope(resp, op)
    by_status, ps_violations = _index_propstats(resp)
    violations.extend(ps_violations)
    violations.extend(_check_error_props_empty(by_status))
    if 404 in by_status:
        violations.append(
            f"RFC 4918 §9.1: DAV:propname must not emit 404 propstats, got {sorted(by_status[404])!r}"
        )
    ok_props = by_status.get(200, {})
    for tag, prop in ok_props.items():
        text = prop.get("text")
        children = prop.get("child_tags") or []
        if (isinstance(text, str) and text.strip()) or children:
            violations.append(
                f"RFC 4918 §9.1: DAV:propname must return empty elements, got value on {tag!r}: {prop!r}"
            )
    for tag in op.get("must_include", ()):
        if tag not in ok_props:
            violations.append(f"DAV:propname 200 missing expected property {tag!r}")
    violations.extend(_check_propname_restricted(op, by_status, policy))
    return violations


def _check_allprop_and_include(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    violations = _check_xml_207_envelope(resp, op)
    by_status, ps_violations = _index_propstats(resp)
    violations.extend(ps_violations)
    violations.extend(_check_error_props_empty(by_status))
    if op.get("bare_allprop") and 404 in by_status:
        violations.append(
            f"RFC 4918 §9.1: bare DAV:allprop must not emit 404 propstats, got {sorted(by_status[404])!r}"
        )
    for key, code in (
        ("must_include_200", 200),
        ("must_include_404", 404),
        ("must_include_403", 403),
    ):
        for tag in op.get(key, ()):
            if tag not in by_status.get(code, {}):
                violations.append(
                    f"DAV:allprop(+include) expected {tag!r} in {code} propstat"
                )
    for tag in op.get("must_omit_200", ()):
        if tag in by_status.get(200, {}):
            violations.append(f"DAV:allprop 200 unexpectedly included {tag!r}")
    return violations


def _check_resourcetype_prop(
    op: dict[str, Any], ok_props: dict[str, dict[str, Any]]
) -> list[str]:
    rt = ok_props.get(_DAV_RESOURCETYPE)
    if rt is None:
        return [
            "RFC 4918 §15.9: DAV:resourcetype MUST be defined on every DAV resource"
        ]
    violations: list[str] = []
    rt_text = rt.get("text")
    if isinstance(rt_text, str) and rt_text.strip():
        violations.append(
            f"RFC 4918 §15.9: DAV:resourcetype MUST NOT contain text, got {rt_text!r}"
        )
    if "expected_resourcetype" in op and sorted(rt.get("child_tags") or []) != sorted(
        op["expected_resourcetype"]
    ):
        violations.append(
            f"DAV:resourcetype children {rt.get('child_tags')!r} != expected {op['expected_resourcetype']!r}"
        )
    return violations


def _check_getetag_and_displayname(
    op: dict[str, Any], ok_props: dict[str, dict[str, Any]]
) -> list[str]:
    violations: list[str] = []
    if op.get("expect_getetag"):
        etag_prop = ok_props.get(_DAV_GETETAG)
        etag_val = etag_prop.get("text") if etag_prop else None
        if etag_prop and (etag_prop.get("child_tags") or []):
            violations.append("RFC 4918 §15.6: DAV:getetag must be #PCDATA-only")
        if not (is_strong_etag(etag_val) or is_weak_etag(etag_val)):
            violations.append(
                f"RFC 4918 §15.6: DAV:getetag must be a valid HTTP entity-tag, got {etag_val!r}"
            )
        elif "get_etag" in op and etag_val != op["get_etag"]:
            violations.append(
                f"RFC 4918 §15.6: DAV:getetag {etag_val!r} != GET ETag {op['get_etag']!r}"
            )
    if "expected_displayname" in op:
        dn_prop = ok_props.get(_DAV_DISPLAYNAME)
        if dn_prop and (dn_prop.get("child_tags") or []):
            violations.append("RFC 4918 §15.2: DAV:displayname must be #PCDATA-only")
        dn_val = dn_prop.get("text") if dn_prop else None
        if dn_val != op["expected_displayname"]:
            violations.append(
                f"RFC 4918 §15.2: DAV:displayname {dn_val!r} != expected {op['expected_displayname']!r}"
            )
    return violations


def _check_core_metadata(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    violations = _check_xml_207_envelope(resp, op)
    by_status, ps_violations = _index_propstats(resp)
    violations.extend(ps_violations)
    violations.extend(_check_error_props_empty(by_status))
    ok_props = by_status.get(200, {})
    violations.extend(_check_resourcetype_prop(op, ok_props))
    violations.extend(_check_getetag_and_displayname(op, ok_props))
    return violations


def _check_invalid_request(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    status = resp.get("status")
    allowed = (400,) if op.get("malformed_xml") else (400, 422)
    if status not in allowed:
        return [
            f"RFC 4918 §8.2/§11.2/§14.20: invalid PROPFIND body must return {allowed!r}, got {status!r}"
        ]
    return []


def check_propfind_multistatus_and_grammar(
    example: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-PROPFIND-001: RFC 4918 §9.1/§14.8/§14.20/§14.22 explicit prop, allprop+include, grammar."""
    op = example.operation or {}
    resp = example.response or {}
    kind = str(op.get("kind", ""))
    if kind == "explicit_prop":
        return _check_explicit_prop(op, resp)
    if kind == "allprop_and_include":
        return _check_allprop_and_include(op, resp)
    if kind == "invalid_request":
        return _check_invalid_request(op, resp)
    raise ValueError(
        f"Unknown propfind_multistatus_and_grammar operation kind: {kind!r}"
    )


def check_propfind_propname_and_core_metadata(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PROPFIND-003: RFC 4918 §9.1/§15.2/§15.6/§15.9 DAV:propname and core live metadata."""
    op = example.operation or {}
    resp = example.response or {}
    kind = str(op.get("kind", ""))
    if kind == "propname":
        return _check_propname(op, resp, policy)
    if kind == "core_metadata":
        return _check_core_metadata(op, resp)
    raise ValueError(
        f"Unknown propfind_propname_and_core_metadata operation kind: {kind!r}"
    )


def _check_get_header_prop(
    ok_props: dict[str, dict[str, Any]],
    tag: str,
    header_val: object,
    section: str,
    *,
    require_digits: bool = False,
    require_http_date: bool = False,
) -> list[str]:
    if header_val is None:
        return []
    prop = ok_props.get(tag)
    if prop is None:
        return [
            f"RFC 4918 {section}: {tag} MUST be defined when GET returns the header"
        ]
    violations: list[str] = []
    if prop.get("child_tags") or []:
        violations.append(f"RFC 4918 {section}: {tag} must be #PCDATA-only")
    text = prop.get("text")
    if not isinstance(text, str):
        return [
            *violations,
            f"RFC 4918 {section}: {tag} must be string text, got {text!r}",
        ]
    if text != str(header_val).strip():
        violations.append(
            f"RFC 4918 {section}: {tag} {text!r} != GET header {str(header_val).strip()!r}"
        )
    if require_digits and not (text.isascii() and text.isdigit()):
        violations.append(
            f"RFC 4918 {section}: {tag} must be non-negative ASCII digits, got {text!r}"
        )
    if require_http_date and not is_valid_http_date(text):
        violations.append(
            f"RFC 4918 {section}: {tag} must be an HTTP-date in GMT, got {text!r}"
        )
    return violations


def _check_creationdate_prop(
    ok_props: dict[str, dict[str, Any]],
    by_status: dict[int, dict[str, dict[str, Any]]],
    op: dict[str, Any],
) -> list[str]:
    prop = ok_props.get(_DAV_CREATIONDATE)
    if prop is None:
        if op.get("creationdate_optional"):
            if op.get("require_creationdate_tag") and _DAV_CREATIONDATE not in (
                by_status.get(404, {})
            ):
                return [
                    "RFC 4918 §15.1: explicit DAV:creationdate request must report 200 or 404"
                ]
            return []
        return [
            "RFC 4918 §15.1: DAV:creationdate expected in 200 propstat for this case"
        ]
    violations: list[str] = []
    if prop.get("child_tags") or []:
        violations.append("RFC 4918 §15.1: DAV:creationdate must be #PCDATA-only")
    text = prop.get("text")
    if not is_valid_rfc3339_datetime(text):
        violations.append(
            f"RFC 4918 §15.1: DAV:creationdate must be valid RFC 3339 date-time, got {text!r}"
        )
    return violations


def _check_live_metadata_parity(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    violations = _check_xml_207_envelope(resp, op)
    by_status, ps_violations = _index_propstats(resp)
    violations.extend(ps_violations)
    violations.extend(_check_error_props_empty(by_status))
    ok_props = by_status.get(200, {})
    not_found_props = by_status.get(404, {})
    for tag in op.get("expected_not_found", ()):
        if tag not in not_found_props:
            violations.append(
                f"Expected metadata property {tag!r} in 404 propstat; got {sorted(not_found_props)!r}"
            )
    violations.extend(
        _check_get_header_prop(
            ok_props,
            _DAV_GETCONTENTLENGTH,
            op.get("get_content_length"),
            "§15.4",
            require_digits=True,
        )
    )
    violations.extend(
        _check_get_header_prop(
            ok_props,
            _DAV_GETCONTENTTYPE,
            op.get("get_content_type"),
            "§15.5",
        )
    )
    violations.extend(
        _check_get_header_prop(
            ok_props,
            _DAV_GETLASTMODIFIED,
            op.get("get_last_modified"),
            "§15.7",
            require_http_date=True,
        )
    )
    violations.extend(_check_creationdate_prop(ok_props, by_status, op))
    return violations


def _check_getcontentlength_protected(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 4918 §15.4/§9.2: PROPPATCH on DAV:getcontentlength must return 207, got {resp.get('status')!r}"
        )
    prop_statuses = resp.get("prop_statuses") or {}
    if prop_statuses.get(_DAV_GETCONTENTLENGTH) != 403:
        violations.append(
            f"RFC 4918 §15.4: computed DAV:getcontentlength MUST be protected (403), "
            f"got {prop_statuses.get(_DAV_GETCONTENTLENGTH)!r}"
        )
    for sibling in op.get("sibling_props", ()):
        if prop_statuses.get(sibling) != 424:
            violations.append(
                f"RFC 4918 §9.2: sibling property {sibling!r} must return 424, "
                f"got {prop_statuses.get(sibling)!r}"
            )
    return violations


def _check_creationdate_transfer(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    kind = op.get("kind")
    src_raw = op.get("source_creationdate")
    dst_raw = resp.get("dest_creationdate")
    src_key = parse_rfc3339_timestamp(src_raw)
    dst_key = parse_rfc3339_timestamp(dst_raw)
    if src_key is None or dst_key is None:
        return [
            f"RFC 4918 §15.1: source ({src_raw!r}) and destination ({dst_raw!r}) "
            "DAV:creationdate must be valid RFC 3339 date-time values"
        ]
    if kind == "copy_new_creationdate":
        if (
            policy.copy_creationdate_mode == CopyCreationdateMode.REINITIALIZE
            and dst_key <= src_key
        ):
            return [
                f"RFC 4918 §15.1: unmapped COPY (201) must re-initialize DAV:creationdate "
                f"(src={src_raw!r}, dst={dst_raw!r})"
            ]
        return []
    if (
        policy.move_creationdate_mode == MoveCreationdateMode.PRESERVE
        and dst_key != src_key
    ):
        return [
            f"RFC 4918 §15.1: MOVE must preserve DAV:creationdate "
            f"(src={src_raw!r}, dst={dst_raw!r})"
        ]
    return []


def check_standard_live_metadata(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PROPFIND-002: RFC 4918 §15.1/§15.4/§15.5/§15.7 live metadata parity and lifecycle."""
    op = example.operation or {}
    resp = example.response or {}
    kind = str(op.get("kind", ""))
    if kind == "header_parity":
        return _check_live_metadata_parity(op, resp)
    if kind == "getcontentlength_protected":
        return _check_getcontentlength_protected(op, resp)
    if kind in ("copy_new_creationdate", "move_creationdate"):
        return _check_creationdate_transfer(op, resp, policy)
    raise ValueError(f"Unknown standard_live_metadata operation kind: {kind!r}")


PROPFIND_PREDICATES: dict[str, InvariantPredicate] = {
    "propfind_multistatus_and_grammar": check_propfind_multistatus_and_grammar,
    "standard_live_metadata": check_standard_live_metadata,
    "propfind_propname_and_core_metadata": check_propfind_propname_and_core_metadata,
}
