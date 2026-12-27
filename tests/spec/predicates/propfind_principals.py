"""Clean-room `/principals/` PROPFIND Depth: 1 enumeration predicate (`I-PROPFIND-005`)."""

from __future__ import annotations

from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import PolicyConfig
from .common import InvariantPredicate, check_dav_error_body

_XML_MEDIA_TYPES = frozenset({"application/xml", "text/xml"})
_DAV_RESOURCETYPE = "{DAV:}resourcetype"
_DAV_COLLECTION = "{DAV:}collection"
_DAV_PRINCIPAL = "{DAV:}principal"
_DAV_DISPLAYNAME = "{DAV:}displayname"
_NEED_PRIVILEGES_TAG = "{DAV:}need-privileges"


def _index_entries(
    resp: dict[str, Any],
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 4918 §9.1: PROPFIND /principals/ must return 207, got {resp.get('status')!r}"
        )
    media = str(resp.get("content_type") or "").split(";", 1)[0].strip().lower()
    if media not in _XML_MEDIA_TYPES:
        violations.append(
            f"RFC 4918 §9.1: PROPFIND Content-Type must be XML, got {resp.get('content_type')!r}"
        )
    entries = resp.get("entries")
    if not isinstance(entries, list) or not entries:
        return {}, [
            *violations,
            "RFC 4918 §9.1: multistatus must contain at least one response",
        ]
    by_href: dict[str, dict[str, Any]] = {}
    for entry in entries:
        href = entry.get("href")
        if not isinstance(href, str) or not href:
            violations.append(
                f"RFC 4918 §9.1: response must have non-empty href, got {href!r}"
            )
            continue
        if href in by_href:
            violations.append(
                f"RFC 4918 §5.2: duplicate response href {href!r} in multistatus"
            )
            continue
        by_href[href] = entry
    return by_href, violations


def _index_entry_propstats(
    href: str, entry: dict[str, Any]
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    propstats = entry.get("propstats")
    if not isinstance(propstats, list) or not propstats:
        return {}, [f"RFC 4918 §14.22: {href!r} missing propstat"]
    ok_props: dict[str, dict[str, Any]] = {}
    seen_tags: set[str] = set()
    violations: list[str] = []
    for ps in propstats:
        status = ps.get("status")
        if not isinstance(status, int):
            violations.append(f"Malformed propstat status on {href!r}: {status!r}")
            continue
        props = ps.get("props") or []
        for prop in props:
            tag = str(prop.get("tag") or "")
            if tag in seen_tags:
                violations.append(
                    f"RFC 4918 §9.1: duplicate property {tag!r} on {href!r}"
                )
            seen_tags.add(tag)
            if 200 <= status < 300:
                ok_props[tag] = prop
            elif (
                (isinstance(prop.get("text"), str) and prop["text"].strip())
                or (prop.get("child_tags") or [])
                or (prop.get("hrefs") or [])
            ):
                violations.append(
                    f"Non-200 ({status}) propstat leaked value for {tag!r} on {href!r}"
                )
    return ok_props, violations


def _check_member_core_props(
    href: str, check: dict[str, Any], ok_props: dict[str, dict[str, Any]]
) -> list[str]:
    violations: list[str] = []
    rt = ok_props.get(_DAV_RESOURCETYPE)
    rt_tags = rt.get("child_tags") or [] if rt is not None else []
    if check.get("require_principal_resourcetype") and _DAV_PRINCIPAL not in rt_tags:
        violations.append(
            f"RFC 3744 §4: {href!r} DAV:resourcetype must include DAV:principal"
        )
    if check.get("require_collection_resourcetype") and _DAV_COLLECTION not in rt_tags:
        violations.append(
            f"RFC 4918 §5.2: {href!r} DAV:resourcetype must include DAV:collection"
        )
    if check.get("forbid_principal_resourcetype") and _DAV_PRINCIPAL in rt_tags:
        violations.append(
            f"RFC 4918 §5.2 / RFC 3744 §4: {href!r} virtual collection must not report DAV:principal"
        )
    if "expected_displayname" in check:
        dn = ok_props.get(_DAV_DISPLAYNAME)
        dn_val = dn.get("text") if dn else None
        if not isinstance(dn_val, str) or not dn_val.strip():
            violations.append(
                f"RFC 3744 §4: {href!r} must have non-empty DAV:displayname"
            )
        elif dn_val != check["expected_displayname"]:
            violations.append(
                f"RFC 3744 §4: {href!r} DAV:displayname {dn_val!r} != {check['expected_displayname']!r}"
            )
    return violations


def _check_member_props(
    check: dict[str, Any], ok_props: dict[str, dict[str, Any]]
) -> list[str]:
    href = check["href"]
    violations = _check_member_core_props(href, check, ok_props)
    for tag, exp_hrefs in (check.get("expected_href_props") or {}).items():
        prop = ok_props.get(tag)
        got_hrefs = prop.get("hrefs") if prop else None
        if got_hrefs != exp_hrefs:
            violations.append(
                f"{href!r} {tag} hrefs {got_hrefs!r} != expected {exp_hrefs!r}"
            )
    for tag, exp_text in (check.get("expected_text_props") or {}).items():
        prop = ok_props.get(tag)
        got_text = prop.get("text") if prop else None
        if got_text != exp_text:
            violations.append(
                f"{href!r} {tag} text {got_text!r} != expected {exp_text!r}"
            )
    return violations


def _check_member_checks(
    op: dict[str, Any], ok_by_href: dict[str, dict[str, dict[str, Any]]]
) -> list[str]:
    violations: list[str] = []
    for check in op.get("member_checks") or ():
        member_href = check["href"]
        if member_href in ok_by_href:
            violations.extend(_check_member_props(check, ok_by_href[member_href]))
    return violations


def _check_principals_depth1(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    by_href, violations = _index_entries(resp)
    expected_hrefs = op["expected_hrefs"]
    if sorted(by_href) != sorted(expected_hrefs):
        violations.append(
            f"RFC 4918 §5.2/§9.1: /principals/ Depth:1 hrefs {sorted(by_href)!r} "
            f"!= expected {sorted(expected_hrefs)!r}"
        )
    ok_by_href: dict[str, dict[str, dict[str, Any]]] = {}
    for href, entry in by_href.items():
        ok_props, ps_violations = _index_entry_propstats(href, entry)
        violations.extend(ps_violations)
        ok_by_href[href] = ok_props
    violations.extend(_check_member_checks(op, ok_by_href))
    return violations


def _check_principals_depth0(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    by_href, violations = _index_entries(resp)
    expected_href = str(op.get("expected_href") or "/principals/")
    if list(by_href) != [expected_href]:
        violations.append(
            f"RFC 4918 §9.1: {expected_href} Depth:0 must return only [{expected_href!r}], "
            f"got {sorted(by_href)!r}"
        )
    ok_by_href: dict[str, dict[str, dict[str, Any]]] = {}
    for href, entry in by_href.items():
        ok_props, ps_violations = _index_entry_propstats(href, entry)
        violations.extend(ps_violations)
        ok_by_href[href] = ok_props
    violations.extend(_check_member_checks(op, ok_by_href))
    return violations


def _check_access_denied(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    expected = op["expected_status"]
    violations: list[str] = []
    if resp.get("status") != expected:
        violations.append(
            f"PROPFIND /principals/ access denied expected {expected}, got {resp.get('status')!r}"
        )
    body = str(resp.get("body") or "")
    if expected == 401 and not str(resp.get("www_authenticate") or "").strip():
        violations.append("401 response missing WWW-Authenticate challenge header")
    if expected == 403:
        violations.extend(check_dav_error_body(body, _NEED_PRIVILEGES_TAG))
    for token in op.get("forbidden_tokens") or ():
        if token in body:
            violations.append(
                f"{expected} response body leaked principal token {token!r}"
            )
    return violations


def check_propfind_principals_enumeration(
    example: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-PROPFIND-005: RFC 4918 §5.2/§9.1 & RFC 3744 §4/§5.8 /principals/ enumeration."""
    op = example.operation or {}
    resp = example.response or {}
    kind = str(op.get("kind", ""))
    if kind == "principals_depth1":
        return _check_principals_depth1(op, resp)
    if kind == "principals_depth0":
        return _check_principals_depth0(op, resp)
    if kind == "principals_access_denied":
        return _check_access_denied(op, resp)
    raise ValueError(
        f"Unknown propfind_principals_enumeration operation kind: {kind!r}"
    )


PROPFIND_PRINCIPALS_PREDICATES: dict[str, InvariantPredicate] = {
    "propfind_principals_enumeration": check_propfind_principals_enumeration,
}
