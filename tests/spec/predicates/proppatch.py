"""WebDAV PROPPATCH invariant predicates (`I-PROPPATCH-001` .. `I-PROPPATCH-002`)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import MemberProppatchEtagMode, PolicyConfig
from .common import InvariantPredicate, is_strong_etag

_XML_LANG_ATTR = "{http://www.w3.org/XML/1998/namespace}lang"


def _xml_infoset_equal(expected_xml: str, actual_xml: str) -> bool:
    """Compare two XML property elements by RFC 4918 §4.3 Infoset rules.

    On the property-name root element itself, only `xml:lang` MUST be preserved
    (other attributes on the property-name element are MAY per RFC 4918 §4.3).
    On all descendant value elements, all attributes MUST be preserved.
    """
    try:
        a = ET.fromstring(expected_xml)
        b = ET.fromstring(actual_xml)
    except ET.ParseError:
        return False

    def _eq(e1: ET.Element, e2: ET.Element, *, is_root: bool) -> bool:
        if e1.tag != e2.tag:
            return False
        if is_root:
            if e1.attrib.get(_XML_LANG_ATTR) != e2.attrib.get(_XML_LANG_ATTR):
                return False
        elif dict(e1.attrib) != dict(e2.attrib):
            return False
        if (e1.text or "") != (e2.text or "") or (e1.tail or "") != (e2.tail or ""):
            return False
        return len(e1) == len(e2) and all(
            _eq(c1, c2, is_root=False) for c1, c2 in zip(e1, e2, strict=True)
        )

    return _eq(a, b, is_root=True)


def _check_proppatch_atomic_failure(ex: InvariantExample) -> list[str]:
    op = ex.operation or {}
    resp = ex.response or {}
    before = ex.before or {}
    after = ex.after or {}
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"PROPPATCH atomic failure must return 207 Multi-Status, got {resp.get('status')!r}"
        )
    prop_statuses = resp.get("prop_statuses") or {}
    for prop in op.get("failed_props") or []:
        if prop_statuses.get(prop) not in (403, 409):
            violations.append(
                f"Failed property {prop!r} must get 403 or 409, got {prop_statuses.get(prop)!r}"
            )
    for prop in op.get("sibling_props") or []:
        if prop_statuses.get(prop) != 424:
            violations.append(
                f"Sibling property {prop!r} must get 424 Failed Dependency, got {prop_statuses.get(prop)!r}"
            )
    unexpected_200 = [p for p, code in prop_statuses.items() if code == 200]
    if unexpected_200:
        violations.append(
            f"RFC 4918 §9.2.1 atomicity: 200 OK must not appear on failed PROPPATCH: {unexpected_200!r}"
        )
    if after.get("dead_props") != before.get("dead_props"):
        violations.append(
            f"PROPPATCH failure must roll back state: before={before.get('dead_props')!r} != after={after.get('dead_props')!r}"
        )
    return violations


def _check_proppatch_atomicity_and_ordering(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-PROPPATCH-001: atomicity, document-order execution, and idempotent removal."""
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    kind = op.get("kind")

    if kind == "atomic_failure":
        return _check_proppatch_atomic_failure(ex)

    if kind == "success_state":
        violations: list[str] = []
        if resp.get("status") != 207:
            violations.append(
                f"PROPPATCH must return 207 Multi-Status, got {resp.get('status')!r}"
            )
        prop_statuses = resp.get("prop_statuses") or {}
        for prop in op.get("expected_props") or []:
            if prop_statuses.get(prop) != 200:
                violations.append(
                    f"Property {prop!r} must get 200 OK, got {prop_statuses.get(prop)!r}"
                )
        non_200 = {p: c for p, c in prop_statuses.items() if c != 200}
        if non_200:
            violations.append(
                f"RFC 4918 §9.2.1 atomicity: non-200 property status on successful PROPPATCH: {non_200!r}"
            )
        if after.get("dead_props") != op.get("expected_dead_props"):
            violations.append(
                f"Dead props {after.get('dead_props')!r} != expected {op.get('expected_dead_props')!r}"
            )
        return violations

    raise ValueError(f"Unknown I-PROPPATCH-001 operation kind: {kind!r}")


def _check_proppatch_member_etag_sync(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    before = ex.before or {}
    after = ex.after or {}
    op = ex.operation or {}
    before_etag = before.get("etag")
    after_etag = after.get("etag")
    violations: list[str] = []
    if not is_strong_etag(after_etag):
        violations.append(
            f"Member after.etag must be a strong ETag, got {after_etag!r}"
        )
    if (
        policy.member_proppatch_etag_mode == MemberProppatchEtagMode.PRESERVE
        and after_etag != before_etag
    ):
        violations.append(
            f"MemberProppatchEtagMode.PRESERVE requires unchanged ETag: {before_etag!r} -> {after_etag!r}"
        )
    if after_etag != before_etag:
        member_href = op.get("member_href")
        reported = after.get("sync_reported_hrefs") or []
        if member_href not in reported:
            violations.append(
                f"RFC 6578 §3.5.1: ETag changed ({before_etag!r} -> {after_etag!r}) "
                f"but {member_href!r} not reported in sync-collection {reported!r}"
            )
    return violations


def _check_proppatch_infoset_roundtrip(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    if resp.get("status") != 200:
        return [
            f"PROPFIND dead property must return 200 OK, got {resp.get('status')!r}"
        ]
    expected_xml = op.get("expected_xml")
    actual_xml = resp.get("actual_xml")
    if not isinstance(expected_xml, str) or not isinstance(actual_xml, str):
        raise ValueError("expected_xml and actual_xml must be XML strings")
    if not _xml_infoset_equal(expected_xml, actual_xml):
        return [
            f"XML Infoset mismatch: actual={actual_xml!r} != expected={expected_xml!r}"
        ]
    return []


def _check_proppatch_persistence_and_etag_sync(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PROPPATCH-002: dead-property Infoset persistence, member ETag policy, and sync coupling."""
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    kind = op.get("kind")

    if kind == "infoset_roundtrip":
        return _check_proppatch_infoset_roundtrip(op, resp)

    if kind == "member_etag_sync":
        return _check_proppatch_member_etag_sync(ex, policy)

    if kind == "collection_sync_delta":
        violations: list[str] = []
        if after.get("sync_status") != 207:
            violations.append(
                f"sync-collection must return 207, got {after.get('sync_status')!r}"
            )
        if after.get("sync_reported_hrefs"):
            violations.append(
                f"Collection PROPPATCH must not emit member changes/tombstones: {after.get('sync_reported_hrefs')!r}"
            )
        return violations

    raise ValueError(f"Unknown I-PROPPATCH-002 operation kind: {kind!r}")


PROPPATCH_PREDICATES: dict[str, InvariantPredicate] = {
    "proppatch_atomicity_and_ordering": _check_proppatch_atomicity_and_ordering,
    "proppatch_persistence_and_etag_sync": _check_proppatch_persistence_and_etag_sync,
}
