"""Clean-room WebDAV Multi-Status structure and unique-href predicate (`I-MULTISTATUS-001`)."""

from __future__ import annotations

from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import PolicyConfig
from .common import (
    DAV_MULTISTATUS_TAG,
    InvariantPredicate,
    is_valid_http_status,
    parse_http_status_code,
)

_XML_MEDIA_TYPES = frozenset({"application/xml", "text/xml"})


def _check_entry_hrefs(idx: int, hrefs: list[Any], seen_hrefs: set[str]) -> list[str]:
    violations: list[str] = []
    if not hrefs or any(not isinstance(h, str) or not h.strip() for h in hrefs):
        violations.append(
            f"RFC 4918 §13: response[{idx}] must contain non-empty href(s), got {hrefs!r}"
        )
    for href in hrefs:
        if not isinstance(href, str) or not href.strip():
            continue
        if href in seen_hrefs:
            violations.append(
                f"RFC 4918 §14.24: duplicate <DAV:href> {href!r} in <DAV:multistatus>"
            )
        seen_hrefs.add(href)
    return violations


def _check_entry_propstats(
    idx: int, hrefs: list[Any], propstats: list[dict[str, Any]]
) -> list[str]:
    violations: list[str] = []
    if len(hrefs) > 1:
        violations.append(
            f"RFC 4918 §14.24: propstat response[{idx}] must contain a single <DAV:href>, got {hrefs!r}"
        )
    seen_codes: set[int] = set()
    for ps_idx, ps in enumerate(propstats):
        ps_statuses = ps.get("statuses") or []
        code = parse_http_status_code(ps_statuses[0]) if len(ps_statuses) == 1 else None
        if ps.get("prop_count") != 1 or code is None:
            violations.append(
                f"RFC 4918 §14.22: response[{idx}].propstat[{ps_idx}] must have one <DAV:prop> and one valid HTTP <DAV:status>, got {ps!r}"
            )
            continue
        if code in seen_codes:
            violations.append(
                f"RFC 4918 §13: response[{idx}] contains ungrouped duplicate propstat status {code}"
            )
        seen_codes.add(code)
    return violations


def _check_entry_format(
    idx: int, entry: dict[str, Any], seen_hrefs: set[str]
) -> list[str]:
    hrefs = entry.get("hrefs") or []
    violations = _check_entry_hrefs(idx, hrefs, seen_hrefs)
    statuses = entry.get("statuses") or []
    propstats = entry.get("propstats") or []
    has_status, has_propstat = bool(statuses), bool(propstats)
    if has_status == has_propstat:
        violations.append(
            f"RFC 4918 §13: response[{idx}] must use either <DAV:status> or <DAV:propstat> (not both or neither)"
        )
    if has_status and (len(statuses) != 1 or not is_valid_http_status(statuses[0])):
        violations.append(
            f"RFC 4918 §13: response[{idx}] must have one valid HTTP <DAV:status>, got {statuses!r}"
        )
    if has_propstat:
        violations.extend(_check_entry_propstats(idx, hrefs, propstats))
    return violations


def check_multistatus_unique_hrefs(
    example: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-MULTISTATUS-001: RFC 4918 §13/§14.24 Multi-Status formats, grouped propstats, unique hrefs."""
    op = example.operation or {}
    resp = example.response or {}
    kind = str(op.get("kind", ""))
    if kind != "multistatus_shape":
        raise ValueError(f"Unknown multistatus_unique_hrefs operation kind: {kind!r}")

    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 4918 §13: Multi-Status must return HTTP 207, got {resp.get('status')!r}"
        )
    media = str(resp.get("content_type") or "").split(";", 1)[0].strip().lower()
    if media not in _XML_MEDIA_TYPES:
        violations.append(
            f"RFC 4918 §13: Multi-Status Content-Type must be XML, got {resp.get('content_type')!r}"
        )
    if resp.get("root_tag") != DAV_MULTISTATUS_TAG:
        violations.append(
            f"RFC 4918 §13: Multi-Status root element must be {DAV_MULTISTATUS_TAG}, got {resp.get('root_tag')!r}"
        )
    seen_hrefs: set[str] = set()
    for idx, entry in enumerate(resp.get("entries") or []):
        violations.extend(_check_entry_format(idx, entry, seen_hrefs))
    if "expected_hrefs" in op:
        exp = list(op["expected_hrefs"])
        if sorted(seen_hrefs) != sorted(exp):
            violations.append(
                f"RFC 4918 §13: Multi-Status hrefs {sorted(seen_hrefs)!r} != expected {sorted(exp)!r}"
            )
    return violations


MULTISTATUS_PREDICATES: dict[str, InvariantPredicate] = {
    "multistatus_unique_hrefs": check_multistatus_unique_hrefs,
}
