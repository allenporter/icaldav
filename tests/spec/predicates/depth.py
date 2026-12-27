"""Clean-room WebDAV Depth and PROPFIND infinity predicates (`I-PROPFIND-004`, `I-DEPTH-001`)."""

from __future__ import annotations

from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    PolicyConfig,
    PropfindInfinityMode,
    PropfindOmittedDepthMode,
)
from .common import InvariantPredicate, check_dav_error_body

_PROPFIND_FINITE_DEPTH_TAG = "{DAV:}propfind-finite-depth"

# Clean-room RFC allowed Depth sets per method on non-leaf targets (and LOCK globally per §9.10.3).
_METHOD_ALLOWED_DEPTHS: dict[str, frozenset[str]] = {
    "DELETE": frozenset({"omitted", "infinity", "INFINITY"}),
    "MOVE": frozenset({"omitted", "infinity", "INFINITY"}),
    "COPY": frozenset({"omitted", "0", "infinity", "INFINITY"}),
    "LOCK": frozenset({"omitted", "0", "infinity", "INFINITY"}),
    "REPORT:sync-collection": frozenset({"omitted", "0"}),
    "REPORT:acl-principal-prop-set": frozenset({"omitted", "0"}),
    "REPORT:principal-match": frozenset({"omitted", "0"}),
    "REPORT:principal-property-search": frozenset({"omitted", "0"}),
    "REPORT:principal-search-property-set": frozenset({"omitted", "0"}),
    "REPORT:calendar-query": frozenset({"omitted", "0", "1", "infinity", "INFINITY"}),
    "REPORT:free-busy-query": frozenset({"omitted", "0", "1", "infinity", "INFINITY"}),
    "REPORT:expand-property": frozenset({"omitted", "0", "1", "infinity", "INFINITY"}),
}
_DEPTH_IGNORED_METHODS = frozenset({"LOCK-refresh", "REPORT:calendar-multiget"})


def _check_full_infinity_207(
    op: dict[str, Any], resp: dict[str, Any], label: str
) -> list[str]:
    expected_all = sorted(op.get("expected_all_hrefs") or [])
    got = sorted(resp.get("hrefs") or [])
    if got != expected_all:
        return [
            f"RFC 4918 §9.1 ({label}): hrefs {got!r} != expected all descendants {expected_all!r}"
        ]
    return []


def _check_propfind_infinity_outcome(
    op: dict[str, Any], resp: dict[str, Any], mode: PropfindInfinityMode
) -> list[str]:
    status = resp.get("status")
    if mode == PropfindInfinityMode.REJECT_403_FINITE_DEPTH:
        if status != 403:
            return [
                f"RFC 4918 §9.1.1: PROPFIND Depth: infinity must return 403, got {status!r}"
            ]
        return check_dav_error_body(resp.get("body"), _PROPFIND_FINITE_DEPTH_TAG)
    if mode == PropfindInfinityMode.ALLOW_INFINITY:
        if status != 207:
            return [f"RFC 4918 §9.1 (ALLOW_INFINITY): expected 207, got {status!r}"]
        return _check_full_infinity_207(op, resp, "ALLOW_INFINITY")
    # MAY_REJECT_403: RFC 4918 §9.1.1 makes <DAV:propfind-finite-depth/> SHOULD, so any 403 passes.
    if status == 403:
        return []
    if status == 207:
        return _check_full_infinity_207(op, resp, "MAY_REJECT_403")
    return [
        f"RFC 4918 §9.1/§9.1.1 (MAY_REJECT_403): expected 403 or 207, got {status!r}"
    ]


def _check_propfind_omitted_depth(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    if policy.propfind_omitted_depth_mode == PropfindOmittedDepthMode.TREAT_AS_INFINITY:
        return _check_propfind_infinity_outcome(op, resp, policy.propfind_infinity_mode)
    required_keys = ("depth0_hrefs", "depth1_hrefs", "expected_all_hrefs")
    if any(key not in op for key in required_keys):
        return [
            f"PROPFIND omitted-depth observation missing required key(s): "
            f"{[k for k in required_keys if k not in op]!r}"
        ]
    if resp.get("status") == 207:
        got = sorted(resp["hrefs"]) if "hrefs" in resp else None
        if got in (
            sorted(op["depth0_hrefs"]),
            sorted(op["depth1_hrefs"]),
            sorted(op["expected_all_hrefs"]),
        ):
            return []
    return _check_propfind_infinity_outcome(op, resp, policy.propfind_infinity_mode)


def _check_leaf_ignores_propfind_depth(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    status = resp.get("status")
    expected_href = op.get("expected_href")
    if status != 207:
        return [
            f"RFC 4918 §10.2: PROPFIND on leaf resource must ignore Depth and return 207, got {status!r}"
        ]
    got = list(resp.get("hrefs") or [])
    if got != [expected_href]:
        return [f"RFC 4918 §10.2: leaf PROPFIND hrefs {got!r} != [{expected_href!r}]"]
    return []


def check_propfind_depth_infinity_and_omitted(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PROPFIND-004: RFC 4918 §9.1/§9.1.1/§10.2 PROPFIND Depth: infinity, omitted, and leaf."""
    op = example.operation or {}
    resp = example.response or {}
    kind = str(op.get("kind", ""))
    if kind == "collection_infinity":
        return _check_propfind_infinity_outcome(op, resp, policy.propfind_infinity_mode)
    if kind == "collection_omitted":
        return _check_propfind_omitted_depth(op, resp, policy)
    if kind == "leaf_ignores_depth":
        return _check_leaf_ignores_propfind_depth(op, resp)
    raise ValueError(
        f"Unknown propfind_depth_infinity_and_omitted operation kind: {kind!r}"
    )


def _check_leaf_ignore(
    op: dict[str, Any], resp: dict[str, Any], label: str
) -> list[str]:
    violations: list[str] = []
    baseline_status = op.get("baseline_status")
    status = resp.get("status")
    if status != baseline_status:
        violations.append(
            f"RFC 4918 §10.2 ({label}): status {status!r} != omitted-Depth baseline {baseline_status!r}"
        )
    if "baseline_hrefs" in op:
        got = sorted(resp.get("hrefs") or [])
        exp = sorted(op["baseline_hrefs"])
        if got != exp:
            violations.append(
                f"RFC 4918 §10.2 ({label}): hrefs {got!r} != omitted-Depth baseline {exp!r}"
            )
    return violations


def _check_allowed_depths(
    method: str, target_kind: str, depth: str, status: object, label: str
) -> list[str]:
    # RFC 6578 §3.2 requires a collection Request-URI, so leaf targets return 405 before Depth parsing.
    if method == "REPORT:sync-collection" and target_kind == "leaf":
        return []
    allowed = _METHOD_ALLOWED_DEPTHS.get(method)
    if allowed is not None:
        if depth not in allowed and status != 400:
            return [
                f"Depth rule ({label}): disallowed Depth {depth!r} must return 400, got {status!r}"
            ]
        if depth in allowed and status == 400:
            return [
                f"Depth rule ({label}): allowed Depth {depth!r} must not return 400"
            ]
    if method in _DEPTH_IGNORED_METHODS and status == 400:
        return [f"Depth rule ({label}): method must ignore Depth {depth!r}, got 400"]
    return []


def _check_method_depth_rule(
    op: dict[str, Any], resp: dict[str, Any], label: str
) -> list[str]:
    status = resp.get("status")
    violations = _check_allowed_depths(
        str(op.get("method", "")),
        str(op.get("target_kind", "")),
        str(op.get("depth", "")),
        status,
        label,
    )
    if "expected_status" in op and status != op["expected_status"]:
        violations.append(
            f"Depth rule ({label}): expected status {op['expected_status']!r}, got {status!r}"
        )
    if "error_tag" in op:
        violations.extend(check_dav_error_body(resp.get("body"), op["error_tag"]))
    if "expected_hrefs" in op:
        got_sorted = sorted(resp.get("hrefs") or [])
        exp_sorted = sorted(op["expected_hrefs"])
        if got_sorted != exp_sorted:
            violations.append(
                f"Depth rule ({label}): hrefs {got_sorted!r} != expected {exp_sorted!r}"
            )
    return violations


def check_cross_method_depth(
    example: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-DEPTH-001: RFC 4918 §10.2 leaf-ignore and method-specific Depth rules."""
    op = example.operation or {}
    resp = example.response or {}
    kind = str(op.get("kind", ""))
    label = f"{op.get('method', '?')} {op.get('target_kind', '?')} Depth={op.get('depth', '?')}"
    if kind == "leaf_ignore":
        return _check_leaf_ignore(op, resp, label)
    if kind == "method_depth":
        return _check_method_depth_rule(op, resp, label)
    raise ValueError(f"Unknown cross_method_depth operation kind: {kind!r}")


DEPTH_PREDICATES: dict[str, InvariantPredicate] = {
    "propfind_depth_infinity_and_omitted": check_propfind_depth_infinity_and_omitted,
    "cross_method_depth": check_cross_method_depth,
}
