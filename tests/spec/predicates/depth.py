"""Clean-room WebDAV/CalDAV Depth and PROPFIND infinity predicates (`I-PROPFIND-004`, `I-DEPTH-001`..`004`)."""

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

_WEBDAV_COLLECTION_ALLOWED_DEPTHS: dict[str, frozenset[str]] = {
    "DELETE": frozenset({"omitted", "infinity", "INFINITY"}),
    "MOVE": frozenset({"omitted", "infinity", "INFINITY"}),
    "COPY": frozenset({"omitted", "0", "infinity", "INFINITY"}),
}
_LOCK_CREATE_ALLOWED_DEPTHS = frozenset({"omitted", "0", "infinity", "INFINITY"})
_CALDAV_ALLOWED_DEPTHS = frozenset({"omitted", "0", "1", "infinity", "INFINITY"})
_DEPTH_ZERO_ALLOWED = frozenset({"omitted", "0"})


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


def check_propfind_depth_infinity_and_omitted(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PROPFIND-004: RFC 4918 §9.1/§9.1.1 PROPFIND Depth: infinity and omitted Depth."""
    op = example.operation or {}
    resp = example.response or {}
    kind = str(op.get("kind", ""))
    if kind == "collection_infinity":
        return _check_propfind_infinity_outcome(op, resp, policy.propfind_infinity_mode)
    if kind == "collection_omitted":
        return _check_propfind_omitted_depth(op, resp, policy)
    raise ValueError(
        f"Unknown propfind_depth_infinity_and_omitted operation kind: {kind!r}"
    )


def check_leaf_depth_ignore(
    example: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-DEPTH-001: RFC 4918 §10.2 non-collection leaf resources ignore Depth."""
    op = example.operation or {}
    resp = example.response or {}
    if op.get("kind") != "leaf_ignore":
        raise ValueError(
            f"Unknown leaf_depth_ignore operation kind: {op.get('kind')!r}"
        )
    label = f"{op.get('method', '?')} leaf Depth={op.get('depth', '?')}"
    violations: list[str] = []
    baseline_status = op.get("baseline_status")
    if resp.get("status") != baseline_status:
        violations.append(
            f"RFC 4918 §10.2 ({label}): status {resp.get('status')!r} != omitted-Depth baseline {baseline_status!r}"
        )
    if "baseline_hrefs" in op:
        got = sorted(resp.get("hrefs") or [])
        exp = sorted(op["baseline_hrefs"])
        if got != exp:
            violations.append(
                f"RFC 4918 §10.2 ({label}): hrefs {got!r} != omitted-Depth baseline {exp!r}"
            )
    return violations


def _check_allowed_set(
    depth: str, status: object, allowed: frozenset[str], label: str
) -> list[str]:
    if depth not in allowed and status != 400:
        return [f"{label}: disallowed Depth {depth!r} must return 400, got {status!r}"]
    if depth in allowed and status == 400:
        return [f"{label}: allowed Depth {depth!r} must not return 400"]
    return []


def _check_expected_extras(
    op: dict[str, Any], resp: dict[str, Any], label: str
) -> list[str]:
    violations: list[str] = []
    if "expected_status" in op and resp.get("status") != op["expected_status"]:
        violations.append(
            f"{label}: expected status {op['expected_status']!r}, got {resp.get('status')!r}"
        )
    if "error_tag" in op:
        violations.extend(check_dav_error_body(resp.get("body"), op["error_tag"]))
    if "expected_hrefs" in op:
        got = sorted(resp.get("hrefs") or [])
        exp = sorted(op["expected_hrefs"])
        if got != exp:
            violations.append(f"{label}: hrefs {got!r} != expected {exp!r}")
    return violations


def check_webdav_method_depth(
    example: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-DEPTH-002: RFC 4918 §9.6.1/§9.8.3/§9.9.2/§9.10.2/§9.10.3 WebDAV method & lock Depth."""
    op = example.operation or {}
    resp = example.response or {}
    kind = str(op.get("kind", ""))
    method = str(op.get("method", ""))
    depth = str(op.get("depth", ""))
    status = resp.get("status")
    label = f"{method} {op.get('target_kind', '?')} Depth={depth}"
    if kind == "collection_method_depth":
        allowed = _WEBDAV_COLLECTION_ALLOWED_DEPTHS.get(method)
        violations = (
            _check_allowed_set(depth, status, allowed, f"RFC 4918 ({label})")
            if allowed is not None
            else []
        )
        violations.extend(_check_expected_extras(op, resp, f"RFC 4918 ({label})"))
        return violations
    if kind == "lock_depth":
        if method == "LOCK-refresh":
            violations = (
                [f"RFC 4918 §9.10.2 ({label}): LOCK refresh must ignore Depth, got 400"]
                if status == 400
                else []
            )
        else:
            violations = _check_allowed_set(
                depth,
                status,
                _LOCK_CREATE_ALLOWED_DEPTHS,
                f"RFC 4918 §9.10.3 ({label})",
            )
        violations.extend(_check_expected_extras(op, resp, f"RFC 4918 ({label})"))
        return violations
    raise ValueError(f"Unknown webdav_method_depth operation kind: {kind!r}")


def check_caldav_report_depth(
    example: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-DEPTH-003: RFC 4791 §7.8–§7.10 CalDAV REPORT Depth rules."""
    op = example.operation or {}
    resp = example.response or {}
    kind = str(op.get("kind", ""))
    depth = str(op.get("depth", ""))
    status = resp.get("status")
    label = f"{op.get('method', '?')} {op.get('target_kind', '?')} Depth={depth}"
    if kind == "caldav_depth_default_zero":
        violations = _check_allowed_set(
            depth, status, _CALDAV_ALLOWED_DEPTHS, f"RFC 4791 ({label})"
        )
        violations.extend(_check_expected_extras(op, resp, f"RFC 4791 ({label})"))
        return violations
    if kind == "caldav_multiget_ignore_depth":
        violations = (
            [f"RFC 4791 §7.9 ({label}): calendar-multiget must ignore Depth, got 400"]
            if status == 400
            else []
        )
        violations.extend(_check_expected_extras(op, resp, f"RFC 4791 §7.9 ({label})"))
        return violations
    raise ValueError(f"Unknown caldav_report_depth operation kind: {kind!r}")


def check_depth_zero_only_report(
    example: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-DEPTH-004: RFC 3744 §9.2–§9.5 and RFC 6578 §3.2 Depth: 0-only REPORTs."""
    op = example.operation or {}
    resp = example.response or {}
    if op.get("kind") != "depth_zero_only_report":
        raise ValueError(
            f"Unknown depth_zero_only_report operation kind: {op.get('kind')!r}"
        )
    method = str(op.get("method", ""))
    target_kind = str(op.get("target_kind", ""))
    depth = str(op.get("depth", ""))
    status = resp.get("status")
    label = f"{method} {target_kind} Depth={depth}"
    # RFC 6578 §3.2 requires a collection Request-URI, so leaf targets return 405 before Depth parsing.
    violations = (
        []
        if method == "REPORT:sync-collection" and target_kind == "leaf"
        else _check_allowed_set(
            depth, status, _DEPTH_ZERO_ALLOWED, f"Depth:0 ({label})"
        )
    )
    violations.extend(_check_expected_extras(op, resp, f"Depth:0 ({label})"))
    return violations


DEPTH_PREDICATES: dict[str, InvariantPredicate] = {
    "propfind_depth_infinity_and_omitted": check_propfind_depth_infinity_and_omitted,
    "leaf_depth_ignore": check_leaf_depth_ignore,
    "webdav_method_depth": check_webdav_method_depth,
    "caldav_report_depth": check_caldav_report_depth,
    "depth_zero_only_report": check_depth_zero_only_report,
}
