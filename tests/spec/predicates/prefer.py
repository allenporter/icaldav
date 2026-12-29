"""Clean-room RFC 8144 WebDAV Prefer header predicates (`I-PREFER-001` .. `I-PREFER-004`)."""

from __future__ import annotations

import re
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    PolicyConfig,
    PreferenceAppliedHeaderMode,
    PreferHonorMode,
    PreferReturnMinimalEmptyResponseMode,
    PreferReturnMinimalProppatchMode,
)
from .common import InvariantPredicate, is_strong_etag

_COMMA_ITEM_RE = re.compile(r'(?:"(?:\\.|[^"\\])*"|[^,])+')
_SEMI_ITEM_RE = re.compile(r'(?:"(?:\\.|[^"\\])*"|[^;])+')


def _parse_applied_tokens(header: object) -> set[str]:
    if not isinstance(header, str) or not header.strip():
        return set()
    tokens: set[str] = set()
    for part in _COMMA_ITEM_RE.findall(header):
        semi_parts = _SEMI_ITEM_RE.findall(part)
        if not semi_parts:
            continue
        core = semi_parts[0].strip()
        if "=" in core:
            raw_name, raw_val = core.split("=", 1)
            val = raw_val.strip()
            if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                val = val[1:-1]
            tokens.add(f"{raw_name.strip().lower()}={val}")
        elif core:
            tokens.add(core.lower())
    return tokens


def _check_preference_applied(
    header: object,
    token: str,
    *,
    honored: bool,
    policy: PolicyConfig,
) -> list[str]:
    applied = _parse_applied_tokens(header)
    if not honored:
        if token in applied:
            return [
                f"Preference-Applied must NOT claim {token!r} when preference was not honored"
            ]
        return []
    if (
        policy.preference_applied_header_mode
        == PreferenceAppliedHeaderMode.EMIT_WHEN_HONORED
        and token not in applied
    ):
        return [
            f"Preference-Applied must include {token!r} under EMIT_WHEN_HONORED policy, got {header!r}"
        ]
    return []


def _check_zero_propstat_substitution(
    resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    has_empty_200 = resp.get("has_empty_200_propstat") is True
    has_status_200 = resp.get("has_response_level_200_status") is True
    if has_empty_200 and has_status_200:
        return [
            "RFC 8144 §2.1 / RFC 4918 §14.24: DAV:response must not contain both DAV:propstat and response-level DAV:status"
        ]
    mode = policy.prefer_return_minimal_empty_response_mode
    if mode == PreferReturnMinimalEmptyResponseMode.EMPTY_PROPSTAT_200:
        if not has_empty_200:
            return [
                "RFC 8144 §2.1: zero-propstat response must substitute empty 200 DAV:propstat under EMPTY_PROPSTAT_200"
            ]
        return []
    if mode == PreferReturnMinimalEmptyResponseMode.STATUS_200:
        if not has_status_200:
            return [
                "RFC 8144 §2.1: zero-propstat response must substitute response-level 200 DAV:status under STATUS_200"
            ]
        return []
    if not (has_empty_200 or has_status_200):
        return [
            "RFC 8144 §2.1 MUST: omitting all 404 propstats requires empty 200 propstat or response-level 200 status"
        ]
    return []


def _check_minimal_multistatus(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"PROPFIND/REPORT with return=minimal must return 207, got {resp.get('status')!r}"
        )
    if resp.get("zero_propstat_without_status") is True:
        violations.append(
            "RFC 8144 §2.1 MUST: DAV:response must never contain zero DAV:propstat without DAV:status"
        )
    omitted_404 = resp.get("has_404_propstat") is False
    if policy.prefer_honor_mode == PreferHonorMode.HONOR and not omitted_404:
        violations.append(
            "RFC 8144 §2.1: 404 DAV:propstat must be omitted under HONOR policy"
        )
    if omitted_404 and op.get("expect_zero_propstat_fallback") is True:
        violations.extend(_check_zero_propstat_substitution(resp, policy))
    violations.extend(
        _check_preference_applied(
            resp.get("preference_applied"),
            "return=minimal",
            honored=omitted_404,
            policy=policy,
        )
    )
    expected_preserved = set(op.get("expected_preserved_propstat_statuses") or ())
    actual_preserved = set(resp.get("preserved_propstat_statuses") or ())
    if not expected_preserved.issubset(actual_preserved):
        violations.append(
            f"Non-404 propstat statuses {sorted(expected_preserved - actual_preserved)!r} must be preserved"
        )
    expected_r404 = set(op.get("expected_resource_level_404_hrefs") or ())
    actual_r404 = set(resp.get("resource_level_404_hrefs") or ())
    if not expected_r404.issubset(actual_r404):
        violations.append(
            f"Resource-level 404 DAV:response hrefs {sorted(expected_r404 - actual_r404)!r} must be preserved"
        )
    return violations


def _check_prefer_return_minimal_multistatus(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PREFER-001: RFC 8144 §2.1 return=minimal on PROPFIND and 207 REPORTs."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "minimal_multistatus":
        return _check_minimal_multistatus(op, resp, policy)
    if kind == "non_207_report_unaffected":
        violations: list[str] = []
        if resp.get("status") != 200:
            violations.append(
                f"Non-207 REPORT must still return 200, got {resp.get('status')!r}"
            )
        violations.extend(
            _check_preference_applied(
                resp.get("preference_applied"),
                "return=minimal",
                honored=False,
                policy=policy,
            )
        )
        return violations
    raise ValueError(f"Unknown I-PREFER-001 operation kind: {kind!r}")


def _check_minimal_proppatch_success(
    resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    status = resp.get("status")
    mode = policy.prefer_return_minimal_proppatch_mode
    allowed_honored = (
        {204}
        if mode == PreferReturnMinimalProppatchMode.RETURN_204
        else {200}
        if mode == PreferReturnMinimalProppatchMode.RETURN_200
        else {200, 204}
    )
    if status in allowed_honored:
        violations: list[str] = []
        if resp.get("body_is_empty") is not True:
            violations.append(
                f"Honored minimal PROPPATCH ({status}) must return an empty body"
            )
        violations.extend(
            _check_preference_applied(
                resp.get("preference_applied"),
                "return=minimal",
                honored=True,
                policy=policy,
            )
        )
        return violations
    if status == 207 and policy.prefer_honor_mode == PreferHonorMode.MAY_IGNORE:
        return _check_preference_applied(
            resp.get("preference_applied"),
            "return=minimal",
            honored=False,
            policy=policy,
        )
    return [
        f"Successful PROPPATCH with return=minimal must return {sorted(allowed_honored)}, got {status!r}"
    ]


def _check_minimal_mkcol_or_mkcalendar(
    resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 201:
        violations.append(
            f"MKCOL/MKCALENDAR with return=minimal must return 201, got {resp.get('status')!r}"
        )
    body_is_empty = resp.get("body_is_empty") is True
    if not body_is_empty:
        if policy.prefer_honor_mode == PreferHonorMode.HONOR:
            violations.append(
                "Successful MKCOL/MKCALENDAR with return=minimal must have empty body under HONOR policy"
            )
        violations.extend(
            _check_preference_applied(
                resp.get("preference_applied"),
                "return=minimal",
                honored=False,
                policy=policy,
            )
        )
        return violations
    if policy.prefer_honor_mode == PreferHonorMode.HONOR:
        violations.extend(
            _check_preference_applied(
                resp.get("preference_applied"),
                "return=minimal",
                honored=True,
                policy=policy,
            )
        )
    return violations


def _check_prefer_return_minimal_mutations(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PREFER-002: RFC 8144 §2.2 PROPPATCH and §2.3 MKCOL/MKCALENDAR return=minimal."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "minimal_proppatch_success":
        return _check_minimal_proppatch_success(resp, policy)
    if kind == "minimal_proppatch_failure":
        violations: list[str] = []
        if resp.get("status") != 207:
            violations.append(
                f"Failing PROPPATCH must still return 207 Multi-Status, got {resp.get('status')!r}"
            )
        violations.extend(
            _check_preference_applied(
                resp.get("preference_applied"),
                "return=minimal",
                honored=False,
                policy=policy,
            )
        )
        return violations
    if kind == "minimal_mkcol_or_mkcalendar":
        return _check_minimal_mkcol_or_mkcalendar(resp, policy)
    raise ValueError(f"Unknown I-PREFER-002 operation kind: {kind!r}")


def _check_representation_body(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("body") != op.get("expected_body"):
        violations.append(
            f"Returned representation body mismatch: expected {op.get('expected_body')!r}, got {resp.get('body')!r}"
        )
    content_loc = resp.get("content_location")
    if content_loc is not None and content_loc != op.get("expected_content_location"):
        violations.append(
            f"Content-Location {content_loc!r} must match {op.get('expected_content_location')!r}"
        )
    etag = resp.get("etag")
    if not isinstance(etag, str) or not is_strong_etag(etag):
        violations.append(
            f"return=representation response must include strong ETag, got {etag!r}"
        )
    return violations


def _check_return_representation_success(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    status = resp.get("status")
    expected_status = op.get("expected_status")
    applied = _parse_applied_tokens(resp.get("preference_applied"))
    honored = (
        status != 204 and resp.get("body") == op.get("expected_body")
    ) or "return=representation" in applied
    if not honored and policy.prefer_honor_mode == PreferHonorMode.MAY_IGNORE:
        if status not in (200, 201, 204):
            return [
                f"Ignored return=representation must still return 2xx, got {status!r}"
            ]
        return _check_preference_applied(
            resp.get("preference_applied"),
            "return=representation",
            honored=False,
            policy=policy,
        )
    violations: list[str] = []
    if status != expected_status:
        violations.append(
            f"Honored return=representation must return {expected_status!r} (never 204), got {status!r}"
        )
    violations.extend(_check_representation_body(op, resp))
    violations.extend(
        _check_preference_applied(
            resp.get("preference_applied"),
            "return=representation",
            honored=True,
            policy=policy,
        )
    )
    return violations


def _check_return_representation_412(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 412:
        violations.append(
            f"Failed conditional request must return 412, got {resp.get('status')!r}"
        )
    if op.get("kind") == "return_representation_412_missing":
        if resp.get("etag") is not None or resp.get("content_location") is not None:
            violations.append(
                "412 on non-existent resource must not return resource representation headers (ETag/Content-Location)"
            )
        violations.extend(
            _check_preference_applied(
                resp.get("preference_applied"),
                "return=representation",
                honored=False,
                policy=policy,
            )
        )
        return violations
    applied = _parse_applied_tokens(resp.get("preference_applied"))
    honored = (
        resp.get("body") == op.get("expected_body")
        or "return=representation" in applied
    )
    if not honored and policy.prefer_honor_mode == PreferHonorMode.MAY_IGNORE:
        return violations + _check_preference_applied(
            resp.get("preference_applied"),
            "return=representation",
            honored=False,
            policy=policy,
        )
    violations.extend(_check_representation_body(op, resp))
    violations.extend(
        _check_preference_applied(
            resp.get("preference_applied"),
            "return=representation",
            honored=True,
            policy=policy,
        )
    )
    return violations


def _check_prefer_return_representation(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PREFER-003: RFC 8144 §3.1 success and §3.2 conditional 412 return=representation."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "return_representation_success":
        return _check_return_representation_success(op, resp, policy)
    if kind in (
        "return_representation_412_existing",
        "return_representation_412_missing",
    ):
        return _check_return_representation_412(op, resp, policy)
    raise ValueError(f"Unknown I-PREFER-003 operation kind: {kind!r}")


def _check_combined_minimal(resp: dict[str, Any], policy: PolicyConfig) -> list[str]:
    violations: list[str] = []
    omitted_404 = resp.get("has_404_propstat") is False
    if policy.prefer_honor_mode == PreferHonorMode.HONOR and not omitted_404:
        violations.append(
            "Combined depth-noroot + return=minimal must omit 404 propstats under HONOR policy"
        )
    violations.extend(
        _check_preference_applied(
            resp.get("preference_applied"),
            "return=minimal",
            honored=omitted_404,
            policy=policy,
        )
    )
    return violations


def _check_prefer_depth_noroot(ex: InvariantExample, policy: PolicyConfig) -> list[str]:
    """I-PREFER-004: RFC 8144 §4 depth-noroot on Depth 1, ignored on Depth 0, combined with return=minimal."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected 207 Multi-Status, got {resp.get('status')!r}")
    root_href = op.get("root_href")
    hrefs = resp.get("response_hrefs") or []

    if kind == "depth_noroot_depth0_ignored":
        if root_href not in hrefs:
            violations.append(
                f"Depth: 0 must retain root {root_href!r} when depth-noroot is sent"
            )
        violations.extend(
            _check_preference_applied(
                resp.get("preference_applied"),
                "depth-noroot",
                honored=False,
                policy=policy,
            )
        )
        return violations

    if kind not in ("depth_noroot_depth1", "depth_noroot_combined_minimal"):
        raise ValueError(f"Unknown I-PREFER-004 operation kind: {kind!r}")

    honored = root_href not in hrefs
    if policy.prefer_honor_mode == PreferHonorMode.HONOR and not honored:
        violations.append(
            f"Depth: 1 with depth-noroot must exclude root {root_href!r} under HONOR policy"
        )
    expected_children = set(op.get("expected_child_hrefs") or ())
    actual_non_root = {h for h in hrefs if h != root_href}
    if actual_non_root != expected_children:
        violations.append(
            f"Subordinate hrefs {sorted(actual_non_root)!r} != expected {sorted(expected_children)!r}"
        )
    violations.extend(
        _check_preference_applied(
            resp.get("preference_applied"),
            "depth-noroot",
            honored=honored,
            policy=policy,
        )
    )
    if kind == "depth_noroot_combined_minimal":
        violations.extend(_check_combined_minimal(resp, policy))
    return violations


PREFER_PREDICATES: dict[str, InvariantPredicate] = {
    "prefer_return_minimal_multistatus": _check_prefer_return_minimal_multistatus,
    "prefer_return_minimal_mutations": _check_prefer_return_minimal_mutations,
    "prefer_return_representation": _check_prefer_return_representation,
    "prefer_depth_noroot": _check_prefer_depth_noroot,
}
