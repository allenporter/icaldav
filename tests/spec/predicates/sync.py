"""RFC 6578 sync-collection invariant predicates (`I-SYNC-001` .. `I-SYNC-006`)."""

from __future__ import annotations

from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    PolicyConfig,
    SyncLevelInfiniteSupportMode,
    SyncLevelMissingMode,
)
from .common import (
    InvariantPredicate,
    check_dav_error_body,
    check_sync_token_unchanged,
    is_http_status_code,
    is_valid_http_status,
    is_valid_uri,
)
from .lock_enforcement import (
    decode_tag_path,
    eval_if_clauses,
    extract_if_header,
    parse_if_header,
)

_DAV_VALID_SYNC_TOKEN_TAG = "{DAV:}valid-sync-token"
_DAV_MATCHES_WITHIN_LIMITS_TAG = "{DAV:}number-of-matches-within-limits"


def _check_sync_token_uri_and_property_consistency(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-SYNC-001: 207 with single valid URI DAV:sync-token matching PROPFIND."""
    violations: list[str] = []
    resp = ex.response or {}
    if resp.get("status") != 207:
        violations.append(f"Expected HTTP 207 Multi-Status, got {resp.get('status')!r}")

    tokens = resp.get("report_sync_tokens")
    if not isinstance(tokens, list) or len(tokens) != 1:
        violations.append(
            f"Expected exactly one <DAV:sync-token> in report response, got {tokens!r}"
        )
        return violations

    report_tok = tokens[0]
    pf_tok = resp.get("propfind_sync_token")
    if not is_valid_uri(report_tok):
        violations.append(f"Report DAV:sync-token is not a valid URI: {report_tok!r}")
    if not is_valid_uri(pf_tok):
        violations.append(f"PROPFIND DAV:sync-token is not a valid URI: {pf_tok!r}")
    if report_tok != pf_tok:
        violations.append(
            f"Report DAV:sync-token {report_tok!r} != PROPFIND {pf_tok!r}"
        )
    return violations


def _check_sync_initial_complete_unique_no_tombstones(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-SYNC-002: initial sync returns every live member once and zero removed tombstones."""
    violations: list[str] = []
    before = ex.before or {}
    resp = ex.response or {}
    if resp.get("status") != 207:
        violations.append(f"Expected HTTP 207 Multi-Status, got {resp.get('status')!r}")

    live = before.get("live_hrefs")
    changed = resp.get("changed_hrefs")
    removed = resp.get("removed_hrefs")
    if (
        not isinstance(live, list)
        or not isinstance(changed, list)
        or not isinstance(removed, list)
    ):
        return [
            "before.live_hrefs, response.changed_hrefs, and response.removed_hrefs must be lists"
        ]

    if removed:
        violations.append(
            f"Initial sync MUST NOT return removed tombstones: {removed!r}"
        )
    if len(changed) != len(set(changed)):
        violations.append(f"Initial sync returned duplicate member hrefs: {changed!r}")
    if set(changed) != set(live):
        violations.append(
            f"Initial sync members {sorted(set(changed))!r} != live members {sorted(set(live))!r}"
        )
    return violations


def _validate_propstat_statuses(href: str, propstat_statuses: object) -> str | None:
    if propstat_statuses is None:
        return None
    if not isinstance(propstat_statuses, list) or not all(
        is_valid_http_status(s) for s in propstat_statuses
    ):
        return f"Invalid propstat_statuses for {href!r}: {propstat_statuses!r}"
    return None


def _classify_sync_entry(
    entry: object,
) -> tuple[str | None, str | None, str | None]:
    """Classify one sync-collection `<DAV:response>` as ('changed'|'removed', href, error)."""
    if not isinstance(entry, dict):
        return (
            None,
            None,
            f"Sync response entry must be a dict, got {type(entry).__name__}",
        )
    href = entry.get("href")
    propstat_count = entry.get("propstat_count", 0)
    direct_statuses = entry.get("direct_statuses", [])
    if not isinstance(href, str) or not href:
        return None, None, f"Missing/invalid href in sync response entry: {entry!r}"
    if isinstance(propstat_count, bool) or not isinstance(propstat_count, int):
        return None, href, f"propstat_count must be int, got {propstat_count!r}"
    if not isinstance(direct_statuses, list):
        return None, href, f"direct_statuses must be list, got {direct_statuses!r}"
    if err := _validate_propstat_statuses(href, entry.get("propstat_statuses")):
        return None, href, err

    if propstat_count >= 1 and not direct_statuses:
        return "changed", href, None
    if (
        propstat_count == 0
        and len(direct_statuses) == 1
        and is_http_status_code(direct_statuses[0], "404")
    ):
        return "removed", href, None
    return (
        None,
        href,
        f"Invalid RFC 6578 §3.2 wire shape for {href!r}: "
        f"propstat_count={propstat_count}, direct_statuses={direct_statuses!r}",
    )


def _partition_sync_entries(
    entries: list[Any],
) -> tuple[set[str], set[str], list[str]]:
    """Classify and deduplicate sync-collection response entries."""
    violations: list[str] = []
    seen: set[str] = set()
    got_changed: set[str] = set()
    got_removed: set[str] = set()
    for entry in entries:
        kind, href, err = _classify_sync_entry(entry)
        if err is not None:
            violations.append(err)
            continue
        assert href is not None
        if href in seen:
            violations.append(
                f"Duplicate member URL {href!r} in sync-collection response"
            )
        seen.add(href)
        if kind == "changed":
            got_changed.add(href)
        elif kind == "removed":
            got_removed.add(href)
    return got_changed, got_removed, violations


def _check_sync_incremental_delta_wire_shape_and_collapse(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-SYNC-003: incremental delta wire shape and multi-change collapse."""
    before = ex.before or {}
    resp = ex.response or {}
    expected_changed = before.get("expected_changed")
    expected_removed = before.get("expected_removed")
    entries = resp.get("entries")
    if (
        not isinstance(expected_changed, list)
        or not isinstance(expected_removed, list)
        or not isinstance(entries, list)
    ):
        return [
            "before.expected_changed, before.expected_removed, and response.entries must be lists"
        ]

    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected HTTP 207 Multi-Status, got {resp.get('status')!r}")

    got_changed, got_removed, entry_errors = _partition_sync_entries(entries)
    violations.extend(entry_errors)
    if got_changed != set(expected_changed):
        violations.append(
            f"Changed members {sorted(got_changed)!r} != expected {sorted(set(expected_changed))!r}"
        )
    if got_removed != set(expected_removed):
        violations.append(
            f"Removed members {sorted(got_removed)!r} != expected {sorted(set(expected_removed))!r}"
        )
    return violations


def _expected_marshalling_statuses(
    sync_level: object, depth: object, policy: PolicyConfig
) -> frozenset[int]:
    """Compute allowed HTTP statuses for sync-level & Depth marshalling (RFC 6578 §3.2/§3.3/§6.3)."""
    if sync_level is not None:
        if depth not in (None, "0"):
            return frozenset({400})
        if sync_level == "1":
            return frozenset({207})
        if sync_level == "infinite":
            if (
                policy.sync_level_infinite_support_mode
                == SyncLevelInfiniteSupportMode.MAY_REJECT_UNSUPPORTED
            ):
                return frozenset({207, 400, 403, 409})
            return frozenset({207})
        return frozenset({400, 422})
    if (
        policy.sync_level_missing_mode == SyncLevelMissingMode.APPENDIX_A_FALLBACK
        and depth in ("1", "infinity")
    ):
        return frozenset({207})
    return frozenset({400})


def _check_sync_token_validity_and_marshalling(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-SYNC-004: invalid sync-token rejection (403/409 + DAV:valid-sync-token) & marshalling."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")

    if kind == "invalid_token":
        violations: list[str] = []
        status = resp.get("status")
        if status not in policy.caldav_precondition_statuses:
            violations.append(
                f"Expected status in {sorted(policy.caldav_precondition_statuses)}, got {status!r}"
            )
        violations.extend(
            check_dav_error_body(resp.get("body"), _DAV_VALID_SYNC_TOKEN_TAG)
        )
        return violations

    if kind == "marshalling":
        expected = _expected_marshalling_statuses(
            op.get("sync_level"), op.get("depth"), policy
        )
        status = resp.get("status")
        if status not in expected:
            return [
                f"Expected HTTP status in {sorted(expected)} for sync_level={op.get('sync_level')!r}, "
                f"depth={op.get('depth')!r}, got {status!r}"
            ]
        return []

    return [f"Unknown I-SYNC-004 operation kind: {kind!r}"]


def _check_page_507_flag(idx: int, has_507: object, is_last: bool) -> str | None:
    if not isinstance(has_507, bool):
        return f"Page {idx}: has_collection_507 must be bool, got {has_507!r}"
    if not is_last and not has_507:
        return (
            f"Page {idx}: truncated non-final page missing 507 collection DAV:response"
        )
    if is_last and has_507:
        return f"Page {idx}: final page unexpectedly signaled 507 truncation"
    return None


def _validate_single_sync_page(
    idx: int, page: object, is_last: bool, limit: int
) -> tuple[list[str], str | None, list[str]]:
    """Validate one page dict of a paginated sync-collection response."""
    if not isinstance(page, dict):
        return [], None, [f"Page {idx}: must be a dict, got {type(page).__name__}"]
    violations: list[str] = []
    if page.get("status") != 207:
        violations.append(f"Page {idx}: expected 207, got {page.get('status')!r}")

    members = page.get("member_hrefs")
    if not isinstance(members, list):
        violations.append(f"Page {idx}: member_hrefs must be list, got {members!r}")
        members = []
    elif len(members) > limit:
        violations.append(
            f"Page {idx}: returned {len(members)} members, exceeding limit {limit}"
        )

    token = page.get("sync_token")
    if not is_valid_uri(token):
        violations.append(f"Page {idx}: invalid sync_token {token!r}")
        token = None

    if err := _check_page_507_flag(idx, page.get("has_collection_507"), is_last):
        violations.append(err)
    return members, token, violations


def _check_sync_limit_pages(
    pages: list[Any],
    limit: int,
    expected_hrefs: list[str],
) -> list[str]:
    """Verify paginated 207 sync-collection pages obey RFC 6578 §3.6/§3.7."""
    if not pages:
        return ["Expected at least one page in paginated sync response"]

    violations: list[str] = []
    collected: list[str] = []
    seen_tokens: set[str] = set()
    for idx, page in enumerate(pages):
        members, token, page_errors = _validate_single_sync_page(
            idx, page, idx == len(pages) - 1, limit
        )
        violations.extend(page_errors)
        if token is not None:
            if token in seen_tokens:
                violations.append(
                    f"Page {idx}: duplicate sync_token {token!r} causes infinite pagination loop"
                )
            seen_tokens.add(token)
        collected.extend(members)

    if len(collected) != len(set(collected)):
        violations.append(f"Paginated sync returned duplicate hrefs: {collected!r}")
    if set(collected) != set(expected_hrefs):
        violations.append(
            f"Paginated union {sorted(set(collected))!r} != expected {sorted(set(expected_hrefs))!r}"
        )
    return violations


def _check_sync_limit_truncation_and_convergence(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-SYNC-005: result limiting via 507 postcondition rejection or 207+507 pagination."""
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}

    expected_hrefs = before.get("expected_hrefs")
    limit = op.get("limit")
    if (
        not isinstance(expected_hrefs, list)
        or isinstance(limit, bool)
        or not isinstance(limit, int)
        or limit < 0
    ):
        return [
            "before.expected_hrefs (list) and operation.limit (non-negative int) are required"
        ]

    if "top_level_error" in resp:
        err = resp["top_level_error"]
        if not isinstance(err, dict):
            return [f"top_level_error must be dict, got {type(err).__name__}"]
        violations: list[str] = []
        if len(set(expected_hrefs)) <= limit:
            violations.append(
                f"Top-level limit rejection is illegal when total changes "
                f"({len(set(expected_hrefs))}) <= limit ({limit})"
            )
        allowed_statuses = policy.caldav_precondition_statuses | {507}
        if err.get("status") not in allowed_statuses:
            violations.append(
                f"Expected top-level error status in {sorted(allowed_statuses)}, got {err.get('status')!r}"
            )
        violations.extend(
            check_dav_error_body(err.get("body"), _DAV_MATCHES_WITHIN_LIMITS_TAG)
        )
        return violations

    pages = resp.get("pages")
    if not isinstance(pages, list):
        return ["response must contain either 'pages' or 'top_level_error'"]
    return _check_sync_limit_pages(pages, limit, expected_hrefs)


def _merge_sync_if_resources(
    raw_resources: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    """Combine each resource's `tokens` and optional `sync_token` for If evaluation."""
    merged: dict[str, dict[str, Any]] = {}
    for path, state in raw_resources.items():
        if not isinstance(state, dict):
            continue
        tokens = list(state.get("tokens") or [])
        sync_tok = state.get("sync_token")
        if isinstance(sync_tok, str) and sync_tok:
            tokens.append(sync_tok)
        merged[path] = {
            "exists": bool(state.get("exists")),
            "etag": state.get("etag"),
            "tokens": tokens,
        }
    return merged


def _check_sync_if_outcome(
    eval_true: bool,
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    """Validate HTTP status and post-412 sync-token preservation for I-SYNC-006."""
    status = resp.get("status")
    if not eval_true:
        violations: list[str] = []
        if status != 412:
            violations.append(
                f"False sync-token If header must return 412, got {status!r}"
            )
        violations.extend(
            check_sync_token_unchanged(before, after, policy, "False If header")
        )
        return violations
    if status == 412:
        return ["True sync-token If header must not fail with 412"]
    expected = op.get("expected_statuses")
    if isinstance(expected, list):
        if status not in expected:
            return [f"Expected status in {expected!r} when If passes, got {status!r}"]
        return []
    if not isinstance(status, int) or not (200 <= status < 300):
        return [f"True sync-token If header must return 2xx, got {status!r}"]
    return []


def _check_sync_token_in_if_header(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-SYNC-006: DAV:sync-token state token evaluation inside WebDAV If headers."""
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    status = resp.get("status")

    header, count, errs = extract_if_header(op)
    if errs:
        return errs
    if count > 1:
        return (
            []
            if status == 400
            else [f"Duplicate If headers must return 400, got {status!r}"]
        )
    assert header is not None
    clauses, submitted = parse_if_header(header)
    if clauses is None:
        return (
            []
            if status == 400
            else [f"Malformed If header must return 400, got {status!r}"]
        )
    expected_sub = op.get("expected_submitted_tokens")
    if expected_sub is not None and set(expected_sub) != submitted:
        return [
            f"Submitted tokens mismatch: expected {set(expected_sub)!r}, parsed {submitted!r}"
        ]
    try:
        eval_true = eval_if_clauses(
            clauses,
            decode_tag_path(str(op.get("request_uri", "/"))),
            _merge_sync_if_resources(dict(before.get("resources") or {})),
            policy.if_header_etag_comparison_mode,
        )
    except UnicodeDecodeError:
        return (
            []
            if status == 400
            else [f"Invalid UTF-8 Resource-Tag must return 400, got {status!r}"]
        )
    return _check_sync_if_outcome(eval_true, before, op, resp, after, policy)


SYNC_PREDICATES: dict[str, InvariantPredicate] = {
    "sync_token_uri_and_property_consistency": _check_sync_token_uri_and_property_consistency,
    "sync_initial_complete_unique_no_tombstones": _check_sync_initial_complete_unique_no_tombstones,
    "sync_incremental_delta_wire_shape_and_collapse": _check_sync_incremental_delta_wire_shape_and_collapse,
    "sync_token_validity_and_marshalling": _check_sync_token_validity_and_marshalling,
    "sync_limit_truncation_and_convergence": _check_sync_limit_truncation_and_convergence,
    "sync_token_in_if_header": _check_sync_token_in_if_header,
}
