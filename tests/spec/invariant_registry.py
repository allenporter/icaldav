"""Executable clean-room invariant predicate registry for `tests/spec/`."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any

from .invariant_schema import InvariantExample
from .oracle_policy import (
    CopyDeadPropertiesMode,
    DeleteMissingIfMatchMode,
    FailedMutationSyncTokenMode,
    IdenticalPutEtagMode,
    MemberProppatchEtagMode,
    MultigetOutOfScopeMode,
    NonStandardFilterSupportMode,
    PolicyConfig,
    PutEtagMode,
    SyncLevelMissingMode,
)

InvariantPredicate = Callable[[InvariantExample, PolicyConfig], list[str]]

_DAV_ERROR_TAG = "{DAV:}error"
_DAV_VALID_SYNC_TOKEN_TAG = "{DAV:}valid-sync-token"
_DAV_MATCHES_WITHIN_LIMITS_TAG = "{DAV:}number-of-matches-within-limits"
# RFC 3986 §4.3 absolute-URI (required for RFC 4918 §10.4.2 Coded-URL `<absolute-URI>`):
# scheme ":" 1*( pct-encoded / unreserved / gen-delims-without-# / sub-delims )
_ABSOLUTE_URI_RE = re.compile(
    r"^[A-Za-z][A-Za-z0-9+.\-]*:(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9\-._~:/?\[\]@!$&'()*+,;=])+\Z"
)


def _is_valid_etagc(ch: str) -> bool:
    """RFC 9110 §8.8.3: etagc = %x21 / %x23-7E / %x80-FF."""
    code = ord(ch)
    return code == 0x21 or 0x23 <= code <= 0x7E or 0x80 <= code <= 0xFF


def is_strong_etag(value: object) -> bool:
    """Return True iff `value` is a syntactically valid strong quoted ETag (RFC 9110 §8.8.3)."""
    if not isinstance(value, str):
        return False
    if len(value) < 2 or not (value.startswith('"') and value.endswith('"')):
        return False
    return all(_is_valid_etagc(ch) for ch in value[1:-1])


def is_weak_etag(value: object) -> bool:
    """Return True iff `value` is a syntactically valid weak ETag `W/"..."` (RFC 9110 §8.8.3)."""
    return (
        isinstance(value, str) and value.startswith("W/") and is_strong_etag(value[2:])
    )


def _check_body_pair(
    first: object, second: object, first_name: str, second_name: str
) -> list[str]:
    """Validate two representation bodies are both `bytes` or both `str`."""
    if not isinstance(first, (bytes, str)):
        return [f"{first_name} must be bytes or str, got {type(first).__name__}"]
    if not isinstance(second, (bytes, str)):
        return [f"{second_name} must be bytes or str, got {type(second).__name__}"]
    if type(first) is not type(second):
        return [
            f"Type mismatch between {first_name} ({type(first).__name__}) "
            f"and {second_name} ({type(second).__name__})"
        ]
    return []


def _check_sync_token_unchanged(
    before: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
    label: str,
) -> list[str]:
    """Verify sync_token is present and non-empty on both sides and unchanged under UNCHANGED."""
    if policy.failed_mutation_sync_token_mode != FailedMutationSyncTokenMode.UNCHANGED:
        return []
    if "sync_token" not in before and "sync_token" not in after:
        return []
    b_tok = before.get("sync_token")
    a_tok = after.get("sync_token")
    if (
        not isinstance(b_tok, str)
        or not b_tok
        or not isinstance(a_tok, str)
        or not a_tok
    ):
        return [
            f"{label}: sync_token must be non-empty str on both before and after "
            f"({b_tok!r} -> {a_tok!r})"
        ]
    if b_tok != a_tok:
        return [f"{label} advanced sync_token: {b_tok!r} -> {a_tok!r}"]
    return []


def _check_dav_error_body(body: object, expected_error_tag: str) -> list[str]:
    """Verify response body is a top-level `<DAV:error>` containing `expected_error_tag`."""
    if not isinstance(body, (bytes, str)) or not body:
        return [
            f"Expected <DAV:error> XML body containing {expected_error_tag!r}, "
            f"got {body!r}"
        ]
    try:
        root = ET.fromstring(body)
    except ET.ParseError as err:
        return [f"Response body is not valid XML for <DAV:error>: {err}"]
    if root.tag != _DAV_ERROR_TAG:
        return [f"Expected top-level {_DAV_ERROR_TAG!r}, got {root.tag!r}"]
    child_tags = [child.tag for child in root]
    if expected_error_tag not in child_tags:
        return [
            f"Expected precondition element {expected_error_tag!r} inside <DAV:error>, "
            f"found {child_tags!r}"
        ]
    return []


def _check_precond_strong_etag_and_getetag_consistency(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-PRECOND-001: strong ETag on GET and identical DAV:getetag on PROPFIND (calendar object resources)."""
    violations: list[str] = []
    resp = ex.response or {}
    get_etag = resp.get("get_etag")
    propfind_getetag = resp.get("propfind_getetag")

    if not is_strong_etag(get_etag):
        violations.append(
            f"GET ETag must be a strong quoted entity tag, got {get_etag!r}"
        )
    if not is_strong_etag(propfind_getetag):
        violations.append(
            f"DAV:getetag must be a strong quoted entity tag, got {propfind_getetag!r}"
        )
    if get_etag != propfind_getetag:
        violations.append(
            f"GET ETag {get_etag!r} does not match DAV:getetag {propfind_getetag!r}"
        )
    return violations


def _check_precond_etag_not_reused_for_different_body(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PRECOND-002: ETag MUST NOT be reused for different GET representations."""
    before = ex.before or {}
    after = ex.after or {}
    op = ex.operation or {}
    if "body" not in before or "body" not in after:
        return ["Both before.body and after.body are required"]

    violations = _check_body_pair(
        before["body"], after["body"], "before.body", "after.body"
    )
    before_etag = before.get("etag")
    after_etag = after.get("etag")
    if not is_strong_etag(before_etag):
        violations.append(f"before.etag must be a strong ETag, got {before_etag!r}")
    if not is_strong_etag(after_etag):
        violations.append(f"after.etag must be a strong ETag, got {after_etag!r}")
    if violations:
        return violations

    if before["body"] != after["body"]:
        if before_etag == after_etag:
            violations.append(
                f"ETag {after_etag!r} was reused for a different representation"
            )
    elif (
        op.get("in_place", True)
        and policy.identical_put_etag_mode == IdenticalPutEtagMode.STABLE
        and before_etag != after_etag
    ):
        violations.append(
            f"Policy IdenticalPutEtagMode.STABLE forbids rotating ETag on "
            f"in-place identical-body PUT: {before_etag!r} -> {after_etag!r}"
        )
    return violations


def _check_put_etag_value(
    put_etag: object,
    get_etag: object,
    octet_equal: bool,
    policy: PolicyConfig,
) -> list[str]:
    """Validate the PUT response ETag against octet-equality and policy."""
    if is_strong_etag(put_etag):
        violations: list[str] = []
        if not octet_equal:
            violations.append(
                f"PUT returned strong ETag {put_etag!r} despite stored bytes "
                "differing from submitted body"
            )
        if put_etag != get_etag:
            violations.append(
                f"PUT ETag {put_etag!r} does not match subsequent GET ETag {get_etag!r}"
            )
        return violations

    if put_etag is not None and not is_weak_etag(put_etag):
        return [f"PUT returned malformed ETag {put_etag!r}"]

    if octet_equal and policy.put_etag_mode == PutEtagMode.RETURN_STRONG:
        return [
            f"Policy PutEtagMode.RETURN_STRONG requires a strong ETag on "
            f"octet-equal PUT, got {put_etag!r}"
        ]
    return []


def _check_precond_put_etag_octet_equality(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PRECOND-003: successful PUT strong ETag implies octet-equal stored bytes & GET ETag."""
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}

    if "request_body" not in op or "body" not in after or "etag" not in after:
        return ["operation.request_body, after.body, and after.etag are required"]

    violations: list[str] = []
    status = resp.get("status")
    if status not in (200, 201, 204):
        violations.append(
            f"Expected successful PUT status (200/201/204), got {status!r}"
        )

    violations.extend(
        _check_body_pair(
            op["request_body"], after["body"], "operation.request_body", "after.body"
        )
    )
    get_etag = after["etag"]
    if not is_strong_etag(get_etag):
        violations.append(f"after.etag must be a strong ETag, got {get_etag!r}")
    if violations:
        return violations

    return _check_put_etag_value(
        resp.get("put_etag"),
        get_etag,
        op["request_body"] == after["body"],
        policy,
    )


def _check_precond_failed_condition_returns_412_and_preserves_state(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PRECOND-004: failed HTTP conditional precondition returns 412 (or 404 per policy) and preserves state."""
    violations: list[str] = []
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}

    expected_status = 412
    if (
        op.get("method") == "DELETE"
        and op.get("header") == "If-Match"
        and before.get("exists") is False
        and policy.delete_missing_if_match_mode == DeleteMissingIfMatchMode.RETURN_404
    ):
        expected_status = 404

    status = resp.get("status")
    if status != expected_status:
        violations.append(f"Expected HTTP {expected_status}, got {status!r}")

    for field in ("exists", "body", "etag"):
        if field not in before or field not in after:
            violations.append(f"Both before.{field} and after.{field} are required")
        elif before[field] != after[field]:
            violations.append(
                f"Failed precondition mutated {field!r}: "
                f"{before[field]!r} -> {after[field]!r}"
            )

    violations.extend(
        _check_sync_token_unchanged(before, after, policy, "Failed precondition")
    )
    return violations


def _check_precond_caldav_domain_rejection_preserves_collection(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PRECOND-005: CalDAV domain precondition failure returns 403/409 + DAV:error and preserves collection."""
    violations: list[str] = []
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}

    status = resp.get("status")
    if status not in policy.caldav_precondition_statuses:
        violations.append(
            f"Expected status in {sorted(policy.caldav_precondition_statuses)}, got {status!r}"
        )

    expected_error_tag = op.get("expected_error_tag")
    if expected_error_tag is not None:
        violations.extend(_check_dav_error_body(resp.get("body"), expected_error_tag))

    if "resources" not in before or "resources" not in after:
        violations.append("Both before.resources and after.resources are required")
    elif before["resources"] != after["resources"]:
        violations.append(
            f"Rejected PUT mutated collection resources: "
            f"{before['resources']!r} -> {after['resources']!r}"
        )

    violations.extend(
        _check_sync_token_unchanged(before, after, policy, "Rejected PUT")
    )
    return violations


def is_valid_uri(value: object) -> bool:
    """Return True iff `value` is a valid RFC 3986 §4.3 absolute-URI (safe for Coded-URL)."""
    return isinstance(value, str) and bool(_ABSOLUTE_URI_RE.fullmatch(value))


def _is_http_status_code(status: object, code: str) -> bool:
    if not isinstance(status, str):
        return False
    parts = status.split()
    return len(parts) >= 2 and parts[0].startswith("HTTP/") and parts[1] == code


def _is_valid_http_status(status: object) -> bool:
    if not isinstance(status, str):
        return False
    parts = status.split()
    return (
        len(parts) >= 2
        and parts[0].startswith("HTTP/")
        and len(parts[1]) == 3
        and parts[1].isdigit()
    )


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
        _is_valid_http_status(s) for s in propstat_statuses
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
        and _is_http_status_code(direct_statuses[0], "404")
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


def _expected_marshalling_status(
    sync_level: object, depth: object, policy: PolicyConfig
) -> int:
    """Compute expected HTTP status (207 vs 400) for sync-level & Depth marshalling."""
    if sync_level is not None:
        if sync_level in ("1", "infinite") and depth in (None, "0"):
            return 207
        return 400
    if (
        policy.sync_level_missing_mode == SyncLevelMissingMode.APPENDIX_A_FALLBACK
        and depth in ("1", "infinity")
    ):
        return 207
    return 400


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
            _check_dav_error_body(resp.get("body"), _DAV_VALID_SYNC_TOKEN_TAG)
        )
        return violations

    if kind == "marshalling":
        expected = _expected_marshalling_status(
            op.get("sync_level"), op.get("depth"), policy
        )
        status = resp.get("status")
        if status != expected:
            return [
                f"Expected HTTP {expected} for sync_level={op.get('sync_level')!r}, "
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
            _check_dav_error_body(err.get("body"), _DAV_MATCHES_WITHIN_LIMITS_TAG)
        )
        return violations

    pages = resp.get("pages")
    if not isinstance(pages, list):
        return ["response must contain either 'pages' or 'top_level_error'"]
    return _check_sync_limit_pages(pages, limit, expected_hrefs)


_DAV_GETETAG_TAG = "{DAV:}getetag"
_CALDAV_DATA_TAG = "{urn:ietf:params:xml:ns:caldav}calendar-data"


def _validate_multiget_prop_values(
    href: str, ok_props: dict[str, Any], expected_values: dict[str, str] | None
) -> list[str]:
    violations: list[str] = []
    if _DAV_GETETAG_TAG in ok_props and not is_strong_etag(ok_props[_DAV_GETETAG_TAG]):
        violations.append(
            f"Multiget {href!r} DAV:getetag must be a strong ETag, got {ok_props[_DAV_GETETAG_TAG]!r}"
        )
    if _CALDAV_DATA_TAG in ok_props:
        cal_val = ok_props[_CALDAV_DATA_TAG]
        if not isinstance(cal_val, str) or not cal_val.strip():
            violations.append(
                f"Multiget {href!r} CALDAV:calendar-data must be non-empty, got {cal_val!r}"
            )
    if expected_values is not None:
        for tag, exp_val in expected_values.items():
            if ok_props.get(tag) != exp_val:
                violations.append(
                    f"Multiget {href!r} {tag} value {ok_props.get(tag)!r} != expected {exp_val!r}"
                )
    return violations


def _validate_multiget_ok_entry(
    entry: object,
    expected_props: set[str],
    expected_by_href: dict[str, dict[str, str]],
) -> tuple[str | None, list[str]]:
    if not isinstance(entry, dict):
        return None, [f"Multiget entry must be dict, got {type(entry).__name__}"]
    href = entry.get("href")
    if not isinstance(href, str) or not href:
        return None, [f"Multiget entry missing href: {entry!r}"]
    violations: list[str] = []
    direct_statuses = entry.get("direct_statuses", [])
    if not isinstance(direct_statuses, list) or direct_statuses:
        violations.append(
            f"Successful multiget entry {href!r} must not have direct status: {direct_statuses!r}"
        )
    non_200 = entry.get("non_200_propstat_count", 0)
    if isinstance(non_200, bool) or not isinstance(non_200, int) or non_200 != 0:
        violations.append(
            f"Successful multiget entry {href!r} must have 0 non-200 propstats, got {non_200!r}"
        )
    ok_props = entry.get("ok_props")
    if not isinstance(ok_props, dict):
        violations.append(f"Multiget entry {href!r} ok_props must be dict")
        return href, violations
    if set(ok_props) != expected_props:
        violations.append(
            f"Multiget entry {href!r} returned props {sorted(ok_props)!r} != requested {sorted(expected_props)!r}"
        )
    violations.extend(
        _validate_multiget_prop_values(href, ok_props, expected_by_href.get(href))
    )
    return href, violations


def _check_query_multiget_depth_and_prop_projection(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-QUERY-001: calendar-multiget returns 207 with exact requested hrefs, props, and values."""
    op = ex.operation or {}
    resp = ex.response or {}
    req_hrefs = op.get("requested_hrefs")
    req_props = op.get("requested_props")
    entries = resp.get("entries")
    if (
        not isinstance(req_hrefs, list)
        or not isinstance(req_props, list)
        or not isinstance(entries, list)
        or not all(isinstance(h, str) for h in req_hrefs)
        or not all(isinstance(p, str) for p in req_props)
    ):
        return [
            "operation.requested_hrefs (list[str]), operation.requested_props (list[str]), and response.entries (list) are required"
        ]

    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected HTTP 207 Multi-Status, got {resp.get('status')!r}")

    expected_by_href = op.get("expected_values") or {}
    got_hrefs: list[str] = []
    expected_props = set(req_props)
    for entry in entries:
        href, errs = _validate_multiget_ok_entry(
            entry, expected_props, expected_by_href
        )
        violations.extend(errs)
        if href is not None:
            got_hrefs.append(href)

    if len(got_hrefs) != len(set(got_hrefs)):
        violations.append(f"Duplicate hrefs in multiget response: {got_hrefs!r}")
    if set(got_hrefs) != set(req_hrefs):
        violations.append(
            f"Multiget hrefs {sorted(set(got_hrefs))!r} != requested {sorted(set(req_hrefs))!r}"
        )
    return violations


def _expected_multiget_error_code(
    href: str, missing_set: set[str], out_of_scope_set: set[str], policy: PolicyConfig
) -> str | None:
    if href in missing_set:
        return "404"
    if href in out_of_scope_set:
        return (
            "403"
            if policy.multiget_out_of_scope_mode == MultigetOutOfScopeMode.RETURN_403
            else "404"
        )
    return None


def _check_multiget_error_shape(
    href: str, expected_code: str, propstat_count: int, direct_statuses: list[Any]
) -> list[str]:
    if propstat_count != 0:
        return [
            f"Error entry {href!r} MUST have zero DAV:propstat, got {propstat_count!r}"
        ]
    if len(direct_statuses) != 1 or not _is_http_status_code(
        direct_statuses[0], expected_code
    ):
        return [
            f"Error entry {href!r} expected single direct HTTP {expected_code} DAV:status, "
            f"got {direct_statuses!r}"
        ]
    return []


def _validate_multiget_scoping_entry(
    entry: object,
    valid_set: set[str],
    missing_set: set[str],
    out_of_scope_set: set[str],
    policy: PolicyConfig,
) -> tuple[str | None, list[str]]:
    if not isinstance(entry, dict):
        return None, [f"Multiget entry must be dict, got {type(entry).__name__}"]
    href = entry.get("href")
    if not isinstance(href, str) or not href:
        return None, [f"Multiget entry missing href: {entry!r}"]

    propstat_count = entry.get("propstat_count", 0)
    direct_statuses = entry.get("direct_statuses", [])
    if isinstance(propstat_count, bool) or not isinstance(propstat_count, int):
        return href, [f"propstat_count must be int, got {propstat_count!r}"]
    if not isinstance(direct_statuses, list):
        return href, [f"direct_statuses must be list, got {direct_statuses!r}"]

    if href in valid_set:
        if propstat_count < 1 or direct_statuses:
            return href, [
                f"Valid in-scope entry {href!r} must have >=1 propstat and no direct status"
            ]
        return href, []

    expected_code = _expected_multiget_error_code(
        href, missing_set, out_of_scope_set, policy
    )
    if expected_code is None:
        return href, [f"Unexpected href {href!r} in multiget response"]
    return href, _check_multiget_error_shape(
        href, expected_code, propstat_count, direct_statuses
    )


def _check_query_multiget_scoping_and_error_format(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-QUERY-002: missing/out-of-scope multiget hrefs return direct 404/403 status (no propstat)."""
    op = ex.operation or {}
    resp = ex.response or {}
    valid = op.get("valid_hrefs", [])
    missing = op.get("missing_hrefs")
    out_of_scope = op.get("out_of_scope_hrefs")
    entries = resp.get("entries")
    if (
        not isinstance(valid, list)
        or not isinstance(missing, list)
        or not isinstance(out_of_scope, list)
        or not isinstance(entries, list)
    ):
        return [
            "operation.valid_hrefs, missing_hrefs, out_of_scope_hrefs, and response.entries must be lists"
        ]

    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected HTTP 207 Multi-Status, got {resp.get('status')!r}")

    valid_set = set(valid)
    missing_set = set(missing)
    out_of_scope_set = set(out_of_scope)
    expected_all = valid_set | missing_set | out_of_scope_set
    seen: list[str] = []
    for entry in entries:
        href, errs = _validate_multiget_scoping_entry(
            entry, valid_set, missing_set, out_of_scope_set, policy
        )
        violations.extend(errs)
        if href is not None:
            seen.append(href)

    if len(seen) != len(set(seen)):
        violations.append(f"Duplicate hrefs in multiget response: {seen!r}")
    if set(seen) != expected_all:
        violations.append(
            f"Multiget hrefs {sorted(set(seen))!r} != expected {sorted(expected_all)!r}"
        )
    return violations


_CALDAV_SUPPORTED_FILTER_TAG = "{urn:ietf:params:xml:ns:caldav}supported-filter"
_CALDAV_VALID_FILTER_TAG = "{urn:ietf:params:xml:ns:caldav}valid-filter"
_CALDAV_NO_UID_CONFLICT_TAG = "{urn:ietf:params:xml:ns:caldav}no-uid-conflict"


def _check_207_href_set(
    resp: dict[str, Any], expected_hrefs: list[str], label: str
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"{label}: expected HTTP 207 Multi-Status, got {resp.get('status')!r}"
        )
    matched = resp.get("matched_hrefs")
    if not isinstance(matched, list) or not all(isinstance(h, str) for h in matched):
        return violations + [f"{label}: response.matched_hrefs must be list[str]"]
    if len(matched) != len(set(matched)):
        violations.append(f"{label}: duplicate hrefs returned: {matched!r}")
    if set(matched) != set(expected_hrefs):
        violations.append(
            f"{label}: matched {sorted(set(matched))!r} != expected {sorted(set(expected_hrefs))!r}"
        )
    return violations


def _check_query_calendar_depth_and_filters(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-QUERY-003: calendar-query Depth:0 collection scoping, comp-filter, and prop-filter."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")

    if kind == "depth_zero_collection":
        return _check_207_href_set(resp, [], "Depth:0 collection calendar-query")

    if kind == "filter_match":
        expected = op.get("expected_hrefs")
        if not isinstance(expected, list):
            return ["operation.expected_hrefs must be a list"]
        return _check_207_href_set(resp, expected, "filter calendar-query")

    if kind == "non_standard_filter":
        if (
            policy.non_standard_filter_support_mode
            == NonStandardFilterSupportMode.REJECT_UNSUPPORTED
        ):
            violations: list[str] = []
            if resp.get("status") not in policy.caldav_precondition_statuses:
                violations.append(
                    f"Expected status in {sorted(policy.caldav_precondition_statuses)}, got {resp.get('status')!r}"
                )
            violations.extend(
                _check_dav_error_body(resp.get("body"), _CALDAV_SUPPORTED_FILTER_TAG)
            )
            return violations
        expected = op.get("expected_hrefs")
        if not isinstance(expected, list):
            return ["operation.expected_hrefs must be a list"]
        return _check_207_href_set(resp, expected, "non-standard filter calendar-query")

    return [f"Unknown I-QUERY-003 operation kind: {kind!r}"]


def _check_query_calendar_time_range_semantics(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-QUERY-004: UTC time-range overlap semantics and invalid range rejection."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")

    if kind == "valid_range":
        expected = op.get("expected_hrefs")
        if not isinstance(expected, list):
            return ["operation.expected_hrefs must be a list"]
        return _check_207_href_set(resp, expected, "time-range calendar-query")

    if kind == "invalid_range":
        allowed = policy.caldav_precondition_statuses | {400}
        status = resp.get("status")
        if status not in allowed:
            return [
                f"Invalid CALDAV:time-range must be rejected with status in {sorted(allowed)}, got {status!r}"
            ]
        if status in policy.caldav_precondition_statuses:
            return _check_dav_error_body(resp.get("body"), _CALDAV_VALID_FILTER_TAG)
        return []

    return [f"Unknown I-QUERY-004 operation kind: {kind!r}"]


def _xml_infoset_equal(expected_xml: str, actual_xml: str) -> bool:
    """Compare two XML property elements by Infoset (tag, attributes incl. xml:lang, text, children)."""
    try:
        a = ET.fromstring(expected_xml)
        b = ET.fromstring(actual_xml)
    except ET.ParseError:
        return False

    def _eq(e1: ET.Element, e2: ET.Element) -> bool:
        if e1.tag != e2.tag or dict(e1.attrib) != dict(e2.attrib):
            return False
        if (e1.text or "") != (e2.text or "") or (e1.tail or "") != (e2.tail or ""):
            return False
        return len(e1) == len(e2) and all(_eq(c1, c2) for c1, c2 in zip(e1, e2))

    return _eq(a, b)


def _check_proppatch_atomic_failure(
    ex: InvariantExample,
) -> list[str]:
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
        if prop_statuses.get(prop) != 403:
            violations.append(
                f"Protected property {prop!r} must get 403 Forbidden, got {prop_statuses.get(prop)!r}"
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

    return [f"Unknown I-PROPPATCH-001 operation kind: {kind!r}"]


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
        return ["expected_xml and actual_xml must be XML strings"]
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

    return [f"Unknown I-PROPPATCH-002 operation kind: {kind!r}"]


def _check_copymove_destination_and_overwrite(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-COPYMOVE-001: Destination header validation and Overwrite semantics."""
    op = ex.operation or {}
    resp = ex.response or {}
    before = ex.before or {}
    after = ex.after or {}
    violations: list[str] = []
    expected_status = op.get("expected_status")
    if resp.get("status") != expected_status:
        violations.append(
            f"Expected HTTP {expected_status!r}, got {resp.get('status')!r}"
        )
    if op.get("preserve_dest") and after.get("dest_body") != before.get("dest_body"):
        violations.append(
            "Destination body must remain unchanged when COPY/MOVE is rejected"
        )
    if op.get("preserve_src") and after.get("src_body") != before.get("src_body"):
        violations.append(
            "Source body must remain unchanged when COPY/MOVE is rejected"
        )
    if op.get("must_not_create_parent") and after.get("parent_exists"):
        violations.append(
            "RFC 4918 §9.8.5: server MUST NOT auto-create missing parent collection on 409"
        )
    return violations


def _check_copymove_dead_props(
    method: str,
    overwrote: bool,
    src_props: dict[str, Any],
    dest_props: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    if method == "MOVE":
        if dest_props != src_props:
            return [
                f"RFC 4918 §9.9.1/§9.9.3: MOVE dest dead props {dest_props!r} != src {src_props!r}"
            ]
        return []
    if policy.copy_dead_properties_mode == CopyDeadPropertiesMode.DUPLICATE:
        if not overwrote and dest_props != src_props:
            return [
                f"CopyDeadPropertiesMode.DUPLICATE (201): dest dead props {dest_props!r} != src {src_props!r}"
            ]
        missing = {
            k: v
            for k, v in src_props.items()
            if k not in dest_props or dest_props[k] != v
        }
        if missing:
            return [
                f"CopyDeadPropertiesMode.DUPLICATE: source dead props missing on dest: {missing!r}"
            ]
        return []
    # MAY_OMIT: on unmapped 201, dest_props must be a subset of src_props
    if not overwrote:
        extra = {
            k: v
            for k, v in dest_props.items()
            if k not in src_props or src_props[k] != v
        }
        if extra:
            return [f"COPY (201) invented unexpected dead props on dest: {extra!r}"]
    return []


def _check_copymove_sync_deltas(
    method: str, src_href: Any, dest_href: Any, after: dict[str, Any]
) -> list[str]:
    violations: list[str] = []
    dest_changed = after.get("dest_sync_changed") or []
    dest_removed = after.get("dest_sync_removed") or []
    src_changed = after.get("src_sync_changed") or []
    src_removed = after.get("src_sync_removed") or []
    if dest_href not in dest_changed:
        violations.append(
            f"RFC 6578 §3.5.1: dest {dest_href!r} not in dest_sync_changed {dest_changed!r}"
        )
    if dest_href in dest_removed:
        violations.append(
            f"RFC 6578 §3.5.1: dest {dest_href!r} MUST NOT appear in dest_sync_removed {dest_removed!r}"
        )
    if src_href in src_changed:
        violations.append(
            f"{method}: source {src_href!r} MUST NOT appear in src_sync_changed {src_changed!r}"
        )
    if method == "MOVE":
        if src_href not in src_removed:
            violations.append(
                f"RFC 6578 §3.5.2: MOVE source {src_href!r} missing from src_sync_removed {src_removed!r}"
            )
    elif src_href in src_removed:
        violations.append(
            f"COPY must not emit tombstone for source {src_href!r}: {src_removed!r}"
        )
    return violations


def _check_copymove_state_props_and_sync(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-COPYMOVE-002: COPY/MOVE state, dead properties, ETag, and RFC 6578 sync deltas."""
    op = ex.operation or {}
    before = ex.before or {}
    after = ex.after or {}
    method = op.get("method")
    if method not in ("COPY", "MOVE"):
        return [f"Unknown COPY/MOVE method: {method!r}"]
    overwrote = bool(op.get("overwrote"))
    violations: list[str] = []

    if method == "COPY" and (
        not after.get("src_exists") or after.get("src_body") != before.get("src_body")
    ):
        violations.append("COPY must preserve source resource intact")
    if method == "MOVE" and after.get("src_exists"):
        violations.append("MOVE must remove source resource")
    if not after.get("dest_exists") or after.get("dest_body") != before.get("src_body"):
        violations.append(f"{method} must write source body to destination")

    dest_etag = after.get("dest_etag")
    if not is_strong_etag(dest_etag):
        violations.append(f"Destination must have a strong ETag, got {dest_etag!r}")
    if (
        overwrote
        and before.get("dest_body") is not None
        and before.get("src_body") != before.get("dest_body")
        and dest_etag == before.get("dest_etag")
    ):
        violations.append(
            f"RFC 4918 §8.8: overwrite with different body reused old ETag {dest_etag!r}"
        )

    violations.extend(
        _check_copymove_dead_props(
            str(method),
            overwrote,
            before.get("src_dead_props") or {},
            after.get("dest_dead_props") or {},
            policy,
        )
    )
    violations.extend(
        _check_copymove_sync_deltas(
            str(method), op.get("src_href"), op.get("dest_href"), after
        )
    )
    return violations


def _check_copymove_caldav_uid_precondition(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-COPYMOVE-003: RFC 4791 §5.3.2.1 CALDAV:no-uid-conflict on COPY and MOVE."""
    resp = ex.response or {}
    before = ex.before or {}
    after = ex.after or {}
    violations: list[str] = []
    if resp.get("status") not in policy.caldav_precondition_statuses:
        violations.append(
            f"Expected precondition status in {sorted(policy.caldav_precondition_statuses)}, got {resp.get('status')!r}"
        )
    violations.extend(
        _check_dav_error_body(resp.get("body"), _CALDAV_NO_UID_CONFLICT_TAG)
    )
    if after.get("src_members") != before.get("src_members"):
        violations.append("Rejected COPY/MOVE must leave source collection unchanged")
    if after.get("dest_members") != before.get("dest_members"):
        violations.append(
            "Rejected COPY/MOVE must leave destination collection unchanged"
        )
    return violations


INVARIANT_REGISTRY: dict[str, InvariantPredicate] = {
    "precond_strong_etag_and_getetag_consistency": _check_precond_strong_etag_and_getetag_consistency,
    "precond_etag_not_reused_for_different_body": _check_precond_etag_not_reused_for_different_body,
    "precond_put_etag_octet_equality": _check_precond_put_etag_octet_equality,
    "precond_failed_condition_returns_412_and_preserves_state": _check_precond_failed_condition_returns_412_and_preserves_state,
    "precond_caldav_domain_rejection_preserves_collection": _check_precond_caldav_domain_rejection_preserves_collection,
    "sync_token_uri_and_property_consistency": _check_sync_token_uri_and_property_consistency,
    "sync_initial_complete_unique_no_tombstones": _check_sync_initial_complete_unique_no_tombstones,
    "sync_incremental_delta_wire_shape_and_collapse": _check_sync_incremental_delta_wire_shape_and_collapse,
    "sync_token_validity_and_marshalling": _check_sync_token_validity_and_marshalling,
    "sync_limit_truncation_and_convergence": _check_sync_limit_truncation_and_convergence,
    "query_multiget_depth_and_prop_projection": _check_query_multiget_depth_and_prop_projection,
    "query_multiget_scoping_and_error_format": _check_query_multiget_scoping_and_error_format,
    "query_calendar_depth_and_filters": _check_query_calendar_depth_and_filters,
    "query_calendar_time_range_semantics": _check_query_calendar_time_range_semantics,
    "proppatch_atomicity_and_ordering": _check_proppatch_atomicity_and_ordering,
    "proppatch_persistence_and_etag_sync": _check_proppatch_persistence_and_etag_sync,
    "copymove_destination_and_overwrite": _check_copymove_destination_and_overwrite,
    "copymove_state_props_and_sync": _check_copymove_state_props_and_sync,
    "copymove_caldav_uid_precondition": _check_copymove_caldav_uid_precondition,
}


def evaluate_invariant(
    check_name: str,
    example: InvariantExample,
    *,
    policy: PolicyConfig,
) -> list[str]:
    """Run a registered invariant predicate and return any violation messages."""
    predicate = INVARIANT_REGISTRY.get(check_name)
    if predicate is None:
        raise KeyError(f"Unknown invariant check: {check_name!r}")
    return predicate(example, policy)


def evaluate_raw(
    check_name: str,
    *,
    policy: PolicyConfig,
    before: dict[str, Any] | None = None,
    operation: dict[str, Any] | None = None,
    response: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
) -> list[str]:
    """Convenience helper to evaluate a registered invariant on live observations."""
    ex = InvariantExample(
        name=check_name,
        before=before,
        operation=operation,
        response=response,
        after=after,
    )
    return evaluate_invariant(check_name, ex, policy=policy)
