"""Executable clean-room invariant predicate registry for `tests/spec/`."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any

from .invariant_schema import InvariantExample
from .oracle_policy import (
    AclAllpropMode,
    AclDeniedExistenceMode,
    AclDenySupportMode,
    AclInvertSupportMode,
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
    UnauthenticatedDeniedMode,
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


_XML_LANG_ATTR = "{http://www.w3.org/XML/1998/namespace}lang"
_CALDAV_READ_FREE_BUSY = "{urn:ietf:params:xml:ns:caldav}read-free-busy"

_ACL_FORBIDDEN_CONTAINMENT: dict[str, frozenset[str]] = {
    "{DAV:}read-acl": frozenset(
        {
            "{DAV:}read",
            "{DAV:}write",
            "{DAV:}write-acl",
            "{DAV:}write-properties",
            "{DAV:}write-content",
            "{DAV:}read-current-user-privilege-set",
        }
    ),
    "{DAV:}write-acl": frozenset(
        {
            "{DAV:}write",
            "{DAV:}read",
            "{DAV:}read-acl",
            "{DAV:}read-current-user-privilege-set",
        }
    ),
    "{DAV:}read-current-user-privilege-set": frozenset(
        {"{DAV:}write", "{DAV:}read", "{DAV:}read-acl", "{DAV:}write-acl"}
    ),
    "{DAV:}write": frozenset(
        {"{DAV:}read", "{DAV:}read-acl", "{DAV:}read-current-user-privilege-set"}
    ),
    "{DAV:}read": frozenset(
        {
            "{DAV:}write",
            "{DAV:}write-acl",
            "{DAV:}write-properties",
            "{DAV:}write-content",
        }
    ),
}

_ACL_REQUIRED_WRITE_CHILDREN = frozenset(
    {"{DAV:}bind", "{DAV:}unbind", "{DAV:}write-properties", "{DAV:}write-content"}
)

_ACL_SECTION5_PROPS = frozenset(
    {
        "{DAV:}owner",
        "{DAV:}group",
        "{DAV:}supported-privilege-set",
        "{DAV:}current-user-privilege-set",
        "{DAV:}acl",
        "{DAV:}acl-restrictions",
        "{DAV:}inherited-acl-set",
        "{DAV:}principal-collection-set",
    }
)

_ACL_RESTRICTION_TAGS = frozenset(
    {
        "{DAV:}grant-only",
        "{DAV:}no-invert",
        "{DAV:}deny-before-grant",
        "{DAV:}required-principal",
    }
)

_ACL_ACE_CHILDREN = frozenset(
    {
        "{DAV:}principal",
        "{DAV:}invert",
        "{DAV:}grant",
        "{DAV:}deny",
        "{DAV:}protected",
        "{DAV:}inherited",
    }
)


def _parse_xml_root(
    xml_str: object, expected_tag: str
) -> tuple[ET.Element | None, list[str]]:
    """Parse an XML string and verify its root Clark-notation tag."""
    if not isinstance(xml_str, str) or not xml_str.strip():
        return None, [f"Missing XML for {expected_tag}"]
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError as err:
        return None, [f"Invalid XML for {expected_tag}: {err}"]
    if root.tag != expected_tag:
        return None, [f"Expected {expected_tag}, got {root.tag!r}"]
    return root, []


def _walk_supported_privilege(
    sp_elem: ET.Element,
    ancestors: tuple[str, ...],
    descendants: dict[str, set[str]],
    abstract_privs: set[str],
    all_privs: set[str],
    violations: list[str],
) -> None:
    """Recursively validate a `<DAV:supported-privilege>` node (RFC 3744 §5.3)."""
    priv_elems = [c for c in sp_elem if c.tag == "{DAV:}privilege"]
    if len(priv_elems) != 1 or len(priv_elems[0]) != 1:
        violations.append(
            "Each <DAV:supported-privilege> must have one <DAV:privilege> with one child"
        )
        return
    priv_tag = priv_elems[0][0].tag
    if priv_tag in ancestors:
        violations.append(f"RFC 3744 §3: privilege containment cycle on {priv_tag}")
        return
    all_privs.add(priv_tag)
    descendants.setdefault(priv_tag, set())
    for ancestor in ancestors:
        descendants.setdefault(ancestor, set()).add(priv_tag)

    if any(c.tag == "{DAV:}abstract" for c in sp_elem):
        abstract_privs.add(priv_tag)

    descs = [c for c in sp_elem if c.tag == "{DAV:}description"]
    if len(descs) != 1 or not (descs[0].get(_XML_LANG_ATTR) or "").strip():
        violations.append(
            f"RFC 3744 §5.3: {priv_tag} <DAV:description> must specify xml:lang"
        )

    for child in sp_elem:
        if child.tag == "{DAV:}supported-privilege":
            _walk_supported_privilege(
                child,
                (*ancestors, priv_tag),
                descendants,
                abstract_privs,
                all_privs,
                violations,
            )


def _parse_supported_privilege_tree(
    xml_str: object,
) -> tuple[dict[str, set[str]], set[str], set[str], list[str]]:
    """Parse `<DAV:supported-privilege-set>` and return (descendants, abstract, all, violations)."""
    descendants: dict[str, set[str]] = {}
    abstract_privs: set[str] = set()
    all_privs: set[str] = set()
    root, violations = _parse_xml_root(xml_str, "{DAV:}supported-privilege-set")
    if root is None:
        return descendants, abstract_privs, all_privs, violations
    if not list(root):
        return (
            descendants,
            abstract_privs,
            all_privs,
            ["RFC 3744 §5.3: DAV:supported-privilege-set must not be empty"],
        )
    for child in root:
        if child.tag != "{DAV:}supported-privilege":
            violations.append(
                f"Unexpected child in supported-privilege-set: {child.tag}"
            )
            continue
        _walk_supported_privilege(
            child, (), descendants, abstract_privs, all_privs, violations
        )
    return descendants, abstract_privs, all_privs, violations


def _check_privilege_tree_rules(
    descendants: dict[str, set[str]],
    abstract_privs: set[str],
    all_privs: set[str],
) -> list[str]:
    """Validate RFC 3744 §3.11/§3.12 and RFC 4791 §6.1.1 aggregation constraints."""
    violations = [
        f"RFC 3744 §3.12: {parent} MUST NOT contain {sorted(bad)}"
        for parent, forbidden in _ACL_FORBIDDEN_CONTAINMENT.items()
        if (bad := descendants.get(parent, set()) & forbidden)
    ]
    if "{DAV:}all" in all_privs and (
        missing_all := (all_privs - {"{DAV:}all"}) - descendants.get("{DAV:}all", set())
    ):
        violations.append(
            f"RFC 3744 §3.11: DAV:all MUST aggregate all privileges, missing {sorted(missing_all)}"
        )
    if "{DAV:}write" in all_privs and (
        missing_write := _ACL_REQUIRED_WRITE_CHILDREN
        - descendants.get("{DAV:}write", set())
    ):
        violations.append(
            f"RFC 3744 §3.12: DAV:write MUST contain {sorted(missing_write)}"
        )
    if _CALDAV_READ_FREE_BUSY not in descendants.get("{DAV:}read", set()):
        violations.append(
            "RFC 4791 §6.1.1: CALDAV:read-free-busy MUST be aggregated in DAV:read"
        )
    if _CALDAV_READ_FREE_BUSY in abstract_privs:
        violations.append(
            "RFC 4791 §6.1.1: CALDAV:read-free-busy MUST be non-abstract (grantable independently)"
        )
    return violations


def _check_cups_privilege_child(
    child: ET.Element, all_privs: set[str], abstract_privs: set[str]
) -> list[str]:
    """Validate a single child of `<DAV:current-user-privilege-set>` (RFC 3744 §5.4)."""
    if child.tag != "{DAV:}privilege":
        return [f"Unexpected child in current-user-privilege-set: {child.tag}"]
    if len(child) != 1:
        return [
            f"RFC 3744 §5.4: <DAV:privilege> must contain exactly 1 privilege element, got {len(child)}"
        ]
    priv_tag = child[0].tag
    if priv_tag not in all_privs:
        return [f"RFC 3744 §5.4: {priv_tag} not in DAV:supported-privilege-set"]
    if priv_tag in abstract_privs:
        return [
            f"RFC 3744 §5.4: abstract privilege {priv_tag} forbidden in current-user-privilege-set"
        ]
    return []


def _check_current_user_privilege_set(
    cups_xml: object,
    all_privs: set[str],
    abstract_privs: set[str],
) -> list[str]:
    """Validate `<DAV:current-user-privilege-set>` against RFC 3744 §5.4."""
    root, violations = _parse_xml_root(cups_xml, "{DAV:}current-user-privilege-set")
    if root is None:
        return violations
    for child in root:
        violations.extend(_check_cups_privilege_child(child, all_privs, abstract_privs))
    return violations


def _check_acl_privilege_tree_and_current_user_set(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-001: RFC 3744 §3.12/§5.3/§5.4 & RFC 4791 §6.1.1 privilege tree and CUPS."""
    _ = policy
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    descendants, abstract_privs, all_privs, violations = (
        _parse_supported_privilege_tree(resp.get("supported_privilege_set_xml"))
    )
    if kind == "privilege_tree":
        violations.extend(
            _check_privilege_tree_rules(descendants, abstract_privs, all_privs)
        )
        return violations
    if kind == "current_user_privileges":
        violations.extend(
            _check_current_user_privilege_set(
                resp.get("current_user_privilege_set_xml"), all_privs, abstract_privs
            )
        )
        return violations
    return [f"Unknown I-ACL-001 operation kind: {kind!r}"]


def _check_acl_ace(ace_elem: ET.Element) -> list[str]:
    """Validate a single `<DAV:ace>` element per RFC 3744 §5.5 DTD."""
    tags = [c.tag for c in ace_elem]
    unknown = [t for t in tags if t not in _ACL_ACE_CHILDREN]
    if unknown:
        return [f"RFC 3744 §5.5: unexpected children in DAV:ace: {unknown}"]
    who = [c for c in ace_elem if c.tag in ("{DAV:}principal", "{DAV:}invert")]
    action = [c for c in ace_elem if c.tag in ("{DAV:}grant", "{DAV:}deny")]
    if len(who) != 1 or len(action) != 1:
        return [
            "RFC 3744 §5.5: DAV:ace requires exactly one principal/invert and one grant/deny"
        ]
    privs = list(action[0])
    if not privs or any(p.tag != "{DAV:}privilege" or len(p) != 1 for p in privs):
        return [
            "RFC 3744 §5.5.2: DAV:grant/DAV:deny must contain >=1 single-child <DAV:privilege>"
        ]
    return []


def _check_acl_restrictions_elem(root: ET.Element) -> list[str]:
    """Validate `<DAV:acl-restrictions>` children and uniqueness (RFC 3744 §5.6)."""
    tags = [c.tag for c in root]
    bad = [t for t in tags if t not in _ACL_RESTRICTION_TAGS]
    if bad:
        return [f"Unexpected child in DAV:acl-restrictions: {bad}"]
    if len(tags) != len(set(tags)):
        return [f"Duplicate restriction elements in DAV:acl-restrictions: {tags}"]
    return []


def _check_acl_elem(root: ET.Element) -> list[str]:
    """Validate `<DAV:acl>` children are valid `<DAV:ace>` elements (RFC 3744 §5.5)."""
    violations: list[str] = []
    for child in root:
        if child.tag != "{DAV:}ace":
            violations.append(f"Unexpected child in DAV:acl: {child.tag}")
        else:
            violations.extend(_check_acl_ace(child))
    return violations


def _check_acl_prop_xml(tag: str, xml_str: object) -> list[str]:
    """Validate XML root and direct child structure for an RFC 3744 §5.1-§5.8 property."""
    root, violations = _parse_xml_root(xml_str, tag)
    if root is None:
        return violations
    if tag == "{DAV:}acl":
        return _check_acl_elem(root)
    if tag == "{DAV:}acl-restrictions":
        return _check_acl_restrictions_elem(root)
    if tag in ("{DAV:}owner", "{DAV:}group"):
        children = list(root)
        if len(children) > 1 or any(c.tag != "{DAV:}href" for c in children):
            return [f"RFC 3744 §5.1/§5.2: {tag} allows at most one <DAV:href> child"]
        return []
    if tag in ("{DAV:}inherited-acl-set", "{DAV:}principal-collection-set"):
        bad = [c.tag for c in root if c.tag != "{DAV:}href"]
        return [f"Unexpected child in {tag}: {bad}"] if bad else []
    return []


def _check_acl_explicit_props(resp: dict[str, Any]) -> list[str]:
    """Validate explicit PROPFIND for all RFC 3744 Section 5 ACL properties."""
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected 207 Multi-Status, got {resp.get('status')!r}")
    statuses = resp.get("prop_statuses") or {}
    for req_tag in sorted(_ACL_SECTION5_PROPS):
        if statuses.get(req_tag) != 200:
            violations.append(
                f"RFC 3744 §5: expected 200 OK for {req_tag}, got {statuses.get(req_tag)!r}"
            )
    prop_xml = resp.get("prop_xml") or {}
    for xml_tag in (
        "{DAV:}owner",
        "{DAV:}group",
        "{DAV:}acl",
        "{DAV:}acl-restrictions",
        "{DAV:}inherited-acl-set",
        "{DAV:}principal-collection-set",
    ):
        if statuses.get(xml_tag) == 200:
            violations.extend(_check_acl_prop_xml(xml_tag, prop_xml.get(xml_tag)))
    return violations


def _check_acl_allprop(resp: dict[str, Any], policy: PolicyConfig) -> list[str]:
    """Validate PROPFIND DAV:allprop against policy.acl_allprop_mode (RFC 3744 §5)."""
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected 207 Multi-Status, got {resp.get('status')!r}")
    returned = set(resp.get("returned_props") or [])
    leaked = returned & _ACL_SECTION5_PROPS
    if policy.acl_allprop_mode == AclAllpropMode.EXCLUDE and leaked:
        violations.append(
            f"RFC 3744 §5 (AclAllpropMode.EXCLUDE): allprop leaked ACL props {sorted(leaked)}"
        )
    return violations


def _check_acl_options(resp: dict[str, Any]) -> list[str]:
    """Validate OPTIONS DAV header includes 'access-control' (RFC 3744 §7.2)."""
    violations: list[str] = []
    if resp.get("status") != 200:
        violations.append(f"Expected 200 OK for OPTIONS, got {resp.get('status')!r}")
    tokens = {str(t).strip().lower() for t in (resp.get("dav_tokens") or [])}
    if "access-control" not in tokens:
        violations.append(
            f"RFC 3744 §7.2: OPTIONS DAV header missing 'access-control', got {sorted(tokens)}"
        )
    return violations


def _check_acl_live_properties_and_discovery(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-002: RFC 3744 §5 ACL live properties, allprop policy, and §7.2 OPTIONS."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "explicit_props":
        return _check_acl_explicit_props(resp)
    if kind == "allprop":
        return _check_acl_allprop(resp, policy)
    if kind == "options":
        return _check_acl_options(resp)
    return [f"Unknown I-ACL-002 operation kind: {kind!r}"]


def _check_acl_replace_success(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
) -> list[str]:
    """Verify successful ACL invocation returned 200/204, persisted requested ACEs, and kept immutable ACEs."""
    violations: list[str] = []
    if resp.get("status") not in (200, 204):
        violations.append(
            f"Expected 200 OK or 204 No Content for ACL, got {resp.get('status')!r}"
        )
    requested = op.get("requested_aces")
    if not isinstance(requested, list) or after.get("acl_aces") != requested:
        violations.append(
            f"RFC 3744 §8.1: ACL must exactly match requested ACEs: expected {requested!r}, got {after.get('acl_aces')!r}"
        )
    if after.get("immutable_aces") != before.get("immutable_aces"):
        violations.append(
            "RFC 3744 §8.1/§5.5.3: ACL must preserve protected and inherited ACEs unchanged"
        )
    return violations


def _check_acl_syntax_error(
    before: dict[str, Any], resp: dict[str, Any], after: dict[str, Any]
) -> list[str]:
    """Verify malformed ACL syntax returns 400 Bad Request and preserves existing ACEs."""
    violations: list[str] = []
    if resp.get("status") != 400:
        violations.append(
            f"RFC 3744 §8.1.5: expected 400 Bad Request, got {resp.get('status')!r}"
        )
    if after.get("acl_aces") != before.get("acl_aces") or after.get(
        "immutable_aces"
    ) != before.get("immutable_aces"):
        violations.append("Rejected malformed ACL must preserve existing ACEs")
    return violations


def _check_acl_precondition_rejection(
    expected_errors: tuple[str, ...],
    before: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    """Verify violated RFC 3744 §8.1.1 precondition returns 403/409 + DAV:error and preserves ACL."""
    violations: list[str] = []
    if resp.get("status") not in policy.caldav_precondition_statuses:
        violations.append(
            f"RFC 3744 §8.1.1: expected 403 or 409, got {resp.get('status')!r}"
        )
    body = resp.get("body")
    if not any(_check_dav_error_body(body, tag) == [] for tag in expected_errors):
        violations.append(
            f"RFC 3744 §8.1.1: expected <DAV:error> containing one of {list(expected_errors)}, got {body!r}"
        )
    if after.get("acl_aces") != before.get("acl_aces") or after.get(
        "immutable_aces"
    ) != before.get("immutable_aces"):
        violations.append("RFC 3744 §8.1: rejected ACL must preserve existing ACEs")
    return violations


def _has_deny_ace(aces: object) -> bool:
    """Return True if any ACE in `aces` has action == 'deny'."""
    return isinstance(aces, list) and any(
        isinstance(ace, dict) and ace.get("action") == "deny" for ace in aces
    )


def _has_invert_ace(aces: object) -> bool:
    """Return True if any ACE in `aces` has invert == True."""
    return isinstance(aces, list) and any(
        isinstance(ace, dict) and bool(ace.get("invert")) for ace in aces
    )


def _has_grant_before_deny(aces: object) -> bool:
    """Return True if any grant ACE precedes a deny ACE in `aces`."""
    if not isinstance(aces, list):
        return False
    seen_grant = False
    for ace in aces:
        action = ace.get("action") if isinstance(ace, dict) else None
        if action == "grant":
            seen_grant = True
        elif action == "deny" and seen_grant:
            return True
    return False


def _violated_acl_policy_errors(aces: object, policy: PolicyConfig) -> tuple[str, ...]:
    """Return any RFC 3744 §8.1.1 policy precondition error tags violated by `aces`."""
    errors: list[str] = []
    if policy.acl_deny_support_mode == AclDenySupportMode.GRANT_ONLY and _has_deny_ace(
        aces
    ):
        errors.append("{DAV:}grant-only")
    elif (
        policy.acl_deny_support_mode == AclDenySupportMode.DENY_BEFORE_GRANT
        and _has_grant_before_deny(aces)
    ):
        errors.append("{DAV:}deny-before-grant")
    if (
        policy.acl_invert_support_mode == AclInvertSupportMode.NO_INVERT
        and _has_invert_ace(aces)
    ):
        errors.append("{DAV:}no-invert")
    return tuple(errors)


def _check_acl_method_semantics_and_preconditions(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-003: RFC 3744 §8.1 ACL replacement, atomicity, syntax, and preconditions."""
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    kind = op.get("kind")

    if kind in ("replace_aces", "deny_ace", "invert_ace"):
        policy_errors = _violated_acl_policy_errors(op.get("requested_aces"), policy)
        if policy_errors:
            return _check_acl_precondition_rejection(
                policy_errors, before, resp, after, policy
            )
        return _check_acl_replace_success(before, op, resp, after)
    if kind == "syntax_error":
        return _check_acl_syntax_error(before, resp, after)
    if kind == "precondition_failure":
        return _check_acl_precondition_rejection(
            (str(op.get("expected_error") or ""),), before, resp, after, policy
        )
    return [f"Unknown I-ACL-003 operation kind: {kind!r}"]


def _parse_need_privileges_resource(
    res: ET.Element,
) -> tuple[tuple[str, str] | None, str | None]:
    """Parse one `<DAV:resource>` (`<!ELEMENT resource (href, privilege)>`)."""
    children = list(res)
    if (
        len(children) != 2
        or children[0].tag != "{DAV:}href"
        or children[1].tag != "{DAV:}privilege"
    ):
        return (
            None,
            "RFC 3744 §7.1.1: <DAV:resource> MUST contain exact children (<DAV:href>, <DAV:privilege>)",
        )
    href_el, priv_el = children
    if not href_el.text or href_el.text != href_el.text.strip() or len(priv_el) != 1:
        return (
            None,
            "RFC 3744 §7.1.1: <DAV:resource> MUST contain trimmed non-empty <DAV:href> and single-child <DAV:privilege>",
        )
    return (href_el.text, priv_el[0].tag), None


def _parse_need_privileges_resources(
    body: object,
) -> tuple[list[tuple[str, str]], list[str]]:
    """Parse `<DAV:error><DAV:need-privileges><DAV:resource>...` into `(href, priv)` pairs."""
    if not isinstance(body, (str, bytes)) or not body:
        return [], ["RFC 3744 §7.1.1: 403 Forbidden MUST include <DAV:error> XML body"]
    try:
        root = ET.fromstring(body)
    except ET.ParseError as err:
        return [], [f"RFC 3744 §7.1.1: invalid <DAV:error> XML: {err}"]
    if root.tag != _DAV_ERROR_TAG:
        return [], [f"RFC 3744 §7.1.1: expected <DAV:error> root, got {root.tag!r}"]
    need_privs = root.find("{DAV:}need-privileges")
    if need_privs is None:
        return [], ["RFC 3744 §7.1.1: missing <DAV:need-privileges> inside <DAV:error>"]
    resources = need_privs.findall("{DAV:}resource")
    if not resources:
        return [], [
            "RFC 3744 §7.1.1: <DAV:need-privileges> MUST contain at least one <DAV:resource>"
        ]
    pairs: list[tuple[str, str]] = []
    for res in resources:
        pair, err_msg = _parse_need_privileges_resource(res)
        if err_msg is not None or pair is None:
            return [], [err_msg or "Invalid <DAV:resource>"]
        pairs.append(pair)
    return pairs, []


def _check_need_privileges_body(
    body: object, required_privilege: str | None, target_href: str | None
) -> list[str]:
    """Validate `<DAV:error><DAV:need-privileges>` body and optional required privilege/href."""
    pairs, errors = _parse_need_privileges_resources(body)
    if errors:
        return errors
    if required_privilege is not None or target_href is not None:
        matched = any(
            (required_privilege is None or priv == required_privilege)
            and (target_href is None or href == target_href)
            for href, priv in pairs
        )
        if not matched:
            msg = f"RFC 3744 §7.1.1: expected lacking privilege {required_privilege!r} (href={target_href!r}) in need-privileges, got {pairs!r}"
            return [msg]
    return []


def _check_acl_method_access(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """Verify RFC 3744 §6/§7.1.1 allowed vs denied HTTP method execution."""
    status = resp.get("status")
    if op.get("expected_allowed"):
        allowed = op.get("allowed_statuses") or [200]
        if status not in allowed:
            return [
                f"RFC 3744 §6: expected allowed status in {allowed!r}, got {status!r}"
            ]
        return []
    authenticated = op.get("authenticated", True)
    if (
        not authenticated
        and policy.unauthenticated_denied_mode
        == UnauthenticatedDeniedMode.CHALLENGE_401
    ):
        if status != 401:
            return [
                f"Policy CHALLENGE_401: expected 401 for unauthenticated denial, got {status!r}"
            ]
        return []
    if (
        policy.acl_denied_existence_mode == AclDeniedExistenceMode.MAY_RETURN_404
        and status == 404
    ):
        return []
    if status != 403:
        return [
            f"RFC 3744 §3/§7.1.1: expected 403 Forbidden when denied, got {status!r}"
        ]
    return _check_need_privileges_body(
        resp.get("body"),
        op.get("required_privilege"),
        op.get("target_href"),
    )


def _check_acl_free_busy_access(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    """Verify RFC 4791 §7.10 CALDAV:free-busy-query 403/404/200 access control."""
    status = resp.get("status")
    if not op.get("target_is_collection", True):
        if status != 403:
            return [
                f"RFC 4791 §7.10: free-busy-query on calendar object resource MUST return 403, got {status!r}"
            ]
        return []
    if not op.get("expected_allowed"):
        if status != 404:
            return [
                f"RFC 4791 §7.10: free-busy-query without CALDAV:read-free-busy/DAV:read MUST return 404, got {status!r}"
            ]
        return []
    violations: list[str] = []
    if status != 200:
        violations.append(
            f"RFC 4791 §7.10: authorized free-busy-query MUST return 200, got {status!r}"
        )
    if resp.get("has_vfreebusy") is not True:
        violations.append(
            "RFC 4791 §7.10: authorized free-busy-query MUST return a VFREEBUSY component"
        )
    expected_count = op.get("expected_busy_count")
    if expected_count is not None and resp.get("freebusy_prop_count") != expected_count:
        violations.append(
            f"RFC 4791 §7.10: expected {expected_count} FREEBUSY properties, got {resp.get('freebusy_prop_count')!r}"
        )
    return violations


def _check_acl_copy_move(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
) -> list[str]:
    """Verify RFC 3744 §7.3 MOVE ACL preservation and §7.4 COPY ACL reset."""
    violations: list[str] = []
    if resp.get("status") not in (201, 204):
        violations.append(
            f"RFC 3744 §7.3/§7.4: expected 201 or 204, got {resp.get('status')!r}"
        )
    method = op.get("method")
    dest_aces = after.get("dest_acl_aces")
    if not isinstance(dest_aces, list):
        violations.append("Missing or non-list after.dest_acl_aces")
        return violations
    if method == "MOVE":
        src_aces = before.get("source_acl_aces")
        if not isinstance(src_aces, list) or dest_aces != src_aces:
            violations.append(
                f"RFC 3744 §7.3: MOVE MUST preserve non-inherited, non-protected ACEs: expected {src_aces!r}, got {dest_aces!r}"
            )
    elif method == "COPY":
        default_aces = after.get("default_acl_aces")
        if not isinstance(default_aces, list) or dest_aces != default_aces:
            violations.append(
                f"RFC 3744 §7.4: COPY MUST reset destination ACL to newly-created default: expected {default_aces!r}, got {dest_aces!r}"
            )
    else:
        violations.append(f"Unknown copy_move_acl method: {method!r}")
    return violations


def _check_acl_evaluation_and_enforcement(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-004: RFC 3744 §6/§7 & RFC 4791 §6.1/§7.10 ACL evaluation and method enforcement."""
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    kind = op.get("kind")

    if kind == "method_access":
        return _check_acl_method_access(op, resp, policy)
    if kind == "free_busy_query_access":
        return _check_acl_free_busy_access(op, resp)
    if kind == "copy_move_acl":
        return _check_acl_copy_move(before, op, resp, after)
    return [f"Unknown I-ACL-004 operation kind: {kind!r}"]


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
    "acl_privilege_tree_and_current_user_set": _check_acl_privilege_tree_and_current_user_set,
    "acl_live_properties_and_discovery": _check_acl_live_properties_and_discovery,
    "acl_method_semantics_and_preconditions": _check_acl_method_semantics_and_preconditions,
    "acl_evaluation_and_enforcement": _check_acl_evaluation_and_enforcement,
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
