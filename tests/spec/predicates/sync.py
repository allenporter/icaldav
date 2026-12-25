"""RFC 6578 sync-collection invariant predicates (`I-SYNC-001` .. `I-SYNC-008`)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import unquote, urlsplit

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    PolicyConfig,
    SyncLevelInfiniteSupportMode,
    SyncLevelMissingMode,
)
from .common import (
    DAV_HREF_TAG,
    DAV_MULTISTATUS_TAG,
    DAV_PROP_TAG,
    DAV_PROPSTAT_TAG,
    DAV_RESPONSE_TAG,
    DAV_STATUS_TAG,
    InvariantPredicate,
    check_dav_error_body,
    check_sync_token_unchanged,
    is_http_status_code,
    is_valid_http_status,
    is_valid_uri,
    parse_http_status_code,
    parse_xml_root,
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


_DAV_SYNC_TOKEN = "{DAV:}sync-token"
_DAV_GETETAG = "{DAV:}getetag"
_PCT_ESCAPE_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_UNRESERVED_BYTES = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)


def _encode_literal_bytes(chunk: str, out: list[str]) -> None:
    for byte in chunk.encode("utf-8"):
        out.append(
            chr(byte)
            if byte in _UNRESERVED_BYTES or byte == ord("/")
            else f"%{byte:02X}"
        )


def _normalize_raw_path(raw_path: str) -> str:
    """Normalize UTF-8 percent-encoding case and unreserved escapes without decoding `%2F`."""
    encoded_parts: list[str] = []
    pos = 0
    for match in _PCT_ESCAPE_RE.finditer(raw_path):
        _encode_literal_bytes(raw_path[pos : match.start()], encoded_parts)
        esc_byte = int(match.group(0)[1:], 16)
        encoded_parts.append(
            chr(esc_byte) if esc_byte in _UNRESERVED_BYTES else f"%{esc_byte:02X}"
        )
        pos = match.end()
    _encode_literal_bytes(raw_path[pos:], encoded_parts)
    return "".join(encoded_parts).rstrip("/") or "/"


def _parse_origin(
    parsed_scheme: str, parsed_netloc: str, hostname: str | None, port: int | None
) -> tuple[str, str, int] | None:
    """Parse an http(s) origin tuple, rejecting scheme-relative authority and userinfo."""
    if not parsed_scheme and not parsed_netloc:
        return None
    scheme = parsed_scheme.lower()
    if scheme not in ("http", "https") or not hostname or "@" in parsed_netloc:
        return None
    default_port = 443 if scheme == "https" else 80
    return (scheme, hostname.lower(), default_port if port is None else port)


def _has_safe_path_segments(path: str, *, allow_encoded_slash: bool) -> bool:
    """Verify a rooted path has no empty, dot, backslash, or disallowed encoded-slash segments."""
    if not path.startswith("/"):
        return False
    trimmed = path[:-1] if path.endswith("/") else path
    if not trimmed:
        return True
    for raw_seg in trimmed.split("/")[1:]:
        seg = unquote(raw_seg)
        if seg in ("", ".", "..") or "\\" in seg:
            return False
        if not allow_encoded_slash and "/" in seg:
            return False
    return True


def _parse_safe_sync_url(
    raw: str, *, allow_encoded_slash: bool
) -> tuple[tuple[str, str, int] | None, str] | None:
    """Validate a rooted, traversal/userinfo/query/fragment-free URI reference."""
    cleaned = raw.strip()
    if not cleaned or any(
        ord(c) < 0x20 or ord(c) == 0x7F or c in "\\?#" for c in cleaned
    ):
        return None
    try:
        parsed = urlsplit(cleaned)
        port = parsed.port
    except ValueError:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    has_authority = bool(parsed.scheme or parsed.netloc)
    origin = _parse_origin(parsed.scheme, parsed.netloc, parsed.hostname, port)
    if has_authority and origin is None:
        return None
    if not _has_safe_path_segments(
        parsed.path, allow_encoded_slash=allow_encoded_slash
    ):
        return None
    return origin, _normalize_raw_path(parsed.path)


def _origin_compatible(
    href_origin: tuple[str, str, int] | None,
    target_origin: tuple[str, str, int] | None,
    *,
    forbid_abs_on_path_target: bool,
) -> bool:
    if href_origin is not None and target_origin is not None:
        return href_origin == target_origin
    if forbid_abs_on_path_target and target_origin is None and href_origin is not None:
        return False
    return True


def _is_allowed_tombstone_href(
    href: str,
    target: tuple[tuple[str, str, int] | None, str] | None,
) -> bool:
    parsed = _parse_safe_sync_url(href, allow_encoded_slash=False)
    if parsed is None:
        return False
    if target is None:
        return True
    href_origin, href_path = parsed
    target_origin, target_path = target
    if not _origin_compatible(
        href_origin, target_origin, forbid_abs_on_path_target=True
    ):
        return False
    prefix = "/" if target_path == "/" else f"{target_path}/"
    return href_path.startswith(prefix) and href_path != target_path


def _is_matching_507_href(
    href: str,
    target: tuple[tuple[str, str, int] | None, str] | None,
) -> bool:
    parsed = _parse_safe_sync_url(href, allow_encoded_slash=True)
    if parsed is None:
        return False
    if target is None:
        return True
    href_origin, href_path = parsed
    target_origin, target_path = target
    return href_path == target_path and _origin_compatible(
        href_origin, target_origin, forbid_abs_on_path_target=True
    )


def _extract_sync_token(root: ET.Element) -> tuple[str | None, list[str]]:
    """Extract the optional `<DAV:sync-token>` text, rejecting duplicates or child XML."""
    token_els = [el for el in root if el.tag == _DAV_SYNC_TOKEN]
    if len(token_els) > 1:
        return None, [f"Duplicate <DAV:sync-token> elements ({len(token_els)})"]
    if not token_els:
        return None, []
    el = token_els[0]
    if list(el):
        return None, ["<DAV:sync-token> must contain only character data"]
    token = (el.text or "").strip()
    return (token or None), []


def _unquote_etag_text(text: str) -> str:
    """Normalize a `<DAV:getetag>` value, preserving valid weak `W/"..."` ETags."""
    raw = text.strip()
    if len(raw) >= 4 and raw.startswith('W/"') and raw.endswith('"'):
        return raw
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        return raw[1:-1]
    return raw


def _extract_ok_propstat_etag(ps: ET.Element) -> str | None:
    for prop_box in ps:
        if prop_box.tag != DAV_PROP_TAG:
            continue
        for prop_el in prop_box:
            if prop_el.tag == _DAV_GETETAG and prop_el.text:
                return _unquote_etag_text(prop_el.text)
    return None


def _extract_changed_etag(propstats: list[ET.Element]) -> tuple[bool, str, list[str]]:
    """Return `(has_200_propstat, unquoted_etag, errors)` from `<DAV:propstat>` children."""
    has_200 = False
    etag = ""
    violations: list[str] = []
    for ps in propstats:
        status_els = [el for el in ps if el.tag == DAV_STATUS_TAG]
        if len(status_els) != 1 or list(status_els[0]):
            violations.append("DAV:propstat must contain one plain-text DAV:status")
            continue
        status_code = parse_http_status_code(status_els[0].text)
        if status_code is None:
            violations.append(
                f"Invalid DAV:status line in DAV:propstat: {status_els[0].text!r}"
            )
            continue
        if status_code != 200:
            continue
        has_200 = True
        found_etag = _extract_ok_propstat_etag(ps)
        if found_etag is not None:
            etag = found_etag
    return has_200, etag, violations


def _collect_direct_response_parts(
    resp_el: ET.Element,
) -> tuple[list[str], list[ET.Element], list[str | None], list[str]]:
    """Collect hrefs, propstats, direct statuses, and child-element violations."""
    hrefs: list[str] = []
    propstats: list[ET.Element] = []
    statuses: list[str | None] = []
    violations: list[str] = []
    for el in resp_el:
        if el.tag == DAV_HREF_TAG:
            if list(el):
                violations.append("DAV:href must contain only character data")
            elif el.text and el.text.strip():
                hrefs.append(el.text.strip())
        elif el.tag == DAV_PROPSTAT_TAG:
            propstats.append(el)
        elif el.tag == DAV_STATUS_TAG:
            if list(el):
                violations.append("DAV:status must contain only character data")
                statuses.append(None)
            else:
                statuses.append(el.text)
    return hrefs, propstats, statuses, violations


def _classify_raw_sync_response(
    resp_el: ET.Element,
    target: tuple[tuple[str, str, int] | None, str] | None,
) -> tuple[dict[str, str] | None, list[str], bool, list[str]]:
    """Classify one `<DAV:response>` into `(changed, deleted, is_507, violations)`."""
    hrefs, propstats, statuses, violations = _collect_direct_response_parts(resp_el)
    if propstats and statuses:
        violations.append(
            f"Malformed RFC 6578 §3.2 response mixes propstat and direct status: {hrefs!r}"
        )
        return None, [], False, violations
    if propstats:
        if len(hrefs) != 1:
            violations.append(
                f"Propstat DAV:response must have exactly one DAV:href, got {hrefs!r}"
            )
            return None, [], False, violations
        has_200, etag, ps_errs = _extract_changed_etag(propstats)
        violations.extend(ps_errs)
        changed = {"href": hrefs[0], "etag": etag} if has_200 else None
        return changed, [], False, violations
    if len(statuses) != 1:
        return None, [], False, violations
    code = parse_http_status_code(statuses[0])
    if code == 404:
        return (
            None,
            [h for h in hrefs if _is_allowed_tombstone_href(h, target)],
            False,
            violations,
        )
    is_507 = code == 507 and any(_is_matching_507_href(h, target) for h in hrefs)
    return None, [], is_507, violations


def _parse_raw_sync_multistatus(
    xml_data: object,
    collection_url: str | None,
) -> tuple[list[dict[str, str]], list[str], bool, str | None, list[str]]:
    """Clean-room parser for RFC 6578 §3.2/§3.6 207 Multi-Status payloads."""
    root, errors = parse_xml_root(xml_data, DAV_MULTISTATUS_TAG)
    if root is None:
        return [], [], False, None, errors
    target: tuple[tuple[str, str, int] | None, str] | None = None
    if collection_url is not None:
        target = _parse_safe_sync_url(collection_url, allow_encoded_slash=True)
        if target is None:
            return [], [], False, None, [f"Invalid collection_url: {collection_url!r}"]

    sync_token, token_errors = _extract_sync_token(root)
    violations = list(token_errors)
    changed: list[dict[str, str]] = []
    deleted: list[str] = []
    has_507 = False

    for resp_el in root:
        if resp_el.tag != DAV_RESPONSE_TAG:
            continue
        item, del_hrefs, is_507, resp_errs = _classify_raw_sync_response(
            resp_el, target
        )
        violations.extend(resp_errs)
        if item is not None:
            changed.append(item)
        deleted.extend(del_hrefs)
        has_507 = has_507 or is_507
    return changed, deleted, has_507, sync_token, violations


def _canonical_sync_path(href: str) -> str:
    return _normalize_raw_path(urlsplit(href).path)


def _check_unique_canonical_set(
    raw_items: object, label: str
) -> tuple[set[str], list[str]]:
    if not isinstance(raw_items, list):
        return set(), [f"{label} must be a list"]
    canon_items = [_canonical_sync_path(h) for h in raw_items]
    canon_set = set(canon_items)
    errs = (
        [f"{label} contains duplicate canonical paths: {raw_items!r}"]
        if len(canon_items) != len(canon_set)
        else []
    )
    return canon_set, errs


def _check_apply_sync_outcome(
    before: dict[str, Any],
    op: dict[str, Any],
    after: dict[str, Any],
) -> list[str]:
    """Verify local cache deletion scoping, empty-token pruning, and delete-failure reset."""
    if op.get("fail_on_delete"):
        violations: list[str] = []
        if after.get("raised") is not True:
            violations.append("Delete failure must propagate an exception")
        if after.get("sync_token") is not None:
            violations.append(
                f"Delete failure must clear sync_token, got {after.get('sync_token')!r}"
            )
        return violations

    violations = []
    if after.get("raised") is not False:
        violations.append("Successful apply_sync must not raise")
    col_url = str(op.get("collection_path", "/"))
    col_target = _parse_safe_sync_url(col_url, allow_encoded_slash=False)
    if col_target is None:
        return violations + [f"Invalid collection_path: {col_url!r}"]
    _, col_path = col_target
    prefix = "/" if col_path == "/" else f"{col_path}/"
    cached = {_canonical_sync_path(h) for h in before.get("cached_hrefs") or []}
    changed = {_canonical_sync_path(h) for h in op.get("changed_hrefs") or []}
    in_scope_del = {
        _canonical_sync_path(h)
        for h in op.get("deleted_hrefs") or []
        if _is_allowed_tombstone_href(h, col_target)
        and "/" not in _canonical_sync_path(h)[len(prefix) :]
    }
    expected_cached = (
        changed
        if not (op.get("stored_token") or "").strip()
        else (cached - in_scope_del) | changed
    )
    actual_set, dup_errs = _check_unique_canonical_set(
        after.get("cached_hrefs"), "after.cached_hrefs"
    )
    violations.extend(dup_errs)
    if actual_set != expected_cached:
        violations.append(
            f"Cache mismatch: expected {sorted(expected_cached)!r}, got {sorted(actual_set)!r}"
        )
    raw_new_tok = op.get("new_sync_token")
    expected_tok = raw_new_tok.strip() or None if isinstance(raw_new_tok, str) else None
    if after.get("sync_token") != expected_tok:
        violations.append(
            f"sync_token mismatch: expected {expected_tok!r}, got {after.get('sync_token')!r}"
        )
    return violations


def _check_sync_client_tombstone_handling(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-SYNC-007: RFC 6578 §3.2 client 404 tombstone parsing and cache scoping."""
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    kind = op.get("kind")
    if kind == "apply_sync":
        return _check_apply_sync_outcome(before, op, after)
    if kind != "parse_page":
        return [f"Unknown I-SYNC-007 operation kind: {kind!r}"]
    changed, deleted, _, _, violations = _parse_raw_sync_multistatus(
        op.get("response_xml"), op.get("collection_url")
    )
    exp_changed = [item["href"] for item in changed]
    if resp.get("changed_hrefs") != exp_changed:
        violations.append(
            f"changed_hrefs mismatch: expected {exp_changed!r}, got {resp.get('changed_hrefs')!r}"
        )
    if resp.get("deleted_hrefs") != deleted:
        violations.append(
            f"deleted_hrefs mismatch: expected {deleted!r}, got {resp.get('deleted_hrefs')!r}"
        )
    return violations


def _simulate_auto_paginate(
    op: dict[str, Any],
) -> tuple[list[str], bool, str | None, dict[str, str], list[str], list[str]]:
    """Independently fold raw paginated 207 XML pages (last-wins by canonical path)."""
    pages_xml = op.get("pages_xml")
    if not isinstance(pages_xml, list) or not pages_xml:
        return [], False, None, {}, [], ["operation.pages_xml must be a non-empty list"]
    col_url = op.get("collection_url")
    current_token = str(op.get("initial_token") or "").strip()
    seen_tokens = {current_token} if current_token else set()
    sent_tokens: list[str] = []
    changed_by_path: dict[str, str] = {}
    deleted_by_path: dict[str, str] = {}
    violations: list[str] = []

    for page_xml in pages_xml:
        sent_tokens.append(current_token)
        changed, deleted, has_more, token, page_errs = _parse_raw_sync_multistatus(
            page_xml, col_url
        )
        violations.extend(page_errs)
        for item in changed:
            key = _canonical_sync_path(item["href"])
            deleted_by_path.pop(key, None)
            changed_by_path[key] = item["etag"]
        for href in deleted:
            key = _canonical_sync_path(href)
            changed_by_path.pop(key, None)
            deleted_by_path[key] = href
        if not has_more:
            return (
                sent_tokens,
                False,
                token,
                changed_by_path,
                list(deleted_by_path.values()),
                violations,
            )
        if not token or token in seen_tokens:
            return sent_tokens, True, None, {}, [], violations
        seen_tokens.add(token)
        current_token = token
    violations.append(
        "pages_xml ended with a 507 page carrying a fresh sync_token (incomplete fixture)"
    )
    return sent_tokens, False, None, {}, [], violations


def _check_reconciled_changes(
    resp: dict[str, Any], exp_changed: dict[str, str], exp_del: list[str]
) -> list[str]:
    violations: list[str] = []
    raw_changed = resp.get("changed")
    if not isinstance(raw_changed, list):
        return violations + ["response.changed must be a list"]
    actual_changed = {
        _canonical_sync_path(item["href"]): item["etag"] for item in raw_changed
    }
    if len(actual_changed) != len(raw_changed):
        violations.append(f"Duplicate canonical hrefs in changed: {raw_changed!r}")
    if actual_changed != exp_changed:
        violations.append(
            f"Reconciled changed mismatch: expected {exp_changed!r}, got {actual_changed!r}"
        )
    actual_del, dup_errs = _check_unique_canonical_set(
        resp.get("deleted_hrefs"), "response.deleted_hrefs"
    )
    violations.extend(dup_errs)
    exp_del_set = {_canonical_sync_path(h) for h in exp_del}
    if actual_del != exp_del_set:
        violations.append(
            f"Reconciled deleted_hrefs mismatch: expected {sorted(exp_del_set)!r}, got {sorted(actual_del)!r}"
        )
    return violations


def _check_auto_paginate_result(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    sent, exp_raised, exp_tok, exp_changed, exp_del, violations = (
        _simulate_auto_paginate(op)
    )
    if resp.get("sent_tokens") != sent:
        violations.append(
            f"sent_tokens mismatch: expected {sent!r}, got {resp.get('sent_tokens')!r}"
        )
    if resp.get("raised") is not exp_raised:
        violations.append(
            f"raised mismatch: expected {exp_raised!r}, got {resp.get('raised')!r}"
        )
    if exp_raised:
        return violations
    if resp.get("has_more") is not False:
        violations.append(
            f"Completed pagination must have has_more=False, got {resp.get('has_more')!r}"
        )
    if resp.get("sync_token") != exp_tok:
        violations.append(
            f"Final sync_token mismatch: expected {exp_tok!r}, got {resp.get('sync_token')!r}"
        )
    violations.extend(_check_reconciled_changes(resp, exp_changed, exp_del))
    return violations


def _check_sync_client_truncation_handling(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-SYNC-008: RFC 6578 §3.6 client 507 truncation detection and pagination."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "auto_paginate":
        return _check_auto_paginate_result(op, resp)
    if kind != "detect_507":
        return [f"Unknown I-SYNC-008 operation kind: {kind!r}"]
    _, _, exp_has_more, exp_tok, violations = _parse_raw_sync_multistatus(
        op.get("response_xml"), op.get("collection_url")
    )
    if resp.get("has_more") is not exp_has_more:
        violations.append(
            f"has_more mismatch: expected {exp_has_more!r}, got {resp.get('has_more')!r}"
        )
    if resp.get("sync_token") != exp_tok:
        violations.append(
            f"sync_token mismatch: expected {exp_tok!r}, got {resp.get('sync_token')!r}"
        )
    return violations


def _check_sync_props_entry_sets(
    href: str, spec: dict[str, Any], entry: dict[str, Any]
) -> list[str]:
    """Check 200/403/404 property sets on a changed sync-collection entry."""
    violations: list[str] = []
    if entry.get("ok_props") != spec.get("expected_200_props"):
        violations.append(
            f"200 OK props mismatch on {href!r}: expected {spec.get('expected_200_props')!r}, got {entry.get('ok_props')!r}"
        )
    for status_label, entry_key, spec_key in (
        ("403", "forbidden_props", "expected_403_props"),
        ("404", "not_found_props", "expected_404_props"),
    ):
        raw_got = entry.get(entry_key) or []
        if len(raw_got) != len(set(raw_got)):
            violations.append(
                f"Duplicate {status_label} props on {href!r}: {raw_got!r}"
            )
        if set(raw_got) != set(spec.get(spec_key) or []):
            violations.append(
                f"{status_label} props mismatch on {href!r}: expected {spec.get(spec_key)!r}, got {entry.get(entry_key)!r}"
            )
    return violations


def _check_sync_props_changed_entry(spec: dict[str, Any], entry: object) -> list[str]:
    """Validate one changed sync-collection entry against requested prop expectations."""
    href = spec.get("href")
    if not isinstance(entry, dict) or not isinstance(href, str):
        return [f"Expected changed entry dict for {href!r}, got {entry!r}"]
    violations: list[str] = []
    if entry.get("direct_statuses"):
        violations.append(
            f"Changed member {href!r} MUST NOT have direct DAV:status: {entry.get('direct_statuses')!r}"
        )
    ps_count = entry.get("propstat_count", 0)
    if type(ps_count) is not int or ps_count < 1:
        violations.append(
            f"Changed member {href!r} MUST contain at least one DAV:propstat, got {ps_count!r}"
        )
    for key, label in (
        ("other_propstat_statuses", "Unexpected propstat statuses"),
        ("duplicate_ok_props", "Duplicate 200 props"),
    ):
        val = entry.get(key)
        if val:
            violations.append(f"{label} on {href!r}: {val!r}")
    violations.extend(_check_sync_props_entry_sets(href, spec, entry))
    return violations


def _check_sync_props_removed_entry(del_href: str, entry: dict[str, Any]) -> list[str]:
    """Validate one removed (404) sync-collection entry shape."""
    violations: list[str] = []
    if entry.get("propstat_count", 0) != 0:
        violations.append(
            f"Removed member {del_href!r} MUST NOT have propstats, got {entry.get('propstat_count')!r}"
        )
    direct = entry.get("direct_statuses") or []
    if len(direct) != 1 or not is_http_status_code(direct[0], "404"):
        violations.append(
            f"Removed member {del_href!r} MUST have single 404 status, got {direct!r}"
        )
    return violations


def _check_sync_props_entries(
    expected_changed: list[dict[str, Any]],
    expected_removed: list[str],
    entries: list[Any],
) -> list[str]:
    """Validate href coverage and per-member rules across all Multi-Status entries."""
    by_href = {e.get("href"): e for e in entries if isinstance(e, dict)}
    violations: list[str] = []
    if len(by_href) != len(entries):
        violations.append(f"Duplicate or non-dict response entries: {entries!r}")
    expected_hrefs = {s["href"] for s in expected_changed} | set(expected_removed)
    if set(by_href) != expected_hrefs:
        violations.append(
            f"Response hrefs {sorted(str(k) for k in by_href)!r} != expected {sorted(expected_hrefs)!r}"
        )
    for spec in expected_changed:
        entry = by_href.get(spec["href"])
        if entry is not None:
            violations.extend(_check_sync_props_changed_entry(spec, entry))
    for del_href in expected_removed:
        entry = by_href.get(del_href)
        if entry is not None:
            violations.extend(_check_sync_props_removed_entry(del_href, entry))
    return violations


def _check_sync_collection_requested_props(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-SYNC-009: DAV:sync-collection honors requested <DAV:prop> selection."""
    op = ex.operation or {}
    resp = ex.response or {}
    expected_changed = op.get("expected_changed")
    expected_removed = op.get("expected_removed")
    entries = resp.get("entries")
    if (
        not isinstance(expected_changed, list)
        or not isinstance(expected_removed, list)
        or not isinstance(entries, list)
    ):
        return [
            "operation.expected_changed, operation.expected_removed, and response.entries must be lists"
        ]

    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(f"Expected HTTP 207 Multi-Status, got {resp.get('status')!r}")
    if not is_valid_uri(resp.get("sync_token")):
        violations.append(f"Invalid response sync_token: {resp.get('sync_token')!r}")
    violations.extend(
        _check_sync_props_entries(expected_changed, expected_removed, entries)
    )
    return violations


_PROPAGATING_STATUSES = frozenset({401, 500, 503})
_FALLBACK_STATUSES = frozenset({400, 403, 404, 405, 409, 412, 501})


def _simulate_valid_token_retry(
    stored_token: str,
    cached_etags: dict[str, str],
    outcomes: list[dict[str, Any]],
) -> tuple[list[str], dict[str, Any], str | None]:
    """Compute expected client sync attempts, fetched hrefs, fallback, and final cache."""
    sent = [stored_token]
    first = outcomes[0]
    status1 = first.get("status")
    cond1 = first.get("condition")
    is_valid_tok = status1 in (403, 409, 412) and cond1 == "valid-sync-token"
    active = first
    cleared_token = False

    if stored_token and is_valid_tok and len(outcomes) >= 2:
        cleared_token = True
        sent.append("")
        active = outcomes[1]

    status = active.get("status")
    cond = active.get("condition")
    is_auth = status == 401 or (status == 403 and cond == "need-privileges")
    if is_auth or status in _PROPAGATING_STATUSES:
        return (
            sent,
            {"raised": True, "fallback_propfind": False},
            None if cleared_token else (stored_token or None),
        )
    if status == 207:
        resources = active.get("resources") or []
        fetched = {
            r["href"] for r in resources if cached_etags.get(r["href"]) != r["etag"]
        }
        after_hrefs = {r["href"] for r in resources}
        return (
            sent,
            {
                "raised": False,
                "fallback_propfind": False,
                "path_used": "rfc_6578",
                "fetched_hrefs": fetched,
                "after_hrefs": after_hrefs,
            },
            active.get("sync_token"),
        )
    if status in _FALLBACK_STATUSES:
        return (
            sent,
            {
                "raised": False,
                "fallback_propfind": True,
                "path_used": "etag_diff",
            },
            None,
        )
    return sent, {"raised": True, "fallback_propfind": False}, stored_token or None


def _check_sync_client_set_mismatch(
    label: str, expected: set[str] | None, got: object
) -> list[str]:
    """Compare an optional expected href set against an observed sequence."""
    if expected is None:
        return []
    got_set = set(got) if isinstance(got, list | tuple | set | frozenset) else set()
    if got_set != expected:
        return [
            f"{label} mismatch: expected {sorted(expected)!r}, got {sorted(got_set)!r}"
        ]
    return []


def _check_sync_client_valid_token_retry(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-SYNC-010: Client empty-token retry on DAV:valid-sync-token."""
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    outcomes = op.get("outcomes")
    if not isinstance(outcomes, list) or not outcomes:
        return ["operation.outcomes must be a non-empty list"]

    exp_sent, exp_outcome, exp_tok = _simulate_valid_token_retry(
        str(before.get("stored_token") or ""),
        dict(before.get("cached_etags") or {}),
        outcomes,
    )
    violations: list[str] = []
    if resp.get("sent_sync_tokens") != exp_sent:
        violations.append(
            f"sent_sync_tokens mismatch: expected {exp_sent!r}, got {resp.get('sent_sync_tokens')!r}"
        )
    for key in ("raised", "fallback_propfind"):
        if resp.get(key) is not exp_outcome[key]:
            violations.append(
                f"{key} mismatch: expected {exp_outcome[key]!r}, got {resp.get(key)!r}"
            )
    if "path_used" in exp_outcome and resp.get("path_used") != exp_outcome["path_used"]:
        violations.append(
            f"path_used mismatch: expected {exp_outcome['path_used']!r}, got {resp.get('path_used')!r}"
        )
    violations.extend(
        _check_sync_client_set_mismatch(
            "fetched_hrefs", exp_outcome.get("fetched_hrefs"), resp.get("fetched_hrefs")
        )
    )
    violations.extend(
        _check_sync_client_set_mismatch(
            "after.cached_hrefs",
            exp_outcome.get("after_hrefs"),
            after.get("cached_hrefs"),
        )
    )
    if after.get("sync_token") != exp_tok:
        violations.append(
            f"after.sync_token mismatch: expected {exp_tok!r}, got {after.get('sync_token')!r}"
        )
    return violations


SYNC_PREDICATES: dict[str, InvariantPredicate] = {
    "sync_token_uri_and_property_consistency": _check_sync_token_uri_and_property_consistency,
    "sync_initial_complete_unique_no_tombstones": _check_sync_initial_complete_unique_no_tombstones,
    "sync_incremental_delta_wire_shape_and_collapse": _check_sync_incremental_delta_wire_shape_and_collapse,
    "sync_token_validity_and_marshalling": _check_sync_token_validity_and_marshalling,
    "sync_limit_truncation_and_convergence": _check_sync_limit_truncation_and_convergence,
    "sync_token_in_if_header": _check_sync_token_in_if_header,
    "sync_client_tombstone_handling": _check_sync_client_tombstone_handling,
    "sync_client_truncation_handling": _check_sync_client_truncation_handling,
    "sync_collection_requested_props": _check_sync_collection_requested_props,
    "sync_client_valid_token_retry": _check_sync_client_valid_token_retry,
}
