"""RFC 4918 WebDAV Level 2 Lock Enforcement & Collection Lifecycle predicates (`I-LOCK-003`..`004`)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    CollectionLockConflictMode,
    DeleteLockedDescendantMode,
    IfHeaderEtagComparisonMode,
    LockErrorConditionMode,
    MoveOverwriteDestLockMode,
    NestedSharedLockMode,
    PolicyConfig,
)
from .common import (
    DAV_ERROR_TAG,
    InvariantPredicate,
    is_strong_etag,
    is_valid_uri,
    is_weak_etag,
    normalize_href_path,
    parse_xml_root,
)
from .lock import (
    _check_optional_dav_error,
    _is_pcdata_element,
    _is_simple_ref,
    _singleton_child,
)

_DAV_HREF = "{DAV:}href"
_DAV_LOCK_TOKEN_SUBMITTED = "{DAV:}lock-token-submitted"
_DAV_NO_CONFLICTING_LOCK = "{DAV:}no-conflicting-lock"
_READ_METHODS = frozenset({"GET", "HEAD", "PROPFIND", "OPTIONS", "REPORT"})
_VALID_COLLECTION_DEPTHS = frozenset({"0", "infinity"})
_VALID_COLLECTION_ACTIONS = frozenset(
    {"modify_member", "add_member", "remove_member", "proppatch_collection"}
)
_VALID_LIFECYCLE_METHODS = frozenset({"DELETE", "COPY", "MOVE"})
_VALID_LOCK_SCOPES = frozenset({"exclusive", "shared"})

_TOKEN_RE = re.compile(
    r"""
    \s*(?:
        (?P<tag><[^\s<>]+>)
      | (?P<lparen>\()
      | (?P<rparen>\))
      | (?P<not>(?i:Not))(?=[\s<\[])
      | (?P<etag>\[(?:W/)?"[^"]*"\])
      | (?P<bad>\S+)
    )
    """,
    re.VERBOSE,
)


@dataclass(frozen=True)
class _IfCondition:
    negated: bool
    kind: str  # "token" | "etag"
    value: str


@dataclass(frozen=True)
class _IfClause:
    resource_tag: str | None
    lists: tuple[tuple[_IfCondition, ...], ...]


@dataclass(frozen=True)
class _LockSpec:
    root: str
    norm_root: str
    depth: str
    scope: str
    token: str
    has_creator: bool
    creator: str | None


def _parse_single_condition(
    tokens: list[tuple[str, str]], pos: int
) -> tuple[_IfCondition | None, int]:
    """Parse `Condition = ["Not"] (State-token | "[" entity-tag "]")`."""
    negated = False
    if tokens[pos][0] == "not":
        negated = True
        pos += 1
    if pos >= len(tokens):
        return None, pos
    kind, raw = tokens[pos]
    inner = raw[1:-1]
    if kind == "tag" and is_valid_uri(inner):
        return _IfCondition(negated, "token", inner), pos + 1
    if kind == "etag" and (is_strong_etag(inner) or is_weak_etag(inner)):
        return _IfCondition(negated, "etag", inner), pos + 1
    return None, pos


def _parse_if_list(
    tokens: list[tuple[str, str]], pos: int
) -> tuple[tuple[_IfCondition, ...] | None, int]:
    """Parse `List = "(" 1*Condition ")"` starting at `pos` (pointing at `(`)."""
    if pos >= len(tokens) or tokens[pos][0] != "lparen":
        return None, pos
    pos += 1
    conditions: list[_IfCondition] = []
    while pos < len(tokens) and tokens[pos][0] != "rparen":
        cond, pos = _parse_single_condition(tokens, pos)
        if cond is None:
            return None, pos
        conditions.append(cond)
    if not conditions or pos >= len(tokens) or tokens[pos][0] != "rparen":
        return None, pos
    return tuple(conditions), pos + 1


def _parse_resource_tag(
    tokens: list[tuple[str, str]], pos: int, *, tagged: bool
) -> tuple[str | None, int, bool]:
    """Parse optional leading `Resource-Tag` for a clause; returns `(tag, new_pos, ok)`."""
    if not tagged:
        return None, pos, tokens[pos][0] != "tag"
    if tokens[pos][0] != "tag":
        return None, pos, False
    res_tag = tokens[pos][1][1:-1]
    return (res_tag, pos + 1, True) if _is_simple_ref(res_tag) else (None, pos, False)


def _parse_if_clause(
    tokens: list[tuple[str, str]], pos: int, *, tagged: bool
) -> tuple[_IfClause | None, set[str], int]:
    """Parse one `Tagged-list` or `No-tag-list` clause starting at `pos`."""
    res_tag, pos, ok = _parse_resource_tag(tokens, pos, tagged=tagged)
    if not ok:
        return None, set(), pos
    lists: list[tuple[_IfCondition, ...]] = []
    submitted: set[str] = set()
    while pos < len(tokens) and tokens[pos][0] == "lparen":
        parsed, pos = _parse_if_list(tokens, pos)
        if parsed is None:
            return None, set(), pos
        lists.append(parsed)
        submitted.update(c.value for c in parsed if c.kind == "token")
        if not tagged:
            break
    if not lists:
        return None, set(), pos
    return _IfClause(res_tag, tuple(lists)), submitted, pos


def _parse_if_header(header: str) -> tuple[list[_IfClause] | None, set[str]]:
    """Parse RFC 4918 §10.4.2 `If` header into clauses and all submitted state tokens."""
    tokens = [
        (m.lastgroup or "bad", m.group(m.lastgroup or "bad"))
        for m in _TOKEN_RE.finditer(header)
    ]
    if not tokens or any(k == "bad" for k, _ in tokens):
        return None, set()
    tagged = tokens[0][0] == "tag"
    clauses: list[_IfClause] = []
    submitted: set[str] = set()
    pos = 0
    while pos < len(tokens):
        clause, clause_tokens, pos = _parse_if_clause(tokens, pos, tagged=tagged)
        if clause is None:
            return None, set()
        clauses.append(clause)
        submitted.update(clause_tokens)
    return clauses, submitted


def _etag_matches(
    candidate: str, current: str | None, mode: IfHeaderEtagComparisonMode
) -> bool:
    """Compare entity tags per RFC 4918 §10.4.4 (`STRONG` vs `WEAK`)."""
    if current is None:
        return False
    if mode == IfHeaderEtagComparisonMode.STRONG:
        return (
            is_strong_etag(candidate)
            and is_strong_etag(current)
            and candidate == current
        )
    norm_cand = candidate[2:] if is_weak_etag(candidate) else candidate
    norm_curr = current[2:] if is_weak_etag(current) else current
    return (
        is_strong_etag(norm_cand)
        and is_strong_etag(norm_curr)
        and norm_cand == norm_curr
    )


def _eval_condition(
    cond: _IfCondition,
    res_state: dict[str, Any],
    mode: IfHeaderEtagComparisonMode,
) -> bool:
    """Evaluate a single `Condition` against `res_state` (RFC 4918 §10.4.3–§10.4.4)."""
    exists = bool(res_state.get("exists"))
    if not exists:
        matched = False
    elif cond.kind == "token":
        matched = cond.value in set(res_state.get("tokens") or [])
    else:
        matched = _etag_matches(cond.value, res_state.get("etag"), mode)
    return (not matched) if cond.negated else matched


def _decode_tag_path(ref: str) -> str:
    """Extract and single-percent-decode the path (preserving any query) of a URI ref."""
    split = urlsplit(ref)
    decoded_path = unquote(split.path, errors="strict")
    return f"{decoded_path}?{split.query}" if split.query else decoded_path


def _eval_if_clauses(
    clauses: list[_IfClause],
    request_uri: str,
    resources: dict[str, dict[str, Any]],
    mode: IfHeaderEtagComparisonMode,
) -> bool:
    """Evaluate parsed `If` clauses: AND inside List, OR across Lists and Clauses (§10.4.3)."""
    for clause in clauses:
        target = (
            _decode_tag_path(clause.resource_tag)
            if clause.resource_tag is not None
            else request_uri
        )
        res_state = resources.get(target, {"exists": False})
        for cond_list in clause.lists:
            if all(_eval_condition(c, res_state, mode) for c in cond_list):
                return True
    return False


def _check_lock_token_submitted_error(
    body: object, expected_resources: list[str], policy: PolicyConfig
) -> list[str]:
    """Validate `423` `<DAV:error><DAV:lock-token-submitted><DAV:href>+` per RFC 4918 §16."""
    has_body = isinstance(body, (bytes, str)) and bool(body.strip())
    if not has_body:
        if policy.lock_error_condition_mode == LockErrorConditionMode.REQUIRE_XML_ERROR:
            return ["Expected <DAV:error><DAV:lock-token-submitted> body on 423"]
        return []
    root, errs = parse_xml_root(body, DAV_ERROR_TAG)
    if root is None:
        if (
            policy.lock_error_condition_mode
            == LockErrorConditionMode.MAY_OMIT_XML_ERROR
        ):
            return []
        return errs
    lts, dup = _singleton_child(root, _DAV_LOCK_TOKEN_SUBMITTED)
    if dup or lts is None:
        return ["Expected single <DAV:lock-token-submitted> inside <DAV:error>"]
    children = list(lts)
    if not children or any(
        c.tag != _DAV_HREF or not _is_pcdata_element(c) or not _is_simple_ref(c.text)
        for c in children
    ):
        return [
            "<DAV:lock-token-submitted> MUST contain one or more Simple-ref <DAV:href> elements (RFC 4918 §16)"
        ]
    hrefs = [normalize_href_path(c.text) for c in children if c.text is not None]
    expected_paths = {normalize_href_path(r) for r in expected_resources}
    if expected_paths and not set(hrefs).issubset(expected_paths):
        return [
            (
                f"<DAV:lock-token-submitted> hrefs {hrefs!r} not in locked resources "
                f"{expected_resources!r}"
            )
        ]
    return []


def _norm_scope_path(path: str) -> str:
    return path.rstrip("/") or "/"


def _lock_covers(lock: _LockSpec, path: str) -> bool:
    norm_path = _norm_scope_path(path)
    if norm_path == lock.norm_root:
        return True
    if lock.depth != "infinity":
        return False
    return lock.norm_root == "/" or norm_path.startswith(f"{lock.norm_root}/")


def _parse_single_lock_spec(raw: object) -> tuple[_LockSpec | None, str | None]:
    if not isinstance(raw, dict):
        return None, f"before.locks entries must be dicts, got {type(raw).__name__}"
    root = raw.get("root")
    token = raw.get("token")
    scope = raw.get("scope")
    depth = raw.get("depth")
    if not isinstance(root, str) or not root or not isinstance(token, str) or not token:
        return None, f"Invalid lock entry root/token: {raw!r}"
    if scope not in _VALID_LOCK_SCOPES:
        return None, f"Invalid lock scope: {scope!r}"
    if depth not in _VALID_COLLECTION_DEPTHS:
        return None, f"Invalid lock depth: {depth!r}"
    has_creator = "creator" in raw
    creator = raw.get("creator")
    if has_creator and creator is not None and not isinstance(creator, str):
        return None, f"Invalid lock creator: {creator!r}"
    return (
        _LockSpec(
            root=root,
            norm_root=_norm_scope_path(root),
            depth=depth,
            scope=scope,
            token=token,
            has_creator=has_creator,
            creator=creator,
        ),
        None,
    )


def _normalize_locks(before: dict[str, Any]) -> tuple[list[_LockSpec], list[str]]:
    has_locks = "locks" in before
    has_legacy = "lock_tokens" in before or "lock_creators" in before
    if has_locks and has_legacy:
        return [], [
            "Specify either before.locks or lock_tokens/lock_creators, not both"
        ]
    if has_locks:
        raw_locks = before["locks"]
        if not isinstance(raw_locks, list):
            return [], ["before.locks must be a list"]
        specs: list[_LockSpec] = []
        for raw in raw_locks:
            spec, err = _parse_single_lock_spec(raw)
            if err is not None or spec is None:
                return [], [err or "Invalid lock entry"]
            specs.append(spec)
        return specs, []
    lock_tokens: dict[str, str] = dict(before.get("lock_tokens") or {})
    lock_creators: dict[str, str] = dict(before.get("lock_creators") or {})
    return (
        [
            _LockSpec(
                root=root,
                norm_root=_norm_scope_path(root),
                depth="0",
                scope="exclusive",
                token=token,
                has_creator=root in lock_creators,
                creator=lock_creators.get(root),
            )
            for root, token in lock_tokens.items()
        ],
        [],
    )


def _creator_matches(lock: _LockSpec, principal: object) -> bool:
    if not lock.has_creator:
        return True
    return lock.creator is not None and principal == lock.creator


def _satisfied_shared_owners(
    req: _LockSpec,
    submitted_shared: list[_LockSpec],
    affected: list[str],
    policy: PolicyConfig,
) -> list[_LockSpec]:
    direct_ok = (
        policy.nested_shared_lock_mode
        == NestedSharedLockMode.MAY_USE_DIRECT_SHARED_LOCK
    )
    affected_norms = {_norm_scope_path(p) for p in affected}
    # A shared lock satisfies `req` when it covers `req`'s root and depth, or (under
    # MAY_USE_DIRECT_SHARED_LOCK) directly locks the target resource being modified.
    return [
        cand
        for cand in submitted_shared
        if (
            _lock_covers(cand, req.norm_root)
            and (cand.depth == "infinity" or req.depth == "0")
        )
        or (direct_ok and len(affected_norms) == 1 and cand.norm_root in affected_norms)
    ]


def _check_required_lock(
    req: _LockSpec,
    submitted_tokens: set[str],
    submitted_shared: list[_LockSpec],
    affected: list[str],
    principal: object,
    policy: PolicyConfig,
) -> tuple[bool, bool]:
    """Return `(is_missing_token, is_non_creator)` for a single covering lock."""
    if req.scope == "exclusive":
        if req.token not in submitted_tokens:
            return True, False
        return False, not _creator_matches(req, principal)
    satisfiers = _satisfied_shared_owners(req, submitted_shared, affected, policy)
    if not satisfiers:
        return True, False
    return False, not any(_creator_matches(cand, principal) for cand in satisfiers)


def _evaluate_lock_specs(
    all_locks: list[_LockSpec],
    affected: list[str],
    submitted: set[str],
    principal: object,
    policy: PolicyConfig,
) -> tuple[list[str], bool]:
    submitted_shared = [
        lk for lk in all_locks if lk.scope == "shared" and lk.token in submitted
    ]
    missing: list[str] = []
    seen_norm_roots: set[str] = set()
    non_creator = False
    for req in all_locks:
        if not any(_lock_covers(req, path) for path in affected):
            continue
        is_missing, is_non_creator = _check_required_lock(
            req, submitted, submitted_shared, affected, principal, policy
        )
        if is_missing and req.norm_root not in seen_norm_roots:
            seen_norm_roots.add(req.norm_root)
            missing.append(req.root)
        non_creator = non_creator or is_non_creator
    return missing, non_creator


def _check_locked_mutation_access(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    affected: list[str],
    policy: PolicyConfig,
) -> list[str]:
    """Verify token submission and creator principal on locked mutating requests."""
    all_locks, lock_errs = _normalize_locks(before)
    if lock_errs:
        return lock_errs
    status = resp.get("status")
    submitted = set(op.get("submitted_tokens") or [])
    missing, non_creator = _evaluate_lock_specs(
        all_locks, affected, submitted, op.get("principal"), policy
    )
    if missing:
        violations: list[str] = []
        if status != 423:
            violations.append(
                f"Missing lock token for {missing!r} must return 423, got {status!r}"
            )
        violations.extend(
            _check_lock_token_submitted_error(resp.get("body_xml"), missing, policy)
        )
        return violations
    if non_creator:
        return (
            []
            if status in (403, 423)
            else [
                f"Non-creator principal using lock must return 403 or 423, got {status!r}"
            ]
        )
    if not isinstance(status, int) or not (200 <= status < 300):
        method = str(op.get("method", "PUT")).upper()
        return [
            f"Authorized locked {method} with valid token must return 2xx, got {status!r}"
        ]
    return []


def _check_write_lock_enforcement(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    """I-LOCK-003 (write_lock_enforcement): RFC 4918 §6.4, §7, §7.5, §16."""
    status = resp.get("status")
    if op.get("if_evaluates_true") is False:
        return (
            []
            if status == 412
            else [f"False If header must return 412 before lock check, got {status!r}"]
        )
    method = str(op.get("method", "PUT")).upper()
    affected = list(op.get("affected_locked_resources") or [])
    if method in _READ_METHODS or not affected:
        if not isinstance(status, int) or not (200 <= status < 300):
            return [
                f"{method} unaffected by write lock must return 2xx, got {status!r}"
            ]
        return []
    return _check_locked_mutation_access(before, op, resp, affected, policy)


def _extract_if_header(op: dict[str, Any]) -> tuple[str | None, int, list[str]]:
    """Extract a single `If` header string or detect duplicate `If` header values."""
    has_single = "if_header" in op
    has_many = "if_headers" in op
    if has_single == has_many:
        return (
            None,
            0,
            ["if_header_eval requires exactly one of if_header or if_headers"],
        )
    if has_many:
        raw_list = op["if_headers"]
        if (
            not isinstance(raw_list, list)
            or not raw_list
            or not all(isinstance(h, str) for h in raw_list)
        ):
            return None, 0, ["if_headers must be a non-empty list of strings"]
        if len(raw_list) > 1:
            return None, len(raw_list), []
        return raw_list[0], 1, []
    header = op["if_header"]
    if not isinstance(header, str):
        return None, 0, ["if_header_eval requires string if_header"]
    return header, 1, []


def _check_if_eval_outcome(
    eval_true: bool, op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    status = resp.get("status")
    if not eval_true:
        return (
            []
            if status == 412
            else [f"If header evaluating to false must return 412, got {status!r}"]
        )
    if op.get("expect_423_missing_token"):
        violations: list[str] = []
        if status != 423:
            violations.append(
                f"True If without lock token must return 423, got {status!r}"
            )
        violations.extend(
            _check_lock_token_submitted_error(resp.get("body_xml"), [], policy)
        )
        return violations
    if not isinstance(status, int) or not (200 <= status < 300):
        return [f"True If header must not fail with {status!r} (expected 2xx)"]
    return []


def _check_if_header_eval(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    """I-LOCK-003 (if_header_eval): RFC 4918 §10.4.1–§10.4.4 clean-room If evaluator."""
    status = resp.get("status")
    header, count, errs = _extract_if_header(op)
    if errs:
        return errs
    if count > 1:
        return (
            []
            if status == 400
            else [f"Duplicate If headers must return 400, got {status!r}"]
        )
    assert header is not None
    clauses, submitted = _parse_if_header(header)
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
    eval_true = _eval_if_clauses(
        clauses,
        _decode_tag_path(str(op.get("request_uri", "/"))),
        dict(before.get("resources") or {}),
        policy.if_header_etag_comparison_mode,
    )
    return _check_if_eval_outcome(eval_true, op, resp, policy)


def _check_lock_enforcement_and_if_header(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-LOCK-003: Write-lock enforcement and RFC 4918 §10.4 If header evaluation."""
    before = example.before or {}
    op = example.operation or {}
    resp = example.response or {}
    kind = op.get("kind")
    if kind == "write_lock_enforcement":
        return _check_write_lock_enforcement(before, op, resp, policy)
    if kind == "if_header_eval":
        return _check_if_header_eval(before, op, resp, policy)
    return [f"Unknown I-LOCK-003 operation kind: {kind!r}"]


def _check_collection_depth_lock(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    """I-LOCK-004 (collection_depth_lock): RFC 4918 §6.1 #4, §7.4 Depth:0 vs Depth:infinity."""
    depth = before.get("collection_lock_depth", "infinity")
    if depth not in _VALID_COLLECTION_DEPTHS:
        return [f"Invalid collection_lock_depth: {depth!r}"]
    action = op.get("action")
    if action not in _VALID_COLLECTION_ACTIONS:
        return [f"Invalid collection_depth_lock action: {action!r}"]
    submitted = bool(op.get("collection_token_submitted"))
    status = resp.get("status")
    protected = (action != "modify_member") or (depth == "infinity")
    if protected and not submitted:
        violations: list[str] = []
        if status != 423:
            violations.append(
                f"Depth:{depth} collection lock must reject {action!r} without token with 423, "
                f"got {status!r}"
            )
        expected = [before["collection_uri"]] if "collection_uri" in before else []
        violations.extend(
            _check_lock_token_submitted_error(resp.get("body_xml"), expected, policy)
        )
        return violations
    violations = []
    if not isinstance(status, int) or not (200 <= status < 300):
        violations.append(
            f"Allowed {action!r} under Depth:{depth} must return 2xx, got {status!r}"
        )
    if (
        depth == "infinity"
        and action == "add_member"
        and after.get("new_member_indirectly_locked") is False
    ):
        violations.append(
            "New member added to Depth:infinity locked collection must become indirectly locked"
        )
    return violations


def _check_collection_lock_conflict(
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    """I-LOCK-004 (collection_lock_conflict): RFC 4918 §9.10.3 / §7.4 atomic conflict."""
    violations: list[str] = []
    if after.get("collection_locked") is True:
        violations.append(
            "Partial lock created despite conflicting descendant (RFC 4918 §9.10.3)"
        )
    mode = policy.collection_lock_conflict_mode
    if mode == CollectionLockConflictMode.DIRECT_423:
        if resp.get("status") != 423:
            violations.append(
                f"DIRECT_423 mode expects 423, got {resp.get('status')!r}"
            )
        violations.extend(
            _check_optional_dav_error(
                resp.get("body_xml"), _DAV_NO_CONFLICTING_LOCK, policy
            )
        )
        return violations
    if resp.get("status") != 207:
        violations.append(
            f"Collection lock conflict expects 207 Multi-Status, got {resp.get('status')!r}"
        )
        return violations
    entries: dict[str, int] = {
        normalize_href_path(k): v
        for k, v in (resp.get("multistatus_entries") or {}).items()
    }
    conflicting = op.get("conflicting_descendant")
    conflicting_path = (
        normalize_href_path(conflicting) if isinstance(conflicting, str) else None
    )
    if conflicting_path not in entries or entries[conflicting_path] not in (403, 423):
        violations.append(
            f"207 Multi-Status must report conflicting descendant {conflicting!r} with 423/403, "
            f"got {entries!r}"
        )
    req_uri = op.get("request_uri")
    req_path = normalize_href_path(req_uri) if isinstance(req_uri, str) else None
    if req_path in entries and entries[req_path] != 424:
        violations.append(
            f"Request-URI {req_uri!r} in 207 must be 424, got {entries[req_path]!r}"
        )
    if (
        mode == CollectionLockConflictMode.MULTISTATUS_207_WITH_424
        and entries.get(req_path) != 424
    ):
        violations.append(
            f"MULTISTATUS_207_WITH_424 requires 424 entry for {req_uri!r}"
        )
    return violations


def _check_move_lifecycle(
    op: dict[str, Any], after: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """Verify MOVE drops direct/indirect source locks and handles destination locks."""
    violations: list[str] = []
    if (
        after.get("source_lock_still_active") is True
        or after.get("dest_has_source_lock") is True
    ):
        violations.append(
            "MOVE MUST NOT move or preserve direct source lock (RFC 4918 §7.6)"
        )
    if after.get("dest_indirectly_locked_by_source_col") is True:
        violations.append(
            "MOVE out of locked collection must drop source indirect lock (§6.1 #4)"
        )
    if (
        op.get("dest_directly_locked")
        and policy.move_overwrite_dest_lock_mode
        == MoveOverwriteDestLockMode.PRESERVE_DEST_LOCK
        and after.get("dest_lock_preserved") is not True
    ):
        violations.append(
            "MOVE overwriting directly locked destination must preserve destination lock (RFC 4918 §7.6)"
        )
    return violations


def _check_delete_locked_rejection_response(
    locked_descendant: str, resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    status = resp.get("status")
    if (
        policy.delete_locked_descendant_mode
        == DeleteLockedDescendantMode.MULTISTATUS_207
    ):
        if status != 207:
            return [f"MULTISTATUS_207 mode expects 207 Multi-Status, got {status!r}"]
        entries: dict[str, int] = {
            normalize_href_path(k): v
            for k, v in (resp.get("multistatus_entries") or {}).items()
        }
        desc_path = normalize_href_path(locked_descendant)
        if entries.get(desc_path) != 423:
            return [
                f"207 Multi-Status must report locked descendant {locked_descendant!r} as 423, "
                f"got {entries!r}"
            ]
        return []
    violations: list[str] = []
    if status != 423:
        violations.append(
            f"DIRECT_423 mode expects 423 Locked for locked descendant, got {status!r}"
        )
    violations.extend(
        _check_lock_token_submitted_error(
            resp.get("body_xml"), [locked_descendant], policy
        )
    )
    return violations


def _check_delete_locked_descendant(
    locked_descendant: object,
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    """Verify atomic DELETE behavior for a collection containing a locked descendant (§9.6.1)."""
    if not isinstance(locked_descendant, str) or not locked_descendant:
        return [f"locked_descendant must be a non-empty str, got {locked_descendant!r}"]
    status = resp.get("status")
    if op.get("token_submitted"):
        violations: list[str] = []
        if not isinstance(status, int) or not (200 <= status < 300):
            violations.append(
                f"Expected successful 2xx DELETE with descendant token, got {status!r}"
            )
        if after.get("lock_still_active") is not False:
            violations.append(
                "DELETE of collection with locked descendant must delete descendant lock (§6.1 #8)"
            )
        return violations
    violations = []
    if after.get("collection_still_exists") is not True:
        violations.append(
            "DELETE of collection with locked descendant must not delete collection (§9.6.1)"
        )
    if after.get("lock_still_active") is not True:
        violations.append("Rejected DELETE must keep descendant lock active (§9.6.1)")
    violations.extend(
        _check_delete_locked_rejection_response(locked_descendant, resp, policy)
    )
    return violations


def _check_delete_copy_move_lifecycle(
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    """I-LOCK-004 (delete_copy_move_lifecycle): RFC 4918 §6.1 #8, §7.6, §9.6.1."""
    method = str(op.get("method", "")).upper()
    if method not in _VALID_LIFECYCLE_METHODS:
        return [f"Invalid delete_copy_move_lifecycle method: {method!r}"]
    if method == "DELETE" and "locked_descendant" in op:
        return _check_delete_locked_descendant(
            op["locked_descendant"], op, resp, after, policy
        )
    status = resp.get("status")
    if not isinstance(status, int) or not (200 <= status < 300):
        return [f"Expected successful 2xx {method!r}, got {status!r}"]
    violations: list[str] = []
    if method == "DELETE" and after.get("lock_still_active") is True:
        violations.append("DELETE of lock-root must delete its lock (RFC 4918 §6.1 #8)")
    elif method == "COPY" and after.get("dest_has_source_lock") is True:
        violations.append("COPY MUST NOT duplicate source write locks (RFC 4918 §7.6)")
    elif method == "MOVE":
        violations.extend(_check_move_lifecycle(op, after, policy))
    if (
        op.get("dest_in_depth_infinity_lock")
        and after.get("dest_indirectly_locked_by_dest_col") is False
    ):
        violations.append(
            f"{method} into Depth:infinity locked collection must indirectly lock dest (§7.6)"
        )
    return violations


def _check_lock_collection_depth_and_copymove_lifecycle(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-LOCK-004: Collection Depth locks, atomic conflicts, and DELETE/COPY/MOVE lock lifecycle."""
    before = example.before or {}
    op = example.operation or {}
    resp = example.response or {}
    after = example.after or {}
    kind = op.get("kind")
    if kind == "collection_depth_lock":
        return _check_collection_depth_lock(before, op, resp, after, policy)
    if kind == "collection_lock_conflict":
        return _check_collection_lock_conflict(op, resp, after, policy)
    if kind == "delete_copy_move_lifecycle":
        return _check_delete_copy_move_lifecycle(op, resp, after, policy)
    return [f"Unknown I-LOCK-004 operation kind: {kind!r}"]


LOCK_ENFORCEMENT_PREDICATES: dict[str, InvariantPredicate] = {
    "lock_enforcement_and_if_header": _check_lock_enforcement_and_if_header,
    "lock_collection_depth_and_copymove_lifecycle": _check_lock_collection_depth_and_copymove_lifecycle,
}
