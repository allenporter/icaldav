"""Clean-room pure-Python WebDAV Level 2 Lock, `If` header, and `DAV:sync-token` oracle.

Models direct and `Depth: infinity` write locks (exclusive and shared), RFC 4918
§10.4 `If` conditional headers (tagged/no-tag lists, `Not`, conjunction,
disjunction, unmapped URLs, and unconditional state-token submission), and
RFC 6578 §5 `DAV:sync-token` preconditions from first principles.

Models `PolicyConfig` axes:
- `if_header_etag_comparison_mode`
- `lock_unmapped_url_mode`
- `nested_shared_lock_mode`
- `collection_lock_conflict_mode`
- `move_overwrite_dest_lock_mode`
- `copy_dead_properties_mode`

Zero imports from `icaldav`, zero HTTP/XML/SQL.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Literal

from .invariant_registry import is_strong_etag
from .oracle_policy import (
    CollectionLockConflictMode,
    CopyDeadPropertiesMode,
    IfHeaderEtagComparisonMode,
    LockUnmappedUrlMode,
    MoveOverwriteDestLockMode,
    NestedSharedLockMode,
    PolicyConfig,
)

_PROTECTED_PROPS: frozenset[str] = frozenset(
    {
        "{DAV:}getetag",
        "{DAV:}sync-token",
        "{DAV:}resourcetype",
        "{DAV:}lockdiscovery",
        "{DAV:}supportedlock",
    }
)


def _norm_path(href: str) -> str:
    stripped = href.strip()
    if not stripped.startswith("/"):
        stripped = f"/{stripped}"
    return stripped.rstrip("/") or "/"


def _col_href(norm_path: str) -> str:
    return "/" if norm_path == "/" else f"{norm_path}/"


def _parent_col(href: str) -> str:
    norm = _norm_path(href)
    if norm == "/":
        return "/"
    parent = norm.rsplit("/", 1)[0]
    return "/" if not parent else f"{parent}/"


@dataclass(frozen=True)
class IfCond:
    """One positive or negated condition inside an `If` header list."""

    negated: bool
    kind: Literal["lock", "sync", "etag"]
    ref: str


@dataclass(frozen=True)
class IfClause:
    """One `No-tag-list` (`resource_tag=None`) or `Tagged-list` clause."""

    resource_tag: str | None
    lists: tuple[tuple[IfCond, ...], ...]


@dataclass(frozen=True)
class IfSpec:
    """Structured RFC 4918 §10.4 `If` request header."""

    clauses: tuple[IfClause, ...]


def format_if_spec(spec: IfSpec) -> str:
    """Serialize an `IfSpec` AST into an RFC 4918 §10.4.2 `If` header value."""
    clauses: list[str] = []
    for cl in spec.clauses:
        lists_str = " ".join(
            "("
            + " ".join(
                ("Not " if c.negated else "")
                + (f"[{c.ref}]" if c.kind == "etag" else f"<{c.ref}>")
                for c in cond_list
            )
            + ")"
            for cond_list in cl.lists
        )
        clauses.append(
            f"<{cl.resource_tag}> {lists_str}" if cl.resource_tag else lists_str
        )
    return " ".join(clauses)


@dataclass(frozen=True)
class ResourceIfState:
    """Observable existence, ETag, and active state tokens for one resource URI."""

    exists: bool
    etag: str | None
    state_tokens: frozenset[str]


def _etag_matches(
    candidate: str, current: str | None, mode: IfHeaderEtagComparisonMode
) -> bool:
    if current is None:
        return False
    if mode == IfHeaderEtagComparisonMode.WEAK:
        return candidate.removeprefix("W/") == current.removeprefix("W/")
    return (
        is_strong_etag(candidate) and is_strong_etag(current) and candidate == current
    )


def _eval_one_cond(
    cond: IfCond,
    state: ResourceIfState,
    etag_mode: IfHeaderEtagComparisonMode,
) -> bool:
    if not state.exists:
        # RFC 4918 §10.4.4: unmapped URLs have neither ETags nor state tokens.
        cond_ok = False
    elif cond.kind == "etag":
        cond_ok = _etag_matches(cond.ref, state.etag, etag_mode)
    else:
        cond_ok = cond.ref in state.state_tokens
    return (not cond_ok) if cond.negated else cond_ok


def eval_if_spec(
    spec: IfSpec,
    request_path: str,
    get_state: Callable[[str], ResourceIfState],
    *,
    etag_mode: IfHeaderEtagComparisonMode = IfHeaderEtagComparisonMode.STRONG,
) -> tuple[bool, frozenset[str]]:
    """Evaluate `spec` per RFC 4918 §10.4.1/§10.4.3/§10.4.4.

    Returns `(matched, submitted_tokens)` where `submitted_tokens` contains every
    state token appearing anywhere in `spec`, regardless of negation or branch truth.
    """
    submitted: set[str] = set()
    req_norm = _norm_path(request_path)
    matched = False
    for clause in spec.clauses:
        target = (
            _norm_path(clause.resource_tag)
            if clause.resource_tag is not None
            else req_norm
        )
        state = get_state(target)
        for cond_list in clause.lists:
            submitted.update(c.ref for c in cond_list if c.kind in ("lock", "sync"))
            if all(_eval_one_cond(c, state, etag_mode) for c in cond_list):
                matched = True
    return matched, frozenset(submitted)


@dataclass(frozen=True)
class OracleLock:
    """Active write lock in `LockIfOracle`."""

    token: str
    root: str
    root_href: str
    depth: Literal["0", "infinity"]
    scope: Literal["exclusive", "shared"]
    creator: str


@dataclass(frozen=True)
class LockResource:
    """Immutable resource snapshot stored in `LockIfOracle`."""

    href: str
    body: bytes
    uid: str | None
    etag: str
    dead_props: tuple[tuple[str, str], ...] = ()
    is_lock_null: bool = False

    def dead_props_dict(self) -> dict[str, str]:
        return dict(self.dead_props)


@dataclass
class _OracleCol:
    col_id: int
    href: str
    is_calendar: bool
    dead_props: dict[str, str] = field(default_factory=dict)
    sync_rev: int = 0
    sync_token: str | None = None

    def __post_init__(self) -> None:
        if self.is_calendar:
            self.sync_token = f"urn:oracle:sync:l{self.col_id}:r0"

    def advance_sync(self) -> None:
        if self.is_calendar:
            self.sync_rev += 1
            self.sync_token = f"urn:oracle:sync:l{self.col_id}:r{self.sync_rev}"


@dataclass(frozen=True)
class LockOpResult:
    """Outcome returned by `LockIfOracle` operations."""

    status: int
    lock_token: str | None = None
    etag: str | None = None
    body: bytes | None = None
    error_tag: str | None = None
    error_hrefs: tuple[str, ...] = ()
    multistatus_statuses: dict[str, int] | None = None
    prop_statuses: dict[str, int] | None = None


def _in_lock_scope(lock: OracleLock, norm_path: str) -> bool:
    if norm_path == lock.root:
        return True
    if lock.depth != "infinity":
        return False
    return lock.root == "/" or norm_path.startswith(f"{lock.root}/")


def _contains_descendant(ancestor_norm: str, candidate_norm: str) -> bool:
    if candidate_norm == ancestor_norm:
        return False
    return ancestor_norm == "/" or candidate_norm.startswith(f"{ancestor_norm}/")


def _has_conflict(
    existing: OracleLock, target_norm: str, depth: str, scope: str
) -> bool:
    if existing.scope == "shared" and scope == "shared":
        return False
    return _in_lock_scope(existing, target_norm) or (
        depth == "infinity" and _contains_descendant(target_norm, existing.root)
    )


class LockIfOracle:
    """Clean-room state machine for WebDAV locks, `If` headers, and `DAV:sync-token`."""

    def __init__(self, policy: PolicyConfig) -> None:
        self.policy = policy
        self._cols: dict[str, _OracleCol] = {}
        self._resources: dict[str, LockResource] = {}
        self._locks: dict[str, OracleLock] = {}
        self._col_seq = 0
        self._lock_seq = 0
        self._etag_seq = 0

    def _next_etag(self) -> str:
        self._etag_seq += 1
        return f'"lock-oracle-e{self._etag_seq}"'

    def _next_lock_token(self) -> str:
        self._lock_seq += 1
        return f"urn:oracle:lock:l{self._lock_seq}"

    def add_collection(self, href: str, *, is_calendar: bool) -> None:
        norm = _col_href(_norm_path(href))
        self._col_seq += 1
        self._cols[norm] = _OracleCol(
            col_id=self._col_seq, href=norm, is_calendar=is_calendar
        )

    def current_sync_token(self, col_href: str) -> str | None:
        col = self._cols.get(col_href)
        return col.sync_token if col is not None else None

    def resources(self) -> dict[str, LockResource]:
        return dict(self._resources)

    def collection_dead_props(self, col_href: str) -> dict[str, str]:
        col = self._cols.get(col_href)
        return dict(col.dead_props) if col is not None else {}

    def active_locks(self) -> dict[str, OracleLock]:
        return dict(self._locks)

    def locks_covering(self, href: str) -> list[OracleLock]:
        norm = _norm_path(href)
        return [lk for lk in self._locks.values() if _in_lock_scope(lk, norm)]

    def _if_state(self, norm_path: str) -> ResourceIfState:
        col = self._cols.get(_col_href(norm_path))
        if col is not None:
            tokens = {lk.token for lk in self.locks_covering(norm_path)}
            if col.sync_token is not None:
                tokens.add(col.sync_token)
            return ResourceIfState(
                exists=True, etag=None, state_tokens=frozenset(tokens)
            )
        res = self._resources.get(norm_path)
        if res is not None:
            tokens = {lk.token for lk in self.locks_covering(norm_path)}
            return ResourceIfState(
                exists=True, etag=res.etag, state_tokens=frozenset(tokens)
            )
        return ResourceIfState(exists=False, etag=None, state_tokens=frozenset())

    def _eval_if(
        self, request_path: str, if_spec: IfSpec | None
    ) -> tuple[bool, frozenset[str]]:
        if if_spec is None:
            return True, frozenset()
        return eval_if_spec(
            if_spec,
            request_path,
            self._if_state,
            etag_mode=self.policy.if_header_etag_comparison_mode,
        )

    def _collect_required_locks(self, scope_paths: Sequence[str]) -> list[OracleLock]:
        by_token: dict[str, OracleLock] = {}
        for path in scope_paths:
            for lk in self.locks_covering(path):
                by_token[lk.token] = lk
        return list(by_token.values())

    def _shared_lock_status(
        self,
        req: OracleLock,
        required: Sequence[OracleLock],
        submitted: frozenset[str],
        caller: str,
        *,
        allow_direct_shared: bool,
    ) -> Literal["ok", "missing", "non_creator"]:
        if (
            allow_direct_shared
            and self.policy.nested_shared_lock_mode
            == NestedSharedLockMode.MAY_USE_DIRECT_SHARED_LOCK
            and req.depth == "infinity"
            and any(
                cand.scope == "shared"
                and cand.token in submitted
                and cand.depth == "0"
                and _contains_descendant(req.root, cand.root)
                and cand.creator == caller
                for cand in required
            )
        ):
            return "ok"
        matching = [
            cand
            for cand in required
            if cand.scope == "shared"
            and cand.token in submitted
            and _in_lock_scope(cand, req.root)
            and (cand.depth == "infinity" or req.depth == "0")
        ]
        if not matching:
            return "missing"
        return (
            "ok" if any(cand.creator == caller for cand in matching) else "non_creator"
        )

    def _check_write_locks(
        self,
        required: Sequence[OracleLock],
        submitted: frozenset[str],
        caller: str,
        *,
        allow_direct_shared: bool,
    ) -> LockOpResult | None:
        missing: list[str] = []
        non_creator = False
        for req in required:
            if req.scope == "exclusive":
                status: Literal["ok", "missing", "non_creator"] = (
                    "missing"
                    if req.token not in submitted
                    else ("ok" if req.creator == caller else "non_creator")
                )
            else:
                status = self._shared_lock_status(
                    req,
                    required,
                    submitted,
                    caller,
                    allow_direct_shared=allow_direct_shared,
                )
            if status == "missing" and req.root_href not in missing:
                missing.append(req.root_href)
            elif status == "non_creator":
                non_creator = True
        if missing:
            return LockOpResult(
                status=423,
                error_tag="{DAV:}lock-token-submitted",
                error_hrefs=tuple(missing),
            )
        if non_creator:
            return LockOpResult(status=403)
        return None

    def _target_exists(self, href: str) -> bool:
        norm = _norm_path(href)
        return _col_href(norm) in self._cols or norm in self._resources

    def _check_uid_conflict(
        self,
        col_href: str,
        dst_href: str,
        uid: str | None,
        *,
        ignore_href: str | None = None,
    ) -> LockOpResult | None:
        col = self._cols.get(col_href)
        if col is None or not col.is_calendar or uid is None:
            return None
        existing = self._resources.get(dst_href)
        if existing is not None and existing.uid != uid:
            return LockOpResult(
                status=403,
                error_tag="{urn:ietf:params:xml:ns:caldav}no-uid-conflict",
            )
        for href, res in self._resources.items():
            if (
                href.startswith(col_href)
                and href not in (dst_href, ignore_href)
                and res.uid == uid
            ):
                return LockOpResult(
                    status=403,
                    error_tag="{urn:ietf:params:xml:ns:caldav}no-uid-conflict",
                )
        return None

    def _conflict_response(
        self,
        target_href: str,
        target_norm: str,
        depth: str,
        conflicts: list[OracleLock],
    ) -> LockOpResult:
        non_desc = [
            lk for lk in conflicts if not _contains_descendant(target_norm, lk.root)
        ]
        if non_desc or depth != "infinity":
            hrefs = tuple(sorted({lk.root_href for lk in (non_desc or conflicts)}))
            return LockOpResult(
                status=423,
                error_tag="{DAV:}no-conflicting-lock",
                error_hrefs=hrefs,
            )
        if (
            self.policy.collection_lock_conflict_mode
            == CollectionLockConflictMode.DIRECT_423
        ):
            return LockOpResult(
                status=423,
                error_tag="{DAV:}no-conflicting-lock",
                error_hrefs=tuple(sorted({lk.root_href for lk in conflicts})),
            )
        statuses = {lk.root_href: 423 for lk in conflicts}
        if (
            self.policy.collection_lock_conflict_mode
            == CollectionLockConflictMode.MULTISTATUS_207_WITH_424
        ):
            statuses[target_href] = 424
        return LockOpResult(status=207, multistatus_statuses=statuses)

    def lock_create(
        self,
        target_href: str,
        *,
        depth: Literal["0", "infinity"],
        scope: Literal["exclusive", "shared"],
        creator: str,
        if_spec: IfSpec | None = None,
    ) -> LockOpResult:
        norm = _norm_path(target_href)
        is_unmapped = not self._target_exists(target_href)
        if is_unmapped:
            if target_href.endswith("/"):
                return LockOpResult(status=404)
            if _parent_col(norm) not in self._cols:
                return LockOpResult(status=409)
        ok, _ = self._eval_if(norm, if_spec)
        if not ok:
            return LockOpResult(status=412)
        if is_unmapped and (
            self.policy.lock_unmapped_url_mode == LockUnmappedUrlMode.REJECT_UNMAPPED
            or self._cols[_parent_col(norm)].is_calendar
        ):
            return LockOpResult(status=403)
        conflicts = [
            lk for lk in self._locks.values() if _has_conflict(lk, norm, depth, scope)
        ]
        if conflicts:
            return self._conflict_response(target_href, norm, depth, conflicts)
        is_null = (
            is_unmapped
            and self.policy.lock_unmapped_url_mode
            == LockUnmappedUrlMode.LOCK_NULL_RESOURCE
        )
        if is_unmapped:
            self._resources[norm] = LockResource(
                href=norm,
                body=b"",
                uid=None,
                etag=self._next_etag(),
                is_lock_null=is_null,
            )
        token = self._next_lock_token()
        self._locks[token] = OracleLock(
            token=token,
            root=norm,
            root_href=target_href,
            depth=depth,
            scope=scope,
            creator=creator,
        )
        status = 200 if (not is_unmapped or is_null) else 201
        return LockOpResult(status=status, lock_token=token)

    def lock_refresh(
        self,
        target_href: str,
        token: str,
        *,
        creator: str,
    ) -> LockOpResult:
        norm = _norm_path(target_href)
        if not self._target_exists(target_href):
            return LockOpResult(
                status=412, error_tag="{DAV:}lock-token-matches-request-uri"
            )
        lock = self._locks.get(token)
        if lock is None or not _in_lock_scope(lock, norm):
            return LockOpResult(
                status=412, error_tag="{DAV:}lock-token-matches-request-uri"
            )
        if lock.creator != creator:
            return LockOpResult(status=403)
        return LockOpResult(status=200)

    def unlock(
        self,
        target_href: str,
        token: str,
        *,
        if_spec: IfSpec | None = None,
    ) -> LockOpResult:
        norm = _norm_path(target_href)
        ok, _ = self._eval_if(norm, if_spec)
        if not ok:
            return LockOpResult(status=412)
        lock = self._locks.get(token)
        if lock is None or not _in_lock_scope(lock, norm):
            return LockOpResult(
                status=409, error_tag="{DAV:}lock-token-matches-request-uri"
            )
        del self._locks[token]
        res = self._resources.get(norm)
        if res is not None and res.is_lock_null and not self.locks_covering(norm):
            del self._resources[norm]
        return LockOpResult(status=204)

    def get(self, href: str, *, if_spec: IfSpec | None = None) -> LockOpResult:
        norm = _norm_path(href)
        ok, _ = self._eval_if(norm, if_spec)
        if not ok:
            return LockOpResult(status=412)
        res = self._resources.get(norm)
        if res is None:
            return LockOpResult(status=404)
        return LockOpResult(status=200, body=res.body, etag=res.etag)

    def put(
        self,
        href: str,
        body: bytes,
        *,
        uid: str | None,
        creator: str,
        if_spec: IfSpec | None = None,
    ) -> LockOpResult:
        norm = _norm_path(href)
        parent = _parent_col(norm)
        existing = self._resources.get(norm)
        if existing is None and parent not in self._cols:
            return LockOpResult(status=409)
        ok, submitted = self._eval_if(norm, if_spec)
        if not ok:
            return LockOpResult(status=412)
        scope = (norm,) if existing is not None else (norm, _norm_path(parent))
        if lock_err := self._check_write_locks(
            self._collect_required_locks(scope),
            submitted,
            creator,
            allow_direct_shared=(existing is not None),
        ):
            return lock_err
        if uid_err := self._check_uid_conflict(parent, norm, uid):
            return uid_err
        identical = existing is not None and existing.body == body
        etag = (
            existing.etag if (identical and existing is not None) else self._next_etag()
        )
        self._resources[norm] = LockResource(
            href=norm,
            body=body,
            uid=uid,
            etag=etag,
            dead_props=existing.dead_props if existing is not None else (),
            is_lock_null=False,
        )
        if not identical:
            self._cols[parent].advance_sync()
        return LockOpResult(status=204 if existing is not None else 201, etag=etag)

    def delete(
        self,
        href: str,
        *,
        creator: str,
        if_spec: IfSpec | None = None,
    ) -> LockOpResult:
        norm = _norm_path(href)
        parent = _parent_col(norm)
        ok, submitted = self._eval_if(norm, if_spec)
        if not ok:
            return LockOpResult(status=412)
        scope = (norm, _norm_path(parent))
        if lock_err := self._check_write_locks(
            self._collect_required_locks(scope),
            submitted,
            creator,
            allow_direct_shared=False,
        ):
            return lock_err
        if norm not in self._resources:
            return LockOpResult(status=404)
        del self._resources[norm]
        self._delete_locks_rooted_at(norm)
        self._cols[parent].advance_sync()
        return LockOpResult(status=204)

    @staticmethod
    def _apply_dead_props(
        current: dict[str, str],
        instructions: Sequence[tuple[Literal["set", "remove"], str, str]],
    ) -> dict[str, str]:
        updated = dict(current)
        for op, prop, val in instructions:
            if op == "set":
                updated[prop] = val
            else:
                updated.pop(prop, None)
        return updated

    def proppatch(
        self,
        target_href: str,
        instructions: Sequence[tuple[Literal["set", "remove"], str, str]],
        *,
        creator: str,
        if_spec: IfSpec | None = None,
    ) -> LockOpResult:
        norm = _norm_path(target_href)
        col = self._cols.get(_col_href(norm))
        res = self._resources.get(norm)
        ok, submitted = self._eval_if(norm, if_spec)
        if not ok:
            return LockOpResult(status=412)
        if col is None and res is None:
            return LockOpResult(status=404)
        if lock_err := self._check_write_locks(
            self._collect_required_locks((norm,)),
            submitted,
            creator,
            allow_direct_shared=(res is not None),
        ):
            return lock_err
        if any(prop in _PROTECTED_PROPS for _, prop, _ in instructions):
            statuses = {
                prop: (403 if prop in _PROTECTED_PROPS else 424)
                for _, prop, _ in instructions
            }
            return LockOpResult(status=207, prop_statuses=statuses)
        if col is not None:
            col.dead_props = self._apply_dead_props(col.dead_props, instructions)
        else:
            assert res is not None
            updated = self._apply_dead_props(res.dead_props_dict(), instructions)
            self._resources[norm] = LockResource(
                href=res.href,
                body=res.body,
                uid=res.uid,
                etag=res.etag,
                dead_props=tuple(sorted(updated.items())),
                is_lock_null=res.is_lock_null,
            )
        return LockOpResult(
            status=207, prop_statuses={prop: 200 for _, prop, _ in instructions}
        )

    def _check_transfer_error(
        self,
        src_norm: str,
        dst_norm: str,
        *,
        overwrite: bool,
        creator: str,
        if_spec: IfSpec | None,
        is_move: bool,
    ) -> LockOpResult | None:
        src_res = self._resources.get(src_norm)
        if src_res is None:
            ok, _ = self._eval_if(src_norm, if_spec)
            return LockOpResult(status=412 if not ok else 404)
        if src_norm == dst_norm:
            return LockOpResult(status=403)
        dst_parent = _parent_col(dst_norm)
        if dst_parent not in self._cols:
            return LockOpResult(status=409)
        dst_exists = dst_norm in self._resources
        ok, submitted = self._eval_if(src_norm, if_spec)
        if not ok or (dst_exists and not overwrite):
            return LockOpResult(status=412)
        src_parent = _parent_col(src_norm)
        scope: tuple[str, ...] = (
            (src_norm, _norm_path(src_parent), dst_norm, _norm_path(dst_parent))
            if is_move
            else ((dst_norm,) if dst_exists else (dst_norm, _norm_path(dst_parent)))
        )
        if lock_err := self._check_write_locks(
            self._collect_required_locks(scope),
            submitted,
            creator,
            allow_direct_shared=False,
        ):
            return lock_err
        ignore = src_norm if (is_move and src_parent == dst_parent) else None
        return self._check_uid_conflict(
            dst_parent, dst_norm, src_res.uid, ignore_href=ignore
        )

    def copy(
        self,
        src_href: str,
        dst_href: str,
        *,
        overwrite: bool,
        creator: str,
        if_spec: IfSpec | None = None,
    ) -> LockOpResult:
        src_norm = _norm_path(src_href)
        dst_norm = _norm_path(dst_href)
        if err := self._check_transfer_error(
            src_norm,
            dst_norm,
            overwrite=overwrite,
            creator=creator,
            if_spec=if_spec,
            is_move=False,
        ):
            return err
        src_res = self._resources[src_norm]
        dst_parent = _parent_col(dst_norm)
        dst_exists = dst_norm in self._resources
        dst_props = (
            src_res.dead_props
            if self.policy.copy_dead_properties_mode == CopyDeadPropertiesMode.DUPLICATE
            else ()
        )
        self._resources[dst_norm] = LockResource(
            href=dst_norm,
            body=src_res.body,
            uid=src_res.uid,
            etag=self._next_etag(),
            dead_props=dst_props,
        )
        self._cols[dst_parent].advance_sync()
        return LockOpResult(status=204 if dst_exists else 201)

    def move(
        self,
        src_href: str,
        dst_href: str,
        *,
        overwrite: bool,
        creator: str,
        if_spec: IfSpec | None = None,
    ) -> LockOpResult:
        src_norm = _norm_path(src_href)
        dst_norm = _norm_path(dst_href)
        if err := self._check_transfer_error(
            src_norm,
            dst_norm,
            overwrite=overwrite,
            creator=creator,
            if_spec=if_spec,
            is_move=True,
        ):
            return err
        src_res = self._resources.pop(src_norm)
        src_parent = _parent_col(src_norm)
        dst_parent = _parent_col(dst_norm)
        dst_exists = dst_norm in self._resources
        self._resources[dst_norm] = LockResource(
            href=dst_norm,
            body=src_res.body,
            uid=src_res.uid,
            etag=self._next_etag(),
            dead_props=src_res.dead_props,
        )
        # RFC 4918 §7.6: source locks do not move with the resource.
        self._delete_locks_rooted_at(src_norm)
        if (
            self.policy.move_overwrite_dest_lock_mode
            == MoveOverwriteDestLockMode.MAY_DELETE_DEST_LOCK
        ):
            self._delete_locks_rooted_at(dst_norm)
        self._cols[src_parent].advance_sync()
        if dst_parent != src_parent:
            self._cols[dst_parent].advance_sync()
        return LockOpResult(status=204 if dst_exists else 201)

    def _delete_locks_rooted_at(self, norm_path: str) -> None:
        for tok in [t for t, lk in self._locks.items() if lk.root == norm_path]:
            del self._locks[tok]
