"""Stateful Hypothesis PBT for WebDAV Level 2 locks, expiry, unmapped URLs, and ACL unlock.

Complements `test_differential_oracle.py::test_differential_lock_if_sync_token_randomized_traces`
(which exercises `CalDavRouter` with `REJECT_UNMAPPED` and no clock progression) by
driving a `RuleBasedStateMachine` against `WebDavRouter` (`DefaultWebDavPolicy`,
`CREATE_EMPTY_201`) across both `memory` and `sqlite` backends on the uncovered axes:

- Monotonic fake-clock progression (`time.time`) verifying lazy lock expiration across
  `DAV:lockdiscovery`, `LOCK` create/refresh, `UNLOCK`, and write operations.
- Unmapped URL `LOCK` creation (`201 Created`, empty resource persistence after `UNLOCK`)
  and RFC 4918 §7.4 parent collection write-lock enforcement (`Depth: 0` and compatible
  `Depth: infinity` shared locks).
- Nested collection hierarchies (`/dir/`, `/dir/sub/`, `/other/`), `MKCOL`, and atomic
  collection `DELETE` with locked descendants.
- Non-creator `UNLOCK` privilege enforcement (`carol` lacks `DAV:unlock`: 403 on peers'
  locks) and tagged `LOCK` refresh `If` checks.
"""

from __future__ import annotations

import asyncio
import re
import xml.etree.ElementTree as ET
from collections.abc import Awaitable, Callable, Coroutine, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal
from unittest.mock import patch

import pytest
from aiohttp import web
from hypothesis import settings
from hypothesis import strategies as st
from hypothesis.stateful import (
    RuleBasedStateMachine,
    initialize,
    rule,
    run_state_machine_as_test,
)

from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import PrincipalInfo
from icaldav.webdav.server.access import USER_REQUEST_KEY
from icaldav.webdav.server.router import WebDavRouter
from icaldav.webdav.store.memory import MemoryWebDavStore
from icaldav.webdav.store.memory_sidecars import (
    MemoryAclStore,
    MemoryLockStore,
    MemoryPropertyStore,
)

from ..caldav_bridge import CalDavWireBridge, parse_multistatus_verbatim
from ..conftest import ANON_AUTH
from ..lock_if_oracle import (
    IfClause,
    IfCond,
    IfSpec,
    ResourceIfState,
    eval_if_spec,
    format_if_spec,
)
from ..oracle_policy import IfHeaderEtagComparisonMode
from ..scenario_runner import DifferentialFailure
from ..wire_helpers import (
    NS_X,
    extract_dav_error_tag,
    extract_prop_statuses,
    extract_props_and_statuses,
    require_http_status_code,
    user_headers,
)

_BASE_EPOCH = 1_700_000_000.0
_DEFAULT_TIMEOUT_S = 3600
_MAX_TIMEOUT_S = 604800
_SECOND_RE = re.compile(r"^Second-([0-9]+)\Z")

_COLS = ("/dir/", "/dir/sub/", "/other/")
_LEAVES = ("/dir/a.txt", "/dir/b.txt", "/dir/sub/x.txt", "/other/c.txt")
_ALL_TARGETS = (*_COLS, *_LEAVES)
_USERS: tuple[str, ...] = ("alice", "bob")
_UNLOCK_USERS: tuple[str, ...] = ("alice", "bob", "carol")
_PRIVILEGED_UNLOCKERS = frozenset({"alice", "bob"})
_UNKNOWN_ORACLE_TOK = "urn:model:lock:unknown"
_UNKNOWN_WIRE_TOK = "urn:uuid:00000000-0000-0000-0000-000000000000"
_STALE_ETAG = '"stale-etag"'
_NOTE_TAG = f"{{{NS_X}}}note"
_SNAPSHOT_PROPFIND = (
    f'<?xml version="1.0" encoding="utf-8"?>'
    f'<D:propfind xmlns:D="DAV:" xmlns:X="{NS_X}">'
    f"<D:prop><D:lockdiscovery/><X:note/></D:prop></D:propfind>"
).encode()

_ALICE = PrincipalInfo(
    user_id="alice",
    principal_path="/principals/alice/",
    calendar_home_path="/",
    email="mailto:alice@example.com",
    display_name="Alice",
)
_BOB = PrincipalInfo(
    user_id="bob",
    principal_path="/principals/bob/",
    calendar_home_path="/",
    email="mailto:bob@example.com",
    display_name="Bob",
)
_CAROL = PrincipalInfo(
    user_id="carol",
    principal_path="/principals/carol/",
    calendar_home_path="/",
    email="mailto:carol@example.com",
    display_name="Carol",
)
_EDITORS = PrincipalInfo(
    user_id="editors",
    principal_path="/principals/editors/",
    calendar_home_path="/",
    email="mailto:editors@example.com",
    display_name="Editors",
    group_members=("/principals/alice/", "/principals/bob/"),
)


def _norm(href: str) -> str:
    return href.rstrip("/") or "/"


def _col_href(norm_path: str) -> str:
    return "/" if norm_path == "/" else f"{norm_path}/"


def _parent_col(href: str) -> str:
    norm = _norm(href)
    if "/" not in norm.lstrip("/"):
        return "/"
    return f"{norm.rsplit('/', 1)[0]}/"


def _is_descendant(candidate: str, root: str) -> bool:
    if candidate == root:
        return False
    return root == "/" or candidate.startswith(f"{root}/")


def _lock_info_xml(scope: Literal["exclusive", "shared"], user: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:lockinfo xmlns:D="DAV:">'
        f"<D:lockscope><D:{scope}/></D:lockscope>"
        "<D:locktype><D:write/></D:locktype>"
        f"<D:owner><D:href>mailto:{user}@example.com</D:href></D:owner>"
        "</D:lockinfo>"
    ).encode()


def _proppatch_xml(val: str, *, include_protected: bool) -> bytes:
    protected = "<D:lockdiscovery/>" if include_protected else ""
    return (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:set><D:prop><X:note>{val}</X:note>{protected}</D:prop></D:set>"
        f"</D:propertyupdate>"
    ).encode()


@dataclass(frozen=True)
class _ModelLock:
    token: str
    root: str
    root_href: str
    depth: Literal["0", "infinity"]
    scope: Literal["exclusive", "shared"]
    creator: str
    timeout_s: int
    expires_at: float

    def covers(self, norm_path: str) -> bool:
        return norm_path == self.root or (
            self.depth == "infinity" and _is_descendant(norm_path, self.root)
        )


@dataclass
class _ModelRes:
    body: bytes
    etag: str
    props: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class _ModelOutcome:
    status: int
    lock_token: str | None = None
    expected_depth: str | None = None
    expected_scope: str | None = None
    error_tag: str | None = None
    error_hrefs: tuple[str, ...] = ()
    multistatus: dict[str, int] | None = None
    prop_statuses: dict[str, int] | None = None


@dataclass(frozen=True)
class _WorldSnapshot:
    cols: frozenset[str]
    bodies: dict[str, bytes]
    props: dict[str, dict[str, str]]
    locks_by_target: dict[str, dict[str, tuple[str, str, str, str]]]


class _WebDavLockModel:
    """Clean-room stateful model for WebDAV locks, timeouts, unmapped URLs, and ACL unlock."""

    def __init__(self, now: float) -> None:
        self.now = now
        self.cols: set[str] = set()
        self.col_props: dict[str, dict[str, str]] = {}
        self.resources: dict[str, _ModelRes] = {}
        self.locks: dict[str, _ModelLock] = {}
        self._etag_seq = 0
        self._lock_seq = 0

    def _next_etag(self) -> str:
        self._etag_seq += 1
        return f'"m-e{self._etag_seq}"'

    def _next_token(self) -> str:
        self._lock_seq += 1
        return f"urn:model:lock:{self._lock_seq}"

    def prune_expired(self) -> None:
        for tok in [t for t, lk in self.locks.items() if lk.expires_at <= self.now]:
            del self.locks[tok]

    def exists(self, href: str) -> bool:
        norm = _norm(href)
        return _col_href(norm) in self.cols or norm in self.resources

    def locks_covering(self, norm_path: str) -> list[_ModelLock]:
        self.prune_expired()
        return [lk for lk in self.locks.values() if lk.covers(norm_path)]

    def collect_locks(
        self, scope_paths: Sequence[str], *, subtree_paths: Sequence[str] = ()
    ) -> list[_ModelLock]:
        self.prune_expired()
        found: dict[str, _ModelLock] = {}
        for p in scope_paths:
            for lk in self.locks_covering(_norm(p)):
                found[lk.token] = lk
        for root in subtree_paths:
            norm_root = _norm(root)
            for lk in self.locks.values():
                if lk.root == norm_root or _is_descendant(lk.root, norm_root):
                    found[lk.token] = lk
        return list(found.values())

    def _if_state(self, norm_path: str) -> ResourceIfState:
        col = _col_href(norm_path)
        if col in self.cols:
            return ResourceIfState(
                True, None, frozenset(lk.token for lk in self.locks_covering(norm_path))
            )
        res = self.resources.get(norm_path)
        if res is not None:
            return ResourceIfState(
                True,
                res.etag,
                frozenset(lk.token for lk in self.locks_covering(norm_path)),
            )
        return ResourceIfState(False, None, frozenset())

    def _eval_if(
        self, request_path: str, if_spec: IfSpec | None
    ) -> tuple[bool, frozenset[str]]:
        if if_spec is None:
            return True, frozenset()
        return eval_if_spec(
            if_spec,
            request_path,
            self._if_state,
            etag_mode=IfHeaderEtagComparisonMode.STRONG,
        )

    @staticmethod
    def _lock_requirement_status(
        req: _ModelLock,
        required: Sequence[_ModelLock],
        submitted: frozenset[str],
        user: str,
    ) -> Literal["ok", "missing", "non_creator"]:
        if req.scope == "exclusive":
            if req.token not in submitted:
                return "missing"
            return "ok" if req.creator == user else "non_creator"
        matching = [
            cand
            for cand in required
            if cand.scope == "shared"
            and cand.token in submitted
            and cand.covers(req.root)
            and (cand.depth == "infinity" or req.depth == "0")
        ]
        if not matching:
            return "missing"
        return "ok" if any(cand.creator == user for cand in matching) else "non_creator"

    def _check_write_locks(
        self, required: Sequence[_ModelLock], submitted: frozenset[str], user: str
    ) -> _ModelOutcome | None:
        missing: list[str] = []
        non_creator = False
        for req in required:
            status = self._lock_requirement_status(req, required, submitted, user)
            if status == "missing" and req.root_href not in missing:
                missing.append(req.root_href)
            elif status == "non_creator":
                non_creator = True
        if missing:
            return _ModelOutcome(
                423, None, None, None, "{DAV:}lock-token-submitted", tuple(missing)
            )
        if non_creator:
            return _ModelOutcome(403)
        return None

    def _conflict(
        self,
        target_href: str,
        target_norm: str,
        depth: str,
        conflicts: list[_ModelLock],
    ) -> _ModelOutcome:
        non_desc = [lk for lk in conflicts if not _is_descendant(lk.root, target_norm)]
        if non_desc or depth != "infinity":
            hrefs = tuple(sorted({lk.root_href for lk in (non_desc or conflicts)}))
            return _ModelOutcome(
                423, None, None, None, "{DAV:}no-conflicting-lock", hrefs
            )
        ms = {lk.root_href: 423 for lk in conflicts}
        ms[target_href] = 424
        return _ModelOutcome(207, multistatus=ms)

    def mkcol(self, col: str, user: str, if_spec: IfSpec | None) -> _ModelOutcome:
        norm = _norm(col)
        parent = _parent_col(norm)
        ok, submitted = self._eval_if(norm, if_spec)
        if not ok:
            return _ModelOutcome(412)
        if self.exists(col):
            return _ModelOutcome(405)
        if parent != "/" and parent not in self.cols:
            return _ModelOutcome(409)
        scope = (norm,) if parent == "/" else (norm, _norm(parent))
        if err := self._check_write_locks(self.collect_locks(scope), submitted, user):
            return err
        self.cols.add(col)
        self.col_props[col] = {}
        return _ModelOutcome(201)

    def lock_create(
        self,
        target_href: str,
        *,
        depth: Literal["0", "infinity"],
        scope: Literal["exclusive", "shared"],
        user: str,
        timeout_s: int | None,
        if_spec: IfSpec | None,
    ) -> _ModelOutcome:
        self.prune_expired()
        norm = _norm(target_href)
        is_unmapped = not self.exists(target_href)
        if is_unmapped:
            if target_href.endswith("/"):
                return _ModelOutcome(404)
            parent = _parent_col(norm)
            if parent != "/" and parent not in self.cols:
                return _ModelOutcome(409)
        ok, submitted = self._eval_if(norm, if_spec)
        if not ok:
            return _ModelOutcome(412)
        conflicts = [
            lk
            for lk in self.locks.values()
            if (lk.scope == "exclusive" or scope == "exclusive")
            and (
                lk.covers(norm)
                or (depth == "infinity" and _is_descendant(lk.root, norm))
            )
        ]
        if conflicts:
            return self._conflict(target_href, norm, depth, conflicts)
        if is_unmapped:
            parent_norm = _norm(_parent_col(norm))
            if err := self._check_write_locks(
                self.collect_locks((parent_norm,)), submitted, user
            ):
                return err
            self.resources[norm] = _ModelRes(b"", self._next_etag())
        eff_timeout = _DEFAULT_TIMEOUT_S if timeout_s is None else timeout_s
        token = self._next_token()
        self.locks[token] = _ModelLock(
            token,
            norm,
            target_href,
            depth,
            scope,
            user,
            eff_timeout,
            self.now + eff_timeout,
        )
        return _ModelOutcome(201 if is_unmapped else 200, token, depth, scope)

    def lock_refresh(
        self,
        target_href: str,
        token: str,
        *,
        tag_path: str | None,
        user: str,
        timeout_s: int | None,
    ) -> _ModelOutcome:
        self.prune_expired()
        norm = _norm(target_href)
        tag_norm = norm if tag_path is None else _norm(tag_path)
        if not self.exists(target_href):
            return _ModelOutcome(412, error_tag="{DAV:}lock-token-matches-request-uri")
        lock = self.locks.get(token)
        if lock is None or not lock.covers(norm) or not lock.covers(tag_norm):
            return _ModelOutcome(412, error_tag="{DAV:}lock-token-matches-request-uri")
        if lock.creator != user:
            return _ModelOutcome(403)
        eff_timeout = lock.timeout_s if timeout_s is None else timeout_s
        self.locks[token] = _ModelLock(
            lock.token,
            lock.root,
            lock.root_href,
            lock.depth,
            lock.scope,
            lock.creator,
            eff_timeout,
            self.now + eff_timeout,
        )
        return _ModelOutcome(200, lock.token, lock.depth, lock.scope)

    def unlock(
        self, target_href: str, token: str, *, user: str, if_spec: IfSpec | None
    ) -> _ModelOutcome:
        self.prune_expired()
        norm = _norm(target_href)
        lock = self.locks.get(token)
        covers = lock is not None and lock.covers(norm)
        if (not covers or (lock is not None and lock.creator != user)) and (
            user not in _PRIVILEGED_UNLOCKERS
        ):
            return _ModelOutcome(403)
        ok, _ = self._eval_if(norm, if_spec)
        if not ok:
            return _ModelOutcome(412)
        if not covers:
            return _ModelOutcome(409, error_tag="{DAV:}lock-token-matches-request-uri")
        del self.locks[token]
        return _ModelOutcome(204)

    def put(
        self, href: str, body: bytes, user: str, if_spec: IfSpec | None
    ) -> _ModelOutcome:
        norm = _norm(href)
        parent = _parent_col(norm)
        existing = self.resources.get(norm)
        if existing is None and parent not in self.cols:
            return _ModelOutcome(409)
        ok, submitted = self._eval_if(norm, if_spec)
        if not ok:
            return _ModelOutcome(412)
        scope = (norm,) if existing is not None else (norm, _norm(parent))
        if err := self._check_write_locks(self.collect_locks(scope), submitted, user):
            return err
        props = dict(existing.props) if existing is not None else {}
        self.resources[norm] = _ModelRes(body, self._next_etag(), props)
        return _ModelOutcome(204 if existing is not None else 201)

    def proppatch(
        self,
        target_href: str,
        val: str,
        *,
        include_protected: bool,
        user: str,
        if_spec: IfSpec | None,
    ) -> _ModelOutcome:
        norm = _norm(target_href)
        col = _col_href(norm)
        ok, submitted = self._eval_if(norm, if_spec)
        if not ok:
            return _ModelOutcome(412)
        if col not in self.cols and norm not in self.resources:
            return _ModelOutcome(404)
        if err := self._check_write_locks(self.collect_locks((norm,)), submitted, user):
            return err
        if include_protected:
            return _ModelOutcome(
                207, prop_statuses={_NOTE_TAG: 424, "{DAV:}lockdiscovery": 403}
            )
        if col in self.cols:
            self.col_props[col][_NOTE_TAG] = val
        else:
            self.resources[norm].props[_NOTE_TAG] = val
        return _ModelOutcome(207, prop_statuses={_NOTE_TAG: 200})

    def delete_leaf(
        self, href: str, user: str, if_spec: IfSpec | None
    ) -> _ModelOutcome:
        norm = _norm(href)
        parent = _norm(_parent_col(norm))
        ok, submitted = self._eval_if(norm, if_spec)
        if not ok:
            return _ModelOutcome(412)
        if err := self._check_write_locks(
            self.collect_locks((norm, parent)), submitted, user
        ):
            return err
        if norm not in self.resources:
            return _ModelOutcome(404)
        del self.resources[norm]
        for tok in [t for t, lk in self.locks.items() if lk.root == norm]:
            del self.locks[tok]
        return _ModelOutcome(204)

    def delete_collection(
        self, col: str, user: str, if_spec: IfSpec | None
    ) -> _ModelOutcome:
        norm = _norm(col)
        parent = _norm(_parent_col(norm))
        ok, submitted = self._eval_if(norm, if_spec)
        if not ok:
            return _ModelOutcome(412)
        if col not in self.cols:
            return _ModelOutcome(404)
        scope = (norm,) if parent == "/" else (norm, parent)
        if err := self._check_write_locks(
            self.collect_locks(scope, subtree_paths=(norm,)), submitted, user
        ):
            return err
        for c in [c for c in self.cols if c == col or _is_descendant(_norm(c), norm)]:
            self.cols.remove(c)
            self.col_props.pop(c, None)
        for r in [r for r in self.resources if _is_descendant(r, norm)]:
            del self.resources[r]
        for tok in [
            t
            for t, lk in self.locks.items()
            if lk.root == norm or _is_descendant(lk.root, norm)
        ]:
            del self.locks[tok]
        return _ModelOutcome(204)

    def transfer(
        self,
        src: str,
        dst: str,
        *,
        overwrite: bool,
        is_move: bool,
        user: str,
        if_spec: IfSpec | None,
    ) -> _ModelOutcome:
        src_norm, dst_norm = _norm(src), _norm(dst)
        src_res = self.resources.get(src_norm)
        if src_res is None:
            ok, _ = self._eval_if(src_norm, if_spec)
            return _ModelOutcome(412 if not ok else 404)
        if src_norm == dst_norm:
            return _ModelOutcome(403)
        dst_parent = _parent_col(dst_norm)
        if dst_parent not in self.cols:
            return _ModelOutcome(409)
        dst_exists = dst_norm in self.resources
        ok, submitted = self._eval_if(src_norm, if_spec)
        if not ok or (dst_exists and not overwrite):
            return _ModelOutcome(412)
        src_parent = _norm(_parent_col(src_norm))
        scope: tuple[str, ...] = (
            (src_norm, src_parent, dst_norm, _norm(dst_parent))
            if is_move
            else ((dst_norm,) if dst_exists else (dst_norm, _norm(dst_parent)))
        )
        if err := self._check_write_locks(self.collect_locks(scope), submitted, user):
            return err
        if is_move:
            del self.resources[src_norm]
            for tok in [t for t, lk in self.locks.items() if lk.root == src_norm]:
                del self.locks[tok]
        self.resources[dst_norm] = _ModelRes(
            src_res.body, self._next_etag(), dict(src_res.props)
        )
        return _ModelOutcome(204 if dst_exists else 201)

    def snapshot(self) -> _WorldSnapshot:
        self.prune_expired()
        props: dict[str, dict[str, str]] = {
            c: dict(self.col_props[c]) for c in self.cols
        }
        locks_by_target: dict[str, dict[str, tuple[str, str, str, str]]] = {
            c: {
                lk.token: (lk.root, lk.root_href, lk.depth, lk.scope)
                for lk in self.locks_covering(_norm(c))
            }
            for c in self.cols
        }
        for h, r in self.resources.items():
            props[h] = dict(r.props)
            locks_by_target[h] = {
                lk.token: (lk.root, lk.root_href, lk.depth, lk.scope)
                for lk in self.locks_covering(h)
            }
        return _WorldSnapshot(
            frozenset(self.cols),
            {h: r.body for h, r in self.resources.items()},
            props,
            locks_by_target,
        )


def _extract_covering_locks(
    lockdiscovery_xml: str, target_href: str
) -> dict[str, tuple[str, str, str, str]]:
    root = ET.fromstring(lockdiscovery_xml)
    found: dict[str, tuple[str, str, str, str]] = {}
    for al in root.findall("{DAV:}activelock"):
        tok = al.find("{DAV:}locktoken/{DAV:}href")
        lr = al.find("{DAV:}lockroot/{DAV:}href")
        dp = al.find("{DAV:}depth")
        sc = al.find("{DAV:}lockscope/*")
        if (
            tok is None
            or not tok.text
            or lr is None
            or not lr.text
            or dp is None
            or not dp.text
            or sc is None
        ):
            raise DifferentialFailure(
                f"Malformed activelock on {target_href}: {lockdiscovery_xml!r}"
            )
        found[tok.text] = (
            _norm(lr.text),
            lr.text,
            dp.text,
            sc.tag.removeprefix("{DAV:}"),
        )
    return found


def _check_lock_response_xml(
    label: str,
    body: bytes,
    expected_token: str,
    expected_depth: str,
    expected_scope: str,
) -> None:
    prop = ET.fromstring(body)
    assert prop.tag == "{DAV:}prop", f"{label}: expected <DAV:prop>, got {prop.tag!r}"
    ld = prop.find("{DAV:}lockdiscovery")
    assert ld is not None, f"{label}: missing <DAV:lockdiscovery>"
    matched = 0
    for al in ld.findall("{DAV:}activelock"):
        tok = al.find("{DAV:}locktoken/{DAV:}href")
        dp = al.find("{DAV:}depth")
        sc = al.find("{DAV:}lockscope/*")
        to = al.find("{DAV:}timeout")
        assert tok is not None and tok.text, f"{label}: activelock missing token"
        assert to is not None and to.text, f"{label}: activelock missing timeout"
        sec_match = _SECOND_RE.fullmatch(to.text)
        assert (
            sec_match is not None and 1 <= int(sec_match.group(1)) <= _MAX_TIMEOUT_S
        ), f"{label}: invalid timeout {to.text!r}"
        if tok.text == expected_token:
            matched += 1
            assert dp is not None and dp.text == expected_depth, label
            assert sc is not None and sc.tag == f"{{DAV:}}{expected_scope}", label
    assert matched == 1, f"{label}: token {expected_token!r} matched {matched} times"


async def _wire_snapshot(bridge: CalDavWireBridge) -> _WorldSnapshot:
    cols: set[str] = set()
    bodies: dict[str, bytes] = {}
    props: dict[str, dict[str, str]] = {}
    locks_by_target: dict[str, dict[str, tuple[str, str, str, str]]] = {}
    get_hdr = user_headers("alice")
    pf_hdr = {"Depth": "0", **user_headers("alice", xml=True)}

    for href in _ALL_TARGETS:
        is_col = href.endswith("/")
        if not is_col:
            g = await bridge.request("GET", href, headers=get_hdr)
            if g.status == 404:
                continue
            assert g.status == 200
            bodies[href] = g.body
        pf = await bridge.request(
            "PROPFIND", href, headers=pf_hdr, body=_SNAPSHOT_PROPFIND
        )
        if is_col and pf.status == 404:
            continue
        assert pf.status == 207
        if is_col:
            cols.add(href)
        _, xml_map = extract_props_and_statuses(pf.body)
        props[href] = (
            {_NOTE_TAG: ET.fromstring(xml_map[_NOTE_TAG]).text or ""}
            if _NOTE_TAG in xml_map
            else {}
        )
        locks_by_target[href] = _extract_covering_locks(
            xml_map["{DAV:}lockdiscovery"], href
        )
    return _WorldSnapshot(frozenset(cols), bodies, props, locks_by_target)


def _format_timeout_header(timeout_s: int | Literal["Infinite"] | None) -> str | None:
    if timeout_s is None:
        return None
    return "Infinite" if timeout_s == "Infinite" else f"Second-{timeout_s}"


def _effective_timeout_s(timeout_s: int | Literal["Infinite"] | None) -> int | None:
    if timeout_s is None:
        return None
    return _MAX_TIMEOUT_S if timeout_s == "Infinite" else timeout_s


def _make_webdav_app(
    backend: Literal["memory", "sqlite"],
) -> tuple[web.Application, Callable[[], Coroutine[Any, Any, None]]]:
    @web.middleware
    async def _mw(
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        if user := request.headers.get("X-Test-User"):
            request[USER_REQUEST_KEY] = user
        return await handler(request)

    pstore = InMemoryPrincipalStore(principals=[_ALICE, _BOB, _CAROL, _EDITORS])
    sq_store: SQLiteStore | None = None
    if backend == "memory":
        router = WebDavRouter(
            MemoryWebDavStore(),
            property_store=MemoryPropertyStore(),
            lock_store=MemoryLockStore(),
            acl_store=MemoryAclStore(),
            principal_store=pstore,
            auth=ANON_AUTH,
            owner_href=_EDITORS.principal_path,
        )
    else:
        sq_store = SQLiteStore(":memory:")
        router = WebDavRouter(
            sq_store,
            property_store=sq_store,
            lock_store=sq_store,
            acl_store=sq_store,
            principal_store=pstore,
            auth=ANON_AUTH,
            owner_href=_EDITORS.principal_path,
        )

    async def _close() -> None:
        try:
            await pstore.close()
        finally:
            if sq_store is not None:
                await sq_store.close()

    app = router.create_app()
    app.middlewares.append(_mw)
    return app, _close


class _WebDavLockStateMachine(RuleBasedStateMachine):
    backend: Literal["memory", "sqlite"] = "memory"

    def __init__(self) -> None:
        super().__init__()
        self.clock = _BASE_EPOCH
        self._clock_patch = patch("time.time", lambda: self.clock)
        self._runner: asyncio.Runner | None = None
        self._close_fn: Callable[[], Coroutine[Any, Any, None]] | None = None
        self._bridge: CalDavWireBridge | None = None
        self._bridge_entered = False
        self._clock_patch.start()
        try:
            self._runner = asyncio.Runner()
            self.model = _WebDavLockModel(self.clock)
            self._lock_history: list[tuple[str, str]] = []
            self._oracle_to_wire: dict[str, str] = {}
            self._seen_wire_tokens: set[str] = set()
            self._w_etags: dict[str, str] = {}
            self._rev = 0
            app, self._close_fn = _make_webdav_app(self.backend)
            self._bridge = CalDavWireBridge(app=app)
            self._runner.run(self._bridge.__aenter__())
            self._bridge_entered = True
        except BaseException:
            self.teardown()
            raise

    def teardown(self) -> None:
        try:
            if (
                self._runner is not None
                and self._bridge is not None
                and self._bridge_entered
            ):
                self._runner.run(self._bridge.__aexit__(None, None, None))
                self._bridge_entered = False
        finally:
            try:
                if self._runner is not None and self._close_fn is not None:
                    self._runner.run(self._close_fn())
                    self._close_fn = None
            finally:
                if self._runner is not None:
                    self._runner.close()
                    self._runner = None
                self._clock_patch.stop()

    def _run_req(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
    ) -> Any:
        assert self._runner is not None and self._bridge is not None
        return self._runner.run(
            self._bridge.request(method, path, headers=headers or {}, body=body)
        )

    @initialize()
    def seed_collections(self) -> None:
        for col in _COLS:
            assert (
                self._run_req("MKCOL", col, headers=user_headers("alice")).status == 201
            )
            self.model.cols.add(col)
            self.model.col_props[col] = {}
        self._check_worlds("init")

    def _pick_tok_pair(self, idx: int, *, bad: bool) -> tuple[str, str]:
        if bad or not self._lock_history:
            return _UNKNOWN_ORACLE_TOK, _UNKNOWN_WIRE_TOK
        return self._lock_history[idx % len(self._lock_history)]

    def _build_if_specs(
        self, kind: str, target: str, idx: int, *, alt_tag: str | None = None
    ) -> tuple[IfSpec | None, IfSpec | None]:
        if kind == "none":
            return None, None
        o_tok, w_tok = self._pick_tok_pair(idx, bad=False)
        if kind == "lock_untagged":
            return (
                IfSpec((IfClause(None, ((IfCond(False, "lock", o_tok),),)),)),
                IfSpec((IfClause(None, ((IfCond(False, "lock", w_tok),),)),)),
            )
        if kind in ("lock_tagged", "lock_parent", "lock_alt"):
            tag = _parent_col(target) if kind == "lock_parent" else (alt_tag or target)
            return (
                IfSpec((IfClause(tag, ((IfCond(False, "lock", o_tok),),)),)),
                IfSpec((IfClause(tag, ((IfCond(False, "lock", w_tok),),)),)),
            )
        if kind == "etag_stale":
            return (
                IfSpec((IfClause(None, ((IfCond(False, "etag", _STALE_ETAG),),)),)),
                IfSpec((IfClause(None, ((IfCond(False, "etag", _STALE_ETAG),),)),)),
            )
        if kind == "disj_not_bad":

            def _disj(tok: str, bad_tok: str) -> IfSpec:
                return IfSpec(
                    (
                        IfClause(
                            None,
                            (
                                (
                                    IfCond(False, "lock", tok),
                                    IfCond(False, "etag", _STALE_ETAG),
                                ),
                                (IfCond(True, "lock", bad_tok),),
                            ),
                        ),
                    )
                )

            return _disj(o_tok, _UNKNOWN_ORACLE_TOK), _disj(w_tok, _UNKNOWN_WIRE_TOK)
        o_res = self.model.resources.get(_norm(target))
        o_etag = o_res.etag if o_res is not None else _STALE_ETAG
        w_etag = self._w_etags.get(_norm(target), _STALE_ETAG)
        return (
            IfSpec((IfClause(None, ((IfCond(False, "etag", o_etag),),)),)),
            IfSpec((IfClause(None, ((IfCond(False, "etag", w_etag),),)),)),
        )

    def _check_worlds(self, label: str) -> None:
        assert self._runner is not None and self._bridge is not None
        m_snap = self.model.snapshot()
        w_snap = self._runner.run(_wire_snapshot(self._bridge))
        assert (
            w_snap.cols == m_snap.cols
        ), f"{label}: cols {w_snap.cols} != {m_snap.cols}"
        assert w_snap.bodies == m_snap.bodies, f"{label}: bodies diverged"
        assert (
            w_snap.props == m_snap.props
        ), f"{label}: props {w_snap.props} != {m_snap.props}"
        expected_by_target = {
            tgt: {self._oracle_to_wire[tok]: info for tok, info in lk_map.items()}
            for tgt, lk_map in m_snap.locks_by_target.items()
        }
        assert (
            w_snap.locks_by_target == expected_by_target
        ), f"{label}: locks {w_snap.locks_by_target} != {expected_by_target}"

    def _verify_outcome(
        self,
        label: str,
        m_out: _ModelOutcome,
        status: int,
        body: bytes,
        lock_hdr: str | None = None,
        *,
        is_create: bool = False,
        is_refresh: bool = False,
    ) -> None:
        assert (
            status == m_out.status
        ), f"{label}: wire status {status} != model {m_out.status} (body={body[:200]!r})"
        if m_out.error_tag is not None:
            assert extract_dav_error_tag(body) == m_out.error_tag, label
            if m_out.error_hrefs:
                child = ET.fromstring(body).find(m_out.error_tag)
                assert child is not None
                href_els = child.findall("{DAV:}href")
                assert href_els and all(
                    el.text for el in href_els
                ), f"{label}: empty href"
                hrefs = {el.text for el in href_els}
                assert hrefs.issubset(
                    m_out.error_hrefs
                ), f"{label}: error hrefs {hrefs} not in {m_out.error_hrefs}"
        if m_out.multistatus is not None:
            ms = {
                e.href: require_http_status_code(e.statuses[0])
                for e in parse_multistatus_verbatim(body).entries
                if e.href is not None and e.statuses
            }
            assert ms == m_out.multistatus, f"{label}: 207 {ms} != {m_out.multistatus}"
        if m_out.prop_statuses is not None:
            assert extract_prop_statuses(body) == m_out.prop_statuses, label
        if is_create and m_out.status in (200, 201):
            assert m_out.lock_token and m_out.expected_depth and m_out.expected_scope
            assert (
                lock_hdr
                and lock_hdr.startswith("<urn:uuid:")
                and lock_hdr.endswith(">")
            )
            raw_tok = lock_hdr[1:-1]
            assert raw_tok not in self._seen_wire_tokens
            _check_lock_response_xml(
                label, body, raw_tok, m_out.expected_depth, m_out.expected_scope
            )
            self._seen_wire_tokens.add(raw_tok)
            self._oracle_to_wire[m_out.lock_token] = raw_tok
            self._lock_history.append((m_out.lock_token, raw_tok))
        if is_refresh and m_out.status == 200:
            assert m_out.lock_token and m_out.expected_depth and m_out.expected_scope
            assert lock_hdr is None
            _check_lock_response_xml(
                label,
                body,
                self._oracle_to_wire[m_out.lock_token],
                m_out.expected_depth,
                m_out.expected_scope,
            )
        self._check_worlds(label)

    @rule(delta=st.sampled_from((15.0, 90.0)))
    def advance_clock(self, delta: float) -> None:
        self.clock += delta
        self.model.now = self.clock
        self._check_worlds(f"clock+{delta}")

    @rule(
        path=st.sampled_from(_ALL_TARGETS),
        depth=st.sampled_from(("0", "infinity")),
        scope=st.sampled_from(("exclusive", "shared")),
        user=st.sampled_from(_USERS),
        timeout=st.sampled_from((None, 10, 60, "Infinite")),
        if_kind=st.sampled_from(
            ("none", "lock_untagged", "lock_parent", "disj_not_bad")
        ),
        lock_idx=st.integers(min_value=0, max_value=5),
    )
    def lock_create(
        self,
        path: str,
        depth: Literal["0", "infinity"],
        scope: Literal["exclusive", "shared"],
        user: str,
        timeout: int | Literal["Infinite"] | None,
        if_kind: str,
        lock_idx: int,
    ) -> None:
        o_if, w_if = self._build_if_specs(if_kind, path, lock_idx)
        m_out = self.model.lock_create(
            path,
            depth=depth,
            scope=scope,
            user=user,
            timeout_s=_effective_timeout_s(timeout),
            if_spec=o_if,
        )
        hdrs = {**user_headers(user, xml=True), "Depth": depth}
        if (t_hdr := _format_timeout_header(timeout)) is not None:
            hdrs["Timeout"] = t_hdr
        if w_if is not None:
            hdrs["If"] = format_if_spec(w_if)
        r = self._run_req("LOCK", path, headers=hdrs, body=_lock_info_xml(scope, user))
        self._verify_outcome(
            f"LOCK {path} d={depth} s={scope} u={user} t={timeout} if={if_kind}",
            m_out,
            r.status,
            r.body,
            r.header("Lock-Token"),
            is_create=True,
        )

    @rule(
        path=st.sampled_from(_ALL_TARGETS),
        lock_idx=st.integers(min_value=0, max_value=5),
        user=st.sampled_from(_USERS),
        bad=st.booleans(),
        tag_target=st.sampled_from((None, "/dir/", "/other/")),
        depth_hdr=st.sampled_from((None, "0", "infinity")),
        timeout=st.sampled_from((None, 10, 60)),
    )
    def lock_refresh(
        self,
        path: str,
        lock_idx: int,
        user: str,
        bad: bool,
        tag_target: str | None,
        depth_hdr: str | None,
        timeout: int | None,
    ) -> None:
        o_tok, w_tok = self._pick_tok_pair(lock_idx, bad=bad)
        m_out = self.model.lock_refresh(
            path, o_tok, tag_path=tag_target, user=user, timeout_s=timeout
        )
        if_val = f"<{tag_target}> (<{w_tok}>)" if tag_target else f"(<{w_tok}>)"
        hdrs = {**user_headers(user), "If": if_val}
        if depth_hdr is not None:
            hdrs["Depth"] = depth_hdr
        if timeout is not None:
            hdrs["Timeout"] = f"Second-{timeout}"
        r = self._run_req("LOCK", path, headers=hdrs)
        self._verify_outcome(
            f"REFRESH {path} u={user} tag={tag_target} bad={bad}",
            m_out,
            r.status,
            r.body,
            r.header("Lock-Token"),
            is_refresh=True,
        )

    @rule(
        path=st.sampled_from(_ALL_TARGETS),
        lock_idx=st.integers(min_value=0, max_value=5),
        user=st.sampled_from(_UNLOCK_USERS),
        bad=st.booleans(),
        if_kind=st.sampled_from(("none", "etag_stale")),
    )
    def unlock(
        self, path: str, lock_idx: int, user: str, bad: bool, if_kind: str
    ) -> None:
        o_tok, w_tok = self._pick_tok_pair(lock_idx, bad=bad)
        o_if, w_if = self._build_if_specs(if_kind, path, lock_idx)
        m_out = self.model.unlock(path, o_tok, user=user, if_spec=o_if)
        hdrs = {**user_headers(user), "Lock-Token": f"<{w_tok}>"}
        if w_if is not None:
            hdrs["If"] = format_if_spec(w_if)
        r = self._run_req("UNLOCK", path, headers=hdrs)
        self._verify_outcome(
            f"UNLOCK {path} u={user} bad={bad}", m_out, r.status, r.body
        )

    @rule(
        href=st.sampled_from(_LEAVES),
        user=st.sampled_from(_USERS),
        if_kind=st.sampled_from(
            ("none", "lock_untagged", "lock_parent", "etag_current", "etag_stale")
        ),
        lock_idx=st.integers(min_value=0, max_value=5),
    )
    def put(self, href: str, user: str, if_kind: str, lock_idx: int) -> None:
        self._rev += 1
        body = f"rev-{self._rev}".encode()
        o_if, w_if = self._build_if_specs(if_kind, href, lock_idx)
        m_out = self.model.put(href, body, user, o_if)
        hdrs = {**user_headers(user), "Content-Type": "text/plain"}
        if w_if is not None:
            hdrs["If"] = format_if_spec(w_if)
        r = self._run_req("PUT", href, headers=hdrs, body=body)
        if r.status in (200, 201, 204) and (etag := r.header("ETag")) is not None:
            self._w_etags[_norm(href)] = etag
        self._verify_outcome(
            f"PUT {href} u={user} if={if_kind}", m_out, r.status, r.body
        )

    @rule(
        path=st.sampled_from(_ALL_TARGETS),
        include_protected=st.booleans(),
        user=st.sampled_from(_USERS),
        if_kind=st.sampled_from(("none", "lock_untagged", "disj_not_bad")),
        lock_idx=st.integers(min_value=0, max_value=5),
    )
    def proppatch(
        self,
        path: str,
        include_protected: bool,
        user: str,
        if_kind: str,
        lock_idx: int,
    ) -> None:
        self._rev += 1
        val = f"n{self._rev}"
        o_if, w_if = self._build_if_specs(if_kind, path, lock_idx)
        m_out = self.model.proppatch(
            path, val, include_protected=include_protected, user=user, if_spec=o_if
        )
        hdrs = user_headers(user, xml=True)
        if w_if is not None:
            hdrs["If"] = format_if_spec(w_if)
        r = self._run_req(
            "PROPPATCH",
            path,
            headers=hdrs,
            body=_proppatch_xml(val, include_protected=include_protected),
        )
        self._verify_outcome(
            f"PROPPATCH {path} prot={include_protected} u={user}",
            m_out,
            r.status,
            r.body,
        )

    @rule(
        href=st.sampled_from(_LEAVES),
        user=st.sampled_from(_USERS),
        if_kind=st.sampled_from(("none", "lock_untagged", "lock_parent")),
        lock_idx=st.integers(min_value=0, max_value=5),
    )
    def delete_leaf(self, href: str, user: str, if_kind: str, lock_idx: int) -> None:
        o_if, w_if = self._build_if_specs(if_kind, href, lock_idx)
        m_out = self.model.delete_leaf(href, user, o_if)
        hdrs = user_headers(user)
        if w_if is not None:
            hdrs["If"] = format_if_spec(w_if)
        r = self._run_req("DELETE", href, headers=hdrs)
        if r.status == 204:
            self._w_etags.pop(_norm(href), None)
        self._verify_outcome(f"DELETE {href} u={user}", m_out, r.status, r.body)

    @rule(
        col=st.sampled_from(_COLS),
        user=st.sampled_from(_USERS),
        if_kind=st.sampled_from(("none", "lock_tagged", "lock_alt")),
        lock_idx=st.integers(min_value=0, max_value=5),
    )
    def delete_collection(
        self, col: str, user: str, if_kind: str, lock_idx: int
    ) -> None:
        o_if, w_if = self._build_if_specs(if_kind, col, lock_idx, alt_tag="/dir/a.txt")
        m_out = self.model.delete_collection(col, user, o_if)
        hdrs = user_headers(user)
        if w_if is not None:
            hdrs["If"] = format_if_spec(w_if)
        r = self._run_req("DELETE", col, headers=hdrs)
        self._verify_outcome(f"DELETE {col} u={user}", m_out, r.status, r.body)

    @rule(
        col=st.sampled_from(_COLS),
        user=st.sampled_from(_USERS),
        if_kind=st.sampled_from(("none", "lock_parent")),
        lock_idx=st.integers(min_value=0, max_value=5),
    )
    def mkcol(self, col: str, user: str, if_kind: str, lock_idx: int) -> None:
        o_if, w_if = self._build_if_specs(if_kind, col, lock_idx)
        m_out = self.model.mkcol(col, user, o_if)
        hdrs = user_headers(user)
        if w_if is not None:
            hdrs["If"] = format_if_spec(w_if)
        r = self._run_req("MKCOL", col, headers=hdrs)
        self._verify_outcome(f"MKCOL {col} u={user}", m_out, r.status, r.body)

    @rule(
        src=st.sampled_from(_LEAVES),
        dst=st.sampled_from(_LEAVES),
        overwrite=st.booleans(),
        is_move=st.booleans(),
        user=st.sampled_from(_USERS),
        if_kind=st.sampled_from(("none", "lock_tagged", "lock_alt")),
        lock_idx=st.integers(min_value=0, max_value=5),
    )
    def transfer_leaf(
        self,
        src: str,
        dst: str,
        overwrite: bool,
        is_move: bool,
        user: str,
        if_kind: str,
        lock_idx: int,
    ) -> None:
        o_if, w_if = self._build_if_specs(if_kind, src, lock_idx, alt_tag=dst)
        m_out = self.model.transfer(
            src, dst, overwrite=overwrite, is_move=is_move, user=user, if_spec=o_if
        )
        hdrs = {
            **user_headers(user),
            "Destination": dst,
            "Overwrite": "T" if overwrite else "F",
        }
        if w_if is not None:
            hdrs["If"] = format_if_spec(w_if)
        method = "MOVE" if is_move else "COPY"
        r = self._run_req(method, src, headers=hdrs)
        self._verify_outcome(
            f"{method} {src}->{dst} ov={overwrite} u={user}", m_out, r.status, r.body
        )


class _MemoryLockStateMachine(_WebDavLockStateMachine):
    backend: Literal["memory", "sqlite"] = "memory"


class _SqliteLockStateMachine(_WebDavLockStateMachine):
    backend: Literal["memory", "sqlite"] = "sqlite"


@pytest.mark.spec_invariant(
    "I-LOCK-001", "I-LOCK-002", "I-LOCK-003", "I-LOCK-004", "I-DELETE-001"
)
@pytest.mark.parametrize(
    "machine_cls",
    [_MemoryLockStateMachine, _SqliteLockStateMachine],
    ids=["memory", "sqlite"],
)
def test_stateful_lock_machine(machine_cls: type[_WebDavLockStateMachine]) -> None:
    """Stateful Hypothesis PBT over WebDAV lock expiry, unmapped URLs, collections, and ACL unlock."""
    run_state_machine_as_test(
        machine_cls,
        settings=settings(max_examples=12, stateful_step_count=15, deadline=None),
    )
