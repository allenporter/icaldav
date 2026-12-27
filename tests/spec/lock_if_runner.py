"""2-way lockstep differential runner and trace generator for locks, `If`, and `DAV:sync-token`."""

from __future__ import annotations

import asyncio
import random
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from aiohttp import web
from aiohttp.typedefs import Handler

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.types import PrincipalInfo
from icaldav.webdav.server.access import USER_REQUEST_KEY

from .caldav_bridge import CalDavWireBridge, parse_multistatus_verbatim
from .conftest import ANON_AUTH
from .lock_if_oracle import (
    IfClause,
    IfCond,
    IfSpec,
    LockIfOracle,
    LockOpResult,
    format_if_spec,
)
from .oracle_policy import ICALDAV_SERVER_POLICY, PolicyConfig
from .scenario_runner import DEAD_PROP_NAMES, DifferentialFailure
from .wire_helpers import (
    ICS_HEADERS,
    NS_X,
    XML_HEADERS,
    extract_dav_error_tag,
    extract_prop_statuses,
    extract_props_and_statuses,
    make_ics,
    require_http_status_code,
    user_headers,
)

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
_EDITORS = PrincipalInfo(
    user_id="editors",
    principal_path="/principals/editors/",
    calendar_home_path="/",
    email="mailto:editors@example.com",
    display_name="Editors",
    group_members=("/principals/alice/", "/principals/bob/"),
)

_SNAPSHOT_PROPFIND = (
    f'<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:" xmlns:X="{NS_X}">'
    "<D:prop><D:lockdiscovery/><D:sync-token/>"
    + "".join(f"<X:{n}/>" for n in DEAD_PROP_NAMES)
    + "</D:prop></D:propfind>"
).encode()
_DEAD_PROP_TAGS = frozenset(f"{{{NS_X}}}{n}" for n in DEAD_PROP_NAMES)

_CAL_COLS = ("/a/", "/b/")
_PLAIN_COLS = ("/plain/",)
_ALL_COLS = (*_CAL_COLS, *_PLAIN_COLS)
_SLOTS = ("1.ics", "2.ics")
_PLAIN_SLOTS = ("doc.txt",)
_ALL_USERS: tuple[str, ...] = ("alice", "bob")
_UNKNOWN_LOCK_REF = "urn:oracle:lock:unknown"
_UNKNOWN_WIRE_LOCK = "urn:uuid:00000000-0000-0000-0000-000000000000"
_UNKNOWN_SYNC_REF = "urn:oracle:sync:unknown"
_UNKNOWN_WIRE_SYNC = "data:,unknown-sync-token"
_STALE_ETAG = '"stale-etag-never-matches"'


def make_multi_user_app(
    principals: Sequence[PrincipalInfo], *, owner_href: str
) -> tuple[web.Application, MemoryStore, InMemoryPrincipalStore]:
    """Create an in-memory `CalDavRouter` app with `X-Test-User` auth middleware."""

    @web.middleware
    async def _mw(request: web.Request, handler: Handler) -> web.StreamResponse:
        user = request.headers.get("X-Test-User")
        if user:
            request[USER_REQUEST_KEY] = user
        return await handler(request)

    store = MemoryStore()
    pstore = InMemoryPrincipalStore(principals=list(principals))
    app = create_app(
        store,
        principal_store=pstore,
        auth=ANON_AUTH,
        owner_href=owner_href,
    )
    app.middlewares.append(_mw)
    return app, store, pstore


def _lock_info_xml(scope: Literal["exclusive", "shared"], owner: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:lockinfo xmlns:D="DAV:">'
        f"<D:lockscope><D:{scope}/></D:lockscope>"
        "<D:locktype><D:write/></D:locktype>"
        f"<D:owner><D:href>mailto:{owner}@example.com</D:href></D:owner>"
        "</D:lockinfo>"
    ).encode()


def _proppatch_xml(
    instructions: tuple[tuple[Literal["set", "remove"], str, str], ...],
) -> bytes:
    parts: list[str] = []
    for op, tag, val in instructions:
        if tag == "{DAV:}getetag":
            el = f"<D:getetag>{val}</D:getetag>" if op == "set" else "<D:getetag/>"
        else:
            local = tag.split("}", 1)[1]
            el = f"<X:{local}>{val}</X:{local}>" if op == "set" else f"<X:{local}/>"
        parts.append(f"<D:{op}><D:prop>{el}</D:prop></D:{op}>")
    return (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propertyupdate xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"{''.join(parts)}"
        f"</D:propertyupdate>"
    ).encode()


@dataclass(frozen=True)
class CondTemplate:
    """Symbolic `If` condition resolved simultaneously for oracle and wire."""

    negated: bool
    kind: Literal[
        "lock_at",
        "bad_lock",
        "sync_current",
        "sync_stale",
        "etag_current",
        "etag_stale",
    ]
    target: str = ""
    index: int = 0


@dataclass(frozen=True)
class ClauseTemplate:
    resource_tag: str | None
    lists: tuple[tuple[CondTemplate, ...], ...]


@dataclass(frozen=True)
class IfTemplate:
    clauses: tuple[ClauseTemplate, ...]


@dataclass(frozen=True)
class LockCreateStep:
    target: str
    depth: Literal["0", "infinity"]
    scope: Literal["exclusive", "shared"]
    user: str
    if_tpl: IfTemplate | None = None


@dataclass(frozen=True)
class LockRefreshStep:
    target: str
    lock_idx: int
    user: str
    use_bad_token: bool = False


@dataclass(frozen=True)
class UnlockStep:
    target: str
    lock_idx: int
    user: str
    use_bad_token: bool = False
    if_tpl: IfTemplate | None = None


@dataclass(frozen=True)
class LockPutStep:
    href: str
    body_rev: int
    uid: str | None
    user: str
    if_tpl: IfTemplate | None = None


@dataclass(frozen=True)
class LockDeleteStep:
    href: str
    user: str
    if_tpl: IfTemplate | None = None


@dataclass(frozen=True)
class LockProppatchStep:
    target: str
    instructions: tuple[tuple[Literal["set", "remove"], str, str], ...]
    user: str
    if_tpl: IfTemplate | None = None


@dataclass(frozen=True)
class LockCopyStep:
    src: str
    dst: str
    overwrite: bool
    user: str
    if_tpl: IfTemplate | None = None


@dataclass(frozen=True)
class LockMoveStep:
    src: str
    dst: str
    overwrite: bool
    user: str
    if_tpl: IfTemplate | None = None


@dataclass(frozen=True)
class LockGetStep:
    href: str
    user: str
    if_tpl: IfTemplate | None = None


LockIfStep = (
    LockCreateStep
    | LockRefreshStep
    | UnlockStep
    | LockPutStep
    | LockDeleteStep
    | LockProppatchStep
    | LockCopyStep
    | LockMoveStep
    | LockGetStep
)


@dataclass(frozen=True)
class _WireLockResult:
    status: int
    lock_token_header: str | None
    body: bytes
    multistatus: dict[str, int] | None = None
    prop_statuses: dict[str, int] | None = None


@dataclass(frozen=True)
class _LockWorld:
    bodies: dict[str, bytes]
    etags: dict[str, str]
    dead_props: dict[str, dict[str, str]]
    sync_tokens: dict[str, str]
    locks: dict[str, tuple[str, str, str, str]]


def _extract_precondition_hrefs(body: bytes, expected_tag: str) -> set[str]:
    """Parse `<DAV:error>` strictly and return `<DAV:href>` children of `expected_tag`."""
    root = ET.fromstring(body)
    if root.tag != "{DAV:}error":
        raise DifferentialFailure(f"Expected <DAV:error>, got {root.tag!r}")
    child = root.find(expected_tag)
    if child is None:
        raise DifferentialFailure(
            f"Expected {expected_tag!r} inside <DAV:error>, got {[c.tag for c in root]}"
        )
    return {el.text for el in child.findall("{DAV:}href") if el.text is not None}


def _extract_lockdiscovery_tokens(xml_body: bytes) -> set[str]:
    """Strictly parse `<DAV:prop><DAV:lockdiscovery>` and return all lock-token URIs."""
    root = ET.fromstring(xml_body)
    if root.tag != "{DAV:}prop":
        raise DifferentialFailure(
            f"Expected <DAV:prop> lock response, got {root.tag!r}"
        )
    ld = root.find("{DAV:}lockdiscovery")
    if ld is None:
        raise DifferentialFailure("LOCK response missing <DAV:lockdiscovery>")
    tokens: set[str] = set()
    for al in ld.findall("{DAV:}activelock"):
        tok = al.find("{DAV:}locktoken/{DAV:}href")
        if tok is None or not tok.text:
            raise DifferentialFailure(
                "LOCK response <DAV:activelock> missing locktoken"
            )
        tokens.add(tok.text)
    return tokens


def _is_strict_ancestor_href(candidate: str, target_href: str) -> bool:
    return (
        candidate != target_href
        and candidate.endswith("/")
        and target_href.startswith(candidate)
    )


def _parse_direct_activelocks(
    xml_body: str, target_href: str
) -> dict[str, tuple[str, str, str, str]]:
    """Parse direct `<DAV:activelock>` entries on `target_href`, skipping strict ancestors only."""
    root = ET.fromstring(xml_body)
    found: dict[str, tuple[str, str, str, str]] = {}
    for al in root.findall("{DAV:}activelock"):
        token_el = al.find("{DAV:}locktoken/{DAV:}href")
        root_el = al.find("{DAV:}lockroot/{DAV:}href")
        depth_el = al.find("{DAV:}depth")
        scope_el = al.find("{DAV:}lockscope/*")
        if (
            token_el is None
            or not token_el.text
            or root_el is None
            or not root_el.text
            or depth_el is None
            or not depth_el.text
            or scope_el is None
        ):
            raise DifferentialFailure(
                f"Malformed DAV:activelock on {target_href!r}: {xml_body!r}"
            )
        if _is_strict_ancestor_href(root_el.text, target_href):
            continue
        if root_el.text != target_href:
            raise DifferentialFailure(
                f"Unexpected non-ancestor lockroot {root_el.text!r} on {target_href!r}"
            )
        scope = scope_el.tag.removeprefix("{DAV:}")
        norm_root = root_el.text.rstrip("/") or "/"
        found[token_el.text] = (norm_root, root_el.text, depth_el.text, scope)
    return found


def _all_leaf_hrefs() -> tuple[str, ...]:
    return (
        *(f"{c}{s}" for c in _CAL_COLS for s in _SLOTS),
        *(f"{c}{s}" for c in _PLAIN_COLS for s in _PLAIN_SLOTS),
    )


def _extract_col_snapshot(
    col: str, body: bytes
) -> tuple[dict[str, str], str | None, dict[str, tuple[str, str, str, str]]]:
    _, xml_map = extract_props_and_statuses(body)
    dead = {
        tag: (ET.fromstring(xml_map[tag]).text or "")
        for tag in _DEAD_PROP_TAGS
        if tag in xml_map
    }
    sync_tok = (
        (ET.fromstring(xml_map["{DAV:}sync-token"]).text or "")
        if col in _CAL_COLS and "{DAV:}sync-token" in xml_map
        else None
    )
    locks = _parse_direct_activelocks(xml_map["{DAV:}lockdiscovery"], col)
    return dead, sync_tok, locks


async def _wire_lock_world(bridge: CalDavWireBridge) -> _LockWorld:
    bodies: dict[str, bytes] = {}
    etags: dict[str, str] = {}
    dead_props: dict[str, dict[str, str]] = {}
    sync_tokens: dict[str, str] = {}
    locks: dict[str, tuple[str, str, str, str]] = {}
    hdr = user_headers("alice")
    xml_hdr = {"Depth": "0", **user_headers("alice", xml=True)}
    leaf_hrefs = _all_leaf_hrefs()

    responses = await asyncio.gather(
        *(
            bridge.request("PROPFIND", col, headers=xml_hdr, body=_SNAPSHOT_PROPFIND)
            for col in _ALL_COLS
        ),
        *(bridge.request("GET", href, headers=hdr) for href in leaf_hrefs),
        *(
            bridge.request("PROPFIND", href, headers=xml_hdr, body=_SNAPSHOT_PROPFIND)
            for href in leaf_hrefs
        ),
    )
    n_cols = len(_ALL_COLS)
    n_leaves = len(leaf_hrefs)

    for col, pf in zip(_ALL_COLS, responses[:n_cols], strict=True):
        assert pf.status == 207
        dead, sync_tok, col_locks = _extract_col_snapshot(col, pf.body)
        dead_props[col] = dead
        if sync_tok is not None:
            sync_tokens[col] = sync_tok
        locks.update(col_locks)

    for href, g, pf in zip(
        leaf_hrefs,
        responses[n_cols : n_cols + n_leaves],
        responses[n_cols + n_leaves :],
        strict=True,
    ):
        if g.status == 404:
            continue
        if g.status != 200:
            raise DifferentialFailure(f"Snapshot GET {href} returned HTTP {g.status}")
        bodies[href] = g.body
        etag = g.header("ETag")
        assert etag is not None
        etags[href] = etag
        assert pf.status == 207
        dead, _, leaf_locks = _extract_col_snapshot(href, pf.body)
        dead_props[href] = dead
        locks.update(leaf_locks)
    return _LockWorld(bodies, etags, dead_props, sync_tokens, locks)


def _oracle_lock_world(oracle: LockIfOracle) -> _LockWorld:
    resources = oracle.resources()
    bodies = {h: r.body for h, r in resources.items()}
    etags = {h: r.etag for h, r in resources.items()}
    dead_props: dict[str, dict[str, str]] = {
        col: oracle.collection_dead_props(col) for col in _ALL_COLS
    }
    for h, r in resources.items():
        dead_props[h] = r.dead_props_dict()
    sync_tokens = {
        col: tok
        for col in _CAL_COLS
        if (tok := oracle.current_sync_token(col)) is not None
    }
    locks: dict[str, tuple[str, str, str, str]] = {
        lk.token: (lk.root, lk.root_href, lk.depth, lk.scope)
        for lk in oracle.active_locks().values()
    }
    return _LockWorld(bodies, etags, dead_props, sync_tokens, locks)


def _pick_lock_pair(
    lock_history: list[tuple[str, str]], idx: int, *, use_bad: bool
) -> tuple[str, str]:
    if use_bad or not lock_history:
        return _UNKNOWN_LOCK_REF, _UNKNOWN_WIRE_LOCK
    return lock_history[idx % len(lock_history)]


def _resolve_sync_cond(
    cond: CondTemplate,
    *,
    is_oracle: bool,
    world: _LockWorld,
    sync_history: dict[str, list[tuple[str, str]]],
) -> IfCond:
    unknown = _UNKNOWN_SYNC_REF if is_oracle else _UNKNOWN_WIRE_SYNC
    cur = world.sync_tokens.get(cond.target)
    if cond.kind == "sync_current":
        return IfCond(cond.negated, "sync", cur or unknown)
    slot = 0 if is_oracle else 1
    stale = [p for p in sync_history.get(cond.target, []) if p[slot] != cur]
    ref = stale[cond.index % len(stale)][slot] if stale else unknown
    return IfCond(cond.negated, "sync", ref)


def _resolve_cond(
    cond: CondTemplate,
    *,
    is_oracle: bool,
    world: _LockWorld,
    lock_history: list[tuple[str, str]],
    sync_history: dict[str, list[tuple[str, str]]],
) -> IfCond:
    if cond.kind in ("sync_current", "sync_stale"):
        return _resolve_sync_cond(
            cond, is_oracle=is_oracle, world=world, sync_history=sync_history
        )
    if cond.kind == "bad_lock":
        return IfCond(
            cond.negated, "lock", _UNKNOWN_LOCK_REF if is_oracle else _UNKNOWN_WIRE_LOCK
        )
    if cond.kind == "lock_at":
        o_tok, w_tok = _pick_lock_pair(lock_history, cond.index, use_bad=False)
        return IfCond(cond.negated, "lock", o_tok if is_oracle else w_tok)
    etag = (
        world.etags.get(cond.target, _STALE_ETAG)
        if cond.kind == "etag_current"
        else _STALE_ETAG
    )
    return IfCond(cond.negated, "etag", etag)


def _resolve_if_template(
    tpl: IfTemplate | None,
    *,
    is_oracle: bool,
    world: _LockWorld,
    lock_history: list[tuple[str, str]],
    sync_history: dict[str, list[tuple[str, str]]],
) -> IfSpec | None:
    if tpl is None:
        return None
    return IfSpec(
        clauses=tuple(
            IfClause(
                resource_tag=cl.resource_tag,
                lists=tuple(
                    tuple(
                        _resolve_cond(
                            c,
                            is_oracle=is_oracle,
                            world=world,
                            lock_history=lock_history,
                            sync_history=sync_history,
                        )
                        for c in cond_list
                    )
                    for cond_list in cl.lists
                ),
            )
            for cl in tpl.clauses
        )
    )


def _payload_for_step(
    href: str, uid: str | None, rev: int
) -> tuple[bytes, dict[str, str]]:
    if href.startswith("/plain/"):
        return f"plain-rev-{rev}".encode(), {"Content-Type": "text/plain"}
    assert uid is not None
    return make_ics(uid, f"LockRev-{rev}", prodid="-//LockDiff//EN"), dict(ICS_HEADERS)


def _exec_oracle_lock_op(
    oracle: LockIfOracle,
    step: LockCreateStep | LockRefreshStep | UnlockStep,
    if_spec: IfSpec | None,
    lock_history: list[tuple[str, str]],
) -> LockOpResult:
    if isinstance(step, LockCreateStep):
        return oracle.lock_create(
            step.target,
            depth=step.depth,
            scope=step.scope,
            creator=step.user,
            if_spec=if_spec,
        )
    o_tok, _ = _pick_lock_pair(lock_history, step.lock_idx, use_bad=step.use_bad_token)
    if isinstance(step, LockRefreshStep):
        return oracle.lock_refresh(step.target, o_tok, creator=step.user)
    return oracle.unlock(step.target, o_tok, if_spec=if_spec)


def _exec_oracle_lock_step(
    oracle: LockIfOracle,
    step: LockIfStep,
    if_spec: IfSpec | None,
    lock_history: list[tuple[str, str]],
) -> LockOpResult:
    if isinstance(step, (LockCreateStep, LockRefreshStep, UnlockStep)):
        return _exec_oracle_lock_op(oracle, step, if_spec, lock_history)
    if isinstance(step, LockPutStep):
        body, _ = _payload_for_step(step.href, step.uid, step.body_rev)
        return oracle.put(
            step.href, body, uid=step.uid, creator=step.user, if_spec=if_spec
        )
    if isinstance(step, LockDeleteStep):
        return oracle.delete(step.href, creator=step.user, if_spec=if_spec)
    if isinstance(step, LockProppatchStep):
        return oracle.proppatch(
            step.target, step.instructions, creator=step.user, if_spec=if_spec
        )
    if isinstance(step, LockCopyStep):
        return oracle.copy(
            step.src,
            step.dst,
            overwrite=step.overwrite,
            creator=step.user,
            if_spec=if_spec,
        )
    if isinstance(step, LockMoveStep):
        return oracle.move(
            step.src,
            step.dst,
            overwrite=step.overwrite,
            creator=step.user,
            if_spec=if_spec,
        )
    return oracle.get(step.href, if_spec=if_spec)


async def _exec_wire_lock_op(
    bridge: CalDavWireBridge,
    step: LockCreateStep | LockRefreshStep | UnlockStep,
    headers: dict[str, str],
    lock_history: list[tuple[str, str]],
) -> _WireLockResult:
    if isinstance(step, LockCreateStep):
        req_hdr = {
            **headers,
            **XML_HEADERS,
            "Depth": step.depth,
            "Timeout": "Second-3600",
        }
        r = await bridge.request(
            "LOCK",
            step.target,
            headers=req_hdr,
            body=_lock_info_xml(step.scope, step.user),
        )
        ms_map = (
            {
                entry.href: require_http_status_code(entry.statuses[0])
                for entry in parse_multistatus_verbatim(r.body).entries
                if entry.href is not None and entry.statuses
            }
            if r.status == 207
            else None
        )
        return _WireLockResult(r.status, r.header("Lock-Token"), r.body, ms_map)
    _, w_tok = _pick_lock_pair(lock_history, step.lock_idx, use_bad=step.use_bad_token)
    if isinstance(step, LockRefreshStep):
        r = await bridge.request(
            "LOCK",
            step.target,
            headers={
                **user_headers(step.user),
                "If": f"(<{w_tok}>)",
                "Timeout": "Second-3600",
            },
        )
        return _WireLockResult(r.status, r.header("Lock-Token"), r.body)
    r = await bridge.request(
        "UNLOCK", step.target, headers={**headers, "Lock-Token": f"<{w_tok}>"}
    )
    return _WireLockResult(r.status, None, r.body)


async def _exec_wire_lock_step(
    bridge: CalDavWireBridge,
    step: LockIfStep,
    if_spec: IfSpec | None,
    lock_history: list[tuple[str, str]],
) -> _WireLockResult:
    headers = user_headers(step.user)
    if if_spec is not None:
        headers["If"] = format_if_spec(if_spec)
    if isinstance(step, (LockCreateStep, LockRefreshStep, UnlockStep)):
        return await _exec_wire_lock_op(bridge, step, headers, lock_history)
    if isinstance(step, LockPutStep):
        body, ct_headers = _payload_for_step(step.href, step.uid, step.body_rev)
        r = await bridge.request(
            "PUT", step.href, headers={**headers, **ct_headers}, body=body
        )
        return _WireLockResult(r.status, None, r.body)
    if isinstance(step, LockDeleteStep):
        r = await bridge.request("DELETE", step.href, headers=headers)
        return _WireLockResult(r.status, None, r.body)
    if isinstance(step, LockProppatchStep):
        r = await bridge.request(
            "PROPPATCH",
            step.target,
            headers={**headers, **XML_HEADERS},
            body=_proppatch_xml(step.instructions),
        )
        prop_st = extract_prop_statuses(r.body) if r.status == 207 else None
        return _WireLockResult(r.status, None, r.body, prop_statuses=prop_st)
    if isinstance(step, (LockCopyStep, LockMoveStep)):
        method = "COPY" if isinstance(step, LockCopyStep) else "MOVE"
        r = await bridge.request(
            method,
            step.src,
            headers={
                **headers,
                "Destination": step.dst,
                "Overwrite": "T" if step.overwrite else "F",
            },
        )
        return _WireLockResult(r.status, None, r.body)
    r = await bridge.request("GET", step.href, headers=headers)
    return _WireLockResult(r.status, None, r.body)


def _check_lock_token_header(
    idx: int,
    step: LockIfStep,
    o_res: LockOpResult,
    wire_res: _WireLockResult,
    oracle_to_wire: dict[str, str],
    seen_wire_tokens: set[str],
    lock_history: list[tuple[str, str]],
) -> None:
    if isinstance(step, LockCreateStep) and o_res.status in (200, 201):
        assert o_res.lock_token is not None
        hdr = wire_res.lock_token_header
        if not hdr or not (hdr.startswith("<urn:uuid:") and hdr.endswith(">")):
            raise DifferentialFailure(
                f"Step {idx} ({step}): missing/malformed Lock-Token header {hdr!r}"
            )
        raw_tok = hdr[1:-1]
        if raw_tok in seen_wire_tokens:
            raise DifferentialFailure(
                f"Step {idx} ({step}): reused Lock-Token {raw_tok!r}"
            )
        body_tokens = _extract_lockdiscovery_tokens(wire_res.body)
        if raw_tok not in body_tokens:
            raise DifferentialFailure(
                f"Step {idx} ({step}): Lock-Token {raw_tok!r} missing from lockdiscovery"
            )
        seen_wire_tokens.add(raw_tok)
        oracle_to_wire[o_res.lock_token] = raw_tok
        lock_history.append((o_res.lock_token, raw_tok))
    if isinstance(step, LockRefreshStep) and o_res.status == 200:
        if wire_res.lock_token_header is not None:
            raise DifferentialFailure(
                f"Step {idx} ({step}): LOCK refresh MUST omit Lock-Token header"
            )
        _, expected_tok = _pick_lock_pair(
            lock_history, step.lock_idx, use_bad=step.use_bad_token
        )
        if expected_tok not in _extract_lockdiscovery_tokens(wire_res.body):
            raise DifferentialFailure(
                f"Step {idx} ({step}): LOCK refresh lockdiscovery missing {expected_tok!r}"
            )


def _check_lock_step_outcome(
    idx: int,
    step: LockIfStep,
    o_res: LockOpResult,
    wire_res: _WireLockResult,
    oracle_to_wire: dict[str, str],
    seen_wire_tokens: set[str],
    lock_history: list[tuple[str, str]],
) -> None:
    if wire_res.status != o_res.status:
        raise DifferentialFailure(
            f"Step {idx} ({step}): wire status {wire_res.status} != oracle {o_res.status} "
            f"(body={wire_res.body[:200]!r})"
        )
    if o_res.error_tag is not None:
        w_err = extract_dav_error_tag(wire_res.body)
        if w_err != o_res.error_tag:
            raise DifferentialFailure(
                f"Step {idx} ({step}): wire error tag {w_err!r} != oracle {o_res.error_tag!r}"
            )
        if o_res.error_hrefs:
            w_hrefs = _extract_precondition_hrefs(wire_res.body, o_res.error_tag)
            if not (w_hrefs and w_hrefs.issubset(o_res.error_hrefs)):
                raise DifferentialFailure(
                    f"Step {idx} ({step}): wire error hrefs {w_hrefs!r} not in {o_res.error_hrefs!r}"
                )
    if (
        o_res.multistatus_statuses is not None
        and wire_res.multistatus != o_res.multistatus_statuses
    ):
        raise DifferentialFailure(
            f"Step {idx} ({step}): wire 207 statuses {wire_res.multistatus!r} != "
            f"oracle {o_res.multistatus_statuses!r}"
        )
    if (
        o_res.prop_statuses is not None
        and wire_res.prop_statuses != o_res.prop_statuses
    ):
        raise DifferentialFailure(
            f"Step {idx} ({step}): wire prop_statuses {wire_res.prop_statuses!r} != "
            f"oracle {o_res.prop_statuses!r}"
        )
    _check_lock_token_header(
        idx, step, o_res, wire_res, oracle_to_wire, seen_wire_tokens, lock_history
    )


def _check_lock_worlds(
    idx: int,
    step: LockIfStep,
    o_res: LockOpResult,
    before_o: _LockWorld,
    before_w: _LockWorld,
    after_o: _LockWorld,
    after_w: _LockWorld,
    oracle_to_wire: dict[str, str],
) -> None:
    if after_w.bodies != after_o.bodies:
        raise DifferentialFailure(
            f"Step {idx} ({step}): wire bodies diverged from oracle"
        )
    if after_w.dead_props != after_o.dead_props:
        raise DifferentialFailure(
            f"Step {idx} ({step}): wire dead_props {after_w.dead_props!r} != oracle {after_o.dead_props!r}"
        )
    expected_wire_locks = {
        oracle_to_wire[tok]: info for tok, info in after_o.locks.items()
    }
    if after_w.locks != expected_wire_locks:
        raise DifferentialFailure(
            f"Step {idx} ({step}): wire locks {after_w.locks!r} != oracle {expected_wire_locks!r}"
        )
    is_failed_pp = (
        isinstance(step, LockProppatchStep)
        and o_res.prop_statuses is not None
        and any(v != 200 for v in o_res.prop_statuses.values())
    )
    if o_res.status in (207, 403, 404, 409, 412, 423) and (
        not isinstance(step, LockProppatchStep) or is_failed_pp
    ):
        if after_w != before_w:
            raise DifferentialFailure(
                f"Step {idx} ({step}): failed op mutated wire state or sync-token"
            )
        if after_o != before_o:
            raise DifferentialFailure(
                f"Step {idx} ({step}): failed op mutated oracle state or sync-token"
            )


async def run_lock_if_trace(
    steps: Sequence[LockIfStep],
    *,
    policy: PolicyConfig = ICALDAV_SERVER_POLICY,
) -> None:
    """Execute `steps` in 2-way lockstep across `LockIfOracle` and multi-user `icaldav`."""
    oracle = LockIfOracle(policy)
    for col in _CAL_COLS:
        oracle.add_collection(col, is_calendar=True)
    for col in _PLAIN_COLS:
        oracle.add_collection(col, is_calendar=False)

    # Owner is the shared editors group so both alice and bob have DAV:all on existing and
    # unmapped URLs without extra ACL mutations, isolating lock-creator and If semantics.
    app, store, pstore = make_multi_user_app(
        [_ALICE, _BOB, _EDITORS], owner_href=_EDITORS.principal_path
    )
    try:
        async with CalDavWireBridge(app=app) as bridge:
            for col in _CAL_COLS:
                assert (
                    await bridge.request(
                        "MKCALENDAR", col, headers=user_headers("alice")
                    )
                ).status == 201
            for col in _PLAIN_COLS:
                assert (
                    await bridge.request("MKCOL", col, headers=user_headers("alice"))
                ).status == 201

            o_world = _oracle_lock_world(oracle)
            w_world = await _wire_lock_world(bridge)
            oracle_to_wire: dict[str, str] = {}
            seen_wire_tokens: set[str] = set()
            lock_history: list[tuple[str, str]] = []
            sync_history: dict[str, list[tuple[str, str]]] = {
                col: [(o_world.sync_tokens[col], w_world.sync_tokens[col])]
                for col in _CAL_COLS
            }

            for idx, step in enumerate(steps):
                if_tpl = None if isinstance(step, LockRefreshStep) else step.if_tpl
                o_if = _resolve_if_template(
                    if_tpl,
                    is_oracle=True,
                    world=o_world,
                    lock_history=lock_history,
                    sync_history=sync_history,
                )
                w_if = _resolve_if_template(
                    if_tpl,
                    is_oracle=False,
                    world=w_world,
                    lock_history=lock_history,
                    sync_history=sync_history,
                )
                o_res = _exec_oracle_lock_step(oracle, step, o_if, lock_history)
                w_res = await _exec_wire_lock_step(bridge, step, w_if, lock_history)
                _check_lock_step_outcome(
                    idx,
                    step,
                    o_res,
                    w_res,
                    oracle_to_wire,
                    seen_wire_tokens,
                    lock_history,
                )
                before_o, before_w = o_world, w_world
                o_world = _oracle_lock_world(oracle)
                w_world = await _wire_lock_world(bridge)
                _check_lock_worlds(
                    idx,
                    step,
                    o_res,
                    before_o,
                    before_w,
                    o_world,
                    w_world,
                    oracle_to_wire,
                )
                for col in _CAL_COLS:
                    pair = (o_world.sync_tokens[col], w_world.sync_tokens[col])
                    if pair not in sync_history[col]:
                        sync_history[col].append(pair)
    finally:
        await pstore.close()
        await store.close()


def _single_clause_if(tag: str | None, *lists: tuple[CondTemplate, ...]) -> IfTemplate:
    return IfTemplate((ClauseTemplate(tag, lists),))


def _random_if_template(rng: random.Random) -> IfTemplate | None:
    roll = rng.random()
    if roll < 0.4:
        return None
    col = rng.choice(_CAL_COLS)
    other_col = "/b/" if col == "/a/" else "/a/"
    leaf = f"{col}{rng.choice(_SLOTS)}"
    idx = rng.randint(0, 4)
    if roll < 0.52:
        kind: Literal["sync_current", "sync_stale"] = rng.choice(
            ["sync_current", "sync_stale"]
        )
        return _single_clause_if(col, (CondTemplate(False, kind, col, idx),))
    if roll < 0.62:
        c_kind: Literal["lock_at", "sync_current", "etag_current", "bad_lock"] = (
            rng.choice(["lock_at", "sync_current", "etag_current", "bad_lock"])
        )
        neg = (
            rng.choice([False, True])
            if c_kind in ("bad_lock", "sync_current")
            else False
        )
        tgt = leaf if c_kind == "etag_current" else col
        return _single_clause_if(None, (CondTemplate(neg, c_kind, tgt, idx),))
    if roll < 0.74:
        s_kind: Literal["sync_current", "sync_stale"] = rng.choice(
            ["sync_current", "sync_stale"]
        )
        return _single_clause_if(
            col,
            (
                CondTemplate(False, "lock_at", col, idx),
                CondTemplate(False, s_kind, col, idx),
            ),
        )
    if roll < 0.85:
        return _single_clause_if(
            col,
            (
                CondTemplate(False, "lock_at", col, idx),
                CondTemplate(False, "sync_stale", col, idx),
            ),
            (CondTemplate(False, "sync_current", col, idx),),
        )
    if roll < 0.93:
        if rng.random() < 0.5:
            return _single_clause_if(
                other_col, (CondTemplate(False, "sync_current", other_col, idx),)
            )
        missing = f"{col}missing.ics"
        return _single_clause_if(
            missing, (CondTemplate(True, "etag_stale", missing, 0),)
        )
    return _single_clause_if(
        col,
        (
            CondTemplate(True, "sync_stale", col, idx),
            CondTemplate(False, "lock_at", col, idx),
        ),
        (CondTemplate(False, "lock_at", col, idx + 1),),
    )


def _make_random_lock_op(
    rng: random.Random,
    op: str,
    col: str,
    href: str,
    user: str,
    if_tpl: IfTemplate | None,
) -> LockIfStep:
    if op == "lock":
        return LockCreateStep(
            rng.choice([col, href]),
            rng.choice(["0", "infinity"]),
            rng.choice(["exclusive", "shared"]),
            user,
            if_tpl,
        )
    if op == "lock_plain":
        return LockCreateStep(
            rng.choice(["/plain/", "/plain/doc.txt"]),
            rng.choice(["0", "infinity"]),
            rng.choice(["exclusive", "shared"]),
            user,
            if_tpl,
        )
    if op == "refresh":
        return LockRefreshStep(
            rng.choice([col, href, "/plain/doc.txt"]),
            rng.randint(0, 4),
            user,
            use_bad_token=rng.random() < 0.25,
        )
    return UnlockStep(
        rng.choice([col, href, "/plain/", "/plain/doc.txt"]),
        rng.randint(0, 4),
        user,
        use_bad_token=rng.random() < 0.2,
        if_tpl=if_tpl,
    )


def generate_lock_if_trace(seed: int, length: int = 20) -> list[LockIfStep]:
    """Generate a deterministic randomized sequence of lock, unlock, `If`, and write ops."""
    rng = random.Random(seed)
    op_pool = (
        "lock",
        "lock",
        "lock_plain",
        "refresh",
        "unlock",
        "put",
        "put",
        "delete",
        "proppatch",
        "copy",
        "move",
        "get",
    )
    steps: list[LockIfStep] = []
    for i in range(1, length + 1):
        user = rng.choice(_ALL_USERS)
        col = rng.choice(_CAL_COLS)
        dst_col = rng.choice(_CAL_COLS)
        slot = rng.choice(_SLOTS)
        href = f"{col}{slot}"
        dst = f"{dst_col}{rng.choice(_SLOTS)}"
        if_tpl = _random_if_template(rng)
        op = rng.choice(op_pool)
        if op in ("lock", "lock_plain", "refresh", "unlock"):
            steps.append(_make_random_lock_op(rng, op, col, href, user, if_tpl))
        elif op == "put":
            steps.append(LockPutStep(href, i, f"uid-{slot}", user, if_tpl))
        elif op == "delete":
            steps.append(LockDeleteStep(href, user, if_tpl))
        elif op == "proppatch":
            prop = rng.choice(DEAD_PROP_NAMES)
            instrs: tuple[tuple[Literal["set", "remove"], str, str], ...] = (
                (("set", f"{{{NS_X}}}{prop}", f"lv{i}"),)
                if rng.random() < 0.8
                else (
                    ("set", f"{{{NS_X}}}{prop}", f"lv{i}"),
                    ("set", "{DAV:}getetag", "bad"),
                )
            )
            steps.append(
                LockProppatchStep(rng.choice([col, href]), instrs, user, if_tpl)
            )
        elif op == "copy":
            steps.append(
                LockCopyStep(href, dst, rng.choice([True, False]), user, if_tpl)
            )
        elif op == "move":
            steps.append(
                LockMoveStep(href, dst, rng.choice([True, False]), user, if_tpl)
            )
        else:
            steps.append(LockGetStep(href, user, if_tpl))
    return steps
