"""3-way lockstep differential scenario runner (`Oracle` vs `MemoryStore` vs `SQLiteStore`).

Translates abstract semantic steps (`PutStep`, `DeleteStep`, `ProppatchStep`,
`CopyStep`, `MoveStep`, `MultigetStep`, `SyncStep`) into both:
1. Direct calls on `ReferenceCalDavOracle`, and
2. Real HTTP + XML requests over `CalDavWireBridge` against `MemoryStore` and `SQLiteStore`.

After EVERY step, verifies:
- 3-way step outcome equivalence (`oracle == memory == sqlite`),
- Global full-state equivalence (bodies, strong ETags, dead props, UID uniqueness),
- Failed-operation world-state invariance (403/409/412/failed PROPPATCH leaves all state & tokens unchanged),
- ETag non-reuse across the entire trace, and
- Historical sync-collection convergence from every recorded token.

Includes a deterministic delta-debugging trace shrinker (`shrink_trace`).
"""

from __future__ import annotations

import random
import xml.etree.ElementTree as ET
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Literal

from .caldav_bridge import CalDavWireBridge, parse_multistatus_verbatim
from .invariant_registry import is_strong_etag
from .oracle_policy import ICALDAV_SERVER_POLICY, PolicyConfig, PutEtagMode
from .reference_oracle import ReferenceCalDavOracle

ICS_HEADERS = {"Content-Type": "text/calendar; charset=utf-8"}
XML_HEADERS = {"Content-Type": "application/xml; charset=utf-8"}
NS_X = "urn:example:spec"
DAV_SYNC_TOKEN = "{DAV:}sync-token"
DEAD_PROP_NAMES = ("tag", "note")


@dataclass(frozen=True)
class PutStep:
    col: str
    slot: str
    body_rev: int
    uid: str
    if_match: Literal["none", "current", "stale", "star"] = "none"
    if_none_match: Literal["none", "star"] = "none"


@dataclass(frozen=True)
class DeleteStep:
    col: str
    slot: str
    if_match: Literal["none", "current", "stale", "star"] = "none"


@dataclass(frozen=True)
class ProppatchStep:
    col: str
    slot: str | None  # None == collection-level PROPPATCH
    instructions: tuple[tuple[Literal["set", "remove"], str, str], ...]


@dataclass(frozen=True)
class CopyStep:
    src_col: str
    src_slot: str
    dst_col: str
    dst_slot: str
    overwrite: bool = True


@dataclass(frozen=True)
class MoveStep:
    src_col: str
    src_slot: str
    dst_col: str
    dst_slot: str
    overwrite: bool = True


@dataclass(frozen=True)
class MultigetStep:
    col: str
    hrefs: tuple[str, ...]


@dataclass(frozen=True)
class SyncStep:
    col: str
    token_idx: int | None  # None == initial sync; int == index in recorded history
    limit: int | None = None
    foreign_token_col: str | None = None


Step = (
    PutStep | DeleteStep | ProppatchStep | CopyStep | MoveStep | MultigetStep | SyncStep
)


@dataclass(frozen=True)
class WorldSnapshot:
    """Observable full-world snapshot for one backend."""

    bodies: dict[str, bytes]
    etags: dict[str, str]
    dead_props: dict[str, dict[str, str]]
    sync_tokens: dict[str, str]


class DifferentialFailure(AssertionError):
    """Raised when 3-way equivalence or a global invariant fails on a step."""


def make_ics(uid: str, rev: int) -> bytes:
    return (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//DiffOracle//EN\r\n"
        "BEGIN:VEVENT\r\n"
        f"UID:{uid}\r\n"
        "DTSTART:20260715T100000Z\r\n"
        "DTEND:20260715T110000Z\r\n"
        f"SUMMARY:Rev-{rev}\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    ).encode()


def _parse_status_code(status_line: str | None) -> int:
    assert status_line is not None
    parts = status_line.split()
    assert len(parts) >= 2 and parts[1].isdigit(), f"Bad DAV:status: {status_line!r}"
    return int(parts[1])


async def _wire_get_dead_props(bridge: CalDavWireBridge, path: str) -> dict[str, str]:
    props_xml = "".join(f"<X:{n}/>" for n in DEAD_PROP_NAMES)
    body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propfind xmlns:D="DAV:" xmlns:X="{NS_X}">'
        f"<D:prop>{props_xml}</D:prop>"
        f"</D:propfind>"
    ).encode()
    resp = await bridge.request(
        "PROPFIND", path, headers={"Depth": "0", **XML_HEADERS}, body=body
    )
    if resp.status != 207:
        raise DifferentialFailure(
            f"PROPFIND dead props on {path!r} returned HTTP {resp.status}"
        )
    ms = parse_multistatus_verbatim(resp.body)
    if len(ms.entries) != 1:
        raise DifferentialFailure(
            f"PROPFIND dead props on {path!r} returned {len(ms.entries)} entries"
        )
    found: dict[str, str] = {}
    for ps in ms.entries[0].propstats:
        if _parse_status_code(ps.status) == 200:
            for prop in ps.props:
                found[prop.tag] = prop.text
    return found


async def _wire_sync_token(bridge: CalDavWireBridge, col: str) -> str:
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:sync-token/></D:prop></D:propfind>'
    )
    resp = await bridge.request(
        "PROPFIND", col, headers={"Depth": "0", **XML_HEADERS}, body=body
    )
    assert resp.status == 207
    ms = parse_multistatus_verbatim(resp.body)
    for ps in ms.entries[0].propstats:
        if _parse_status_code(ps.status) == 200:
            matches = ps.props_by_tag(DAV_SYNC_TOKEN)
            if matches and matches[0].text:
                return matches[0].text
    raise DifferentialFailure(f"Missing DAV:sync-token on {col!r}")


def _extract_dav_error_tag(body: bytes) -> str | None:
    """Return the first child tag inside `<DAV:error>`, or None if absent/invalid."""
    if not body or not body.strip():
        return None
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return None
    if root.tag != "{DAV:}error":
        return None
    children = list(root)
    return children[0].tag if children else None


def _merge_sync_entries(
    changed: set[str],
    removed: set[str],
    page_changed: set[str],
    page_removed: set[str],
    col: str,
) -> None:
    """Merge one quiescent sync page, failing loudly on duplicate or conflicting hrefs."""
    seen = changed | removed
    for h in page_changed:
        if h in seen or h in page_removed:
            raise DifferentialFailure(
                f"Duplicate/conflicting sync href {h!r} across pages on {col!r}"
            )
        changed.add(h)
    for h in page_removed:
        if h in seen:
            raise DifferentialFailure(
                f"Duplicate/conflicting sync href {h!r} across pages on {col!r}"
            )
        removed.add(h)


def _record_sync_href(href: str, target: set[str], other: set[str], col: str) -> None:
    if href in target or href in other:
        raise DifferentialFailure(f"Duplicate sync href {href!r} on page for {col!r}")
    target.add(href)


def _parse_wire_sync_entries(
    body: bytes, col: str, limit: int | None
) -> tuple[set[str], set[str], str | None, bool]:
    ms = parse_multistatus_verbatim(body)
    changed: set[str] = set()
    removed: set[str] = set()
    has_507 = False
    for entry in ms.entries:
        assert entry.href is not None
        statuses = [_parse_status_code(s) for s in entry.statuses] + [
            _parse_status_code(ps.status) for ps in entry.propstats
        ]
        if entry.href == col and statuses == [507]:
            has_507 = True
        elif statuses == [404]:
            _record_sync_href(entry.href, removed, changed, col)
        elif 200 in statuses and 404 not in statuses:
            _record_sync_href(entry.href, changed, removed, col)
        else:
            raise DifferentialFailure(f"Unexpected sync statuses: {statuses!r}")
    if limit is not None and len(changed) + len(removed) > limit:
        raise DifferentialFailure(
            f"Sync page on {col!r} returned {len(changed) + len(removed)} items, exceeding limit={limit}"
        )
    if not ms.sync_token:
        raise DifferentialFailure(
            f"207 sync-collection on {col!r} missing DAV:sync-token"
        )
    return changed, removed, ms.sync_token, has_507


async def _wire_sync_delta(
    bridge: CalDavWireBridge,
    col: str,
    token: str | None,
    limit: int | None = None,
) -> tuple[int, dict[str, object]]:
    changed: set[str] = set()
    removed: set[str] = set()
    cur_tok = token
    limit_xml = (
        f"<D:limit><D:nresults>{limit}</D:nresults></D:limit>"
        if limit is not None
        else ""
    )
    for _ in range(25):
        tok_xml = (
            f"<D:sync-token>{cur_tok}</D:sync-token>" if cur_tok else "<D:sync-token/>"
        )
        body = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:sync-collection xmlns:D="DAV:">'
            f"{tok_xml}<D:sync-level>1</D:sync-level>{limit_xml}"
            "<D:prop><D:getetag/></D:prop>"
            "</D:sync-collection>"
        ).encode()
        resp = await bridge.request(
            "REPORT", col, headers={"Depth": "0", **XML_HEADERS}, body=body
        )
        if resp.status != 207:
            return resp.status, {
                "changed": set(),
                "removed": set(),
                "error_tag": _extract_dav_error_tag(resp.body),
            }
        p_chg, p_rem, next_tok, has_507 = _parse_wire_sync_entries(
            resp.body, col, limit
        )
        _merge_sync_entries(changed, removed, p_chg, p_rem, col)
        if not has_507:
            return 207, {"changed": changed, "removed": removed, "error_tag": None}
        if next_tok == cur_tok:
            raise DifferentialFailure(
                f"Paginated sync on {col!r} stalled with 507 (token={next_tok!r})"
            )
        cur_tok = next_tok
    raise DifferentialFailure(f"Paginated sync on {col!r} exceeded 25 pages")


async def _wire_snapshot(
    bridge: CalDavWireBridge, cols: tuple[str, ...], slots: tuple[str, ...]
) -> WorldSnapshot:
    bodies: dict[str, bytes] = {}
    etags: dict[str, str] = {}
    dead_props: dict[str, dict[str, str]] = {}
    sync_tokens: dict[str, str] = {}
    for col in cols:
        sync_tokens[col] = await _wire_sync_token(bridge, col)
        dead_props[col] = await _wire_get_dead_props(bridge, col)
        for slot in slots:
            href = f"{col}{slot}"
            g = await bridge.request("GET", href)
            if g.status == 200:
                bodies[href] = g.body
                etag = g.header("ETag")
                if not is_strong_etag(etag):
                    raise DifferentialFailure(
                        f"Non-strong ETag on GET {href}: {etag!r}"
                    )
                assert etag is not None
                etags[href] = etag
                dead_props[href] = await _wire_get_dead_props(bridge, href)
    return WorldSnapshot(bodies, etags, dead_props, sync_tokens)


def _oracle_snapshot(
    oracle: ReferenceCalDavOracle, cols: tuple[str, ...], slots: tuple[str, ...]
) -> WorldSnapshot:
    bodies: dict[str, bytes] = {}
    etags: dict[str, str] = {}
    dead_props: dict[str, dict[str, str]] = {}
    sync_tokens: dict[str, str] = {}
    for col in cols:
        sync_tokens[col] = oracle.current_sync_token(col)
        dead_props[col] = oracle.dead_props(col, None)
        for slot in slots:
            href = f"{col}{slot}"
            g = oracle.get(col, href)
            if g.status == 200:
                assert g.body is not None and g.etag is not None
                bodies[href] = g.body
                etags[href] = g.etag
                dead_props[href] = oracle.dead_props(col, href)
    return WorldSnapshot(bodies, etags, dead_props, sync_tokens)


def _resolve_if_match(
    mode: Literal["none", "current", "stale", "star"], current_etag: str | None
) -> str | None:
    if mode == "none":
        return None
    if mode == "star":
        return "*"
    if mode == "stale":
        return '"stale-etag-never-matches"'
    return current_etag or '"missing-etag"'


def _build_proppatch_xml(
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


async def _exec_wire_proppatch(
    bridge: CalDavWireBridge, step: ProppatchStep
) -> tuple[int, dict[str, object]]:
    target = step.col if step.slot is None else f"{step.col}{step.slot}"
    r = await bridge.request(
        "PROPPATCH",
        target,
        headers=XML_HEADERS,
        body=_build_proppatch_xml(step.instructions),
    )
    statuses: dict[str, int] = {}
    if r.status == 207:
        ms = parse_multistatus_verbatim(r.body)
        if len(ms.entries) != 1:
            raise DifferentialFailure(
                f"PROPPATCH on {target!r} returned {len(ms.entries)} entries"
            )
        for ps in ms.entries[0].propstats:
            code = _parse_status_code(ps.status)
            for p in ps.props:
                if p.tag in statuses and statuses[p.tag] != code:
                    raise DifferentialFailure(
                        f"PROPPATCH conflicting statuses for {p.tag!r}: {statuses[p.tag]} vs {code}"
                    )
                statuses[p.tag] = code
    return r.status, {"prop_statuses": statuses}


async def _exec_wire_multiget(
    bridge: CalDavWireBridge, step: MultigetStep
) -> tuple[int, dict[str, object]]:
    href_xml = "".join(f"<D:href>{h}</D:href>" for h in step.hrefs)
    body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        f"<D:prop><D:getetag/></D:prop>{href_xml}"
        "</C:calendar-multiget>"
    ).encode()
    r = await bridge.request(
        "REPORT", step.col, headers={"Depth": "1", **XML_HEADERS}, body=body
    )
    if r.status != 207:
        return r.status, {}
    ms = parse_multistatus_verbatim(r.body)
    by_href: dict[str, int] = {}
    for entry in ms.entries:
        assert entry.href is not None
        codes = [_parse_status_code(s) for s in entry.statuses] + [
            _parse_status_code(ps.status) for ps in entry.propstats
        ]
        if len(codes) != 1:
            raise DifferentialFailure(
                f"Multiget entry for {entry.href!r} expected 1 status, got {codes!r}"
            )
        if entry.href in by_href:
            raise DifferentialFailure(
                f"Multiget returned duplicate entry for {entry.href!r}"
            )
        by_href[entry.href] = codes[0]
    return r.status, {"by_href": by_href}


async def _exec_wire_put(
    bridge: CalDavWireBridge, step: PutStep, snap: WorldSnapshot
) -> tuple[int, dict[str, object]]:
    href = f"{step.col}{step.slot}"
    headers = dict(ICS_HEADERS)
    if im := _resolve_if_match(step.if_match, snap.etags.get(href)):
        headers["If-Match"] = im
    if step.if_none_match == "star":
        headers["If-None-Match"] = "*"
    r = await bridge.request(
        "PUT", href, headers=headers, body=make_ics(step.uid, step.body_rev)
    )
    return r.status, {"etag": r.header("ETag")}


async def _exec_wire_step(
    bridge: CalDavWireBridge,
    step: Step,
    snap: WorldSnapshot,
    token_history: dict[str, list[str]],
) -> tuple[int, dict[str, object]]:
    if isinstance(step, PutStep):
        return await _exec_wire_put(bridge, step, snap)

    if isinstance(step, DeleteStep):
        href = f"{step.col}{step.slot}"
        headers: dict[str, str] = {}
        if im := _resolve_if_match(step.if_match, snap.etags.get(href)):
            headers["If-Match"] = im
        r = await bridge.request("DELETE", href, headers=headers)
        return r.status, {}

    if isinstance(step, ProppatchStep):
        return await _exec_wire_proppatch(bridge, step)

    if isinstance(step, (CopyStep, MoveStep)):
        method = "COPY" if isinstance(step, CopyStep) else "MOVE"
        r = await bridge.request(
            method,
            f"{step.src_col}{step.src_slot}",
            headers={
                "Destination": f"{step.dst_col}{step.dst_slot}",
                "Overwrite": "T" if step.overwrite else "F",
            },
        )
        return r.status, {}

    if isinstance(step, MultigetStep):
        return await _exec_wire_multiget(bridge, step)

    tok_col = step.foreign_token_col or step.col
    tok = (
        None
        if step.token_idx is None
        else token_history[tok_col][
            min(step.token_idx, len(token_history[tok_col]) - 1)
        ]
    )
    return await _wire_sync_delta(bridge, step.col, tok, step.limit)


def _oracle_sync_delta(
    oracle: ReferenceCalDavOracle,
    step: SyncStep,
    token_history: dict[str, list[str]],
) -> tuple[int, dict[str, object]]:
    """Run a (possibly paginated) sync-collection on the oracle with strict limit/uniqueness checks."""
    tok_col = step.foreign_token_col or step.col
    cur_tok = (
        None
        if step.token_idx is None
        else token_history[tok_col][
            min(step.token_idx, len(token_history[tok_col]) - 1)
        ]
    )
    changed: set[str] = set()
    removed: set[str] = set()
    for _ in range(25):
        res = oracle.sync_collection(step.col, cur_tok, limit=step.limit)
        if res.status != 207:
            return res.status, {
                "changed": set(),
                "removed": set(),
                "error_tag": res.error_tag,
            }
        if step.limit is not None and len(res.entries) > step.limit:
            raise DifferentialFailure(
                f"Oracle sync page on {step.col!r} exceeded limit={step.limit}"
            )
        p_chg = {e.href for e in res.entries if e.status == 200}
        p_rem = {e.href for e in res.entries if e.status == 404}
        _merge_sync_entries(changed, removed, p_chg, p_rem, step.col)
        if not res.truncated:
            return 207, {"changed": changed, "removed": removed, "error_tag": None}
        cur_tok = res.sync_token
    raise DifferentialFailure(
        f"Oracle paginated sync on {step.col!r} exceeded 25 pages"
    )


def _exec_oracle_step(
    oracle: ReferenceCalDavOracle,
    step: Step,
    snap: WorldSnapshot,
    token_history: dict[str, list[str]],
) -> tuple[int, dict[str, object]]:
    if isinstance(step, PutStep):
        href = f"{step.col}{step.slot}"
        r = oracle.put(
            step.col,
            href,
            make_ics(step.uid, step.body_rev),
            uid=step.uid,
            if_match=_resolve_if_match(step.if_match, snap.etags.get(href)),
            if_none_match="*" if step.if_none_match == "star" else None,
        )
        return r.status, {"etag": r.etag}

    if isinstance(step, DeleteStep):
        href = f"{step.col}{step.slot}"
        r = oracle.delete(
            step.col,
            href,
            if_match=_resolve_if_match(step.if_match, snap.etags.get(href)),
        )
        return r.status, {}

    if isinstance(step, ProppatchStep):
        target_href = None if step.slot is None else f"{step.col}{step.slot}"
        r = oracle.proppatch(step.col, target_href, list(step.instructions))
        return r.status, {"prop_statuses": r.prop_statuses or {}}

    if isinstance(step, CopyStep):
        r = oracle.copy(
            step.src_col,
            f"{step.src_col}{step.src_slot}",
            step.dst_col,
            f"{step.dst_col}{step.dst_slot}",
            overwrite=step.overwrite,
        )
        return r.status, {}

    if isinstance(step, MoveStep):
        r = oracle.move(
            step.src_col,
            f"{step.src_col}{step.src_slot}",
            step.dst_col,
            f"{step.dst_col}{step.dst_slot}",
            overwrite=step.overwrite,
        )
        return r.status, {}

    if isinstance(step, MultigetStep):
        entries = oracle.multiget(step.col, list(step.hrefs))
        assert entries is not None
        return 207, {"by_href": {e.href: e.status for e in entries}}

    return _oracle_sync_delta(oracle, step, token_history)


def _check_outcomes_match(
    idx: int, step: Step, outcomes: dict[str, tuple[int, dict[str, object]]]
) -> None:
    o_st, o_meta = outcomes["oracle"]
    for name in ("memory", "sqlite"):
        b_st, b_meta = outcomes[name]
        if b_st != o_st:
            raise DifferentialFailure(
                f"Step {idx} ({step}): {name} status {b_st} != oracle {o_st}"
            )
        for key in ("prop_statuses", "by_href", "changed", "removed", "error_tag"):
            if key in o_meta and b_meta.get(key) != o_meta[key]:
                raise DifferentialFailure(
                    f"Step {idx} ({step}): {name} {key}={b_meta.get(key)!r} != oracle {o_meta[key]!r}"
                )


def _check_etag_non_reuse(
    idx: int,
    step: Step,
    after_snaps: dict[str, WorldSnapshot],
    seen_etags: dict[str, dict[str, dict[str, bytes]]],
) -> None:
    for name in ("oracle", "memory", "sqlite"):
        for href, etag in after_snaps[name].etags.items():
            body = after_snaps[name].bodies[href]
            prev = seen_etags[name].setdefault(href, {}).get(etag)
            if prev is not None and prev != body:
                raise DifferentialFailure(
                    f"Step {idx} ({step}): {name} reused ETag {etag!r} on {href!r} for different body"
                )
            seen_etags[name][href][etag] = body


def _extract_ics_uid(body: bytes) -> str | None:
    for line in body.decode("utf-8").splitlines():
        if line.startswith("UID:"):
            return line[4:].strip()
    return None


def _check_uid_uniqueness(
    idx: int, step: Step, cols: tuple[str, ...], after_snaps: dict[str, WorldSnapshot]
) -> None:
    for name in ("oracle", "memory", "sqlite"):
        for col in cols:
            seen_uids: dict[str, str] = {}
            for href, body in after_snaps[name].bodies.items():
                if not href.startswith(col):
                    continue
                uid = _extract_ics_uid(body)
                if uid is not None and uid in seen_uids:
                    raise DifferentialFailure(
                        f"Step {idx} ({step}): {name} duplicate UID {uid!r} in {col!r}: "
                        f"{seen_uids[uid]!r} and {href!r}"
                    )
                if uid is not None:
                    seen_uids[uid] = href


def _check_put_response_etag(
    idx: int,
    step: Step,
    outcomes: dict[str, tuple[int, dict[str, object]]],
    after_snaps: dict[str, WorldSnapshot],
    policy: PolicyConfig,
) -> None:
    if not isinstance(step, PutStep):
        return
    o_st, _ = outcomes["oracle"]
    if o_st not in (201, 204) or policy.put_etag_mode != PutEtagMode.RETURN_STRONG:
        return
    href = f"{step.col}{step.slot}"
    for name in ("oracle", "memory", "sqlite"):
        put_etag = outcomes[name][1].get("etag")
        get_etag = after_snaps[name].etags.get(href)
        if not is_strong_etag(put_etag) or put_etag != get_etag:
            raise DifferentialFailure(
                f"Step {idx} ({step}): {name} PUT ETag {put_etag!r} != GET ETag {get_etag!r}"
            )


def _check_step_and_state(
    idx: int,
    step: Step,
    cols: tuple[str, ...],
    policy: PolicyConfig,
    outcomes: dict[str, tuple[int, dict[str, object]]],
    before_snaps: dict[str, WorldSnapshot],
    after_snaps: dict[str, WorldSnapshot],
    seen_etags: dict[str, dict[str, dict[str, bytes]]],
) -> None:
    _check_outcomes_match(idx, step, outcomes)
    _check_put_response_etag(idx, step, outcomes, after_snaps, policy)
    o_after = after_snaps["oracle"]
    for name in ("memory", "sqlite"):
        b_after = after_snaps[name]
        if b_after.bodies != o_after.bodies:
            raise DifferentialFailure(
                f"Step {idx} ({step}): {name} bodies diverged from oracle"
            )
        if b_after.dead_props != o_after.dead_props:
            raise DifferentialFailure(
                f"Step {idx} ({step}): {name} dead_props {b_after.dead_props!r} != oracle {o_after.dead_props!r}"
            )

    o_st, o_meta = outcomes["oracle"]
    prop_st = o_meta.get("prop_statuses")
    is_failed_pp = (
        isinstance(step, ProppatchStep)
        and isinstance(prop_st, dict)
        and any(v != 200 for v in prop_st.values())
    )
    if o_st in (403, 409, 412) or is_failed_pp:
        for name in ("oracle", "memory", "sqlite"):
            if after_snaps[name] != before_snaps[name]:
                raise DifferentialFailure(
                    f"Step {idx} ({step}): failed op mutated state on {name}"
                )
    _check_uid_uniqueness(idx, step, cols, after_snaps)
    _check_etag_non_reuse(idx, step, after_snaps, seen_etags)


async def _check_historical_sync_convergence(
    oracle: ReferenceCalDavOracle,
    mem: CalDavWireBridge,
    sql: CalDavWireBridge,
    cols: tuple[str, ...],
    snaps: dict[str, WorldSnapshot],
    tok_hist: dict[str, dict[str, list[str]]],
) -> None:
    for col in cols:
        for t_idx in range(len(tok_hist["oracle"][col])):
            sync_step = SyncStep(col=col, token_idx=t_idx)
            o_st, o_meta = _exec_oracle_step(
                oracle, sync_step, snaps["oracle"], tok_hist["oracle"]
            )
            for name, bridge in (("memory", mem), ("sqlite", sql)):
                b_st, b_meta = await _exec_wire_step(
                    bridge, sync_step, snaps[name], tok_hist[name]
                )
                if b_st != o_st or b_meta != o_meta:
                    raise DifferentialFailure(
                        f"End-of-trace sync convergence mismatch on {name} {col} "
                        f"from token[{t_idx}]: {b_meta!r} != oracle {o_meta!r}"
                    )


async def run_differential_trace(
    steps: Sequence[Step],
    *,
    cols: tuple[str, ...] = ("/a/", "/b/"),
    slots: tuple[str, ...] = ("1.ics", "2.ics", "3.ics"),
    policy: PolicyConfig = ICALDAV_SERVER_POLICY,
) -> None:
    """Execute `steps` in 3-way lockstep across Oracle, MemoryStore, and SQLiteStore."""
    oracle = ReferenceCalDavOracle(policy=policy)
    async with (
        CalDavWireBridge(backend="memory") as mem,
        CalDavWireBridge(backend="sqlite") as sql,
    ):
        for col in cols:
            assert oracle.mkcalendar(col).status == 201
            assert (await mem.request("MKCALENDAR", col)).status == 201
            assert (await sql.request("MKCALENDAR", col)).status == 201

        snaps: dict[str, WorldSnapshot] = {
            "oracle": _oracle_snapshot(oracle, cols, slots),
            "memory": await _wire_snapshot(mem, cols, slots),
            "sqlite": await _wire_snapshot(sql, cols, slots),
        }
        tok_hist: dict[str, dict[str, list[str]]] = {
            name: {c: [snaps[name].sync_tokens[c]] for c in cols}
            for name in ("oracle", "memory", "sqlite")
        }
        seen_etags: dict[str, dict[str, dict[str, bytes]]] = {
            "oracle": {},
            "memory": {},
            "sqlite": {},
        }

        for idx, step in enumerate(steps):
            before = dict(snaps)
            outcomes = {
                "oracle": _exec_oracle_step(
                    oracle, step, before["oracle"], tok_hist["oracle"]
                ),
                "memory": await _exec_wire_step(
                    mem, step, before["memory"], tok_hist["memory"]
                ),
                "sqlite": await _exec_wire_step(
                    sql, step, before["sqlite"], tok_hist["sqlite"]
                ),
            }
            snaps = {
                "oracle": _oracle_snapshot(oracle, cols, slots),
                "memory": await _wire_snapshot(mem, cols, slots),
                "sqlite": await _wire_snapshot(sql, cols, slots),
            }
            _check_step_and_state(
                idx, step, cols, policy, outcomes, before, snaps, seen_etags
            )
            for name in ("oracle", "memory", "sqlite"):
                for col in cols:
                    tok_hist[name][col].append(snaps[name].sync_tokens[col])

        await _check_historical_sync_convergence(
            oracle, mem, sql, cols, snaps, tok_hist
        )


def _random_proppatch_step(
    rng: random.Random,
    col: str,
    slot: str,
    step_num: int,
) -> ProppatchStep:
    target_slot = rng.choice([None, slot])
    prop_name = rng.choice(DEAD_PROP_NAMES)
    roll = rng.random()
    if roll < 0.25:
        instrs: tuple[tuple[Literal["set", "remove"], str, str], ...] = (
            ("set", f"{{{NS_X}}}{prop_name}", f"v{step_num}"),
            ("set", "{DAV:}getetag", "bad"),
        )
    elif roll < 0.5:
        instrs = (
            ("remove", f"{{{NS_X}}}{prop_name}", ""),
            ("set", f"{{{NS_X}}}{prop_name}", f"v{step_num}"),
        )
    elif roll < 0.7:
        instrs = (
            ("set", f"{{{NS_X}}}{prop_name}", f"tmp{step_num}"),
            ("remove", f"{{{NS_X}}}{prop_name}", ""),
        )
    else:
        instrs = (("set", f"{{{NS_X}}}{prop_name}", f"v{step_num}"),)
    return ProppatchStep(col, target_slot, instrs)


def _generate_one_step(
    rng: random.Random,
    i: int,
    num_existing_steps: int,
    cols: tuple[str, ...],
    slots: tuple[str, ...],
) -> Step:
    op_pool = ["put", "put", "delete", "proppatch", "copy", "move", "multiget", "sync"]
    op = rng.choice(op_pool)
    col = rng.choice(cols)
    other = cols[1] if col == cols[0] else cols[0]
    slot = rng.choice(slots)
    dst_col = rng.choice(cols)
    dst_slot = rng.choice(slots)
    uid = f"uid-{rng.choice(slots)}"

    if op == "put":
        im: Literal["none", "current", "stale", "star"] = rng.choice(
            ["none", "none", "current", "stale", "star"]
        )
        inm: Literal["none", "star"] = rng.choice(["none", "none", "star"])
        return PutStep(col, slot, i, uid, if_match=im, if_none_match=inm)
    if op == "delete":
        im_del: Literal["none", "current", "stale", "star"] = rng.choice(
            ["none", "current", "stale", "star"]
        )
        return DeleteStep(col, slot, if_match=im_del)
    if op == "proppatch":
        return _random_proppatch_step(rng, col, slot, i)
    if op == "copy":
        return CopyStep(
            col, slot, dst_col, dst_slot, overwrite=rng.choice([True, False])
        )
    if op == "move":
        return MoveStep(
            col, slot, dst_col, dst_slot, overwrite=rng.choice([True, False])
        )
    if op == "multiget":
        return MultigetStep(
            col, (f"{col}{slot}", f"{col}missing.ics", f"{other}{dst_slot}")
        )
    if rng.random() < 0.15:
        return SyncStep(
            col, rng.randint(0, num_existing_steps), foreign_token_col=other
        )
    t_idx = None if rng.random() < 0.3 else rng.randint(0, num_existing_steps)
    limit = rng.choice([None, None, 1, 2])
    return SyncStep(col, t_idx, limit=limit)


def generate_random_trace(
    seed: int,
    length: int = 20,
    *,
    cols: tuple[str, ...] = ("/a/", "/b/"),
    slots: tuple[str, ...] = ("1.ics", "2.ics", "3.ics"),
) -> list[Step]:
    """Generate a deterministic randomized trace exercising all CalDAV/WebDAV operations."""
    rng = random.Random(seed)
    steps: list[Step] = []
    for i in range(1, length + 1):
        steps.append(_generate_one_step(rng, i, len(steps), cols, slots))
    return steps


async def shrink_trace(
    steps: list[Step],
    fails: Callable[[list[Step]], Awaitable[bool]],
) -> list[Step]:
    """Delta-debugging shrinker: reduce a failing trace to a minimal failing subsequence."""
    current = list(steps)
    granularity = 2
    while len(current) >= 2:
        chunk_size = max(1, len(current) // granularity)
        shrank = False
        for start in range(0, len(current), chunk_size):
            candidate = current[:start] + current[start + chunk_size :]
            if candidate and await fails(candidate):
                current = candidate
                granularity = max(2, granularity - 1)
                shrank = True
                break
        if not shrank:
            if chunk_size == 1:
                break
            granularity = min(len(current), granularity * 2)
    return current
