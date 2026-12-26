"""2-way lockstep differential scenario runner (`ReferenceCalDavOracle` vs `icaldav`).

Translates abstract semantic steps (`PutStep`, `DeleteStep`, `ProppatchStep`,
`CopyStep`, `MoveStep`, `MultigetStep`, `SyncStep`) into both:
1. Direct calls on `ReferenceCalDavOracle`, and
2. Real HTTP + XML requests over `CalDavWireBridge` against `icaldav`.

After EVERY step, verifies:
- 2-way step outcome equivalence (`oracle == wire`),
- Global full-state equivalence (bodies, strong ETags, dead props, UID uniqueness),
- Failed-operation world-state invariance (403/409/412/failed PROPPATCH leaves all state & tokens unchanged),
- ETag non-reuse across the entire trace, and
- Historical sync-collection convergence from every recorded token.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Literal
from xml.sax.saxutils import escape as xml_escape

from .caldav_bridge import (
    CalDavWireBridge,
    VerbatimMultiStatusEntry,
    WireResponse,
    parse_multistatus_verbatim,
)
from .invariant_registry import is_strong_etag
from .oracle_policy import ICALDAV_SERVER_POLICY, PolicyConfig, PutEtagMode
from .reference_oracle import ReferenceCalDavOracle
from .wire_helpers import (
    DAV_SYNC_TOKEN,
    ICS_HEADERS,
    NS_X,
    XML_HEADERS,
    build_sync_collection_xml,
    extract_dav_error_tag,
    extract_prop_statuses,
    make_ics,
    parse_sync_entries,
    require_http_status_code,
)

DEAD_PROP_NAMES = ("tag", "note")
_SNAPSHOT_PROPFIND_BODY = (
    f'<?xml version="1.0" encoding="utf-8"?>'
    f'<D:propfind xmlns:D="DAV:" xmlns:X="{NS_X}">'
    f"<D:prop><D:sync-token/>"
    + "".join(f"<X:{n}/>" for n in DEAD_PROP_NAMES)
    + "</D:prop></D:propfind>"
).encode()
_DEAD_PROP_TAGS = frozenset(f"{{{NS_X}}}{n}" for n in DEAD_PROP_NAMES)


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
class CalendarQueryStep:
    col: str
    comp_name: str = "VEVENT"
    summary_contains: str | None = None
    start_utc: str | None = None
    end_utc: str | None = None


@dataclass(frozen=True)
class SyncStep:
    col: str
    token_idx: int | None  # None == initial sync; int == index in recorded history
    limit: int | None = None
    foreign_token_col: str | None = None


Step = (
    PutStep
    | DeleteStep
    | ProppatchStep
    | CopyStep
    | MoveStep
    | MultigetStep
    | CalendarQueryStep
    | SyncStep
)


@dataclass(frozen=True)
class WorldSnapshot:
    """Observable full-world snapshot for one backend."""

    bodies: dict[str, bytes]
    etags: dict[str, str]
    dead_props: dict[str, dict[str, str]]
    sync_tokens: dict[str, str]


class DifferentialFailure(AssertionError):
    """Raised when 2-way equivalence or a global invariant fails on a step."""


def _make_diff_ics(uid: str, rev: int) -> bytes:
    return make_ics(uid, f"Rev-{rev}", prodid="-//DiffOracle//EN")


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
    raw_changed, raw_removed, sync_token, has_507 = parse_sync_entries(body, col)
    changed: set[str] = set()
    removed: set[str] = set()
    for href in raw_changed:
        _record_sync_href(href, changed, removed, col)
    for href in raw_removed:
        _record_sync_href(href, removed, changed, col)
    if limit is not None and len(changed) + len(removed) > limit:
        raise DifferentialFailure(
            f"Sync page on {col!r} returned {len(changed) + len(removed)} items, exceeding limit={limit}"
        )
    if not sync_token:
        raise DifferentialFailure(
            f"207 sync-collection on {col!r} missing DAV:sync-token"
        )
    return changed, removed, sync_token, has_507


async def _wire_sync_delta(
    bridge: CalDavWireBridge,
    col: str,
    token: str | None,
    limit: int | None = None,
) -> tuple[int, dict[str, object]]:
    changed: set[str] = set()
    removed: set[str] = set()
    cur_tok = token
    for _ in range(25):
        body = build_sync_collection_xml(cur_tok, limit=limit)
        resp = await bridge.request(
            "REPORT", col, headers={"Depth": "0", **XML_HEADERS}, body=body
        )
        if resp.status != 207:
            return resp.status, {
                "changed": set(),
                "removed": set(),
                "error_tag": extract_dav_error_tag(resp.body),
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


def _extract_entry_snapshot_props(
    entry: VerbatimMultiStatusEntry, col: str
) -> tuple[str | None, dict[str, str]]:
    """Extract optional sync-token (for `col`) and dead props from one PROPFIND entry."""
    token: str | None = None
    props: dict[str, str] = {}
    for ps in entry.propstats:
        if require_http_status_code(ps.status) != 200:
            continue
        for prop in ps.props:
            if prop.tag == DAV_SYNC_TOKEN and entry.href == col:
                token = prop.text
            elif prop.tag in _DEAD_PROP_TAGS:
                props[prop.tag] = prop.text
    return token, props


def _parse_collection_snapshot_propfind(
    col: str, pf: WireResponse
) -> tuple[str, dict[str, str], dict[str, dict[str, str]]]:
    """Parse one `PROPFIND Depth: 1` response into (sync_token, col_props, member_props)."""
    if pf.status != 207:
        raise DifferentialFailure(
            f"Snapshot PROPFIND Depth:1 on {col!r} returned HTTP {pf.status}"
        )
    ms = parse_multistatus_verbatim(pf.body)
    col_token: str | None = None
    col_props: dict[str, str] = {}
    member_props: dict[str, dict[str, str]] = {}
    seen_hrefs: set[str] = set()
    for entry in ms.entries:
        if entry.href is None:
            raise DifferentialFailure(
                f"Snapshot PROPFIND Depth:1 on {col!r} returned entry missing DAV:href"
            )
        if entry.href in seen_hrefs:
            raise DifferentialFailure(
                f"Snapshot PROPFIND Depth:1 on {col!r} returned duplicate href {entry.href!r}"
            )
        seen_hrefs.add(entry.href)
        token, entry_props = _extract_entry_snapshot_props(entry, col)
        if entry.href == col:
            col_token = token
            col_props = entry_props
        else:
            member_props[entry.href] = entry_props
    if not col_token:
        raise DifferentialFailure(
            f"Snapshot PROPFIND on {col!r} missing DAV:sync-token"
        )
    return col_token, col_props, member_props


async def _wire_snapshot(
    bridge: CalDavWireBridge, cols: tuple[str, ...], slots: tuple[str, ...]
) -> WorldSnapshot:
    bodies: dict[str, bytes] = {}
    etags: dict[str, str] = {}
    dead_props: dict[str, dict[str, str]] = {}
    sync_tokens: dict[str, str] = {}

    hrefs = [f"{col}{slot}" for col in cols for slot in slots]
    pf_tasks = [
        bridge.request(
            "PROPFIND",
            col,
            headers={"Depth": "1", **XML_HEADERS},
            body=_SNAPSHOT_PROPFIND_BODY,
        )
        for col in cols
    ]
    get_tasks = [bridge.request("GET", href) for href in hrefs]
    responses = await asyncio.gather(*pf_tasks, *get_tasks)

    member_dead_props: dict[str, dict[str, str]] = {}
    for col, pf in zip(cols, responses[: len(cols)], strict=True):
        col_token, col_props, col_members = _parse_collection_snapshot_propfind(col, pf)
        sync_tokens[col] = col_token
        dead_props[col] = col_props
        member_dead_props.update(col_members)

    for href, g in zip(hrefs, responses[len(cols) :], strict=True):
        if g.status != 200:
            continue
        bodies[href] = g.body
        etag = g.header("ETag")
        if not is_strong_etag(etag):
            raise DifferentialFailure(f"Non-strong ETag on GET {href}: {etag!r}")
        assert etag is not None
        etags[href] = etag
        if href not in member_dead_props:
            raise DifferentialFailure(
                f"Snapshot PROPFIND Depth:1 omitted existing resource {href!r}"
            )
        dead_props[href] = member_dead_props[href]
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
    statuses = extract_prop_statuses(r.body) if r.status == 207 else {}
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
        direct_codes = [require_http_status_code(s) for s in entry.statuses]
        propstat_codes = [require_http_status_code(ps.status) for ps in entry.propstats]
        if entry.href in by_href:
            raise DifferentialFailure(
                f"Multiget returned duplicate entry for {entry.href!r}"
            )
        if direct_codes:
            if direct_codes != [404] or propstat_codes:
                raise DifferentialFailure(
                    f"Multiget error entry for {entry.href!r} must use direct 404 only, "
                    f"got direct={direct_codes!r}, propstats={propstat_codes!r}"
                )
            by_href[entry.href] = 404
            continue
        if propstat_codes != [200]:
            raise DifferentialFailure(
                f"Multiget found entry for {entry.href!r} expected single 200 propstat, "
                f"got {propstat_codes!r}"
            )
        tags = [p.tag for p in entry.propstats[0].props]
        if tags != ["{DAV:}getetag"] or not is_strong_etag(
            entry.propstats[0].props[0].text
        ):
            raise DifferentialFailure(
                f"Multiget found entry for {entry.href!r} expected single strong DAV:getetag, got {tags!r}"
            )
        by_href[entry.href] = 200
    return r.status, {"by_href": by_href}


async def _exec_wire_calendar_query(
    bridge: CalDavWireBridge, step: CalendarQueryStep
) -> tuple[int, dict[str, object]]:
    inner_filters: list[str] = []
    if step.start_utc is not None or step.end_utc is not None:
        attrs = "".join(
            [
                f' start="{step.start_utc}"' if step.start_utc else "",
                f' end="{step.end_utc}"' if step.end_utc else "",
            ]
        )
        inner_filters.append(f"<C:time-range{attrs}/>")
    if step.summary_contains is not None:
        inner_filters.append(
            f'<C:prop-filter name="SUMMARY">'
            f"<C:text-match>{xml_escape(step.summary_contains)}</C:text-match>"
            f"</C:prop-filter>"
        )
    body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:prop><D:getetag/></D:prop>"
        '<C:filter><C:comp-filter name="VCALENDAR">'
        f'<C:comp-filter name="{step.comp_name}">'
        f"{''.join(inner_filters)}"
        "</C:comp-filter></C:comp-filter></C:filter>"
        "</C:calendar-query>"
    ).encode()
    r = await bridge.request(
        "REPORT", step.col, headers={"Depth": "1", **XML_HEADERS}, body=body
    )
    if r.status != 207:
        return r.status, {}
    ms = parse_multistatus_verbatim(r.body)
    seen: list[str] = []
    for entry in ms.entries:
        if entry.href is None:
            raise DifferentialFailure(
                f"calendar-query on {step.col!r} returned <DAV:response> without <DAV:href>"
            )
        if entry.href in seen:
            raise DifferentialFailure(
                f"calendar-query on {step.col!r} returned duplicate href {entry.href!r}"
            )
        seen.append(entry.href)
    return r.status, {"matched_hrefs": sorted(seen)}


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
        "PUT", href, headers=headers, body=_make_diff_ics(step.uid, step.body_rev)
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

    if isinstance(step, CalendarQueryStep):
        return await _exec_wire_calendar_query(bridge, step)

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
            _make_diff_ics(step.uid, step.body_rev),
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

    if isinstance(step, CalendarQueryStep):
        matched = oracle.calendar_query(
            step.col,
            comp_name=step.comp_name,
            summary_contains=step.summary_contains,
            start_utc=step.start_utc,
            end_utc=step.end_utc,
        )
        assert matched is not None
        return 207, {"matched_hrefs": matched}

    return _oracle_sync_delta(oracle, step, token_history)


def _check_outcomes_match(
    idx: int, step: Step, outcomes: dict[str, tuple[int, dict[str, object]]]
) -> None:
    o_st, o_meta = outcomes["oracle"]
    b_st, b_meta = outcomes["wire"]
    if b_st != o_st:
        raise DifferentialFailure(
            f"Step {idx} ({step}): wire status {b_st} != oracle {o_st}"
        )
    for key in (
        "prop_statuses",
        "by_href",
        "matched_hrefs",
        "changed",
        "removed",
        "error_tag",
    ):
        if key in o_meta and b_meta.get(key) != o_meta[key]:
            raise DifferentialFailure(
                f"Step {idx} ({step}): wire {key}={b_meta.get(key)!r} != oracle {o_meta[key]!r}"
            )


def _check_etag_non_reuse(
    idx: int,
    step: Step,
    after_snaps: dict[str, WorldSnapshot],
    seen_etags: dict[str, dict[str, dict[str, bytes]]],
) -> None:
    for name in ("oracle", "wire"):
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
    for name in ("oracle", "wire"):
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
    for name in ("oracle", "wire"):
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
    b_after = after_snaps["wire"]
    if b_after.bodies != o_after.bodies:
        raise DifferentialFailure(
            f"Step {idx} ({step}): wire bodies diverged from oracle"
        )
    if b_after.dead_props != o_after.dead_props:
        raise DifferentialFailure(
            f"Step {idx} ({step}): wire dead_props {b_after.dead_props!r} != oracle {o_after.dead_props!r}"
        )

    o_st, o_meta = outcomes["oracle"]
    prop_st = o_meta.get("prop_statuses")
    is_failed_pp = (
        isinstance(step, ProppatchStep)
        and isinstance(prop_st, dict)
        and any(v != 200 for v in prop_st.values())
    )
    if o_st in (403, 409, 412) or is_failed_pp:
        for name in ("oracle", "wire"):
            if after_snaps[name] != before_snaps[name]:
                raise DifferentialFailure(
                    f"Step {idx} ({step}): failed op mutated state on {name}"
                )
    _check_uid_uniqueness(idx, step, cols, after_snaps)
    _check_etag_non_reuse(idx, step, after_snaps, seen_etags)


async def _check_historical_sync_convergence(
    oracle: ReferenceCalDavOracle,
    wire: CalDavWireBridge,
    cols: tuple[str, ...],
    snaps: dict[str, WorldSnapshot],
    tok_hist: dict[str, dict[str, list[str]]],
) -> None:
    checks: list[tuple[str, int, tuple[int, dict[str, object]]]] = []
    for col in cols:
        seen_pairs: set[tuple[str, str]] = set()
        for t_idx in range(len(tok_hist["oracle"][col])):
            pair = (tok_hist["oracle"][col][t_idx], tok_hist["wire"][col][t_idx])
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            sync_step = SyncStep(col=col, token_idx=t_idx)
            o_res = _exec_oracle_step(
                oracle, sync_step, snaps["oracle"], tok_hist["oracle"]
            )
            checks.append((col, t_idx, o_res))

    wire_results = await asyncio.gather(
        *(
            _exec_wire_step(
                wire,
                SyncStep(col=col, token_idx=t_idx),
                snaps["wire"],
                tok_hist["wire"],
            )
            for col, t_idx, _ in checks
        )
    )
    for (col, t_idx, (o_st, o_meta)), (b_st, b_meta) in zip(
        checks, wire_results, strict=True
    ):
        if b_st != o_st or b_meta != o_meta:
            raise DifferentialFailure(
                f"End-of-trace sync convergence mismatch on wire {col} "
                f"from token[{t_idx}]: {b_meta!r} != oracle {o_meta!r}"
            )


async def run_differential_trace(
    steps: Sequence[Step],
    *,
    cols: tuple[str, ...] = ("/a/", "/b/"),
    slots: tuple[str, ...] = ("1.ics", "2.ics", "3.ics"),
    policy: PolicyConfig = ICALDAV_SERVER_POLICY,
    bridge_factory: Callable[[], CalDavWireBridge] | None = None,
) -> None:
    """Execute `steps` in 2-way lockstep across `ReferenceCalDavOracle` and `icaldav`."""
    oracle = ReferenceCalDavOracle(policy=policy)
    wire_ctx = (
        bridge_factory()
        if bridge_factory is not None
        else CalDavWireBridge(backend="memory")
    )
    async with wire_ctx as wire:
        for col in cols:
            assert oracle.mkcalendar(col).status == 201
            assert (await wire.request("MKCALENDAR", col)).status == 201

        snaps: dict[str, WorldSnapshot] = {
            "oracle": _oracle_snapshot(oracle, cols, slots),
            "wire": await _wire_snapshot(wire, cols, slots),
        }
        tok_hist: dict[str, dict[str, list[str]]] = {
            name: {c: [snaps[name].sync_tokens[c]] for c in cols}
            for name in ("oracle", "wire")
        }
        seen_etags: dict[str, dict[str, dict[str, bytes]]] = {
            "oracle": {},
            "wire": {},
        }

        for idx, step in enumerate(steps):
            before = dict(snaps)
            outcomes = {
                "oracle": _exec_oracle_step(
                    oracle, step, before["oracle"], tok_hist["oracle"]
                ),
                "wire": await _exec_wire_step(
                    wire, step, before["wire"], tok_hist["wire"]
                ),
            }
            snaps = {
                "oracle": _oracle_snapshot(oracle, cols, slots),
                "wire": await _wire_snapshot(wire, cols, slots),
            }
            _check_step_and_state(
                idx, step, cols, policy, outcomes, before, snaps, seen_etags
            )
            for name in ("oracle", "wire"):
                for col in cols:
                    tok_hist[name][col].append(snaps[name].sync_tokens[col])

        await _check_historical_sync_convergence(oracle, wire, cols, snaps, tok_hist)
