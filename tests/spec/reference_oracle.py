"""Clean-room pure-Python CalDAV/WebDAV reference state machine (`ReferenceCalDavOracle`).

Event-sourced semantic model: every collection's live resource state, dead properties,
and RFC 6578 `sync-collection` deltas are derived by folding a single append-only
revision log (`SyncLogEntry`), parameterized by `PolicyConfig`. Issued sync tokens
(revision and paginated continuation tokens) are stored in opaque per-collection maps
— zero string parsing, impossible to forge, guaranteed valid RFC 3986 URNs.

Zero imports from `icaldav`, zero HTTP/XML/SQL.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from .invariant_registry import is_strong_etag
from .oracle_policy import (
    CopyDeadPropertiesMode,
    IdenticalPutEtagMode,
    MemberProppatchEtagMode,
    MultigetOutOfScopeMode,
    PolicyConfig,
    PutEtagMode,
)

_PROTECTED_PROPS: frozenset[str] = frozenset(
    {
        "{DAV:}getetag",
        "{DAV:}sync-token",
        "{DAV:}resourcetype",
        "{DAV:}getlastmodified",
        "{DAV:}getcontentlength",
        "{DAV:}getcontenttype",
        "{DAV:}creationdate",
        "{DAV:}supported-report-set",
        "{urn:ietf:params:xml:ns:caldav}supported-calendar-component-set",
    }
)


@dataclass(frozen=True)
class OracleResource:
    """Immutable snapshot of a calendar object resource."""

    href: str
    body: bytes
    uid: str
    etag: str
    dead_props: tuple[tuple[str, str], ...] = ()

    def dead_props_dict(self) -> dict[str, str]:
        return dict(self.dead_props)


@dataclass(frozen=True)
class SyncLogEntry:
    """Single immutable event in a collection's append-only log."""

    rev: int
    href: str
    resource: OracleResource | None  # None == removed tombstone
    sync_visible: bool = True


@dataclass(frozen=True)
class SyncDeltaEntry:
    """One `<DAV:response>` item in a `sync-collection` result."""

    href: str
    status: int  # 200 (changed) or 404 (removed)
    etag: str | None = None


@dataclass
class OracleCollection:
    """Event-sourced collection state: single append-only log + opaque issued tokens."""

    col_id: int
    href: str
    dead_props: dict[str, str] = field(default_factory=dict)
    rev: int = 0
    log: list[SyncLogEntry] = field(default_factory=list)
    rev_tokens: dict[str, int] = field(default_factory=dict)
    page_tokens: dict[str, tuple[tuple[SyncDeltaEntry, ...], int]] = field(
        default_factory=dict
    )
    page_seq: int = 0

    def __post_init__(self) -> None:
        self.rev_tokens[f"urn:oracle:sync:c{self.col_id}:r0"] = 0

    def current_token(self) -> str:
        tok = f"urn:oracle:sync:c{self.col_id}:r{self.rev}"
        self.rev_tokens[tok] = self.rev
        return tok

    def issue_page_token(
        self, remaining: tuple[SyncDeltaEntry, ...], hi_rev: int
    ) -> str:
        self.page_seq += 1
        tok = f"urn:oracle:sync:c{self.col_id}:p{self.page_seq}"
        self.page_tokens[tok] = (remaining, hi_rev)
        return tok

    def live_resources(self, max_rev: int | None = None) -> dict[str, OracleResource]:
        """Derive live resources by folding the append-only log from first principles."""
        state: dict[str, OracleResource] = {}
        for entry in self.log:
            if max_rev is not None and entry.rev > max_rev:
                break
            if entry.resource is None:
                state.pop(entry.href, None)
            else:
                state[entry.href] = entry.resource
        return state


@dataclass(frozen=True)
class OracleResponse:
    """Normalized protocol response from `ReferenceCalDavOracle`."""

    status: int
    etag: str | None = None
    body: bytes | None = None
    error_tag: str | None = None
    prop_statuses: dict[str, int] | None = None


@dataclass(frozen=True)
class OracleSyncResult:
    """Result of `sync_collection`."""

    status: int
    sync_token: str | None = None
    entries: tuple[SyncDeltaEntry, ...] = ()
    truncated: bool = False
    error_tag: str | None = None


@dataclass(frozen=True)
class MultigetEntry:
    """One `<DAV:response>` item in a `calendar-multiget` result."""

    href: str
    status: int
    body: bytes | None = None
    etag: str | None = None


@dataclass(frozen=True)
class OraclePrincipal:
    """Clean-room RFC 3744 principal resource and direct group members."""

    principal_path: str
    display_name: str
    group_members: tuple[str, ...] = ()


@dataclass(frozen=True)
class OracleAce:
    """Clean-room RFC 3744 Access Control Entry."""

    principal: str  # principal href, "all", "authenticated", "unauthenticated", "self", or "property:{DAV:}owner"
    action: Literal["grant", "deny"]
    privileges: tuple[str, ...]
    invert: bool = False


_PRIVILEGE_CHILDREN: dict[str, tuple[str, ...]] = {
    "{DAV:}all": (
        "{DAV:}read",
        "{DAV:}write",
        "{DAV:}read-acl",
        "{DAV:}write-acl",
        "{DAV:}read-current-user-privilege-set",
        "{DAV:}unlock",
        "{urn:ietf:params:xml:ns:caldav}read-free-busy",
    ),
    "{DAV:}read": ("{urn:ietf:params:xml:ns:caldav}read-free-busy",),
    "{DAV:}write": (
        "{DAV:}write-properties",
        "{DAV:}write-content",
        "{DAV:}bind",
        "{DAV:}unbind",
    ),
}


def _expand_privileges(privs: tuple[str, ...]) -> frozenset[str]:
    """Expand aggregate RFC 3744/4791 privileges into their full leaf+aggregate closure."""
    expanded: set[str] = set()
    stack = list(privs)
    while stack:
        p = stack.pop()
        if p in expanded:
            continue
        expanded.add(p)
        stack.extend(_PRIVILEGE_CHILDREN.get(p, ()))
    return frozenset(expanded)


def _norm_principal(href: str) -> str:
    return href.rstrip("/") or "/"


def _ace_matches_principal(
    ace: OracleAce,
    caller: str | None,
    *,
    caller_groups: frozenset[str] = frozenset(),
    owner_href: str | None = None,
    resource_href: str | None = None,
) -> bool:
    norm_caller = _norm_principal(caller) if caller is not None else None
    if ace.principal == "all":
        matched = True
    elif ace.principal == "authenticated":
        matched = norm_caller is not None
    elif ace.principal == "unauthenticated":
        matched = norm_caller is None
    elif ace.principal == "self":
        norm_res = _norm_principal(resource_href) if resource_href is not None else None
        matched = (
            norm_caller is not None
            and norm_res is not None
            and (norm_res == norm_caller or norm_res in caller_groups)
        )
    elif ace.principal == "property:{DAV:}owner":
        norm_own = _norm_principal(owner_href) if owner_href is not None else None
        matched = (
            norm_caller is not None
            and norm_own is not None
            and (norm_own == norm_caller or norm_own in caller_groups)
        )
    elif ace.principal.startswith("property:"):
        # Fail closed (even under DAV:invert) for unsupported principal properties.
        return False
    else:
        norm_target = _norm_principal(ace.principal)
        matched = norm_caller is not None and (
            norm_target == norm_caller or norm_target in caller_groups
        )
    return (not matched) if ace.invert else matched


def _parse_simple_ical_components(
    body: bytes,
) -> list[tuple[str, dict[str, str]]]:
    """Naively parse top-level VCALENDAR subcomponents (ignoring nested VALARM, etc.)."""
    comps: list[tuple[str, dict[str, str]]] = []
    stack: list[str] = []
    top_props: dict[str, str] = {}
    for raw_line in body.decode("utf-8").splitlines():
        line = raw_line.strip()
        if line.startswith("BEGIN:"):
            name = line[6:].upper()
            stack.append(name)
            if len(stack) == 2 and stack[0] == "VCALENDAR":
                top_props = {}
        elif line.startswith("END:") and stack:
            name = line[4:].upper()
            if stack[-1] == name:
                if len(stack) == 2 and stack[0] == "VCALENDAR":
                    comps.append((name, top_props))
                    top_props = {}
                stack.pop()
        elif len(stack) == 2 and stack[0] == "VCALENDAR" and ":" in line:
            key, val = line.split(":", 1)
            prop_name = key.split(";", 1)[0].upper()
            top_props[prop_name] = val
    return comps


def _time_range_overlaps(
    props: dict[str, str], start_utc: str | None, end_utc: str | None
) -> bool:
    dtstart = props.get("DTSTART")
    dtend = props.get("DTEND") or dtstart
    if dtstart is None or dtend is None:
        return False
    if dtstart == dtend:
        # RFC 4791 §9.9 row 4 (zero-duration DATE-TIME VEVENT):
        # start <= DTSTART AND end > DTSTART
        return (start_utc is None or dtstart >= start_utc) and (
            end_utc is None or dtstart < end_utc
        )
    return (end_utc is None or dtstart < end_utc) and (
        start_utc is None or dtend > start_utc
    )


def _component_matches_query(
    cname: str,
    props: dict[str, str],
    target_comp: str,
    needle: str | None,
    start_utc: str | None,
    end_utc: str | None,
) -> bool:
    if cname != target_comp:
        return False
    if needle is not None and needle not in props.get("SUMMARY", "").lower():
        return False
    if start_utc is not None or end_utc is not None:
        return _time_range_overlaps(props, start_utc, end_utc)
    return True


_PURE_AGGREGATES: frozenset[str] = frozenset({"{DAV:}all", "{DAV:}write"})


def _derive_aggregate_privileges(granted: set[str]) -> frozenset[str]:
    """Derive pure aggregate privileges iff every contained child privilege is granted."""
    result = set(granted)
    changed = True
    while changed:
        changed = False
        for agg in _PURE_AGGREGATES:
            children = _PRIVILEGE_CHILDREN[agg]
            if agg not in result and all(c in result for c in children):
                result.add(agg)
                changed = True
    return frozenset(result)


def _weak_etag_matches(header_val: str, current_etag: str) -> bool:
    """RFC 9110 §8.8.3.2 weak comparison used by If-None-Match."""
    candidate = header_val.removeprefix("W/")
    return candidate == current_etag


class ReferenceCalDavOracle:
    """Event-sourced, pure-Python CalDAV/WebDAV state machine."""

    def __init__(self, policy: PolicyConfig | None = None) -> None:
        self.policy = policy or PolicyConfig()
        self._collections: dict[str, OracleCollection] = {}
        self._col_seq: int = 0
        self._etag_seq: int = 0
        self._acls: dict[str, tuple[OracleAce, ...]] = {}
        self._owner: str = "/principals/alice/"
        self._principals: dict[str, OraclePrincipal] = {}
        self._group_members: dict[str, tuple[str, ...]] = {}

    def _next_etag(self) -> str:
        self._etag_seq += 1
        return f'"oracle-e{self._etag_seq}"'

    @staticmethod
    def _norm_col(col: str) -> str:
        stripped = "/" + col.strip("/") + "/"
        return "/" if stripped == "//" else stripped

    def current_sync_token(self, col: str) -> str:
        norm = self._norm_col(col)
        c = self._collections.get(norm)
        if c is None:
            raise KeyError(f"Unknown collection: {norm!r}")
        return c.current_token()

    def mkcalendar(self, col: str) -> OracleResponse:
        norm = self._norm_col(col)
        if norm in self._collections:
            return OracleResponse(status=405)
        self._col_seq += 1
        self._collections[norm] = OracleCollection(col_id=self._col_seq, href=norm)
        return OracleResponse(status=201)

    def get(self, col: str, href: str) -> OracleResponse:
        c = self._collections.get(self._norm_col(col))
        if c is None:
            return OracleResponse(status=404)
        res = c.live_resources().get(href)
        if res is None:
            return OracleResponse(status=404)
        return OracleResponse(status=200, body=res.body, etag=res.etag)

    def _check_put_preconditions(
        self,
        existing: OracleResource | None,
        if_match: str | None,
        if_none_match: str | None,
    ) -> OracleResponse | None:
        if if_none_match is not None and existing is not None:
            if if_none_match == "*" or _weak_etag_matches(if_none_match, existing.etag):
                return OracleResponse(status=412)
        if if_match is not None:
            if existing is None:
                return OracleResponse(status=412)
            if if_match != "*" and (
                not is_strong_etag(if_match) or if_match != existing.etag
            ):
                return OracleResponse(status=412)
        return None

    def _check_uid_conflict(
        self,
        live: dict[str, OracleResource],
        dst_href: str,
        uid: str,
        *,
        ignore_href: str | None = None,
    ) -> OracleResponse | None:
        existing = live.get(dst_href)
        if existing is not None and existing.uid != uid:
            return OracleResponse(
                status=403, error_tag="{urn:ietf:params:xml:ns:caldav}no-uid-conflict"
            )
        for href, res in live.items():
            if href not in (dst_href, ignore_href) and res.uid == uid:
                return OracleResponse(
                    status=403,
                    error_tag="{urn:ietf:params:xml:ns:caldav}no-uid-conflict",
                )
        return None

    def put(
        self,
        col: str,
        href: str,
        body: bytes,
        *,
        uid: str,
        if_match: str | None = None,
        if_none_match: str | None = None,
    ) -> OracleResponse:
        norm = self._norm_col(col)
        if not href.startswith(norm):
            raise ValueError(f"href {href!r} is not inside collection {norm!r}")
        c = self._collections.get(norm)
        if c is None:
            return OracleResponse(status=404)
        live = c.live_resources()
        existing = live.get(href)
        if pre := self._check_put_preconditions(existing, if_match, if_none_match):
            return pre
        if uid_err := self._check_uid_conflict(live, href, uid):
            return uid_err

        identical = existing is not None and existing.body == body
        if (
            identical
            and existing is not None
            and self.policy.identical_put_etag_mode == IdenticalPutEtagMode.STABLE
        ):
            etag = existing.etag
        else:
            etag = self._next_etag()

        res = OracleResource(
            href=href,
            body=body,
            uid=uid,
            etag=etag,
            dead_props=existing.dead_props if existing is not None else (),
        )
        c.rev += 1
        c.log.append(SyncLogEntry(rev=c.rev, href=href, resource=res))
        c.current_token()
        returned_etag = (
            etag if self.policy.put_etag_mode == PutEtagMode.RETURN_STRONG else None
        )
        return OracleResponse(
            status=204 if existing is not None else 201, etag=returned_etag
        )

    def delete(
        self, col: str, href: str, *, if_match: str | None = None
    ) -> OracleResponse:
        c = self._collections.get(self._norm_col(col))
        existing = c.live_resources().get(href) if c is not None else None
        if c is None or existing is None:
            return OracleResponse(status=404)
        if if_match is not None and if_match != "*":
            if not is_strong_etag(if_match) or if_match != existing.etag:
                return OracleResponse(status=412)
        c.rev += 1
        c.log.append(SyncLogEntry(rev=c.rev, href=href, resource=None))
        c.current_token()
        return OracleResponse(status=204)

    def _apply_prop_instructions(
        self,
        props: dict[str, str],
        instructions: list[tuple[Literal["set", "remove"], str, str]],
    ) -> dict[str, str]:
        updated = dict(props)
        for op, prop, val in instructions:
            if op == "set":
                updated[prop] = val
            else:
                updated.pop(prop, None)
        return updated

    def proppatch(
        self,
        col: str,
        href: str | None,
        instructions: list[tuple[Literal["set", "remove"], str, str]],
    ) -> OracleResponse:
        c = self._collections.get(self._norm_col(col))
        if c is None:
            return OracleResponse(status=404)
        res = c.live_resources().get(href) if href is not None else None
        if href is not None and res is None:
            return OracleResponse(status=404)

        if any(prop in _PROTECTED_PROPS for _, prop, _ in instructions):
            statuses = {
                prop: (403 if prop in _PROTECTED_PROPS else 424)
                for _, prop, _ in instructions
            }
            return OracleResponse(status=207, prop_statuses=statuses)

        if res is None:
            c.dead_props = self._apply_prop_instructions(c.dead_props, instructions)
        elif instructions:
            new_props = tuple(
                sorted(
                    self._apply_prop_instructions(
                        res.dead_props_dict(), instructions
                    ).items()
                )
            )
            rotate = (
                self.policy.member_proppatch_etag_mode
                == MemberProppatchEtagMode.MAY_CHANGE
            )
            new_etag = self._next_etag() if rotate else res.etag
            updated_res = OracleResource(
                href=res.href,
                body=res.body,
                uid=res.uid,
                etag=new_etag,
                dead_props=new_props,
            )
            if rotate:
                c.rev += 1
                c.log.append(
                    SyncLogEntry(
                        rev=c.rev,
                        href=res.href,
                        resource=updated_res,
                        sync_visible=True,
                    )
                )
                c.current_token()
            else:
                c.log.append(
                    SyncLogEntry(
                        rev=c.rev,
                        href=res.href,
                        resource=updated_res,
                        sync_visible=False,
                    )
                )
        return OracleResponse(
            status=207, prop_statuses={prop: 200 for _, prop, _ in instructions}
        )

    def dead_props(self, col: str, href: str | None = None) -> dict[str, str]:
        c = self._collections.get(self._norm_col(col))
        if c is None:
            return {}
        if href is None:
            return dict(c.dead_props)
        res = c.live_resources().get(href)
        return res.dead_props_dict() if res is not None else {}

    def _validate_copymove(
        self,
        method: Literal["COPY", "MOVE"],
        src_col: str,
        src_href: str,
        dst_col: str,
        dst_href: str,
        overwrite: bool,
    ) -> (
        tuple[OracleCollection, OracleResource, OracleCollection, bool] | OracleResponse
    ):
        norm_src = self._norm_col(src_col)
        norm_dst = self._norm_col(dst_col)
        if not src_href.startswith(norm_src) or not dst_href.startswith(norm_dst):
            raise ValueError(
                f"hrefs ({src_href!r}, {dst_href!r}) must match collections ({norm_src!r}, {norm_dst!r})"
            )
        sc = self._collections.get(norm_src)
        src_res = sc.live_resources().get(src_href) if sc is not None else None
        if sc is None or src_res is None:
            return OracleResponse(status=404)
        if src_href == dst_href:
            return OracleResponse(status=403)
        dc = self._collections.get(norm_dst)
        if dc is None:
            return OracleResponse(status=409)
        dst_live = dc.live_resources()
        existed = dst_href in dst_live
        if not overwrite and existed:
            return OracleResponse(status=412)
        ignore = src_href if (method == "MOVE" and sc is dc) else None
        if uid_err := self._check_uid_conflict(
            dst_live, dst_href, src_res.uid, ignore_href=ignore
        ):
            return uid_err
        return sc, src_res, dc, existed

    def copy(
        self,
        src_col: str,
        src_href: str,
        dst_col: str,
        dst_href: str,
        *,
        overwrite: bool = True,
    ) -> OracleResponse:
        checked = self._validate_copymove(
            "COPY", src_col, src_href, dst_col, dst_href, overwrite
        )
        if isinstance(checked, OracleResponse):
            return checked
        _, src_res, dc, existed = checked
        dst_props = (
            src_res.dead_props
            if self.policy.copy_dead_properties_mode == CopyDeadPropertiesMode.DUPLICATE
            else ()
        )
        dst_res = OracleResource(
            href=dst_href,
            body=src_res.body,
            uid=src_res.uid,
            etag=self._next_etag(),
            dead_props=dst_props,
        )
        dc.rev += 1
        dc.log.append(SyncLogEntry(rev=dc.rev, href=dst_href, resource=dst_res))
        dc.current_token()
        return OracleResponse(status=204 if existed else 201)

    def move(
        self,
        src_col: str,
        src_href: str,
        dst_col: str,
        dst_href: str,
        *,
        overwrite: bool = True,
    ) -> OracleResponse:
        checked = self._validate_copymove(
            "MOVE", src_col, src_href, dst_col, dst_href, overwrite
        )
        if isinstance(checked, OracleResponse):
            return checked
        sc, src_res, dc, existed = checked
        dst_res = OracleResource(
            href=dst_href,
            body=src_res.body,
            uid=src_res.uid,
            etag=self._next_etag(),
            dead_props=src_res.dead_props,
        )
        sc.rev += 1
        sc.log.append(SyncLogEntry(rev=sc.rev, href=src_href, resource=None))
        sc.current_token()
        if dc is not sc:
            dc.rev += 1
        dc.log.append(SyncLogEntry(rev=dc.rev, href=dst_href, resource=dst_res))
        dc.current_token()
        return OracleResponse(status=204 if existed else 201)

    def multiget(self, col: str, hrefs: list[str]) -> list[MultigetEntry] | None:
        c = self._collections.get(self._norm_col(col))
        if c is None:
            return None
        live = c.live_resources()
        out_status = (
            404
            if self.policy.multiget_out_of_scope_mode
            == MultigetOutOfScopeMode.RETURN_404
            else 403
        )
        results: list[MultigetEntry] = []
        for href in dict.fromkeys(hrefs):
            if not href.startswith(c.href):
                results.append(MultigetEntry(href=href, status=out_status))
            elif (res := live.get(href)) is not None:
                results.append(
                    MultigetEntry(href=href, status=200, body=res.body, etag=res.etag)
                )
            else:
                results.append(MultigetEntry(href=href, status=404))
        return results

    def _delta_entries_since(
        self, c: OracleCollection, since_rev: int
    ) -> tuple[SyncDeltaEntry, ...]:
        """Fold append-only log for `entry.rev > since_rev` (sync-visible entries only)."""
        latest: dict[str, OracleResource | None] = {}
        for entry in c.log:
            if entry.rev > since_rev and entry.sync_visible:
                latest[entry.href] = entry.resource
        return tuple(
            SyncDeltaEntry(href=h, status=200, etag=res.etag)
            if (res := latest[h]) is not None
            else SyncDeltaEntry(href=h, status=404)
            for h in sorted(latest)
        )

    def sync_collection(
        self, col: str, token: str | None = None, *, limit: int | None = None
    ) -> OracleSyncResult:
        if limit is not None and limit <= 0:
            return OracleSyncResult(status=400)
        c = self._collections.get(self._norm_col(col))
        if c is None:
            return OracleSyncResult(status=404)

        if token is None or token == "":
            hi_rev = c.rev
            entries = tuple(
                SyncDeltaEntry(href=h, status=200, etag=res.etag)
                for h, res in sorted(c.live_resources(hi_rev).items())
            )
        elif token in c.page_tokens:
            entries, hi_rev = c.page_tokens[token]
        elif token in c.rev_tokens:
            hi_rev = c.rev
            entries = self._delta_entries_since(c, c.rev_tokens[token])
        else:
            return OracleSyncResult(status=403, error_tag="{DAV:}valid-sync-token")

        if limit is not None and len(entries) > limit:
            page = entries[:limit]
            next_tok = c.issue_page_token(entries[limit:], hi_rev)
            return OracleSyncResult(
                status=207, sync_token=next_tok, entries=page, truncated=True
            )
        return OracleSyncResult(
            status=207,
            sync_token=f"urn:oracle:sync:c{c.col_id}:r{hi_rev}",
            entries=entries,
            truncated=False,
        )

    def calendar_query(
        self,
        col: str,
        *,
        comp_name: str = "VEVENT",
        summary_contains: str | None = None,
        start_utc: str | None = None,
        end_utc: str | None = None,
    ) -> list[str] | None:
        """Naive O(N) RFC 4791 §7.8 calendar-query evaluator over live collection resources."""
        c = self._collections.get(self._norm_col(col))
        if c is None:
            return None
        target_comp = comp_name.upper()
        needle = summary_contains.lower() if summary_contains is not None else None
        return [
            href
            for href, res in sorted(c.live_resources().items())
            if any(
                _component_matches_query(
                    cname, props, target_comp, needle, start_utc, end_utc
                )
                for cname, props in _parse_simple_ical_components(res.body)
            )
        ]

    def set_principals(self, principals: tuple[OraclePrincipal, ...]) -> None:
        """Register principal resources and their direct group-member edges."""
        self._principals = {
            f"{_norm_principal(p.principal_path)}/": p for p in principals
        }
        self._group_members = {
            _norm_principal(p.principal_path): tuple(
                _norm_principal(m) for m in p.group_members
            )
            for p in principals
        }

    def principal_display_name(self, principal_href: str) -> str | None:
        """Return registered display name for `principal_href`, if known."""
        p = self._principals.get(f"{_norm_principal(principal_href)}/")
        return p.display_name if p is not None else None

    def set_owner(self, owner_href: str) -> None:
        """Set the default owner principal href used by ACL and owner-match evaluation."""
        self._owner = owner_href

    def _group_closure(self, caller: str) -> frozenset[str]:
        """Compute transitive enclosing groups via cycle-safe BFS (excluding `caller`)."""
        norm_caller = _norm_principal(caller)
        reverse_edges: dict[str, list[str]] = {}
        for group, members in self._group_members.items():
            for member in members:
                reverse_edges.setdefault(member, []).append(group)
        visited: set[str] = set()
        queue = list(reverse_edges.get(norm_caller, ()))
        while queue:
            current = queue.pop(0)
            if current in visited:
                continue
            visited.add(current)
            queue.extend(reverse_edges.get(current, ()))
        return frozenset(visited)

    def direct_group_members(self, group_href: str) -> set[str]:
        """Return direct `DAV:group-member-set` hrefs for `group_href`."""
        p = self._principals.get(group_href)
        return set(p.group_members) if p is not None else set()

    def direct_group_membership(self, principal_href: str) -> set[str]:
        """Return direct `DAV:group-membership` hrefs containing `principal_href`."""
        norm = _norm_principal(principal_href)
        return {
            p.principal_path
            for p in self._principals.values()
            if norm in {_norm_principal(m) for m in p.group_members}
        }

    def set_acl(self, target: str, aces: tuple[OracleAce, ...]) -> None:
        """Replace mutable ACEs on a collection or resource href."""
        self._acls[target] = aces

    def _effective_aces(self, target: str) -> tuple[OracleAce, ...]:
        return self._acls.get(
            target,
            (
                OracleAce(
                    principal=self._owner,
                    action="grant",
                    privileges=("{DAV:}all",),
                ),
            ),
        )

    def effective_privileges(
        self, target: str, caller: str | None, *, owner_href: str | None = None
    ) -> frozenset[str]:
        """Evaluate RFC 3744 §6 first-match-wins effective privileges for `caller` on `target`."""
        aces = self._effective_aces(target)
        caller_groups = (
            self._group_closure(caller) if caller is not None else frozenset()
        )
        eff_owner = owner_href if owner_href is not None else self._owner
        granted: set[str] = set()
        denied: set[str] = set()
        for ace in aces:
            if not _ace_matches_principal(
                ace,
                caller,
                caller_groups=caller_groups,
                owner_href=eff_owner,
                resource_href=target,
            ):
                continue
            # Evaluate non-pure-aggregate privileges first-match-wins per RFC 3744 §6
            for priv in _expand_privileges(ace.privileges):
                if priv in _PURE_AGGREGATES or priv in granted or priv in denied:
                    continue
                (granted if ace.action == "grant" else denied).add(priv)
        # RFC 3744 §3.12: a parent privilege cannot be held if a contained child is denied
        if "{urn:ietf:params:xml:ns:caldav}read-free-busy" in denied:
            granted.discard("{DAV:}read")
        return _derive_aggregate_privileges(granted)

    def has_privilege(self, target: str, caller: str | None, privilege: str) -> bool:
        """Return True iff `caller` holds `privilege` on `target`."""
        return privilege in self.effective_privileges(target, caller)

    def _ace_principal_href(self, ace: OracleAce) -> str | None:
        if ace.principal in ("all", "authenticated", "unauthenticated", "self"):
            return None
        if ace.principal == "property:{DAV:}owner":
            raw_href = self._owner
        elif ace.principal.startswith("property:"):
            return None
        else:
            raw_href = ace.principal
        return f"{_norm_principal(raw_href)}/"

    def acl_principal_prop_set(
        self, target: str, caller: str | None
    ) -> tuple[int, dict[str, int]]:
        """Evaluate RFC 3744 §9.2 `DAV:acl-principal-prop-set` `{principal_href: 200|403|404}`."""
        if not self.has_privilege(target, caller, "{DAV:}read") or not (
            self.has_privilege(target, caller, "{DAV:}read-acl")
        ):
            return 403, {}
        results: dict[str, int] = {}
        for ace in self._effective_aces(target):
            p_href = self._ace_principal_href(ace)
            if p_href is None or p_href in results:
                continue
            if not self.has_privilege(p_href, caller, "{DAV:}read"):
                results[p_href] = 403
            elif p_href not in self._principals:
                results[p_href] = 404
            else:
                results[p_href] = 200
        return 207, results

    def _principal_match_owner(
        self, norm_root: str, caller: str, store_hrefs: tuple[str, ...]
    ) -> tuple[str, ...]:
        caller_groups = self._group_closure(caller)
        norm_owner = _norm_principal(self._owner)
        if norm_owner != _norm_principal(caller) and norm_owner not in caller_groups:
            return ()
        prefix = "/" if norm_root == "/" else f"{norm_root}/"
        matched: list[str] = []
        if norm_root in ("/", "/principals"):
            matched.extend(
                p_href
                for p_href in sorted(self._principals)
                if _norm_principal(p_href).startswith(prefix)
                and self.has_privilege(p_href, caller, "{DAV:}read")
            )
        if norm_root != "/principals" and not norm_root.startswith("/principals/"):
            matched.extend(
                href
                for href in sorted(store_hrefs)
                if href.startswith(prefix)
                and self.has_privilege(href, caller, "{DAV:}read")
            )
        return tuple(matched)

    def principal_match(
        self,
        root: str,
        *,
        self_match: bool,
        caller: str | None,
        store_hrefs: tuple[str, ...] = (),
    ) -> tuple[int, tuple[str, ...]]:
        """Evaluate RFC 3744 §9.3 `DAV:principal-match` (`self` or `DAV:owner`) hrefs."""
        if not self.has_privilege(root, caller, "{DAV:}read"):
            return 403, ()
        if caller is None:
            return 207, ()
        norm_root = _norm_principal(root)
        if not self_match:
            return 207, self._principal_match_owner(norm_root, caller, store_hrefs)
        caller_groups = self._group_closure(caller)
        norm_caller = _norm_principal(caller)
        prefix = "/" if norm_root == "/" else f"{norm_root}/"
        return (
            207,
            tuple(
                p_href
                for p_href in sorted(self._principals)
                if _norm_principal(p_href).startswith(prefix)
                and (
                    _norm_principal(p_href) == norm_caller
                    or _norm_principal(p_href) in caller_groups
                )
                and self.has_privilege(p_href, caller, "{DAV:}read")
            ),
        )

    def principal_property_search(
        self,
        root: str,
        displayname_terms: tuple[str, ...],
        *,
        apply_to_pcs: bool,
        caller: str | None,
    ) -> tuple[int, tuple[str, ...]]:
        """Evaluate RFC 3744 §9.4 `DAV:principal-property-search` on `DAV:displayname`."""
        if not self.has_privilege(root, caller, "{DAV:}read"):
            return 403, ()
        if apply_to_pcs and not self.has_privilege(
            "/principals/", caller, "{DAV:}read"
        ):
            return 403, ()
        terms = [t.strip().casefold() for t in displayname_terms]
        if not terms or any(not t for t in terms):
            return 207, ()
        scope = "/principals/" if apply_to_pcs else root
        norm_scope = _norm_principal(scope)
        prefix = "/" if norm_scope == "/" else f"{norm_scope}/"
        matched: list[str] = []
        for p_href, principal in sorted(self._principals.items()):
            if not _norm_principal(p_href).startswith(prefix):
                continue
            folded = principal.display_name.casefold()
            if all(term in folded for term in terms) and self.has_privilege(
                p_href, caller, "{DAV:}read"
            ):
                matched.append(p_href)
        return 207, tuple(matched)
