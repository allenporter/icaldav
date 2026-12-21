"""Clean-room pure-Python CalDAV/WebDAV reference state machine (`ReferenceCalDavOracle`).

Models collections, calendar object resources, strong ETags, dead properties,
conditional preconditions, `CALDAV:no-uid-conflict`, `PROPPATCH`, `COPY`/`MOVE`,
`calendar-multiget`, and RFC 6578 `sync-collection` directly from the RFC state
machine using an append-only revision log, parameterized by `PolicyConfig`.

Zero imports from `icaldav`, zero HTTP/XML/SQL — simplicity is its correctness proof.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from .invariant_registry import is_strong_etag
from .oracle_policy import (
    CopyDeadPropertiesMode,
    DeleteMissingIfMatchMode,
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
    }
)


@dataclass
class OracleResource:
    """In-memory representation of a calendar object resource."""

    href: str
    body: bytes
    uid: str
    etag: str
    comp_type: str = "VEVENT"
    dead_props: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class SyncLogEntry:
    """Single immutable event in a collection's append-only sync revision log."""

    rev: int
    href: str
    kind: Literal["put", "removed"]
    etag: str | None = None


@dataclass
class OracleCollection:
    """Collection state + append-only sync log."""

    href: str
    resources: dict[str, OracleResource] = field(default_factory=dict)
    dead_props: dict[str, str] = field(default_factory=dict)
    rev: int = 0
    log: list[SyncLogEntry] = field(default_factory=list)


@dataclass(frozen=True)
class OracleResponse:
    """Normalized protocol response from `ReferenceCalDavOracle`."""

    status: int
    etag: str | None = None
    body: bytes | None = None
    error_tag: str | None = None
    prop_statuses: dict[str, int] | None = None


@dataclass(frozen=True)
class SyncDeltaEntry:
    """One `<DAV:response>` item in a `sync-collection` result."""

    href: str
    status: int  # 200 (changed) or 404 (removed)
    etag: str | None = None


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
class _ParsedSyncToken:
    mode: Literal["rev", "init_page", "inc_page"]
    lo_rev: int | None
    hi_rev: int | None
    cursor: str = ""


def _parse_ascii_uint(raw: str) -> int | None:
    if not raw or not raw.isascii() or not raw.isdigit():
        return None
    return int(raw)


class ReferenceCalDavOracle:
    """Append-only-log pure-Python CalDAV/WebDAV state machine."""

    def __init__(self, policy: PolicyConfig | None = None) -> None:
        self.policy = policy or PolicyConfig()
        self._collections: dict[str, OracleCollection] = {}
        self._etag_seq: int = 0

    def _next_etag(self) -> str:
        self._etag_seq += 1
        return f'"oracle-e{self._etag_seq}"'

    @staticmethod
    def _norm_col(col: str) -> str:
        stripped = "/" + col.strip("/") + "/"
        return "/" if stripped == "//" else stripped

    @staticmethod
    def _token_for_rev(col: str, rev: int) -> str:
        return f"urn:oracle:sync:{col}:{rev}"

    @staticmethod
    def _token_for_init_page(col: str, hi_rev: int, cursor: str) -> str:
        return f"urn:oracle:sync:{col}:init:{hi_rev}:{cursor}"

    @staticmethod
    def _token_for_inc_page(col: str, lo_rev: int, hi_rev: int, cursor: str) -> str:
        return f"urn:oracle:sync:{col}:inc:{lo_rev}:{hi_rev}:{cursor}"

    def _parse_token(self, col: str, token: str) -> _ParsedSyncToken | None:
        prefix = f"urn:oracle:sync:{col}:"
        if not token.startswith(prefix):
            return None
        rest = token[len(prefix) :]
        if rest.startswith("init:"):
            parts = rest.split(":", 2)
            hi = _parse_ascii_uint(parts[1]) if len(parts) == 3 else None
            if hi is None or not parts[2]:
                return None
            return _ParsedSyncToken("init_page", None, hi, parts[2])
        if rest.startswith("inc:"):
            parts = rest.split(":", 3)
            lo = _parse_ascii_uint(parts[1]) if len(parts) == 4 else None
            hi = _parse_ascii_uint(parts[2]) if len(parts) == 4 else None
            if lo is None or hi is None or lo > hi or not parts[3]:
                return None
            return _ParsedSyncToken("inc_page", lo, hi, parts[3])
        rev = _parse_ascii_uint(rest)
        if rev is None:
            return None
        return _ParsedSyncToken("rev", rev, None)

    def current_sync_token(self, col: str) -> str:
        norm = self._norm_col(col)
        c = self._collections.get(norm)
        if c is None:
            raise KeyError(f"Unknown collection: {norm!r}")
        return self._token_for_rev(c.href, c.rev)

    def mkcalendar(self, col: str) -> OracleResponse:
        norm = self._norm_col(col)
        if norm in self._collections:
            return OracleResponse(status=405)
        self._collections[norm] = OracleCollection(href=norm)
        return OracleResponse(status=201)

    def get(self, col: str, href: str) -> OracleResponse:
        c = self._collections.get(self._norm_col(col))
        if c is None or href not in c.resources:
            return OracleResponse(status=404)
        res = c.resources[href]
        return OracleResponse(status=200, body=res.body, etag=res.etag)

    def _check_put_preconditions(
        self,
        existing: OracleResource | None,
        if_match: str | None,
        if_none_match: str | None,
    ) -> OracleResponse | None:
        if if_none_match == "*" and existing is not None:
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
        dst: OracleCollection,
        dst_href: str,
        uid: str,
        *,
        ignore_href: str | None = None,
    ) -> OracleResponse | None:
        existing = dst.resources.get(dst_href)
        if existing is not None and existing.uid != uid:
            return OracleResponse(
                status=403, error_tag="{urn:ietf:params:xml:ns:caldav}no-uid-conflict"
            )
        for href, res in dst.resources.items():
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
        comp_type: str = "VEVENT",
        if_match: str | None = None,
        if_none_match: str | None = None,
    ) -> OracleResponse:
        norm = self._norm_col(col)
        if not href.startswith(norm):
            raise ValueError(f"href {href!r} is not inside collection {norm!r}")
        c = self._collections.get(norm)
        if c is None:
            return OracleResponse(status=404)
        existing = c.resources.get(href)
        if pre := self._check_put_preconditions(existing, if_match, if_none_match):
            return pre
        if uid_err := self._check_uid_conflict(c, href, uid):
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

        dead_props = dict(existing.dead_props) if existing is not None else {}
        c.resources[href] = OracleResource(
            href=href,
            body=body,
            uid=uid,
            etag=etag,
            comp_type=comp_type,
            dead_props=dead_props,
        )
        c.rev += 1
        c.log.append(SyncLogEntry(rev=c.rev, href=href, kind="put", etag=etag))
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
        if c is None or href not in c.resources:
            if (
                if_match is not None
                and self.policy.delete_missing_if_match_mode
                == DeleteMissingIfMatchMode.RETURN_412
            ):
                return OracleResponse(status=412)
            return OracleResponse(status=404)
        existing = c.resources[href]
        if if_match is not None and if_match != "*":
            if not is_strong_etag(if_match) or if_match != existing.etag:
                return OracleResponse(status=412)
        del c.resources[href]
        c.rev += 1
        c.log.append(SyncLogEntry(rev=c.rev, href=href, kind="removed"))
        return OracleResponse(status=204)

    def _resolve_proppatch_target(
        self, col: str, href: str | None
    ) -> tuple[OracleCollection, OracleResource | None] | None:
        c = self._collections.get(self._norm_col(col))
        if c is None:
            return None
        if href is None:
            return c, None
        res = c.resources.get(href)
        return (c, res) if res is not None else None

    def proppatch(
        self,
        col: str,
        href: str | None,
        instructions: list[tuple[Literal["set", "remove"], str, str]],
    ) -> OracleResponse:
        resolved = self._resolve_proppatch_target(col, href)
        if resolved is None:
            return OracleResponse(status=404)
        c, res = resolved
        protected = [prop for _, prop, _ in instructions if prop in _PROTECTED_PROPS]
        if protected:
            statuses = {
                prop: (403 if prop in _PROTECTED_PROPS else 424)
                for _, prop, _ in instructions
            }
            return OracleResponse(status=207, prop_statuses=statuses)

        target_props = c.dead_props if res is None else res.dead_props
        for op, prop, val in instructions:
            if op == "set":
                target_props[prop] = val
            else:
                target_props.pop(prop, None)
        if (
            instructions
            and res is not None
            and self.policy.member_proppatch_etag_mode
            == MemberProppatchEtagMode.MAY_CHANGE
        ):
            res.etag = self._next_etag()
            c.rev += 1
            c.log.append(
                SyncLogEntry(rev=c.rev, href=res.href, kind="put", etag=res.etag)
            )
        return OracleResponse(
            status=207, prop_statuses={prop: 200 for _, prop, _ in instructions}
        )

    def dead_props(self, col: str, href: str | None = None) -> dict[str, str]:
        resolved = self._resolve_proppatch_target(col, href)
        if resolved is None:
            return {}
        c, res = resolved
        return dict(c.dead_props if res is None else res.dead_props)

    def _validate_copymove(
        self,
        method: Literal["COPY", "MOVE"],
        src_col: str,
        src_href: str,
        dst_col: str,
        dst_href: str,
        overwrite: bool,
    ) -> tuple[OracleCollection, OracleResource, OracleCollection] | OracleResponse:
        norm_src = self._norm_col(src_col)
        norm_dst = self._norm_col(dst_col)
        if not src_href.startswith(norm_src) or not dst_href.startswith(norm_dst):
            raise ValueError(
                f"hrefs ({src_href!r}, {dst_href!r}) must match collections ({norm_src!r}, {norm_dst!r})"
            )
        sc = self._collections.get(norm_src)
        if sc is None or src_href not in sc.resources:
            return OracleResponse(status=404)
        if src_href == dst_href:
            return OracleResponse(status=403)
        dc = self._collections.get(norm_dst)
        if dc is None:
            return OracleResponse(status=409)
        if not overwrite and dst_href in dc.resources:
            return OracleResponse(status=412)
        src_res = sc.resources[src_href]
        ignore = src_href if (method == "MOVE" and sc is dc) else None
        if uid_err := self._check_uid_conflict(
            dc, dst_href, src_res.uid, ignore_href=ignore
        ):
            return uid_err
        return sc, src_res, dc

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
        _, src_res, dc = checked
        existed = dst_href in dc.resources
        dst_props = (
            dict(src_res.dead_props)
            if self.policy.copy_dead_properties_mode == CopyDeadPropertiesMode.DUPLICATE
            else {}
        )
        new_etag = self._next_etag()
        dc.resources[dst_href] = OracleResource(
            href=dst_href,
            body=src_res.body,
            uid=src_res.uid,
            etag=new_etag,
            comp_type=src_res.comp_type,
            dead_props=dst_props,
        )
        dc.rev += 1
        dc.log.append(
            SyncLogEntry(rev=dc.rev, href=dst_href, kind="put", etag=new_etag)
        )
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
        sc, src_res, dc = checked
        existed = dst_href in dc.resources
        new_etag = self._next_etag()
        # RFC 4918 §9.9.1 & §9.9.3: wipe destination (incl. dead props) and move source dead props
        del sc.resources[src_href]
        dc.resources[dst_href] = OracleResource(
            href=dst_href,
            body=src_res.body,
            uid=src_res.uid,
            etag=new_etag,
            comp_type=src_res.comp_type,
            dead_props=dict(src_res.dead_props),
        )
        sc.rev += 1
        sc.log.append(SyncLogEntry(rev=sc.rev, href=src_href, kind="removed"))
        if dc is not sc:
            dc.rev += 1
        dc.log.append(
            SyncLogEntry(rev=dc.rev, href=dst_href, kind="put", etag=new_etag)
        )
        return OracleResponse(status=204 if existed else 201)

    def multiget(self, col: str, hrefs: list[str]) -> list[MultigetEntry] | None:
        c = self._collections.get(self._norm_col(col))
        if c is None:
            return None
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
            elif href in c.resources:
                res = c.resources[href]
                results.append(
                    MultigetEntry(href=href, status=200, body=res.body, etag=res.etag)
                )
            else:
                results.append(MultigetEntry(href=href, status=404))
        return results

    def _snapshot_entries_at(
        self, c: OracleCollection, hi_rev: int
    ) -> list[SyncDeltaEntry]:
        """Reconstruct live member set at `hi_rev` (no tombstones, for initial sync)."""
        latest: dict[str, SyncLogEntry] = {}
        for entry in c.log:
            if entry.rev <= hi_rev:
                latest[entry.href] = entry
        return [
            SyncDeltaEntry(href=h, status=200, etag=latest[h].etag)
            for h in sorted(latest)
            if latest[h].kind == "put"
        ]

    def _delta_entries_between(
        self, c: OracleCollection, lo_rev: int, hi_rev: int
    ) -> list[SyncDeltaEntry]:
        """Fold append-only log for `lo_rev < rev <= hi_rev`."""
        latest: dict[str, SyncLogEntry] = {}
        for entry in c.log:
            if lo_rev < entry.rev <= hi_rev:
                latest[entry.href] = entry
        deltas: list[SyncDeltaEntry] = []
        for href in sorted(latest):
            ev = latest[href]
            if ev.kind == "put":
                deltas.append(SyncDeltaEntry(href=href, status=200, etag=ev.etag))
            else:
                deltas.append(SyncDeltaEntry(href=href, status=404))
        return deltas

    def _resolve_sync_window(
        self, c: OracleCollection, token: str | None
    ) -> tuple[bool, int | None, int, str] | OracleSyncResult:
        if token is None or token == "":
            return True, None, c.rev, ""
        parsed = self._parse_token(c.href, token)
        if parsed is None:
            return OracleSyncResult(status=403, error_tag="{DAV:}valid-sync-token")
        if parsed.mode == "rev":
            assert parsed.lo_rev is not None
            if parsed.lo_rev > c.rev:
                return OracleSyncResult(status=403, error_tag="{DAV:}valid-sync-token")
            return False, parsed.lo_rev, c.rev, ""
        assert parsed.hi_rev is not None
        if parsed.hi_rev > c.rev:
            return OracleSyncResult(status=403, error_tag="{DAV:}valid-sync-token")
        return parsed.mode == "init_page", parsed.lo_rev, parsed.hi_rev, parsed.cursor

    def sync_collection(
        self, col: str, token: str | None = None, *, limit: int | None = None
    ) -> OracleSyncResult:
        if limit is not None and limit <= 0:
            return OracleSyncResult(status=400)
        c = self._collections.get(self._norm_col(col))
        if c is None:
            return OracleSyncResult(status=404)
        window = self._resolve_sync_window(c, token)
        if isinstance(window, OracleSyncResult):
            return window
        is_init, lo_rev, hi_rev, cursor = window

        entries = (
            self._snapshot_entries_at(c, hi_rev)
            if is_init
            else self._delta_entries_between(c, lo_rev or 0, hi_rev)
        )
        if cursor:
            entries = [e for e in entries if e.href > cursor]
        if limit is not None and len(entries) > limit:
            page = entries[:limit]
            next_tok = (
                self._token_for_init_page(c.href, hi_rev, page[-1].href)
                if is_init
                else self._token_for_inc_page(
                    c.href, lo_rev or 0, hi_rev, page[-1].href
                )
            )
            return OracleSyncResult(
                status=207, sync_token=next_tok, entries=tuple(page), truncated=True
            )
        return OracleSyncResult(
            status=207,
            sync_token=self._token_for_rev(c.href, hi_rev),
            entries=tuple(entries),
            truncated=False,
        )
