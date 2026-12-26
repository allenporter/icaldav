"""Clean-room brute-force reference evaluator for RFC 4791 §7.6 / §9.6.

Models `CALDAV:calendar-data` component/property projection, `<C:expand>`,
`<C:limit-recurrence-set>`, and `<C:limit-freebusy-set>` strictly from stdlib
primitives with zero `icaldav`, `ical`, `aiohttp`, or XML imports.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta, tzinfo
from zoneinfo import ZoneInfo

_RECURRENCE_PROPS = frozenset({"RRULE", "RDATE", "EXDATE", "EXRULE"})
_TEMPORAL_PROPS = frozenset(
    {
        "DTSTART",
        "DTEND",
        "DUE",
        "RECURRENCE-ID",
        "COMPLETED",
        "CREATED",
        "DTSTAMP",
        "LAST-MODIFIED",
    }
)
_UTC_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z$")
_DUR_RE = re.compile(
    r"^(?P<sign>[+-])?P(?:(?P<weeks>\d+)W|(?:(?P<days>\d+)D)?"
    r"(?:T(?:(?P<hours>\d+)H)?(?:(?P<minutes>\d+)M)?(?:(?P<seconds>\d+)S)?)?)$"
)
_RECURRING_COMPS = frozenset({"VEVENT", "VTODO", "VJOURNAL"})


@dataclass(frozen=True)
class IcsProp:
    """Single iCalendar property parsed verbatim without losing order or duplicates."""

    name: str
    params: tuple[tuple[str, tuple[str, ...]], ...]
    value: str

    def param_values(self, key: str) -> tuple[str, ...]:
        """Return values for parameter `key` (case-insensitive), or empty tuple."""
        upper = key.upper()
        for pname, pvals in self.params:
            if pname == upper:
                return pvals
        return ()

    def first_param(self, key: str) -> str | None:
        """Return the first value for parameter `key`, or None if absent."""
        vals = self.param_values(key)
        return vals[0] if vals else None

    def as_tree_list(self) -> list[object]:
        """Return canonical `[name, params_dict, value]` representation."""
        return [self.name, {k: list(v) for k, v in self.params}, self.value]


@dataclass(frozen=True)
class IcsComp:
    """Single iCalendar component node parsed verbatim."""

    name: str
    properties: tuple[IcsProp, ...] = ()
    components: tuple[IcsComp, ...] = ()

    def props_named(self, name: str) -> list[IcsProp]:
        """Return all direct properties matching `name` in wire order."""
        upper = name.upper()
        return [p for p in self.properties if p.name == upper]

    def first_prop(self, name: str) -> IcsProp | None:
        """Return the first direct property matching `name`, or None."""
        matches = self.props_named(name)
        return matches[0] if matches else None

    def as_tree_dict(self) -> dict[str, object]:
        """Return canonical tree dict matching `I-QUERY-012` expectations."""
        return {
            "name": self.name,
            "properties": [p.as_tree_list() for p in self.properties],
            "components": [c.as_tree_dict() for c in self.components],
        }


@dataclass(frozen=True)
class OraclePropRule:
    """Requested property rule inside `<C:comp>` (RFC 4791 §9.6.4)."""

    name: str
    novalue: bool = False


@dataclass(frozen=True)
class OracleCompRule:
    """Requested component rule inside `<C:calendar-data>` (RFC 4791 §9.6.1)."""

    name: str
    all_prop: bool = False
    props: tuple[OraclePropRule, ...] = ()
    all_comp: bool = False
    comps: tuple[OracleCompRule, ...] = ()

    @property
    def is_empty(self) -> bool:
        """Return True when the `<C:comp>` requests the entire subtree verbatim."""
        return (
            not self.all_prop
            and not self.props
            and not self.all_comp
            and not self.comps
        )


@dataclass(frozen=True)
class OracleDuration:
    """RFC 5545 §3.3.6 duration preserving nominal days/weeks separately from time units."""

    sign: int = 1
    weeks: int = 0
    days: int = 0
    seconds: int = 0

    @property
    def total_days(self) -> int:
        return self.sign * (self.weeks * 7 + self.days)

    @property
    def total_seconds_exact(self) -> int:
        return self.sign * ((self.weeks * 7 + self.days) * 86_400 + self.seconds)

    @property
    def is_positive(self) -> bool:
        return self.total_seconds_exact > 0


@dataclass(frozen=True)
class OracleTimeRange:
    """Half-open UTC window `[start, end)`."""

    start: datetime
    end: datetime


@dataclass(frozen=True)
class ExpectedInstance:
    """Canonical expanded instance produced by the brute-force reference oracle."""

    comp: str
    dtstart_utc: datetime | None
    dtend_utc: datetime | None
    summary: str
    recurrence_id_utc: datetime | None
    is_initial: bool
    is_recurring: bool
    requires_dtend: bool = False


@dataclass(frozen=True)
class _ParsedRRule:
    freq: str
    interval: int
    count: int | None
    until: date | datetime | None


@dataclass(frozen=True)
class _ScheduleEntry:
    comp: str
    uid: str
    summary: str
    dtstart: date | datetime | None
    dtend: date | datetime | None
    due: date | datetime | None
    completed: date | datetime | None
    created: date | datetime | None
    duration: OracleDuration | None
    rrule: _ParsedRRule | None
    rdates: tuple[
        tuple[date | datetime, date | datetime | None, OracleDuration | None], ...
    ]
    exdates: tuple[date | datetime, ...]
    recurrence_id: date | datetime | None
    this_and_future: bool


def _to_micros(delta: timedelta) -> int:
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


def _strip_single_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    return value


def unfold_ics_lines(ics_text: str) -> list[str]:
    """Normalize CRLF to LF and unfold RFC 5545 folded content lines."""
    out: list[str] = []
    for raw in ics_text.replace("\r\n", "\n").split("\n"):
        if not raw:
            continue
        if raw[0] in (" ", "\t") and out:
            out[-1] += raw[1:]
        else:
            out.append(raw)
    return out


def _split_unquoted(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_quotes = False
    for ch in text:
        if ch == '"':
            in_quotes = not in_quotes
            buf.append(ch)
        elif ch == sep and not in_quotes:
            parts.append("".join(buf))
            buf.clear()
        else:
            buf.append(ch)
    parts.append("".join(buf))
    return parts


def _split_head_and_value(line: str) -> tuple[str, str]:
    in_quotes = False
    for idx, ch in enumerate(line):
        if ch == '"':
            in_quotes = not in_quotes
        elif ch == ":" and not in_quotes:
            return line[:idx], line[idx + 1 :]
    raise ValueError(f"Malformed iCalendar line without unquoted colon: {line!r}")


def _parse_params(head: str) -> tuple[str, tuple[tuple[str, tuple[str, ...]], ...]]:
    segments = _split_unquoted(head, ";")
    params: list[tuple[str, tuple[str, ...]]] = []
    seen: set[str] = set()
    for seg in segments[1:]:
        pname, pval = seg.split("=", 1)
        key = pname.upper()
        if key in seen:
            raise ValueError(f"Duplicate iCalendar parameter {key!r} in {head!r}")
        seen.add(key)
        params.append(
            (key, tuple(_strip_single_quotes(v) for v in _split_unquoted(pval, ",")))
        )
    return segments[0].upper(), tuple(params)


def parse_ics_tree(ics_text: str) -> IcsComp | None:
    """Parse raw iCalendar text into an immutable clean-room component tree."""
    if not ics_text.strip():
        return None
    stack: list[tuple[str, list[IcsProp], list[IcsComp]]] = []
    root: IcsComp | None = None
    for line in unfold_ics_lines(ics_text):
        upper = line.upper()
        if upper.startswith("BEGIN:"):
            stack.append((line.split(":", 1)[1].upper(), [], []))
        elif upper.startswith("END:"):
            cname, props, comps = stack.pop()
            node = IcsComp(name=cname, properties=tuple(props), components=tuple(comps))
            if stack:
                stack[-1][2].append(node)
            else:
                root = node
        else:
            head, val = _split_head_and_value(line)
            pname, params = _parse_params(head)
            stack[-1][1].append(IcsProp(name=pname, params=params, value=val))
    if stack:
        raise ValueError(f"Unclosed iCalendar component(s): {[s[0] for s in stack]}")
    return root


def _child_comp_rule(
    stack: Sequence[OracleCompRule | None], cname: str, root_rule: OracleCompRule
) -> OracleCompRule | None:
    if not stack:
        return root_rule if cname == root_rule.name.upper() else None
    parent = stack[-1]
    if parent is None:
        return None
    matches = [c for c in parent.comps if c.name.upper() == cname]
    if not matches:
        return None
    return _merge_comp_rules(matches)


def missing_colon_novalue_lines(ics_text: str, root_rule: OracleCompRule) -> list[str]:
    """Return unfolded lines violating `novalue='yes'` trailing ':' for `root_rule`."""
    bad: list[str] = []
    stack: list[OracleCompRule | None] = []
    for line in unfold_ics_lines(ics_text):
        upper = line.upper()
        if upper.startswith("BEGIN:"):
            stack.append(
                _child_comp_rule(stack, line.split(":", 1)[1].upper(), root_rule)
            )
        elif upper.startswith("END:"):
            stack.pop()
        elif stack and stack[-1] is not None and not stack[-1].all_prop:
            merged_props = _merge_prop_rules(stack[-1].props)
            head, val = _split_head_and_value(line)
            pname = head.split(";", 1)[0].upper()
            if merged_props.get(pname) and (val != "" or not line.endswith(":")):
                bad.append(line)
    return bad


def format_utc(dt: datetime) -> str:
    """Format a timezone-aware datetime as RFC 5545 UTC DATE-TIME."""
    return dt.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


def is_valid_utc_token(value: str) -> bool:
    """Return True if `value` is a valid calendar UTC DATE-TIME token."""
    if not _UTC_RE.fullmatch(value):
        return False
    try:
        datetime.strptime(value, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    except ValueError:
        return False
    return True


def parse_duration(raw: str) -> OracleDuration:
    """Parse an RFC 5545 §3.3.6 DURATION value, rejecting empty `P`/`PT` tokens."""
    match = _DUR_RE.fullmatch(raw.strip().upper())
    if not match or not any(
        match.group(k) is not None
        for k in ("weeks", "days", "hours", "minutes", "seconds")
    ):
        raise ValueError(f"Invalid DURATION: {raw!r}")
    sign = -1 if match.group("sign") == "-" else 1
    weeks = int(match.group("weeks") or 0)
    days = int(match.group("days") or 0)
    seconds = (
        int(match.group("hours") or 0) * 3600
        + int(match.group("minutes") or 0) * 60
        + int(match.group("seconds") or 0)
    )
    return OracleDuration(sign=sign, weeks=weeks, days=days, seconds=seconds)


def _lookup_tz(tzid: str, tz_map: Mapping[str, tzinfo]) -> tzinfo:
    return tz_map[tzid] if tzid in tz_map else ZoneInfo(tzid)


def parse_temporal_value(
    raw: str,
    tzid: str | None = None,
    tz_map: Mapping[str, tzinfo] | None = None,
) -> date | datetime:
    """Parse an iCalendar DATE or DATE-TIME string, attaching UTC or TZID if present."""
    text = raw.strip()
    if "T" not in text.upper():
        return date(int(text[0:4]), int(text[4:6]), int(text[6:8]))
    is_utc = text.upper().endswith("Z")
    core = text[:-1] if is_utc else text
    tz: tzinfo | None = (
        UTC
        if is_utc
        else (_lookup_tz(tzid, tz_map or {}) if tzid is not None else None)
    )
    return datetime(
        int(core[0:4]),
        int(core[4:6]),
        int(core[6:8]),
        int(core[9:11]),
        int(core[11:13]),
        int(core[13:15]),
        tzinfo=tz,
    )


def to_utc_instant(val: date | datetime, default_tz: tzinfo) -> datetime:
    """Convert an iCalendar DATE or DATE-TIME value to UTC."""
    if isinstance(val, datetime):
        return (
            val.replace(tzinfo=default_tz).astimezone(UTC)
            if val.tzinfo is None
            else val.astimezone(UTC)
        )
    return datetime(val.year, val.month, val.day, tzinfo=default_tz).astimezone(UTC)


def add_duration_rfc5545(
    start: date | datetime,
    dur: OracleDuration,
    default_tz: tzinfo,
) -> datetime:
    """Add `dur` to `start` per RFC 5545 §3.3.6 (nominal days/weeks, exact time units)."""
    if not isinstance(start, datetime):
        target_day = start + timedelta(days=dur.total_days)
        base = datetime(
            target_day.year, target_day.month, target_day.day, tzinfo=default_tz
        )
        return base.astimezone(UTC) + timedelta(seconds=dur.sign * dur.seconds)
    if start.tzinfo is UTC:
        return start + timedelta(seconds=dur.total_seconds_exact)
    tz = start.tzinfo if start.tzinfo is not None else default_tz
    local_base = start.replace(tzinfo=tz) if start.tzinfo is None else start
    shifted_day = local_base.date() + timedelta(days=dur.total_days)
    nominal = datetime.combine(
        shifted_day, local_base.timetz().replace(tzinfo=None), tzinfo=tz
    )
    return nominal.astimezone(UTC) + timedelta(seconds=dur.sign * dur.seconds)


def _day_bounds_utc(d: date, default_tz: tzinfo) -> tuple[datetime, datetime]:
    nxt = d + timedelta(days=1)
    return (
        datetime(d.year, d.month, d.day, tzinfo=default_tz).astimezone(UTC),
        datetime(nxt.year, nxt.month, nxt.day, tzinfo=default_tz).astimezone(UTC),
    )


def _merge_prop_rules(props: Sequence[OraclePropRule]) -> dict[str, bool]:
    merged: dict[str, bool] = {}
    for prop in props:
        key = prop.name.upper()
        # If any duplicate requests the full value (novalue=False), keep the value.
        merged[key] = (merged[key] and prop.novalue) if key in merged else prop.novalue
    return merged


def _merge_comp_rules(rules: Sequence[OracleCompRule]) -> OracleCompRule:
    first = rules[0]
    if any(r.is_empty for r in rules):
        return OracleCompRule(name=first.name)
    all_prop = any(r.all_prop for r in rules)
    all_comp = any(r.all_comp for r in rules)
    prop_map = _merge_prop_rules([p for r in rules for p in r.props])
    child_buckets: dict[str, list[OracleCompRule]] = {}
    for r in rules:
        for child in r.comps:
            child_buckets.setdefault(child.name.upper(), []).append(child)
    return OracleCompRule(
        name=first.name,
        all_prop=all_prop,
        props=tuple(OraclePropRule(k, v) for k, v in prop_map.items()),
        all_comp=all_comp,
        comps=tuple(_merge_comp_rules(b) for b in child_buckets.values()),
    )


def project_calendar_tree(root: IcsComp, rule: OracleCompRule) -> IcsComp | None:
    """Apply RFC 4791 §7.6 / §9.6.1–§9.6.4 component and property projection."""
    if root.name != rule.name.upper():
        return None
    return _project_node(root, rule)


def _project_node(comp: IcsComp, rule: OracleCompRule) -> IcsComp:
    if rule.is_empty:
        return comp
    prop_map = _merge_prop_rules(rule.props)
    props = (
        comp.properties
        if rule.all_prop
        else tuple(
            IcsProp(
                name=p.name,
                params=p.params,
                value="" if prop_map[p.name] else p.value,
            )
            for p in comp.properties
            if p.name in prop_map
        )
    )
    child_buckets: dict[str, list[OracleCompRule]] = {}
    for child in rule.comps:
        child_buckets.setdefault(child.name.upper(), []).append(child)
    comp_map = {k: _merge_comp_rules(v) for k, v in child_buckets.items()}
    sub_comps = (
        comp.components
        if rule.all_comp
        else tuple(
            _project_node(child, comp_map[child.name])
            for child in comp.components
            if child.name in comp_map
        )
    )
    return IcsComp(name=comp.name, properties=props, components=sub_comps)


def _period_overlaps_strict(
    token: str,
    window: OracleTimeRange,
    default_tz: tzinfo,
) -> bool:
    start_raw, end_raw = (s.strip() for s in token.split("/", 1))
    p_start = to_utc_instant(parse_temporal_value(start_raw), default_tz)
    if window.end <= p_start:
        return False
    if end_raw.upper().startswith(("P", "+P", "-P")):
        dur = parse_duration(end_raw)
        return _to_micros(window.start - p_start) < dur.total_seconds_exact * 1_000_000
    p_end = to_utc_instant(parse_temporal_value(end_raw), default_tz)
    return window.start < p_end


def limit_freebusy_tree(
    root: IcsComp,
    window: OracleTimeRange,
    default_tz: tzinfo = UTC,
) -> IcsComp:
    """Apply RFC 4791 §9.6.7 `<C:limit-freebusy-set>` to all VFREEBUSY components."""
    out_comps: list[IcsComp] = []
    for comp in root.components:
        if comp.name != "VFREEBUSY":
            out_comps.append(comp)
            continue
        new_props: list[IcsProp] = []
        for prop in comp.properties:
            if prop.name != "FREEBUSY":
                new_props.append(prop)
                continue
            kept = [
                tok.strip()
                for tok in prop.value.split(",")
                if tok.strip() and _period_overlaps_strict(tok, window, default_tz)
            ]
            if kept:
                new_props.append(
                    IcsProp(name=prop.name, params=prop.params, value=",".join(kept))
                )
        out_comps.append(
            IcsComp(
                name=comp.name, properties=tuple(new_props), components=comp.components
            )
        )
    return IcsComp(
        name=root.name, properties=root.properties, components=tuple(out_comps)
    )


def _parse_rrule(raw: str, tz_map: Mapping[str, tzinfo]) -> _ParsedRRule:
    kv = dict(item.split("=", 1) for item in raw.split(";") if "=" in item)
    return _ParsedRRule(
        freq=kv["FREQ"].upper(),
        interval=int(kv.get("INTERVAL", "1")),
        count=int(kv["COUNT"]) if "COUNT" in kv else None,
        until=(
            parse_temporal_value(kv["UNTIL"], tz_map=tz_map) if "UNTIL" in kv else None
        ),
    )


def _parse_prop_temporal(
    comp: IcsComp,
    name: str,
    tz_map: Mapping[str, tzinfo],
) -> date | datetime | None:
    prop = comp.first_prop(name)
    if prop is None:
        return None
    return parse_temporal_value(
        prop.value, tzid=prop.first_param("TZID"), tz_map=tz_map
    )


def _parse_rdates(
    comp: IcsComp,
    tz_map: Mapping[str, tzinfo],
) -> tuple[tuple[date | datetime, date | datetime | None, OracleDuration | None], ...]:
    items: list[
        tuple[date | datetime, date | datetime | None, OracleDuration | None]
    ] = []
    for prop in comp.props_named("RDATE"):
        tzid = prop.first_param("TZID")
        val_type = (prop.first_param("VALUE") or "").upper()
        for tok in prop.value.split(","):
            if val_type != "PERIOD":
                items.append(
                    (parse_temporal_value(tok, tzid=tzid, tz_map=tz_map), None, None)
                )
                continue
            s_raw, e_raw = tok.split("/", 1)
            start_v = parse_temporal_value(s_raw, tzid=tzid, tz_map=tz_map)
            if e_raw.upper().startswith(("P", "+P", "-P")):
                items.append((start_v, None, parse_duration(e_raw)))
            else:
                items.append(
                    (
                        start_v,
                        parse_temporal_value(e_raw, tzid=tzid, tz_map=tz_map),
                        None,
                    )
                )
    return tuple(items)


def _parse_exdates(
    comp: IcsComp,
    tz_map: Mapping[str, tzinfo],
) -> tuple[date | datetime, ...]:
    return tuple(
        parse_temporal_value(tok, tzid=prop.first_param("TZID"), tz_map=tz_map)
        for prop in comp.props_named("EXDATE")
        for tok in prop.value.split(",")
    )


def _prop_value(comp: IcsComp, name: str) -> str:
    prop = comp.first_prop(name)
    return prop.value if prop is not None else ""


def _parse_schedule_entry(
    comp: IcsComp,
    tz_map: Mapping[str, tzinfo],
) -> _ScheduleEntry:
    dur_prop = comp.first_prop("DURATION")
    rrule_prop = comp.first_prop("RRULE")
    rec_prop = comp.first_prop("RECURRENCE-ID")
    range_vals = rec_prop.param_values("RANGE") if rec_prop is not None else ()
    return _ScheduleEntry(
        comp=comp.name,
        uid=_prop_value(comp, "UID"),
        summary=_prop_value(comp, "SUMMARY"),
        dtstart=_parse_prop_temporal(comp, "DTSTART", tz_map),
        dtend=_parse_prop_temporal(comp, "DTEND", tz_map),
        due=_parse_prop_temporal(comp, "DUE", tz_map),
        completed=_parse_prop_temporal(comp, "COMPLETED", tz_map),
        created=_parse_prop_temporal(comp, "CREATED", tz_map),
        duration=parse_duration(dur_prop.value) if dur_prop is not None else None,
        rrule=_parse_rrule(rrule_prop.value, tz_map)
        if rrule_prop is not None
        else None,
        rdates=_parse_rdates(comp, tz_map),
        exdates=_parse_exdates(comp, tz_map),
        recurrence_id=_parse_prop_temporal(comp, "RECURRENCE-ID", tz_map),
        this_and_future=any(v.upper() == "THISANDFUTURE" for v in range_vals),
    )


def _step_occurrence(
    start: date | datetime, freq: str, interval: int, step: int
) -> date | datetime:
    if freq not in ("DAILY", "WEEKLY"):
        raise ValueError(f"Unsupported oracle RRULE FREQ: {freq!r}")
    days = interval * step * (7 if freq == "WEEKLY" else 1)
    if isinstance(start, datetime):
        target_day = start.date() + timedelta(days=days)
        return datetime.combine(
            target_day,
            time(start.hour, start.minute, start.second),
            tzinfo=start.tzinfo,
        )
    return start + timedelta(days=days)


def _generate_rrule_starts(
    dtstart: date | datetime,
    rule: _ParsedRRule,
    default_tz: tzinfo,
    horizon_end: datetime,
) -> list[date | datetime]:
    starts: list[date | datetime] = []
    until_utc = (
        to_utc_instant(rule.until, default_tz) if rule.until is not None else None
    )
    for step in range(501):
        if rule.count is not None and len(starts) >= rule.count:
            return starts
        occ = _step_occurrence(dtstart, rule.freq, rule.interval, step)
        occ_utc = to_utc_instant(occ, default_tz)
        if until_utc is not None and occ_utc > until_utc:
            return starts
        if rule.count is None and until_utc is None and occ_utc >= horizon_end:
            return starts
        starts.append(occ)
    raise ValueError("Oracle RRULE expansion exceeded 500 steps")


def _slot_end_from_pair(
    base_start: date | datetime,
    base_end: date | datetime,
    occ_start: date | datetime,
    default_tz: tzinfo,
) -> datetime:
    if (
        not isinstance(base_start, datetime)
        and not isinstance(base_end, datetime)
        and not isinstance(occ_start, datetime)
    ):
        end_day = occ_start + timedelta(days=(base_end - base_start).days)
        return datetime(
            end_day.year, end_day.month, end_day.day, tzinfo=default_tz
        ).astimezone(UTC)
    delta = to_utc_instant(base_end, default_tz) - to_utc_instant(
        base_start, default_tz
    )
    return to_utc_instant(occ_start, default_tz) + delta


def _effective_slot_end(
    entry: _ScheduleEntry,
    occ_start: date | datetime,
    default_tz: tzinfo,
) -> tuple[datetime | None, bool]:
    if entry.duration is not None:
        return add_duration_rfc5545(occ_start, entry.duration, default_tz), False
    if entry.dtstart is not None and entry.dtend is not None:
        return (
            _slot_end_from_pair(entry.dtstart, entry.dtend, occ_start, default_tz),
            True,
        )
    if entry.dtstart is not None and entry.due is not None:
        return (
            _slot_end_from_pair(entry.dtstart, entry.due, occ_start, default_tz),
            False,
        )
    if not isinstance(occ_start, datetime) and entry.comp == "VEVENT":
        return _day_bounds_utc(occ_start, default_tz)[1], True
    if not isinstance(occ_start, datetime) and entry.comp == "VJOURNAL":
        return _day_bounds_utc(occ_start, default_tz)[1], False
    return None, False


def _event_overlaps(
    dtstart: date | datetime | None,
    dtend: date | datetime | None,
    duration: OracleDuration | None,
    window: OracleTimeRange,
    default_tz: tzinfo,
) -> bool:
    if dtstart is None:
        return False
    s_utc = to_utc_instant(dtstart, default_tz)
    if dtend is not None:
        return window.start < to_utc_instant(dtend, default_tz) and window.end > s_utc
    if duration is not None:
        if duration.is_positive:
            e_utc = add_duration_rfc5545(dtstart, duration, default_tz)
            return window.start < e_utc and window.end > s_utc
        return window.start <= s_utc < window.end
    if isinstance(dtstart, datetime):
        return window.start <= s_utc < window.end
    d_start, d_end = _day_bounds_utc(dtstart, default_tz)
    return window.start < d_end and window.end > d_start


def _todo_overlaps_undated(
    entry: _ScheduleEntry,
    window: OracleTimeRange,
    default_tz: tzinfo,
) -> bool:
    if entry.due is not None:
        due_u = to_utc_instant(entry.due, default_tz)
        return window.start < due_u and window.end >= due_u
    if entry.completed is not None and entry.created is not None:
        comp_u = to_utc_instant(entry.completed, default_tz)
        cre_u = to_utc_instant(entry.created, default_tz)
        return (window.start <= cre_u or window.start <= comp_u) and (
            window.end >= cre_u or window.end >= comp_u
        )
    if entry.completed is not None:
        return window.start <= to_utc_instant(entry.completed, default_tz) <= window.end
    if entry.created is not None:
        return window.end > to_utc_instant(entry.created, default_tz)
    return True


def _todo_overlaps(
    entry: _ScheduleEntry,
    window: OracleTimeRange,
    default_tz: tzinfo,
) -> bool:
    if entry.dtstart is None:
        return _todo_overlaps_undated(entry, window, default_tz)
    s_u = to_utc_instant(entry.dtstart, default_tz)
    if entry.duration is not None:
        e_u = add_duration_rfc5545(entry.dtstart, entry.duration, default_tz)
        return window.start <= e_u and (window.end > s_u or window.end >= e_u)
    if entry.due is not None:
        due_u = to_utc_instant(entry.due, default_tz)
        return (window.start < due_u or window.start <= s_u) and (
            window.end > s_u or window.end >= due_u
        )
    return window.start <= s_u < window.end


def _journal_overlaps(
    dtstart: date | datetime | None,
    window: OracleTimeRange,
    default_tz: tzinfo,
) -> bool:
    if dtstart is None:
        return False
    if isinstance(dtstart, datetime):
        return window.start <= to_utc_instant(dtstart, default_tz) < window.end
    d_start, d_end = _day_bounds_utc(dtstart, default_tz)
    return window.start < d_end and window.end > d_start


def _entry_overlaps(
    entry: _ScheduleEntry,
    window: OracleTimeRange,
    default_tz: tzinfo,
) -> bool:
    if entry.comp == "VEVENT":
        return _event_overlaps(
            entry.dtstart, entry.dtend, entry.duration, window, default_tz
        )
    if entry.comp == "VTODO":
        return _todo_overlaps(entry, window, default_tz)
    return _journal_overlaps(entry.dtstart, window, default_tz)


def _rdate_slot_end(
    master: _ScheduleEntry,
    r_start: date | datetime,
    r_end: date | datetime | None,
    r_dur: OracleDuration | None,
    default_tz: tzinfo,
) -> tuple[datetime | None, bool]:
    if r_end is not None:
        return to_utc_instant(r_end, default_tz), False
    if r_dur is not None:
        return add_duration_rfc5545(r_start, r_dur, default_tz), False
    return _effective_slot_end(master, r_start, default_tz)


def _master_slots(
    master: _ScheduleEntry,
    default_tz: tzinfo,
    horizon_end: datetime,
) -> list[tuple[date | datetime, datetime | None, bool]]:
    """Return non-excluded `(occ_start, end_utc, requires_dtend)` slots for `master`."""
    if master.dtstart is None:
        return []
    base_starts = (
        _generate_rrule_starts(master.dtstart, master.rrule, default_tz, horizon_end)
        if master.rrule is not None
        else [master.dtstart]
    )
    raw_slots: list[tuple[date | datetime, datetime | None, bool]] = [
        (occ, *_effective_slot_end(master, occ, default_tz)) for occ in base_starts
    ]
    raw_slots.extend(
        (r_start, *_rdate_slot_end(master, r_start, r_end, r_dur, default_tz))
        for r_start, r_end, r_dur in master.rdates
    )
    ex_utcs = {to_utc_instant(ex, default_tz) for ex in master.exdates}
    seen: set[datetime] = set()
    slots: list[tuple[date | datetime, datetime | None, bool]] = []
    for occ, exp_end, req_dtend in raw_slots:
        occ_u = to_utc_instant(occ, default_tz)
        if occ_u not in ex_utcs and occ_u not in seen:
            seen.add(occ_u)
            slots.append((occ, exp_end, req_dtend))
    slots.sort(key=lambda item: to_utc_instant(item[0], default_tz))
    return slots


def _slot_overlaps_window(
    comp_name: str,
    occ_start: date | datetime,
    end_utc: datetime | None,
    window: OracleTimeRange,
    default_tz: tzinfo,
) -> bool:
    if comp_name == "VEVENT":
        return _event_overlaps(occ_start, end_utc, None, window, default_tz)
    if comp_name == "VTODO":
        synthetic = _ScheduleEntry(
            comp="VTODO",
            uid="",
            summary="",
            dtstart=occ_start,
            dtend=None,
            due=end_utc,
            completed=None,
            created=None,
            duration=None,
            rrule=None,
            rdates=(),
            exdates=(),
            recurrence_id=None,
            this_and_future=False,
        )
        return _todo_overlaps(synthetic, window, default_tz)
    return _journal_overlaps(occ_start, window, default_tz)


def _apply_future_override_to_slot(
    occ_start: date | datetime,
    end_utc: datetime | None,
    req_dtend: bool,
    rid_u: datetime,
    future_overrides: Sequence[tuple[datetime, _ScheduleEntry]],
    default_tz: tzinfo,
) -> tuple[date | datetime, datetime | None, bool, _ScheduleEntry | None]:
    active: tuple[datetime, _ScheduleEntry] | None = None
    for anchor_u, fov in future_overrides:
        if anchor_u < rid_u:
            active = (anchor_u, fov)
    if active is None:
        return occ_start, end_utc, req_dtend, None
    anchor_u, fov = active
    assert fov.recurrence_id is not None and fov.dtstart is not None
    if (
        not isinstance(fov.recurrence_id, datetime)
        and not isinstance(fov.dtstart, datetime)
        and not isinstance(occ_start, datetime)
    ):
        shifted_start: date | datetime = occ_start + timedelta(
            days=(fov.dtstart - fov.recurrence_id).days
        )
    else:
        cur_u = to_utc_instant(fov.dtstart, default_tz)
        shifted_start = to_utc_instant(occ_start, default_tz) + (cur_u - anchor_u)
    eff_end, eff_req = _effective_slot_end(fov, shifted_start, default_tz)
    return shifted_start, eff_end, eff_req, fov


def _expand_non_recurring_group(
    group: Sequence[_ScheduleEntry],
    window: OracleTimeRange,
    default_tz: tzinfo,
) -> list[ExpectedInstance]:
    out: list[ExpectedInstance] = []
    for e in group:
        if _is_excluded_single(e, default_tz) or not _entry_overlaps(
            e, window, default_tz
        ):
            continue
        dtend_u, req_dtend = (
            _effective_slot_end(e, e.dtstart, default_tz)
            if e.dtstart is not None
            else (None, False)
        )
        out.append(
            ExpectedInstance(
                comp=e.comp,
                dtstart_utc=(
                    to_utc_instant(e.dtstart, default_tz)
                    if e.dtstart is not None
                    else None
                ),
                dtend_utc=dtend_u,
                summary=e.summary,
                recurrence_id_utc=None,
                is_initial=True,
                is_recurring=False,
                requires_dtend=req_dtend,
            )
        )
    return out


def _index_overrides(
    overrides: Sequence[_ScheduleEntry],
    default_tz: tzinfo,
) -> tuple[dict[datetime, _ScheduleEntry], list[tuple[datetime, _ScheduleEntry]]]:
    ov_by_rid: dict[datetime, _ScheduleEntry] = {}
    future_overrides: list[tuple[datetime, _ScheduleEntry]] = []
    for ov in overrides:
        assert ov.recurrence_id is not None
        rid_key = to_utc_instant(ov.recurrence_id, default_tz)
        ov_by_rid[rid_key] = ov
        if ov.this_and_future and ov.dtstart is not None:
            future_overrides.append((rid_key, ov))
    future_overrides.sort(key=lambda item: item[0])
    return ov_by_rid, future_overrides


def _expand_master_slots_oracle(
    master: _ScheduleEntry,
    initial_utc: datetime | None,
    ov_by_rid: Mapping[datetime, _ScheduleEntry],
    future_overrides: Sequence[tuple[datetime, _ScheduleEntry]],
    window: OracleTimeRange,
    default_tz: tzinfo,
) -> list[ExpectedInstance]:
    out: list[ExpectedInstance] = []
    for occ_start, end_utc, req_dtend in _master_slots(
        master, default_tz, window.end + timedelta(days=30)
    ):
        rid_u = to_utc_instant(occ_start, default_tz)
        if rid_u in ov_by_rid:
            continue
        eff_start, eff_end, eff_req, fov = _apply_future_override_to_slot(
            occ_start, end_utc, req_dtend, rid_u, future_overrides, default_tz
        )
        if _slot_overlaps_window(master.comp, eff_start, eff_end, window, default_tz):
            out.append(
                ExpectedInstance(
                    comp=master.comp,
                    dtstart_utc=to_utc_instant(eff_start, default_tz),
                    dtend_utc=eff_end,
                    summary=fov.summary if fov is not None else master.summary,
                    recurrence_id_utc=rid_u,
                    is_initial=(rid_u == initial_utc),
                    is_recurring=True,
                    requires_dtend=eff_req,
                )
            )
    return out


def _expand_group_oracle(
    group: Sequence[_ScheduleEntry],
    window: OracleTimeRange,
    default_tz: tzinfo,
) -> list[ExpectedInstance]:
    has_recur = any(
        e.rrule is not None or bool(e.rdates) or e.recurrence_id is not None
        for e in group
    )
    if not has_recur:
        return _expand_non_recurring_group(group, window, default_tz)
    masters = [e for e in group if e.recurrence_id is None]
    overrides = [e for e in group if e.recurrence_id is not None]
    master = masters[0] if masters else None
    initial_utc = (
        to_utc_instant(master.dtstart, default_tz)
        if master is not None and master.dtstart is not None
        else None
    )
    ov_by_rid, future_overrides = _index_overrides(overrides, default_tz)
    instances = (
        _expand_master_slots_oracle(
            master, initial_utc, ov_by_rid, future_overrides, window, default_tz
        )
        if master is not None
        else []
    )
    for rid_u, ov in ov_by_rid.items():
        if ov.dtstart is not None and _entry_overlaps(ov, window, default_tz):
            ov_end, ov_req = _effective_slot_end(ov, ov.dtstart, default_tz)
            instances.append(
                ExpectedInstance(
                    comp=ov.comp,
                    dtstart_utc=to_utc_instant(ov.dtstart, default_tz),
                    dtend_utc=ov_end,
                    summary=ov.summary,
                    recurrence_id_utc=rid_u,
                    is_initial=(rid_u == initial_utc),
                    is_recurring=True,
                    requires_dtend=ov_req,
                )
            )
    return instances


def _is_excluded_single(entry: _ScheduleEntry, default_tz: tzinfo) -> bool:
    if entry.dtstart is None or not entry.exdates:
        return False
    s_u = to_utc_instant(entry.dtstart, default_tz)
    return any(to_utc_instant(ex, default_tz) == s_u for ex in entry.exdates)


def expand_calendar_oracle(
    root: IcsComp,
    window: OracleTimeRange,
    *,
    default_tz: tzinfo = UTC,
    tz_map: Mapping[str, tzinfo] | None = None,
) -> list[ExpectedInstance]:
    """Expand recurring components in `root` over `[window.start, window.end)`."""
    zones = tz_map or {}
    groups: dict[tuple[str, str], list[_ScheduleEntry]] = {}
    for comp in root.components:
        if comp.name in _RECURRING_COMPS:
            entry = _parse_schedule_entry(comp, zones)
            groups.setdefault((entry.comp, entry.uid), []).append(entry)
    out: list[ExpectedInstance] = []
    for group in groups.values():
        out.extend(_expand_group_oracle(group, window, default_tz))
    return out


def _original_slot_end_for_override(
    master: _ScheduleEntry | None,
    override: _ScheduleEntry,
    orig_start: date | datetime,
    default_tz: tzinfo,
) -> datetime | None:
    if master is not None:
        orig_u = to_utc_instant(orig_start, default_tz)
        for r_start, r_end, r_dur in master.rdates:
            if to_utc_instant(r_start, default_tz) == orig_u:
                return _rdate_slot_end(master, r_start, r_end, r_dur, default_tz)[0]
        return _effective_slot_end(master, orig_start, default_tz)[0]
    return _effective_slot_end(override, orig_start, default_tz)[0]


def _this_and_future_impacts_oracle(
    master: _ScheduleEntry | None,
    override: _ScheduleEntry,
    orig_start: date | datetime,
    window: OracleTimeRange,
    default_tz: tzinfo,
) -> bool:
    orig_u = to_utc_instant(orig_start, default_tz)
    cur_u = (
        to_utc_instant(override.dtstart, default_tz)
        if override.dtstart is not None
        else orig_u
    )
    if master is None or (master.rrule is None and not master.rdates):
        return min(orig_u, cur_u) < window.end
    day_shift = (
        (override.dtstart - orig_start).days
        if not isinstance(orig_start, datetime)
        and override.dtstart is not None
        and not isinstance(override.dtstart, datetime)
        else None
    )
    shift = cur_u - orig_u
    for occ_start, orig_end_u, _ in _master_slots(
        master, default_tz, window.end + timedelta(days=30)
    ):
        if to_utc_instant(occ_start, default_tz) < orig_u:
            continue
        if _slot_overlaps_window(
            override.comp, occ_start, orig_end_u, window, default_tz
        ):
            return True
        if day_shift is not None and not isinstance(occ_start, datetime):
            shifted_start: date | datetime = occ_start + timedelta(days=day_shift)
        else:
            shifted_utc = to_utc_instant(occ_start, default_tz) + shift
            if isinstance(override.dtstart, datetime):
                shifted_start = (
                    shifted_utc.astimezone(override.dtstart.tzinfo)
                    if override.dtstart.tzinfo is not None
                    else shifted_utc.astimezone(default_tz).replace(tzinfo=None)
                )
            else:
                shifted_start = shifted_utc
        shifted_end, _ = _effective_slot_end(override, shifted_start, default_tz)
        if _slot_overlaps_window(
            override.comp, shifted_start, shifted_end, window, default_tz
        ):
            return True
    return False


def _override_impacts_window_oracle(
    master: _ScheduleEntry | None,
    override: _ScheduleEntry,
    window: OracleTimeRange,
    default_tz: tzinfo,
) -> bool:
    if _entry_overlaps(override, window, default_tz):
        return True
    assert override.recurrence_id is not None
    orig_start = override.recurrence_id
    orig_end_u = _original_slot_end_for_override(
        master, override, orig_start, default_tz
    )
    if _slot_overlaps_window(override.comp, orig_start, orig_end_u, window, default_tz):
        return True
    if override.this_and_future:
        return _this_and_future_impacts_oracle(
            master, override, orig_start, window, default_tz
        )
    return False


def _component_body_signature(
    comp: IcsComp,
) -> tuple[str, tuple[tuple[str, tuple[tuple[str, tuple[str, ...]], ...], str], ...]]:
    return (comp.name, tuple((p.name, p.params, p.value) for p in comp.properties))


def limit_recurrence_set_oracle(
    root: IcsComp,
    window: OracleTimeRange,
    *,
    default_tz: tzinfo = UTC,
    tz_map: Mapping[str, tzinfo] | None = None,
) -> tuple[bool, list[object], list[object]]:
    """Return `(has_vtimezone, kept_master_sigs, kept_override_sigs)` per RFC 4791 §9.6.6."""
    zones = tz_map or {}
    has_vtz = any(c.name == "VTIMEZONE" for c in root.components)
    recurring = [c for c in root.components if c.name in _RECURRING_COMPS]
    entries = [_parse_schedule_entry(c, zones) for c in recurring]
    masters_by_key = {(e.comp, e.uid): e for e in entries if e.recurrence_id is None}
    masters: list[object] = []
    overrides: list[object] = []
    for comp, entry in zip(recurring, entries, strict=True):
        if entry.recurrence_id is None:
            masters.append(_component_body_signature(comp))
            continue
        master = masters_by_key.get((entry.comp, entry.uid))
        if _override_impacts_window_oracle(master, entry, window, default_tz):
            overrides.append(_component_body_signature(comp))
    return has_vtz, sorted(masters, key=repr), sorted(overrides, key=repr)


def summarize_expanded_wire_tree(
    tree: IcsComp,
) -> tuple[bool, list[dict[str, object]]]:
    """Extract RFC 4791 §9.6.5 wire compliance facts from an expanded `VCALENDAR` tree."""
    has_vtz = any(c.name == "VTIMEZONE" for c in tree.components)
    items: list[dict[str, object]] = []
    for comp in tree.components:
        if comp.name == "VTIMEZONE":
            continue
        dtstart_p = comp.first_prop("DTSTART")
        dtend_p = comp.first_prop("DTEND")
        summary_p = comp.first_prop("SUMMARY")
        rec_p = comp.first_prop("RECURRENCE-ID")
        items.append(
            {
                "comp": comp.name,
                "dtstart": dtstart_p.value if dtstart_p is not None else None,
                "dtend": dtend_p.value if dtend_p is not None else None,
                "summary": summary_p.value if summary_p is not None else None,
                "recurrence_id": rec_p.value if rec_p is not None else None,
                "temporal_values": [
                    p.value for p in comp.properties if p.name in _TEMPORAL_PROPS
                ],
                "forbidden_props": [
                    p.name for p in comp.properties if p.name in _RECURRENCE_PROPS
                ],
                "has_tzid_param": any(
                    bool(p.param_values("TZID")) for p in comp.properties
                ),
                "has_range_param": any(
                    p.name == "RECURRENCE-ID" and bool(p.param_values("RANGE"))
                    for p in comp.properties
                ),
                "has_value_date_param": any(
                    p.name in _TEMPORAL_PROPS and "DATE" in p.param_values("VALUE")
                    for p in comp.properties
                ),
            }
        )
    return has_vtz, items


def extract_limit_recurrence_wire_summary(
    tree: IcsComp,
) -> tuple[bool, list[object], list[object]]:
    """Extract `(has_vtimezone, master_sigs, override_sigs)` from a wire tree."""
    has_vtz = any(c.name == "VTIMEZONE" for c in tree.components)
    masters: list[object] = []
    overrides: list[object] = []
    for comp in tree.components:
        if comp.name not in _RECURRING_COMPS:
            continue
        sig = _component_body_signature(comp)
        if comp.first_prop("RECURRENCE-ID") is None:
            masters.append(sig)
        else:
            overrides.append(sig)
    return has_vtz, sorted(masters, key=repr), sorted(overrides, key=repr)
