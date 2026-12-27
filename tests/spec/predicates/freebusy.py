"""Clean-room CalDAV `CALDAV:free-busy-query` REPORT predicates (`I-FREEBUSY-001`, `I-FREEBUSY-002`)."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    FreeBusyCoalesceMode,
    FreeBusyOpenTimeRangeMode,
    PolicyConfig,
)
from .common import InvariantPredicate

_UTC_RE = re.compile(r"^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$")
_DUR_RE = re.compile(
    r"^\+?P(?:(?P<weeks>\d+)W|(?:(?P<days>\d+)D)?(?:T(?:(?P<hours>\d+)H)?(?:(?P<minutes>\d+)M)?(?:(?P<seconds>\d+)S)?)?)$"
)
_LIMIT_ERROR = "{DAV:}number-of-matches-within-limits"
_POSTCONDITION_STATUSES = frozenset({403, 409, 507})


def _parse_utc(value: str) -> datetime | None:
    match = _UTC_RE.match(value.strip())
    if not match:
        return None
    parts = [int(p) for p in match.groups()]
    try:
        return datetime(
            parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], tzinfo=UTC
        )
    except ValueError:
        return None


def _parse_duration(value: str) -> timedelta | None:
    stripped = value.strip()
    match = _DUR_RE.match(stripped)
    if not match or stripped.lstrip("+") in {"P", "PT"}:
        return None
    if match.group("weeks") is not None:
        return timedelta(weeks=int(match.group("weeks")))
    return timedelta(
        days=int(match.group("days") or 0),
        hours=int(match.group("hours") or 0),
        minutes=int(match.group("minutes") or 0),
        seconds=int(match.group("seconds") or 0),
    )


def _unfold_ical(body: str) -> list[str]:
    normalized = body.replace("\r\n", "\n").replace("\r", "\n")
    lines: list[str] = []
    for raw in normalized.split("\n"):
        if raw.startswith((" ", "\t")) and lines:
            lines[-1] += raw[1:]
        elif raw != "":
            lines.append(raw)
    return lines


def _scan_vcalendar_body(
    body_lines: list[str],
) -> tuple[list[list[str]], list[str], list[str]]:
    stack: list[str] = []
    vfb_blocks: list[list[str]] = []
    current: list[str] | None = None
    other_components: list[str] = []
    for line in body_lines:
        upper = line.upper()
        if upper.startswith("BEGIN:"):
            comp = upper[6:]
            stack.append(comp)
            if comp == "VFREEBUSY" and len(stack) == 1:
                current = []
            else:
                other_components.append(comp)
        elif upper.startswith("END:"):
            comp = upper[4:]
            if not stack or stack[-1] != comp:
                return [], other_components, [f"Mismatched END:{comp} in VCALENDAR"]
            stack.pop()
            if comp == "VFREEBUSY" and not stack and current is not None:
                vfb_blocks.append(current)
                current = None
        elif current is not None and len(stack) == 1:
            current.append(line)
    violations = [f"Unclosed iCalendar component(s): {stack!r}"] if stack else []
    return vfb_blocks, other_components, violations


def _extract_vfreebusy_lines(body: str) -> tuple[list[str] | None, list[str]]:
    lines = _unfold_ical(body)
    if (
        not lines
        or lines[0].upper() != "BEGIN:VCALENDAR"
        or lines[-1].upper() != "END:VCALENDAR"
    ):
        return None, ["Response body must be a VCALENDAR object"]
    vfb_blocks, other_components, violations = _scan_vcalendar_body(lines[1:-1])
    if len(vfb_blocks) != 1:
        violations.append(
            f"RFC 4791 §7.10: response MUST contain exactly one VFREEBUSY component, got {len(vfb_blocks)}"
        )
    if other_components:
        violations.append(
            f"RFC 4791 §7.10: unexpected non-VFREEBUSY component(s): {other_components!r}"
        )
    return (
        vfb_blocks[0] if len(vfb_blocks) == 1 and not violations else None
    ), violations


def _parse_prop_params(head: str) -> tuple[str, dict[str, str]]:
    parts = head.split(";")
    name = parts[0].upper()
    params: dict[str, str] = {}
    for seg in parts[1:]:
        if "=" in seg:
            key, val = seg.split("=", 1)
            params[key.upper()] = val.strip().strip('"').upper()
    return name, params


def _parse_period_token(token: str) -> tuple[datetime, datetime] | None:
    if "/" not in token:
        return None
    start_raw, end_raw = token.split("/", 1)
    start_dt = _parse_utc(start_raw)
    if start_dt is None:
        return None
    if end_raw.startswith(("P", "+P")):
        dur = _parse_duration(end_raw)
        if dur is None or dur <= timedelta(0):
            return None
        return start_dt, start_dt + dur
    end_dt = _parse_utc(end_raw)
    if end_dt is None or end_dt <= start_dt:
        return None
    return start_dt, end_dt


def _parse_vfreebusy_props(
    vfb_lines: list[str],
) -> tuple[dict[str, str], list[tuple[str, datetime, datetime]], list[str]]:
    scalars: dict[str, str] = {}
    periods: list[tuple[str, datetime, datetime]] = []
    violations: list[str] = []
    for line in vfb_lines:
        if ":" not in line:
            violations.append(f"Malformed iCalendar property line: {line!r}")
            continue
        head, value = line.split(":", 1)
        name, params = _parse_prop_params(head)
        if name in {"DTSTART", "DTEND"}:
            scalars[name] = value.strip()
        elif name == "FREEBUSY":
            fbtype = params.get("FBTYPE", "BUSY")
            if fbtype == "FREE":
                violations.append(
                    "RFC 4791 §7.10: free-busy-query MUST NOT emit FBTYPE=FREE periods"
                )
            for token in value.split(","):
                parsed = _parse_period_token(token.strip())
                if parsed is None:
                    violations.append(f"Invalid FREEBUSY period {token!r}")
                else:
                    periods.append((fbtype, parsed[0], parsed[1]))
    return scalars, periods, violations


def _coalesce_intervals(
    intervals: list[tuple[datetime, datetime]],
) -> list[tuple[datetime, datetime]]:
    if not intervals:
        return []
    ordered = sorted(intervals)
    merged: list[tuple[datetime, datetime]] = [ordered[0]]
    for start, end in ordered[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged


def _check_coalesced_per_fbtype(
    fbtype: str, intervals: list[tuple[datetime, datetime]]
) -> list[str]:
    ordered = sorted(intervals)
    for idx in range(len(ordered) - 1):
        _, prev_end = ordered[idx]
        next_start, _ = ordered[idx + 1]
        if next_start <= prev_end:
            return [
                f"RFC 4791 §7.10 (COALESCE): duplicate/overlapping/adjacent {fbtype} "
                f"periods were not coalesced: {ordered[idx]!r} and {ordered[idx + 1]!r}"
            ]
    return []


def _group_by_fbtype(
    periods: list[tuple[str, datetime, datetime]],
) -> dict[str, list[tuple[datetime, datetime]]]:
    grouped: dict[str, list[tuple[datetime, datetime]]] = {}
    for fbtype, start, end in periods:
        grouped.setdefault(fbtype, []).append((start, end))
    return grouped


def _parse_expected_busy(
    raw_expected: list[dict[str, Any]],
) -> dict[str, list[tuple[datetime, datetime]]]:
    expected: dict[str, list[tuple[datetime, datetime]]] = {}
    for item in raw_expected:
        fbtype = str(item.get("fbtype", "BUSY")).upper()
        start = _parse_utc(str(item["start"]))
        end = _parse_utc(str(item["end"]))
        if start is None or end is None or end <= start:
            raise ValueError(f"Invalid expected_busy entry: {item!r}")
        expected.setdefault(fbtype, []).append((start, end))
    return {k: _coalesce_intervals(v) for k, v in expected.items()}


def _check_bounds_and_headers(
    resp: dict[str, Any], op: dict[str, Any], scalars: dict[str, str]
) -> tuple[datetime | None, datetime | None, list[str]]:
    violations: list[str] = []
    media = str(resp.get("content_type") or "").split(";", 1)[0].strip().lower()
    if media != "text/calendar":
        violations.append(
            f"RFC 4791 §7.10: free-busy-query 200 Content-Type must be text/calendar, got {resp.get('content_type')!r}"
        )
    q_start = _parse_utc(str(op["query_start"])) if op.get("query_start") else None
    q_end = _parse_utc(str(op["query_end"])) if op.get("query_end") else None
    for prop_name, expected_dt in (("DTSTART", q_start), ("DTEND", q_end)):
        raw = scalars.get(prop_name)
        if raw is None:
            continue
        parsed = _parse_utc(raw)
        if parsed is None:
            violations.append(
                f"VFREEBUSY {prop_name} must be UTC date-time, got {raw!r}"
            )
        elif expected_dt is not None and parsed != expected_dt:
            violations.append(
                f"VFREEBUSY {prop_name} {parsed.isoformat()} != query bound {expected_dt.isoformat()}"
            )
    return q_start, q_end, violations


def _check_period_constraints(
    periods: list[tuple[str, datetime, datetime]],
    q_start: datetime | None,
    q_end: datetime | None,
    op: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    violations: list[str] = []
    for fbtype, start, end in periods:
        if q_start is not None and start < q_start:
            violations.append(
                f"{fbtype} period starts before query_start: {start.isoformat()}"
            )
        if q_end is not None and end > q_end:
            violations.append(
                f"{fbtype} period ends after query_end: {end.isoformat()}"
            )
    grouped = _group_by_fbtype(periods)
    if policy.free_busy_coalesce_mode == FreeBusyCoalesceMode.COALESCE:
        for fbtype, intervals in grouped.items():
            violations.extend(_check_coalesced_per_fbtype(fbtype, intervals))
    if "expected_busy" in op:
        expected = _parse_expected_busy(op["expected_busy"])
        actual_merged = {k: _coalesce_intervals(v) for k, v in grouped.items()}
        if actual_merged != expected:
            violations.append(
                f"FREEBUSY intervals mismatch: got {actual_merged!r}, expected {expected!r}"
            )
    return violations


def _check_rollup(
    resp: dict[str, Any], op: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    if resp.get("status") != 200:
        return [
            f"RFC 4791 §7.10: successful free-busy-query must return 200, got {resp.get('status')!r}"
        ]
    body = resp.get("body")
    if not isinstance(body, str):
        raise ValueError(
            "RFC 4791 §7.10: free-busy-query response.body must be iCalendar text"
        )
    vfb_lines, violations = _extract_vfreebusy_lines(body)
    if vfb_lines is None:
        return violations
    scalars, periods, prop_violations = _parse_vfreebusy_props(vfb_lines)
    q_start, q_end, hdr_violations = _check_bounds_and_headers(resp, op, scalars)
    return [
        *violations,
        *prop_violations,
        *hdr_violations,
        *_check_period_constraints(periods, q_start, q_end, op, policy),
    ]


def _check_limit_postcondition(resp: dict[str, Any], context: str) -> list[str]:
    status = resp.get("status")
    if status not in _POSTCONDITION_STATUSES or resp.get("error_tag") != _LIMIT_ERROR:
        return [
            f"{context} requires status in {sorted(_POSTCONDITION_STATUSES)} + {_LIMIT_ERROR}, "
            f"got status={status!r}, error_tag={resp.get('error_tag')!r}"
        ]
    return []


def _check_open_time_range(
    resp: dict[str, Any], op: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    status = resp.get("status")
    if (
        policy.free_busy_open_time_range_mode
        == FreeBusyOpenTimeRangeMode.REJECT_UNBOUNDED_POSTCONDITION
    ):
        return _check_limit_postcondition(resp, "REJECT_UNBOUNDED_POSTCONDITION")
    if status == 400:
        return []
    if status in _POSTCONDITION_STATUSES:
        return _check_limit_postcondition(resp, "Open-ended free-busy-query rejection")
    if status == 200:
        return _check_rollup(resp, op, policy)
    return [f"Open-ended free-busy-query returned unexpected status {status!r}"]


def _check_error_kind(kind: str, resp: dict[str, Any]) -> list[str]:
    status = resp.get("status")
    if kind == "resource_forbidden":
        return (
            []
            if status == 403
            else [
                f"RFC 4791 §7.10: free-busy-query on calendar object resource MUST return 403, got {status!r}"
            ]
        )
    if kind == "denied_opacity":
        return (
            []
            if status == 404
            else [
                f"RFC 4791 §7.10: unauthorized free-busy-query MUST return 404 for opacity, got {status!r}"
            ]
        )
    if kind == "invalid_request":
        return (
            []
            if status == 400
            else [
                f"RFC 4791 §7.10/§9.9: invalid free-busy-query request must return 400, got {status!r}"
            ]
        )
    raise ValueError(
        f"Unknown free_busy_query_targets_and_errors operation kind: {kind!r}"
    )


def check_free_busy_query_rollup_and_bounds(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-FREEBUSY-001: RFC 4791 §7.10/§9.9/§9.11/§5.2.2 VFREEBUSY rollup and bounds."""
    op = example.operation or {}
    resp = example.response or {}
    kind = str(op.get("kind", ""))
    if kind == "rollup":
        return _check_rollup(resp, op, policy)
    if kind == "open_time_range":
        return _check_open_time_range(resp, op, policy)
    if kind == "limit_exceeded":
        return _check_limit_postcondition(resp, "RFC 4791 §7.10 limit-exceeded")
    raise ValueError(
        f"Unknown free_busy_query_rollup_and_bounds operation kind: {kind!r}"
    )


def check_free_busy_query_targets_and_errors(
    example: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-FREEBUSY-002: RFC 4791 §7.10 target restrictions, opacity, and request validation."""
    op = example.operation or {}
    resp = example.response or {}
    return _check_error_kind(str(op.get("kind", "")), resp)


FREEBUSY_PREDICATES: dict[str, InvariantPredicate] = {
    "free_busy_query_rollup_and_bounds": check_free_busy_query_rollup_and_bounds,
    "free_busy_query_targets_and_errors": check_free_busy_query_targets_and_errors,
}
