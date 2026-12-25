"""RFC 4918 §10.4 WebDAV `If` conditional request header parser and evaluator."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from icaldav.webdav.engine.lock import is_valid_absolute_uri

_OWS = " \t\r\n"
_TOKEN_RE = re.compile(
    r"""
    (?P<tag><[^\s<>"]+>)
  | (?P<lparen>\()
  | (?P<rparen>\))
  | (?P<not>(?i:Not))(?=[\s<\[])
  | (?P<etag>\[(?:W/)?"[^"]*"\])
    """,
    re.VERBOSE,
)


@dataclass(frozen=True)
class IfCondition:
    """Single negated or positive condition inside an `If` header list."""

    negated: bool
    kind: Literal["token", "etag"]
    value: str


@dataclass(frozen=True)
class IfClause:
    """One `No-tag-list` or `Tagged-list` clause from an `If` header."""

    resource_tag: str | None
    lists: tuple[tuple[IfCondition, ...], ...]


@dataclass(frozen=True)
class ParsedIfHeader:
    """Parsed `If` header clauses and all state tokens submitted anywhere in it."""

    clauses: tuple[IfClause, ...]
    submitted_tokens: frozenset[str]


@dataclass(frozen=True)
class ResourceState:
    """Observed existence, HTTP ETag, and active state tokens for one resource URI."""

    exists: bool
    etag: str | None
    state_tokens: frozenset[str]


def _is_etagc(ch: str) -> bool:
    """Return True iff `ch` is a valid RFC 9110 §8.8.3 `etagc` character."""
    code = ord(ch)
    return code == 0x21 or 0x23 <= code <= 0x7E or 0x80 <= code <= 0xFF


def _is_strong_etag(value: str) -> bool:
    """Return True iff `value` is a syntactically valid strong quoted ETag."""
    return (
        len(value) >= 2
        and value[0] == '"'
        and value[-1] == '"'
        and all(_is_etagc(ch) for ch in value[1:-1])
    )


def _is_weak_etag(value: str) -> bool:
    """Return True iff `value` is a syntactically valid weak ETag (`W/"..."`)."""
    return value.startswith("W/") and _is_strong_etag(value[2:])


def _parse_condition(
    tokens: Sequence[tuple[str, str]], pos: int
) -> tuple[IfCondition, int]:
    """Parse `Condition = ["Not"] (State-token | "[" entity-tag "]")`."""
    negated = False
    if tokens[pos][0] == "not":
        negated = True
        pos += 1
    if pos >= len(tokens):
        raise ValueError("Incomplete condition in If header")
    kind, raw = tokens[pos]
    inner = raw[1:-1]
    if kind == "tag":
        if not is_valid_absolute_uri(inner):
            raise ValueError(f"Invalid state token URI in If header: {inner!r}")
        return IfCondition(negated, "token", inner), pos + 1
    if kind == "etag":
        if not (_is_strong_etag(inner) or _is_weak_etag(inner)):
            raise ValueError(f"Invalid entity-tag in If header: {inner!r}")
        return IfCondition(negated, "etag", inner), pos + 1
    raise ValueError(f"Unexpected token in If header condition: {raw!r}")


def _parse_list(
    tokens: Sequence[tuple[str, str]], pos: int
) -> tuple[tuple[IfCondition, ...], int]:
    """Parse `List = "(" 1*Condition ")"` starting at `(`."""
    if pos >= len(tokens) or tokens[pos][0] != "lparen":
        raise ValueError("Expected '(' in If header")
    pos += 1
    conditions: list[IfCondition] = []
    while pos < len(tokens) and tokens[pos][0] != "rparen":
        cond, pos = _parse_condition(tokens, pos)
        conditions.append(cond)
    if not conditions or pos >= len(tokens) or tokens[pos][0] != "rparen":
        raise ValueError("Malformed or empty condition list in If header")
    return tuple(conditions), pos + 1


def _parse_clause(
    tokens: Sequence[tuple[str, str]], pos: int, *, tagged: bool
) -> tuple[IfClause, set[str], int]:
    """Parse one `Tagged-list` or `No-tag-list` clause starting at `pos`."""
    resource_tag: str | None = None
    if tagged:
        if tokens[pos][0] != "tag":
            raise ValueError("Cannot mix tagged and untagged lists in If header")
        resource_tag = tokens[pos][1][1:-1]
        pos += 1
    elif tokens[pos][0] == "tag":
        raise ValueError("Cannot mix untagged and tagged lists in If header")

    lists: list[tuple[IfCondition, ...]] = []
    submitted: set[str] = set()
    while pos < len(tokens) and tokens[pos][0] == "lparen":
        cond_list, pos = _parse_list(tokens, pos)
        lists.append(cond_list)
        submitted.update(c.value for c in cond_list if c.kind == "token")
        if not tagged:
            break
    if not lists:
        raise ValueError("Tagged If header clause requires at least one list")
    return IfClause(resource_tag, tuple(lists)), submitted, pos


def _tokenize_if_header(header: str) -> list[tuple[str, str]]:
    """Tokenize an `If` header in linear time using anchored matching."""
    tokens: list[tuple[str, str]] = []
    pos = 0
    length = len(header)
    while pos < length:
        while pos < length and header[pos] in _OWS:
            pos += 1
        if pos >= length:
            break
        match = _TOKEN_RE.match(header, pos)
        if match is None or match.lastgroup is None:
            raise ValueError("Invalid syntax in If header")
        tokens.append((match.lastgroup, match.group(match.lastgroup)))
        pos = match.end()
    return tokens


def parse_if_header(raw_headers: Sequence[str]) -> ParsedIfHeader | None:
    """Parse RFC 4918 §10.4.2 `If` request header values.

    Returns `None` when no `If` header is present. Raises `ValueError` for
    duplicate, empty, mixed tagged/untagged, or syntactically invalid headers.
    """
    if not raw_headers:
        return None
    if len(raw_headers) > 1:
        raise ValueError("Duplicate If headers are not permitted")
    tokens = _tokenize_if_header(raw_headers[0])
    if not tokens:
        raise ValueError("Empty If header")

    tagged = tokens[0][0] == "tag"
    clauses: list[IfClause] = []
    submitted: set[str] = set()
    pos = 0
    while pos < len(tokens):
        clause, clause_tokens, pos = _parse_clause(tokens, pos, tagged=tagged)
        clauses.append(clause)
        submitted.update(clause_tokens)
    return ParsedIfHeader(tuple(clauses), frozenset(submitted))


def _eval_condition(cond: IfCondition, state: ResourceState) -> bool:
    """Evaluate one `IfCondition` using strong ETag comparison (RFC 4918 §10.4.4)."""
    if not state.exists:
        # Unmapped URLs behave as existing resources with neither ETags nor state tokens.
        matched = False
    elif cond.kind == "token":
        matched = cond.value in state.state_tokens
    else:
        matched = (
            state.etag is not None
            and _is_strong_etag(cond.value)
            and _is_strong_etag(state.etag)
            and cond.value == state.etag
        )
    return (not matched) if cond.negated else matched


def evaluate_if_header(
    parsed: ParsedIfHeader,
    request_path: str,
    tag_paths: Mapping[str, str],
    states: Mapping[str, ResourceState],
) -> bool:
    """Evaluate a parsed `If` header (AND inside each list, OR across lists/clauses)."""
    unmapped = ResourceState(exists=False, etag=None, state_tokens=frozenset())
    for clause in parsed.clauses:
        target = (
            tag_paths[clause.resource_tag]
            if clause.resource_tag is not None
            else request_path
        )
        state = states.get(target, unmapped)
        for cond_list in clause.lists:
            if all(_eval_condition(cond, state) for cond in cond_list):
                return True
    return False
