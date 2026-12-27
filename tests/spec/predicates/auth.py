"""Clean-room RFC 4918 §20.1 / RFC 7616 Digest and Basic-over-TLS predicates (`I-AUTH-001`)."""

from __future__ import annotations

import re
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import PolicyConfig
from .common import InvariantPredicate

_TOKEN_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_TOKEN68_BODY_RE = re.compile(r"[0-9A-Za-z\-._~+/]+")
_ALLOWED_DIGEST_ALGORITHMS = frozenset({"sha-256", "md5"})


def _cache_control_directives(value: Any) -> set[str]:
    if not isinstance(value, str):
        return set()
    return {tok.strip().lower() for tok in value.split(",") if tok.strip()}


def _skip_ows(header: str, pos: int) -> int:
    n = len(header)
    while pos < n and header[pos] in " \t":
        pos += 1
    return pos


def _skip_list_sep(header: str, pos: int) -> int:
    n = len(header)
    while pos < n and header[pos] in " \t,":
        pos += 1
    return pos


def _read_quoted_string(header: str, pos: int) -> tuple[str, int] | None:
    pos += 1
    n = len(header)
    chars: list[str] = []
    while pos < n and header[pos] != '"':
        if header[pos] == "\\" and pos + 1 < n:
            chars.append(header[pos + 1])
            pos += 2
        else:
            chars.append(header[pos])
            pos += 1
    return None if pos >= n else ("".join(chars), pos + 1)


def _read_param_value(header: str, pos: int) -> tuple[str, int] | None:
    if pos >= len(header):
        return None
    if header[pos] == '"':
        return _read_quoted_string(header, pos)
    match = _TOKEN_RE.match(header, pos)
    return None if match is None else (match.group(0), match.end())


def _starts_auth_param(header: str, pos: int) -> bool:
    match = _TOKEN_RE.match(header, pos)
    if match is None:
        return False
    eq_pos = _skip_ows(header, match.end())
    return eq_pos < len(header) and header[eq_pos] == "="


def _try_token68(header: str, pos: int) -> int | None:
    match = _TOKEN68_BODY_RE.match(header, pos)
    if match is None:
        return None
    end = match.end()
    n = len(header)
    while end < n and header[end] == "=":
        end += 1
    after = _skip_ows(header, end)
    return after if after == n or header[after] == "," else None


def _read_auth_params(header: str, pos: int) -> tuple[dict[str, str], int] | None:
    params: dict[str, str] = {}
    n = len(header)
    while pos < n and _starts_auth_param(header, pos):
        name_match = _TOKEN_RE.match(header, pos)
        if name_match is None:
            return None
        eq_pos = _skip_ows(header, name_match.end())
        parsed = _read_param_value(header, _skip_ows(header, eq_pos + 1))
        if parsed is None:
            return None
        val, pos = parsed
        params.setdefault(name_match.group(0).lower(), val)
        pos = _skip_ows(header, pos)
        if pos >= n or header[pos] != ",":
            break
        pos = _skip_list_sep(header, pos)
    return (params, pos) if params else None


def _parse_single_challenge(
    header: str, pos: int
) -> tuple[tuple[str, dict[str, str]] | None, int]:
    """Parse one RFC 9110 §11.6.1 challenge starting at `pos`."""
    n = len(header)
    scheme_match = _TOKEN_RE.match(header, pos)
    if scheme_match is None:
        comma = header.find(",", pos)
        return None, n if comma == -1 else comma + 1
    scheme = scheme_match.group(0).lower()
    pos = _skip_ows(header, scheme_match.end())
    if pos >= n or header[pos] == ",":
        return (scheme, {}), pos + 1
    tok_end = _try_token68(header, pos)
    if tok_end is not None:
        return (scheme, {}), tok_end
    params_res = _read_auth_params(header, pos)
    if params_res is None:
        comma = header.find(",", pos)
        return None, n if comma == -1 else comma + 1
    params, next_pos = params_res
    return (scheme, params), next_pos


def _extract_challenges(headers: Any) -> list[tuple[str, dict[str, str]]]:
    """Parse one or more RFC 9110 §11.6.1 `WWW-Authenticate` header lines."""
    if not isinstance(headers, list):
        return []
    parsed: list[tuple[str, dict[str, str]]] = []
    for raw in headers:
        if not isinstance(raw, str):
            continue
        pos = _skip_list_sep(raw, 0)
        while pos < len(raw):
            challenge, pos = _parse_single_challenge(raw, pos)
            if challenge is not None:
                parsed.append(challenge)
            pos = _skip_list_sep(raw, pos)
    return parsed


def _is_valid_digest_challenge(params: dict[str, str]) -> bool:
    alg = params.get("algorithm", "MD5").lower()
    qop_tokens = {
        tok.strip().lower() for tok in params.get("qop", "").split(",") if tok.strip()
    }
    return (
        "realm" in params
        and bool(params.get("nonce"))
        and bool(params.get("opaque"))
        and alg in _ALLOWED_DIGEST_ALGORITHMS
        and "auth" in qop_tokens
    )


def _check_digest_challenge_headers(
    resp: dict[str, Any], *, require_valid_params: bool
) -> tuple[list[str], list[dict[str, str]]]:
    violations: list[str] = []
    if resp.get("status") != 401:
        violations.append(
            f"RFC 4918 §20.1: expected 401 Unauthorized, got {resp.get('status')!r}"
        )
    if "no-store" not in _cache_control_directives(resp.get("cache_control")):
        violations.append(
            f"RFC 4918 §20.1: 401 Digest response must include Cache-Control: no-store, "
            f"got {resp.get('cache_control')!r}"
        )
    challenges = _extract_challenges(resp.get("www_authenticate"))
    digest_params = [params for scheme, params in challenges if scheme == "digest"]
    if not digest_params:
        violations.append(
            "RFC 4918 §20.1: 401 response missing WWW-Authenticate: Digest challenge"
        )
    elif require_valid_params and not any(
        _is_valid_digest_challenge(params) for params in digest_params
    ):
        violations.append(
            "RFC 7616 §3.3: Digest challenge must include realm, non-empty nonce/opaque, "
            "qop=auth, and SHA-256 or MD5 algorithm"
        )
    return violations, digest_params


def _check_digest_rejected(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    violations, digest_params = _check_digest_challenge_headers(
        resp, require_valid_params=False
    )
    expect_stale = op.get("expect_stale")
    has_stale = any(
        params.get("stale", "").lower() == "true" for params in digest_params
    )
    if expect_stale is True and not has_stale:
        violations.append(
            "RFC 7616 §3.3: expired valid Digest credentials must return stale=true"
        )
    if expect_stale is False and has_stale:
        violations.append(
            "RFC 7616 §3.3: invalid or replayed Digest credentials must not return stale=true"
        )
    return violations


def _check_basic_insecure_blocked(resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    status = resp.get("status")
    if not isinstance(status, int) or status not in (401, 403):
        violations.append(
            f"RFC 4918 §20.1: insecure Basic auth request must return 401 or 403, "
            f"got {status!r}"
        )
    if "no-store" not in _cache_control_directives(resp.get("cache_control")):
        violations.append(
            f"RFC 4918 §20.1: blocked insecure Basic response must include Cache-Control: no-store, "
            f"got {resp.get('cache_control')!r}"
        )
    challenges = _extract_challenges(resp.get("www_authenticate"))
    if any(scheme == "basic" for scheme, _ in challenges):
        violations.append(
            "RFC 4918 §20.1: server MUST NOT send WWW-Authenticate: Basic over insecure channel"
        )
    if status == 401 and not any(scheme != "basic" for scheme, _ in challenges):
        violations.append(
            "RFC 9110 §15.5.2: 401 response over insecure channel must offer a non-Basic challenge"
        )
    return violations


def _check_auth_digest_and_basic_tls(
    example: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-AUTH-001: RFC 4918 §20.1 Digest support and Basic-over-insecure-channel prohibition."""
    op = example.operation or {}
    resp = example.response or {}
    kind = str(op.get("kind", ""))

    if kind == "digest_challenge":
        violations, _ = _check_digest_challenge_headers(resp, require_valid_params=True)
        return violations
    if kind == "digest_authenticated":
        expected = op.get("expected_status")
        if resp.get("status") != expected:
            return [
                f"RFC 4918 §20.1: valid Digest request expected {expected!r}, "
                f"got {resp.get('status')!r}"
            ]
        return []
    if kind == "digest_rejected":
        return _check_digest_rejected(op, resp)
    if kind == "basic_insecure_blocked":
        return _check_basic_insecure_blocked(resp)
    raise ValueError(f"Unknown auth_digest_and_basic_tls operation kind: {kind!r}")


AUTH_PREDICATES: dict[str, InvariantPredicate] = {
    "auth_digest_and_basic_tls": _check_auth_digest_and_basic_tls,
}
