"""Clean-room RFC 7616 HTTP Digest Authentication predicates (`I-DIGEST-001` .. `I-DIGEST-006`)."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    DigestAuthInfoMode,
    DigestCharsetChallengeMode,
    DigestUriMismatchStatusMode,
    DigestUserhashMode,
    PolicyConfig,
)
from .common import InvariantPredicate

_CHALLENGE_MUST_QUOTE = frozenset({"realm", "domain", "nonce", "opaque", "qop"})
_CHALLENGE_MUST_NOT_QUOTE = frozenset({"stale", "algorithm"})
_AUTH_INFO_MUST_QUOTE = frozenset({"nextnonce", "rspauth", "cnonce"})
_AUTH_INFO_MUST_NOT_QUOTE = frozenset({"qop", "nc"})
_HEX8_RE = re.compile(r"^[0-9a-fA-F]{8}\Z")
_STRONG_ALGS = frozenset({"SHA-256", "SHA-256-SESS", "SHA-512-256", "SHA-512-256-SESS"})
_WEAK_ALGS = frozenset({"MD5", "MD5-SESS"})
_HASH_FUNCS = {"SHA-256": hashlib.sha256, "MD5": hashlib.md5}

type _ParsedParams = dict[str, tuple[str, bool]]


def _read_quoted(header: str, pos: int) -> tuple[str, int] | None:
    out: list[str] = []
    pos += 1
    while pos < len(header):
        ch = header[pos]
        if ch == "\\" and pos + 1 < len(header):
            out.append(header[pos + 1])
            pos += 2
        elif ch == '"':
            return "".join(out), pos + 1
        else:
            out.append(ch)
            pos += 1
    return None


def _read_param_value(text: str, pos: int) -> tuple[str, bool, int] | None:
    while pos < len(text) and text[pos] in " \t":
        pos += 1
    if pos < len(text) and text[pos] == '"':
        parsed_q = _read_quoted(text, pos)
        if parsed_q is None:
            return None
        return parsed_q[0], True, parsed_q[1]
    start = pos
    while pos < len(text) and text[pos] != ",":
        pos += 1
    return text[start:pos].strip(), False, pos


def _parse_auth_params(text: str) -> _ParsedParams | None:
    """Parse comma-separated `auth-param` pairs preserving `(value, was_quoted)`."""
    params: _ParsedParams = {}
    pos = 0
    length = len(text)
    while pos < length:
        while pos < length and text[pos] in " \t,":
            pos += 1
        if pos >= length:
            break
        eq = text.find("=", pos)
        if eq == -1:
            return None
        name = text[pos:eq].strip().lower()
        if not name or name in params:
            return None
        val_parsed = _read_param_value(text, eq + 1)
        if val_parsed is None:
            return None
        val, was_quoted, pos = val_parsed
        params[name] = (val, was_quoted)
    return params


def _extract_digest_challenges(headers: object) -> list[_ParsedParams]:
    if not isinstance(headers, list):
        return []
    challenges: list[_ParsedParams] = []
    for raw in headers:
        if not isinstance(raw, str):
            continue
        stripped = raw.strip()
        if not stripped.lower().startswith("digest "):
            continue
        parsed = _parse_auth_params(stripped[7:])
        if parsed is not None:
            challenges.append(parsed)
    return challenges


def _check_quoting_rules(
    params: _ParsedParams,
    must_quote: frozenset[str],
    must_not_quote: frozenset[str],
    header_label: str,
) -> list[str]:
    violations: list[str] = []
    for key in must_quote:
        if key in params and not params[key][1]:
            violations.append(
                f"{header_label} parameter {key!r} MUST use quoted-string syntax"
            )
    for key in must_not_quote:
        if key in params and params[key][1]:
            violations.append(
                f"{header_label} parameter {key!r} MUST NOT use quoted-string syntax"
            )
    return violations


def _check_algorithm_order(seen_algs: list[str]) -> list[str]:
    violations: list[str] = []
    if "SHA-256" not in seen_algs:
        violations.append(
            "Server MUST offer mandatory SHA-256 Digest challenge (RFC 7616 §3.7)"
        )
    seen_weak = False
    for alg in seen_algs:
        if alg in _WEAK_ALGS:
            seen_weak = True
        elif seen_weak and alg in _STRONG_ALGS:
            violations.append(
                f"Digest challenges must be ordered most-preferred first; weak algorithm preceded {alg!r}"
            )
    return violations


def _check_single_challenge(ch: _ParsedParams, seen_algs: list[str]) -> list[str]:
    violations = _check_quoting_rules(
        ch, _CHALLENGE_MUST_QUOTE, _CHALLENGE_MUST_NOT_QUOTE, "WWW-Authenticate Digest"
    )
    if not ch.get("realm", ("", False))[0] or not ch.get("nonce", ("", False))[0]:
        violations.append("Digest challenge must include non-empty realm and nonce")
    qop_tokens = {
        tok.strip().lower()
        for tok in ch.get("qop", ("", False))[0].split(",")
        if tok.strip()
    }
    if not (qop_tokens & {"auth", "auth-int"}):
        violations.append(
            "Digest challenge MUST include qop with 'auth' or 'auth-int' (RFC 7616 §3.3)"
        )
    alg = ch.get("algorithm", ("MD5", False))[0].upper()
    if alg in seen_algs:
        violations.append(
            f"Multiple Digest challenges MUST use distinct algorithms; duplicate {alg!r}"
        )
    seen_algs.append(alg)
    return violations


def _check_challenge_syntax_and_order(resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 401:
        violations.append(
            f"Digest challenge response must be 401, got {resp.get('status')!r}"
        )
    challenges = _extract_digest_challenges(resp.get("www_authenticate"))
    if not challenges:
        return [
            *violations,
            "Expected at least one valid WWW-Authenticate: Digest challenge",
        ]
    seen_algs: list[str] = []
    for ch in challenges:
        violations.extend(_check_single_challenge(ch, seen_algs))
    violations.extend(_check_algorithm_order(seen_algs))
    return violations


def _check_stale_flag(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 401:
        violations.append(
            f"Stale/auth rejection must return 401, got {resp.get('status')!r}"
        )
    challenges = _extract_digest_challenges(resp.get("www_authenticate"))
    if not challenges:
        return [*violations, "Expected WWW-Authenticate: Digest challenge on 401"]
    for ch in challenges:
        if "stale" in ch and ch["stale"][1]:
            violations.append("WWW-Authenticate Digest stale MUST NOT be quoted")
    has_stale_true = any(
        "stale" in ch and ch["stale"][0].lower() == "true" for ch in challenges
    )
    scenario = op.get("scenario")
    if scenario == "expired_nonce_valid_creds" and not has_stale_true:
        violations.append("Expired nonce with valid credentials must set stale=true")
    if scenario != "expired_nonce_valid_creds" and has_stale_true:
        violations.append(f"Scenario {scenario!r} must NOT set stale=true")
    return violations


def _check_digest_challenge_syntax_and_negotiation(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-DIGEST-001: RFC 7616 §3.3 & §3.7 challenge quoting, stale semantics, and negotiation."""
    del policy
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "challenge_syntax_and_order":
        return _check_challenge_syntax_and_order(resp)
    if kind == "stale_flag_semantics":
        return _check_stale_flag(op, resp)
    raise ValueError(f"Unknown I-DIGEST-001 operation kind: {kind!r}")


def _check_digest_authorization_and_verification(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-DIGEST-002: RFC 7616 §3.4 & §3.6 Authorization verification, replay, and params."""
    del policy
    op = ex.operation or {}
    resp = ex.response or {}
    if op.get("kind") != "digest_auth_roundtrip":
        raise ValueError(f"Unknown I-DIGEST-002 operation kind: {op.get('kind')!r}")
    scenario = op.get("scenario")
    status = resp.get("status")
    if scenario in ("valid_sha256", "valid_md5", "preemptive_incrementing_nc"):
        if not isinstance(status, int) or not (200 <= status < 300):
            return [
                f"Valid Digest scenario {scenario!r} must succeed (2xx), got {status!r}"
            ]
        return []
    if scenario in ("replayed_nc", "wrong_password"):
        if status != 401:
            return [
                f"Rejected Digest scenario {scenario!r} must return 401, got {status!r}"
            ]
        return []
    if not isinstance(status, int) or not (400 <= status < 500):
        return [
            f"Malformed Digest scenario {scenario!r} must return 4xx, got {status!r}"
        ]
    return []


def _check_uri_mismatch(resp: dict[str, Any], policy: PolicyConfig) -> list[str]:
    status = resp.get("status")
    if policy.digest_uri_mismatch_status_mode == DigestUriMismatchStatusMode.RETURN_400:
        if status != 400:
            return [
                f"Mismatched Digest uri must return 400 under RETURN_400 policy, got {status!r}"
            ]
        return []
    if status not in (400, 401):
        return [f"Mismatched Digest uri must return 400 or 401, got {status!r}"]
    if status == 401:
        challenges = _extract_digest_challenges(resp.get("www_authenticate"))
        if not challenges or any(
            "stale" in ch and ch["stale"][0].lower() == "true" for ch in challenges
        ):
            return [
                "401 on uri mismatch must include a valid non-stale Digest challenge"
            ]
    return []


def _check_digest_duplicate_username_and_uri_binding(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-DIGEST-003: RFC 7616 §3.4 duplicate username/username* and §3.4.6 uri binding."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "duplicate_username_and_username_star":
        status = resp.get("status")
        if not isinstance(status, int) or not (400 <= status < 500):
            return [
                f"Sending both username and username* MUST return 4xx, got {status!r}"
            ]
        return []
    if kind == "uri_mismatch":
        return _check_uri_mismatch(resp, policy)
    raise ValueError(f"Unknown I-DIGEST-003 operation kind: {kind!r}")


def _check_userhash_challenge_and_auth(
    resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    violations: list[str] = []
    if resp.get("challenge_status") != 401:
        violations.append(
            f"Initial challenge must return 401, got {resp.get('challenge_status')!r}"
        )
    challenges = _extract_digest_challenges(resp.get("www_authenticate"))
    advertised = any(
        "userhash" in ch and ch["userhash"][0].lower() == "true" for ch in challenges
    )
    hashed_status = resp.get("hashed_auth_status")
    is_2xx = isinstance(hashed_status, int) and (200 <= hashed_status < 300)
    if policy.digest_userhash_mode == DigestUserhashMode.ADVERTISE_AND_ACCEPT:
        if not advertised:
            violations.append(
                "Challenge must advertise userhash=true under ADVERTISE_AND_ACCEPT policy"
            )
        if not is_2xx:
            violations.append(
                f"Hashed username auth must succeed (2xx), got {hashed_status!r}"
            )
        return violations
    if advertised and not is_2xx:
        violations.append(
            f"Server advertised userhash=true so hashed auth must succeed (2xx), got {hashed_status!r}"
        )
    if not advertised and hashed_status != 401:
        violations.append(
            f"Server omitted userhash=true so hashed auth must return 401, got {hashed_status!r}"
        )
    return violations


def _check_digest_userhash_semantics(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-DIGEST-004: RFC 7616 §3.4.4 userhash advertisement and hashed-username auth."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "userhash_with_username_star_rejected":
        status = resp.get("status")
        if not isinstance(status, int) or not (400 <= status < 500):
            return [f"userhash=true with username* must return 4xx, got {status!r}"]
        return []
    if kind == "userhash_challenge_and_auth":
        return _check_userhash_challenge_and_auth(resp, policy)
    raise ValueError(f"Unknown I-DIGEST-004 operation kind: {kind!r}")


def _expected_rspauth(op: dict[str, Any]) -> str:
    hash_fn = _HASH_FUNCS[str(op["algorithm"])]
    a1 = f"{op['username']}:{op['realm']}:{op['password']}"
    ha1 = hash_fn(a1.encode("utf-8")).hexdigest()
    a2 = f":{op['uri']}"
    ha2 = hash_fn(a2.encode("utf-8")).hexdigest()
    data = f"{ha1}:{op['nonce']}:{op['nc']}:{op['cnonce']}:{op['qop']}:{ha2}"
    return hash_fn(data.encode("utf-8")).hexdigest()


def _check_auth_info_params(op: dict[str, Any], params: _ParsedParams) -> list[str]:
    violations = _check_quoting_rules(
        params, _AUTH_INFO_MUST_QUOTE, _AUTH_INFO_MUST_NOT_QUOTE, "Authentication-Info"
    )
    if "qop" not in params:
        return violations
    if params["qop"][0].lower() != str(op["qop"]).lower():
        violations.append(
            f"Authentication-Info qop {params['qop'][0]!r} must match {op['qop']!r}"
        )
        return violations
    nc_val = params.get("nc", ("", False))[0]
    if not _HEX8_RE.fullmatch(nc_val) or nc_val.lower() != str(op["nc"]).lower():
        violations.append(
            f"Authentication-Info nc {nc_val!r} must be 8 hex digits matching {op['nc']!r}"
        )
    if params.get("cnonce", ("", False))[0] != op["cnonce"]:
        violations.append(
            f"Authentication-Info cnonce {params.get('cnonce', ('', False))[0]!r} must match {op['cnonce']!r}"
        )
    expected = _expected_rspauth(op)
    if params.get("rspauth", ("", False))[0] != expected:
        violations.append(
            f"Authentication-Info rspauth {params.get('rspauth', ('', False))[0]!r} != expected {expected!r}"
        )
    return violations


def _check_digest_authentication_info_semantics(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-DIGEST-005: RFC 7616 §3.5 Authentication-Info quoting, nc/cnonce, and rspauth."""
    op = ex.operation or {}
    resp = ex.response or {}
    if op.get("kind") != "authentication_info_header":
        raise ValueError(f"Unknown I-DIGEST-005 operation kind: {op.get('kind')!r}")
    status = resp.get("status")
    violations: list[str] = []
    if not isinstance(status, int) or not (200 <= status < 300):
        violations.append(f"Authenticated response must be 2xx, got {status!r}")
    raw = resp.get("authentication_info")
    if not raw:
        if policy.digest_auth_info_mode == DigestAuthInfoMode.EMIT_AUTH_INFO:
            violations.append(
                "Authentication-Info header is required under EMIT_AUTH_INFO policy"
            )
        return violations
    if not isinstance(raw, str) or raw.strip().lower().startswith("digest "):
        return [
            *violations,
            "Authentication-Info must be an auth-param list without 'Digest ' prefix",
        ]
    params = _parse_auth_params(raw)
    if params is None:
        return [*violations, f"Malformed Authentication-Info header: {raw!r}"]
    if (
        policy.digest_auth_info_mode == DigestAuthInfoMode.EMIT_AUTH_INFO
        and "qop" not in params
    ):
        violations.append(
            "Authentication-Info must include qop/rspauth under EMIT_AUTH_INFO policy"
        )
    violations.extend(_check_auth_info_params(op, params))
    return violations


def _check_charset_challenge(resp: dict[str, Any], policy: PolicyConfig) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 401:
        violations.append(f"Challenge must return 401, got {resp.get('status')!r}")
    challenges = _extract_digest_challenges(resp.get("www_authenticate"))
    if not challenges:
        return [*violations, "Expected WWW-Authenticate: Digest challenge"]
    for ch in challenges:
        if "charset" in ch and ch["charset"][0].lower() != "utf-8":
            violations.append(
                f"Only allowed charset value is UTF-8, got {ch['charset'][0]!r}"
            )
        elif (
            "charset" not in ch
            and policy.digest_charset_challenge_mode
            == DigestCharsetChallengeMode.REQUIRE_UTF8
        ):
            violations.append(
                "Challenge must include charset=UTF-8 under REQUIRE_UTF8 policy"
            )
    return violations


def _check_digest_i18n_and_username_star(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-DIGEST-006: RFC 7616 §4 charset=UTF-8, RFC 5987 username*, and Unicode NFC."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "charset_challenge":
        return _check_charset_challenge(resp, policy)
    if kind == "username_star_and_nfc_auth":
        status = resp.get("status")
        if not isinstance(status, int) or not (200 <= status < 300):
            return [
                f"RFC 7616 §4 scenario {op.get('scenario')!r} must succeed (2xx), got {status!r}"
            ]
        return []
    raise ValueError(f"Unknown I-DIGEST-006 operation kind: {kind!r}")


DIGEST_PREDICATES: dict[str, InvariantPredicate] = {
    "digest_challenge_syntax_and_negotiation": _check_digest_challenge_syntax_and_negotiation,
    "digest_authorization_and_verification": _check_digest_authorization_and_verification,
    "digest_duplicate_username_and_uri_binding": _check_digest_duplicate_username_and_uri_binding,
    "digest_userhash_semantics": _check_digest_userhash_semantics,
    "digest_authentication_info_semantics": _check_digest_authentication_info_semantics,
    "digest_i18n_and_username_star": _check_digest_i18n_and_username_star,
}
