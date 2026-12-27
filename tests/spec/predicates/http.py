"""Clean-room cross-method HTTP error-precedence, 415 body, and Cache-Control predicates (`I-HTTP-001`..`003`)."""

from __future__ import annotations

from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import PolicyConfig
from .common import InvariantPredicate, check_dav_error_body

_NEED_PRIVILEGES_TAG = "{DAV:}need-privileges"


def _cache_control_directives(value: Any) -> set[str]:
    """Return bare lowercased Cache-Control directive tokens (excluding parameterized directives)."""
    if not isinstance(value, str):
        return set()
    return {tok.strip().lower() for tok in value.split(",") if tok.strip()}


def _check_unauthenticated_response(label: str, resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    status = resp.get("status")
    if status != 401:
        violations.append(
            f"RFC 4918 §8.1 ({label}): unauthenticated request must return 401, got {status!r}"
        )
    if not (resp.get("www_authenticate") or "").strip():
        violations.append(
            f"RFC 9110 §11.6 ({label}): 401 response missing WWW-Authenticate header"
        )
    if "no-store" not in _cache_control_directives(resp.get("cache_control")):
        violations.append(
            f"RFC 4918 §8.1 ({label}): 401 response must include Cache-Control: no-store, "
            f"got {resp.get('cache_control')!r}"
        )
    return violations


def _check_http_auth_precedence(
    example: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-HTTP-001: RFC 4918 §8.1/§8.5 auth/ACL precedence over non-auth errors."""
    op = example.operation or {}
    resp = example.response or {}
    kind = str(op.get("kind", ""))
    label = str(op.get("method", "?"))
    status = resp.get("status")

    if kind == "unauthenticated":
        return _check_unauthenticated_response(label, resp)

    if kind == "unauthorized":
        if status != 403:
            return [
                f"RFC 4918 §8.1/§8.5 ({label}): unauthorized request must return 403, got {status!r}"
            ]
        # RFC 9110 §9.3.2: HEAD responses MUST NOT contain a message body.
        if label == "HEAD":
            return (
                ["RFC 9110 §9.3.2 (HEAD): 403 response must not contain a message body"]
                if resp.get("body")
                else []
            )
        return check_dav_error_body(resp.get("body"), _NEED_PRIVILEGES_TAG)

    if kind == "authorized":
        expected = op.get("expected_status")
        if status != expected:
            return [
                f"RFC 4918 §8.1 ({label}): authorized request expected {expected!r}, got {status!r}"
            ]
        return []

    raise ValueError(f"Unknown http_auth_precedence operation kind: {kind!r}")


def _check_http_unexpected_body_415(
    example: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-HTTP-002: RFC 4918 §8.4 reject unexpected bodies with 415 without mutating state."""
    op = example.operation or {}
    resp = example.response or {}
    after = example.after or {}
    kind = str(op.get("kind", ""))
    label = str(op.get("method", "?"))
    status = resp.get("status")

    if kind == "nonempty_body":
        violations: list[str] = []
        if status != 415:
            violations.append(
                f"RFC 4918 §8.4 ({label}): unexpected non-empty body must return 415, got {status!r}"
            )
        if after.get("state_unchanged") is not True:
            violations.append(
                f"RFC 4918 §8.4 ({label}): rejected 415 request must leave state unchanged"
            )
        return violations

    if kind == "empty_body":
        expected = op.get("expected_status")
        if status != expected:
            return [
                f"RFC 4918 §8.4 ({label}): empty body expected {expected!r}, got {status!r}"
            ]
        return []

    raise ValueError(f"Unknown http_unexpected_body_415 operation kind: {kind!r}")


def _check_http_non_cacheable_header(
    example: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-HTTP-003: RFC 4918 §9.2/§9.3/§9.8-§9.11 & RFC 4791 §5.3.1 Cache-Control."""
    op = example.operation or {}
    resp = example.response or {}
    kind = str(op.get("kind", ""))
    label = str(op.get("method", "?"))
    status = resp.get("status")
    directives = _cache_control_directives(resp.get("cache_control"))

    if kind == "non_cacheable_method":
        if "no-store" in directives or "no-cache" in directives:
            return []
        return [
            f"RFC 4918 ({label} {status}): response MUST NOT be cached, "
            f"got Cache-Control={resp.get('cache_control')!r}"
        ]

    if kind == "mkcalendar_no_cache":
        if status == 401 and ("no-store" in directives or "no-cache" in directives):
            return []
        if status != 401 and "no-cache" in directives:
            return []
        return [
            f"RFC 4791 §5.3.1 (MKCALENDAR {status}): expected bare no-cache "
            f"(or no-store on 401), got Cache-Control={resp.get('cache_control')!r}"
        ]

    raise ValueError(f"Unknown http_non_cacheable_header operation kind: {kind!r}")


HTTP_PREDICATES: dict[str, InvariantPredicate] = {
    "http_auth_precedence": _check_http_auth_precedence,
    "http_unexpected_body_415": _check_http_unexpected_body_415,
    "http_non_cacheable_header": _check_http_non_cacheable_header,
}
