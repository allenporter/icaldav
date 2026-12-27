"""Clean-room WebDAV POST add-member invariant predicates (`I-POST-001`)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote, urlparse

from ..invariant_schema import InvariantExample
from ..oracle_policy import PolicyConfig
from .common import (
    InvariantPredicate,
    check_dav_error_body,
    is_strong_etag,
    is_valid_uri,
)

_PATH_ABS_REF_RE = re.compile(
    r"^/(?!/)(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9\-._~:/\[\]@!$&'()*+,;=])*\Z"
)
_PROTECTED_PROP_ERROR = "{DAV:}cannot-modify-protected-property"
_LOCK_TOKEN_ERROR = "{DAV:}lock-token-submitted"
_NEED_PRIVS_ERROR = "{DAV:}need-privileges"


def _allow_tokens(allow_header: object) -> set[str]:
    if not isinstance(allow_header, str):
        return set()
    return {tok.strip() for tok in allow_header.split(",") if tok.strip()}


def _is_valid_href_ref(value: str) -> bool:
    if "?" in value or "#" in value:
        return False
    return is_valid_uri(value) or bool(_PATH_ABS_REF_RE.fullmatch(value))


def _is_direct_member_uri(location: str, collection_uri: str) -> bool:
    if not _is_valid_href_ref(location) or not _is_valid_href_ref(collection_uri):
        return False
    loc_parsed = urlparse(location)
    col_parsed = urlparse(collection_uri)
    if (
        loc_parsed.scheme.lower(),
        (loc_parsed.hostname or "").lower(),
        loc_parsed.port,
    ) != (
        col_parsed.scheme.lower(),
        (col_parsed.hostname or "").lower(),
        col_parsed.port,
    ):
        return False
    prefix = col_parsed.path if col_parsed.path.endswith("/") else f"{col_parsed.path}/"
    if not loc_parsed.path.startswith(prefix):
        return False
    remainder = loc_parsed.path[len(prefix) :]
    decoded = unquote(remainder)
    return bool(remainder) and "/" not in remainder and decoded not in (".", "..")


def _check_discover_add_member(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    expected_href = op.get("collection_uri")
    if resp.get("propfind_prop_href") != expected_href:
        violations.append(
            f"DAV:add-member href must match {expected_href!r}, got {resp.get('propfind_prop_href')!r}"
        )
    if resp.get("in_allprop") is not False:
        violations.append(
            "DAV:add-member must be excluded from PROPFIND DAV:allprop responses"
        )
    if "POST" not in _allow_tokens(resp.get("allow_header")):
        violations.append("Allow header on add-member collections must advertise POST")
    if resp.get("proppatch_status") != 403:
        violations.append(
            f"PROPPATCH modifying DAV:add-member must return 403, got {resp.get('proppatch_status')!r}"
        )
    violations.extend(
        check_dav_error_body(resp.get("proppatch_error_xml"), _PROTECTED_PROP_ERROR)
    )
    return violations


def _check_sync_token_advanced(after: dict[str, Any]) -> list[str]:
    tok_before = after.get("sync_token_before")
    tok_after = after.get("sync_token_after")
    if (
        not isinstance(tok_before, str)
        or not isinstance(tok_after, str)
        or not tok_before
        or not tok_after
        or tok_before == tok_after
    ):
        return [
            f"POST add-member must advance sync-token: {tok_before!r} -> {tok_after!r}"
        ]
    return []


def _check_post_create_member(
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 201:
        violations.append(
            f"POST add-member must return 201 Created, got {resp.get('status')!r}"
        )
    location = resp.get("location")
    collection_uri = op.get("collection_uri")
    if (
        not isinstance(location, str)
        or not isinstance(collection_uri, str)
        or not _is_direct_member_uri(location, collection_uri)
    ):
        violations.append(
            f"POST Location {location!r} must be a direct non-dot member URI under {collection_uri!r}"
        )
    etag = resp.get("etag")
    if not isinstance(etag, str) or not is_strong_etag(etag):
        violations.append(
            f"POST add-member must return a strong quoted ETag, got {etag!r}"
        )
    if after.get("get_etag") != etag:
        violations.append(
            f"GET ETag {after.get('get_etag')!r} must match POST ETag {etag!r}"
        )
    if after.get("get_status") != 200:
        violations.append(
            f"GET on created POST member must return 200, got {after.get('get_status')!r}"
        )
    if after.get("get_body") != op.get("expected_body"):
        violations.append(
            f"GET body after POST mismatch: expected {op.get('expected_body')!r}, got {after.get('get_body')!r}"
        )
    if op.get("expects_sync_token") is True:
        violations.extend(_check_sync_token_advanced(after))
    return violations


def _check_post_locked_or_acl(
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
) -> list[str]:
    violations: list[str] = []
    scenario = op.get("scenario")
    expected_status = {
        "locked_no_token": 423,
        "unauthorized": 403,
        "unauthenticated": 401,
    }.get(str(scenario))
    if resp.get("status") != expected_status:
        violations.append(
            f"POST scenario {scenario!r} must return {expected_status!r}, got {resp.get('status')!r}"
        )
    if scenario == "locked_no_token":
        violations.extend(check_dav_error_body(resp.get("body"), _LOCK_TOKEN_ERROR))
    if scenario == "unauthorized":
        violations.extend(check_dav_error_body(resp.get("body"), _NEED_PRIVS_ERROR))
    if after.get("member_count_before") != after.get("member_count_after"):
        violations.append(
            f"Rejected POST scenario {scenario!r} altered membership: "
            f"{after.get('member_count_before')!r} -> {after.get('member_count_after')!r}"
        )
    return violations


def _check_post_rejected_target(
    op: dict[str, Any],
    resp: dict[str, Any],
) -> list[str]:
    violations: list[str] = []
    if op.get("target_kind") == "unmapped_collection":
        if resp.get("status") != 404:
            violations.append(
                f"POST to unmapped collection must return 404, got {resp.get('status')!r}"
            )
        return violations
    if resp.get("status") != 405:
        violations.append(
            f"POST to unsupported target must return 405, got {resp.get('status')!r}"
        )
    if "POST" in _allow_tokens(resp.get("allow_header")):
        violations.append(
            "405 response on unsupported POST target must omit POST from Allow"
        )
    return violations


def _check_post_add_member_semantics(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-POST-001: RFC 4918 §9.5/§7 & RFC 3744 §3.9 POST add-member profile."""
    del policy
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    kind = op.get("kind")

    if kind == "discover_add_member":
        return _check_discover_add_member(op, resp)
    if kind == "post_create_member":
        return _check_post_create_member(op, resp, after)
    if kind == "post_locked_or_acl":
        return _check_post_locked_or_acl(op, resp, after)
    if kind == "post_rejected_target":
        return _check_post_rejected_target(op, resp)
    raise ValueError(f"Unknown I-POST-001 operation kind: {kind!r}")


POST_PREDICATES: dict[str, InvariantPredicate] = {
    "post_add_member_semantics": _check_post_add_member_semantics,
}
