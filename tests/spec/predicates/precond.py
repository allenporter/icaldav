"""Precondition and ETag invariant predicates (`I-PRECOND-001` .. `I-PRECOND-007`)."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    IdenticalPutEtagMode,
    IdenticalPutLastModifiedMode,
    PolicyConfig,
    PutEtagMode,
)
from .common import (
    InvariantPredicate,
    check_body_pair,
    check_dav_error_body,
    check_sync_token_unchanged,
    is_strong_etag,
    is_valid_http_date,
    is_weak_etag,
)

_DAY_ABBR = r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)"
_DAY_LONG = r"(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday)"
_MONTH = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
_TIME = r"[0-9]{2}:[0-9]{2}:[0-9]{2}"
_RFC9110_DATE_RE = re.compile(
    rf"(?:{_DAY_ABBR}, [0-9]{{2}} {_MONTH} (?P<imf_year>[0-9]{{4}}) {_TIME} GMT"
    rf"|(?P<r850_day>{_DAY_LONG}), (?P<r850_dd>[0-9]{{2}})-(?P<r850_mon>{_MONTH})-(?P<r850_yy>[0-9]{{2}}) (?P<r850_time>{_TIME}) GMT"
    rf"|{_DAY_ABBR} {_MONTH} (?: [1-9]|[12][0-9]|3[01]) {_TIME} (?P<asc_year>[0-9]{{4}}))\Z"
)


def _check_get_head_parity(
    op: dict[str, object], resp: dict[str, object], get_etag: object
) -> list[str]:
    violations: list[str] = []
    if "head_etag" in resp and resp["head_etag"] != get_etag:
        violations.append(
            f"HEAD ETag {resp['head_etag']!r} does not match GET ETag {get_etag!r}"
        )
    if "head_body_len" in resp and resp["head_body_len"] != 0:
        violations.append(
            f"RFC 4918 §9.4: HEAD response MUST NOT return a body, got {resp['head_body_len']!r} bytes"
        )
    for key in ("get_content_type", "head_content_type"):
        if key in resp:
            media = str(resp[key] or "").split(";", 1)[0].strip().lower()
            if media != "text/calendar":
                violations.append(f"{key} must be text/calendar, got {resp[key]!r}")
    if "expected_body" in op and resp.get("get_body") != op["expected_body"]:
        violations.append("GET response bytes do not match stored calendar resource")
    return violations


def _check_precond_strong_etag_and_getetag_consistency(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-PRECOND-001: strong ETag on GET/HEAD, raw bytes, and identical DAV:getetag on PROPFIND."""
    violations: list[str] = []
    resp = ex.response or {}
    op = ex.operation or {}
    get_etag = resp.get("get_etag")
    propfind_getetag = resp.get("propfind_getetag")

    get_strong = is_strong_etag(get_etag)
    pf_strong = is_strong_etag(propfind_getetag)
    if not get_strong:
        violations.append(
            f"GET ETag must be a strong quoted entity tag, got {get_etag!r}"
        )
    if not pf_strong:
        violations.append(
            f"DAV:getetag must be a strong quoted entity tag, got {propfind_getetag!r}"
        )
    if get_strong and pf_strong and get_etag != propfind_getetag:
        violations.append(
            f"GET ETag {get_etag!r} does not match DAV:getetag {propfind_getetag!r}"
        )
    violations.extend(_check_get_head_parity(op, resp, get_etag))
    return violations


def _check_precond_etag_not_reused_for_different_body(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PRECOND-002: ETag MUST NOT be reused for different GET representations."""
    before = ex.before or {}
    after = ex.after or {}
    op = ex.operation or {}
    if "body" not in before or "body" not in after:
        raise ValueError("Both before.body and after.body are required")

    violations = check_body_pair(
        before["body"], after["body"], "before.body", "after.body"
    )
    before_etag = before.get("etag")
    after_etag = after.get("etag")
    if not is_strong_etag(before_etag):
        violations.append(f"before.etag must be a strong ETag, got {before_etag!r}")
    if not is_strong_etag(after_etag):
        violations.append(f"after.etag must be a strong ETag, got {after_etag!r}")
    if violations:
        return violations

    if before["body"] != after["body"]:
        if before_etag == after_etag:
            violations.append(
                f"ETag {after_etag!r} was reused for a different representation"
            )
    elif (
        op.get("in_place", True)
        and policy.identical_put_etag_mode == IdenticalPutEtagMode.STABLE
        and before_etag != after_etag
    ):
        violations.append(
            f"Policy IdenticalPutEtagMode.STABLE forbids rotating ETag on "
            f"in-place identical-body PUT: {before_etag!r} -> {after_etag!r}"
        )
    return violations


def _check_put_etag_value(
    put_etag: object,
    get_etag: object,
    octet_equal: bool,
    policy: PolicyConfig,
) -> list[str]:
    """Validate the PUT response ETag against octet-equality and policy."""
    if is_strong_etag(put_etag):
        violations: list[str] = []
        if not octet_equal:
            violations.append(
                f"PUT returned strong ETag {put_etag!r} despite stored bytes "
                "differing from submitted body"
            )
        if put_etag != get_etag:
            violations.append(
                f"PUT ETag {put_etag!r} does not match subsequent GET ETag {get_etag!r}"
            )
        return violations

    if put_etag is not None and not is_weak_etag(put_etag):
        return [f"PUT returned malformed ETag {put_etag!r}"]

    if octet_equal and policy.put_etag_mode == PutEtagMode.RETURN_STRONG:
        return [
            f"Policy PutEtagMode.RETURN_STRONG requires a strong ETag on "
            f"octet-equal PUT, got {put_etag!r}"
        ]
    return []


def _check_precond_put_etag_octet_equality(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PRECOND-003: successful PUT strong ETag implies octet-equal stored bytes & GET ETag."""
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}

    if "request_body" not in op or "body" not in after or "etag" not in after:
        raise ValueError(
            "operation.request_body, after.body, and after.etag are required"
        )

    violations: list[str] = []
    status = resp.get("status")
    if status not in (200, 201, 204):
        violations.append(
            f"Expected successful PUT status (200/201/204), got {status!r}"
        )

    violations.extend(
        check_body_pair(
            op["request_body"], after["body"], "operation.request_body", "after.body"
        )
    )
    get_etag = after["etag"]
    if not is_strong_etag(get_etag):
        violations.append(f"after.etag must be a strong ETag, got {get_etag!r}")
    if violations:
        return violations

    return _check_put_etag_value(
        resp.get("put_etag"),
        get_etag,
        op["request_body"] == after["body"],
        policy,
    )


def _check_precond_failed_condition_returns_412_and_preserves_state(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PRECOND-004: failed HTTP precondition returns 412 (404 on missing DELETE) and preserves state."""
    violations: list[str] = []
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}

    expected_status = 412
    # RFC 9110 §13.2.1: ignore preconditions when unconditioned DELETE would return 404.
    if (
        op.get("method") == "DELETE"
        and op.get("header") in ("If-Match", "If-None-Match")
        and before.get("exists") is False
    ):
        expected_status = 404

    status = resp.get("status")
    if status != expected_status:
        violations.append(f"Expected HTTP {expected_status}, got {status!r}")

    for field in ("exists", "body", "etag"):
        if field not in before or field not in after:
            raise ValueError(f"Both before.{field} and after.{field} are required")
        if before[field] != after[field]:
            violations.append(
                f"Failed precondition mutated {field!r}: "
                f"{before[field]!r} -> {after[field]!r}"
            )

    violations.extend(
        check_sync_token_unchanged(before, after, policy, "Failed precondition")
    )
    return violations


def _check_precond_caldav_domain_rejection_preserves_collection(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PRECOND-005: CalDAV domain precondition failure returns 403/409 + DAV:error and preserves collection."""
    violations: list[str] = []
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}

    status = resp.get("status")
    if status not in policy.caldav_precondition_statuses:
        violations.append(
            f"Expected status in {sorted(policy.caldav_precondition_statuses)}, got {status!r}"
        )

    expected_error_tag = op.get("expected_error_tag")
    if expected_error_tag is not None:
        violations.extend(check_dav_error_body(resp.get("body"), expected_error_tag))

    if "resources" not in before or "resources" not in after:
        raise ValueError("Both before.resources and after.resources are required")
    if before["resources"] != after["resources"]:
        violations.append(
            f"Rejected PUT mutated collection resources: "
            f"{before['resources']!r} -> {after['resources']!r}"
        )

    violations.extend(check_sync_token_unchanged(before, after, policy, "Rejected PUT"))
    return violations


def _shift_years(dt: datetime, delta: int) -> datetime:
    try:
        return dt.replace(year=dt.year + delta)
    except ValueError:
        return dt.replace(year=dt.year + delta, month=2, day=28)


def _parse_imf_or_asctime_utc(to_parse: str, expected_year: int) -> datetime | None:
    if expected_year < 1:
        return None
    try:
        parsed = parsedate_to_datetime(to_parse)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if parsed.year != expected_year:
        parsed = parsed.replace(year=expected_year)
    utc = (
        parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    )
    return utc.replace(microsecond=0)


def _parse_rfc850_utc(match: re.Match[str], r850_yy: str) -> datetime | None:
    now = datetime.now(UTC).replace(microsecond=0)
    expected_year = (now.year // 100) * 100 + int(r850_yy)
    day_abbr = match.group("r850_day")[:3]
    dd = match.group("r850_dd")
    mon = match.group("r850_mon")
    hms = match.group("r850_time")
    parsed = _parse_imf_or_asctime_utc(
        f"{day_abbr}, {dd} {mon} {expected_year:04d} {hms} GMT", expected_year
    )
    if parsed is None:
        return None
    if parsed > _shift_years(now, 50):
        expected_year -= 100
        return _parse_imf_or_asctime_utc(
            f"{day_abbr}, {dd} {mon} {expected_year:04d} {hms} GMT", expected_year
        )
    if parsed < _shift_years(now, -50):
        expected_year += 100
        return _parse_imf_or_asctime_utc(
            f"{day_abbr}, {dd} {mon} {expected_year:04d} {hms} GMT", expected_year
        )
    return parsed


def _parse_rfc9110_http_date(raw: object) -> datetime | None:
    """Clean-room RFC 9110 §5.6.7 HTTP-date parser returning UTC whole seconds."""
    if not isinstance(raw, str):
        return None
    candidate = raw.strip(" \t")
    match = _RFC9110_DATE_RE.fullmatch(candidate)
    if match is None:
        return None
    r850_yy = match.group("r850_yy")
    if r850_yy is not None:
        return _parse_rfc850_utc(match, r850_yy)
    expected_year = int(match.group("imf_year") or match.group("asc_year"))
    return _parse_imf_or_asctime_utc(candidate, expected_year)


def _split_etag_list(header_value: str) -> list[str]:
    tags: list[str] = []
    start = 0
    in_quotes = False
    for idx, ch in enumerate(header_value):
        if ch == '"':
            in_quotes = not in_quotes
        elif ch == "," and not in_quotes:
            if token := header_value[start:idx].strip():
                tags.append(token)
            start = idx + 1
    if token := header_value[start:].strip():
        tags.append(token)
    return tags


def _etag_strong_matches(header_value: str, resource_etag: object) -> bool:
    tags = _split_etag_list(header_value)
    if tags == ["*"]:
        return True
    if not is_strong_etag(resource_etag):
        return False
    return resource_etag in {t for t in tags if is_strong_etag(t)}


def _etag_weak_matches(header_value: str, resource_etag: object) -> bool:
    tags = _split_etag_list(header_value)
    if tags == ["*"]:
        return True
    if "*" in tags or not (
        is_strong_etag(resource_etag) or is_weak_etag(resource_etag)
    ):
        return False
    assert isinstance(resource_etag, str)
    res_opaque = resource_etag[2:] if resource_etag.startswith("W/") else resource_etag
    for tag in tags:
        if is_strong_etag(tag) and tag == res_opaque:
            return True
        if is_weak_etag(tag) and tag[2:] == res_opaque:
            return True
    return False


def _date_header_triggers(
    header_value: str | None, lm_dt: datetime | None, *, expect_older_or_equal: bool
) -> bool:
    parsed = _parse_rfc9110_http_date(header_value)
    if parsed is None or lm_dt is None:
        return False
    return lm_dt <= parsed if expect_older_or_equal else lm_dt > parsed


def _success_statuses(method: str) -> set[int]:
    if method in ("GET", "HEAD"):
        return {200}
    if method == "PUT":
        return {200, 204}
    return {204}


def _safe_write_fails(
    resource_etag: object,
    lm_dt: datetime | None,
    if_match: str | None,
    if_unmodified_since: str | None,
) -> bool:
    if if_match is not None:
        return not _etag_strong_matches(if_match, resource_etag)
    return _date_header_triggers(
        if_unmodified_since, lm_dt, expect_older_or_equal=False
    )


def _expected_conditional_date_statuses(
    method: str,
    exists: bool,
    resource_etag: object,
    lm_dt: datetime | None,
    if_match: str | None,
    if_none_match: str | None,
    if_unmodified_since: str | None,
    if_modified_since: str | None,
) -> set[int]:
    """Derive RFC 9110 §13.2.2 expected status codes from request headers and state."""
    if not exists:
        if method in ("GET", "HEAD", "DELETE"):
            return {404}
        return {412} if if_match is not None else {201}
    if _safe_write_fails(resource_etag, lm_dt, if_match, if_unmodified_since):
        return {412}
    if if_none_match is not None:
        if _etag_weak_matches(if_none_match, resource_etag):
            return {304} if method in ("GET", "HEAD") else {412}
    elif method in ("GET", "HEAD") and _date_header_triggers(
        if_modified_since, lm_dt, expect_older_or_equal=True
    ):
        return {304}
    return _success_statuses(method)


def _check_304_metadata(
    before: dict[str, object], resp: dict[str, object]
) -> list[str]:
    violations: list[str] = []
    if resp.get("body_len") != 0:
        violations.append(
            f"304 Not Modified MUST have empty body, got {resp.get('body_len')!r} bytes"
        )
    if resp.get("etag") != before["etag"]:
        violations.append(
            f"304 ETag {resp.get('etag')!r} does not match {before['etag']!r}"
        )
    if resp.get("last_modified") != before["last_modified"]:
        violations.append(
            f"304 Last-Modified {resp.get('last_modified')!r} does not match "
            f"{before['last_modified']!r}"
        )
    if not resp.get("cache_control"):
        violations.append("304 Not Modified MUST include Cache-Control header")
    return violations


def _check_conditional_state_unchanged(
    before: dict[str, object],
    after: dict[str, object],
    policy: PolicyConfig,
    status_code: int,
) -> list[str]:
    violations: list[str] = []
    for field in ("exists", "body", "etag"):
        if field not in after:
            raise ValueError(f"after.{field} is required")
        if before[field] != after[field]:
            violations.append(
                f"Conditional {status_code} mutated {field!r}: "
                f"{before[field]!r} -> {after[field]!r}"
            )
    violations.extend(
        check_sync_token_unchanged(before, after, policy, f"Conditional {status_code}")
    )
    return violations


def _check_expected_existence(
    method: str, expected: set[int], after: dict[str, object]
) -> list[str]:
    if "exists" not in after:
        return []
    expected_exists = expected != {404} and method != "DELETE"
    if bool(after["exists"]) != expected_exists:
        return [
            f"Expected after.exists={expected_exists} after {method} "
            f"{sorted(expected)}, got {after['exists']!r}"
        ]
    return []


def _check_precond_conditional_date_evaluation(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PRECOND-006: RFC 9110 §13.1.3/§13.1.4/§13.2.2 date-based conditional requests."""
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    method = str(op.get("method", ""))
    if_match = op.get("if_match")
    if_none_match = op.get("if_none_match")
    if_unmodified_since = op.get("if_unmodified_since")
    if_modified_since = op.get("if_modified_since")
    if method not in ("GET", "HEAD", "PUT", "DELETE"):
        raise ValueError(f"Unsupported method {method!r}")
    for field in ("exists", "etag", "last_modified", "body"):
        if field not in before:
            raise ValueError(f"before.{field} is required")

    expected = _expected_conditional_date_statuses(
        method,
        bool(before["exists"]),
        before["etag"],
        _parse_rfc9110_http_date(before["last_modified"]),
        if_match if isinstance(if_match, str) else None,
        if_none_match if isinstance(if_none_match, str) else None,
        if_unmodified_since if isinstance(if_unmodified_since, str) else None,
        if_modified_since if isinstance(if_modified_since, str) else None,
    )
    violations: list[str] = []
    status = resp.get("status")
    if status not in expected:
        violations.append(f"Expected HTTP status in {sorted(expected)}, got {status!r}")
    if expected == {304}:
        violations.extend(_check_304_metadata(before, resp))
    if expected in ({304}, {412}):
        violations.extend(
            _check_conditional_state_unchanged(
                before, after, policy, sorted(expected)[0]
            )
        )
    else:
        violations.extend(_check_expected_existence(method, expected, after))
    return violations


def _check_precond_last_modified_validator_lifecycle(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-PRECOND-007: RFC 4918 §8.8 Last-Modified advances on body change; §8.6 stable on unchanged PUT."""
    before = ex.before or {}
    op = ex.operation or {}
    after = ex.after or {}
    if "body" not in before or "body" not in after:
        raise ValueError("Both before.body and after.body are required")
    violations = check_body_pair(
        before["body"], after["body"], "before.body", "after.body"
    )
    before_lm = before.get("last_modified")
    after_lm = after.get("last_modified")
    if not is_valid_http_date(before_lm):
        violations.append(
            f"before.last_modified must be a valid IMF-fixdate, got {before_lm!r}"
        )
    if not is_valid_http_date(after_lm):
        violations.append(
            f"after.last_modified must be a valid IMF-fixdate, got {after_lm!r}"
        )
    before_dt = _parse_rfc9110_http_date(before_lm)
    after_dt = _parse_rfc9110_http_date(after_lm)
    if violations or before_dt is None or after_dt is None:
        return violations
    if before["body"] != after["body"]:
        if after_dt <= before_dt:
            violations.append(
                f"Last-Modified did not advance on representation change: "
                f"{before_lm!r} -> {after_lm!r}"
            )
    elif (
        op.get("in_place", True)
        and policy.identical_put_last_modified_mode
        == IdenticalPutLastModifiedMode.STABLE
        and before_lm != after_lm
    ):
        violations.append(
            f"Policy IdenticalPutLastModifiedMode.STABLE forbids changing Last-Modified "
            f"on in-place identical-body PUT: {before_lm!r} -> {after_lm!r}"
        )
    return violations


PRECOND_PREDICATES: dict[str, InvariantPredicate] = {
    "precond_strong_etag_and_getetag_consistency": _check_precond_strong_etag_and_getetag_consistency,
    "precond_etag_not_reused_for_different_body": _check_precond_etag_not_reused_for_different_body,
    "precond_put_etag_octet_equality": _check_precond_put_etag_octet_equality,
    "precond_failed_condition_returns_412_and_preserves_state": _check_precond_failed_condition_returns_412_and_preserves_state,
    "precond_caldav_domain_rejection_preserves_collection": _check_precond_caldav_domain_rejection_preserves_collection,
    "precond_conditional_date_evaluation": _check_precond_conditional_date_evaluation,
    "precond_last_modified_validator_lifecycle": _check_precond_last_modified_validator_lifecycle,
}
