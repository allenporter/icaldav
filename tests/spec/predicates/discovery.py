"""CalDAV/WebDAV discovery invariant predicates (`I-DISCOVERY-001`..`I-DISCOVERY-006`)."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    CalendarHomeSetAllpropMode,
    PolicyConfig,
    WellKnownAuthMode,
)
from .common import InvariantPredicate

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_DAV_HREF = "{DAV:}href"
_DAV_UNAUTHENTICATED = "{DAV:}unauthenticated"
_DAV_COLLECTION = "{DAV:}collection"
_CALDAV_CALENDAR = "{urn:ietf:params:xml:ns:caldav}calendar"
_CALDAV_HOME_SET = "{urn:ietf:params:xml:ns:caldav}calendar-home-set"
_WELL_KNOWN_PATH = "/.well-known/caldav"


def _is_http_or_path_absolute_uri(raw: Any) -> bool:
    """Return True for non-empty ASCII `http://`, `https://`, or path-absolute (`/…`) URIs."""
    if not isinstance(raw, str) or not raw:
        return False
    if any(ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in raw):
        return False
    parsed = urlsplit(raw)
    if parsed.scheme:
        return parsed.scheme.lower() in ("http", "https") and bool(parsed.netloc)
    return not parsed.netloc and raw.startswith("/")


def _check_well_known_server(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    status = resp.get("status")
    authenticated = bool(op.get("authenticated", False))
    if (
        status == 401
        and not authenticated
        and policy.well_known_auth_mode == WellKnownAuthMode.MAY_REQUIRE_AUTH
    ):
        www_auth = resp.get("www_authenticate")
        if not isinstance(www_auth, str) or not www_auth.strip():
            return [
                "RFC 6764 §5 / RFC 9110 §15.5.2: 401 on /.well-known/caldav must include WWW-Authenticate"
            ]
        return []
    if status not in _REDIRECT_STATUSES:
        return [
            f"RFC 6764 §5: /.well-known/caldav must redirect (301/302/303/307/308), got {status!r}"
        ]
    location = resp.get("location")
    if not isinstance(location, str) or not location.strip():
        return [
            f"RFC 6764 §5: redirect {status} on /.well-known/caldav missing Location header"
        ]
    loc_path = urlsplit(location.strip()).path.rstrip("/") or "/"
    if loc_path == _WELL_KNOWN_PATH:
        return [
            f"RFC 6764 §5: /.well-known/caldav must redirect to actual context path, not {location!r}"
        ]
    return []


def _check_well_known_client(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("succeeded") is not True:
        violations.append(
            "RFC 6764 §5/§6: client must follow HTTP redirect on /.well-known/caldav"
        )
    expected = op.get("expected_target")
    followed = resp.get("followed_target")
    if expected is not None and followed != expected:
        violations.append(
            f"RFC 6764 §5/§6: client followed {followed!r}, expected {expected!r}"
        )
    return violations


def _check_well_known_caldav_redirect(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-DISCOVERY-001: RFC 6764 §5/§6 well-known redirect and client handling."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "well_known_request":
        return _check_well_known_server(op, resp, policy)
    if kind == "client_redirect":
        return _check_well_known_client(op, resp)
    raise ValueError(f"Unknown I-DISCOVERY-001 operation kind: {kind!r}")


def _check_authenticated_principal(
    resp: dict[str, Any], after: dict[str, Any]
) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207 or resp.get("prop_status") != 200:
        return [
            f"RFC 5397 §3: authenticated PROPFIND must return 207/200, got "
            f"{resp.get('status')!r}/{resp.get('prop_status')!r}"
        ]
    child_tags = resp.get("child_tags")
    if child_tags != [_DAV_HREF]:
        violations.append(
            f"RFC 5397 §3: authenticated DAV:current-user-principal must contain single "
            f"<DAV:href>, got {child_tags!r}"
        )
    href = resp.get("href")
    if not _is_http_or_path_absolute_uri(href):
        violations.append(
            f"RFC 5397 §3: DAV:current-user-principal href must be an http(s) or "
            f"path-absolute URL, got {href!r}"
        )
    principal_urls = after.get("principal_urls")
    if principal_urls is not None and href not in principal_urls:
        violations.append(
            f"RFC 5397 §3: DAV:current-user-principal href {href!r} must match "
            f"principal-URL/alternate-URI-set {principal_urls!r}"
        )
    return violations


def _check_unauthenticated_principal(resp: dict[str, Any]) -> list[str]:
    status = resp.get("status")
    if status == 401:
        return []
    if status != 207 or resp.get("prop_status") != 200:
        return [
            f"RFC 5397 §3: unauthenticated PROPFIND must return 401 or 207/200, got "
            f"{status!r}/{resp.get('prop_status')!r}"
        ]
    child_tags = resp.get("child_tags")
    if child_tags != [_DAV_UNAUTHENTICATED]:
        return [
            f"RFC 5397 §3: unauthenticated DAV:current-user-principal must contain only "
            f"<DAV:unauthenticated/>, got {child_tags!r}"
        ]
    return []


def _check_proppatch_protected(resp: dict[str, Any]) -> list[str]:
    status = resp.get("status")
    if status in (403, 405):
        return []
    if status == 207 and resp.get("prop_status") == 403:
        return []
    return [
        f"RFC 5397 §3: PROPPATCH on protected DAV:current-user-principal must be rejected "
        f"(403/405 or 207/403), got {status!r}/{resp.get('prop_status')!r}"
    ]


def _check_current_user_principal_semantics(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-DISCOVERY-002: RFC 5397 §3 DAV:current-user-principal grammar and protection."""
    del policy
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    kind = op.get("kind")
    if kind == "authenticated_propfind":
        return _check_authenticated_principal(resp, after)
    if kind == "unauthenticated_propfind":
        return _check_unauthenticated_principal(resp)
    if kind == "proppatch_protected":
        return _check_proppatch_protected(resp)
    raise ValueError(f"Unknown I-DISCOVERY-002 operation kind: {kind!r}")


def _check_principal_home_set(resp: dict[str, Any]) -> list[str]:
    if resp.get("status") != 207 or resp.get("prop_status") != 200:
        return [
            f"RFC 4791 §6.2.1: CALDAV:calendar-home-set PROPFIND must return 207/200, got "
            f"{resp.get('status')!r}/{resp.get('prop_status')!r}"
        ]
    child_tags = resp.get("child_tags")
    hrefs = resp.get("hrefs")
    if not isinstance(child_tags, list) or not isinstance(hrefs, list):
        raise ValueError("RFC 4791 §6.2.1: child_tags and hrefs must be lists")
    violations: list[str] = []
    if any(tag != _DAV_HREF for tag in child_tags):
        violations.append(
            f"RFC 4791 §6.2.1: CALDAV:calendar-home-set may only contain <DAV:href>, got {child_tags!r}"
        )
    if len(child_tags) != len(hrefs) or any(
        not _is_http_or_path_absolute_uri(h) for h in hrefs
    ):
        violations.append(
            f"RFC 4791 §6.2.1: every CALDAV:calendar-home-set <DAV:href> must be a valid URI, got {hrefs!r}"
        )
    return violations


def _check_allprop_home_set(resp: dict[str, Any], policy: PolicyConfig) -> list[str]:
    if resp.get("status") != 207:
        return [f"PROPFIND DAV:allprop must return 207, got {resp.get('status')!r}"]
    returned = resp.get("returned_prop_tags") or []
    if (
        policy.calendar_home_set_allprop_mode == CalendarHomeSetAllpropMode.EXCLUDE
        and _CALDAV_HOME_SET in returned
    ):
        return [
            "RFC 4791 §6.2.1: bare PROPFIND DAV:allprop SHOULD NOT return CALDAV:calendar-home-set"
        ]
    return []


def _check_calendar_resourcetype(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    if resp.get("status") != 207 or resp.get("prop_status") != 200:
        return [
            f"RFC 4791 §4.2: DAV:resourcetype PROPFIND must return 207/200, got "
            f"{resp.get('status')!r}/{resp.get('prop_status')!r}"
        ]
    resourcetype = resp.get("resourcetype") or []
    if op.get("expect_calendar"):
        missing = [
            tag
            for tag in (_DAV_COLLECTION, _CALDAV_CALENDAR)
            if tag not in resourcetype
        ]
        if missing:
            return [
                f"RFC 4791 §4.2: calendar collection DAV:resourcetype missing {missing!r} "
                f"(got {resourcetype!r})"
            ]
        return []
    if _CALDAV_CALENDAR in resourcetype:
        return [
            f"RFC 4791 §4.2: non-calendar collection must not report CALDAV:calendar: {resourcetype!r}"
        ]
    return []


def _check_calendar_home_set_and_resourcetype(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-DISCOVERY-003: RFC 4791 §4.2 & §6.2.1 calendar-home-set and calendar resourcetype."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "principal_home_set":
        return _check_principal_home_set(resp)
    if kind == "allprop_home_set":
        return _check_allprop_home_set(resp, policy)
    if kind == "calendar_resourcetype":
        return _check_calendar_resourcetype(op, resp)
    raise ValueError(f"Unknown I-DISCOVERY-003 operation kind: {kind!r}")


def _check_calendar_collection_resourcetype(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    if resp.get("status") != 207 or resp.get("prop_status") != 200:
        return [
            f"RFC 4791 §4.2: DAV:resourcetype PROPFIND must return 207/200, got "
            f"{resp.get('status')!r}/{resp.get('prop_status')!r}"
        ]
    rt = resp.get("resourcetype")
    if not isinstance(rt, list):
        return [f"RFC 4791 §4.2: resourcetype must be a list of Clark tags, got {rt!r}"]
    rkind = op.get("resource_kind")
    if rkind == "calendar":
        missing = [t for t in (_DAV_COLLECTION, _CALDAV_CALENDAR) if t not in rt]
        return (
            [
                f"RFC 4791 §4.2: calendar DAV:resourcetype missing {missing!r} (got {rt!r})"
            ]
            if missing
            else []
        )
    if rkind == "ordinary_collection":
        violations: list[str] = []
        if _DAV_COLLECTION not in rt:
            violations.append(
                f"Ordinary collection DAV:resourcetype missing DAV:collection (got {rt!r})"
            )
        if _CALDAV_CALENDAR in rt:
            violations.append(
                f"Ordinary collection must not report CALDAV:calendar (got {rt!r})"
            )
        return violations
    if rkind == "resource":
        forbidden = [t for t in (_DAV_COLLECTION, _CALDAV_CALENDAR) if t in rt]
        return (
            [
                f"Leaf resource must not report collection/calendar resourcetype: {forbidden!r}"
            ]
            if forbidden
            else []
        )
    raise ValueError(f"Unknown resource_kind: {rkind!r}")


def _check_calendar_collection_semantics(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-DISCOVERY-004: RFC 4791 §4.2 calendar resourcetype and nested calendar prohibition."""
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    kind = op.get("kind")
    if kind == "resourcetype":
        return _check_calendar_collection_resourcetype(op, resp)
    if kind == "nested_calendar_forbidden":
        violations: list[str] = []
        status = resp.get("status")
        if not isinstance(status, int) or not (400 <= status < 500):
            violations.append(
                f"RFC 4791 §4.2: nested calendar collection MUST be rejected with 4xx, got {status!r}"
            )
        if after.get("exists") is not False:
            violations.append(
                f"RFC 4791 §4.2: rejected nested MKCALENDAR must verify after.exists is False, got {after.get('exists')!r}"
            )
        return violations
    raise ValueError(f"Unknown I-DISCOVERY-004 operation kind: {kind!r}")


def _has_www_authenticate(resp: dict[str, Any]) -> bool:
    www_auth = resp.get("www_authenticate")
    return isinstance(www_auth, str) and bool(www_auth.strip())


def _check_401_with_challenge(resp: dict[str, Any], context: str) -> list[str]:
    status = resp.get("status")
    if status != 401:
        return [f"RFC 6764 §7: {context} MUST return 401 Unauthorized, got {status!r}"]
    if not _has_www_authenticate(resp):
        return [
            f"RFC 6764 §7 / RFC 9110 §15.5.2: {context} 401 response missing WWW-Authenticate"
        ]
    return []


def _check_non_cup_unauthenticated_propfind(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    status = resp.get("status")
    if op.get("target_kind") == "well_known":
        return _check_well_known_server(
            {"method": "PROPFIND", "authenticated": False}, resp, policy
        )
    if status == 401:
        return (
            []
            if _has_www_authenticate(resp)
            else ["RFC 9110 §15.5.2: 401 missing WWW-Authenticate"]
        )
    if status == 403:
        return []
    if status == 207:
        if op.get("propname"):
            if resp.get("cup_child_tags") or resp.get("cup_text"):
                return [
                    "RFC 4918 §9.1 / RFC 6764 §7: DAV:propname MUST NOT return DAV:current-user-principal value"
                ]
            return []
        returned = resp.get("returned_prop_tags") or []
        if "{DAV:}current-user-principal" in returned:
            return [
                "RFC 6764 §7: unauthenticated 207 PROPFIND MUST NOT expose DAV:current-user-principal"
            ]
        return []
    return [
        f"Unauthenticated non-principal PROPFIND must return 401, 403, or 207 without DAV:current-user-principal, got {status!r}"
    ]


def _check_authenticated_cup_endpoint(
    op: dict[str, Any], resp: dict[str, Any], after: dict[str, Any]
) -> list[str]:
    if op.get("acl_allows_read", True):
        return _check_authenticated_principal(resp, after)
    status = resp.get("status")
    return (
        []
        if status == 403
        else [f"Expected 403 when ACL denies authenticated read, got {status!r}"]
    )


def _check_unauthenticated_cup_propfind(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    target_kind = op.get("target_kind")
    if not op.get("requests_current_user_principal", False):
        return _check_non_cup_unauthenticated_propfind(op, resp, policy)
    if target_kind == "well_known":
        return _check_well_known_server(
            {"method": "PROPFIND", "authenticated": False}, resp, policy
        )
    if target_kind == "endpoint":
        return _check_401_with_challenge(
            resp, "unauthenticated PROPFIND retrieving DAV:current-user-principal"
        )
    raise ValueError(f"Unknown target_kind: {target_kind!r}")


def _check_current_user_principal_auth_enforcement(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-DISCOVERY-005: RFC 6764 §7 server auth enforcement for DAV:current-user-principal PROPFIND."""
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    if op.get("kind") != "propfind_with_auth":
        raise ValueError(f"Unknown I-DISCOVERY-005 operation kind: {op.get('kind')!r}")

    auth_state = op.get("auth_state")
    if auth_state == "invalid_credentials":
        return _check_401_with_challenge(resp, "invalid credentials on PROPFIND")
    if auth_state == "unauthenticated":
        return _check_unauthenticated_cup_propfind(op, resp, policy)
    if auth_state == "authenticated":
        target_kind = op.get("target_kind")
        if target_kind == "well_known":
            return _check_well_known_server(
                {"method": "PROPFIND", "authenticated": True}, resp, policy
            )
        if target_kind == "endpoint":
            return _check_authenticated_cup_endpoint(op, resp, after)
        raise ValueError(f"Unknown target_kind: {target_kind!r}")
    raise ValueError(f"Unknown auth_state: {auth_state!r}")


def _check_follow_discovery_redirects(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    violations: list[str] = []
    if resp.get("succeeded") is not True:
        violations.append(
            "RFC 6764 §5/§6: client discovery PROPFIND redirect sequence did not succeed"
        )
    for field_op, field_resp, label in (
        ("expected_methods", "observed_methods", "HTTP methods"),
        ("expected_depths", "observed_depths", "Depth headers"),
        ("expected_auth_headers", "observed_auth_headers", "Authorization headers"),
    ):
        expected = op.get(field_op)
        observed = resp.get(field_resp)
        if expected is not None and observed != expected:
            violations.append(
                f"RFC 6764 §5/§6: {label} mismatch: got {observed!r}, expected {expected!r}"
            )
    expected_target = op.get("expected_target")
    followed_target = resp.get("followed_target")
    if expected_target is not None and followed_target != expected_target:
        violations.append(
            f"RFC 6764 §5/§6: followed target {followed_target!r} != expected {expected_target!r}"
        )
    if "expected_result" in op and resp.get("result") != op["expected_result"]:
        violations.append(
            f"Discovery result {resp.get('result')!r} != expected {op['expected_result']!r}"
        )
    return violations


def _check_reject_unsafe_redirect(resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("rejected") is not True or resp.get("error_raised") is not True:
        violations.append(
            "RFC 6764 §5/§6/§8: unsafe or invalid redirect MUST be rejected with an error"
        )
    if resp.get("auth_sent_on_downgrade_or_cross_origin") is True:
        violations.append(
            "Client MUST NOT send Authorization across HTTPS downgrade or cross-origin redirect"
        )
    return violations


def _check_well_known_fallback(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    probed = resp.get("probed_paths") or []
    initial_status = op.get("initial_status")
    redirected = bool(op.get("redirected_before_error", False))
    expected_fallback = initial_status in (404, 405) and not redirected
    if expected_fallback:
        if probed != [_WELL_KNOWN_PATH, "/"]:
            violations.append(
                f"RFC 6764 §6: expected initial well-known fallback ['/.well-known/caldav', '/'], got {probed!r}"
            )
        if resp.get("succeeded") is not True:
            violations.append("RFC 6764 §6: fallback discovery to '/' did not succeed")
        return violations

    if "/" in probed[1:]:
        violations.append(
            f"RFC 6764 §6: client MUST NOT fall back to '/' on 401 or post-redirect error, probed {probed!r}"
        )
    if resp.get("succeeded") is not False:
        violations.append("Non-fallback error case must not report succeeded=True")
    expected_err = "auth" if initial_status in (401, 403) else "http"
    if resp.get("error_kind") != expected_err:
        violations.append(
            f"Expected error_kind={expected_err!r} for status {initial_status!r}, got {resp.get('error_kind')!r}"
        )
    return violations


def _check_client_discovery_redirect_semantics(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-DISCOVERY-006: RFC 6764 §5/§6 client redirect, method/Depth preservation, and auth/HTTPS safety."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "follow_discovery_redirects":
        return _check_follow_discovery_redirects(op, resp)
    if kind == "reject_unsafe_or_invalid_redirect":
        return _check_reject_unsafe_redirect(resp)
    if kind == "well_known_fallback":
        return _check_well_known_fallback(op, resp)
    raise ValueError(f"Unknown I-DISCOVERY-006 operation kind: {kind!r}")


def _check_options_calendar_access_advertisement(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-DISCOVERY-007: RFC 4791 §5.1 OPTIONS DAV 'calendar-access' advertisement."""
    op = ex.operation or {}
    resp = ex.response or {}
    if op.get("kind") != "options_calendar_access":
        raise ValueError(f"Unknown I-DISCOVERY-007 operation kind: {op.get('kind')!r}")
    if resp.get("status") != 200:
        return [
            f"RFC 4791 §5.1: expected 200 OK for OPTIONS, got {resp.get('status')!r}"
        ]
    tokens = {
        str(tok).strip().lower()
        for tok in (resp.get("dav_tokens") or [])
        if str(tok).strip()
    }
    violations: list[str] = []
    if "calendar-access" not in tokens:
        violations.append(
            f"RFC 4791 §5.1: OPTIONS DAV header missing 'calendar-access', got {sorted(tokens)}"
        )
    if "access-control" not in tokens:
        violations.append(
            f"RFC 4791 §5.1/§6.1: OPTIONS DAV header missing 'access-control', got {sorted(tokens)}"
        )
    return violations


DISCOVERY_PREDICATES: dict[str, InvariantPredicate] = {
    "well_known_caldav_redirect": _check_well_known_caldav_redirect,
    "current_user_principal_semantics": _check_current_user_principal_semantics,
    "calendar_home_set_and_resourcetype": _check_calendar_home_set_and_resourcetype,
    "calendar_collection_semantics": _check_calendar_collection_semantics,
    "current_user_principal_auth_enforcement": _check_current_user_principal_auth_enforcement,
    "client_discovery_redirect_semantics": _check_client_discovery_redirect_semantics,
    "options_calendar_access_advertisement": _check_options_calendar_access_advertisement,
}
