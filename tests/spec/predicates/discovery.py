"""CalDAV/WebDAV discovery invariant predicates (`I-DISCOVERY-001`..`I-DISCOVERY-004`)."""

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
    return [f"Unknown I-DISCOVERY-001 operation kind: {kind!r}"]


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
    return [f"Unknown I-DISCOVERY-002 operation kind: {kind!r}"]


def _check_principal_home_set(resp: dict[str, Any]) -> list[str]:
    if resp.get("status") != 207 or resp.get("prop_status") != 200:
        return [
            f"RFC 4791 §6.2.1: CALDAV:calendar-home-set PROPFIND must return 207/200, got "
            f"{resp.get('status')!r}/{resp.get('prop_status')!r}"
        ]
    child_tags = resp.get("child_tags")
    hrefs = resp.get("hrefs")
    if not isinstance(child_tags, list) or not isinstance(hrefs, list):
        return ["RFC 4791 §6.2.1: child_tags and hrefs must be lists"]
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
    return [f"Unknown I-DISCOVERY-003 operation kind: {kind!r}"]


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
    return [f"Unknown resource_kind: {rkind!r}"]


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
    return [f"Unknown I-DISCOVERY-004 operation kind: {kind!r}"]


DISCOVERY_PREDICATES: dict[str, InvariantPredicate] = {
    "well_known_caldav_redirect": _check_well_known_caldav_redirect,
    "current_user_principal_semantics": _check_current_user_principal_semantics,
    "calendar_home_set_and_resourcetype": _check_calendar_home_set_and_resourcetype,
    "calendar_collection_semantics": _check_calendar_collection_semantics,
}
