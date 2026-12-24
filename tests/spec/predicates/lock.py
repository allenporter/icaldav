"""RFC 4918 WebDAV Level 2 Locking predicates (`I-LOCK-001` .. `I-LOCK-002`)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import unquote, urlsplit

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    LockDiscoveryOwnerMode,
    LockDiscoveryTokenMode,
    LockErrorConditionMode,
    LockRootMode,
    LockSharedSupportMode,
    LockUnmappedUrlMode,
    PolicyConfig,
    UnlockNonCreatorMode,
)
from .common import (
    DAV_ERROR_TAG,
    InvariantPredicate,
    check_dav_error_body,
    is_valid_uri,
    parse_xml_root,
)

_DAV_PROP = "{DAV:}prop"
_DAV_SUPPORTEDLOCK = "{DAV:}supportedlock"
_DAV_LOCKENTRY = "{DAV:}lockentry"
_DAV_LOCKDISCOVERY = "{DAV:}lockdiscovery"
_DAV_ACTIVELOCK = "{DAV:}activelock"
_DAV_LOCKSCOPE = "{DAV:}lockscope"
_DAV_EXCLUSIVE = "{DAV:}exclusive"
_DAV_SHARED = "{DAV:}shared"
_DAV_LOCKTYPE = "{DAV:}locktype"
_DAV_WRITE = "{DAV:}write"
_DAV_DEPTH = "{DAV:}depth"
_DAV_OWNER = "{DAV:}owner"
_DAV_TIMEOUT = "{DAV:}timeout"
_DAV_LOCKTOKEN = "{DAV:}locktoken"
_DAV_LOCKROOT = "{DAV:}lockroot"
_DAV_HREF = "{DAV:}href"

_DAV_CANNOT_MODIFY_PROTECTED = "{DAV:}cannot-modify-protected-property"
_DAV_NO_CONFLICTING_LOCK = "{DAV:}no-conflicting-lock"
_DAV_LOCK_TOKEN_MATCHES_URI = "{DAV:}lock-token-matches-request-uri"

_VALID_LOCK_DEPTHS = frozenset({"0", "infinity"})
_REJECT_UNMAPPED_STATUSES = frozenset({403, 404, 409, 412, 415, 422})
_EXCLUSIVE_ONLY_REJECT_STATUSES = frozenset({400, 403, 409, 412, 422})
_SCOPE_TAG_BY_NAME = {"exclusive": _DAV_EXCLUSIVE, "shared": _DAV_SHARED}
_SECOND_TIMEOUT_RE = re.compile(r"^Second-([0-9]+)\Z")
_MAX_TIMEOUT_SECONDS = (1 << 32) - 1
_PATH_ABSOLUTE_RE = re.compile(
    r"^/(?!/)(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9\-._~:/?@!$&'()*+,;=])*\Z"
)


def _parse_coded_url(value: object) -> str | None:
    """Parse RFC 4918 §10.5 Coded-URL (`<absolute-URI>`) and return the inner URI."""
    if not isinstance(value, str) or len(value) < 3:
        return None
    if not (value.startswith("<") and value.endswith(">")):
        return None
    inner = value[1:-1]
    return inner if is_valid_uri(inner) else None


def _is_valid_timeout(value: str | None) -> bool:
    """Validate RFC 4918 §10.7 TimeType (`Infinite` or `Second-N` with N <= 2^32 - 1)."""
    if value is None:
        return False
    if value == "Infinite":
        return True
    match = _SECOND_TIMEOUT_RE.fullmatch(value)
    return match is not None and int(match.group(1)) <= _MAX_TIMEOUT_SECONDS


def _is_empty_element(el: ET.Element) -> bool:
    """Return True iff `el` matches XML DTD `EMPTY` (no children and no non-empty text)."""
    return len(el) == 0 and not (el.text or "").strip()


def _is_pcdata_element(el: ET.Element) -> bool:
    """Return True iff `el` matches XML DTD `#PCDATA` (no child elements)."""
    return len(el) == 0


def _has_invalid_simple_ref_path(path_part: str) -> bool:
    """Return True if `path_part` has invalid UTF-8 percent-escapes or dot-segments."""
    for seg in path_part.split("/"):
        try:
            decoded = unquote(seg, errors="strict")
        except UnicodeDecodeError:
            return True
        if decoded in (".", ".."):
            return True
    return False


def _is_simple_ref(value: str | None) -> bool:
    """Validate RFC 4918 §8.3/§14.7 Simple-ref (absolute-URI or path-absolute without dot-segments)."""
    if (
        not value
        or "#" in value
        or any(ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in value)
    ):
        return False
    if is_valid_uri(value):
        return not _has_invalid_simple_ref_path(urlsplit(value).path)
    if not _PATH_ABSOLUTE_RE.fullmatch(value):
        return False
    return not _has_invalid_simple_ref_path(value.split("?", 1)[0])


def _singleton_child(parent: ET.Element, tag: str) -> tuple[ET.Element | None, bool]:
    """Return `(element, duplicated)` for direct child `tag` under `parent`."""
    matches = parent.findall(tag)
    if len(matches) == 1:
        return matches[0], False
    return None, len(matches) > 1


def _xml_infoset_equal(
    left: ET.Element, right: ET.Element, *, check_tail: bool = False
) -> bool:
    """Compare two XML elements for Information Item equality (RFC 4918 §14.17)."""
    if left.tag != right.tag or left.attrib != right.attrib:
        return False
    if (left.text or "") != (right.text or ""):
        return False
    if check_tail and (left.tail or "") != (right.tail or ""):
        return False
    left_children = list(left)
    right_children = list(right)
    if len(left_children) != len(right_children):
        return False
    return all(
        _xml_infoset_equal(lc, rc, check_tail=True)
        for lc, rc in zip(left_children, right_children, strict=True)
    )


def _check_optional_dav_error(
    body: object, expected_tag: str, policy: PolicyConfig
) -> list[str]:
    """Validate `<DAV:error>` per `LockErrorConditionMode` (RFC 4918 §16)."""
    has_body = isinstance(body, (bytes, str)) and bool(body.strip())
    if not has_body:
        if policy.lock_error_condition_mode == LockErrorConditionMode.REQUIRE_XML_ERROR:
            return [f"Expected <DAV:error> containing {expected_tag!r}, got empty body"]
        return []
    if policy.lock_error_condition_mode == LockErrorConditionMode.MAY_OMIT_XML_ERROR:
        root, _ = parse_xml_root(body, DAV_ERROR_TAG)
        if root is None:
            # Non-XML or non-<DAV:error> body (e.g. text/plain or text/html) is allowed
            # when XML error conditions are optional (RFC 4918 §14.5/§16 SHOULD).
            return []
    return check_dav_error_body(body, expected_tag)


def _validate_scope_and_type(
    activelock: ET.Element,
) -> tuple[str | None, list[str]]:
    """Validate singleton `<DAV:lockscope>` and `<DAV:locktype>` on `<DAV:activelock>`."""
    violations: list[str] = []
    scope_el, scope_dup = _singleton_child(activelock, _DAV_LOCKSCOPE)
    scope_tag: str | None = None
    if (
        scope_dup
        or scope_el is None
        or len(scope_el) != 1
        or scope_el[0].tag not in (_DAV_EXCLUSIVE, _DAV_SHARED)
        or not _is_empty_element(scope_el[0])
    ):
        violations.append(
            "activelock must have single <DAV:lockscope> with empty exclusive or shared"
        )
    else:
        scope_tag = scope_el[0].tag
    type_el, type_dup = _singleton_child(activelock, _DAV_LOCKTYPE)
    if (
        type_dup
        or type_el is None
        or len(type_el) != 1
        or type_el[0].tag != _DAV_WRITE
        or not _is_empty_element(type_el[0])
    ):
        violations.append(
            "activelock must have single <DAV:locktype><DAV:write/></DAV:locktype>"
        )
    return scope_tag, violations


def _validate_lockroot(activelock: ET.Element, policy: PolicyConfig) -> list[str]:
    """Validate `<DAV:lockroot><DAV:href>` per RFC 4918 §14.12 and `LockRootMode`."""
    root_el, root_dup = _singleton_child(activelock, _DAV_LOCKROOT)
    if root_dup:
        return ["activelock must contain at most one <DAV:lockroot>"]
    if root_el is None:
        if policy.lock_root_mode == LockRootMode.INCLUDE_LOCKROOT:
            return [
                "activelock must include single <DAV:lockroot><DAV:href>...</DAV:href></DAV:lockroot>"
            ]
        return []
    root_href, href_dup = _singleton_child(root_el, _DAV_HREF)
    if (
        href_dup
        or root_href is None
        or not _is_pcdata_element(root_href)
        or not _is_simple_ref(root_href.text)
    ):
        return ["activelock <DAV:lockroot> must contain single Simple-ref <DAV:href>"]
    return []


def _validate_depth_root_timeout(
    activelock: ET.Element, policy: PolicyConfig
) -> tuple[str | None, list[str]]:
    """Validate `<DAV:depth>`, `<DAV:lockroot>`, and optional `<DAV:timeout>`."""
    violations: list[str] = []
    depth_el, depth_dup = _singleton_child(activelock, _DAV_DEPTH)
    depth_val = (
        depth_el.text if depth_el is not None and _is_pcdata_element(depth_el) else None
    )
    if depth_dup or depth_val not in _VALID_LOCK_DEPTHS:
        violations.append(
            f"activelock <DAV:depth> must be single PCDATA 0 or infinity, got {depth_val!r}"
        )
    violations.extend(_validate_lockroot(activelock, policy))
    timeout_el, timeout_dup = _singleton_child(activelock, _DAV_TIMEOUT)
    if timeout_dup or (
        timeout_el is not None
        and (
            not _is_pcdata_element(timeout_el) or not _is_valid_timeout(timeout_el.text)
        )
    ):
        raw = timeout_el.text if timeout_el is not None else None
        violations.append(f"Invalid <DAV:timeout> element: {raw!r}")
    return depth_val, violations


def _validate_activelock_core(
    activelock: ET.Element, policy: PolicyConfig
) -> tuple[str | None, str | None, list[str]]:
    """Validate required DTD children of `<DAV:activelock>`, returning `(scope_tag, depth, errs)`."""
    scope_tag, scope_errs = _validate_scope_and_type(activelock)
    depth_val, drt_errs = _validate_depth_root_timeout(activelock, policy)
    return scope_tag, depth_val, [*scope_errs, *drt_errs]


def _validate_activelock_token(
    activelock: ET.Element, *, require_token: bool
) -> tuple[str | None, list[str]]:
    """Validate optional/required singleton `<DAV:locktoken><DAV:href>`."""
    token_el, token_dup = _singleton_child(activelock, _DAV_LOCKTOKEN)
    if token_dup:
        return None, ["activelock must contain at most one <DAV:locktoken>"]
    if token_el is None:
        if require_token:
            return None, ["activelock missing required <DAV:locktoken>"]
        return None, []
    href_el, href_dup = _singleton_child(token_el, _DAV_HREF)
    if (
        href_dup
        or href_el is None
        or not _is_pcdata_element(href_el)
        or not is_valid_uri(href_el.text)
    ):
        raw = href_el.text if href_el is not None else None
        return None, [
            f"activelock <DAV:locktoken><DAV:href> must be a valid absolute-URI, got {raw!r}"
        ]
    return href_el.text, []


def _validate_activelock_owner(
    activelock: ET.Element,
    *,
    require_owner: bool,
    expected_owner_xml: str | None,
) -> list[str]:
    """Validate `<DAV:owner>` cardinality and XML Infoset preservation (RFC 4918 §14.17)."""
    owner_el, owner_dup = _singleton_child(activelock, _DAV_OWNER)
    if owner_dup:
        return ["activelock must contain at most one <DAV:owner>"]
    if expected_owner_xml is None:
        return []
    expected_el, parse_errs = parse_xml_root(expected_owner_xml, _DAV_OWNER)
    if parse_errs or expected_el is None:
        return parse_errs
    if len(expected_el) == 0 and not expected_el.text:
        return []
    if owner_el is None:
        return ["activelock missing expected <DAV:owner>"] if require_owner else []
    if not _xml_infoset_equal(owner_el, expected_el):
        return ["activelock <DAV:owner> was altered (must preserve XML Infoset)"]
    return []


def _check_options_class2(resp: dict[str, Any]) -> list[str]:
    """I-LOCK-001 (options): RFC 4918 §18.2 Class 2 DAV and optional Allow headers."""
    violations: list[str] = []
    if resp.get("status") != 200:
        violations.append(f"OPTIONS must return 200, got {resp.get('status')!r}")
    dav_tokens = set(resp.get("dav_tokens") or [])
    for required in ("1", "2"):
        if required not in dav_tokens:
            violations.append(
                f"Class 2 OPTIONS DAV header missing {required!r}: {sorted(dav_tokens)}"
            )
    raw_allow = resp.get("allow_methods")
    if raw_allow is not None:
        allow_methods = set(raw_allow)
        for method in ("LOCK", "UNLOCK"):
            if method not in allow_methods:
                violations.append(
                    f"Class 2 OPTIONS Allow header missing {method!r}: {sorted(allow_methods)}"
                )
    return violations


def _parse_supportedlock_entries(
    root: ET.Element,
) -> tuple[set[tuple[str, str]], list[str]]:
    """Parse `(scope, type)` pairs from `<DAV:supportedlock>` children."""
    entries: set[tuple[str, str]] = set()
    violations: list[str] = []
    for child in root:
        if child.tag != _DAV_LOCKENTRY:
            violations.append(f"Unexpected child in <DAV:supportedlock>: {child.tag!r}")
            continue
        scope_el, scope_dup = _singleton_child(child, _DAV_LOCKSCOPE)
        type_el, type_dup = _singleton_child(child, _DAV_LOCKTYPE)
        if (
            scope_dup
            or type_dup
            or scope_el is None
            or len(scope_el) != 1
            or not _is_empty_element(scope_el[0])
            or type_el is None
            or len(type_el) != 1
            or not _is_empty_element(type_el[0])
        ):
            violations.append(
                "Malformed <DAV:lockentry>: requires single lockscope and locktype"
            )
            continue
        entries.add((scope_el[0].tag, type_el[0].tag))
    return entries, violations


def _check_supportedlock(resp: dict[str, Any], policy: PolicyConfig) -> list[str]:
    """I-LOCK-001 (supportedlock): RFC 4918 §6.7, §15.10, §6.3."""
    if resp.get("status") != 200:
        return [f"DAV:supportedlock propstat must be 200, got {resp.get('status')!r}"]
    root, errs = parse_xml_root(resp.get("supportedlock_xml"), _DAV_SUPPORTEDLOCK)
    if root is None:
        return errs
    entries, violations = _parse_supportedlock_entries(root)
    has_exclusive = (_DAV_EXCLUSIVE, _DAV_WRITE) in entries
    has_shared = (_DAV_SHARED, _DAV_WRITE) in entries
    if (
        policy.lock_shared_support_mode != LockSharedSupportMode.SHARED_ONLY
        and not has_exclusive
    ):
        violations.append("DAV:supportedlock must advertise exclusive write lock")
    if (
        policy.lock_shared_support_mode == LockSharedSupportMode.SHARED_ONLY
        and has_exclusive
    ):
        violations.append(
            "DAV:supportedlock must not advertise exclusive write lock under SHARED_ONLY"
        )
    if (
        policy.lock_shared_support_mode
        in (LockSharedSupportMode.SUPPORT_SHARED, LockSharedSupportMode.SHARED_ONLY)
        and not has_shared
    ):
        violations.append(
            f"DAV:supportedlock must advertise shared write lock under {policy.lock_shared_support_mode.value}"
        )
    if (
        policy.lock_shared_support_mode == LockSharedSupportMode.EXCLUSIVE_ONLY
        and has_shared
    ):
        violations.append(
            "DAV:supportedlock must not advertise shared write lock under EXCLUSIVE_ONLY"
        )
    return violations


def _check_lockdiscovery(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """I-LOCK-001 (lockdiscovery): RFC 4918 §6.8, §14.1, §15.8."""
    if resp.get("status") != 200:
        return [f"DAV:lockdiscovery propstat must be 200, got {resp.get('status')!r}"]
    root, errs = parse_xml_root(resp.get("lockdiscovery_xml"), _DAV_LOCKDISCOVERY)
    if root is None:
        return errs
    violations: list[str] = []
    activelocks = list(root)
    if any(el.tag != _DAV_ACTIVELOCK for el in activelocks):
        violations.append(
            "DAV:lockdiscovery may only contain <DAV:activelock> elements"
        )
    expected_count = op.get("expected_lock_count")
    if isinstance(expected_count, int) and len(activelocks) != expected_count:
        violations.append(
            f"Expected {expected_count} activelock(s), got {len(activelocks)}"
        )
    req_tok = (
        policy.lock_discovery_token_mode == LockDiscoveryTokenMode.EXPOSE_LOCKTOKEN
    )
    req_own = policy.lock_discovery_owner_mode == LockDiscoveryOwnerMode.INCLUDE_OWNER
    expected_owner_xml = op.get("expected_owner_xml")
    for al in activelocks:
        if al.tag != _DAV_ACTIVELOCK:
            continue
        _, _, core_errs = _validate_activelock_core(al, policy)
        _, tok_errs = _validate_activelock_token(al, require_token=req_tok)
        own_errs = _validate_activelock_owner(
            al, require_owner=req_own, expected_owner_xml=expected_owner_xml
        )
        violations.extend([*core_errs, *tok_errs, *own_errs])
    return violations


def _check_proppatch_lock_protected(
    resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """I-LOCK-001 (proppatch_protected): RFC 4918 §15.8/§15.10 protected lock props."""
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"PROPPATCH on protected lock prop must return 207, got {resp.get('status')!r}"
        )
    if resp.get("propstat_status") != 403:
        violations.append(
            f"Protected lock prop propstat must be 403, got {resp.get('propstat_status')!r}"
        )
    violations.extend(
        _check_optional_dav_error(
            resp.get("error_xml"), _DAV_CANNOT_MODIFY_PROTECTED, policy
        )
    )
    return violations


def _check_lock_discovery_and_capabilities(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-LOCK-001: Class 2 OPTIONS, DAV:supportedlock, DAV:lockdiscovery, protected PROPPATCH."""
    op = example.operation or {}
    resp = example.response or {}
    kind = op.get("kind")
    if kind == "options":
        return _check_options_class2(resp)
    if kind == "supportedlock":
        return _check_supportedlock(resp, policy)
    if kind == "lockdiscovery":
        return _check_lockdiscovery(op, resp, policy)
    if kind == "proppatch_protected":
        return _check_proppatch_lock_protected(resp, policy)
    return [f"Unknown I-LOCK-001 operation kind: {kind!r}"]


def _extract_lock_prop_activelocks(
    body_xml: object,
) -> tuple[list[ET.Element] | None, list[str]]:
    """Parse `<DAV:prop><DAV:lockdiscovery><DAV:activelock>...</DAV:lockdiscovery></DAV:prop>`."""
    prop_el, errs = parse_xml_root(body_xml, _DAV_PROP)
    if prop_el is None:
        return None, errs
    ld_el, ld_dup = _singleton_child(prop_el, _DAV_LOCKDISCOVERY)
    if ld_dup or ld_el is None:
        return None, [
            "LOCK response <DAV:prop> must contain single <DAV:lockdiscovery>"
        ]
    children = list(ld_el)
    if any(c.tag != _DAV_ACTIVELOCK for c in children):
        return None, [
            "LOCK response <DAV:lockdiscovery> may only contain <DAV:activelock>"
        ]
    if not children:
        return None, [
            "LOCK response <DAV:lockdiscovery> must contain at least one <DAV:activelock>"
        ]
    return children, []


def _check_granted_match(
    al: ET.Element,
    *,
    scope_tag: str | None,
    depth_val: str | None,
    expected_scope_tag: str | None,
    expected_depth: str,
    expected_owner: str | None,
) -> list[str]:
    """Validate depth, scope, and unconditional owner preservation on the granted activelock."""
    violations = _validate_activelock_owner(
        al,
        require_owner=expected_owner is not None,
        expected_owner_xml=expected_owner,
    )
    if depth_val != expected_depth:
        violations.append(
            f"Granted activelock depth {depth_val!r} != expected {expected_depth!r}"
        )
    if expected_scope_tag is not None and scope_tag != expected_scope_tag:
        violations.append(
            f"Granted activelock scope {scope_tag!r} != expected {expected_scope_tag!r}"
        )
    return violations


def _match_granted_activelocks(
    activelocks: list[ET.Element],
    *,
    header_token: str | None,
    expected_scope: str,
    expected_depth: str,
    expected_owner: str | None,
    policy: PolicyConfig,
) -> list[str]:
    """Validate all `<DAV:activelock>` entries and verify `header_token` matches exactly once."""
    violations: list[str] = []
    match_count = 0
    expected_scope_tag = _SCOPE_TAG_BY_NAME.get(expected_scope)
    req_sibling_tok = (
        policy.lock_discovery_token_mode == LockDiscoveryTokenMode.EXPOSE_LOCKTOKEN
    )
    for al in activelocks:
        scope_tag, depth_val, core_errs = _validate_activelock_core(al, policy)
        tok_uri, tok_errs = _validate_activelock_token(al, require_token=False)
        violations.extend([*core_errs, *tok_errs])
        if header_token is not None and tok_uri == header_token:
            match_count += 1
            violations.extend(
                _check_granted_match(
                    al,
                    scope_tag=scope_tag,
                    depth_val=depth_val,
                    expected_scope_tag=expected_scope_tag,
                    expected_depth=expected_depth,
                    expected_owner=expected_owner,
                )
            )
        elif tok_uri is None and req_sibling_tok:
            violations.append("Sibling activelock missing <DAV:locktoken>")
    if header_token is not None and match_count != 1:
        violations.append(
            f"Expected Lock-Token {header_token!r} exactly once in <DAV:lockdiscovery>, "
            f"found {match_count}"
        )
    return violations


def _validate_granted_lock_response(
    op: dict[str, Any],
    resp: dict[str, Any],
    *,
    expected_status: int,
    existing_tokens: set[str],
    policy: PolicyConfig,
) -> list[str]:
    """Validate a successful LOCK creation (200/201) response unconditionally per §9.10.1."""
    violations: list[str] = []
    if resp.get("status") != expected_status:
        violations.append(
            f"Expected status {expected_status}, got {resp.get('status')!r}"
        )
    header_token = _parse_coded_url(resp.get("lock_token_header"))
    if header_token is None:
        violations.append(
            f"LOCK creation response must include valid Coded-URL Lock-Token header, "
            f"got {resp.get('lock_token_header')!r}"
        )
    elif header_token in existing_tokens:
        violations.append(
            f"Lock token {header_token!r} is not unique (reused existing token)"
        )
    activelocks, parse_errs = _extract_lock_prop_activelocks(resp.get("body_xml"))
    if activelocks is None:
        return [*violations, *parse_errs]
    violations.extend(
        _match_granted_activelocks(
            activelocks,
            header_token=header_token,
            expected_scope=op.get("scope", "exclusive"),
            expected_depth=op.get("depth") or "infinity",
            expected_owner=op.get("owner_xml"),
            policy=policy,
        )
    )
    return violations


def _check_lock_create_rejection(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    policy: PolicyConfig,
) -> list[str] | None:
    """Return violation list if LOCK creation must be rejected, else None."""
    depth = op.get("depth")
    if depth is not None and depth not in _VALID_LOCK_DEPTHS:
        return (
            []
            if resp.get("status") == 400
            else [
                f"Invalid LOCK Depth {depth!r} must return 400, got {resp.get('status')!r}"
            ]
        )
    if before.get("parent_exists", True) is False:
        return (
            []
            if resp.get("status") == 409
            else [
                (
                    "LOCK with missing intermediate collection must return 409, "
                    f"got {resp.get('status')!r}"
                )
            ]
        )
    req_scope = op.get("scope", "exclusive")
    if (
        req_scope == "shared"
        and policy.lock_shared_support_mode == LockSharedSupportMode.EXCLUSIVE_ONLY
    ):
        status = resp.get("status")
        return (
            []
            if status in _EXCLUSIVE_ONLY_REJECT_STATUSES
            else [
                (
                    "Shared LOCK under EXCLUSIVE_ONLY must return 400/403/409/412/422, "
                    f"got {status!r}"
                )
            ]
        )
    if (
        req_scope == "exclusive"
        and policy.lock_shared_support_mode == LockSharedSupportMode.SHARED_ONLY
    ):
        status = resp.get("status")
        return (
            []
            if status in _EXCLUSIVE_ONLY_REJECT_STATUSES
            else [
                (
                    "Exclusive LOCK under SHARED_ONLY must return 400/403/409/412/422, "
                    f"got {status!r}"
                )
            ]
        )
    return None


def _check_lock_create(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    """I-LOCK-002 (lock_create): RFC 4918 §6.1, §6.2, §9.10.1, §9.10.3, §9.10.5, §9.10.6."""
    rejection = _check_lock_create_rejection(before, op, resp, policy)
    if rejection is not None:
        return rejection
    req_scope = op.get("scope", "exclusive")
    existing_scopes = set(before.get("existing_scopes") or [])
    conflicts = ("exclusive" in existing_scopes) or (
        req_scope == "exclusive" and bool(existing_scopes)
    )
    if conflicts:
        violations: list[str] = []
        if resp.get("status") != 423:
            violations.append(
                f"Conflicting LOCK must return 423, got {resp.get('status')!r}"
            )
        violations.extend(
            _check_optional_dav_error(
                resp.get("body_xml"), _DAV_NO_CONFLICTING_LOCK, policy
            )
        )
        return violations
    existing_tokens = set(before.get("existing_tokens") or [])
    return _validate_granted_lock_response(
        op, resp, expected_status=200, existing_tokens=existing_tokens, policy=policy
    )


def _check_lock_unmapped(
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    """I-LOCK-002 (lock_unmapped): RFC 4918 §7.3, §9.10.4 vs RFC 4791 §4.2(a)."""
    mode = policy.lock_unmapped_url_mode
    if mode == LockUnmappedUrlMode.REJECT_UNMAPPED:
        status = resp.get("status")
        if status not in _REJECT_UNMAPPED_STATUSES:
            return [
                (
                    "Unmapped LOCK under REJECT_UNMAPPED must return "
                    "403/404/409/412/415/422 (not 405 Method Not Allowed), "
                    f"got {status!r}"
                )
            ]
        return []
    if mode == LockUnmappedUrlMode.LOCK_NULL_RESOURCE:
        status = resp.get("status")
        expected = status if status in (200, 201) else 200
        violations = _validate_granted_lock_response(
            op, resp, expected_status=expected, existing_tokens=set(), policy=policy
        )
        if after.get("exists_after_unlock") is True:
            violations.append("LOCK_NULL_RESOURCE must disappear after UNLOCK")
        return violations
    violations = _validate_granted_lock_response(
        op, resp, expected_status=201, existing_tokens=set(), policy=policy
    )
    if after.get("exists_after_unlock") is False:
        violations.append(
            "CREATE_EMPTY_201 resource should persist after UNLOCK (RFC 4918 §9.10.4)"
        )
    return violations


def _validate_refreshed_activelocks(
    activelocks: list[ET.Element],
    *,
    submitted_token: str,
    expected_depth: str | None,
    policy: PolicyConfig,
) -> list[str]:
    """Validate `<DAV:activelock>` elements in a LOCK refresh response."""
    violations: list[str] = []
    match_count = 0
    req_sibling_tok = (
        policy.lock_discovery_token_mode == LockDiscoveryTokenMode.EXPOSE_LOCKTOKEN
    )
    for al in activelocks:
        _, depth_val, core_errs = _validate_activelock_core(al, policy)
        tok_uri, tok_errs = _validate_activelock_token(al, require_token=False)
        violations.extend([*core_errs, *tok_errs])
        if tok_uri == submitted_token:
            match_count += 1
            if expected_depth is not None and depth_val != expected_depth:
                violations.append(
                    f"Refreshed lock depth changed to {depth_val!r} "
                    f"(expected {expected_depth!r}; RFC 4918 §9.10.2 ignores Depth)"
                )
        elif tok_uri is None and req_sibling_tok:
            violations.append("Sibling activelock missing <DAV:locktoken>")
    if req_sibling_tok and match_count != 1:
        violations.append(
            f"Expected refreshed token {submitted_token!r} exactly once in "
            f"<DAV:lockdiscovery>, found {match_count}"
        )
    return violations


def _check_lock_refresh(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    """I-LOCK-002 (lock_refresh): RFC 4918 §7.7, §9.10.2, §9.10.6."""
    submitted_token = op.get("if_token")
    if not isinstance(submitted_token, str) or not submitted_token:
        return (
            []
            if resp.get("status") in (400, 412)
            else [
                (
                    "LOCK refresh without If lock token must return 400 or 412, "
                    f"got {resp.get('status')!r}"
                )
            ]
        )
    in_scope_tokens = set(before.get("in_scope_tokens") or [])
    if submitted_token not in in_scope_tokens:
        violations: list[str] = []
        if resp.get("status") != 412:
            violations.append(
                f"LOCK refresh with invalid/out-of-scope token must return 412, "
                f"got {resp.get('status')!r}"
            )
        violations.extend(
            _check_optional_dav_error(
                resp.get("body_xml"), _DAV_LOCK_TOKEN_MATCHES_URI, policy
            )
        )
        return violations
    violations = []
    if resp.get("status") != 200:
        violations.append(
            f"Valid LOCK refresh must return 200, got {resp.get('status')!r}"
        )
    if resp.get("lock_token_header") is not None:
        violations.append(
            "LOCK refresh response must not include Lock-Token header (RFC 4918 §9.10.2)"
        )
    activelocks, parse_errs = _extract_lock_prop_activelocks(resp.get("body_xml"))
    if activelocks is None:
        return [*violations, *parse_errs]
    violations.extend(
        _validate_refreshed_activelocks(
            activelocks,
            submitted_token=submitted_token,
            expected_depth=op.get("expected_depth"),
            policy=policy,
        )
    )
    return violations


def _is_unlock_authorized(op: dict[str, Any], policy: PolicyConfig) -> bool:
    """Return True iff the caller is authorized to UNLOCK per RFC 3744 §3.5."""
    if bool(op.get("is_creator", True)):
        return True
    return (
        bool(op.get("has_unlock_privilege"))
        and policy.unlock_non_creator_mode
        == UnlockNonCreatorMode.CREATOR_OR_UNLOCK_PRIVILEGE
    )


def _check_unlock(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    """I-LOCK-002 (unlock): RFC 4918 §9.11, §9.11.1, §10.5; RFC 3744 §3.5."""
    token = _parse_coded_url(op.get("lock_token_header"))
    if token is None:
        return (
            []
            if resp.get("status") == 400
            else [
                (
                    "UNLOCK without valid Lock-Token header must return 400, "
                    f"got {resp.get('status')!r}"
                )
            ]
        )
    if token not in set(before.get("in_scope_tokens") or []):
        violations: list[str] = []
        if resp.get("status") != 409:
            violations.append(
                f"UNLOCK with unknown/out-of-scope token must return 409, "
                f"got {resp.get('status')!r}"
            )
        violations.extend(
            _check_optional_dav_error(
                resp.get("body_xml"), _DAV_LOCK_TOKEN_MATCHES_URI, policy
            )
        )
        return violations
    if not _is_unlock_authorized(op, policy):
        return (
            []
            if resp.get("status") == 403
            else [f"Unauthorized UNLOCK must return 403, got {resp.get('status')!r}"]
        )
    violations = []
    if resp.get("status") not in (200, 204):
        violations.append(
            f"Valid UNLOCK must return 200 or 204, got {resp.get('status')!r}"
        )
    if token in set(after.get("active_tokens") or []):
        violations.append(f"Unlocked token {token!r} still active after UNLOCK")
    return violations


def _check_lock_lifecycle_and_compatibility(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-LOCK-002: LOCK creation, unmapped URLs, compatibility, refresh, and UNLOCK."""
    before = example.before or {}
    op = example.operation or {}
    resp = example.response or {}
    after = example.after or {}
    kind = op.get("kind")
    if kind == "lock_create":
        return _check_lock_create(before, op, resp, policy)
    if kind == "lock_unmapped":
        return _check_lock_unmapped(op, resp, after, policy)
    if kind == "lock_refresh":
        return _check_lock_refresh(before, op, resp, policy)
    if kind == "unlock":
        return _check_unlock(before, op, resp, after, policy)
    return [f"Unknown I-LOCK-002 operation kind: {kind!r}"]


LOCK_PREDICATES: dict[str, InvariantPredicate] = {
    "lock_discovery_and_capabilities": _check_lock_discovery_and_capabilities,
    "lock_lifecycle_and_compatibility": _check_lock_lifecycle_and_compatibility,
}
