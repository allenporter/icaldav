"""Shared RFC 4918 WebDAV Level 2 lock XML, header, and activelock validators."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from urllib.parse import unquote, urlsplit

from ..oracle_policy import (
    LockErrorConditionMode,
    LockRootMode,
    PolicyConfig,
)
from .common import (
    DAV_ERROR_TAG,
    check_dav_error_body,
    is_valid_uri,
    parse_xml_root,
)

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

_VALID_LOCK_DEPTHS = frozenset({"0", "infinity"})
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
