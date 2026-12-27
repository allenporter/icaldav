"""RFC 3744 principal property predicates (`I-ACL-005`, `I-ACL-006`, `I-ACL-014`)."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    NonGroupMemberSetMode,
    PolicyConfig,
    PrincipalGroupPropsAllpropMode,
    PrincipalPropsAllpropMode,
)
from .acl_methods import dispatch_acl_kind
from .common import InvariantPredicate, normalize_href_path, parse_xml_root

_DAV_PRINCIPAL_URL = "{DAV:}principal-URL"


def _is_valid_principal_href(raw: object) -> bool:
    """Return True for non-empty trimmed ASCII http(s) or path-absolute (`/…`) URIs."""
    if not isinstance(raw, str) or not raw:
        return False
    if any(ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in raw):
        return False
    parsed = urlsplit(raw)
    if parsed.scheme:
        return parsed.scheme.lower() in ("http", "https") and bool(parsed.netloc)
    return not parsed.netloc and raw.startswith("/")


def _check_principal_url_explicit(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    """Validate explicit PROPFIND for `DAV:principal-URL` (RFC 3744 §4.2)."""
    expected_href = op.get("expected_href")
    if not isinstance(expected_href, str) or not expected_href:
        raise ValueError("operation.expected_href must be a non-empty str")
    if resp.get("status") != 207 or resp.get("prop_status") != 200:
        return [
            f"RFC 3744 §4.2: DAV:principal-URL PROPFIND must return 207/200, "
            f"got {resp.get('status')!r}/{resp.get('prop_status')!r}"
        ]
    root, errors = parse_xml_root(resp.get("principal_url_xml"), _DAV_PRINCIPAL_URL)
    if root is None:
        return errors
    children = list(root)
    if len(children) != 1 or children[0].tag != "{DAV:}href":
        return [
            f"RFC 3744 §4.2: DAV:principal-URL MUST contain exactly one <DAV:href>, "
            f"got {[c.tag for c in children]!r}"
        ]
    href_elem = children[0]
    if list(href_elem):
        return [
            f"RFC 3744 §4.2: DAV:principal-URL <DAV:href> must not contain child elements, "
            f"got {[c.tag for c in href_elem]!r}"
        ]
    href_text = href_elem.text
    if not isinstance(href_text, str) or not _is_valid_principal_href(href_text):
        return [
            f"RFC 3744 §4.2: DAV:principal-URL <DAV:href> must be a valid URI, got {href_text!r}"
        ]
    if normalize_href_path(href_text) != normalize_href_path(expected_href):
        return [
            f"RFC 3744 §4.2: DAV:principal-URL href {href_text!r} does not match "
            f"expected principal URL {expected_href!r}"
        ]
    return []


def _check_principal_url_allprop(
    resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """Validate PROPFIND DAV:allprop for `DAV:principal-URL` against policy (RFC 3744 §4)."""
    if resp.get("status") != 207:
        return [f"Expected 207 Multi-Status, got {resp.get('status')!r}"]
    returned = resp.get("returned_props")
    if not isinstance(returned, list) or not all(isinstance(p, str) for p in returned):
        raise ValueError("response.returned_props must be list[str]")
    if (
        policy.principal_props_allprop_mode == PrincipalPropsAllpropMode.EXCLUDE
        and _DAV_PRINCIPAL_URL in returned
    ):
        return [
            "RFC 3744 §4 (PrincipalPropsAllpropMode.EXCLUDE): allprop leaked DAV:principal-URL"
        ]
    return []


def _check_principal_url_proppatch(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
) -> list[str]:
    """Verify PROPPATCH on protected `DAV:principal-URL` is rejected and leaves value unchanged."""
    violations: list[str] = []
    status = resp.get("status")
    prop_status = resp.get("prop_status")
    rejected = status in (403, 405) or (status == 207 and prop_status == 403)
    if not rejected:
        violations.append(
            f"RFC 3744 §4.2: PROPPATCH on protected DAV:principal-URL must be rejected "
            f"(403/405 or 207/403), got {status!r}/{prop_status!r}"
        )
    if op.get("is_principal", True):
        before_url = before.get("principal_url")
        after_url = after.get("principal_url")
        if (
            not isinstance(before_url, str)
            or not before_url
            or not isinstance(after_url, str)
        ):
            raise ValueError(
                "RFC 3744 §4.2: principal PROPPATCH check requires non-empty before.principal_url and str after.principal_url"
            )
        elif normalize_href_path(after_url) != normalize_href_path(before_url):
            violations.append(
                f"RFC 3744 §4.2: protected DAV:principal-URL mutated from {before_url!r} to {after_url!r}"
            )
    return violations


def _check_acl_principal_url_property(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-005: RFC 3744 §4/§4.2 protected DAV:principal-URL property on principal resources."""
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    kind = op.get("kind")

    if kind == "explicit_propfind":
        return _check_principal_url_explicit(op, resp)
    if kind == "allprop":
        return _check_principal_url_allprop(resp, policy)
    if kind == "proppatch_protected":
        return _check_principal_url_proppatch(before, op, resp, after)
    if kind == "unmapped_principal":
        if resp.get("status") != 404:
            return [
                f"RFC 3744 §4.2: unmapped principal URL must return 404, got {resp.get('status')!r}"
            ]
        return []
    raise ValueError(f"Unknown I-ACL-005 operation kind: {kind!r}")


_DAV_ALTERNATE_URI_SET = "{DAV:}alternate-URI-set"
_DAV_GROUP_MEMBER_SET = "{DAV:}group-member-set"
_DAV_GROUP_MEMBERSHIP = "{DAV:}group-membership"
_PRINCIPAL_GROUP_PROPS = frozenset(
    {_DAV_ALTERNATE_URI_SET, _DAV_GROUP_MEMBER_SET, _DAV_GROUP_MEMBERSHIP}
)


def _is_valid_general_uri(raw: object) -> bool:
    """Return True for non-empty trimmed ASCII URIs (any scheme) or path-absolute `/...`."""
    if not isinstance(raw, str) or not raw:
        return False
    if any(ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in raw):
        return False
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return False
    if parsed.scheme:
        return bool(parsed.netloc or parsed.path or parsed.query)
    return not parsed.netloc and raw.startswith("/")


def _parse_href_set_xml(
    xml_str: object, expected_tag: str, *, principal_only: bool
) -> tuple[list[str], list[str]]:
    """Parse an href-set DAV property XML snippet into unique validated href strings."""
    root, errors = parse_xml_root(xml_str, expected_tag)
    if root is None:
        return [], errors
    hrefs: list[str] = []
    seen: set[str] = set()
    validator = _is_valid_principal_href if principal_only else _is_valid_general_uri
    for child in root:
        if child.tag != "{DAV:}href" or list(child):
            return [], [
                f"{expected_tag} MUST contain only leaf <DAV:href> elements, got {child.tag!r}"
            ]
        text = child.text
        if not isinstance(text, str) or not validator(text):
            return [], [f"{expected_tag} contains invalid <DAV:href>: {text!r}"]
        key = (normalize_href_path(text).rstrip("/") or "/") if principal_only else text
        if key in seen:
            return [], [f"{expected_tag} contains duplicate <DAV:href>: {text!r}"]
        seen.add(key)
        hrefs.append(text)
    return hrefs, []


def _check_non_group_member_set(
    status: object, xml_str: object, policy: PolicyConfig
) -> list[str]:
    """Validate `DAV:group-member-set` on a non-group principal per `NonGroupMemberSetMode`."""
    if (
        policy.non_group_member_set_mode == NonGroupMemberSetMode.MAY_OMIT_ON_NON_GROUP
        and status == 404
    ):
        return []
    if status != 200:
        return [
            f"RFC 3744 §4.3: expected 200 for DAV:group-member-set on non-group principal, got {status!r}"
        ]
    hrefs, errors = _parse_href_set_xml(
        xml_str, _DAV_GROUP_MEMBER_SET, principal_only=True
    )
    if errors:
        return errors
    return (
        []
        if not hrefs
        else [
            f"RFC 3744 §4.3: non-group principal DAV:group-member-set must be empty, got {hrefs!r}"
        ]
    )


def _check_member_canonical_urls(actual: set[str], member_urls: object) -> list[str]:
    """Verify each member href in `DAV:group-member-set` equals that member's `DAV:principal-URL`."""
    if not isinstance(member_urls, dict):
        return []
    canonical_by_href = {
        normalize_href_path(k): normalize_href_path(v)
        for k, v in member_urls.items()
        if isinstance(k, str) and isinstance(v, str)
    }
    non_canonical = sorted(
        h for h in actual if h not in canonical_by_href or canonical_by_href[h] != h
    )
    if non_canonical:
        return [
            f"RFC 3744 §4.3: DAV:group-member-set hrefs must be member DAV:principal-URLs, got {non_canonical!r}"
        ]
    return []


def _check_group_member_set_prop(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """Validate `DAV:group-member-set` on group and non-group principal resources (RFC 3744 §4.3)."""
    is_group = op.get("is_group")
    if not isinstance(is_group, bool):
        raise ValueError("operation.is_group must be a bool")
    statuses = resp.get("prop_statuses") or {}
    prop_xml = resp.get("prop_xml") or {}
    status = statuses.get(_DAV_GROUP_MEMBER_SET)
    xml_str = prop_xml.get(_DAV_GROUP_MEMBER_SET)
    if not is_group:
        return _check_non_group_member_set(status, xml_str, policy)

    if status != 200:
        return [
            f"RFC 3744 §4.3: expected 200 for DAV:group-member-set on group principal, got {status!r}"
        ]
    hrefs, errors = _parse_href_set_xml(
        xml_str, _DAV_GROUP_MEMBER_SET, principal_only=True
    )
    if errors:
        return errors
    expected = {
        normalize_href_path(h) for h in (op.get("expected_direct_members") or [])
    }
    actual = {normalize_href_path(h) for h in hrefs}
    violations: list[str] = []
    if actual != expected:
        violations.append(
            f"RFC 3744 §4.3: DAV:group-member-set {sorted(actual)!r} != expected {sorted(expected)!r}"
        )
    violations.extend(
        _check_member_canonical_urls(actual, op.get("member_principal_urls"))
    )
    return violations


def _check_explicit_principal_group_props(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """Validate explicit PROPFIND for RFC 3744 §4.1, §4.3, and §4.4 on a principal resource."""
    if resp.get("status") != 207:
        return [f"Expected 207 Multi-Status, got {resp.get('status')!r}"]
    statuses = resp.get("prop_statuses") or {}
    prop_xml = resp.get("prop_xml") or {}
    violations: list[str] = []

    if statuses.get(_DAV_ALTERNATE_URI_SET) != 200:
        violations.append(
            f"RFC 3744 §4.1: expected 200 for DAV:alternate-URI-set, got {statuses.get(_DAV_ALTERNATE_URI_SET)!r}"
        )
    else:
        alt_hrefs, alt_errs = _parse_href_set_xml(
            prop_xml.get(_DAV_ALTERNATE_URI_SET),
            _DAV_ALTERNATE_URI_SET,
            principal_only=False,
        )
        violations.extend(alt_errs)
        expected_alt = set(op.get("expected_alternate_uris") or [])
        if not alt_errs and set(alt_hrefs) != expected_alt:
            violations.append(
                f"RFC 3744 §4.1: DAV:alternate-URI-set {sorted(alt_hrefs)!r} != expected {sorted(expected_alt)!r}"
            )

    if statuses.get(_DAV_GROUP_MEMBERSHIP) != 200:
        violations.append(
            f"RFC 3744 §4.4: expected 200 for DAV:group-membership, got {statuses.get(_DAV_GROUP_MEMBERSHIP)!r}"
        )
    else:
        grp_hrefs, grp_errs = _parse_href_set_xml(
            prop_xml.get(_DAV_GROUP_MEMBERSHIP),
            _DAV_GROUP_MEMBERSHIP,
            principal_only=True,
        )
        violations.extend(grp_errs)
        expected_grp = {
            normalize_href_path(h) for h in (op.get("expected_direct_groups") or [])
        }
        actual_grp = {normalize_href_path(h) for h in grp_hrefs}
        if not grp_errs and actual_grp != expected_grp:
            violations.append(
                f"RFC 3744 §4.4: DAV:group-membership {sorted(actual_grp)!r} != expected direct {sorted(expected_grp)!r}"
            )

    violations.extend(_check_group_member_set_prop(op, resp, policy))
    return violations


def _check_direct_bidirectionality(resp: dict[str, Any]) -> list[str]:
    """Verify `m in G.group-member-set <=> G in m.group-membership` across a principal graph."""
    principals = resp.get("principals")
    if not isinstance(principals, dict) or not principals:
        raise ValueError("response.principals must be a non-empty mapping")
    members_map = {
        normalize_href_path(p): {
            normalize_href_path(m) for m in (info.get("direct_members") or [])
        }
        for p, info in principals.items()
    }
    groups_map = {
        normalize_href_path(p): {
            normalize_href_path(g) for g in (info.get("direct_groups") or [])
        }
        for p, info in principals.items()
    }
    violations = [
        f"RFC 3744 §4.3/§4.4: {m} listed in {g} group-member-set but missing {g} in group-membership"
        for g, members in members_map.items()
        for m in sorted(members)
        if g not in groups_map.get(m, set())
    ]
    violations.extend(
        f"RFC 3744 §4.3/§4.4: {g} listed in {m} group-membership but missing {m} in group-member-set"
        for m, groups in groups_map.items()
        for g in sorted(groups)
        if m not in members_map.get(g, set())
    )
    return violations


def _normalize_prop_href_set(prop_tag: object, hrefs: list[str]) -> set[str]:
    """Normalize an unordered href list as paths for principal props or verbatim strings otherwise."""
    if prop_tag in (_DAV_GROUP_MEMBER_SET, _DAV_GROUP_MEMBERSHIP):
        return {normalize_href_path(h) for h in hrefs}
    return set(hrefs)


def _check_principal_group_proppatch(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    *,
    must_reject: bool,
) -> list[str]:
    """Verify PROPPATCH rejection (required for §4.1/§4.4, optional for §4.3) and state integrity."""
    status = resp.get("status")
    prop_status = resp.get("prop_status")
    rejected = status in (403, 405) or (status == 207 and prop_status == 403)
    accepted = status == 207 and prop_status == 200
    before_hrefs = before.get("hrefs")
    after_hrefs = after.get("hrefs")
    if not isinstance(before_hrefs, list) or not isinstance(after_hrefs, list):
        raise ValueError("before.hrefs and after.hrefs must be lists")
    if must_reject and not rejected:
        return [
            f"RFC 3744 §4.1/§4.4: protected {op.get('property')!r} PROPPATCH must be rejected "
            f"(403/405 or 207/403), got {status!r}/{prop_status!r}"
        ]
    if not rejected and not accepted:
        return [
            f"RFC 3744 §2/§4.3: unexpected PROPPATCH status {status!r}/{prop_status!r}"
        ]
    prop_tag = op.get("property")
    if rejected and _normalize_prop_href_set(
        prop_tag, after_hrefs
    ) != _normalize_prop_href_set(prop_tag, before_hrefs):
        return [
            f"Rejected PROPPATCH mutated property values from {before_hrefs!r} to {after_hrefs!r}"
        ]
    if accepted and _normalize_prop_href_set(
        prop_tag, after_hrefs
    ) != _normalize_prop_href_set(prop_tag, op.get("requested_hrefs") or []):
        return [
            f"Accepted PROPPATCH must persist requested hrefs {op.get('requested_hrefs')!r}, got {after_hrefs!r}"
        ]
    return []


def _check_principal_group_allprop(
    resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    """Validate bare PROPFIND DAV:allprop for §4.1/§4.3/§4.4 against `PrincipalGroupPropsAllpropMode`."""
    if resp.get("status") != 207:
        return [f"Expected 207 Multi-Status, got {resp.get('status')!r}"]
    returned = resp.get("returned_props")
    if not isinstance(returned, list) or not all(isinstance(p, str) for p in returned):
        raise ValueError("response.returned_props must be list[str]")
    leaked = sorted(set(returned) & _PRINCIPAL_GROUP_PROPS)
    if (
        policy.principal_group_props_allprop_mode
        == PrincipalGroupPropsAllpropMode.EXCLUDE
        and leaked
    ):
        return [
            f"RFC 3744 §4 (PrincipalGroupPropsAllpropMode.EXCLUDE): allprop leaked {leaked}"
        ]
    return []


def _check_non_principal_group_props(resp: dict[str, Any]) -> list[str]:
    """Verify non-principal resources return 404 propstats for §4.1, §4.3, and §4.4."""
    if resp.get("status") != 207:
        return [f"Expected 207 Multi-Status, got {resp.get('status')!r}"]
    statuses = resp.get("prop_statuses") or {}
    bad = {
        tag: statuses.get(tag)
        for tag in sorted(_PRINCIPAL_GROUP_PROPS)
        if statuses.get(tag) != 404
    }
    return (
        [f"RFC 3744 §4: non-principal resource must return 404 for {bad!r}"]
        if bad
        else []
    )


def _check_acl_principal_group_properties_read(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-ACL-006: RFC 3744 §4.1/§4.3/§4.4 read semantics and bidirectionality."""
    op = ex.operation or {}
    resp = ex.response or {}
    return dispatch_acl_kind(
        "I-ACL-006",
        {
            "explicit_principal_props": lambda: _check_explicit_principal_group_props(
                op, resp, policy
            ),
            "direct_bidirectionality": lambda: _check_direct_bidirectionality(resp),
            "allprop": lambda: _check_principal_group_allprop(resp, policy),
        },
        op.get("kind"),
    )


def _check_acl_principal_group_properties_write(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-ACL-014: RFC 3744 §4.1/§4.3/§4.4 protection, PROPPATCH, and non-principal omission."""
    before = ex.before or {}
    op = ex.operation or {}
    resp = ex.response or {}
    after = ex.after or {}
    return dispatch_acl_kind(
        "I-ACL-014",
        {
            "proppatch_protected": lambda: _check_principal_group_proppatch(
                before, op, resp, after, must_reject=True
            ),
            "proppatch_group_member_set": lambda: _check_principal_group_proppatch(
                before, op, resp, after, must_reject=False
            ),
            "non_principal_props": lambda: _check_non_principal_group_props(resp),
        },
        op.get("kind"),
    )


ACL_PRINCIPAL_PREDICATES: dict[str, InvariantPredicate] = {
    "acl_principal_url_property": _check_acl_principal_url_property,
    "acl_principal_group_properties_read": _check_acl_principal_group_properties_read,
    "acl_principal_group_properties_write": _check_acl_principal_group_properties_write,
}
