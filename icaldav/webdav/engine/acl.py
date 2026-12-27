"""WebDAV Access Control domain models, privilege tree, and validation (RFC 3744).

RFC References:
    - RFC 3744 Section 3: Privileges and Aggregation of Predefined Privileges (§3.12).
    - RFC 3744 Section 5.3: DAV:supported-privilege-set.
    - RFC 3744 Section 5.4: DAV:current-user-privilege-set.
    - RFC 3744 Section 5.5: DAV:acl.
    - RFC 3744 Section 8.1: ACL Method & Preconditions (§8.1.1).
"""

from __future__ import annotations

import json
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from functools import lru_cache
from types import MappingProxyType
from urllib.parse import SplitResult, urlsplit

from icaldav.webdav.protocol import (
    DAV,
    DavPrivilege,
    DavProp,
    decode_wire_path_segments,
)
from icaldav.webdav.store.types import PropertyTag


class PrincipalMatchKind(StrEnum):
    """Principal matching mode inside an RFC 3744 §5.5.1 `<DAV:principal>` element."""

    HREF = "href"
    """Matches a specific principal resource identified by `<DAV:href>`."""

    ALL = "all"
    """Matches any principal (`<DAV:all/>`)."""

    AUTHENTICATED = "authenticated"
    """Matches any authenticated principal (`<DAV:authenticated/>`)."""

    UNAUTHENTICATED = "unauthenticated"
    """Matches an unauthenticated request (`<DAV:unauthenticated/>`)."""

    SELF = "self"
    """Matches when the target resource is the current user's principal (`<DAV:self/>`)."""

    PROPERTY = "property"
    """Matches the principal URL in a named property on the resource (`<DAV:property>`)."""


class AclPrecondition(StrEnum):
    """RFC 3744 §8.1.1 ACL precondition error condition names."""

    RECOGNIZED_PRINCIPAL = "recognized-principal"
    ALLOWED_PRINCIPAL = "allowed-principal"
    NOT_SUPPORTED_PRIVILEGE = "not-supported-privilege"
    NO_ABSTRACT = "no-abstract"
    NO_PROTECTED_ACE_CONFLICT = "no-protected-ace-conflict"


class AclPreconditionError(ValueError):
    """Raised when an RFC 3744 §8.1.1 ACL precondition is violated."""

    def __init__(self, condition: AclPrecondition, message: str = "") -> None:
        super().__init__(message or f"RFC 3744 §8.1.1 precondition failed: {condition}")
        self.condition = condition


@dataclass(frozen=True)
class SupportedPrivilege:
    """A node in the RFC 3744 §5.3 DAV:supported-privilege-set hierarchy."""

    tag: PropertyTag
    """Qualified privilege element tag (e.g. PropertyTag(DAV, DavPrivilege.READ))."""

    description: str
    """Human-readable English description for `<DAV:description xml:lang="en">`."""

    children: tuple[SupportedPrivilege, ...] = ()
    """Nested privileges aggregated by this privilege."""

    abstract: bool = False
    """Whether this privilege is abstract and cannot be used directly in an ACE."""


@dataclass(frozen=True)
class AccessControlEntry:
    """Domain representation of a single RFC 3744 §5.5 `<DAV:ace>` entry."""

    principal_href: str | None = None
    """Principal URL href when `principal_kind == PrincipalMatchKind.HREF`."""

    principal_kind: PrincipalMatchKind = PrincipalMatchKind.HREF
    """Type of principal matcher (`href`, `all`, `authenticated`, `unauthenticated`, `self`, `property`)."""

    principal_property: PropertyTag | None = None
    """Property tag when `principal_kind == PrincipalMatchKind.PROPERTY`."""

    invert: bool = False
    """If True, matches principals NOT matching this ACE's principal (`<DAV:invert>`)."""

    grant: tuple[PropertyTag, ...] = ()
    """Privileges granted by this ACE (mutually exclusive with `deny`)."""

    deny: tuple[PropertyTag, ...] = ()
    """Privileges denied by this ACE (mutually exclusive with `grant`)."""

    protected: bool = False
    """Whether this ACE is server-protected (`<DAV:protected/>`, RFC 3744 §5.5.3)."""

    inherited_href: str | None = None
    """Source URL if this ACE is inherited (`<DAV:inherited><DAV:href>...</DAV:href></DAV:inherited>`)."""

    def __post_init__(self) -> None:
        if self.principal_kind == PrincipalMatchKind.HREF:
            if not self.principal_href or self.principal_property is not None:
                raise ValueError(
                    "AccessControlEntry with HREF requires non-empty principal_href and no principal_property"
                )
        elif self.principal_kind == PrincipalMatchKind.PROPERTY:
            if self.principal_property is None or self.principal_href is not None:
                raise ValueError(
                    "AccessControlEntry with PROPERTY requires principal_property and no principal_href"
                )
        elif self.principal_href is not None or self.principal_property is not None:
            raise ValueError(
                f"PrincipalMatchKind.{self.principal_kind.name} must not set principal_href or principal_property"
            )
        if bool(self.grant) == bool(self.deny):
            raise ValueError(
                "AccessControlEntry requires exactly one non-empty grant or deny privilege tuple"
            )


WEBDAV_SUPPORTED_PRIVILEGES: tuple[SupportedPrivilege, ...] = (
    SupportedPrivilege(
        tag=PropertyTag(DAV, DavPrivilege.ALL),
        description="Any operation",
        children=(
            SupportedPrivilege(
                tag=PropertyTag(DAV, DavPrivilege.READ),
                description="Read any object",
            ),
            SupportedPrivilege(
                tag=PropertyTag(DAV, DavPrivilege.WRITE),
                description="Write any object",
                children=(
                    SupportedPrivilege(
                        tag=PropertyTag(DAV, DavPrivilege.WRITE_PROPERTIES),
                        description="Write properties",
                    ),
                    SupportedPrivilege(
                        tag=PropertyTag(DAV, DavPrivilege.WRITE_CONTENT),
                        description="Write resource content",
                    ),
                    SupportedPrivilege(
                        tag=PropertyTag(DAV, DavPrivilege.BIND),
                        description="Add new member resources",
                    ),
                    SupportedPrivilege(
                        tag=PropertyTag(DAV, DavPrivilege.UNBIND),
                        description="Remove member resources",
                    ),
                ),
            ),
            SupportedPrivilege(
                tag=PropertyTag(DAV, DavPrivilege.UNLOCK),
                description="Unlock resource",
            ),
            SupportedPrivilege(
                tag=PropertyTag(DAV, DavPrivilege.READ_ACL),
                description="Read access control list",
            ),
            SupportedPrivilege(
                tag=PropertyTag(DAV, DavPrivilege.WRITE_ACL),
                description="Write access control list",
            ),
            SupportedPrivilege(
                tag=PropertyTag(DAV, DavPrivilege.READ_CURRENT_USER_PRIVILEGE_SET),
                description="Read current user privilege set",
            ),
        ),
    ),
)


def _collect_privilege_sets(
    tree: tuple[SupportedPrivilege, ...],
) -> tuple[set[PropertyTag], set[PropertyTag]]:
    """Return `(all_tags, abstract_tags)` from a SupportedPrivilege tree."""
    all_tags: set[PropertyTag] = set()
    abstract_tags: set[PropertyTag] = set()
    for node in tree:
        all_tags.add(node.tag)
        if node.abstract:
            abstract_tags.add(node.tag)
        sub_all, sub_abs = _collect_privilege_sets(node.children)
        all_tags.update(sub_all)
        abstract_tags.update(sub_abs)
    return all_tags, abstract_tags


def flatten_non_abstract_privileges(
    tree: tuple[SupportedPrivilege, ...] = WEBDAV_SUPPORTED_PRIVILEGES,
) -> list[PropertyTag]:
    """Return all non-abstract privilege tags in `tree` in pre-order."""
    result: list[PropertyTag] = []
    for node in tree:
        if not node.abstract:
            result.append(node.tag)
        result.extend(flatten_non_abstract_privileges(node.children))
    return result


WEBDAV_NON_ABSTRACT_PRIVILEGES: tuple[PropertyTag, ...] = tuple(
    flatten_non_abstract_privileges()
)


def _build_privilege_descendants(
    tree: tuple[SupportedPrivilege, ...],
) -> dict[PropertyTag, frozenset[PropertyTag]]:
    """Map each privilege tag in `tree` to itself plus all nested aggregated privileges."""
    mapping: dict[PropertyTag, frozenset[PropertyTag]] = {}
    for node in tree:
        child_map = _build_privilege_descendants(node.children)
        mapping.update(child_map)
        descendants: set[PropertyTag] = {node.tag}
        for child in node.children:
            descendants.update(child_map[child.tag])
        mapping[node.tag] = frozenset(descendants)
    return mapping


@lru_cache(maxsize=8)
def _compile_privilege_tree(
    tree: tuple[SupportedPrivilege, ...],
) -> tuple[Mapping[PropertyTag, frozenset[PropertyTag]], tuple[PropertyTag, ...]]:
    """Cache precomputed descendant maps and ordered non-abstract privileges per tree."""
    return (
        MappingProxyType(_build_privilege_descendants(tree)),
        tuple(flatten_non_abstract_privileges(tree)),
    )


_OWNER_PROPERTY_TAG = PropertyTag(DAV, DavProp.OWNER)
_SUPPORTED_PRINCIPAL_PROPERTIES: frozenset[PropertyTag] = frozenset(
    {_OWNER_PROPERTY_TAG}
)


def normalize_principal_href(href: str) -> str:
    """Normalize decoded local paths or absolute principal URLs without trailing slash."""
    if href.startswith("/") and not href.startswith("//"):
        return href.rstrip("/") or "/"
    try:
        path = urlsplit(href).path or href
    except ValueError:
        return href.rstrip("/") or "/"
    decoded_segs = decode_wire_path_segments(path, allow_empty=True)
    if decoded_segs is None:
        return href.rstrip("/") or "/"
    return f"/{'/'.join(decoded_segs)}" if decoded_segs else "/"


_DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}


def normalized_origin(
    scheme: str, host: str | None, port: int | None
) -> tuple[str, str, int] | None:
    """Return normalized `(scheme, host, port)` applying default HTTP/HTTPS ports."""
    norm_scheme = scheme.lower()
    norm_host = (host or "").lower()
    eff_port = port if port is not None else _DEFAULT_PORTS.get(norm_scheme)
    if not norm_scheme or not norm_host or eff_port is None:
        return None
    return norm_scheme, norm_host, eff_port


def format_origin(scheme: str, host: str, port: int | None) -> str:
    """Format `scheme://host[:port]`, bracketing IPv6 and omitting default HTTP/HTTPS ports."""
    formatted_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    default_port = _DEFAULT_PORTS.get(scheme.lower())
    if port is None or port == default_port:
        return f"{scheme}://{formatted_host}"
    return f"{scheme}://{formatted_host}:{port}"


def parse_safe_href(raw: str) -> SplitResult | None:
    """Parse `raw` via `urlsplit`, rejecting unsafe characters, query/fragment, userinfo, and bad ports."""
    if (
        not raw
        or "?" in raw
        or "#" in raw
        or "\\" in raw
        or any(ord(c) < 0x21 or ord(c) >= 0x7F for c in raw)
    ):
        return None
    try:
        parsed = urlsplit(raw)
        _ = parsed.port
    except ValueError:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    return parsed


def _normalize_validation_href(href: str) -> str | None:
    """Normalize a principal URL for ACL validation, preserving origin and rejecting unsafe URLs."""
    parsed = parse_safe_href(href)
    if parsed is None:
        return None
    norm_path = parsed.path.rstrip("/") or "/"
    if parsed.scheme:
        origin = normalized_origin(parsed.scheme, parsed.hostname, parsed.port)
        if origin is None or not parsed.path.startswith("/"):
            return None
        scheme, host, port = origin
        host_fmt = f"[{host}]" if ":" in host else host
        port_fmt = "" if port == _DEFAULT_PORTS.get(scheme) else f":{port}"
        return f"{scheme}://{host_fmt}{port_fmt}{norm_path}"
    if parsed.netloc or not parsed.path.startswith("/"):
        return None
    return norm_path


def principal_matches(
    candidate: str | None,
    norm_principal: str | None,
    norm_groups: frozenset[str],
) -> bool:
    """Return True if an authenticated principal equals `candidate` or belongs to it via a group."""
    if norm_principal is None or candidate is None:
        return False
    return candidate == norm_principal or candidate in norm_groups


def _ace_matches_principal(
    ace: AccessControlEntry,
    *,
    norm_principal: str | None,
    norm_groups: frozenset[str],
    norm_owner: str | None = None,
    norm_resource: str | None = None,
) -> bool:
    """Evaluate RFC 3744 §5.5.1 principal matching (including group membership and `<DAV:invert>`)."""
    kind = ace.principal_kind
    if kind == PrincipalMatchKind.ALL:
        matched = True
    elif kind == PrincipalMatchKind.AUTHENTICATED:
        matched = norm_principal is not None
    elif kind == PrincipalMatchKind.UNAUTHENTICATED:
        matched = norm_principal is None
    elif kind == PrincipalMatchKind.HREF:
        matched = ace.principal_href is not None and principal_matches(
            normalize_principal_href(ace.principal_href),
            norm_principal,
            norm_groups,
        )
    elif kind == PrincipalMatchKind.SELF:
        matched = principal_matches(norm_resource, norm_principal, norm_groups)
    elif kind == PrincipalMatchKind.PROPERTY:
        # Fail closed (even under DAV:invert) for unsupported principal properties.
        if ace.principal_property not in _SUPPORTED_PRINCIPAL_PROPERTIES:
            return False
        matched = principal_matches(norm_owner, norm_principal, norm_groups)
    else:
        matched = False
    return not matched if ace.invert else matched


def _apply_ace_privileges(
    privs: tuple[PropertyTag, ...],
    descendants: Mapping[PropertyTag, frozenset[PropertyTag]],
    target: set[PropertyTag],
    blocked: set[PropertyTag],
) -> None:
    """Apply expanded privileges from one ACE into `target` unless already settled in `blocked`."""
    for priv in privs:
        for expanded in descendants.get(priv, frozenset({priv})):
            if expanded not in blocked:
                target.add(expanded)


def evaluate_privileges(
    aces: Sequence[AccessControlEntry],
    *,
    current_principal_href: str | None,
    principal_groups: Collection[str] = (),
    owner_href: str | None = None,
    resource_href: str | None = None,
    supported_privileges: tuple[SupportedPrivilege, ...] = WEBDAV_SUPPORTED_PRIVILEGES,
) -> list[PropertyTag]:
    """Evaluate RFC 3744 §6 ordered first-match ACEs and return granted non-abstract privileges.

    Per RFC 3744 §2, §3.12, §5.5.1, and §6:
    - ACEs are evaluated in order; once a privilege is granted or denied by an earlier
      matching ACE, later ACEs do not override that decision.
    - An authenticated principal also matches any group in `principal_groups`; unauthenticated
      callers never match groups.
    - Granting or denying an aggregate privilege applies to all aggregated sub-privileges.
    - An aggregate privilege is only reported as granted if none of its aggregated
      privileges were denied.
    - Empty or non-matching ACLs fail closed (return `[]`).
    """
    descendants, non_abstract = _compile_privilege_tree(supported_privileges)
    norm_principal = (
        normalize_principal_href(current_principal_href)
        if current_principal_href is not None
        else None
    )
    norm_groups = (
        frozenset(
            normalize_principal_href(cleaned)
            for g in principal_groups
            if (cleaned := g.strip())
        )
        if norm_principal is not None and principal_groups
        else frozenset()
    )
    norm_owner = (
        normalize_principal_href(owner_href) if owner_href is not None else None
    )
    norm_resource = (
        normalize_principal_href(resource_href) if resource_href is not None else None
    )
    granted: set[PropertyTag] = set()
    denied: set[PropertyTag] = set()
    for ace in aces:
        if not _ace_matches_principal(
            ace,
            norm_principal=norm_principal,
            norm_groups=norm_groups,
            norm_owner=norm_owner,
            norm_resource=norm_resource,
        ):
            continue
        if ace.grant:
            _apply_ace_privileges(ace.grant, descendants, granted, denied)
        else:
            _apply_ace_privileges(ace.deny, descendants, denied, granted)

    return [
        priv
        for priv in non_abstract
        if priv in granted and not (descendants.get(priv, frozenset()) & denied)
    ]


def default_owner_acl(owner_href: str | None) -> list[AccessControlEntry]:
    """Build the default resource ACL granting DAV:all to `owner_href`."""
    if not owner_href:
        return []
    return [
        AccessControlEntry(
            principal_href=owner_href,
            grant=(PropertyTag(DAV, DavPrivilege.ALL),),
        )
    ]


def validate_acl_aces(
    aces: Sequence[AccessControlEntry],
    *,
    known_principal_hrefs: Collection[str],
    supported_privileges: tuple[SupportedPrivilege, ...] = WEBDAV_SUPPORTED_PRIVILEGES,
) -> None:
    """Validate submitted ACEs against RFC 3744 §8.1.1 preconditions.

    Raises:
        AclPreconditionError: With the RFC 3744 §8.1.1 error condition name.
    """
    all_privs, abstract_privs = _collect_privilege_sets(supported_privileges)
    norm_known = {
        norm
        for href in known_principal_hrefs
        if (norm := _normalize_validation_href(href)) is not None
    }
    for ace in aces:
        if ace.principal_kind == PrincipalMatchKind.HREF:
            if (
                ace.principal_href is None
                or (norm_href := _normalize_validation_href(ace.principal_href)) is None
                or norm_href not in norm_known
            ):
                raise AclPreconditionError(
                    AclPrecondition.RECOGNIZED_PRINCIPAL,
                    f"Unrecognized principal URL: {ace.principal_href!r}",
                )
        elif (
            ace.principal_kind == PrincipalMatchKind.PROPERTY
            and ace.principal_property not in _SUPPORTED_PRINCIPAL_PROPERTIES
        ):
            raise AclPreconditionError(
                AclPrecondition.ALLOWED_PRINCIPAL,
                f"Unsupported principal property: {ace.principal_property}",
            )
        for priv in ace.grant or ace.deny:
            if priv not in all_privs:
                raise AclPreconditionError(
                    AclPrecondition.NOT_SUPPORTED_PRIVILEGE,
                    f"Unsupported privilege: {priv}",
                )
            if priv in abstract_privs:
                raise AclPreconditionError(
                    AclPrecondition.NO_ABSTRACT,
                    f"Abstract privilege cannot be set in ACE: {priv}",
                )


def serialize_acl(aces: Sequence[AccessControlEntry]) -> str:
    """Serialize ACEs into a canonical JSON string for store persistence."""
    payload = [
        {
            "principal_kind": ace.principal_kind.value,
            "principal_href": ace.principal_href,
            "principal_property": (
                [ace.principal_property.namespace, ace.principal_property.name]
                if ace.principal_property is not None
                else None
            ),
            "invert": ace.invert,
            "grant": [[p.namespace, p.name] for p in ace.grant],
            "deny": [[p.namespace, p.name] for p in ace.deny],
            "protected": ace.protected,
            "inherited_href": ace.inherited_href,
        }
        for ace in aces
    ]
    return json.dumps(payload, separators=(",", ":"))


def deserialize_acl(raw: str) -> list[AccessControlEntry]:
    """Deserialize a JSON string from store persistence into AccessControlEntry objects."""
    items = json.loads(raw)
    result: list[AccessControlEntry] = []
    for item in items:
        prop_raw = item.get("principal_property")
        result.append(
            AccessControlEntry(
                principal_kind=PrincipalMatchKind(item["principal_kind"]),
                principal_href=item.get("principal_href"),
                principal_property=(
                    PropertyTag(prop_raw[0], prop_raw[1]) if prop_raw else None
                ),
                invert=bool(item.get("invert", False)),
                grant=tuple(PropertyTag(p[0], p[1]) for p in item.get("grant", ())),
                deny=tuple(PropertyTag(p[0], p[1]) for p in item.get("deny", ())),
                protected=bool(item.get("protected", False)),
                inherited_href=item.get("inherited_href"),
            )
        )
    return result
