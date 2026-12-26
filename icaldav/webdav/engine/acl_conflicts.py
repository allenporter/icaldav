"""Protected ACE conflict validation for RFC 3744 §8.1.1 / §8.1.3."""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence

from icaldav.webdav.engine.acl import (
    WEBDAV_SUPPORTED_PRIVILEGES,
    AccessControlEntry,
    AclPrecondition,
    AclPreconditionError,
    PrincipalMatchKind,
    SupportedPrivilege,
    _ace_matches_principal,
    _compile_privilege_tree,
    normalize_principal_href,
)
from icaldav.webdav.store.types import PropertyTag

# Sentinel representing any hypothetical future authenticated principal not in the known set.
_OTHER_AUTHENTICATED_SENTINEL = "\x00other-authenticated"


def _expanded_ace_privileges(
    ace: AccessControlEntry,
    descendants: Mapping[PropertyTag, frozenset[PropertyTag]],
) -> set[PropertyTag]:
    """Return all privileges affected by `ace`, expanding aggregate privileges."""
    expanded: set[PropertyTag] = set()
    for priv in ace.grant or ace.deny:
        expanded.update(descendants.get(priv, frozenset({priv})))
    return expanded


def _norm_group_map(
    principal_groups_by_href: Mapping[str, Collection[str]] | None,
) -> dict[str, frozenset[str]]:
    """Normalize principal href keys and their recursive group membership sets."""
    if not principal_groups_by_href:
        return {}
    return {
        normalize_principal_href(href): frozenset(
            normalize_principal_href(cleaned) for g in groups if (cleaned := g.strip())
        )
        for href, groups in principal_groups_by_href.items()
        if href.strip()
    }


def _build_overlap_universe(
    aces: Sequence[AccessControlEntry],
    protected_aces: Sequence[AccessControlEntry],
    *,
    norm_owner: str | None,
    norm_resource: str | None,
    resource_is_principal: bool,
    norm_groups: Mapping[str, frozenset[str]],
) -> list[tuple[str | None, frozenset[str]]]:
    """Build representative actors covering unauthenticated, known, referenced, and future users."""
    hrefs: set[str] = set(norm_groups)
    for ace in (*aces, *protected_aces):
        if ace.principal_kind == PrincipalMatchKind.HREF and ace.principal_href:
            hrefs.add(normalize_principal_href(ace.principal_href))
    if norm_owner is not None:
        hrefs.add(norm_owner)
    if resource_is_principal and norm_resource is not None:
        hrefs.add(norm_resource)
    universe: list[tuple[str | None, frozenset[str]]] = [
        (None, frozenset()),
        (_OTHER_AUTHENTICATED_SENTINEL, frozenset()),
    ]
    for href in sorted(hrefs):
        universe.append((href, norm_groups.get(href, frozenset())))
    return universe


def validate_protected_ace_conflicts(
    submitted_aces: Sequence[AccessControlEntry],
    protected_aces: Sequence[AccessControlEntry],
    *,
    supported_privileges: tuple[SupportedPrivilege, ...] = WEBDAV_SUPPORTED_PRIVILEGES,
    owner_href: str | None = None,
    resource_href: str | None = None,
    resource_is_principal: bool = False,
    principal_groups_by_href: Mapping[str, Collection[str]] | None = None,
) -> None:
    """Reject submitted ACEs that conflict with protected ACEs (RFC 3744 §8.1.1, §8.1.3).

    Set `resource_is_principal=True` when `resource_href` identifies a principal resource so
    `<DAV:self/>` ACEs are evaluated against the target principal (RFC 3744 §5.5.1).
    """
    if not protected_aces or not submitted_aces:
        return
    descendants, _ = _compile_privilege_tree(supported_privileges)
    norm_owner = (
        normalize_principal_href(owner_href) if owner_href is not None else None
    )
    norm_resource = (
        normalize_principal_href(resource_href) if resource_href is not None else None
    )
    norm_groups = _norm_group_map(principal_groups_by_href)
    universe = _build_overlap_universe(
        submitted_aces,
        protected_aces,
        norm_owner=norm_owner,
        norm_resource=norm_resource,
        resource_is_principal=resource_is_principal,
        norm_groups=norm_groups,
    )
    prot_expanded = [
        (ace, _expanded_ace_privileges(ace, descendants))
        for ace in protected_aces
        if ace.protected
    ]
    for sub in submitted_aces:
        sub_privs = _expanded_ace_privileges(sub, descendants)
        sub_is_grant = bool(sub.grant)
        for prot, prot_privs in prot_expanded:
            if bool(prot.grant) == sub_is_grant or not (sub_privs & prot_privs):
                continue
            for actor_href, actor_groups in universe:
                if _ace_matches_principal(
                    sub,
                    norm_principal=actor_href,
                    norm_groups=actor_groups,
                    norm_owner=norm_owner,
                    norm_resource=norm_resource,
                ) and _ace_matches_principal(
                    prot,
                    norm_principal=actor_href,
                    norm_groups=actor_groups,
                    norm_owner=norm_owner,
                    norm_resource=norm_resource,
                ):
                    raise AclPreconditionError(
                        AclPrecondition.NO_PROTECTED_ACE_CONFLICT,
                        "Submitted ACE conflicts with a protected ACE on this resource",
                    )
