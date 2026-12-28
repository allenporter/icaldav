"""Caller principal and group membership resolution helper (RFC 3744 §2, §4)."""

from __future__ import annotations

from collections.abc import Sequence
from contextlib import nullcontext

from icaldav.webdav.engine.acl import normalize_principal_href
from icaldav.webdav.store.principals import WebDavPrincipal, WebDavPrincipalStore
from icaldav.webdav.store.protocols import TransactionalStore
from icaldav.webdav.store.types import normalize_path


def build_principal_group_snapshot(
    principals: Sequence[WebDavPrincipal],
) -> tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, ...]]]:
    """Compute sorted direct `(members_by_key, membership_by_key)` from one principal snapshot."""
    registered = {normalize_principal_href(p.principal_path) for p in principals}
    raw_members: dict[str, set[str]] = {}
    raw_membership: dict[str, set[str]] = {}
    for principal in principals:
        group_key = normalize_principal_href(principal.principal_path)
        group_href = "/" if group_key == "/" else f"{group_key}/"
        for member in principal.group_members:
            member_key = normalize_principal_href(member)
            # Exclude unregistered forward references, matching SQLitePrincipalStore reads.
            if member_key not in registered:
                continue
            member_href = "/" if member_key == "/" else f"{member_key}/"
            raw_members.setdefault(group_key, set()).add(member_href)
            raw_membership.setdefault(member_key, set()).add(group_href)
    return (
        {k: tuple(sorted(v)) for k, v in raw_members.items()},
        {k: tuple(sorted(v)) for k, v in raw_membership.items()},
    )


def build_transitive_group_membership(
    principals: Sequence[WebDavPrincipal],
) -> dict[str, frozenset[str]]:
    """Compute transitive group membership per normalized principal href from one snapshot."""
    direct_parents: dict[str, set[str]] = {}
    for group in principals:
        group_path = normalize_principal_href(group.principal_path)
        for member in group.group_members:
            direct_parents.setdefault(normalize_principal_href(member), set()).add(
                group_path
            )
    groups_by_href: dict[str, frozenset[str]] = {}
    for principal in principals:
        start = normalize_principal_href(principal.principal_path)
        visited: set[str] = set()
        stack = list(direct_parents.get(start, ()))
        while stack:
            parent = stack.pop()
            if parent == start or parent in visited:
                continue
            visited.add(parent)
            stack.extend(direct_parents.get(parent, ()))
        groups_by_href[start] = frozenset(visited)
    return groups_by_href


async def load_transitive_group_membership(
    principal_store: WebDavPrincipalStore | None,
) -> dict[str, frozenset[str]]:
    """Load transitive group membership per normalized principal href from `principal_store`."""
    if principal_store is None:
        return {}
    # Compute transitive membership from one snapshot to avoid N+1 reads under lock.
    return build_transitive_group_membership(await principal_store.list_principals())


def principal_display_name(principal: WebDavPrincipal) -> str:
    """Return a non-empty display name for `principal`, falling back to `user_id` (RFC 3744 §4)."""
    return (principal.display_name or "").strip() or principal.user_id


def is_principal_collection_prefix(
    principals: Sequence[WebDavPrincipal], path: str
) -> bool:
    """Return True when `path` is a strict `/principals/.../` ancestor of a registered principal."""
    if "//" in path:
        return False
    norm = normalize_path(path)
    if not norm.startswith("/principals/"):
        return False
    prefix = f"{norm}/"
    return any(
        "//" not in p.principal_path and p_norm.startswith(prefix)
        for p in principals
        if (p_norm := normalize_path(p.principal_path))
    )


async def principal_collection_exists(
    principal_store: WebDavPrincipalStore | None, path: str
) -> bool:
    """Return True if `path` is `/principals/`, a registered principal, or a virtual prefix."""
    if principal_store is None or "//" in path:
        return False
    norm = normalize_path(path)
    if norm == "/principals":
        return True
    if not norm.startswith("/principals/"):
        return False
    if await principal_store.get_principal_by_path(f"{norm}/") is not None:
        return True
    return is_principal_collection_prefix(await principal_store.list_principals(), norm)


def _valid_principal_norm(path: str) -> str | None:
    if "//" in path:
        return None
    norm = normalize_path(path)
    return norm if (norm == "/principals" or norm.startswith("/principals/")) else None


def collect_principal_collection_children(
    principals: Sequence[WebDavPrincipal], parent_path: str
) -> list[tuple[WebDavPrincipal | None, str]]:
    """Return sorted direct `(principal_or_none, child_norm)` entries under `parent_path`.

    Deduplicates duplicate `principal_path` rows and prefers a registered principal
    over a synthesized virtual collection when both share a segment (RFC 4918 §5.2).
    """
    parent_norm = _valid_principal_norm(parent_path)
    if parent_norm is None:
        return []
    prefix = f"{parent_norm}/"
    children: dict[str, WebDavPrincipal | None] = {}
    for principal in principals:
        p_norm = _valid_principal_norm(principal.principal_path)
        if p_norm is None or not p_norm.startswith(prefix):
            continue
        rest = p_norm[len(prefix) :]
        if not rest:
            continue
        if "/" in rest:
            children.setdefault(f"{prefix}{rest.split('/', 1)[0]}", None)
        elif children.get(p_norm) is None:
            children[p_norm] = principal
    return [(children[norm], norm) for norm in sorted(children)]


async def resolve_caller_principal_and_groups(
    principal_store: WebDavPrincipalStore | None,
    user_id: str | None,
) -> tuple[bool, WebDavPrincipal | None, frozenset[str]]:
    """Resolve `(caller_known, principal, recursive_group_hrefs)` once per request.

    Unauthenticated requests (`user_id is None` or blank) return `(True, None, frozenset())`.
    Authenticated requests absent from `principal_store` return `(False, None, frozenset())`
    so callers fail closed instead of matching `DAV:unauthenticated`.
    """
    if user_id is None or not user_id.strip():
        return True, None, frozenset()
    if principal_store is None:
        return False, None, frozenset()
    tx = (
        principal_store.transaction(write=False)
        if isinstance(principal_store, TransactionalStore)
        else nullcontext()
    )
    async with tx:
        try:
            principal = await principal_store.get_principal(user_id)
        except KeyError:
            return False, None, frozenset()
        groups = await principal_store.get_recursive_group_membership(
            principal.principal_path
        )
    return True, principal, groups
