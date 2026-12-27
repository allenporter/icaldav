"""Caller principal and group membership resolution helper (RFC 3744 §2, §4)."""

from __future__ import annotations

from collections.abc import Sequence
from contextlib import nullcontext

from icaldav.webdav.engine.acl import normalize_principal_href
from icaldav.webdav.store.principals import WebDavPrincipal, WebDavPrincipalStore
from icaldav.webdav.store.protocols import TransactionalStore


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


def principal_display_name(principal: WebDavPrincipal) -> str:
    """Return a non-empty display name for `principal`, falling back to `user_id` (RFC 3744 §4)."""
    return (principal.display_name or "").strip() or principal.user_id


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
