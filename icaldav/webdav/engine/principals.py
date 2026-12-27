"""Caller principal and group membership resolution helper (RFC 3744 §2, §4)."""

from __future__ import annotations

from contextlib import nullcontext

from icaldav.webdav.store.principals import WebDavPrincipal, WebDavPrincipalStore
from icaldav.webdav.store.protocols import TransactionalStore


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
