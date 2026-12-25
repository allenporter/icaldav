"""Caller principal and group membership resolution helper (RFC 3744 §2, §4)."""

from __future__ import annotations

from icaldav.webdav.store.principals import WebDavPrincipal, WebDavPrincipalStore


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
    try:
        principal = await principal_store.get_principal(user_id)
    except KeyError:
        return False, None, frozenset()
    groups = await principal_store.get_recursive_group_membership(
        principal.principal_path
    )
    return True, principal, groups
