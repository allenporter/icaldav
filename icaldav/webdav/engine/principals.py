"""Generic WebDAV principal value object and storage protocol (RFC 3744 §2, §4)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol, runtime_checkable


@dataclass(frozen=True)
class WebDavPrincipal:
    """Principal metadata for WebDAV ACL evaluation and principal discovery."""

    user_id: str
    principal_path: str
    email: str = ""
    display_name: str | None = None
    alternate_uris: tuple[str, ...] = ()
    group_members: tuple[str, ...] = ()


@runtime_checkable
class WebDavPrincipalStore(Protocol):
    """Read-only lookup contract for WebDAV principals and group membership."""

    async def get_principal(self, user_id: str) -> WebDavPrincipal:
        """Resolve `WebDavPrincipal` for `user_id`, raising `KeyError` if unknown."""
        ...

    async def get_principal_by_path(
        self, principal_path: str
    ) -> WebDavPrincipal | None:
        """Look up a registered principal by its canonical `principal_path`, or `None`."""
        ...

    async def list_principals(self) -> Sequence[WebDavPrincipal]:
        """Return all registered principals ordered by canonical `principal_path`."""
        ...

    async def get_group_members(self, principal_path: str) -> list[str]:
        """Return sorted canonical URLs of direct registered group members (RFC 3744 §4.3)."""
        ...

    async def get_group_membership(self, principal_path: str) -> list[str]:
        """Return sorted canonical URLs of direct groups containing `principal_path` (RFC 3744 §4.4)."""
        ...

    async def get_recursive_group_membership(
        self, principal_path: str
    ) -> frozenset[str]:
        """Return canonical URLs of all direct and indirect groups containing `principal_path`."""
        ...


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
