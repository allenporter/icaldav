"""Generic WebDAV principal value object and storage protocol (RFC 3744 §2, §4)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from icaldav.webdav.protocol import is_valid_path_segment


def normalize_principal_path(path: str) -> str:
    """Normalize a principal URL path to canonical leading- and trailing-slash form."""
    stripped = path.strip().strip("/")
    return f"/{stripped}/" if stripped else "/"


def normalize_alternate_uris(uris: tuple[str, ...]) -> list[tuple[int, str]]:
    """Strip, drop blanks, and deduplicate alternate URIs while preserving order."""
    deduped = dict.fromkeys(cleaned for raw in uris if (cleaned := raw.strip()))
    return list(enumerate(deduped))


def normalize_group_members(member_paths: tuple[str, ...]) -> list[str]:
    """Normalize, drop blanks, and deduplicate direct member principal paths."""
    return sorted(
        {
            normalize_principal_path(cleaned)
            for raw in member_paths
            if (cleaned := raw.strip())
        }
    )


def default_webdav_principal(user_id: str = "user") -> WebDavPrincipal:
    """Build a default `WebDavPrincipal` for `user_id`."""
    if not is_valid_path_segment(user_id) or user_id != user_id.strip():
        raise ValueError(
            "user_id must be a non-empty single path segment without leading/trailing whitespace"
        )
    email = user_id if "@" in user_id else f"{user_id}@localhost"
    return WebDavPrincipal(
        user_id=user_id,
        principal_path=f"/principals/{user_id}/",
        email=f"mailto:{email}",
        display_name=user_id,
    )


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
