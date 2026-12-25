"""Principal store metadata and protocol definitions."""

from __future__ import annotations

from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class PrincipalInfo:
    """Principal metadata for WebDAV/CalDAV autodiscovery and scheduling.

    In WebDAV Access Control (RFC 3744 §2), a 'Principal' is a distinct network entity (such as a user,
    group, or service) that can be authenticated and granted access permissions on server resources.
    In CalDAV (RFC 4791 §6.2), principal resources act as identity hubs that map an authenticated user
    session to their calendar home collection (`CALDAV:calendar-home-set`) and calendar email addresses
    (`CALDAV:calendar-user-address-set`).
    """

    user_id: str
    """Unique account or user identifier string (plain text, e.g. 'user' or 'bernard')."""

    principal_path: str
    """Canonical WebDAV URL path to the principal resource (RFC 3744 §4.2, e.g. '/principals/user/')."""

    calendar_home_path: str
    """Base collection URL path where this user's calendar collections reside (RFC 4791 §6.2.1, e.g. '/')."""

    email: str
    """Calendar user address URI for scheduling and invitation mapping (RFC 4791 §6.2.2, e.g. 'mailto:user@localhost')."""

    display_name: str | None = None
    """Human-readable display name for the principal (RFC 3744 §4.1 / RFC 4918 §15.2, e.g. 'Bernard')."""

    alternate_uris: tuple[str, ...] = ()
    """Additional URIs describing the principal (RFC 3744 §4.1, e.g. ('ldap://...',))."""

    group_members: tuple[str, ...] = ()
    """Direct member principal URLs when this principal is a group (RFC 3744 §4.3).

    `get_principal*` preserves stored forward references to unregistered paths;
    `get_group_members` and `DAV:group-member-set` return registered principals only.
    """


class PrincipalStore(Protocol):
    """Protocol for resolving PrincipalInfo metadata for authenticated users.

    Layer Separation Note:
        Authentication (verifying credentials such as passwords, HTTP Basic Auth, or OAuth tokens) is handled
        upstream by HTTP middleware or authentication handlers. The PrincipalStore layer is responsible for
        metadata lookup—resolving an authenticated `user_id` string into its corresponding PrincipalInfo.
    """

    async def get_principal(self, user_id: str) -> PrincipalInfo:
        """Resolve PrincipalInfo for a given user_id."""
        ...

    async def search_principals(self, match_str: str) -> list[PrincipalInfo]:
        """Search registered principals matching substring in user_id or email."""
        ...

    async def get_principal_by_path(self, principal_path: str) -> PrincipalInfo | None:
        """Look up a registered principal by its canonical principal_path URL."""
        ...

    async def list_principals(self) -> list[PrincipalInfo]:
        """Return all registered principals ordered by canonical principal_path."""
        ...

    async def get_group_members(self, principal_path: str) -> list[str]:
        """Return sorted canonical principal URLs of direct registered members (RFC 3744 §4.3)."""
        ...

    async def get_group_membership(self, principal_path: str) -> list[str]:
        """Return sorted canonical principal URLs of direct groups containing this principal (RFC 3744 §4.4)."""
        ...

    async def get_recursive_group_membership(
        self, principal_path: str
    ) -> frozenset[str]:
        """Return canonical principal URLs of all direct and indirect groups containing this principal (RFC 3744 §2)."""
        ...

    def transaction(self, *, write: bool = False) -> AbstractAsyncContextManager[None]:
        """Run one or more store operations inside an atomic transaction."""
        ...

    async def close(self) -> None:
        """Close underlying storage resources."""
        ...
