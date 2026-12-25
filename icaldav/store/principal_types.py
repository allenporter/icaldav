"""CalDAV principal store metadata and protocol extending `WebDavPrincipalStore`."""

from __future__ import annotations

from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from typing import Protocol

from icaldav.webdav.store.principals import WebDavPrincipal, WebDavPrincipalStore


@dataclass(frozen=True)
class PrincipalInfo(WebDavPrincipal):
    """CalDAV principal metadata extending `WebDavPrincipal` with `calendar_home_path`.

    In WebDAV Access Control (RFC 3744 §2), a 'Principal' is a distinct network entity (such as a user,
    group, or service) that can be authenticated and granted access permissions on server resources.
    In CalDAV (RFC 4791 §6.2), principal resources act as identity hubs that map an authenticated user
    session to their calendar home collection (`CALDAV:calendar-home-set`) and calendar email addresses
    (`CALDAV:calendar-user-address-set`).
    """

    calendar_home_path: str = "/"
    """Base collection URL path where this user's calendar collections reside (RFC 4791 §6.2.1, e.g. '/')."""


class PrincipalStore(WebDavPrincipalStore, Protocol):
    """CalDAV principal directory protocol extending `WebDavPrincipalStore`.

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

    def transaction(self, *, write: bool = False) -> AbstractAsyncContextManager[None]:
        """Run one or more store operations inside an atomic transaction."""
        ...

    async def close(self) -> None:
        """Close underlying storage resources."""
        ...
