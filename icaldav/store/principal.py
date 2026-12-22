"""Principal models and storage abstractions for CalDAV/WebDAV autodiscovery.

RFC References:
    - RFC 3744 Section 2 & 4.2: WebDAV Access Control Protocol & DAV:principal-URL.
    - RFC 5397 Section 3: WebDAV Current Principal Extension (DAV:current-user-principal).
    - RFC 4791 Section 6.2: CalDAV Calendar Home & User Address Sets.
"""

from __future__ import annotations

from pathlib import Path

from icaldav.store.sqlite_principal import SQLitePrincipalStore
from icaldav.store.types import PrincipalInfo, PrincipalStore

_DEFAULT_PRINCIPAL = PrincipalInfo(
    user_id="user",
    principal_path="/principals/user/",
    calendar_home_path="/",
    email="mailto:user@localhost",
    display_name=None,
)


class InMemoryPrincipalStore(SQLitePrincipalStore):
    """In-memory principal store backed by an inline SQLite ``:memory:`` database."""

    def __init__(
        self,
        principals: list[PrincipalInfo] | None = None,
        default_user_id: str | None = None,
    ) -> None:
        """Initialize store with optional list of principals and default user ID."""
        if principals:
            initial = list(principals)
            effective_default = default_user_id or initial[0].user_id
        else:
            initial = [_DEFAULT_PRINCIPAL]
            effective_default = "user"
        super().__init__(
            db_path=":memory:",
            default_user_id=effective_default,
            initial_principals=initial,
        )

    @classmethod
    def create_single_user(
        cls,
        user_id: str = "user",
        principal_path: str = "/principals/user/",
        calendar_home_path: str = "/",
        email: str = "mailto:user@localhost",
        display_name: str | None = None,
        *,
        db_path: str | Path = ":memory:",
    ) -> InMemoryPrincipalStore:
        """Factory method creating a single-user in-memory principal store."""
        _ = db_path
        p = PrincipalInfo(
            user_id=user_id,
            principal_path=principal_path,
            calendar_home_path=calendar_home_path,
            email=email,
            display_name=display_name,
        )
        return cls(principals=[p], default_user_id=user_id)


__all__ = ["InMemoryPrincipalStore", "PrincipalInfo", "PrincipalStore"]
