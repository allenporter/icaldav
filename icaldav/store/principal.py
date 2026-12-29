"""Principal models and storage abstractions for CalDAV/WebDAV autodiscovery.

RFC References:
    - RFC 3744 Section 2 & 4.2: WebDAV Access Control Protocol & DAV:principal-URL.
    - RFC 5397 Section 3: WebDAV Current Principal Extension (DAV:current-user-principal).
    - RFC 4791 Section 6.2: CalDAV Calendar Home & User Address Sets.
"""

from __future__ import annotations

from collections.abc import Sequence

import aiosqlite

from icaldav.store.sqlite_principal import (
    SQLitePrincipalStore,
    _upsert_principal,
)
from icaldav.store.types import PrincipalInfo
from icaldav.webdav.protocol import is_valid_path_segment
from icaldav.webdav.store.sqlite_base import transaction_scope


def default_principal(
    user_id: str = "user",
    *,
    calendar_home_path: str = "/",
    email: str | None = None,
    display_name: str | None = None,
    alternate_uris: tuple[str, ...] = (),
    group_members: tuple[str, ...] = (),
) -> PrincipalInfo:
    """Build a `PrincipalInfo` for `user_id` with optional field overrides."""
    if not is_valid_path_segment(user_id) or user_id != user_id.strip():
        raise ValueError(
            "user_id must be a non-empty single path segment without leading/trailing whitespace"
        )
    default_email = f"mailto:{user_id if '@' in user_id else f'{user_id}@localhost'}"
    return PrincipalInfo(
        user_id=user_id,
        principal_path=f"/principals/{user_id}/",
        calendar_home_path=calendar_home_path,
        email=default_email if email is None else email,
        display_name=user_id if display_name is None else display_name,
        alternate_uris=alternate_uris,
        group_members=group_members,
    )


_DEFAULT_PRINCIPAL = default_principal()


class MemoryPrincipalStore(SQLitePrincipalStore):
    """In-memory principal store backed by an inline SQLite `:memory:` database."""

    def __init__(self, principals: Sequence[PrincipalInfo] | None = None) -> None:
        """Initialize store with an optional sequence of principals."""
        super().__init__(db_path=":memory:")
        self._principals = (
            [_DEFAULT_PRINCIPAL] if principals is None else list(principals)
        )

    async def _on_connect(self, conn: aiosqlite.Connection) -> None:
        if not self._principals:
            return
        async with transaction_scope(conn, immediate=True):
            for p in self._principals:
                await _upsert_principal(conn, p)


__all__ = ["MemoryPrincipalStore", "default_principal"]
