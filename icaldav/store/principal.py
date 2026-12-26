"""Principal models and storage abstractions for CalDAV/WebDAV autodiscovery.

RFC References:
    - RFC 3744 Section 2 & 4.2: WebDAV Access Control Protocol & DAV:principal-URL.
    - RFC 5397 Section 3: WebDAV Current Principal Extension (DAV:current-user-principal).
    - RFC 4791 Section 6.2: CalDAV Calendar Home & User Address Sets.
"""

from __future__ import annotations

from collections.abc import Sequence

import aiosqlite

from icaldav.store.sqlite_base import transaction_scope
from icaldav.store.sqlite_principal import (
    SQLitePrincipalStore,
    _upsert_principal,
)
from icaldav.store.types import PrincipalInfo, PrincipalStore

_DEFAULT_PRINCIPAL = PrincipalInfo(
    user_id="user",
    principal_path="/principals/user/",
    calendar_home_path="/",
    email="mailto:user@localhost",
    display_name="user",
)


class InMemoryPrincipalStore(SQLitePrincipalStore):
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


__all__ = ["InMemoryPrincipalStore", "PrincipalInfo", "PrincipalStore"]
