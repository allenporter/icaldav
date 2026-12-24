"""SQLite-backed persistent implementation of the PrincipalStore protocol.

RFC References:
    - RFC 3744 Section 2 & 4: WebDAV Access Control Protocol (Principals & Properties).
    - RFC 4791 Section 6.2: CalDAV Calendar Home & User Address Sets.
    - RFC 5397 Section 3: WebDAV Current Principal Extension.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import aiosqlite

from icaldav.store.sqlite import _migrate_server_schema, _SQLiteBase
from icaldav.store.types import PrincipalInfo

_UPSERT_PRINCIPAL_SQL = """
INSERT INTO principals (user_id, principal_path, calendar_home_path, email, display_name)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(user_id) DO UPDATE SET
    principal_path = excluded.principal_path,
    calendar_home_path = excluded.calendar_home_path,
    email = excluded.email,
    display_name = excluded.display_name
"""


def _normalize_principal_path(path: str) -> str:
    """Normalize a principal URL path to canonical leading- and trailing-slash form."""
    stripped = path.strip("/")
    return f"/{stripped}/" if stripped else "/"


def _escape_like(value: str) -> str:
    """Escape SQL LIKE wildcard characters so substring matching is literal."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _row_to_principal(row: sqlite3.Row) -> PrincipalInfo:
    """Hydrate a PrincipalInfo from a SQLite row."""
    return PrincipalInfo(
        user_id=row["user_id"],
        principal_path=row["principal_path"],
        calendar_home_path=row["calendar_home_path"],
        email=row["email"],
        display_name=row["display_name"],
    )


class SQLitePrincipalStore(_SQLiteBase):
    """Persistent multi-user principal directory store backed by SQLite.

    Features:
        - Full persistence of user accounts, principal paths, calendar home paths,
          emails, and display names across server restarts.
        - Case-insensitive search across user_id, email, and display_name.
    """

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        """Initialize SQLitePrincipalStore with database file path."""
        super().__init__(db_path)

    async def _initialize_schema(self, conn: aiosqlite.Connection) -> None:
        await _migrate_server_schema(conn)

    async def add_principal(self, principal: PrincipalInfo) -> None:
        """Register or update a PrincipalInfo entry in persistent SQLite storage."""
        async with self._acquire(write=True) as conn:
            await conn.execute(
                _UPSERT_PRINCIPAL_SQL,
                (
                    principal.user_id,
                    _normalize_principal_path(principal.principal_path),
                    principal.calendar_home_path,
                    principal.email,
                    principal.display_name,
                ),
            )

    async def get_principal(self, user_id: str) -> PrincipalInfo:
        """Resolve PrincipalInfo by user_id."""
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                """
                SELECT user_id, principal_path, calendar_home_path, email, display_name
                FROM principals
                WHERE user_id = ?
                """,
                (user_id,),
            ) as cursor:
                row = await cursor.fetchone()
            if row is not None:
                return _row_to_principal(row)
            raise KeyError(f"Principal for user '{user_id}' not found")

    async def search_principals(self, match_str: str) -> list[PrincipalInfo]:
        """Search registered principals matching substring in user_id, email, or display_name."""
        pattern = f"%{_escape_like(match_str)}%"
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                """
                SELECT user_id, principal_path, calendar_home_path, email, display_name
                FROM principals
                WHERE user_id LIKE ? ESCAPE '\\' COLLATE NOCASE
                   OR email LIKE ? ESCAPE '\\' COLLATE NOCASE
                   OR (display_name IS NOT NULL AND display_name LIKE ? ESCAPE '\\' COLLATE NOCASE)
                ORDER BY user_id ASC
                """,
                (pattern, pattern, pattern),
            ) as cursor:
                rows = await cursor.fetchall()
            return [_row_to_principal(row) for row in rows]

    async def get_principal_by_path(self, principal_path: str) -> PrincipalInfo | None:
        """Look up a registered principal by its canonical principal_path URL."""
        target = _normalize_principal_path(principal_path)
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                """
                SELECT user_id, principal_path, calendar_home_path, email, display_name
                FROM principals
                WHERE principal_path = ?
                """,
                (target,),
            ) as cursor:
                row = await cursor.fetchone()
            return _row_to_principal(row) if row is not None else None
