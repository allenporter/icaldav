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

from icaldav.store.sqlite import _SQLiteBase, _transaction_scope
from icaldav.store.types import PrincipalInfo

_UPSERT_PRINCIPAL_SQL = """
INSERT INTO principals (user_id, principal_path, calendar_home_path, email, display_name, is_default)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(user_id) DO UPDATE SET
    principal_path = excluded.principal_path,
    calendar_home_path = excluded.calendar_home_path,
    email = excluded.email,
    display_name = excluded.display_name,
    is_default = excluded.is_default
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
        - Support for default principal resolution.
    """

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        default_user_id: str | None = None,
        initial_principals: list[PrincipalInfo] | None = None,
    ) -> None:
        """Initialize SQLitePrincipalStore with database file path."""
        super().__init__(db_path)
        self._initialized = False
        self._initial_principals = initial_principals
        if default_user_id is None and initial_principals:
            self._default_user_id: str | None = initial_principals[0].user_id
        else:
            self._default_user_id = default_user_id

    async def _has_principals(self, conn: aiosqlite.Connection) -> bool:
        async with conn.execute("SELECT 1 FROM principals LIMIT 1") as cursor:
            return await cursor.fetchone() is not None

    async def _seed_initial_principals(self, conn: aiosqlite.Connection) -> None:
        if not self._initial_principals:
            return
        async with _transaction_scope(conn, immediate=True):
            if self._initialized and await self._has_principals(conn):
                return
            has_default = any(
                p.user_id == self._default_user_id for p in self._initial_principals
            )
            if has_default:
                await conn.execute("UPDATE principals SET is_default = 0")
            for p in self._initial_principals:
                is_def = 1 if self._default_user_id == p.user_id else 0
                await conn.execute(
                    _UPSERT_PRINCIPAL_SQL,
                    (
                        p.user_id,
                        _normalize_principal_path(p.principal_path),
                        p.calendar_home_path,
                        p.email,
                        p.display_name,
                        is_def,
                    ),
                )
        self._initialized = True

    async def _on_connect(self, conn: aiosqlite.Connection) -> None:
        if not self._initial_principals:
            return
        if self._initialized and await self._has_principals(conn):
            return
        await self._seed_initial_principals(conn)

    @classmethod
    def create_single_user(
        cls,
        user_id: str = "user",
        principal_path: str = "/principals/user/",
        calendar_home_path: str = "/",
        email: str = "mailto:user@localhost",
        display_name: str | None = None,
    ) -> SQLitePrincipalStore:
        """Factory method creating a single-user SQLite principal store."""
        p = PrincipalInfo(
            user_id=user_id,
            principal_path=principal_path,
            calendar_home_path=calendar_home_path,
            email=email,
            display_name=display_name,
        )
        return cls(
            db_path=":memory:",
            default_user_id=user_id,
            initial_principals=[p],
        )

    async def add_principal(
        self, principal: PrincipalInfo, is_default: bool = False
    ) -> None:
        """Register or update a PrincipalInfo entry in persistent SQLite storage."""
        async with self._acquire(write=True) as conn:
            if is_default:
                await conn.execute("UPDATE principals SET is_default = 0")

            await conn.execute(
                _UPSERT_PRINCIPAL_SQL,
                (
                    principal.user_id,
                    _normalize_principal_path(principal.principal_path),
                    principal.calendar_home_path,
                    principal.email,
                    principal.display_name,
                    1 if is_default else 0,
                ),
            )

    async def _fetch_by_user_id(
        self, conn: aiosqlite.Connection, user_id: str
    ) -> PrincipalInfo | None:
        async with conn.execute(
            """
            SELECT user_id, principal_path, calendar_home_path, email, display_name
            FROM principals
            WHERE user_id = ?
            """,
            (user_id,),
        ) as cursor:
            row = await cursor.fetchone()
        return _row_to_principal(row) if row is not None else None

    async def get_principal(self, user_id: str | None = None) -> PrincipalInfo:
        """Resolve PrincipalInfo by user_id or return the default principal."""
        async with self._acquire(write=False) as conn:
            if user_id is not None:
                found = await self._fetch_by_user_id(conn, user_id)
                if found is not None:
                    return found
                raise KeyError(f"Principal for user '{user_id}' not found")

            async with conn.execute(
                """
                SELECT user_id, principal_path, calendar_home_path, email, display_name
                FROM principals
                WHERE is_default = 1
                LIMIT 1
                """
            ) as cursor:
                row = await cursor.fetchone()
            if row is not None:
                return _row_to_principal(row)

            if self._default_user_id is not None:
                found = await self._fetch_by_user_id(conn, self._default_user_id)
                if found is not None:
                    return found

            async with conn.execute(
                """
                SELECT user_id, principal_path, calendar_home_path, email, display_name
                FROM principals
                ORDER BY CASE WHEN user_id = 'user' THEN 0 ELSE 1 END, rowid ASC
                LIMIT 1
                """
            ) as cursor:
                row = await cursor.fetchone()
            if row is not None:
                return _row_to_principal(row)

            raise KeyError(f"Principal for user '{self._default_user_id}' not found")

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
