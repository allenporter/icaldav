"""SQLite-backed persistent implementation of the PrincipalStore protocol.

RFC References:
    - RFC 3744 Section 2 & 4: WebDAV Access Control Protocol (Principals & Properties).
    - RFC 4791 Section 6.2: CalDAV Calendar Home & User Address Sets.
    - RFC 5397 Section 3: WebDAV Current Principal Extension.
"""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path
from typing import Any

from icaldav.store.sqlite import _load_schema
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


class SQLitePrincipalStore:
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
        self._db_path = str(db_path)
        self._is_memory = self._db_path == ":memory:"
        self._lock = asyncio.Lock()
        self._conn: sqlite3.Connection | None = None
        self._initialized = False
        self._initial_principals = initial_principals
        if default_user_id is None and initial_principals:
            self._default_user_id: str | None = initial_principals[0].user_id
        else:
            self._default_user_id = default_user_id

    def _seed_initial_principals(self, conn: sqlite3.Connection) -> None:
        if not self._initial_principals:
            return
        try:
            has_default = any(
                p.user_id == self._default_user_id for p in self._initial_principals
            )
            if has_default:
                conn.execute("UPDATE principals SET is_default = 0")
            for p in self._initial_principals:
                is_def = 1 if self._default_user_id == p.user_id else 0
                conn.execute(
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
            if conn.in_transaction:
                conn.commit()
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise

    def _get_connection(self) -> sqlite3.Connection:
        """Get or initialize SQLite connection and schema."""
        if self._conn is None:
            conn = sqlite3.connect(
                self._db_path,
                check_same_thread=False,
                autocommit=True,
            )
            try:
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA foreign_keys = ON;")
                conn.execute("PRAGMA busy_timeout = 5000;")
                if not self._is_memory:
                    conn.execute("PRAGMA journal_mode = WAL;")
                needs_init = not self._initialized
                if needs_init:
                    conn.executescript(_load_schema())
                conn.autocommit = sqlite3.LEGACY_TRANSACTION_CONTROL
                if needs_init:
                    self._seed_initial_principals(conn)
                    self._initialized = True
            except BaseException:
                conn.close()
                raise
            self._conn = conn
        return self._conn

    async def close(self) -> None:
        """Close the underlying SQLite connection."""
        if self._is_memory:
            if self._conn is not None:
                self._conn.close()
                self._conn = None
            self._initialized = False
            return
        async with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def _run_sync(self, fn: Any, *args: Any) -> Any:
        conn = self._get_connection()
        try:
            result = fn(*args)
            if conn.in_transaction:
                conn.commit()
            return result
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise

    async def _execute_sync(self, fn: Any, *args: Any) -> Any:
        """Run a synchronous database function inline for :memory: or in a thread for disk."""
        if self._is_memory:
            return self._run_sync(fn, *args)
        async with self._lock:
            return await asyncio.to_thread(self._run_sync, fn, *args)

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
            db_path=db_path,
            default_user_id=user_id,
            initial_principals=[p],
        )

    def _sync_add_principal(self, principal: PrincipalInfo, is_default: bool) -> None:
        conn = self._get_connection()
        if is_default:
            conn.execute("UPDATE principals SET is_default = 0")

        conn.execute(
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
        if is_default:
            self._default_user_id = principal.user_id

    async def add_principal(
        self, principal: PrincipalInfo, is_default: bool = False
    ) -> None:
        """Register or update a PrincipalInfo entry in persistent SQLite storage."""
        await self._execute_sync(self._sync_add_principal, principal, is_default)

    def _sync_get_principal(self, user_id: str | None) -> PrincipalInfo:
        conn = self._get_connection()
        target_id = user_id or self._default_user_id

        if target_id is not None:
            row = conn.execute(
                """
                SELECT user_id, principal_path, calendar_home_path, email, display_name
                FROM principals
                WHERE user_id = ?
                """,
                (target_id,),
            ).fetchone()
            if row is not None:
                return _row_to_principal(row)
            if user_id is not None:
                raise KeyError(f"Principal for user '{user_id}' not found")

        row = conn.execute(
            """
            SELECT user_id, principal_path, calendar_home_path, email, display_name
            FROM principals
            WHERE is_default = 1
            LIMIT 1
            """
        ).fetchone()
        if row is not None:
            return _row_to_principal(row)

        row = conn.execute(
            """
            SELECT user_id, principal_path, calendar_home_path, email, display_name
            FROM principals
            ORDER BY CASE WHEN user_id = 'user' THEN 0 ELSE 1 END, rowid ASC
            LIMIT 1
            """
        ).fetchone()
        if row is not None:
            return _row_to_principal(row)

        raise KeyError(f"Principal for user '{target_id}' not found")

    async def get_principal(self, user_id: str | None = None) -> PrincipalInfo:
        """Resolve PrincipalInfo by user_id or return the default principal."""
        return await self._execute_sync(self._sync_get_principal, user_id)

    def _sync_search_principals(self, match_str: str) -> list[PrincipalInfo]:
        conn = self._get_connection()
        pattern = f"%{_escape_like(match_str)}%"
        rows = conn.execute(
            """
            SELECT user_id, principal_path, calendar_home_path, email, display_name
            FROM principals
            WHERE user_id LIKE ? ESCAPE '\\' COLLATE NOCASE
               OR email LIKE ? ESCAPE '\\' COLLATE NOCASE
               OR (display_name IS NOT NULL AND display_name LIKE ? ESCAPE '\\' COLLATE NOCASE)
            ORDER BY user_id ASC
            """,
            (pattern, pattern, pattern),
        ).fetchall()
        return [_row_to_principal(row) for row in rows]

    async def search_principals(self, match_str: str) -> list[PrincipalInfo]:
        """Search registered principals matching substring in user_id, email, or display_name."""
        return await self._execute_sync(self._sync_search_principals, match_str)

    def _sync_get_principal_by_path(self, principal_path: str) -> PrincipalInfo | None:
        conn = self._get_connection()
        target = _normalize_principal_path(principal_path)
        row = conn.execute(
            """
            SELECT user_id, principal_path, calendar_home_path, email, display_name
            FROM principals
            WHERE principal_path = ?
            """,
            (target,),
        ).fetchone()
        return _row_to_principal(row) if row is not None else None

    async def get_principal_by_path(self, principal_path: str) -> PrincipalInfo | None:
        """Look up a registered principal by its canonical principal_path URL."""
        return await self._execute_sync(
            self._sync_get_principal_by_path, principal_path
        )
