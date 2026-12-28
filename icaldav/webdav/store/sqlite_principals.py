"""SQLite and in-memory implementations of `WebDavPrincipalStore` (RFC 3744 / RFC 5397).

Tables (`webdav_principals`, `webdav_principal_alternate_uris`,
`webdav_principal_group_members`) are created with `CREATE TABLE IF NOT EXISTS`
without modifying `PRAGMA user_version`, so this store can safely share a SQLite
database file with other WebDAV or CalDAV stores.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from dataclasses import replace
from itertools import batched
from pathlib import Path

import aiosqlite

from icaldav.webdav.store.principals import (
    WebDavPrincipal,
    default_webdav_principal,
    normalize_alternate_uris,
    normalize_group_members,
    normalize_principal_path,
)
from icaldav.webdav.store.sqlite_base import (
    SQLITE_IN_CHUNK_SIZE,
    SQLiteBase,
    transaction_scope,
)

_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS webdav_principals (
        user_id TEXT PRIMARY KEY,
        principal_path TEXT NOT NULL,
        email TEXT NOT NULL,
        display_name TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_webdav_principals_email ON webdav_principals(email)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_webdav_principals_path ON webdav_principals(principal_path)",
    """
    CREATE TABLE IF NOT EXISTS webdav_principal_alternate_uris (
        user_id TEXT NOT NULL,
        uri TEXT NOT NULL,
        position INTEGER NOT NULL,
        PRIMARY KEY (user_id, uri),
        FOREIGN KEY(user_id) REFERENCES webdav_principals(user_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS webdav_principal_group_members (
        group_user_id TEXT NOT NULL,
        member_principal_path TEXT NOT NULL,
        PRIMARY KEY (group_user_id, member_principal_path),
        FOREIGN KEY(group_user_id) REFERENCES webdav_principals(user_id) ON DELETE CASCADE
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_webdav_principal_group_members_member
        ON webdav_principal_group_members(member_principal_path)
    """,
)

_UPSERT_PRINCIPAL_SQL = """
INSERT INTO webdav_principals (user_id, principal_path, email, display_name)
VALUES (?, ?, ?, ?)
ON CONFLICT(user_id) DO UPDATE SET
    principal_path = excluded.principal_path,
    email = excluded.email,
    display_name = excluded.display_name
"""

_RECURSIVE_GROUP_MEMBERSHIP_SQL = """
WITH RECURSIVE groups(principal_path) AS (
    SELECT g.principal_path
    FROM webdav_principal_group_members m
    JOIN webdav_principals g ON g.user_id = m.group_user_id
    JOIN webdav_principals member_p ON member_p.principal_path = m.member_principal_path
    WHERE m.member_principal_path = ?
    UNION
    SELECT g.principal_path
    FROM groups cur
    JOIN webdav_principal_group_members m ON m.member_principal_path = cur.principal_path
    JOIN webdav_principals g ON g.user_id = m.group_user_id
)
SELECT principal_path FROM groups ORDER BY principal_path ASC
"""


def escape_like(value: str) -> str:
    """Escape SQL LIKE wildcard characters so substring matching is literal."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


async def _upsert_principal(
    conn: aiosqlite.Connection, principal: WebDavPrincipal
) -> WebDavPrincipal:
    """Upsert a WebDAV principal and replace its alternate URIs and group members atomically."""
    new_path = normalize_principal_path(principal.principal_path)
    async with conn.execute(
        "SELECT principal_path FROM webdav_principals WHERE user_id = ?",
        (principal.user_id,),
    ) as cursor:
        existing = await cursor.fetchone()
    if existing is not None and existing["principal_path"] != new_path:
        # Clear old member edges on rename so a later principal reusing the old
        # path cannot silently inherit group memberships and ACL access.
        await conn.execute(
            "DELETE FROM webdav_principal_group_members WHERE member_principal_path = ?",
            (existing["principal_path"],),
        )
    await conn.execute(
        _UPSERT_PRINCIPAL_SQL,
        (
            principal.user_id,
            new_path,
            principal.email,
            principal.display_name,
        ),
    )
    await conn.execute(
        "DELETE FROM webdav_principal_alternate_uris WHERE user_id = ?",
        (principal.user_id,),
    )
    alt_rows = normalize_alternate_uris(principal.alternate_uris)
    if alt_rows:
        await conn.executemany(
            "INSERT INTO webdav_principal_alternate_uris (user_id, uri, position) VALUES (?, ?, ?)",
            [(principal.user_id, uri, pos) for pos, uri in alt_rows],
        )
    await conn.execute(
        "DELETE FROM webdav_principal_group_members WHERE group_user_id = ?",
        (principal.user_id,),
    )
    member_paths = normalize_group_members(principal.group_members)
    if member_paths:
        await conn.executemany(
            "INSERT INTO webdav_principal_group_members (group_user_id, member_principal_path) VALUES (?, ?)",
            [(principal.user_id, path) for path in member_paths],
        )
    return replace(
        principal,
        principal_path=new_path,
        alternate_uris=tuple(uri for _, uri in alt_rows),
        group_members=tuple(member_paths),
    )


async def _hydrate_principals(
    conn: aiosqlite.Connection, rows: list[sqlite3.Row]
) -> list[WebDavPrincipal]:
    """Hydrate `WebDavPrincipal` rows with batch-loaded alternate URIs and group members."""
    if not rows:
        return []
    user_ids = [row["user_id"] for row in rows]
    alt_by_user: dict[str, list[str]] = {}
    members_by_user: dict[str, list[str]] = {}
    for chunk in batched(user_ids, SQLITE_IN_CHUNK_SIZE):
        placeholders = ",".join("?" for _ in chunk)
        async with conn.execute(
            f"""
            SELECT user_id, uri
            FROM webdav_principal_alternate_uris
            WHERE user_id IN ({placeholders})
            ORDER BY user_id ASC, position ASC
            """,
            chunk,
        ) as cursor:
            for alt_row in await cursor.fetchall():
                alt_by_user.setdefault(alt_row["user_id"], []).append(alt_row["uri"])

        async with conn.execute(
            f"""
            SELECT group_user_id, member_principal_path
            FROM webdav_principal_group_members
            WHERE group_user_id IN ({placeholders})
            ORDER BY group_user_id ASC, member_principal_path ASC
            """,
            chunk,
        ) as cursor:
            for mem_row in await cursor.fetchall():
                members_by_user.setdefault(mem_row["group_user_id"], []).append(
                    mem_row["member_principal_path"]
                )

    return [
        WebDavPrincipal(
            user_id=row["user_id"],
            principal_path=row["principal_path"],
            email=row["email"],
            display_name=row["display_name"],
            alternate_uris=tuple(alt_by_user.get(row["user_id"], ())),
            group_members=tuple(members_by_user.get(row["user_id"], ())),
        )
        for row in rows
    ]


async def _select_principal(
    conn: aiosqlite.Connection, user_id: str
) -> WebDavPrincipal | None:
    """Return the hydrated `WebDavPrincipal` for `user_id`, or `None` if absent."""
    async with conn.execute(
        """
        SELECT user_id, principal_path, email, display_name
        FROM webdav_principals
        WHERE user_id = ?
        """,
        (user_id,),
    ) as cursor:
        row = await cursor.fetchone()
    return (await _hydrate_principals(conn, [row]))[0] if row is not None else None


class SQLitePrincipalStore(SQLiteBase):
    """Persistent WebDAV principal directory store backed by SQLite."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        principals: Sequence[WebDavPrincipal] = (),
    ) -> None:
        """Initialize `SQLitePrincipalStore` with a SQLite database file path and optional seed principals.

        Seed `principals` are inserted idempotently on first connection (matching
        `ensure_principal`) so existing persisted records are never overwritten.
        """
        super().__init__(db_path)
        self._seed_principals = tuple(principals)

    async def _initialize_schema(self, conn: aiosqlite.Connection) -> None:
        for stmt in _SCHEMA_STATEMENTS:
            await conn.execute(stmt)

    async def _on_connect(self, conn: aiosqlite.Connection) -> None:
        if not self._seed_principals:
            return
        async with transaction_scope(conn, immediate=True):
            for p in self._seed_principals:
                async with conn.execute(
                    "SELECT 1 FROM webdav_principals WHERE user_id = ?",
                    (p.user_id,),
                ) as cursor:
                    exists = await cursor.fetchone() is not None
                if not exists:
                    await _upsert_principal(conn, p)

    async def add_principal(self, principal: WebDavPrincipal) -> None:
        """Register or update a `WebDavPrincipal` entry."""
        async with self._acquire(write=True) as conn:
            await _upsert_principal(conn, principal)

    async def ensure_principal(self, principal: WebDavPrincipal) -> WebDavPrincipal:
        """Return the existing principal for `principal.user_id`, inserting `principal` if absent."""
        async with self._acquire(write=True) as conn:
            existing = await _select_principal(conn, principal.user_id)
            if existing is not None:
                return existing
            return await _upsert_principal(conn, principal)

    async def get_principal(self, user_id: str) -> WebDavPrincipal:
        """Resolve `WebDavPrincipal` by `user_id`, raising `KeyError` if absent."""
        async with self._acquire(write=False) as conn:
            principal = await _select_principal(conn, user_id)
            if principal is not None:
                return principal
            raise KeyError(f"Principal for user '{user_id}' not found")

    async def search_principals(self, match_str: str) -> list[WebDavPrincipal]:
        """Search registered principals matching substring in `user_id`, `email`, or `display_name`."""
        pattern = f"%{escape_like(match_str)}%"
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                """
                SELECT user_id, principal_path, email, display_name
                FROM webdav_principals
                WHERE user_id LIKE ? ESCAPE '\\' COLLATE NOCASE
                   OR email LIKE ? ESCAPE '\\' COLLATE NOCASE
                   OR (display_name IS NOT NULL AND display_name LIKE ? ESCAPE '\\' COLLATE NOCASE)
                ORDER BY user_id ASC
                """,
                (pattern, pattern, pattern),
            ) as cursor:
                rows = list(await cursor.fetchall())
            return await _hydrate_principals(conn, rows)

    async def get_principal_by_path(
        self, principal_path: str
    ) -> WebDavPrincipal | None:
        """Look up a registered principal by its canonical `principal_path` URL."""
        target = normalize_principal_path(principal_path)
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                """
                SELECT user_id, principal_path, email, display_name
                FROM webdav_principals
                WHERE principal_path = ?
                """,
                (target,),
            ) as cursor:
                row = await cursor.fetchone()
            return (
                (await _hydrate_principals(conn, [row]))[0] if row is not None else None
            )

    async def list_principals(self) -> list[WebDavPrincipal]:
        """Return all registered principals ordered by canonical `principal_path`."""
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                """
                SELECT user_id, principal_path, email, display_name
                FROM webdav_principals
                ORDER BY principal_path ASC
                """
            ) as cursor:
                rows = list(await cursor.fetchall())
            return await _hydrate_principals(conn, rows)

    async def get_group_members(self, principal_path: str) -> list[str]:
        """Return sorted canonical principal URLs of direct registered members (RFC 3744 §4.3)."""
        target = normalize_principal_path(principal_path)
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                """
                SELECT member_p.principal_path
                FROM webdav_principals g
                JOIN webdav_principal_group_members m ON m.group_user_id = g.user_id
                JOIN webdav_principals member_p ON member_p.principal_path = m.member_principal_path
                WHERE g.principal_path = ?
                ORDER BY member_p.principal_path ASC
                """,
                (target,),
            ) as cursor:
                rows = await cursor.fetchall()
            return [row["principal_path"] for row in rows]

    async def get_group_membership(self, principal_path: str) -> list[str]:
        """Return sorted canonical principal URLs of direct groups containing `principal_path` (RFC 3744 §4.4)."""
        target = normalize_principal_path(principal_path)
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                """
                SELECT g.principal_path
                FROM webdav_principal_group_members m
                JOIN webdav_principals g ON g.user_id = m.group_user_id
                JOIN webdav_principals member_p ON member_p.principal_path = m.member_principal_path
                WHERE m.member_principal_path = ?
                ORDER BY g.principal_path ASC
                """,
                (target,),
            ) as cursor:
                rows = await cursor.fetchall()
            return [row["principal_path"] for row in rows]

    async def get_recursive_group_membership(
        self, principal_path: str
    ) -> frozenset[str]:
        """Return canonical principal URLs of all direct and indirect groups containing `principal_path`."""
        target = normalize_principal_path(principal_path)
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                _RECURSIVE_GROUP_MEMBERSHIP_SQL, (target,)
            ) as cursor:
                rows = await cursor.fetchall()
            return frozenset(row["principal_path"] for row in rows)


_DEFAULT_WEBDAV_PRINCIPAL = default_webdav_principal()


class MemoryPrincipalStore(SQLitePrincipalStore):
    """In-memory WebDAV principal store backed by an inline SQLite `:memory:` database."""

    def __init__(self, principals: Sequence[WebDavPrincipal] | None = None) -> None:
        """Initialize store with an optional sequence of `WebDavPrincipal` records."""
        seed = (_DEFAULT_WEBDAV_PRINCIPAL,) if principals is None else tuple(principals)
        super().__init__(db_path=":memory:", principals=seed)
