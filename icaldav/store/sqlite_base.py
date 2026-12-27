"""Server SQLite schema migrations and resource row hydration.

Re-exports shared connection lifecycle and transaction primitives from
`icaldav.webdav.store.sqlite_base`.
"""

from __future__ import annotations

import functools
import importlib.resources
import sqlite3

import aiosqlite

from icaldav.protocol import DEFAULT_CALENDAR_CONTENT_TYPE
from icaldav.store.types import CalendarResource, CollectionKind
from icaldav.webdav.store.sqlite_base import (
    MigrationFn as MigrationFn,
)
from icaldav.webdav.store.sqlite_base import (
    SQLiteBase as SQLiteBase,
)
from icaldav.webdav.store.sqlite_base import (
    migrate_schema as migrate_schema,
)
from icaldav.webdav.store.sqlite_base import (
    normalize_path as normalize_path,
)
from icaldav.webdav.store.sqlite_base import (
    parse_sqlite_timestamp as parse_sqlite_timestamp,
)
from icaldav.webdav.store.sqlite_base import (
    transaction_scope as transaction_scope,
)
from icaldav.webdav.store.types import ResourcePath

_SCHEMA_VERSION = 5


@functools.lru_cache(maxsize=1)
def _load_schema() -> str:
    """Load the SQLite schema definition from the package schema.sql file."""
    return (
        importlib.resources.files("icaldav.store")
        .joinpath("schema.sql")
        .read_text("utf-8")
    )


def row_to_resource(row: sqlite3.Row) -> CalendarResource:
    """Hydrate a CalendarResource directly from a trusted SQLite row."""
    return CalendarResource(
        path=ResourcePath(path=row["path"]),
        etag=row["etag"],
        ics_data=row["ics_data"],
        uid=row["uid"],
    )


def row_to_stored_resource(row: sqlite3.Row) -> CalendarResource:
    """Hydrate a CalendarResource including persisted WebDAV metadata from a `resources` row."""
    return CalendarResource(
        path=ResourcePath(path=row["path"]),
        etag=row["etag"],
        ics_data=row["ics_data"],
        uid=row["uid"],
        content_type=row["content_type"],
        content_length=row["content_length"],
        created_at=parse_sqlite_timestamp(row["created_at"]),
        last_modified=parse_sqlite_timestamp(row["updated_at"]),
    )


async def _collection_columns(conn: aiosqlite.Connection) -> set[str]:
    async with conn.execute("PRAGMA table_info(collections)") as cursor:
        return {row["name"] for row in await cursor.fetchall()}


async def _migrate_to_v1(conn: aiosqlite.Connection) -> None:
    """Upgrade an empty or pre-versioned (v0) database to the frozen v1 schema."""
    cols = await _collection_columns(conn)
    if cols:
        if "min_sync_token" not in cols:
            await conn.execute(
                "ALTER TABLE collections "
                "ADD COLUMN min_sync_token INTEGER NOT NULL DEFAULT 0"
            )
        if "kind" not in cols:
            await conn.execute(
                "ALTER TABLE collections "
                "ADD COLUMN kind TEXT NOT NULL DEFAULT 'calendar' "
                "CHECK (kind IN ('calendar', 'collection'))"
            )
    # Strip comment lines before splitting on ';' so migration stays atomic inside transaction_scope.
    schema_sql = "\n".join(
        line
        for line in _load_schema().splitlines()
        if not line.lstrip().startswith("--")
    )
    for raw_stmt in schema_sql.split(";"):
        stmt = raw_stmt.strip()
        if stmt:
            await conn.execute(stmt)


async def _migrate_to_v2(conn: aiosqlite.Connection) -> None:
    """Add normalized tables for RFC 3744 §4.1 alternate URIs and §4.3/§4.4 group membership."""
    # Individual statements keep DDL atomic inside transaction_scope (unlike executescript).
    await conn.execute(
        """
        CREATE TABLE IF NOT EXISTS principal_alternate_uris (
            user_id TEXT NOT NULL,
            uri TEXT NOT NULL,
            position INTEGER NOT NULL,
            PRIMARY KEY (user_id, uri),
            FOREIGN KEY(user_id) REFERENCES principals(user_id) ON DELETE CASCADE
        )
        """
    )
    await conn.execute(
        """
        CREATE TABLE IF NOT EXISTS principal_group_members (
            group_user_id TEXT NOT NULL,
            member_principal_path TEXT NOT NULL,
            PRIMARY KEY (group_user_id, member_principal_path),
            FOREIGN KEY(group_user_id) REFERENCES principals(user_id) ON DELETE CASCADE
        )
        """
    )
    await conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_principal_group_members_member
            ON principal_group_members(member_principal_path)
        """
    )


async def _migrate_to_v3(conn: aiosqlite.Connection) -> None:
    """Add RFC 4918 §15.1/§15.4/§15.5 metadata columns to `resources`."""
    # SQLite forbids non-constant defaults on ALTER TABLE ADD COLUMN, so leave
    # created_at NULL on pre-v3 rows (reported as 404 per RFC 4918 §15.1).
    await conn.execute(
        "ALTER TABLE resources "
        f"ADD COLUMN content_type TEXT NOT NULL DEFAULT '{DEFAULT_CALENDAR_CONTENT_TYPE}'"
    )
    await conn.execute("ALTER TABLE resources ADD COLUMN content_length INTEGER")
    await conn.execute("ALTER TABLE resources ADD COLUMN created_at TIMESTAMP")
    await conn.execute(
        "UPDATE resources SET content_length = length(CAST(ics_data AS BLOB)) "
        "WHERE content_length IS NULL"
    )


async def _migrate_to_v4(conn: aiosqlite.Connection) -> None:
    """Add raw `body BLOB` storage for binary resources in ordinary collections."""
    await conn.execute("ALTER TABLE resources ADD COLUMN body BLOB")


async def _migrate_to_v5(conn: aiosqlite.Connection) -> None:
    """Add nullable `body_sha256 TEXT` for external-body stores (e.g. `FilesystemStore`)."""
    await conn.execute("ALTER TABLE resources ADD COLUMN body_sha256 TEXT")


_MIGRATIONS: dict[int, MigrationFn] = {
    1: _migrate_to_v1,
    2: _migrate_to_v2,
    3: _migrate_to_v3,
    4: _migrate_to_v4,
    5: _migrate_to_v5,
}


async def get_collection_kind_in_tx(
    conn: aiosqlite.Connection, coll_str: str
) -> CollectionKind | None:
    """Read the stored CollectionKind for `coll_str`, or None if absent."""
    async with conn.execute(
        "SELECT kind FROM collections WHERE path = ?",
        (coll_str,),
    ) as cursor:
        row = await cursor.fetchone()
    if row is None:
        return None
    return CollectionKind(row["kind"])


async def migrate_server_schema(conn: aiosqlite.Connection) -> None:
    """Apply pending migrations for the shared CalendarStore/PrincipalStore schema."""
    await migrate_schema(conn, _SCHEMA_VERSION, _MIGRATIONS)
