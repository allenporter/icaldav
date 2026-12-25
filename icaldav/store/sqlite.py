"""SQLite-backed persistent implementation of the LocalStore protocol.

RFC References:
    - RFC 4791: CalDAV Core Specification (Resource & Collection Persistence).
    - RFC 4918: WebDAV Core Specification (ETag & Property Storage).
    - RFC 6578: WebDAV Collection Synchronization (Tombstone Tracking).
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import aiosqlite

from icaldav.store.sqlite_base import (
    SQLiteBase,
    migrate_server_schema,
    normalize_path,
    row_to_stored_resource,
)
from icaldav.store.sqlite_sync import (
    delete_resource_in_tx,
    delta_sync_changes,
    initial_sync_changes,
    prune_collection_tombstones,
    resolve_sync_sequence,
    upsert_resource,
)
from icaldav.store.sqlite_transfers import (
    copy_resource_in_tx,
    delete_collection_in_tx,
    get_collection_kind_in_tx,
    move_resource_in_tx,
    transfer_collection_in_tx,
    validate_collection_pair,
)
from icaldav.store.types import (
    CalendarResource,
    CollectionKind,
    CollectionPath,
    InvalidSyncTokenError,
    LockRecord,
    NewLock,
    PropertyTag,
    ResourcePath,
    SyncChanges,
    SyncToken,
)
from icaldav.webdav.store.sqlite_sidecars import (
    create_lock_in_tx,
    delete_lock_in_tx,
    get_acl_in_tx,
    get_lock_in_tx,
    get_locks_in_scope_in_tx,
    get_locks_in_subtree_in_tx,
    get_properties_in_tx,
    refresh_lock_in_tx,
    set_acl_in_tx,
    set_properties_in_tx,
)
from icaldav.webdav.store.types import (
    DEFAULT_TOMBSTONE_MAX_AGE,
    DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    validate_tombstone_retention,
)


class SQLiteStore(SQLiteBase):
    """Persistent server-side calendar storage backed by an SQLite database.

    Features:
        - Full persistence across server restarts.
        - Monotonic per-collection sync tokens.
        - Deletion tombstone tracking and configurable pruning (RFC 6578).
    """

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        tombstone_max_age: timedelta | None = DEFAULT_TOMBSTONE_MAX_AGE,
        tombstone_max_per_collection: int | None = DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    ) -> None:
        """Initialize SQLiteStore with optional tombstone retention limits.

        Args:
            db_path: Path to the SQLite database file, or `":memory:"`.
            tombstone_max_age: Maximum age of retained deletion tombstones, or
                None to disable age-based pruning.
            tombstone_max_per_collection: Maximum number of deletion tombstones
                retained per collection, or None to disable count-based pruning.
        """
        validate_tombstone_retention(tombstone_max_age, tombstone_max_per_collection)
        super().__init__(db_path)
        self._tombstone_max_age = tombstone_max_age
        self._tombstone_max_per_collection = tombstone_max_per_collection

    async def _initialize_schema(self, conn: aiosqlite.Connection) -> None:
        await migrate_server_schema(conn)

    async def prune_tombstones(
        self, collection: CollectionPath | str | None = None
    ) -> int:
        """Prune expired or excess deletion tombstones using configured limits.

        Advances each affected collection's minimum valid sync token so clients
        presenting a token older than pruned history receive InvalidSyncTokenError
        (RFC 6578 §3.2) instead of silently missing deletions.

        Args:
            collection: Target collection to prune, or None to prune all collections.

        Returns:
            Total number of tombstone rows deleted.
        """
        coll_str = (
            CollectionPath.parse(collection).canonical
            if collection is not None
            else None
        )
        if (
            self._tombstone_max_age is None
            and self._tombstone_max_per_collection is None
        ):
            return 0
        async with self._acquire(write=True) as conn:
            if coll_str is not None:
                paths = [coll_str]
            else:
                async with conn.execute("SELECT path FROM collections") as cursor:
                    paths = [row["path"] for row in await cursor.fetchall()]
            total = 0
            for path in paths:
                total += await prune_collection_tombstones(
                    conn,
                    path,
                    max_age=self._tombstone_max_age,
                    max_per_collection=self._tombstone_max_per_collection,
                )
            return total

    async def get_sync_token(self, collection: CollectionPath | str) -> str | None:
        """Retrieve the latest server-issued DAV:sync-token for a given CollectionPath."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT sync_token_counter FROM collections WHERE path = ?",
                (coll_str,),
            ) as cursor:
                row = await cursor.fetchone()
            if row is not None:
                return SyncToken.for_collection(coll_str, row["sync_token_counter"]).uri
            return None

    async def get_etags(self, collection: CollectionPath | str) -> dict[str, str]:
        """Retrieve a mapping of resource href to etag for all items in a CollectionPath."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT path, etag FROM resources WHERE collection_path = ?",
                (coll_str,),
            ) as cursor:
                rows = await cursor.fetchall()
            return {row["path"]: row["etag"] for row in rows}

    async def get_resource(self, path: ResourcePath | str) -> CalendarResource | None:
        """Retrieve a single calendar resource by its ResourcePath."""
        res_str = ResourcePath.parse(path).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT path, etag, ics_data, uid, content_type, content_length, "
                "created_at, updated_at FROM resources WHERE path = ?",
                (res_str,),
            ) as cursor:
                row = await cursor.fetchone()
            return row_to_stored_resource(row) if row is not None else None

    async def save_resource(self, resource: CalendarResource) -> None:
        """Save or overwrite a calendar object resource in SQLite storage."""
        coll_str = resource.path.collection_path.canonical
        res_str = resource.path.canonical
        async with self._acquire(write=True) as conn:
            if (
                await get_collection_kind_in_tx(conn, coll_str)
                == CollectionKind.COLLECTION
            ):
                raise PermissionError(
                    f"Cannot store calendar resource in ordinary collection: {coll_str}"
                )
            await upsert_resource(
                conn,
                res_str,
                coll_str,
                resource.etag,
                resource.ics_data,
                resource.uid,
                resource.content_type,
            )

    async def delete_resource(self, path: ResourcePath | str) -> bool:
        """Delete a calendar object resource and record a tombstone."""
        res_str = ResourcePath.parse(path).canonical
        async with self._acquire(write=True) as conn:
            return await delete_resource_in_tx(
                conn,
                res_str,
                max_age=self._tombstone_max_age,
                max_per_collection=self._tombstone_max_per_collection,
            )

    async def get_resources(
        self, collection: CollectionPath | str
    ) -> list[CalendarResource]:
        """Retrieve all calendar resources in a CollectionPath."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT path, etag, ics_data, uid, content_type, content_length, "
                "created_at, updated_at FROM resources WHERE collection_path = ?",
                (coll_str,),
            ) as cursor:
                rows = await cursor.fetchall()
            return [row_to_stored_resource(row) for row in rows]

    async def find_resource_by_uid(
        self,
        collection: CollectionPath | str,
        uid: str,
        *,
        exclude_path: ResourcePath | None = None,
    ) -> ResourcePath | None:
        """Return a resource path in `collection` matching `uid` via indexed lookup."""
        coll_str = CollectionPath.parse(collection).canonical
        exclude_str = exclude_path.canonical if exclude_path is not None else None
        async with self._acquire(write=False) as conn:
            if exclude_str is not None:
                query = (
                    "SELECT path FROM resources "
                    "WHERE collection_path = ? AND uid = ? AND path != ? LIMIT 1"
                )
                params: tuple[str, ...] = (coll_str, uid, exclude_str)
            else:
                query = (
                    "SELECT path FROM resources "
                    "WHERE collection_path = ? AND uid = ? LIMIT 1"
                )
                params = (coll_str, uid)
            async with conn.execute(query, params) as cursor:
                row = await cursor.fetchone()
            return ResourcePath(path=row["path"]) if row else None

    async def _collection_exists_in_tx(
        self, conn: aiosqlite.Connection, coll_str: str
    ) -> bool:
        async with conn.execute(
            "SELECT 1 FROM collections WHERE path = ?",
            (coll_str,),
        ) as cursor:
            return await cursor.fetchone() is not None

    async def collection_exists(self, collection: CollectionPath | str) -> bool:
        """Check whether a CollectionPath exists in the store."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            return await self._collection_exists_in_tx(conn, coll_str)

    async def get_collection_kind(
        self, collection: CollectionPath | str
    ) -> CollectionKind | None:
        """Return the stored CollectionKind for `collection`, or None if absent."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            return await get_collection_kind_in_tx(conn, coll_str)

    async def create_collection(
        self,
        collection: CollectionPath | str,
        *,
        kind: CollectionKind = CollectionKind.CALENDAR,
    ) -> None:
        """Create a new empty collection of the specified `kind`."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=True) as conn:
            await conn.execute(
                """
                INSERT INTO collections (path, sync_token_counter, kind)
                VALUES (?, 0, ?)
                ON CONFLICT(path) DO NOTHING
                """,
                (coll_str, kind.value),
            )

    async def list_collections(self) -> list[CollectionPath]:
        """List all calendar collections ordered by canonical path."""
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT path FROM collections ORDER BY path ASC"
            ) as cursor:
                rows = await cursor.fetchall()
            return [CollectionPath(path=row["path"]) for row in rows]

    async def delete_collection(self, collection: CollectionPath | str) -> bool:
        """Delete a collection and all of its resources, tombstones, properties, and ACLs."""
        coll = CollectionPath.parse(collection)
        if coll.canonical == "/":
            raise ValueError("Cannot delete root collection '/'")
        coll_str = coll.canonical
        async with self._acquire(write=True) as conn:
            if not await self._collection_exists_in_tx(conn, coll_str):
                return False
            return await delete_collection_in_tx(conn, coll_str)

    async def _initial_sync_changes(
        self,
        conn: aiosqlite.Connection,
        coll_str: str,
        curr_token_str: str,
        limit: int | None,
        min_sync_token: int,
    ) -> SyncChanges:
        return await initial_sync_changes(
            conn, coll_str, curr_token_str, limit, min_sync_token
        )

    async def get_changes_since(
        self,
        collection: CollectionPath | str,
        sync_token: str | None = None,
        limit: int | None = None,
    ) -> SyncChanges:
        """Retrieve modified and deleted resources in a CollectionPath since a sync token."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT sync_token_counter, min_sync_token FROM collections WHERE path = ?",
                (coll_str,),
            ) as cursor:
                coll_row = await cursor.fetchone()
            curr_counter = coll_row["sync_token_counter"] if coll_row else 0
            min_sync_token = int(coll_row["min_sync_token"]) if coll_row else 0
            curr_token_str = SyncToken.for_collection(coll_str, curr_counter).uri

            if sync_token is None or not sync_token.strip():
                return await self._initial_sync_changes(
                    conn, coll_str, curr_token_str, limit, min_sync_token
                )
            if coll_row is None:
                raise InvalidSyncTokenError(
                    f"Invalid sync token {sync_token!r} for non-existent collection {coll_str!r}"
                )
            seq = resolve_sync_sequence(
                coll_str, sync_token, curr_counter, min_sync_token
            )
            return await delta_sync_changes(conn, coll_str, seq, curr_token_str, limit)

    async def copy_resource(
        self,
        source: ResourcePath | str,
        destination: ResourcePath | str,
        overwrite: bool = True,
    ) -> bool:
        """Copy a calendar resource from source to destination path."""
        src_str = ResourcePath.parse(source).canonical
        dst_path = ResourcePath.parse(destination)
        async with self._acquire(write=True) as conn:
            return await copy_resource_in_tx(
                conn,
                src_str,
                dst_path.canonical,
                dst_path.collection_path.canonical,
                overwrite,
            )

    async def move_resource(
        self,
        source: ResourcePath | str,
        destination: ResourcePath | str,
        overwrite: bool = True,
    ) -> bool:
        """Move a calendar resource from source to destination path."""
        src_str = ResourcePath.parse(source).canonical
        dst_path = ResourcePath.parse(destination)
        async with self._acquire(write=True) as conn:
            return await move_resource_in_tx(
                conn,
                src_str,
                dst_path.canonical,
                dst_path.collection_path.canonical,
                overwrite,
                max_age=self._tombstone_max_age,
                max_per_collection=self._tombstone_max_per_collection,
            )

    async def copy_collection(
        self,
        source: CollectionPath | str,
        destination: CollectionPath | str,
        *,
        depth: str = "infinity",
        overwrite: bool = True,
    ) -> bool:
        """Copy a collection (and members when `depth == 'infinity'`).

        Returns:
            True if an existing destination collection was overwritten, else False.

        Raises:
            ValueError: If either path is root, overlaps as ancestor/descendant,
                contains child collections, or `depth` is invalid.
            FileNotFoundError: If `source` or a destination ancestor does not exist.
            PermissionError: If a destination ancestor is a calendar collection.
            FileExistsError: If `destination` exists and `overwrite` is False.
        """
        src_str, dst_str = validate_collection_pair(
            source, destination, depth=depth, is_move=False
        )
        async with self._acquire(write=True) as conn:
            return await transfer_collection_in_tx(
                conn,
                src_str,
                dst_str,
                copy_members=(depth == "infinity"),
                overwrite=overwrite,
                is_move=False,
                max_age=self._tombstone_max_age,
                max_per_collection=self._tombstone_max_per_collection,
            )

    async def move_collection(
        self,
        source: CollectionPath | str,
        destination: CollectionPath | str,
        *,
        overwrite: bool = True,
    ) -> bool:
        """Move or rename a collection and all of its members.

        Returns:
            True if an existing destination collection was overwritten, else False.

        Raises:
            ValueError: If either path is root, overlaps as ancestor/descendant,
                or contains child collections.
            FileNotFoundError: If `source` or a destination ancestor does not exist.
            PermissionError: If a destination ancestor is a calendar collection.
            FileExistsError: If `destination` exists and `overwrite` is False.
        """
        src_str, dst_str = validate_collection_pair(
            source, destination, depth="infinity", is_move=True
        )
        async with self._acquire(write=True) as conn:
            return await transfer_collection_in_tx(
                conn,
                src_str,
                dst_str,
                copy_members=True,
                overwrite=overwrite,
                is_move=True,
                max_age=self._tombstone_max_age,
                max_per_collection=self._tombstone_max_per_collection,
            )

    async def get_properties(
        self, path: CollectionPath | ResourcePath | str
    ) -> dict[PropertyTag, str]:
        """Retrieve custom dead properties for a collection or resource path."""
        path_str = normalize_path(path)
        async with self._acquire(write=False) as conn:
            return await get_properties_in_tx(conn, path_str)

    async def set_properties(
        self,
        path: CollectionPath | ResourcePath | str,
        set_props: dict[PropertyTag, str],
        remove_props: list[PropertyTag] | None = None,
    ) -> None:
        """Set or remove custom dead properties on a collection or resource path."""
        path_str = normalize_path(path)
        async with self._acquire(write=True) as conn:
            await set_properties_in_tx(conn, path_str, set_props, remove_props)

    async def get_acl(self, path: CollectionPath | ResourcePath | str) -> str | None:
        """Retrieve serialized ACL JSON for `path`, or None if using default ACL."""
        path_key = normalize_path(path)
        async with self._acquire(write=False) as conn:
            return await get_acl_in_tx(conn, path_key)

    async def set_acl(
        self, path: CollectionPath | ResourcePath | str, acl_json: str
    ) -> None:
        """Persist serialized ACL JSON for `path`."""
        path_key = normalize_path(path)
        async with self._acquire(write=True) as conn:
            await set_acl_in_tx(conn, path_key, acl_json)

    async def create_lock(self, lock: NewLock) -> LockRecord:
        """Persist a new lock after expiring stale rows and checking scope conflicts."""
        async with self._acquire(write=True) as conn:
            return await create_lock_in_tx(conn, lock)

    async def get_lock(self, token: str) -> LockRecord | None:
        """Return the active (unexpired) lock matching `token`, or None."""
        async with self._acquire(write=False) as conn:
            return await get_lock_in_tx(conn, token)

    async def get_locks_in_scope(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return all active direct and ancestor Depth:infinity locks covering `path`."""
        target_str = normalize_path(path)
        async with self._acquire(write=False) as conn:
            return await get_locks_in_scope_in_tx(conn, target_str)

    async def get_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return all active locks rooted at or strictly beneath `path`."""
        target_str = normalize_path(path)
        async with self._acquire(write=False) as conn:
            return await get_locks_in_subtree_in_tx(conn, target_str)

    async def refresh_lock(
        self,
        token: str,
        target: CollectionPath | ResourcePath | str,
        timeout_seconds: int | None,
    ) -> LockRecord | None:
        """Restart the timeout for `token` if active and covering `target`, else return None."""
        target_str = normalize_path(target)
        async with self._acquire(write=True) as conn:
            return await refresh_lock_in_tx(conn, token, target_str, timeout_seconds)

    async def delete_lock(
        self, token: str, target: CollectionPath | ResourcePath | str
    ) -> bool:
        """Delete `token` if active and covering `target`, returning True if removed."""
        target_str = normalize_path(target)
        async with self._acquire(write=True) as conn:
            return await delete_lock_in_tx(conn, token, target_str)
