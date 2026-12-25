"""SQLite-backed persistent implementation of `LocalStore`, `WebDavStore`, and sidecars."""

from __future__ import annotations

from collections.abc import AsyncGenerator, AsyncIterator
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
from icaldav.store.sqlite_webdav import (
    create_collection_in_tx,
    delete_collection_sync_in_tx,
    ensure_non_collection_pair_in_tx,
    ensure_non_resource_pair_in_tx,
    extract_calendar_uid_raw,
    fetch_resource_meta_required_in_tx,
    get_calendar_sync_token_in_tx,
    get_collection_meta_in_tx,
    get_resource_meta_in_tx,
    get_sync_changes_in_tx,
    init_collection_sync_in_tx,
    list_children_in_tx,
    normalize_calendar_content_type,
    prune_tombstones_in_tx,
    read_byte_slice_in_tx,
    record_change_in_tx,
    resource_exists_in_tx,
    stage_utf8_stream,
    validate_write_target_in_tx,
)
from icaldav.store.types import CalendarResource, CollectionKind, SyncChanges
from icaldav.webdav.protocol import Depth
from icaldav.webdav.store.sqlite_sidecars import (
    create_lock_in_tx,
    delete_acl_in_tx,
    delete_lock_in_tx,
    delete_locks_in_subtree_in_tx,
    delete_properties_in_tx,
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
    CollectionMeta,
    CollectionPath,
    InvalidSyncTokenError,
    LockRecord,
    NewLock,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
    SyncDelta,
    SyncToken,
    normalize_content_type,
    validate_byte_range,
    validate_tombstone_retention,
)


class SQLiteStore(SQLiteBase):
    """Persistent CalDAV/WebDAV store implementing `WebDavStore` and all sidecars directly."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        tombstone_max_age: timedelta | None = DEFAULT_TOMBSTONE_MAX_AGE,
        tombstone_max_per_collection: int | None = DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    ) -> None:
        """Initialize SQLiteStore with optional tombstone retention limits."""
        validate_tombstone_retention(tombstone_max_age, tombstone_max_per_collection)
        super().__init__(db_path)
        self._tombstone_max_age = tombstone_max_age
        self._tombstone_max_per_collection = tombstone_max_per_collection

    async def _initialize_schema(self, conn: aiosqlite.Connection) -> None:
        await migrate_server_schema(conn)

    async def prune_tombstones(
        self, collection: CollectionPath | str | None = None
    ) -> int:
        """Prune expired or excess deletion tombstones using configured limits."""
        if (
            self._tombstone_max_age is None
            and self._tombstone_max_per_collection is None
        ):
            return 0
        coll_str = (
            CollectionPath.parse(collection).canonical
            if collection is not None
            else None
        )
        async with self._acquire(write=True) as conn:
            return await prune_tombstones_in_tx(
                conn,
                coll_str,
                max_age=self._tombstone_max_age,
                max_per_collection=self._tombstone_max_per_collection,
            )

    async def get_resource_meta(self, path: ResourcePath | str) -> ResourceMeta | None:
        """Return lightweight metadata for `path`, or `None` if absent or a collection."""
        async with self._acquire(write=False) as conn:
            return await get_resource_meta_in_tx(
                conn, ResourcePath.parse(path).canonical
            )

    async def get_collection_meta(
        self, path: CollectionPath | str
    ) -> CollectionMeta | None:
        """Return metadata for `path` (synthesizing root `'/'`), or `None` if absent."""
        async with self._acquire(write=False) as conn:
            return await get_collection_meta_in_tx(
                conn, CollectionPath.parse(path).canonical
            )

    async def list_children(
        self, collection: CollectionPath | str
    ) -> list[CollectionMeta | ResourceMeta]:
        """Return direct child collections and resources sorted by canonical path."""
        async with self._acquire(write=False) as conn:
            return await list_children_in_tx(
                conn, CollectionPath.parse(collection).canonical
            )

    async def open_read(
        self,
        path: ResourcePath | str,
        *,
        start: int = 0,
        end: int | None = None,
    ) -> AsyncGenerator[bytes]:
        """Stream UTF-8 bytes in the half-open range `[start, end)` from `path`."""
        validate_byte_range(start, end)
        res_str = ResourcePath.parse(path).canonical
        async with self._acquire(write=False) as conn:
            data = await read_byte_slice_in_tx(conn, res_str, start, end)
        if data:
            yield data

    async def write_resource(
        self,
        path: ResourcePath | str,
        stream: AsyncIterator[bytes],
        *,
        content_type: str,
        expected_length: int | None = None,
    ) -> ResourceMeta:
        """Atomically stage and commit a UTF-8 resource body at `path`."""
        res_path = ResourcePath.parse(path)
        normalized_type = normalize_content_type(content_type)
        async with self._acquire(write=False) as conn:
            await validate_write_target_in_tx(conn, res_path)
        text, etag = await stage_utf8_stream(stream, expected_length=expected_length)
        async with self._acquire(write=True) as conn:
            coll_kind = await validate_write_target_in_tx(conn, res_path)
            uid = (
                extract_calendar_uid_raw(text)
                if coll_kind == CollectionKind.CALENDAR
                else None
            )
            stored_type = normalize_calendar_content_type(normalized_type, coll_kind)
            await upsert_resource(
                conn,
                res_path.canonical,
                res_path.collection_path.canonical,
                etag,
                text,
                uid,
                stored_type,
            )
            return await fetch_resource_meta_required_in_tx(conn, res_path.canonical)

    async def get_sync_token(self, collection: CollectionPath | str) -> str | None:
        """Return the latest sync token URI for a calendar collection, or `None`."""
        async with self._acquire(write=False) as conn:
            return await get_calendar_sync_token_in_tx(
                conn, CollectionPath.parse(collection).canonical
            )

    async def init_collection(self, collection: CollectionPath | str) -> str:
        """Return the sync token URI for an existing collection (or synthetic `'/'`)."""
        async with self._acquire(write=False) as conn:
            return await init_collection_sync_in_tx(
                conn, CollectionPath.parse(collection).canonical
            )

    async def get_sync_changes(
        self,
        collection: CollectionPath | str,
        sync_token: str | None = None,
        limit: int | None = None,
    ) -> SyncDelta:
        """Return metadata-free changed and deleted paths since `sync_token`."""
        async with self._acquire(write=False) as conn:
            return await get_sync_changes_in_tx(
                conn, CollectionPath.parse(collection).canonical, sync_token, limit
            )

    async def record_change(
        self,
        collection: CollectionPath | str,
        path: ResourcePath | str,
        *,
        deleted: bool,
    ) -> str:
        """Record a sync upsert (`deleted=False`) or tombstone (`deleted=True`)."""
        async with self._acquire(write=True) as conn:
            return await record_change_in_tx(
                conn,
                CollectionPath.parse(collection).canonical,
                ResourcePath.parse(path).canonical,
                deleted=deleted,
                max_age=self._tombstone_max_age,
                max_per_collection=self._tombstone_max_per_collection,
            )

    async def delete_collection_sync(self, collection: CollectionPath | str) -> None:
        """Clear tombstones and invalidate prior sync tokens beneath `collection`."""
        async with self._acquire(write=True) as conn:
            await delete_collection_sync_in_tx(
                conn, CollectionPath.parse(collection).canonical
            )

    async def get_etags(self, collection: CollectionPath | str) -> dict[str, str]:
        """Retrieve a mapping of resource href to etag for all items in a CollectionPath."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT path, etag FROM resources WHERE collection_path = ?",
                (coll_str,),
            ) as cursor:
                return {row["path"]: row["etag"] for row in await cursor.fetchall()}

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
                resource.path.canonical,
                coll_str,
                resource.etag,
                resource.ics_data,
                resource.uid,
                resource.content_type,
            )

    async def _delete_resource(
        self, path: ResourcePath | str, *, preserve_root_lock: bool
    ) -> bool:
        res_str = ResourcePath.parse(path).canonical
        async with self._acquire(write=True) as conn:
            if (
                res_str == "/"
                or await get_collection_kind_in_tx(conn, res_str) is not None
            ):
                raise IsADirectoryError(
                    f"Cannot delete collection as resource: {res_str}"
                )
            return await delete_resource_in_tx(
                conn,
                res_str,
                max_age=self._tombstone_max_age,
                max_per_collection=self._tombstone_max_per_collection,
                preserve_root_lock=preserve_root_lock,
            )

    async def delete_resource(self, path: ResourcePath | str) -> bool:
        """Delete a calendar object resource and record a tombstone."""
        return await self._delete_resource(path, preserve_root_lock=False)

    async def delete_resource_for_overwrite(self, path: ResourcePath) -> bool:
        """Delete a resource being overwritten while preserving its direct root lock."""
        return await self._delete_resource(path, preserve_root_lock=True)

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
                return [row_to_stored_resource(row) for row in await cursor.fetchall()]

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
        async with self._acquire(write=False) as conn:
            async with conn.execute(query, params) as cursor:
                row = await cursor.fetchone()
            return ResourcePath(path=row["path"]) if row else None

    async def collection_exists(self, collection: CollectionPath | str) -> bool:
        """Check whether a CollectionPath exists in the store."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as conn:
            return await get_collection_kind_in_tx(conn, coll_str) is not None

    async def get_collection_kind(
        self, collection: CollectionPath | str
    ) -> CollectionKind | None:
        """Return the stored CollectionKind for `collection`, or None if absent."""
        async with self._acquire(write=False) as conn:
            return await get_collection_kind_in_tx(
                conn, CollectionPath.parse(collection).canonical
            )

    async def create_collection(
        self,
        path: CollectionPath | str,
        *,
        kind: CollectionKind = CollectionKind.COLLECTION,
    ) -> CollectionMeta:
        """Create a new empty collection of the specified `kind`."""
        async with self._acquire(write=True) as conn:
            return await create_collection_in_tx(conn, CollectionPath.parse(path), kind)

    async def list_collections(self) -> list[CollectionPath]:
        """List all stored non-root collections ordered by canonical path."""
        async with self._acquire(write=False) as conn:
            async with conn.execute(
                "SELECT path FROM collections WHERE path != '/' ORDER BY path ASC"
            ) as cursor:
                return [
                    CollectionPath(path=row["path"]) for row in await cursor.fetchall()
                ]

    async def _delete_collection(
        self, path: CollectionPath | str, *, preserve_root_lock: bool
    ) -> bool:
        coll = CollectionPath.parse(path)
        if coll.canonical == "/":
            raise ValueError("Cannot delete root collection '/'")
        async with self._acquire(write=True) as conn:
            if await resource_exists_in_tx(conn, coll.canonical):
                raise NotADirectoryError(
                    f"Cannot delete resource as collection: {coll.canonical}"
                )
            if await get_collection_kind_in_tx(conn, coll.canonical) is None:
                return False
            return await delete_collection_in_tx(
                conn, coll.canonical, preserve_root_lock=preserve_root_lock
            )

    async def delete_collection(self, path: CollectionPath | str) -> bool:
        """Delete a collection and all of its resources, tombstones, properties, ACLs, and locks."""
        return await self._delete_collection(path, preserve_root_lock=False)

    async def delete_collection_for_overwrite(self, path: CollectionPath) -> bool:
        """Delete a collection being overwritten while preserving its direct root lock."""
        return await self._delete_collection(path, preserve_root_lock=True)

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
                return await initial_sync_changes(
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
        """Copy a resource from `source` to `destination`."""
        src_str = ResourcePath.parse(source).canonical
        dst_path = ResourcePath.parse(destination)
        async with self._acquire(write=True) as conn:
            await ensure_non_collection_pair_in_tx(conn, src_str, dst_path.canonical)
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
        """Move a resource from `source` to `destination`."""
        src_str = ResourcePath.parse(source).canonical
        dst_path = ResourcePath.parse(destination)
        async with self._acquire(write=True) as conn:
            await ensure_non_collection_pair_in_tx(conn, src_str, dst_path.canonical)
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
        depth: str = Depth.INFINITY,
        overwrite: bool = True,
    ) -> bool:
        """Copy a collection (and members when `depth == 'infinity'`)."""
        src_str, dst_str = validate_collection_pair(
            source, destination, depth=depth, is_move=False
        )
        async with self._acquire(write=True) as conn:
            await ensure_non_resource_pair_in_tx(conn, src_str, dst_str)
            return await transfer_collection_in_tx(
                conn,
                src_str,
                dst_str,
                copy_members=(depth == Depth.INFINITY),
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
        """Move or rename a collection and all of its members."""
        src_str, dst_str = validate_collection_pair(
            source, destination, depth=Depth.INFINITY, is_move=True
        )
        async with self._acquire(write=True) as conn:
            await ensure_non_resource_pair_in_tx(conn, src_str, dst_str)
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
        async with self._acquire(write=False) as conn:
            return await get_properties_in_tx(conn, normalize_path(path))

    async def set_properties(
        self,
        path: CollectionPath | ResourcePath | str,
        set_props: dict[PropertyTag, str],
        remove_props: list[PropertyTag] | None = None,
    ) -> None:
        """Set or remove custom dead properties on a collection or resource path."""
        async with self._acquire(write=True) as conn:
            await set_properties_in_tx(
                conn, normalize_path(path), set_props, remove_props
            )

    async def delete_properties(
        self,
        path: CollectionPath | ResourcePath | str,
        *,
        recursive: bool = False,
    ) -> None:
        """Delete custom dead properties on `path` (and descendants if `recursive`)."""
        async with self._acquire(write=True) as conn:
            await delete_properties_in_tx(
                conn, normalize_path(path), recursive=recursive
            )

    async def get_acl(self, path: CollectionPath | ResourcePath | str) -> str | None:
        """Retrieve serialized ACL JSON for `path`, or None if using default ACL."""
        async with self._acquire(write=False) as conn:
            return await get_acl_in_tx(conn, normalize_path(path))

    async def set_acl(
        self, path: CollectionPath | ResourcePath | str, acl_json: str
    ) -> None:
        """Persist serialized ACL JSON for `path`."""
        async with self._acquire(write=True) as conn:
            await set_acl_in_tx(conn, normalize_path(path), acl_json)

    async def delete_acl(
        self,
        path: CollectionPath | ResourcePath | str,
        *,
        recursive: bool = False,
    ) -> None:
        """Delete stored ACL on `path` (and descendants if `recursive`)."""
        async with self._acquire(write=True) as conn:
            await delete_acl_in_tx(conn, normalize_path(path), recursive=recursive)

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
        async with self._acquire(write=False) as conn:
            return await get_locks_in_scope_in_tx(conn, normalize_path(path))

    async def get_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return all active locks rooted at or strictly beneath `path`."""
        async with self._acquire(write=False) as conn:
            return await get_locks_in_subtree_in_tx(conn, normalize_path(path))

    async def refresh_lock(
        self,
        token: str,
        target: CollectionPath | ResourcePath | str,
        timeout_seconds: int | None,
    ) -> LockRecord | None:
        """Restart the timeout for `token` if active and covering `target`, else return None."""
        async with self._acquire(write=True) as conn:
            return await refresh_lock_in_tx(
                conn, token, normalize_path(target), timeout_seconds
            )

    async def delete_lock(
        self, token: str, target: CollectionPath | ResourcePath | str
    ) -> bool:
        """Delete `token` if active and covering `target`, returning True if removed."""
        async with self._acquire(write=True) as conn:
            return await delete_lock_in_tx(conn, token, normalize_path(target))

    async def delete_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> int:
        """Atomically delete all locks rooted at or beneath `path`."""
        async with self._acquire(write=True) as conn:
            return await delete_locks_in_subtree_in_tx(conn, normalize_path(path))
