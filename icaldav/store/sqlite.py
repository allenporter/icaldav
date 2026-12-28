"""SQLite-backed persistent implementation of `CalendarStore`, `WebDavStore`, and sidecars."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import timedelta
from itertools import batched
from pathlib import Path

import aiosqlite

from icaldav.store.common import (
    extract_calendar_uid_raw,
    normalize_calendar_content_type,
    validate_collection_pair,
)
from icaldav.store.sqlite_base import (
    get_collection_kind_in_tx,
    migrate_server_schema,
    row_to_stored_resource,
)
from icaldav.store.sqlite_sync import (
    delete_resource_in_tx,
    upsert_resource,
)
from icaldav.store.sqlite_transfers import (
    copy_resource_in_tx,
    delete_collection_in_tx,
    ensure_non_collection_pair_in_tx,
    ensure_non_resource_pair_in_tx,
    move_resource_in_tx,
    transfer_collection_in_tx,
)
from icaldav.store.sqlite_webdav import (
    SQLiteWebDavMixin,
    fetch_resource_meta_required_in_tx,
    get_sync_changes_in_tx,
    resource_exists_in_tx,
    stage_stream,
    validate_write_target_in_tx,
)
from icaldav.store.types import CalendarResource, CollectionKind, SyncChanges
from icaldav.webdav.protocol import Depth
from icaldav.webdav.store.protocols import WebDavStorage
from icaldav.webdav.store.sqlite_base import SQLITE_IN_CHUNK_SIZE, SQLiteBase
from icaldav.webdav.store.sqlite_sidecars import (
    SQLiteAclMixin,
    SQLiteLockMixin,
    SQLitePropertyMixin,
)
from icaldav.webdav.store.types import (
    DEFAULT_TOMBSTONE_MAX_AGE,
    DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    CollectionPath,
    ResourceMeta,
    ResourcePath,
    normalize_content_type,
    validate_tombstone_retention,
)


class SQLiteStore(
    SQLiteBase,
    SQLiteWebDavMixin,
    SQLitePropertyMixin,
    SQLiteAclMixin,
    SQLiteLockMixin,
):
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

    async def write_resource(
        self,
        path: ResourcePath | str,
        stream: AsyncIterator[bytes],
        *,
        content_type: str,
        expected_length: int | None = None,
    ) -> ResourceMeta:
        """Atomically stage and commit a resource body at `path`.

        Calendar collections enforce strict UTF-8, extract `uid`, and normalize
        `text/calendar` media types; ordinary collections store raw bytes in
        `body` (leaving `ics_data` empty and `uid` unset) and preserve `content_type`.
        """
        res_path = ResourcePath.parse(path)
        normalized_type = normalize_content_type(content_type)
        async with self._acquire(write=False) as conn:
            initial_kind = await validate_write_target_in_tx(conn, res_path)
        raw_bytes, decoded_text, etag = await stage_stream(
            stream,
            expected_length=expected_length,
            validate_utf8=(initial_kind == CollectionKind.CALENDAR),
        )
        async with self._acquire(write=True) as conn:
            coll_kind = await validate_write_target_in_tx(conn, res_path)
            if coll_kind == CollectionKind.CALENDAR:
                if decoded_text is None:
                    try:
                        text = raw_bytes.decode("utf-8")
                    except UnicodeDecodeError as err:
                        raise ValueError("Resource body must be valid UTF-8") from err
                else:
                    text = decoded_text
                uid = extract_calendar_uid_raw(text)
                body: bytes | None = None
            else:
                text = ""
                uid = None
                body = raw_bytes
            stored_type = normalize_calendar_content_type(normalized_type, coll_kind)
            await upsert_resource(
                conn,
                res_path.canonical,
                res_path.collection_path.canonical,
                etag,
                text,
                uid,
                stored_type,
                body=body,
            )
            return await fetch_resource_meta_required_in_tx(conn, res_path.canonical)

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
        """Retrieve a single calendar resource by its ResourcePath.

        Ordinary-collection binary resources store raw bytes in `body` (read via
        `open_read`); this calendar-oriented method leaves `ics_data` empty for
        those rows.
        """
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
        """Retrieve all calendar resources in a CollectionPath.

        Ordinary-collection binary resources store raw bytes in `body` (read via
        `open_read`); this calendar-oriented method leaves `ics_data` empty for
        those rows.
        """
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
            delta = await get_sync_changes_in_tx(conn, coll_str, sync_token, limit)
            by_path: dict[str, CalendarResource] = {}
            changed_keys = [p.canonical for p in delta.changed_paths]
            for chunk in batched(changed_keys, SQLITE_IN_CHUNK_SIZE):
                placeholders = ",".join("?" for _ in chunk)
                async with conn.execute(
                    "SELECT path, etag, ics_data, uid, content_type, content_length, "
                    "created_at, updated_at FROM resources "
                    f"WHERE path IN ({placeholders})",
                    chunk,
                ) as cursor:
                    for row in await cursor.fetchall():
                        res = row_to_stored_resource(row)
                        by_path[res.path.canonical] = res
            return SyncChanges(
                sync_token=delta.sync_token,
                changed=[by_path[k] for k in changed_keys if k in by_path],
                deleted_hrefs=[p.canonical for p in delta.deleted_paths],
                has_more=delta.has_more,
            )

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

    def as_storage(
        self,
        *,
        properties: bool = True,
        locks: bool = True,
        acls: bool = False,
        sync: bool = True,
    ) -> WebDavStorage:
        """Return a unified `WebDavStorage` bundle sharing this store's transaction."""
        return WebDavStorage(
            files=self,
            properties=self if properties else None,
            locks=self if locks else None,
            acls=self if acls else None,
            sync=self if sync else None,
            transaction=self,
        )
