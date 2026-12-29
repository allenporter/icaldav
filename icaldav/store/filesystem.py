"""Filesystem-backed `CalendarStore` and `WebDavStore` storing plain `.ics` and raw files."""

from __future__ import annotations

import contextlib
import hashlib
import os
from collections.abc import AsyncGenerator, AsyncIterator
from contextvars import ContextVar
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import aiosqlite

from icaldav.store.common import (
    extract_calendar_uid_raw,
    normalize_calendar_content_type,
    validate_collection_pair,
)
from icaldav.store.filesystem_state import (
    INDEX_DB_NAME,
    META_DIR_NAME,
    copy_file_to_temp,
    ensure_meta_dirs,
    open_regular_nofollow,
    read_utf8_file,
    reject_symlink,
    validate_storage_path,
    write_bytes_to_temp,
)
from icaldav.store.filesystem_tx import (
    FsTxState,
    apply_fs_diff,
    cleanup_backup_dir,
    cleanup_temp_files,
    rollback_fs_changes,
    stage_stream_to_temp,
)
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.sqlite_base import get_collection_kind_in_tx
from icaldav.store.sqlite_sync import upsert_resource
from icaldav.store.sqlite_transfers import (
    _ensure_uid_unique_in_tx,
    ensure_non_collection_pair_in_tx,
)
from icaldav.store.sqlite_webdav import (
    fetch_resource_meta_required_in_tx,
    resource_exists_in_tx,
    validate_write_target_in_tx,
)
from icaldav.store.types import CalendarResource, CollectionKind, SyncChanges
from icaldav.webdav.protocol import Depth
from icaldav.webdav.store.types import (
    DEFAULT_TOMBSTONE_MAX_AGE,
    DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    CollectionMeta,
    CollectionPath,
    ResourceMeta,
    ResourcePath,
    normalize_content_type,
    validate_byte_range,
)

_READ_CHUNK_SIZE = 64 * 1024


async def _snapshot_paths(conn: aiosqlite.Connection) -> tuple[set[str], set[str]]:
    async with conn.execute("SELECT path FROM resources") as cursor:
        res_paths = {str(row["path"]) for row in await cursor.fetchall()}
    async with conn.execute("SELECT path FROM collections WHERE path != '/'") as cursor:
        coll_paths = {str(row["path"]) for row in await cursor.fetchall()}
    return res_paths, coll_paths


class FilesystemStore(SQLiteStore):
    """Persistent CalDAV/WebDAV store keeping collections as directories and raw resource files.

    Calendar collections store UTF-8 `.ics` files and extract UIDs; ordinary
    collections store arbitrary raw bytes while preserving `content_type`.
    Metadata (collection kinds, ETags, UIDs, timestamps, sync tokens, tombstones,
    dead properties, ACLs, and locks) lives in `<root_dir>/.icaldav/index.sqlite3`
    without duplicating resource bodies.
    """

    def __init__(
        self,
        root_dir: str | Path,
        *,
        tombstone_max_age: timedelta | None = DEFAULT_TOMBSTONE_MAX_AGE,
        tombstone_max_per_collection: int | None = DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    ) -> None:
        raw_root = Path(root_dir)
        reject_symlink(raw_root, "store root")
        self._root = raw_root.resolve()
        db_path = self._root / META_DIR_NAME / INDEX_DB_NAME
        super().__init__(
            db_path,
            tombstone_max_age=tombstone_max_age,
            tombstone_max_per_collection=tombstone_max_per_collection,
        )
        self._fs_tx_var: ContextVar[FsTxState | None] = ContextVar(
            f"icaldav_fs_tx_{id(self)}", default=None
        )

    @property
    def root_dir(self) -> Path:
        """Resolved root directory served by this store."""
        return self._root

    async def _ensure_initialized(self) -> None:
        ensure_meta_dirs(self._root)
        await super()._ensure_initialized()

    async def _on_tx_begin(self, conn: aiosqlite.Connection, *, write: bool) -> None:
        if not write:
            return
        old_res, old_colls = await _snapshot_paths(conn)
        self._fs_tx_var.set(FsTxState(old_res=old_res, old_colls=old_colls))

    async def _before_commit(self, conn: aiosqlite.Connection) -> None:
        fs_tx = self._fs_tx_var.get()
        if fs_tx is None:
            return
        new_res, new_colls = await _snapshot_paths(conn)
        if (
            fs_tx.old_res != new_res
            or fs_tx.old_colls != new_colls
            or fs_tx.staged_writes
        ):
            fs_tx.undo_log = apply_fs_diff(
                self._root,
                fs_tx.old_res,
                new_res,
                fs_tx.old_colls,
                new_colls,
                fs_tx.staged_writes,
            )

    def _on_tx_rollback(self, *, write: bool) -> None:
        fs_tx = self._fs_tx_var.get()
        if write and fs_tx is not None and fs_tx.undo_log is not None:
            rollback_fs_changes(fs_tx.undo_log)
            fs_tx.undo_log = None

    def _on_tx_close(self, *, write: bool) -> None:
        if not write:
            return
        fs_tx = self._fs_tx_var.get()
        self._fs_tx_var.set(None)
        if fs_tx is None:
            return
        if fs_tx.undo_log is not None:
            cleanup_backup_dir(fs_tx.undo_log)
        cleanup_temp_files(fs_tx.all_temp_files)

    def _on_savepoint_push(self) -> Any:
        fs_tx = self._fs_tx_var.get()
        return dict(fs_tx.staged_writes) if fs_tx is not None else None

    def _on_savepoint_rollback(self, snapshot: Any) -> None:
        fs_tx = self._fs_tx_var.get()
        if fs_tx is not None and snapshot is not None:
            fs_tx.staged_writes = snapshot

    def _require_fs_tx(self) -> FsTxState:
        fs_tx = self._fs_tx_var.get()
        assert fs_tx is not None
        return fs_tx

    def _resolve_body_path(self, res_str: str) -> Path:
        fs_tx = self._fs_tx_var.get()
        if fs_tx is not None and res_str in fs_tx.staged_writes:
            return fs_tx.staged_writes[res_str]
        return validate_storage_path(self._root, res_str)

    def _hydrate_resource(self, res: CalendarResource) -> CalendarResource:
        ics_data = read_utf8_file(self._resolve_body_path(res.path.canonical))
        return replace(res, ics_data=ics_data)

    async def open_read(
        self,
        path: ResourcePath | str,
        *,
        start: int = 0,
        end: int | None = None,
    ) -> AsyncGenerator[bytes]:
        """Stream bytes in the half-open range `[start, end)` from `path`."""
        validate_byte_range(start, end)
        res_str = ResourcePath.parse(path).canonical
        fd: int | None = None
        try:
            async with self._acquire(write=False) as conn:
                if (
                    res_str == "/"
                    or await get_collection_kind_in_tx(conn, res_str) is not None
                ):
                    raise IsADirectoryError(f"Path is a collection: {res_str}")
                if not await resource_exists_in_tx(conn, res_str):
                    raise FileNotFoundError(f"Resource not found: {res_str}")
                fd = open_regular_nofollow(self._resolve_body_path(res_str))
            size = os.fstat(fd).st_size
            slice_end = size if end is None else min(end, size)
            if start >= slice_end:
                return
            os.lseek(fd, start, os.SEEK_SET)
            remaining = slice_end - start
            while remaining > 0:
                chunk = os.read(fd, min(_READ_CHUNK_SIZE, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                yield chunk
        finally:
            if fd is not None:
                os.close(fd)

    async def write_resource(
        self,
        path: ResourcePath | str,
        stream: AsyncIterator[bytes],
        *,
        content_type: str,
        expected_length: int | None = None,
    ) -> ResourceMeta:
        """Atomically stream and commit a resource body at `path`."""
        res_path = ResourcePath.parse(path)
        res_str = res_path.canonical
        normalized_type = normalize_content_type(content_type)
        if expected_length is not None and expected_length < 0:
            raise ValueError(
                f"expected_length must be non-negative or None, got {expected_length}"
            )
        validate_storage_path(self._root, res_str)
        if self.in_read_only_transaction():
            raise RuntimeError(
                "Cannot start a write transaction inside a read-only transaction"
            )
        async with self._acquire(write=False) as conn:
            initial_kind = await validate_write_target_in_tx(conn, res_path)

        _meta_dir, _db_path, tmp_dir, _backup_dir = ensure_meta_dirs(self._root)
        tmp_path, total, digest, etag = await stage_stream_to_temp(
            stream,
            tmp_dir,
            expected_length=expected_length,
            validate_utf8=(initial_kind == CollectionKind.CALENDAR),
        )
        handed_off = False
        try:
            async with self._acquire(write=True) as conn:
                coll_kind = await validate_write_target_in_tx(conn, res_path)
                if coll_kind == CollectionKind.CALENDAR:
                    try:
                        text = read_utf8_file(tmp_path)
                    except UnicodeDecodeError as err:
                        raise ValueError("Resource body must be valid UTF-8") from err
                    uid = extract_calendar_uid_raw(text)
                else:
                    uid = None
                stored_type = normalize_calendar_content_type(
                    normalized_type, coll_kind
                )
                fs_tx = self._require_fs_tx()
                fs_tx.all_temp_files.append(tmp_path)
                fs_tx.staged_writes[res_str] = tmp_path
                handed_off = True
                await upsert_resource(
                    conn,
                    res_str,
                    res_path.collection_path.canonical,
                    etag,
                    "",
                    uid,
                    stored_type,
                    content_length=total,
                    body_sha256=digest,
                )
                return await fetch_resource_meta_required_in_tx(conn, res_str)
        finally:
            if not handed_off:
                with contextlib.suppress(OSError):
                    tmp_path.unlink(missing_ok=True)

    async def save_resource(self, resource: CalendarResource) -> None:
        """Save or overwrite a calendar object resource as a plain UTF-8 file."""
        res_str = resource.path.canonical
        coll_str = resource.path.collection_path.canonical
        validate_storage_path(self._root, res_str)
        payload = resource.ics_data.encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()
        async with self._acquire(write=True) as conn:
            coll_kind = await validate_write_target_in_tx(conn, resource.path)
            if coll_kind == CollectionKind.COLLECTION:
                raise PermissionError(
                    f"Cannot store calendar resource in ordinary collection: {coll_str}"
                )
            await _ensure_uid_unique_in_tx(
                conn, coll_str, resource.uid, exclude_path=res_str
            )
            _meta_dir, _db_path, tmp_dir, _backup_dir = ensure_meta_dirs(self._root)
            tmp_path = write_bytes_to_temp(tmp_dir, payload)
            fs_tx = self._require_fs_tx()
            fs_tx.all_temp_files.append(tmp_path)
            fs_tx.staged_writes[res_str] = tmp_path
            await upsert_resource(
                conn,
                res_str,
                coll_str,
                resource.etag,
                "",
                resource.uid,
                resource.content_type,
                content_length=len(payload),
                body_sha256=digest,
            )

    async def get_resource(self, path: ResourcePath | str) -> CalendarResource | None:
        """Retrieve a single calendar resource by its `ResourcePath`."""
        async with self._acquire(write=False):
            res = await super().get_resource(path)
            return self._hydrate_resource(res) if res is not None else None

    async def get_resources(
        self, collection: CollectionPath | str
    ) -> list[CalendarResource]:
        """Retrieve all calendar resources in `collection`."""
        async with self._acquire(write=False):
            items = await super().get_resources(collection)
            return [self._hydrate_resource(res) for res in items]

    async def get_changes_since(
        self,
        collection: CollectionPath | str,
        sync_token: str | None = None,
        limit: int | None = None,
    ) -> SyncChanges:
        """Retrieve modified and deleted resources in `collection` since `sync_token`."""
        async with self._acquire(write=False):
            changes = await super().get_changes_since(collection, sync_token, limit)
            return SyncChanges(
                sync_token=changes.sync_token,
                changed=[self._hydrate_resource(res) for res in changes.changed],
                deleted_hrefs=changes.deleted_hrefs,
                has_more=changes.has_more,
            )

    async def create_collection(
        self,
        path: CollectionPath | str,
        *,
        kind: CollectionKind = CollectionKind.COLLECTION,
    ) -> CollectionMeta:
        """Create a new empty collection directory of the specified `kind`."""
        coll_str = CollectionPath.parse(path).canonical
        if coll_str != "/":
            validate_storage_path(self._root, coll_str)
        return await super().create_collection(path, kind=kind)

    async def _stage_transfer_source(
        self,
        conn: aiosqlite.Connection,
        src_str: str,
        dst_str: str,
        dst_coll_str: str,
        *,
        overwrite: bool,
    ) -> tuple[bool, str | None]:
        """Stage a temp copy of `src_str` for `dst_str`, extracting calendar UID if needed."""
        async with conn.execute(
            "SELECT uid FROM resources WHERE path = ?", (src_str,)
        ) as cursor:
            src_row = await cursor.fetchone()
        if src_row is None:
            return False, None
        if not overwrite and await resource_exists_in_tx(conn, dst_str):
            raise FileExistsError(f"Destination resource already exists: {dst_str}")
        dst_kind = await get_collection_kind_in_tx(conn, dst_coll_str)
        src_file = self._resolve_body_path(src_str)
        extracted_uid: str | None = None
        needs_uid_update = False
        if dst_kind == CollectionKind.CALENDAR and src_row["uid"] is None:
            try:
                text = read_utf8_file(src_file)
            except UnicodeDecodeError as err:
                raise ValueError("Resource body must be valid UTF-8") from err
            extracted_uid = extract_calendar_uid_raw(text)
            needs_uid_update = True
        _meta_dir, _db_path, tmp_dir, _backup_dir = ensure_meta_dirs(self._root)
        tmp_path, _size, _digest = copy_file_to_temp(src_file, tmp_dir)
        fs_tx = self._require_fs_tx()
        fs_tx.all_temp_files.append(tmp_path)
        fs_tx.staged_writes[dst_str] = tmp_path
        return needs_uid_update, extracted_uid

    async def _transfer_resource(
        self,
        source: ResourcePath | str,
        destination: ResourcePath | str,
        *,
        overwrite: bool,
        is_move: bool,
    ) -> bool:
        src_str = ResourcePath.parse(source).canonical
        dst_path = ResourcePath.parse(destination)
        dst_str = dst_path.canonical
        dst_coll_str = dst_path.collection_path.canonical
        validate_storage_path(self._root, dst_str)
        async with self._acquire(write=True) as conn:
            await ensure_non_collection_pair_in_tx(conn, src_str, dst_str)
            needs_uid_update, extracted_uid = (
                await self._stage_transfer_source(
                    conn, src_str, dst_str, dst_coll_str, overwrite=overwrite
                )
                if src_str != dst_str
                else (False, None)
            )
            if is_move:
                overwritten = await super().move_resource(
                    source, destination, overwrite=overwrite
                )
            else:
                overwritten = await super().copy_resource(
                    source, destination, overwrite=overwrite
                )
            if needs_uid_update:
                await _ensure_uid_unique_in_tx(
                    conn, dst_coll_str, extracted_uid, exclude_path=dst_str
                )
                await conn.execute(
                    "UPDATE resources SET uid = ? WHERE path = ?",
                    (extracted_uid, dst_str),
                )
            return overwritten

    async def copy_resource(
        self,
        source: ResourcePath | str,
        destination: ResourcePath | str,
        overwrite: bool = True,
    ) -> bool:
        """Copy a resource from `source` to `destination`."""
        return await self._transfer_resource(
            source, destination, overwrite=overwrite, is_move=False
        )

    async def move_resource(
        self,
        source: ResourcePath | str,
        destination: ResourcePath | str,
        overwrite: bool = True,
    ) -> bool:
        """Move a resource from `source` to `destination`."""
        return await self._transfer_resource(
            source, destination, overwrite=overwrite, is_move=True
        )

    async def _transfer_collection(
        self,
        source: CollectionPath | str,
        destination: CollectionPath | str,
        *,
        depth: str,
        overwrite: bool,
        is_move: bool,
    ) -> bool:
        src_str, dst_str = validate_collection_pair(
            source, destination, depth=depth, is_move=is_move
        )
        validate_storage_path(self._root, dst_str)
        copy_members = is_move or depth == Depth.INFINITY
        async with self._acquire(write=True) as conn:
            member_paths: list[str] = []
            if src_str != dst_str and copy_members:
                async with conn.execute(
                    "SELECT path FROM resources WHERE collection_path = ? ORDER BY path ASC",
                    (src_str,),
                ) as cursor:
                    member_paths = [str(row["path"]) for row in await cursor.fetchall()]
                _meta_dir, _db_path, tmp_dir, _backup_dir = ensure_meta_dirs(self._root)
                fs_tx = self._require_fs_tx()
                for src_member in member_paths:
                    dst_member = f"{dst_str}/{ResourcePath(path=src_member).filename}"
                    tmp_path, _size, _digest = copy_file_to_temp(
                        self._resolve_body_path(src_member), tmp_dir
                    )
                    fs_tx.all_temp_files.append(tmp_path)
                    fs_tx.staged_writes[dst_member] = tmp_path
            if is_move:
                return await super().move_collection(
                    source, destination, overwrite=overwrite
                )
            return await super().copy_collection(
                source, destination, depth=depth, overwrite=overwrite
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
        return await self._transfer_collection(
            source, destination, depth=depth, overwrite=overwrite, is_move=False
        )

    async def move_collection(
        self,
        source: CollectionPath | str,
        destination: CollectionPath | str,
        *,
        overwrite: bool = True,
    ) -> bool:
        """Move or rename a leaf collection and all of its members."""
        return await self._transfer_collection(
            source,
            destination,
            depth=Depth.INFINITY,
            overwrite=overwrite,
            is_move=True,
        )
