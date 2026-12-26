"""Filesystem-backed `CalendarStore` and `WebDavStore` storing plain `.ics` and raw files."""

from __future__ import annotations

import contextlib
import hashlib
import os
from collections.abc import AsyncGenerator, AsyncIterator
from datetime import UTC, datetime

from icaldav.store.filesystem_sidecar_ops import FilesystemSidecarOps
from icaldav.store.filesystem_sidecars import compute_sync_delta
from icaldav.store.filesystem_state import (
    CollectionState,
    ResourceState,
    ensure_meta_dirs,
    open_regular_nofollow,
    read_utf8_file,
    validate_storage_path,
    write_bytes_to_temp,
)
from icaldav.store.filesystem_transfers import (
    copy_resource_in_tx,
    delete_collection_in_tx,
    delete_resource_in_tx,
    ensure_uid_unique,
    move_resource_in_tx,
    resolve_source_path,
    transfer_collection_in_tx,
    upsert_resource_state,
)
from icaldav.store.filesystem_tx import FsTx, stage_stream_to_temp
from icaldav.store.sqlite_transfers import validate_collection_pair
from icaldav.store.sqlite_webdav import (
    extract_calendar_uid_raw,
    normalize_calendar_content_type,
)
from icaldav.store.types import (
    CalDavCollectionMeta,
    CalendarResource,
    CollectionKind,
    SyncChanges,
)
from icaldav.webdav.protocol import Depth
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    ResourceMeta,
    ResourcePath,
    normalize_content_type,
    parent_collection,
    validate_byte_range,
)

_READ_CHUNK_SIZE = 64 * 1024


def _resource_meta(path_str: str, res: ResourceState) -> ResourceMeta:
    return ResourceMeta(
        path=ResourcePath(path=path_str),
        etag=res.etag,
        content_type=res.content_type,
        content_length=res.content_length,
        created_at=res.created_at,
        last_modified=res.last_modified,
    )


def _collection_meta(path_str: str, col: CollectionState) -> CalDavCollectionMeta:
    return CalDavCollectionMeta(
        path=CollectionPath(path=path_str),
        kind=col.kind,
        created_at=col.created_at,
        last_modified=col.last_modified,
    )


class FilesystemStore(FilesystemSidecarOps):
    """Persistent CalDAV/WebDAV store keeping collections as directories and raw resource files.

    Calendar collections store UTF-8 `.ics` files and extract UIDs; ordinary
    collections store arbitrary raw bytes while preserving `content_type`.

    Metadata (collection kinds, ETags, UIDs, timestamps, sync tokens, tombstones,
    dead properties, ACLs, and locks) lives in `<root_dir>/.icaldav/state.json`
    and is replaced atomically on every committed write transaction without
    duplicating resource bodies.

    Operational notes:
      - Designed for single-process, small-to-medium deployments on a
        case-sensitive filesystem (no cross-process file locking).
      - Every committed write re-serializes and fsyncs `state.json` (O(N) write
        amplification) and keeps metadata resident in RAM; use `SQLiteStore` for
        large or high-churn deployments.
      - Out-of-band edits to `.ics` files are not hot-reloaded because
        `state.json` is authoritative for ETags, UIDs, and sync tokens.
      - Leftover scratch files under `.icaldav/tmp/` or `.icaldav/backup/`
        after a hard crash are unused artifacts and may be removed when stopped.
    """

    def _validate_write_target(self, tx: FsTx, path: ResourcePath) -> CollectionKind:
        res_str = path.canonical
        if res_str == "/" or res_str in tx.state.collections:
            raise IsADirectoryError(f"Cannot write resource over collection: {res_str}")
        coll_str = path.collection_path.canonical
        if coll_str == "/":
            return CollectionKind.COLLECTION
        col = tx.state.collections.get(coll_str)
        if col is None:
            raise FileNotFoundError(f"Parent collection does not exist: {coll_str}")
        return col.kind

    def _load_resource_body(self, tx: FsTx, res_str: str) -> CalendarResource:
        res = tx.state.resources[res_str]
        ics_data = read_utf8_file(resolve_source_path(self._root, tx, res_str))
        return CalendarResource(
            path=ResourcePath(path=res_str),
            etag=res.etag,
            ics_data=ics_data,
            uid=res.uid,
            content_type=res.content_type,
            content_length=res.content_length,
            created_at=res.created_at,
            last_modified=res.last_modified,
        )

    async def get_resource_meta(self, path: ResourcePath | str) -> ResourceMeta | None:
        """Return lightweight metadata for `path`, or `None` if absent or a collection."""
        res_str = ResourcePath.parse(path).canonical
        if res_str == "/":
            return None
        async with self._acquire(write=False) as tx:
            res = tx.state.resources.get(res_str)
            return _resource_meta(res_str, res) if res is not None else None

    async def get_collection_meta(
        self, path: CollectionPath | str
    ) -> CalDavCollectionMeta | None:
        """Return metadata for `path` (synthesizing root `'/'`), or `None` if absent."""
        coll_str = CollectionPath.parse(path).canonical
        async with self._acquire(write=False) as tx:
            if coll_str == "/":
                col = tx.state.collections.get("/")
                return CalDavCollectionMeta(
                    path=CollectionPath(path="/"),
                    kind=CollectionKind.COLLECTION,
                    created_at=col.created_at if col is not None else None,
                    last_modified=col.last_modified if col is not None else None,
                )
            col = tx.state.collections.get(coll_str)
            return _collection_meta(coll_str, col) if col is not None else None

    async def list_children(
        self, collection: CollectionPath | str
    ) -> list[CollectionMeta | ResourceMeta]:
        """Return direct child collections and resources sorted by canonical path."""
        coll = CollectionPath.parse(collection)
        coll_str = coll.canonical
        async with self._acquire(write=False) as tx:
            if coll_str != "/":
                if coll_str in tx.state.resources:
                    raise NotADirectoryError(
                        f"Path is a resource, not a collection: {coll_str}"
                    )
                if coll_str not in tx.state.collections:
                    raise FileNotFoundError(f"Collection not found: {coll_str}")
            children: list[CollectionMeta | ResourceMeta] = [
                _collection_meta(path_str, col)
                for path_str, col in tx.state.collections.items()
                if path_str != "/"
                and parent_collection(CollectionPath(path=path_str)) == coll
            ]
            children.extend(
                _resource_meta(path_str, res)
                for path_str, res in tx.state.resources.items()
                if res.collection_path == coll_str
            )
        children.sort(key=lambda item: item.path.canonical)
        return children

    def open_read(
        self,
        path: ResourcePath | str,
        *,
        start: int = 0,
        end: int | None = None,
    ) -> AsyncIterator[bytes]:
        """Stream bytes in the half-open range `[start, end)` from `path`."""
        validate_byte_range(start, end)
        res_str = ResourcePath.parse(path).canonical

        async def _stream() -> AsyncGenerator[bytes]:
            fd: int | None = None
            try:
                async with self._acquire(write=False) as tx:
                    if res_str == "/" or res_str in tx.state.collections:
                        raise IsADirectoryError(f"Path is a collection: {res_str}")
                    if res_str not in tx.state.resources:
                        raise FileNotFoundError(f"Resource not found: {res_str}")
                    fd = open_regular_nofollow(
                        resolve_source_path(self._root, tx, res_str)
                    )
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

        return _stream()

    async def write_resource(
        self,
        path: ResourcePath | str,
        stream: AsyncIterator[bytes],
        *,
        content_type: str,
        expected_length: int | None = None,
    ) -> ResourceMeta:
        """Atomically stream and commit a resource body at `path`.

        Calendar collections enforce strict UTF-8, extract `uid`, and normalize
        `text/calendar` media types; ordinary collections store raw bytes and
        preserve `content_type` verbatim.
        """
        res_path = ResourcePath.parse(path)
        res_str = res_path.canonical
        normalized_type = normalize_content_type(content_type)
        if expected_length is not None and expected_length < 0:
            raise ValueError(
                f"expected_length must be non-negative or None, got {expected_length}"
            )
        validate_storage_path(self._root, res_str)

        active = self._active_owner_tx()
        if active is not None:
            if not active.write:
                raise RuntimeError(
                    "Cannot start a write transaction inside a read-only transaction"
                )
            initial_kind = self._validate_write_target(active, res_path)
        else:
            async with self._acquire(write=False) as tx:
                initial_kind = self._validate_write_target(tx, res_path)

        _meta_dir, _state_path, tmp_dir, _backup_dir = ensure_meta_dirs(self._root)
        tmp_path, total, digest, etag = await stage_stream_to_temp(
            stream,
            tmp_dir,
            expected_length=expected_length,
            validate_utf8=(initial_kind == CollectionKind.CALENDAR),
        )
        handed_off = False
        try:
            async with self._acquire(write=True) as tx:
                coll_kind = self._validate_write_target(tx, res_path)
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
                tx.all_temp_files.append(tmp_path)
                handed_off = True
                saved = upsert_resource_state(
                    tx,
                    res_str,
                    res_path.collection_path.canonical,
                    etag=etag,
                    uid=uid,
                    content_type=stored_type,
                    content_length=total,
                    content_sha256=digest,
                    tmp_path=tmp_path,
                )
                return _resource_meta(res_str, saved)
        finally:
            if not handed_off:
                with contextlib.suppress(OSError):
                    tmp_path.unlink(missing_ok=True)

    async def get_etags(self, collection: CollectionPath | str) -> dict[str, str]:
        """Retrieve a mapping of resource href to ETag for all items in `collection`."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as tx:
            return {
                path: res.etag
                for path, res in tx.state.resources.items()
                if res.collection_path == coll_str
            }

    async def get_resource(self, path: ResourcePath | str) -> CalendarResource | None:
        """Retrieve a single calendar resource by its `ResourcePath`.

        Raises `UnicodeDecodeError` for non-UTF-8 binary files stored in ordinary
        collections; use `open_read` for raw byte access.
        """
        res_str = ResourcePath.parse(path).canonical
        async with self._acquire(write=False) as tx:
            if res_str not in tx.state.resources:
                return None
            return self._load_resource_body(tx, res_str)

    async def save_resource(self, resource: CalendarResource) -> None:
        """Save or overwrite a calendar object resource as a plain UTF-8 file."""
        res_str = resource.path.canonical
        coll_str = resource.path.collection_path.canonical
        normalized_type = normalize_content_type(resource.content_type)
        validate_storage_path(self._root, res_str)
        payload = resource.ics_data.encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()
        async with self._acquire(write=True) as tx:
            coll_kind = self._validate_write_target(tx, resource.path)
            if coll_kind == CollectionKind.COLLECTION:
                raise PermissionError(
                    f"Cannot store calendar resource in ordinary collection: {coll_str}"
                )
            ensure_uid_unique(tx.state, coll_str, resource.uid, exclude_path=res_str)
            _meta_dir, _state_path, tmp_dir, _backup_dir = ensure_meta_dirs(self._root)
            tmp_path = write_bytes_to_temp(tmp_dir, payload)
            tx.all_temp_files.append(tmp_path)
            upsert_resource_state(
                tx,
                res_str,
                coll_str,
                etag=resource.etag,
                uid=resource.uid,
                content_type=normalized_type,
                content_length=len(payload),
                content_sha256=digest,
                tmp_path=tmp_path,
            )

    async def _delete_resource(
        self, path: ResourcePath | str, *, preserve_root_lock: bool
    ) -> bool:
        res_str = ResourcePath.parse(path).canonical
        async with self._acquire(write=True) as tx:
            if res_str == "/" or res_str in tx.state.collections:
                raise IsADirectoryError(
                    f"Cannot delete collection as resource: {res_str}"
                )
            return delete_resource_in_tx(
                tx,
                res_str,
                max_age=self._tombstone_max_age,
                max_per_collection=self._tombstone_max_per_collection,
                preserve_root_lock=preserve_root_lock,
            )

    async def delete_resource(self, path: ResourcePath | str) -> bool:
        """Delete a resource file, clear its metadata/lock, and record a tombstone."""
        return await self._delete_resource(path, preserve_root_lock=False)

    async def delete_resource_for_overwrite(self, path: ResourcePath) -> bool:
        """Delete a resource being overwritten while preserving its direct root lock."""
        return await self._delete_resource(path, preserve_root_lock=True)

    async def get_resources(
        self, collection: CollectionPath | str
    ) -> list[CalendarResource]:
        """Retrieve all calendar resources in `collection`.

        Raises `UnicodeDecodeError` if `collection` contains non-UTF-8 binary
        files; use `list_children` and `open_read` for ordinary collections.
        """
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as tx:
            paths = sorted(
                path
                for path, res in tx.state.resources.items()
                if res.collection_path == coll_str
            )
            return [self._load_resource_body(tx, path) for path in paths]

    async def find_resource_by_uid(
        self,
        collection: CollectionPath | str,
        uid: str,
        *,
        exclude_path: ResourcePath | None = None,
    ) -> ResourcePath | None:
        """Return a resource path in `collection` matching `uid`, if any."""
        coll_str = CollectionPath.parse(collection).canonical
        exclude_str = exclude_path.canonical if exclude_path is not None else None
        async with self._acquire(write=False) as tx:
            for path, res in tx.state.resources.items():
                if (
                    res.collection_path == coll_str
                    and res.uid == uid
                    and path != exclude_str
                ):
                    return ResourcePath(path=path)
            return None

    async def collection_exists(self, collection: CollectionPath | str) -> bool:
        """Check whether `collection` exists in the store."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as tx:
            return coll_str in tx.state.collections

    async def get_collection_kind(
        self, collection: CollectionPath | str
    ) -> CollectionKind | None:
        """Return the stored `CollectionKind` for `collection`, or `None` if absent."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as tx:
            col = tx.state.collections.get(coll_str)
            return col.kind if col is not None else None

    async def create_collection(
        self,
        path: CollectionPath | str,
        *,
        kind: CollectionKind = CollectionKind.COLLECTION,
    ) -> CalDavCollectionMeta:
        """Create a new empty collection directory of the specified `kind`."""
        coll = CollectionPath.parse(path)
        coll_str = coll.canonical
        if coll_str == "/":
            raise FileExistsError("Root collection '/' already exists")
        validate_storage_path(self._root, coll_str)
        async with self._acquire(write=True) as tx:
            if coll_str in tx.state.collections or coll_str in tx.state.resources:
                raise FileExistsError(f"Path already exists: {coll_str}")
            parent = parent_collection(coll)
            if parent.canonical != "/" and parent.canonical not in tx.state.collections:
                raise FileNotFoundError(
                    f"Parent collection does not exist: {parent.canonical}"
                )
            now = datetime.now(UTC)
            col = CollectionState(kind=kind, created_at=now, last_modified=now)
            tx.state.collections[coll_str] = col
            tx.dirty = True
            return _collection_meta(coll_str, col)

    async def list_collections(self) -> list[CollectionPath]:
        """List all stored non-root collections ordered by canonical path."""
        async with self._acquire(write=False) as tx:
            return [
                CollectionPath(path=path)
                for path in sorted(tx.state.collections)
                if path != "/"
            ]

    async def _delete_collection(
        self, path: CollectionPath | str, *, preserve_root_lock: bool
    ) -> bool:
        coll_str = CollectionPath.parse(path).canonical
        if coll_str == "/":
            raise ValueError("Cannot delete root collection '/'")
        async with self._acquire(write=True) as tx:
            if coll_str in tx.state.resources:
                raise NotADirectoryError(
                    f"Cannot delete resource as collection: {coll_str}"
                )
            return delete_collection_in_tx(
                tx, coll_str, preserve_root_lock=preserve_root_lock
            )

    async def delete_collection(self, path: CollectionPath | str) -> bool:
        """Delete a collection and all descendant resources, tombstones, props, ACLs, and locks."""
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
        """Retrieve modified and deleted resources in `collection` since `sync_token`."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as tx:
            delta = compute_sync_delta(tx.state, coll_str, sync_token, limit)
            changed = [
                self._load_resource_body(tx, path.canonical)
                for path in delta.changed_paths
            ]
            return SyncChanges(
                sync_token=delta.sync_token,
                changed=changed,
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
        validate_storage_path(self._root, dst_path.canonical)
        async with self._acquire(write=True) as tx:
            _meta_dir, _state_path, tmp_dir, _backup_dir = ensure_meta_dirs(self._root)
            return copy_resource_in_tx(
                self._root,
                tmp_dir,
                tx,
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
        validate_storage_path(self._root, dst_path.canonical)
        async with self._acquire(write=True) as tx:
            _meta_dir, _state_path, tmp_dir, _backup_dir = ensure_meta_dirs(self._root)
            return move_resource_in_tx(
                self._root,
                tmp_dir,
                tx,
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
        validate_storage_path(self._root, dst_str)
        async with self._acquire(write=True) as tx:
            _meta_dir, _state_path, tmp_dir, _backup_dir = ensure_meta_dirs(self._root)
            return transfer_collection_in_tx(
                self._root,
                tmp_dir,
                tx,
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
        """Move or rename a leaf collection and all of its members."""
        src_str, dst_str = validate_collection_pair(
            source, destination, depth=Depth.INFINITY, is_move=True
        )
        validate_storage_path(self._root, dst_str)
        async with self._acquire(write=True) as tx:
            _meta_dir, _state_path, tmp_dir, _backup_dir = ensure_meta_dirs(self._root)
            return transfer_collection_in_tx(
                self._root,
                tmp_dir,
                tx,
                src_str,
                dst_str,
                copy_members=True,
                overwrite=overwrite,
                is_move=True,
                max_age=self._tombstone_max_age,
                max_per_collection=self._tombstone_max_per_collection,
            )
