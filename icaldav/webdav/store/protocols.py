"""Minimal WebDAV storage protocol and optional capability sidecar protocols.

RFC References:
    - RFC 4918 Section 6: Locking (`LockStore`).
    - RFC 4918 Section 9.2: PROPPATCH / dead properties (`PropertyStore`).
    - RFC 4918 Section 9.3, 9.7-9.9: Collections, PUT, DELETE, COPY, MOVE.
    - RFC 3744 Section 8.1: Access Control (`AclStore`).
    - RFC 6578 Section 3: Collection Synchronization (`SyncStore`).
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, replace
from typing import Protocol, runtime_checkable

from icaldav.webdav.protocol import Depth
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    LockRecord,
    NewLock,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
    SyncDelta,
)


@runtime_checkable
class WebDavStore(Protocol):
    """Minimal storage contract for a streaming WebDAV backend.

    Implementations separate lightweight metadata (`ResourceMeta`,
    `CollectionMeta`) from payload bytes so `PROPFIND`, `HEAD`, and
    conditional checks never read file bodies.

    Root collection (`'/'`) invariants:
        - `get_collection_meta(CollectionPath('/'))` returns metadata (never `None`).
        - `get_resource_meta(ResourcePath('/'))` returns `None`.
        - `create_collection(CollectionPath('/'))` raises `FileExistsError`.
        - `write_resource(ResourcePath('/'), ...)` and `delete_resource(ResourcePath('/'))`
          raise `IsADirectoryError`.
        - `delete_collection(CollectionPath('/'))` raises `ValueError`.
    """

    async def get_resource_meta(self, path: ResourcePath) -> ResourceMeta | None:
        """Return lightweight metadata for `path`, or `None` if absent or a collection."""
        ...

    async def get_collection_meta(self, path: CollectionPath) -> CollectionMeta | None:
        """Return lightweight metadata for `path`, or `None` if absent or a resource."""
        ...

    async def list_children(
        self, collection: CollectionPath
    ) -> list[CollectionMeta | ResourceMeta]:
        """Return direct child collections and resources sorted by `item.path.canonical`.

        Raises:
            FileNotFoundError: If `collection` does not exist.
            NotADirectoryError: If `collection` refers to a resource.
        """
        ...

    async def create_collection(self, path: CollectionPath) -> CollectionMeta:
        """Create a new empty collection at `path`.

        Raises:
            FileNotFoundError: If the parent collection does not exist.
            FileExistsError: If a collection or resource already exists at `path`.
        """
        ...

    def open_read(
        self,
        path: ResourcePath,
        *,
        start: int = 0,
        end: int | None = None,
    ) -> AsyncIterator[bytes]:
        """Stream bytes in the half-open range `[start, end)` from `path`.

        Clamps `end` to the resource length and yields no chunks when `start`
        is at or past EOF (HTTP `416` validation belongs in the HTTP layer via
        `get_resource_meta`). Because async generators execute on first
        iteration, callers sending HTTP headers should validate existence and
        range via `get_resource_meta` first, and close an abandoned stream via
        `aclose()` if the underlying iterator provides it.

        Raises:
            ValueError: If `start < 0` or `end is not None and end < start`.
            FileNotFoundError: If `path` does not exist.
            IsADirectoryError: If `path` refers to a collection (including `'/'`).
        """
        ...

    async def write_resource(
        self,
        path: ResourcePath,
        stream: AsyncIterator[bytes],
        *,
        content_type: str,
        expected_length: int | None = None,
    ) -> ResourceMeta:
        """Atomically stream and commit a resource body at `path`.

        Validates `content_type` (rejects empty/CR/LF/NUL values) and stages
        bytes without exposing partial output. When `expected_length` is given,
        it requires an exact byte count match and aborts immediately if more
        bytes arrive. Any exception (including `asyncio.CancelledError`) raised
        while reading `stream` discards staged bytes and leaves any existing
        resource untouched. Overwrites preserve `created_at` and preserve
        `last_modified` when `etag`, `content_type`, and `content_length` are
        unchanged (refreshing it otherwise); returned ETags are strong quoted
        HTTP ETags.

        Raises:
            ValueError: On invalid `content_type`, negative `expected_length`,
                or byte-count mismatch against `expected_length`.
            FileNotFoundError: If the parent collection does not exist.
            IsADirectoryError: If `path` refers to a collection (including `'/'`).
        """
        ...

    async def delete_resource(self, path: ResourcePath) -> bool:
        """Delete a resource at `path`, returning `True` if removed or `False` if absent.

        Raises:
            IsADirectoryError: If `path` refers to a collection (including `'/'`).
        """
        ...

    async def delete_collection(self, path: CollectionPath) -> bool:
        """Delete a collection and all descendants, returning `True` if removed.

        Raises:
            ValueError: If `path` is the root collection `'/'`.
            NotADirectoryError: If `path` refers to a resource.
        """
        ...

    async def close(self) -> None:
        """Release underlying storage resources."""
        ...


@runtime_checkable
class ResourceCopyMoveStore(Protocol):
    """Optional native copy/move optimization for single resources.

    Both methods return `True` if an existing destination resource was
    overwritten, or `False` if created new.
    """

    async def copy_resource(
        self,
        source: ResourcePath,
        destination: ResourcePath,
        overwrite: bool = True,
    ) -> bool:
        """Copy a single resource, returning whether an existing destination was overwritten.

        When `source == destination`, returns `True` as a no-op if `overwrite`
        is `True`, or raises `FileExistsError` if `overwrite` is `False`.

        Raises:
            FileNotFoundError: If `source` or destination's parent collection is missing.
            FileExistsError: If `destination` exists and `overwrite` is `False`.
            IsADirectoryError: If `source` or `destination` refers to a collection.
        """
        ...

    async def move_resource(
        self,
        source: ResourcePath,
        destination: ResourcePath,
        overwrite: bool = True,
    ) -> bool:
        """Move a single resource, returning whether an existing destination was overwritten.

        When `source == destination`, returns `True` as a no-op if `overwrite`
        is `True`, or raises `FileExistsError` if `overwrite` is `False`.

        Raises:
            FileNotFoundError: If `source` or destination's parent collection is missing.
            FileExistsError: If `destination` exists and `overwrite` is `False`.
            IsADirectoryError: If `source` or `destination` refers to a collection.
        """
        ...


@runtime_checkable
class CollectionCopyMoveStore(Protocol):
    """Optional native copy/move optimization for collections.

    Both methods return `True` if an existing destination collection was
    overwritten, or `False` if created new.
    """

    async def copy_collection(
        self,
        source: CollectionPath,
        destination: CollectionPath,
        *,
        depth: str = Depth.INFINITY,
        overwrite: bool = True,
    ) -> bool:
        """Copy a collection (`depth` in `{'0', 'infinity'}`), returning whether overwritten.

        When `source == destination`, returns `True` as a no-op if `overwrite`
        is `True`, or raises `FileExistsError` if `overwrite` is `False`.

        Raises:
            ValueError: If either path is `'/'`, overlaps as ancestor/descendant,
                or `depth` is invalid.
            FileNotFoundError: If `source` or destination's parent collection is missing.
            FileExistsError: If `destination` exists and `overwrite` is `False`.
            NotADirectoryError: If `source` or `destination` refers to a resource.
        """
        ...

    async def move_collection(
        self,
        source: CollectionPath,
        destination: CollectionPath,
        *,
        overwrite: bool = True,
    ) -> bool:
        """Move a collection and all descendants, returning whether overwritten.

        When `source == destination`, returns `True` as a no-op if `overwrite`
        is `True`, or raises `FileExistsError` if `overwrite` is `False`.

        Raises:
            ValueError: If either path is `'/'` or overlaps as ancestor/descendant.
            FileNotFoundError: If `source` or destination's parent collection is missing.
            FileExistsError: If `destination` exists and `overwrite` is `False`.
            NotADirectoryError: If `source` or `destination` refers to a resource.
        """
        ...


@runtime_checkable
class PropertyStore(Protocol):
    """Optional dead-property sidecar capability (RFC 4918 §9.2)."""

    async def get_properties(
        self, path: CollectionPath | ResourcePath | str
    ) -> dict[PropertyTag, str]:
        """Return custom dead properties stored on `path`."""
        ...

    async def get_properties_batch(
        self, paths: Sequence[CollectionPath | ResourcePath | str]
    ) -> dict[str, dict[PropertyTag, str]]:
        """Return custom dead properties keyed by normalized canonical path.

        Paths without stored dead properties are omitted from the returned mapping.
        """
        ...

    async def set_properties(
        self,
        path: CollectionPath | ResourcePath | str,
        set_props: dict[PropertyTag, str],
        remove_props: list[PropertyTag] | None = None,
    ) -> None:
        """Upsert `set_props` and remove `remove_props` on `path`."""
        ...

    async def delete_properties(
        self,
        path: CollectionPath | ResourcePath | str,
        *,
        recursive: bool = False,
    ) -> None:
        """Delete properties on `path` (and all descendants when `recursive` is `True`)."""
        ...


@runtime_checkable
class LockStore(Protocol):
    """Optional WebDAV Level 2 write-lock sidecar capability (RFC 4918 §6)."""

    async def create_lock(self, lock: NewLock) -> LockRecord:
        """Persist a new lock after expiring stale entries and checking conflicts.

        Raises:
            LockConflictError: If an active lock conflicts with `lock`.
            ValueError: If an active lock with the same `token` already exists.
        """
        ...

    async def get_lock(self, token: str) -> LockRecord | None:
        """Return the active lock matching `token`, or `None`."""
        ...

    async def get_locks_in_scope(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return active direct and ancestor `Depth: infinity` locks covering `path`."""
        ...

    async def get_locks_in_scope_batch(
        self, paths: Sequence[CollectionPath | ResourcePath | str]
    ) -> dict[str, list[LockRecord]]:
        """Return active covering locks keyed by normalized canonical path.

        Each value is ordered by `(created_at, token)`. Paths with no covering
        active locks are omitted from the returned mapping.
        """
        ...

    async def get_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return active locks rooted at or strictly beneath `path`."""
        ...

    async def refresh_lock(
        self,
        token: str,
        target: CollectionPath | ResourcePath | str,
        timeout_seconds: int | None,
    ) -> LockRecord | None:
        """Restart the timeout for `token` if active and covering `target`, else `None`.

        Passing `timeout_seconds=None` preserves the lock's existing timeout duration.
        """
        ...

    async def delete_lock(
        self, token: str, target: CollectionPath | ResourcePath | str
    ) -> bool:
        """Delete `token` if active and covering `target`, returning `True` if removed."""
        ...

    async def delete_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> int:
        """Atomically delete all locks rooted at or beneath `path` (including expired rows), returning count removed."""
        ...


@runtime_checkable
class AclStore(Protocol):
    """Optional WebDAV Access Control sidecar capability (RFC 3744 §8.1)."""

    async def get_acl(self, path: CollectionPath | ResourcePath | str) -> str | None:
        """Return serialized ACL JSON for `path`, or `None` if using the default ACL."""
        ...

    async def get_acls_batch(
        self, paths: Sequence[CollectionPath | ResourcePath | str]
    ) -> dict[str, str]:
        """Return serialized ACL JSON keyed by normalized canonical path.

        Paths using the default ACL (no stored row) are omitted from the returned mapping.
        """
        ...

    async def set_acl(
        self, path: CollectionPath | ResourcePath | str, acl_json: str
    ) -> None:
        """Persist serialized ACL JSON for `path`."""
        ...

    async def delete_acl(
        self,
        path: CollectionPath | ResourcePath | str,
        *,
        recursive: bool = False,
    ) -> None:
        """Delete stored ACL on `path` (and all descendants when `recursive` is `True`)."""
        ...


@runtime_checkable
class SyncStore(Protocol):
    """Optional metadata-free RFC 6578 sync-collection sidecar capability.

    Tracks monotonic per-collection revision counters and deletion tombstones
    without duplicating resource payloads or metadata. Callers fetch authoritative
    metadata for `SyncDelta.changed_paths` from the paired `WebDavStore`.
    """

    async def init_collection(self, collection: CollectionPath) -> str:
        """Idempotently initialize sync tracking for `collection`, returning its token URI."""
        ...

    async def get_sync_token(self, collection: CollectionPath) -> str | None:
        """Return the latest issued sync token URI for `collection`, or `None` if absent."""
        ...

    async def get_sync_changes(
        self,
        collection: CollectionPath,
        sync_token: str | None = None,
        limit: int | None = None,
    ) -> SyncDelta:
        """Return changed and deleted paths since `sync_token` (`None` or blank for initial sync).

        Non-positive `limit` values are treated as unlimited.

        Raises:
            InvalidSyncTokenError: If `sync_token` is malformed, foreign, future,
                or older than pruned tombstone history.
            SyncLimitError: If truncating to `limit` cannot emit a valid token
                at or above the pruned history floor.
        """
        ...

    async def record_change(
        self,
        collection: CollectionPath,
        path: ResourcePath,
        *,
        deleted: bool,
    ) -> str:
        """Record an upsert (`deleted=False`) or tombstone (`deleted=True`), returning new token."""
        ...

    async def delete_collection_sync(self, collection: CollectionPath) -> None:
        """Remove sync state and tombstones for `collection` and all descendants."""
        ...


@runtime_checkable
class OverwriteDeleteStore(Protocol):
    """Optional capability for unified stores to preserve direct root locks on overwrite."""

    async def delete_resource_for_overwrite(self, path: ResourcePath) -> bool:
        """Delete a resource while preserving its direct root lock (RFC 4918 §7.6)."""
        ...

    async def delete_collection_for_overwrite(self, path: CollectionPath) -> bool:
        """Delete a collection while preserving its direct root lock (RFC 4918 §7.6)."""
        ...


@runtime_checkable
class TransactionalStore(Protocol):
    """Optional capability for stores supporting atomic read/write transactions."""

    def transaction(self, *, write: bool = False) -> AbstractAsyncContextManager[None]:
        """Run one or more store operations inside an atomic transaction."""
        ...


@dataclass(frozen=True)
class WebDavStorage:
    """Explicit bundle of a `WebDavStore` with optional RFC sidecars and transaction coordinator.

    When `transaction` is `None` and `files` implements `TransactionalStore` with
    no external sidecars, `resolve_storage()` uses `files` as the transaction
    coordinator automatically. Only pass an explicit `transaction` alongside
    external sidecars when those sidecars share the same underlying connection
    and are already initialized (passing a separate same-file SQLite sidecar
    under an outer SQLite write transaction can deadlock).
    """

    files: WebDavStore
    properties: PropertyStore | None = None
    locks: LockStore | None = None
    acls: AclStore | None = None
    sync: SyncStore | None = None
    transaction: TransactionalStore | None = None


@runtime_checkable
class WebDavStorageProvider(Protocol):
    """Contract for all-in-one stores that build a unified `WebDavStorage` bundle."""

    def as_storage(
        self,
        *,
        properties: bool = True,
        locks: bool = True,
        acls: bool = False,
        sync: bool = True,
    ) -> WebDavStorage:
        """Return a `WebDavStorage` wiring this store's enabled capabilities."""
        ...


def resolve_storage(
    storage: WebDavStorage | WebDavStorageProvider | WebDavStore,
    *,
    enable_acls: bool,
) -> WebDavStorage:
    """Normalize a `WebDavStorage`, `WebDavStorageProvider`, or bare `WebDavStore`."""
    if isinstance(storage, WebDavStorage):
        if (
            storage.transaction is None
            and isinstance(storage.files, TransactionalStore)
            and all(
                sidecar is None or sidecar is storage.files
                for sidecar in (
                    storage.properties,
                    storage.locks,
                    storage.acls,
                    storage.sync,
                )
            )
        ):
            return replace(storage, transaction=storage.files)
        return storage
    if isinstance(storage, WebDavStorageProvider):
        return storage.as_storage(acls=enable_acls)
    return WebDavStorage(
        files=storage,
        transaction=storage if isinstance(storage, TransactionalStore) else None,
    )
