"""Transaction, sync, property, ACL, and lock forwarding methods for `FilesystemStore`."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncGenerator, Sequence
from contextvars import ContextVar
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

from icaldav.store.filesystem_sidecars import (
    advance_counter,
    compute_sync_delta,
    create_lock_in_state,
    delete_acl_in_state,
    delete_collection_sync_in_state,
    delete_lock_in_state,
    delete_locks_in_subtree_in_state,
    delete_properties_in_state,
    get_acl_in_state,
    get_acls_batch_in_state,
    get_lock_in_state,
    get_locks_in_scope_batch_in_state,
    get_locks_in_scope_in_state,
    get_locks_in_subtree_in_state,
    get_properties_batch_in_state,
    get_properties_in_state,
    prune_collection_tombstones,
    record_tombstone,
    refresh_lock_in_state,
    set_acl_in_state,
    set_properties_in_state,
)
from icaldav.store.filesystem_state import StoreState, load_state
from icaldav.store.filesystem_tx import (
    FsTx,
    cleanup_temp_files,
    commit_fs_transaction,
)
from icaldav.store.types import CollectionKind
from icaldav.webdav.store.types import (
    DEFAULT_TOMBSTONE_MAX_AGE,
    DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    CollectionPath,
    LockRecord,
    NewLock,
    PropertyTag,
    ResourcePath,
    SyncDelta,
    SyncToken,
    validate_tombstone_retention,
)


class FilesystemSidecarOps:
    """Implements transactions, `SyncStore`, `PropertyStore`, `AclStore`, and `LockStore`."""

    def __init__(
        self,
        root_dir: str | Path,
        *,
        tombstone_max_age: timedelta | None = DEFAULT_TOMBSTONE_MAX_AGE,
        tombstone_max_per_collection: int | None = DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    ) -> None:
        validate_tombstone_retention(tombstone_max_age, tombstone_max_per_collection)
        self._root = Path(root_dir).resolve()
        self._tombstone_max_age = tombstone_max_age
        self._tombstone_max_per_collection = tombstone_max_per_collection
        self._lock = asyncio.Lock()
        self._state: StoreState | None = None
        self._tx_var: ContextVar[FsTx | None] = ContextVar(
            f"icaldav_fs_tx_{id(self)}", default=None
        )

    def _ensure_loaded(self) -> StoreState:
        if self._state is None:
            self._state = load_state(self._root)
        return self._state

    def _active_owner_tx(self) -> FsTx | None:
        active = self._tx_var.get()
        if (
            active is not None
            and not active.closed
            and active.owner_task is asyncio.current_task()
        ):
            return active
        return None

    @contextlib.asynccontextmanager
    async def transaction(self, *, write: bool = False) -> AsyncGenerator[None]:
        """Run one or more store operations inside an atomic transaction."""
        active = self._tx_var.get()
        if active is not None and not active.closed:
            if active.owner_task is not asyncio.current_task():
                raise RuntimeError(
                    "Cannot share an active FilesystemStore transaction across concurrent tasks"
                )
            if write and not active.write:
                raise RuntimeError(
                    "Cannot start a write transaction inside a read-only transaction"
                )
            if not write:
                yield
                return
            saved_state = active.state.snapshot()
            saved_writes = dict(active.staged_writes)
            saved_dirty = active.dirty
            try:
                yield
            except BaseException:
                # Keep all_temp_files intact until the outer transaction exits so
                # earlier outer writes remain readable after inner rollback.
                active.state = saved_state
                active.staged_writes = saved_writes
                active.dirty = saved_dirty
                raise
            return

        async with self._lock:
            base_state = self._ensure_loaded()
            working_state = base_state.snapshot() if write else base_state
            tx = FsTx(
                state=working_state,
                write=write,
                owner_task=asyncio.current_task(),
            )
            token = self._tx_var.set(tx)
            try:
                yield
                if write and tx.dirty:
                    commit_fs_transaction(
                        self._root,
                        base_state,
                        tx.state,
                        tx.staged_writes,
                    )
                    self._state = tx.state
            finally:
                tx.closed = True
                self._tx_var.reset(token)
                cleanup_temp_files(tx.all_temp_files)

    @contextlib.asynccontextmanager
    async def _acquire(self, *, write: bool) -> AsyncGenerator[FsTx]:
        async with self.transaction(write=write):
            active = self._tx_var.get()
            assert active is not None
            yield active

    async def get_sync_token(self, collection: CollectionPath | str) -> str | None:
        """Return the latest sync token URI for a calendar collection, or `None`."""
        coll_str = CollectionPath.parse(collection).canonical
        if coll_str == "/":
            return None
        async with self._acquire(write=False) as tx:
            col = tx.state.collections.get(coll_str)
            if col is None or col.kind != CollectionKind.CALENDAR:
                return None
            return SyncToken.for_collection(coll_str, col.sync_token_counter).uri

    async def init_collection(self, collection: CollectionPath | str) -> str:
        """Return the sync token URI for an existing collection (or synthetic `'/'`)."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as tx:
            col = tx.state.collections.get(coll_str)
            if col is None:
                if coll_str == "/":
                    return SyncToken.for_collection("/", 0).uri
                raise FileNotFoundError(f"Collection not found: {coll_str}")
            return SyncToken.for_collection(coll_str, col.sync_token_counter).uri

    async def get_sync_changes(
        self,
        collection: CollectionPath | str,
        sync_token: str | None = None,
        limit: int | None = None,
    ) -> SyncDelta:
        """Return metadata-free changed and deleted paths since `sync_token`."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=False) as tx:
            return compute_sync_delta(tx.state, coll_str, sync_token, limit)

    async def record_change(
        self,
        collection: CollectionPath | str,
        path: ResourcePath | str,
        *,
        deleted: bool,
    ) -> str:
        """Record a sync upsert (`deleted=False`) or tombstone (`deleted=True`)."""
        coll_str = CollectionPath.parse(collection).canonical
        res_str = ResourcePath.parse(path).canonical
        async with self._acquire(write=True) as tx:
            if not deleted and res_str not in tx.state.resources:
                raise FileNotFoundError(f"Resource not found: {res_str}")
            if coll_str != "/" and coll_str not in tx.state.collections:
                raise FileNotFoundError(f"Collection not found: {coll_str}")
            if deleted:
                new_counter = record_tombstone(tx.state, coll_str, res_str)
                prune_collection_tombstones(
                    tx.state,
                    coll_str,
                    max_age=self._tombstone_max_age,
                    max_per_collection=self._tombstone_max_per_collection,
                )
            else:
                new_counter = advance_counter(tx.state, coll_str)
                tx.state.resources[res_str] = replace(
                    tx.state.resources[res_str], token_id=new_counter
                )
                bucket = tx.state.tombstones.get(coll_str)
                if bucket is not None:
                    bucket.pop(res_str, None)
                    if not bucket:
                        del tx.state.tombstones[coll_str]
            tx.dirty = True
            return SyncToken.for_collection(coll_str, new_counter).uri

    async def delete_collection_sync(self, collection: CollectionPath | str) -> None:
        """Clear tombstones and invalidate prior sync tokens beneath `collection`."""
        coll_str = CollectionPath.parse(collection).canonical
        async with self._acquire(write=True) as tx:
            if delete_collection_sync_in_state(tx.state, coll_str):
                tx.dirty = True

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
        async with self._acquire(write=True) as tx:
            targets = [coll_str] if coll_str is not None else list(tx.state.tombstones)
            total = sum(
                prune_collection_tombstones(
                    tx.state,
                    target,
                    max_age=self._tombstone_max_age,
                    max_per_collection=self._tombstone_max_per_collection,
                )
                for target in targets
            )
            if total:
                tx.dirty = True
            return total

    async def get_properties(
        self, path: CollectionPath | ResourcePath | str
    ) -> dict[PropertyTag, str]:
        """Retrieve custom dead properties for `path`."""
        async with self._acquire(write=False) as tx:
            return get_properties_in_state(tx.state, path)

    async def get_properties_batch(
        self, paths: Sequence[CollectionPath | ResourcePath | str]
    ) -> dict[str, dict[PropertyTag, str]]:
        """Retrieve custom dead properties keyed by normalized canonical path."""
        if not paths:
            return {}
        async with self._acquire(write=False) as tx:
            return get_properties_batch_in_state(tx.state, paths)

    async def set_properties(
        self,
        path: CollectionPath | ResourcePath | str,
        set_props: dict[PropertyTag, str],
        remove_props: list[PropertyTag] | None = None,
    ) -> None:
        """Set or remove custom dead properties on `path`."""
        async with self._acquire(write=True) as tx:
            if set_properties_in_state(tx.state, path, set_props, remove_props):
                tx.dirty = True

    async def delete_properties(
        self,
        path: CollectionPath | ResourcePath | str,
        *,
        recursive: bool = False,
    ) -> None:
        """Delete custom dead properties on `path` (and descendants if `recursive`)."""
        async with self._acquire(write=True) as tx:
            if delete_properties_in_state(tx.state, path, recursive=recursive):
                tx.dirty = True

    async def get_acl(self, path: CollectionPath | ResourcePath | str) -> str | None:
        """Retrieve serialized ACL JSON for `path`, or `None` if using default ACL."""
        async with self._acquire(write=False) as tx:
            return get_acl_in_state(tx.state, path)

    async def get_acls_batch(
        self, paths: Sequence[CollectionPath | ResourcePath | str]
    ) -> dict[str, str]:
        """Retrieve serialized ACL JSON keyed by normalized canonical path."""
        if not paths:
            return {}
        async with self._acquire(write=False) as tx:
            return get_acls_batch_in_state(tx.state, paths)

    async def set_acl(
        self, path: CollectionPath | ResourcePath | str, acl_json: str
    ) -> None:
        """Persist serialized ACL JSON for `path`."""
        async with self._acquire(write=True) as tx:
            set_acl_in_state(tx.state, path, acl_json)
            tx.dirty = True

    async def delete_acl(
        self,
        path: CollectionPath | ResourcePath | str,
        *,
        recursive: bool = False,
    ) -> None:
        """Delete stored ACL on `path` (and descendants if `recursive`)."""
        async with self._acquire(write=True) as tx:
            if delete_acl_in_state(tx.state, path, recursive=recursive):
                tx.dirty = True

    async def create_lock(self, lock: NewLock) -> LockRecord:
        """Persist a new lock after expiring stale entries and checking scope conflicts."""
        async with self._acquire(write=True) as tx:
            record = create_lock_in_state(tx.state, lock)
            tx.dirty = True
            return record

    async def get_lock(self, token: str) -> LockRecord | None:
        """Return the active (unexpired) lock matching `token`, or `None`."""
        async with self._acquire(write=False) as tx:
            return get_lock_in_state(tx.state, token)

    async def get_locks_in_scope(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return all active direct and ancestor `Depth: infinity` locks covering `path`."""
        async with self._acquire(write=False) as tx:
            return get_locks_in_scope_in_state(tx.state, path)

    async def get_locks_in_scope_batch(
        self, paths: Sequence[CollectionPath | ResourcePath | str]
    ) -> dict[str, list[LockRecord]]:
        """Return active covering locks keyed by normalized canonical path."""
        if not paths:
            return {}
        async with self._acquire(write=False) as tx:
            return get_locks_in_scope_batch_in_state(tx.state, paths)

    async def get_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return all active locks rooted at or strictly beneath `path`."""
        async with self._acquire(write=False) as tx:
            return get_locks_in_subtree_in_state(tx.state, path)

    async def refresh_lock(
        self,
        token: str,
        target: CollectionPath | ResourcePath | str,
        timeout_seconds: int | None,
    ) -> LockRecord | None:
        """Restart timeout for `token` if active and covering `target`, else `None`."""
        async with self._acquire(write=True) as tx:
            record, changed = refresh_lock_in_state(
                tx.state, token, target, timeout_seconds
            )
            if changed:
                tx.dirty = True
            return record

    async def delete_lock(
        self, token: str, target: CollectionPath | ResourcePath | str
    ) -> bool:
        """Delete `token` if active and covering `target`, returning `True` if removed."""
        async with self._acquire(write=True) as tx:
            removed, changed = delete_lock_in_state(tx.state, token, target)
            if changed:
                tx.dirty = True
            return removed

    async def delete_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> int:
        """Atomically delete all locks rooted at or beneath `path`."""
        async with self._acquire(write=True) as tx:
            count = delete_locks_in_subtree_in_state(tx.state, path)
            if count:
                tx.dirty = True
            return count

    async def close(self) -> None:
        """Clear cached in-memory state so a subsequent access reloads from disk."""
        if self._active_owner_tx() is not None:
            raise RuntimeError("Cannot close store inside an active transaction")
        async with self._lock:
            self._state = None
