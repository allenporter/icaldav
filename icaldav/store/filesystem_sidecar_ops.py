"""Transaction, sync, property, ACL, and lock operations for `FilesystemStore`."""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import AsyncGenerator, Sequence
from contextvars import ContextVar
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

from icaldav.store.filesystem_sidecars import (
    advance_counter,
    compute_sync_delta,
    delete_acl_in_state,
    delete_properties_in_state,
    prune_collection_tombstones,
    record_tombstone,
)
from icaldav.store.filesystem_state import StoreState, load_state
from icaldav.store.filesystem_tx import (
    FsTx,
    cleanup_temp_files,
    commit_fs_transaction,
)
from icaldav.store.types import CollectionKind
from icaldav.webdav.protocol import Depth, LockScope
from icaldav.webdav.store.types import (
    DEFAULT_TOMBSTONE_MAX_AGE,
    DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    CollectionPath,
    LockConflictError,
    LockRecord,
    NewLock,
    PropertyTag,
    ResourcePath,
    SyncDelta,
    SyncToken,
    is_descendant_or_self,
    match_locks_to_paths,
    normalize_path,
    validate_tombstone_retention,
)


def _is_strict_descendant(candidate: str, root: str) -> bool:
    return candidate != root and is_descendant_or_self(candidate, root)


def _lock_covers_path(lock: LockRecord, target: str) -> bool:
    return lock.lock_root == target or (
        lock.depth == Depth.INFINITY and _is_strict_descendant(target, lock.lock_root)
    )


def _locks_conflict(existing: LockRecord, root: str, depth: str, scope: str) -> bool:
    if existing.scope != LockScope.EXCLUSIVE and scope != LockScope.EXCLUSIVE:
        return False
    return _lock_covers_path(existing, root) or (
        depth == Depth.INFINITY and _is_strict_descendant(existing.lock_root, root)
    )


def _prune_expired_locks(state: StoreState, now: float) -> bool:
    expired = [
        token
        for token, rec in state.locks.items()
        if rec.expires_at is not None and rec.expires_at <= now
    ]
    for token in expired:
        del state.locks[token]
    return bool(expired)


def _active_locks(state: StoreState, now: float) -> list[LockRecord]:
    return [
        rec
        for rec in state.locks.values()
        if rec.expires_at is None or rec.expires_at > now
    ]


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
            if active.owner_task is asyncio.current_task():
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
            raise RuntimeError(
                "Cannot share an active FilesystemStore transaction across concurrent tasks"
            )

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
            changed = False
            for key in [
                c for c in tx.state.tombstones if is_descendant_or_self(c, coll_str)
            ]:
                del tx.state.tombstones[key]
                changed = True
            for key in [
                c for c in tx.state.collections if is_descendant_or_self(c, coll_str)
            ]:
                col = tx.state.collections[key]
                # Advance counter first so previously issued tokens (including latest) fail.
                next_counter = col.sync_token_counter + 1
                tx.state.collections[key] = replace(
                    col, sync_token_counter=next_counter, min_sync_token=next_counter
                )
                changed = True
            if changed:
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
            return dict(tx.state.properties.get(normalize_path(path), {}))

    async def get_properties_batch(
        self, paths: Sequence[CollectionPath | ResourcePath | str]
    ) -> dict[str, dict[PropertyTag, str]]:
        """Retrieve custom dead properties keyed by normalized canonical path."""
        if not paths:
            return {}
        keys = list(dict.fromkeys(normalize_path(p) for p in paths))
        async with self._acquire(write=False) as tx:
            return {
                k: dict(tx.state.properties[k])
                for k in keys
                if k in tx.state.properties
            }

    async def set_properties(
        self,
        path: CollectionPath | ResourcePath | str,
        set_props: dict[PropertyTag, str],
        remove_props: list[PropertyTag] | None = None,
    ) -> None:
        """Set or remove custom dead properties on `path`."""
        if not set_props and not remove_props:
            return
        key = normalize_path(path)
        async with self._acquire(write=True) as tx:
            bucket = tx.state.properties.setdefault(key, {})
            bucket.update(set_props)
            if remove_props:
                for tag in remove_props:
                    bucket.pop(tag, None)
            if not bucket:
                tx.state.properties.pop(key, None)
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
            return tx.state.acls.get(normalize_path(path))

    async def get_acls_batch(
        self, paths: Sequence[CollectionPath | ResourcePath | str]
    ) -> dict[str, str]:
        """Retrieve serialized ACL JSON keyed by normalized canonical path."""
        if not paths:
            return {}
        keys = list(dict.fromkeys(normalize_path(p) for p in paths))
        async with self._acquire(write=False) as tx:
            return {k: tx.state.acls[k] for k in keys if k in tx.state.acls}

    async def set_acl(
        self, path: CollectionPath | ResourcePath | str, acl_json: str
    ) -> None:
        """Persist serialized ACL JSON for `path`."""
        async with self._acquire(write=True) as tx:
            tx.state.acls[normalize_path(path)] = acl_json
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
        norm_root = normalize_path(lock.lock_root)
        href = lock.lock_root_href or norm_root
        async with self._acquire(write=True) as tx:
            now = time.time()
            _prune_expired_locks(tx.state, now)
            if lock.token in tx.state.locks:
                raise ValueError(f"Lock token already exists: {lock.token!r}")
            conflicts = tuple(
                rec
                for rec in tx.state.locks.values()
                if _locks_conflict(rec, norm_root, lock.depth, lock.scope)
            )
            if conflicts:
                raise LockConflictError(
                    f"Lock conflicts with existing lock(s) covering {norm_root}",
                    conflicting_locks=conflicts,
                )
            expires_at = (
                None if lock.timeout_seconds is None else now + lock.timeout_seconds
            )
            record = LockRecord(
                token=lock.token,
                lock_root=norm_root,
                lock_root_href=href,
                scope=lock.scope,
                lock_type=lock.lock_type,
                depth=lock.depth,
                owner_xml=lock.owner_xml,
                creator_user_id=lock.creator_user_id,
                timeout_seconds=lock.timeout_seconds,
                expires_at=expires_at,
                created_at=now,
            )
            tx.state.locks[record.token] = record
            tx.dirty = True
            return record

    async def get_lock(self, token: str) -> LockRecord | None:
        """Return the active (unexpired) lock matching `token`, or `None`."""
        async with self._acquire(write=False) as tx:
            rec = tx.state.locks.get(token)
            if rec is None or (
                rec.expires_at is not None and rec.expires_at <= time.time()
            ):
                return None
            return rec

    async def get_locks_in_scope(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return all active direct and ancestor `Depth: infinity` locks covering `path`."""
        target = normalize_path(path)
        async with self._acquire(write=False) as tx:
            matches = [
                rec
                for rec in _active_locks(tx.state, time.time())
                if _lock_covers_path(rec, target)
            ]
        matches.sort(key=lambda r: (r.created_at, r.token))
        return matches

    async def get_locks_in_scope_batch(
        self, paths: Sequence[CollectionPath | ResourcePath | str]
    ) -> dict[str, list[LockRecord]]:
        """Return active covering locks keyed by normalized canonical path."""
        if not paths:
            return {}
        async with self._acquire(write=False) as tx:
            return match_locks_to_paths(_active_locks(tx.state, time.time()), paths)

    async def get_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return all active locks rooted at or strictly beneath `path`."""
        target = normalize_path(path)
        async with self._acquire(write=False) as tx:
            matches = [
                rec
                for rec in _active_locks(tx.state, time.time())
                if is_descendant_or_self(rec.lock_root, target)
            ]
        matches.sort(key=lambda r: (r.created_at, r.token))
        return matches

    async def refresh_lock(
        self,
        token: str,
        target: CollectionPath | ResourcePath | str,
        timeout_seconds: int | None,
    ) -> LockRecord | None:
        """Restart timeout for `token` if active and covering `target`, else `None`."""
        target_str = normalize_path(target)
        async with self._acquire(write=True) as tx:
            now = time.time()
            pruned = _prune_expired_locks(tx.state, now)
            rec = tx.state.locks.get(token)
            if rec is None or not _lock_covers_path(rec, target_str):
                if pruned:
                    tx.dirty = True
                return None
            new_timeout = (
                rec.timeout_seconds if timeout_seconds is None else timeout_seconds
            )
            updated = replace(
                rec,
                timeout_seconds=new_timeout,
                expires_at=None if new_timeout is None else now + new_timeout,
            )
            tx.state.locks[token] = updated
            tx.dirty = True
            return updated

    async def delete_lock(
        self, token: str, target: CollectionPath | ResourcePath | str
    ) -> bool:
        """Delete `token` if active and covering `target`, returning `True` if removed."""
        target_str = normalize_path(target)
        async with self._acquire(write=True) as tx:
            pruned = _prune_expired_locks(tx.state, time.time())
            rec = tx.state.locks.get(token)
            if rec is None or not _lock_covers_path(rec, target_str):
                if pruned:
                    tx.dirty = True
                return False
            del tx.state.locks[token]
            tx.dirty = True
            return True

    async def delete_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> int:
        """Atomically delete all locks rooted at or beneath `path`."""
        target = normalize_path(path)
        async with self._acquire(write=True) as tx:
            victims = [
                token
                for token, rec in tx.state.locks.items()
                if is_descendant_or_self(rec.lock_root, target)
            ]
            for token in victims:
                del tx.state.locks[token]
            if victims:
                tx.dirty = True
            return len(victims)

    async def close(self) -> None:
        """Clear cached in-memory state so a subsequent access reloads from disk."""
        if self._active_owner_tx() is not None:
            raise RuntimeError("Cannot close store inside an active transaction")
        async with self._lock:
            self._state = None
