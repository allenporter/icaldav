"""Pure in-memory implementations of the optional WebDAV capability sidecars."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from icaldav.webdav.protocol import Depth, LockScope
from icaldav.webdav.store.types import (
    DEFAULT_TOMBSTONE_MAX_AGE,
    DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    CollectionPath,
    InvalidSyncTokenError,
    LockConflictError,
    LockRecord,
    NewLock,
    PropertyTag,
    ResourcePath,
    SyncDelta,
    SyncLimitError,
    SyncToken,
    is_descendant_or_self,
    match_locks_to_paths,
    normalize_path,
    validate_tombstone_retention,
)


def _is_strict_descendant(candidate: str, root: str) -> bool:
    if root == "/":
        return candidate != "/"
    return candidate.startswith(f"{root}/")


def _lock_covers_path(lock: LockRecord, target: str) -> bool:
    if lock.lock_root == target:
        return True
    return lock.depth == Depth.INFINITY and _is_strict_descendant(
        target, lock.lock_root
    )


def _locks_conflict(existing: LockRecord, root: str, depth: str, scope: str) -> bool:
    if existing.scope != LockScope.EXCLUSIVE and scope != LockScope.EXCLUSIVE:
        return False
    return _lock_covers_path(existing, root) or (
        depth == Depth.INFINITY and _is_strict_descendant(existing.lock_root, root)
    )


class MemoryPropertyStore:
    """In-memory `PropertyStore` sidecar keyed by normalized decoded paths."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._props: dict[str, dict[PropertyTag, str]] = {}

    async def get_properties(
        self, path: CollectionPath | ResourcePath | str
    ) -> dict[PropertyTag, str]:
        """Return a shallow copy of dead properties stored on `path`."""
        key = normalize_path(path)
        async with self._lock:
            return dict(self._props.get(key, {}))

    async def get_properties_batch(
        self, paths: Sequence[CollectionPath | ResourcePath | str]
    ) -> dict[str, dict[PropertyTag, str]]:
        """Return shallow copies of stored dead properties keyed by normalized path."""
        keys = list(dict.fromkeys(normalize_path(p) for p in paths))
        if not keys:
            return {}
        async with self._lock:
            return {k: dict(self._props[k]) for k in keys if k in self._props}

    async def set_properties(
        self,
        path: CollectionPath | ResourcePath | str,
        set_props: dict[PropertyTag, str],
        remove_props: list[PropertyTag] | None = None,
    ) -> None:
        """Upsert `set_props` and remove `remove_props` on `path`."""
        key = normalize_path(path)
        async with self._lock:
            bucket = self._props.setdefault(key, {})
            bucket.update(set_props)
            if remove_props:
                for tag in remove_props:
                    bucket.pop(tag, None)
            if not bucket:
                self._props.pop(key, None)

    async def delete_properties(
        self,
        path: CollectionPath | ResourcePath | str,
        *,
        recursive: bool = False,
    ) -> None:
        """Delete properties on `path` (and all descendants when `recursive` is `True`)."""
        key = normalize_path(path)
        async with self._lock:
            if not recursive:
                self._props.pop(key, None)
                return
            for candidate in [p for p in self._props if is_descendant_or_self(p, key)]:
                del self._props[candidate]


class MemoryAclStore:
    """In-memory `AclStore` sidecar keyed by normalized decoded paths."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._acls: dict[str, str] = {}

    async def get_acl(self, path: CollectionPath | ResourcePath | str) -> str | None:
        """Return serialized ACL JSON for `path`, or `None` if using the default ACL."""
        key = normalize_path(path)
        async with self._lock:
            return self._acls.get(key)

    async def get_acls_batch(
        self, paths: Sequence[CollectionPath | ResourcePath | str]
    ) -> dict[str, str]:
        """Return serialized ACL JSON keyed by normalized path (omitting defaults)."""
        keys = list(dict.fromkeys(normalize_path(p) for p in paths))
        if not keys:
            return {}
        async with self._lock:
            return {k: self._acls[k] for k in keys if k in self._acls}

    async def set_acl(
        self, path: CollectionPath | ResourcePath | str, acl_json: str
    ) -> None:
        """Persist serialized ACL JSON for `path`."""
        key = normalize_path(path)
        async with self._lock:
            self._acls[key] = acl_json

    async def delete_acl(
        self,
        path: CollectionPath | ResourcePath | str,
        *,
        recursive: bool = False,
    ) -> None:
        """Delete stored ACL on `path` (and all descendants when `recursive` is `True`)."""
        key = normalize_path(path)
        async with self._lock:
            if not recursive:
                self._acls.pop(key, None)
                return
            for candidate in [p for p in self._acls if is_descendant_or_self(p, key)]:
                del self._acls[candidate]


class MemoryLockStore:
    """In-memory WebDAV Level 2 `LockStore` sidecar with conflict checks and expiry."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._locks: dict[str, LockRecord] = {}

    def _prune_expired(self, now: float) -> None:
        for token in [
            t
            for t, rec in self._locks.items()
            if rec.expires_at is not None and rec.expires_at <= now
        ]:
            del self._locks[token]

    def _active_locks(self, now: float) -> list[LockRecord]:
        return [
            rec
            for rec in self._locks.values()
            if rec.expires_at is None or rec.expires_at > now
        ]

    async def create_lock(self, lock: NewLock) -> LockRecord:
        """Persist a new lock after expiring stale entries and checking conflicts."""
        norm_root = normalize_path(lock.lock_root)
        href = lock.lock_root_href or norm_root
        async with self._lock:
            now = time.time()
            self._prune_expired(now)
            if lock.token in self._locks:
                raise ValueError(f"Lock token already exists: {lock.token!r}")
            conflicts = tuple(
                rec
                for rec in self._locks.values()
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
            self._locks[record.token] = record
            return record

    async def get_lock(self, token: str) -> LockRecord | None:
        """Return the active lock matching `token`, or `None`."""
        async with self._lock:
            rec = self._locks.get(token)
            if rec is None:
                return None
            if rec.expires_at is not None and rec.expires_at <= time.time():
                return None
            return rec

    async def get_locks_in_scope(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return active direct and ancestor `Depth: infinity` locks covering `path`."""
        target = normalize_path(path)
        async with self._lock:
            matches = [
                rec
                for rec in self._active_locks(time.time())
                if _lock_covers_path(rec, target)
            ]
        matches.sort(key=lambda r: (r.created_at, r.token))
        return matches

    async def get_locks_in_scope_batch(
        self, paths: Sequence[CollectionPath | ResourcePath | str]
    ) -> dict[str, list[LockRecord]]:
        """Return active covering locks keyed by normalized path."""
        if not paths:
            return {}
        async with self._lock:
            active = self._active_locks(time.time())
        return match_locks_to_paths(active, paths)

    async def get_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return active locks rooted at or strictly beneath `path`."""
        target = normalize_path(path)
        async with self._lock:
            matches = [
                rec
                for rec in self._active_locks(time.time())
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
        """Restart the timeout for `token` if active and covering `target`, else `None`."""
        target_str = normalize_path(target)
        async with self._lock:
            now = time.time()
            self._prune_expired(now)
            rec = self._locks.get(token)
            if rec is None or not _lock_covers_path(rec, target_str):
                return None
            new_timeout = (
                rec.timeout_seconds if timeout_seconds is None else timeout_seconds
            )
            new_expires_at = None if new_timeout is None else now + new_timeout
            updated = LockRecord(
                token=rec.token,
                lock_root=rec.lock_root,
                lock_root_href=rec.lock_root_href,
                scope=rec.scope,
                lock_type=rec.lock_type,
                depth=rec.depth,
                owner_xml=rec.owner_xml,
                creator_user_id=rec.creator_user_id,
                timeout_seconds=new_timeout,
                expires_at=new_expires_at,
                created_at=rec.created_at,
            )
            self._locks[token] = updated
            return updated

    async def delete_lock(
        self, token: str, target: CollectionPath | ResourcePath | str
    ) -> bool:
        """Delete `token` if active and covering `target`, returning `True` if removed."""
        target_str = normalize_path(target)
        async with self._lock:
            self._prune_expired(time.time())
            rec = self._locks.get(token)
            if rec is None or not _lock_covers_path(rec, target_str):
                return False
            del self._locks[token]
            return True

    async def delete_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> int:
        """Atomically delete all locks rooted at or beneath `path`, returning count removed."""
        target = normalize_path(path)
        async with self._lock:
            victims = [
                t
                for t, rec in self._locks.items()
                if is_descendant_or_self(rec.lock_root, target)
            ]
            for token in victims:
                del self._locks[token]
            return len(victims)


@dataclass
class _SyncEntry:
    token_id: int
    deleted: bool
    changed_at: datetime


@dataclass
class _CollectionSyncState:
    counter: int = 0
    min_sync_token: int = 0
    entries: dict[ResourcePath, _SyncEntry] = field(default_factory=dict)


class MemorySyncStore:
    """In-memory metadata-free RFC 6578 `SyncStore` sidecar with tombstone pruning."""

    def __init__(
        self,
        *,
        tombstone_max_age: timedelta | None = DEFAULT_TOMBSTONE_MAX_AGE,
        tombstone_max_per_collection: int | None = DEFAULT_TOMBSTONE_MAX_PER_COLLECTION,
    ) -> None:
        validate_tombstone_retention(tombstone_max_age, tombstone_max_per_collection)
        self._max_age = tombstone_max_age
        self._max_per_collection = tombstone_max_per_collection
        self._lock = asyncio.Lock()
        self._collections: dict[str, _CollectionSyncState] = {}

    def _prune_tombstones(self, state: _CollectionSyncState, now: datetime) -> None:
        entries = state.entries
        tombstones = [e for e in entries.values() if e.deleted]
        if not tombstones:
            return
        cutoffs: list[int] = []
        if self._max_age is not None:
            cutoff_dt = now - self._max_age
            expired = [e.token_id for e in tombstones if e.changed_at < cutoff_dt]
            if expired:
                cutoffs.append(max(expired))
        if (
            self._max_per_collection is not None
            and len(tombstones) > self._max_per_collection
        ):
            ordered = sorted((e.token_id for e in tombstones), reverse=True)
            cutoffs.append(ordered[self._max_per_collection])
        if not cutoffs:
            return
        prune_up_to = max(cutoffs)
        for path in [
            p for p, e in entries.items() if e.deleted and e.token_id <= prune_up_to
        ]:
            del entries[path]
        state.min_sync_token = max(state.min_sync_token, prune_up_to)

    def _paginate(
        self,
        coll_str: str,
        rows: list[tuple[int, ResourcePath, bool]],
        curr_token_str: str,
        limit: int | None,
        min_sync_token: int,
    ) -> SyncDelta:
        rows.sort(key=lambda item: (item[0], item[1].canonical))
        has_more = False
        page_token = curr_token_str
        selected = rows
        if limit is not None and limit > 0 and len(rows) > limit:
            selected = rows[:limit]
            next_tid = rows[limit][0]
            if next_tid <= min_sync_token:
                raise SyncLimitError(
                    f"Cannot truncate sync for {coll_str!r} to {limit} "
                    "results below pruned sync history"
                )
            has_more = True
            page_token = SyncToken.for_collection(
                coll_str, max(selected[-1][0], min_sync_token)
            ).uri
        changed = [path for _tid, path, deleted in selected if not deleted]
        deleted = [path for _tid, path, deleted in selected if deleted]
        return SyncDelta(
            sync_token=page_token,
            changed_paths=changed,
            deleted_paths=deleted,
            has_more=has_more,
        )

    async def init_collection(self, collection: CollectionPath) -> str:
        """Idempotently initialize sync state for `collection` and return its token URI."""
        coll_str = collection.canonical
        async with self._lock:
            state = self._collections.setdefault(coll_str, _CollectionSyncState())
            return SyncToken.for_collection(coll_str, state.counter).uri

    async def get_sync_token(self, collection: CollectionPath) -> str | None:
        """Return the latest sync token URI for `collection`, or `None` if uninitialized."""
        async with self._lock:
            state = self._collections.get(collection.canonical)
            if state is None:
                return None
            return SyncToken.for_collection(collection.canonical, state.counter).uri

    async def get_sync_changes(
        self,
        collection: CollectionPath,
        sync_token: str | None = None,
        limit: int | None = None,
    ) -> SyncDelta:
        """Return changed and deleted paths since `sync_token` (`None` for initial sync)."""
        coll_str = collection.canonical
        async with self._lock:
            state = self._collections.get(coll_str)
            curr_counter = state.counter if state is not None else 0
            min_token = state.min_sync_token if state is not None else 0
            curr_token_str = SyncToken.for_collection(coll_str, curr_counter).uri
            if sync_token is None or not sync_token.strip():
                rows = [
                    (entry.token_id, path, False)
                    for path, entry in (state.entries.items() if state else ())
                    if not entry.deleted
                ]
                return self._paginate(coll_str, rows, curr_token_str, limit, min_token)
            if state is None:
                raise InvalidSyncTokenError(
                    f"Invalid sync token {sync_token!r} for non-existent collection {coll_str!r}"
                )
            seq = SyncToken.parse_for_collection(sync_token.strip(), coll_str)
            if seq is None or seq < min_token or seq > curr_counter:
                raise InvalidSyncTokenError(
                    f"Invalid sync token {sync_token!r} for collection {coll_str!r}"
                )
            rows = [
                (entry.token_id, path, entry.deleted)
                for path, entry in state.entries.items()
                if entry.token_id > seq
            ]
            return self._paginate(coll_str, rows, curr_token_str, limit, 0)

    async def record_change(
        self,
        collection: CollectionPath,
        path: ResourcePath,
        *,
        deleted: bool,
    ) -> str:
        """Record an upsert (`deleted=False`) or tombstone (`deleted=True`)."""
        coll_str = collection.canonical
        now = datetime.now(UTC)
        async with self._lock:
            state = self._collections.setdefault(coll_str, _CollectionSyncState())
            state.counter += 1
            state.entries[path] = _SyncEntry(
                token_id=state.counter,
                deleted=deleted,
                changed_at=now,
            )
            if deleted:
                self._prune_tombstones(state, now)
            return SyncToken.for_collection(coll_str, state.counter).uri

    async def delete_collection_sync(self, collection: CollectionPath) -> None:
        """Remove sync state and tombstones for `collection` and all descendants."""
        target = collection.canonical
        async with self._lock:
            for key in [
                c for c in self._collections if is_descendant_or_self(c, target)
            ]:
                del self._collections[key]
