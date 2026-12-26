"""In-memory metadata sidecar and RFC 6578 sync helpers for `FilesystemStore`."""

from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from icaldav.store.filesystem_state import (
    CollectionState,
    StoreState,
    TombstoneState,
)
from icaldav.store.sqlite_sync import resolve_sync_sequence
from icaldav.store.types import CollectionKind
from icaldav.webdav.protocol import Depth, LockScope
from icaldav.webdav.store.types import (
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


def get_properties_in_state(
    state: StoreState, path: CollectionPath | ResourcePath | str
) -> dict[PropertyTag, str]:
    """Return a shallow copy of custom dead properties stored on `path`."""
    return dict(state.properties.get(normalize_path(path), {}))


def get_properties_batch_in_state(
    state: StoreState, paths: Sequence[CollectionPath | ResourcePath | str]
) -> dict[str, dict[PropertyTag, str]]:
    """Return custom dead properties keyed by normalized path, omitting absent entries."""
    keys = list(dict.fromkeys(normalize_path(p) for p in paths))
    return {k: dict(state.properties[k]) for k in keys if k in state.properties}


def set_properties_in_state(
    state: StoreState,
    path: CollectionPath | ResourcePath | str,
    set_props: dict[PropertyTag, str],
    remove_props: list[PropertyTag] | None,
) -> bool:
    """Upsert `set_props` and remove `remove_props` on `path`."""
    if not set_props and not remove_props:
        return False
    key = normalize_path(path)
    bucket = state.properties.setdefault(key, {})
    bucket.update(set_props)
    if remove_props:
        for tag in remove_props:
            bucket.pop(tag, None)
    if not bucket:
        state.properties.pop(key, None)
    return True


def delete_properties_in_state(
    state: StoreState,
    path: CollectionPath | ResourcePath | str,
    *,
    recursive: bool,
) -> bool:
    """Delete dead properties on `path` (and all descendants when `recursive`)."""
    key = normalize_path(path)
    if not recursive:
        return state.properties.pop(key, None) is not None
    victims = [p for p in state.properties if is_descendant_or_self(p, key)]
    for victim in victims:
        del state.properties[victim]
    return bool(victims)


def get_acl_in_state(
    state: StoreState, path: CollectionPath | ResourcePath | str
) -> str | None:
    """Return serialized ACL JSON for `path`, or `None` if using the default ACL."""
    return state.acls.get(normalize_path(path))


def get_acls_batch_in_state(
    state: StoreState, paths: Sequence[CollectionPath | ResourcePath | str]
) -> dict[str, str]:
    """Return serialized ACL JSON keyed by normalized path, omitting defaults."""
    keys = list(dict.fromkeys(normalize_path(p) for p in paths))
    return {k: state.acls[k] for k in keys if k in state.acls}


def set_acl_in_state(
    state: StoreState, path: CollectionPath | ResourcePath | str, acl_json: str
) -> None:
    """Persist serialized ACL JSON for `path`."""
    state.acls[normalize_path(path)] = acl_json


def delete_acl_in_state(
    state: StoreState,
    path: CollectionPath | ResourcePath | str,
    *,
    recursive: bool,
) -> bool:
    """Delete stored ACL on `path` (and all descendants when `recursive`)."""
    key = normalize_path(path)
    if not recursive:
        return state.acls.pop(key, None) is not None
    victims = [p for p in state.acls if is_descendant_or_self(p, key)]
    for victim in victims:
        del state.acls[victim]
    return bool(victims)


def create_lock_in_state(state: StoreState, lock: NewLock) -> LockRecord:
    """Expire stale locks, verify scope conflicts, and store a new `LockRecord`."""
    norm_root = normalize_path(lock.lock_root)
    href = lock.lock_root_href or norm_root
    now = time.time()
    _prune_expired_locks(state, now)
    if lock.token in state.locks:
        raise ValueError(f"Lock token already exists: {lock.token!r}")
    conflicts = tuple(
        rec
        for rec in state.locks.values()
        if _locks_conflict(rec, norm_root, lock.depth, lock.scope)
    )
    if conflicts:
        raise LockConflictError(
            f"Lock conflicts with existing lock(s) covering {norm_root}",
            conflicting_locks=conflicts,
        )
    expires_at = None if lock.timeout_seconds is None else now + lock.timeout_seconds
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
    state.locks[record.token] = record
    return record


def get_lock_in_state(state: StoreState, token: str) -> LockRecord | None:
    """Return the active (unexpired) lock matching `token`, or `None`."""
    rec = state.locks.get(token)
    if rec is None or (rec.expires_at is not None and rec.expires_at <= time.time()):
        return None
    return rec


def get_locks_in_scope_in_state(
    state: StoreState, path: CollectionPath | ResourcePath | str
) -> list[LockRecord]:
    """Return active covering locks ordered by `(created_at, token)`."""
    target = normalize_path(path)
    matches = [
        rec
        for rec in _active_locks(state, time.time())
        if _lock_covers_path(rec, target)
    ]
    matches.sort(key=lambda r: (r.created_at, r.token))
    return matches


def get_locks_in_scope_batch_in_state(
    state: StoreState, paths: Sequence[CollectionPath | ResourcePath | str]
) -> dict[str, list[LockRecord]]:
    """Return active covering locks keyed by normalized path."""
    if not paths:
        return {}
    return match_locks_to_paths(_active_locks(state, time.time()), paths)


def get_locks_in_subtree_in_state(
    state: StoreState, path: CollectionPath | ResourcePath | str
) -> list[LockRecord]:
    """Return active locks rooted at or strictly beneath `path`."""
    target = normalize_path(path)
    matches = [
        rec
        for rec in _active_locks(state, time.time())
        if is_descendant_or_self(rec.lock_root, target)
    ]
    matches.sort(key=lambda r: (r.created_at, r.token))
    return matches


def refresh_lock_in_state(
    state: StoreState,
    token: str,
    target: CollectionPath | ResourcePath | str,
    timeout_seconds: int | None,
) -> tuple[LockRecord | None, bool]:
    """Restart timeout if active and covering `target`; return `(record, changed)`."""
    target_str = normalize_path(target)
    now = time.time()
    pruned = _prune_expired_locks(state, now)
    rec = state.locks.get(token)
    if rec is None or not _lock_covers_path(rec, target_str):
        return None, pruned
    new_timeout = rec.timeout_seconds if timeout_seconds is None else timeout_seconds
    new_expires_at = None if new_timeout is None else now + new_timeout
    updated = replace(rec, timeout_seconds=new_timeout, expires_at=new_expires_at)
    state.locks[token] = updated
    return updated, True


def delete_lock_in_state(
    state: StoreState,
    token: str,
    target: CollectionPath | ResourcePath | str,
) -> tuple[bool, bool]:
    """Delete `token` if active and covering `target`; return `(removed, changed)`."""
    target_str = normalize_path(target)
    pruned = _prune_expired_locks(state, time.time())
    rec = state.locks.get(token)
    if rec is None or not _lock_covers_path(rec, target_str):
        return False, pruned
    del state.locks[token]
    return True, True


def delete_locks_in_subtree_in_state(
    state: StoreState,
    path: CollectionPath | ResourcePath | str,
) -> int:
    """Delete all locks rooted at or beneath `path` (including expired entries)."""
    target = normalize_path(path)
    victims = [
        token
        for token, rec in state.locks.items()
        if is_descendant_or_self(rec.lock_root, target)
    ]
    for token in victims:
        del state.locks[token]
    return len(victims)


def advance_counter(state: StoreState, coll_str: str) -> int:
    """Increment and return `sync_token_counter` for `coll_str`."""
    existing = state.collections.get(coll_str)
    if existing is None:
        now = datetime.now(UTC)
        state.collections[coll_str] = CollectionState(
            kind=CollectionKind.COLLECTION
            if coll_str == "/"
            else CollectionKind.CALENDAR,
            sync_token_counter=1,
            min_sync_token=0,
            created_at=now,
            last_modified=now,
        )
        return 1
    new_counter = existing.sync_token_counter + 1
    state.collections[coll_str] = replace(existing, sync_token_counter=new_counter)
    return new_counter


def _tombstone_cutoff_token(
    bucket: dict[str, TombstoneState],
    max_age: timedelta | None,
    max_per_collection: int | None,
) -> int | None:
    cutoffs: list[int] = []
    if max_age is not None:
        cutoff_dt = datetime.now(UTC) - max_age
        expired = [t.token_id for t in bucket.values() if t.deleted_at < cutoff_dt]
        if expired:
            cutoffs.append(max(expired))
    if max_per_collection is not None and len(bucket) > max_per_collection:
        ordered = sorted((t.token_id for t in bucket.values()), reverse=True)
        cutoffs.append(ordered[max_per_collection])
    return max(cutoffs) if cutoffs else None


def prune_collection_tombstones(
    state: StoreState,
    coll_str: str,
    *,
    max_age: timedelta | None,
    max_per_collection: int | None,
) -> int:
    """Prune expired or excess tombstones for `coll_str` and advance `min_sync_token`."""
    bucket = state.tombstones.get(coll_str)
    if not bucket:
        return 0
    prune_up_to = _tombstone_cutoff_token(bucket, max_age, max_per_collection)
    if prune_up_to is None:
        return 0
    victims = [p for p, t in bucket.items() if t.token_id <= prune_up_to]
    for path in victims:
        del bucket[path]
    if not bucket:
        del state.tombstones[coll_str]
    col = state.collections.get(coll_str)
    if col is not None:
        state.collections[coll_str] = replace(
            col, min_sync_token=max(col.min_sync_token, prune_up_to)
        )
    return len(victims)


def record_tombstone(state: StoreState, coll_str: str, res_str: str) -> int:
    """Advance the collection counter and upsert a deletion tombstone."""
    new_counter = advance_counter(state, coll_str)
    state.tombstones.setdefault(coll_str, {})[res_str] = TombstoneState(
        token_id=new_counter, deleted_at=datetime.now(UTC)
    )
    return new_counter


def _paginate_sync_rows(
    coll_str: str,
    rows: list[tuple[int, str, bool]],
    curr_token_str: str,
    limit: int | None,
    min_sync_token: int,
) -> SyncDelta:
    rows.sort(key=lambda item: (item[0], item[1]))
    if limit is None or limit <= 0 or len(rows) <= limit:
        selected = rows
        page_token = curr_token_str
        has_more = False
    else:
        selected = rows[:limit]
        next_tid = rows[limit][0]
        if next_tid <= min_sync_token:
            raise SyncLimitError(
                f"Cannot truncate sync for {coll_str!r} to {limit} "
                "results below pruned sync history"
            )
        page_token = SyncToken.for_collection(
            coll_str, max(selected[-1][0], min_sync_token)
        ).uri
        has_more = True
    return SyncDelta(
        sync_token=page_token,
        changed_paths=[
            ResourcePath(path=path) for _tid, path, deleted in selected if not deleted
        ],
        deleted_paths=[
            ResourcePath(path=path) for _tid, path, deleted in selected if deleted
        ],
        has_more=has_more,
    )


def compute_sync_delta(
    state: StoreState,
    coll_str: str,
    sync_token: str | None,
    limit: int | None,
) -> SyncDelta:
    """Compute a metadata-free RFC 6578 `SyncDelta` without reading `.ics` files."""
    col = state.collections.get(coll_str)
    curr_counter = col.sync_token_counter if col is not None else 0
    min_sync_token = col.min_sync_token if col is not None else 0
    curr_token_str = SyncToken.for_collection(coll_str, curr_counter).uri

    if sync_token is None or not sync_token.strip():
        rows = [
            (res.token_id, path, False)
            for path, res in state.resources.items()
            if res.collection_path == coll_str
        ]
        return _paginate_sync_rows(
            coll_str, rows, curr_token_str, limit, min_sync_token
        )

    if col is None:
        raise InvalidSyncTokenError(
            f"Invalid sync token {sync_token!r} for non-existent collection {coll_str!r}"
        )
    seq = resolve_sync_sequence(coll_str, sync_token, curr_counter, min_sync_token)
    rows = [
        (res.token_id, path, False)
        for path, res in state.resources.items()
        if res.collection_path == coll_str and res.token_id > seq
    ]
    for path, tomb in state.tombstones.get(coll_str, {}).items():
        if tomb.token_id > seq and path not in state.resources:
            rows.append((tomb.token_id, path, True))
    return _paginate_sync_rows(coll_str, rows, curr_token_str, limit, 0)


def delete_collection_sync_in_state(state: StoreState, coll_str: str) -> bool:
    """Clear tombstones and advance `min_sync_token` past prior tokens for subtree."""
    changed = False
    for key in [c for c in state.tombstones if is_descendant_or_self(c, coll_str)]:
        del state.tombstones[key]
        changed = True
    for key in [c for c in state.collections if is_descendant_or_self(c, coll_str)]:
        col = state.collections[key]
        # Advance counter first so previously issued tokens (including latest) fail.
        next_counter = col.sync_token_counter + 1
        state.collections[key] = replace(
            col, sync_token_counter=next_counter, min_sync_token=next_counter
        )
        changed = True
    return changed
