"""Shared in-memory metadata sidecar and RFC 6578 sync helpers for `FilesystemStore`."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta

from icaldav.store.filesystem_state import (
    CollectionState,
    StoreState,
    TombstoneState,
)
from icaldav.store.types import CollectionKind
from icaldav.webdav.store.types import (
    CollectionPath,
    InvalidSyncTokenError,
    ResourcePath,
    SyncDelta,
    SyncLimitError,
    SyncToken,
    is_descendant_or_self,
    normalize_path,
    resolve_sync_sequence,
)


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
