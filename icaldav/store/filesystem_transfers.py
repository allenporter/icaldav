"""Resource/collection deletion and COPY/MOVE operations for `FilesystemStore`."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

from icaldav.store.filesystem_sidecars import (
    advance_counter,
    delete_acl_in_state,
    delete_properties_in_state,
    prune_collection_tombstones,
    record_tombstone,
)
from icaldav.store.filesystem_state import (
    CollectionState,
    ResourceState,
    StoreState,
    copy_file_to_temp,
    read_utf8_file,
    validate_storage_path,
)
from icaldav.store.filesystem_tx import FsTx
from icaldav.store.sqlite_webdav import (
    extract_calendar_uid_raw,
    normalize_calendar_content_type,
)
from icaldav.store.types import CollectionKind
from icaldav.webdav.store.types import (
    PropertyTag,
    ResourcePath,
    is_descendant_or_self,
)


class _KeepExistingCreatedAt:
    pass


KEEP_EXISTING_CREATED_AT: Final = _KeepExistingCreatedAt()


def find_uid_in_state(
    state: StoreState,
    coll_str: str,
    uid: str,
    *,
    exclude_path: str | None,
) -> ResourcePath | None:
    """Return a resource path in `coll_str` matching `uid`, if any."""
    for path, res in state.resources.items():
        if res.collection_path == coll_str and res.uid == uid and path != exclude_path:
            return ResourcePath(path=path)
    return None


def ensure_uid_unique(
    state: StoreState,
    coll_str: str,
    uid: str | None,
    *,
    exclude_path: str,
) -> None:
    """Reject duplicate non-NULL UIDs within a single collection."""
    if uid is None:
        return
    conflict = find_uid_in_state(state, coll_str, uid, exclude_path=exclude_path)
    if conflict is not None:
        raise ValueError(
            f"Duplicate UID {uid!r} in collection {coll_str!r} (conflicts with {conflict.canonical})"
        )


def upsert_resource_state(
    tx: FsTx,
    res_str: str,
    coll_str: str,
    *,
    etag: str,
    uid: str | None,
    content_type: str,
    content_length: int,
    content_sha256: str,
    tmp_path: Path,
    created_at_override: datetime | None | _KeepExistingCreatedAt = (
        KEEP_EXISTING_CREATED_AT
    ),
) -> ResourceState:
    """Stage `tmp_path` and update `tx.state` resource metadata, counter, and tombstone."""
    ensure_uid_unique(tx.state, coll_str, uid, exclude_path=res_str)
    existing = tx.state.resources.get(res_str)
    now = datetime.now(UTC)
    if not isinstance(created_at_override, _KeepExistingCreatedAt):
        created_at = created_at_override
    elif existing is not None and existing.created_at is not None:
        created_at = existing.created_at
    else:
        created_at = now
    if (
        existing is not None
        and existing.etag == etag
        and existing.content_type == content_type
        and existing.content_length == content_length
        and existing.content_sha256 == content_sha256
        and existing.last_modified is not None
    ):
        last_modified = existing.last_modified
    else:
        last_modified = now
    token_id = advance_counter(tx.state, coll_str)
    record = ResourceState(
        collection_path=coll_str,
        etag=etag,
        uid=uid,
        content_type=content_type,
        content_length=content_length,
        token_id=token_id,
        content_sha256=content_sha256,
        created_at=created_at,
        last_modified=last_modified,
    )
    tx.state.resources[res_str] = record
    bucket = tx.state.tombstones.get(coll_str)
    if bucket is not None:
        bucket.pop(res_str, None)
        if not bucket:
            del tx.state.tombstones[coll_str]
    tx.staged_writes[res_str] = tmp_path
    tx.dirty = True
    return record


def delete_resource_in_tx(
    tx: FsTx,
    res_str: str,
    *,
    max_age: timedelta | None,
    max_per_collection: int | None,
    preserve_root_lock: bool,
) -> bool:
    """Delete a resource entry, clear its metadata/lock, and record a tombstone."""
    existing = tx.state.resources.pop(res_str, None)
    if existing is None:
        return False
    tx.staged_writes.pop(res_str, None)
    delete_properties_in_state(tx.state, res_str, recursive=False)
    delete_acl_in_state(tx.state, res_str, recursive=False)
    # RFC 4918 §6.1 #8: unmapping a lock-root deletes its lock (except cross-kind overwrite, §7.6).
    if not preserve_root_lock:
        for token in [
            t for t, rec in tx.state.locks.items() if rec.lock_root == res_str
        ]:
            del tx.state.locks[token]
    record_tombstone(tx.state, existing.collection_path, res_str)
    prune_collection_tombstones(
        tx.state,
        existing.collection_path,
        max_age=max_age,
        max_per_collection=max_per_collection,
    )
    tx.dirty = True
    return True


def delete_collection_in_tx(
    tx: FsTx,
    coll_str: str,
    *,
    preserve_root_lock: bool,
) -> bool:
    """Delete a collection subtree and all descendant resources, tombstones, props, ACLs, and locks."""
    victims = [c for c in tx.state.collections if is_descendant_or_self(c, coll_str)]
    if not victims:
        return False
    for path in [r for r in tx.state.resources if is_descendant_or_self(r, coll_str)]:
        del tx.state.resources[path]
        tx.staged_writes.pop(path, None)
    for c in [k for k in tx.state.tombstones if is_descendant_or_self(k, coll_str)]:
        del tx.state.tombstones[c]
    delete_properties_in_state(tx.state, coll_str, recursive=True)
    delete_acl_in_state(tx.state, coll_str, recursive=True)
    for token in [
        t
        for t, rec in tx.state.locks.items()
        if (
            is_descendant_or_self(rec.lock_root, coll_str)
            and not (preserve_root_lock and rec.lock_root == coll_str)
        )
    ]:
        del tx.state.locks[token]
    for c in victims:
        del tx.state.collections[c]
    tx.dirty = True
    return True


def _has_child_collections(state: StoreState, coll_str: str) -> bool:
    prefix = f"{coll_str}/"
    return any(c.startswith(prefix) for c in state.collections)


def _ensure_non_calendar_ancestors(state: StoreState, dst_str: str) -> None:
    parts = dst_str.lstrip("/").split("/")[:-1]
    prefix = ""
    for part in parts:
        prefix = f"{prefix}/{part}"
        col = state.collections.get(prefix)
        if col is None:
            raise FileNotFoundError(
                f"Destination parent collection does not exist: {prefix}"
            )
        if col.kind == CollectionKind.CALENDAR:
            raise PermissionError(
                f"Destination ancestor is a calendar collection: {prefix}"
            )


def _require_destination_collection_kind(
    state: StoreState, dst_coll_str: str
) -> CollectionKind:
    col = state.collections.get(dst_coll_str)
    if col is None:
        raise FileNotFoundError(
            f"Destination collection does not exist: {dst_coll_str}"
        )
    return col.kind


def _prepare_transfer_metadata(
    root: Path,
    tx: FsTx,
    src_str: str,
    src_res: ResourceState,
    dst_kind: CollectionKind,
) -> tuple[str | None, str]:
    """Return `(uid, content_type)` normalized for the destination collection kind."""
    if dst_kind == CollectionKind.COLLECTION:
        return None, src_res.content_type
    uid = src_res.uid
    if uid is None:
        try:
            text = read_utf8_file(resolve_source_path(root, tx, src_str))
        except UnicodeDecodeError as err:
            raise ValueError("Resource body must be valid UTF-8") from err
        uid = extract_calendar_uid_raw(text)
    src_col = tx.state.collections.get(src_res.collection_path)
    content_type = (
        normalize_calendar_content_type(src_res.content_type, dst_kind)
        if src_col is not None and src_col.kind == CollectionKind.COLLECTION
        else src_res.content_type
    )
    return uid, content_type


def resolve_source_path(root: Path, tx: FsTx, res_str: str) -> Path:
    """Return the staged temp file path for `res_str` if modified in `tx`, else its disk path."""
    staged = tx.staged_writes.get(res_str)
    if staged is not None:
        return staged
    return validate_storage_path(root, res_str)


def _restore_metadata(
    state: StoreState,
    dst_str: str,
    src_props: dict[PropertyTag, str],
    src_acl: str | None,
) -> None:
    if src_props:
        state.properties[dst_str] = dict(src_props)
    if src_acl is not None:
        state.acls[dst_str] = src_acl


def _validate_resource_transfer(
    tx: FsTx,
    src_str: str,
    dst_str: str,
    dst_coll_str: str,
    overwrite: bool,
) -> tuple[ResourceState, CollectionKind | None, bool]:
    for candidate in (src_str, dst_str):
        if candidate == "/" or candidate in tx.state.collections:
            raise IsADirectoryError(f"Path is a collection: {candidate}")
    src_res = tx.state.resources.get(src_str)
    if src_res is None:
        raise FileNotFoundError(f"Source resource not found: {src_str}")
    if src_str == dst_str:
        if not overwrite:
            raise FileExistsError(f"Destination resource already exists: {dst_str}")
        return src_res, None, True
    dst_kind = _require_destination_collection_kind(tx.state, dst_coll_str)
    overwritten = dst_str in tx.state.resources
    if overwritten and not overwrite:
        raise FileExistsError(f"Destination resource already exists: {dst_str}")
    return src_res, dst_kind, overwritten


def copy_resource_in_tx(
    root: Path,
    tmp_dir: Path,
    tx: FsTx,
    src_str: str,
    dst_str: str,
    dst_coll_str: str,
    overwrite: bool,
) -> bool:
    """Copy a resource file and its dead properties (resetting destination ACL)."""
    src_res, dst_kind, overwritten = _validate_resource_transfer(
        tx, src_str, dst_str, dst_coll_str, overwrite
    )
    if src_str == dst_str or dst_kind is None:
        return True
    dst_uid, dst_content_type = _prepare_transfer_metadata(
        root, tx, src_str, src_res, dst_kind
    )
    ensure_uid_unique(tx.state, dst_coll_str, dst_uid, exclude_path=dst_str)
    tmp_path, size, sha256 = copy_file_to_temp(
        resolve_source_path(root, tx, src_str), tmp_dir
    )
    tx.all_temp_files.append(tmp_path)
    upsert_resource_state(
        tx,
        dst_str,
        dst_coll_str,
        etag=src_res.etag,
        uid=dst_uid,
        content_type=dst_content_type,
        content_length=size,
        content_sha256=sha256,
        tmp_path=tmp_path,
    )
    delete_properties_in_state(tx.state, dst_str, recursive=False)
    src_props = tx.state.properties.get(src_str)
    if src_props:
        tx.state.properties[dst_str] = dict(src_props)
    # RFC 3744 §7.4: COPY destination gets fresh default ACL.
    delete_acl_in_state(tx.state, dst_str, recursive=False)
    return overwritten


def move_resource_in_tx(
    root: Path,
    tmp_dir: Path,
    tx: FsTx,
    src_str: str,
    dst_str: str,
    dst_coll_str: str,
    overwrite: bool,
    *,
    max_age: timedelta | None,
    max_per_collection: int | None,
) -> bool:
    """Move a resource file preserving source `created_at`, dead properties, and ACL."""
    src_res, dst_kind, overwritten = _validate_resource_transfer(
        tx, src_str, dst_str, dst_coll_str, overwrite
    )
    if src_str == dst_str or dst_kind is None:
        return True
    # Validate UTF-8 and UID uniqueness before deleting source.
    dst_uid, dst_content_type = _prepare_transfer_metadata(
        root, tx, src_str, src_res, dst_kind
    )
    ensure_uid_unique(
        tx.state,
        dst_coll_str,
        dst_uid,
        exclude_path=src_str if src_res.collection_path == dst_coll_str else dst_str,
    )
    src_props = dict(tx.state.properties.get(src_str, {}))
    src_acl = tx.state.acls.get(src_str)
    tmp_path, size, sha256 = copy_file_to_temp(
        resolve_source_path(root, tx, src_str), tmp_dir
    )
    tx.all_temp_files.append(tmp_path)

    # Clear shadowed destination tombstone before deleting source so same-collection
    # moves at max_per_collection do not needlessly advance min_sync_token.
    dst_tombs = tx.state.tombstones.get(dst_coll_str)
    if dst_tombs is not None:
        dst_tombs.pop(dst_str, None)
        if not dst_tombs:
            del tx.state.tombstones[dst_coll_str]

    delete_resource_in_tx(
        tx,
        src_str,
        max_age=max_age,
        max_per_collection=max_per_collection,
        preserve_root_lock=False,
    )
    delete_acl_in_state(tx.state, dst_str, recursive=False)
    delete_properties_in_state(tx.state, dst_str, recursive=False)
    upsert_resource_state(
        tx,
        dst_str,
        dst_coll_str,
        etag=src_res.etag,
        uid=dst_uid,
        content_type=dst_content_type,
        content_length=size,
        content_sha256=sha256,
        tmp_path=tmp_path,
        created_at_override=src_res.created_at,
    )
    _restore_metadata(tx.state, dst_str, src_props, src_acl)
    return overwritten


def _clear_overwritten_collection_dest(
    tx: FsTx,
    dst_str: str,
    src_kind: CollectionKind,
    dst_kind: CollectionKind,
    incoming_dst_paths: set[str],
    *,
    max_age: timedelta | None,
    max_per_collection: int | None,
) -> None:
    old_paths = sorted(
        p for p, r in tx.state.resources.items() if r.collection_path == dst_str
    )
    for path in old_paths:
        delete_properties_in_state(tx.state, path, recursive=False)
        delete_acl_in_state(tx.state, path, recursive=False)
        del tx.state.resources[path]
        tx.staged_writes.pop(path, None)
    delete_properties_in_state(tx.state, dst_str, recursive=False)
    delete_acl_in_state(tx.state, dst_str, recursive=False)
    prefix = f"{dst_str}/"
    for token in [
        t for t, rec in tx.state.locks.items() if rec.lock_root.startswith(prefix)
    ]:
        del tx.state.locks[token]

    existing = tx.state.collections[dst_str]
    updated = replace(existing, kind=src_kind, last_modified=datetime.now(UTC))
    if src_kind == CollectionKind.COLLECTION:
        tx.state.tombstones.pop(dst_str, None)
        if dst_kind == CollectionKind.CALENDAR:
            # Advance counter past prior calendar tokens so saved tokens fail loudly.
            new_counter = existing.sync_token_counter + 1
            updated = replace(
                updated, sync_token_counter=new_counter, min_sync_token=new_counter
            )
        tx.state.collections[dst_str] = updated
        return

    tx.state.collections[dst_str] = updated
    if dst_kind == CollectionKind.CALENDAR:
        removed = [p for p in old_paths if p not in incoming_dst_paths]
        for old_path in removed:
            record_tombstone(tx.state, dst_str, old_path)
        if removed:
            prune_collection_tombstones(
                tx.state,
                dst_str,
                max_age=max_age,
                max_per_collection=max_per_collection,
            )


def _validate_collection_overwrite(
    state: StoreState,
    dst_str: str,
    overwrite: bool,
) -> CollectionState | None:
    dst_col = state.collections.get(dst_str)
    if dst_col is None:
        return None
    if not overwrite:
        raise FileExistsError(f"Destination collection already exists: {dst_str}")
    if _has_child_collections(state, dst_str):
        raise ValueError(
            f"Cannot overwrite collection with child collections: {dst_str!r}"
        )
    return dst_col


def _validate_collection_transfer(
    state: StoreState,
    src_str: str,
    dst_str: str,
    overwrite: bool,
) -> tuple[CollectionState, CollectionState | None] | None:
    if src_str in state.resources:
        raise NotADirectoryError(f"Path is a resource: {src_str}")
    if dst_str in state.resources:
        raise NotADirectoryError(f"Path is a resource: {dst_str}")
    src_col = state.collections.get(src_str)
    if src_col is None:
        raise FileNotFoundError(f"Source collection not found: {src_str}")
    if src_str == dst_str:
        if not overwrite:
            raise FileExistsError(f"Destination collection already exists: {dst_str}")
        return None
    if _has_child_collections(state, src_str):
        raise ValueError(
            f"Cannot copy or move collection with child collections: {src_str!r}"
        )
    _ensure_non_calendar_ancestors(state, dst_str)
    return src_col, _validate_collection_overwrite(state, dst_str, overwrite)


def _snapshot_transfer_members(
    state: StoreState,
    src_str: str,
    *,
    copy_members: bool,
    is_move: bool,
) -> list[tuple[str, ResourceState, dict[PropertyTag, str], str | None]]:
    if not copy_members:
        return []
    return [
        (
            path,
            state.resources[path],
            dict(state.properties.get(path, {})),
            state.acls.get(path) if is_move else None,
        )
        for path in sorted(
            p for p, r in state.resources.items() if r.collection_path == src_str
        )
    ]


def transfer_collection_in_tx(
    root: Path,
    tmp_dir: Path,
    tx: FsTx,
    src_str: str,
    dst_str: str,
    *,
    copy_members: bool,
    overwrite: bool,
    is_move: bool,
    max_age: timedelta | None,
    max_per_collection: int | None,
) -> bool:
    """Copy or move a validated leaf collection inside `tx`."""
    validated = _validate_collection_transfer(tx.state, src_str, dst_str, overwrite)
    if validated is None:
        return True
    src_col, dst_col = validated
    overwritten = dst_col is not None
    src_props = dict(tx.state.properties.get(src_str, {}))
    src_acl = tx.state.acls.get(src_str) if is_move else None
    members = _snapshot_transfer_members(
        tx.state, src_str, copy_members=copy_members, is_move=is_move
    )
    incoming_dst_paths = {
        f"{dst_str}/{ResourcePath(path=path).filename}" for path, _, _, _ in members
    }

    if dst_col is None:
        now = datetime.now(UTC)
        tx.state.collections[dst_str] = CollectionState(
            kind=src_col.kind,
            sync_token_counter=0,
            min_sync_token=0,
            created_at=src_col.created_at if is_move else now,
            last_modified=now,
        )
    else:
        _clear_overwritten_collection_dest(
            tx,
            dst_str,
            src_col.kind,
            dst_col.kind,
            incoming_dst_paths,
            max_age=max_age,
            max_per_collection=max_per_collection,
        )

    _restore_metadata(tx.state, dst_str, src_props, src_acl)
    for src_path, res_state, props, acl in members:
        dst_res_path = f"{dst_str}/{ResourcePath(path=src_path).filename}"
        tmp_path, size, sha256 = copy_file_to_temp(
            resolve_source_path(root, tx, src_path), tmp_dir
        )
        tx.all_temp_files.append(tmp_path)
        upsert_resource_state(
            tx,
            dst_res_path,
            dst_str,
            etag=res_state.etag,
            uid=res_state.uid,
            content_type=res_state.content_type,
            content_length=size,
            content_sha256=sha256,
            tmp_path=tmp_path,
            created_at_override=(
                res_state.created_at if is_move else KEEP_EXISTING_CREATED_AT
            ),
        )
        _restore_metadata(tx.state, dst_res_path, props, acl)

    if is_move:
        delete_collection_in_tx(tx, src_str, preserve_root_lock=False)
    tx.dirty = True
    return overwritten
