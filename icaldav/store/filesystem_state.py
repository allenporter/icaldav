"""On-disk path validation, state dataclasses, and atomic JSON persistence for `FilesystemStore`."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import stat
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from icaldav.store.types import CollectionKind
from icaldav.webdav.protocol import Depth, LockScope, LockType, is_valid_path_segment
from icaldav.webdav.store.types import LockRecord, PropertyTag, ResourcePath

META_DIR_NAME = ".icaldav"
STATE_FILE_NAME = "state.json"
TMP_DIR_NAME = "tmp"
BACKUP_DIR_NAME = "backup"
STATE_VERSION = 1


def _parse_iso_datetime(raw: object, field_name: str) -> datetime | None:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise RuntimeError(f"Invalid {field_name} in state.json: expected string")
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as err:
        raise RuntimeError(
            f"Invalid {field_name} in state.json: expected ISO-8601 datetime"
        ) from err
    return (
        parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    )


def _format_iso_datetime(value: datetime | None) -> str | None:
    if value is None:
        return None
    utc_val = (
        value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    )
    return utc_val.isoformat()


def _require_non_negative_int(raw: object, field_name: str) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise RuntimeError(
            f"Invalid {field_name} in state.json: expected non-negative int"
        )
    return raw


def _require_str(raw: object, field_name: str) -> str:
    if not isinstance(raw, str):
        raise RuntimeError(f"Invalid {field_name} in state.json: expected string")
    return raw


def _require_opt_str(raw: object, field_name: str) -> str | None:
    if raw is None:
        return None
    return _require_str(raw, field_name)


def _require_float(raw: object, field_name: str) -> float:
    if (
        isinstance(raw, bool)
        or not isinstance(raw, (int, float))
        or not math.isfinite(raw)
    ):
        raise RuntimeError(
            f"Invalid {field_name} in state.json: expected finite number"
        )
    return float(raw)


def _require_opt_float(raw: object, field_name: str) -> float | None:
    if raw is None:
        return None
    return _require_float(raw, field_name)


def _require_dict(raw: object, field_name: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise RuntimeError(f"Invalid {field_name} in state.json: expected object")
    return raw


def _reject_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise PermissionError(f"Refusing to follow symlink at {label}: {path}")


def validate_storage_path(root: Path, canonical: str) -> Path:
    """Validate canonical path segments and return the symlink-safe path beneath `root`.

    Rejects traversal, separators, control characters, the reserved `.icaldav`
    directory segment at any depth, any existing symlink along the path, and
    any resolved path escaping `root`.
    """
    if canonical == "/":
        return root
    if not canonical.startswith("/") or canonical.endswith("/"):
        raise ValueError(f"Invalid canonical storage path: {canonical!r}")
    segments = canonical[1:].split("/")
    current = root
    for seg in segments:
        if not is_valid_path_segment(seg):
            raise ValueError(f"Invalid storage path segment {seg!r} in {canonical!r}")
        if seg == META_DIR_NAME:
            raise ValueError(
                f"Path segment {META_DIR_NAME!r} is reserved for store metadata"
            )
        current = current / seg
        _reject_symlink(current, canonical)
    if not current.resolve().is_relative_to(root):
        raise PermissionError(f"Storage path escapes store root: {canonical!r}")
    return current


def meta_paths(root: Path) -> tuple[Path, Path, Path, Path]:
    """Return `(meta_dir, state_path, tmp_dir, backup_dir)` after rejecting symlinks."""
    meta_dir = root / META_DIR_NAME
    state_path = meta_dir / STATE_FILE_NAME
    tmp_dir = meta_dir / TMP_DIR_NAME
    backup_dir = meta_dir / BACKUP_DIR_NAME
    for candidate in (meta_dir, state_path, tmp_dir, backup_dir):
        _reject_symlink(candidate, str(candidate))
    return meta_dir, state_path, tmp_dir, backup_dir


def ensure_meta_dirs(root: Path) -> tuple[Path, Path, Path, Path]:
    """Ensure `.icaldav`, `tmp`, and `backup` directories exist without following symlinks."""
    _reject_symlink(root, "store root")
    meta_dir, state_path, tmp_dir, backup_dir = meta_paths(root)
    root.mkdir(parents=True, exist_ok=True)
    meta_dir.mkdir(exist_ok=True)
    tmp_dir.mkdir(exist_ok=True)
    backup_dir.mkdir(exist_ok=True)
    for candidate in (meta_dir, state_path, tmp_dir, backup_dir):
        _reject_symlink(candidate, str(candidate))
    return meta_dir, state_path, tmp_dir, backup_dir


def fsync_dir(path: Path) -> None:
    """Flush directory metadata to disk when supported by the OS."""
    if sys.platform == "win32":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return
    try:
        with contextlib.suppress(OSError):
            os.fsync(fd)
    finally:
        os.close(fd)


def write_bytes_to_temp(tmp_dir: Path, data: bytes) -> Path:
    """Write `data` to a new fsynced temp file inside `tmp_dir`."""
    fd, tmp_name = tempfile.mkstemp(prefix=".stage-", suffix=".tmp", dir=tmp_dir)
    tmp_path = Path(tmp_name)
    ok = False
    try:
        try:
            with open(fd, "wb", closefd=False) as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fd)
        finally:
            os.close(fd)
        ok = True
        return tmp_path
    finally:
        if not ok:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)


def copy_file_to_temp(src_path: Path, tmp_dir: Path) -> tuple[Path, int, str]:
    """Copy a regular file into a new fsynced temp file, returning `(tmp_path, size, sha256)`."""
    dst_fd, tmp_name = tempfile.mkstemp(prefix=".copy-", suffix=".tmp", dir=tmp_dir)
    tmp_path = Path(tmp_name)
    ok = False
    try:
        src_fd: int | None = None
        try:
            src_fd = open_regular_nofollow(src_path)
            hasher = hashlib.sha256()
            total = 0
            with (
                open(src_fd, "rb", closefd=False) as src_fh,
                open(dst_fd, "wb", closefd=False) as dst_fh,
            ):
                while chunk := src_fh.read(64 * 1024):
                    total += len(chunk)
                    hasher.update(chunk)
                    dst_fh.write(chunk)
                dst_fh.flush()
                os.fsync(dst_fd)
        finally:
            if src_fd is not None:
                os.close(src_fd)
            os.close(dst_fd)
        ok = True
        return tmp_path, total, hasher.hexdigest()
    finally:
        if not ok:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)


def open_regular_nofollow(path: Path) -> int:
    """Open `path` read-only without following a leaf symlink and verify it is a regular file."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise IsADirectoryError(f"Expected regular file at {path}")
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_utf8_file(path: Path) -> str:
    """Read a regular non-symlink file as strict UTF-8 text."""
    fd = open_regular_nofollow(path)
    try:
        with open(fd, "rb", closefd=False) as fh:
            return fh.read().decode("utf-8")
    finally:
        os.close(fd)


@dataclass(frozen=True)
class CollectionState:
    """Persisted metadata for a single collection directory."""

    kind: CollectionKind
    sync_token_counter: int = 0
    min_sync_token: int = 0
    created_at: datetime | None = None
    last_modified: datetime | None = None


@dataclass(frozen=True)
class ResourceState:
    """Persisted metadata for a single resource file (body lives on disk)."""

    collection_path: str
    etag: str
    uid: str | None
    content_type: str
    content_length: int
    token_id: int
    content_sha256: str
    created_at: datetime | None
    last_modified: datetime | None


@dataclass(frozen=True)
class TombstoneState:
    """Persisted RFC 6578 deletion tombstone for a resource path."""

    token_id: int
    deleted_at: datetime


@dataclass
class StoreState:
    """In-memory mirror of `.icaldav/state.json` (contains no resource bodies)."""

    collections: dict[str, CollectionState] = field(default_factory=dict)
    resources: dict[str, ResourceState] = field(default_factory=dict)
    tombstones: dict[str, dict[str, TombstoneState]] = field(default_factory=dict)
    properties: dict[str, dict[PropertyTag, str]] = field(default_factory=dict)
    acls: dict[str, str] = field(default_factory=dict)
    locks: dict[str, LockRecord] = field(default_factory=dict)

    def snapshot(self) -> StoreState:
        """Return an isolated copy suitable for transaction staging or savepoints."""
        return StoreState(
            collections=dict(self.collections),
            resources=dict(self.resources),
            tombstones={k: dict(v) for k, v in self.tombstones.items()},
            properties={k: dict(v) for k, v in self.properties.items()},
            acls=dict(self.acls),
            locks=dict(self.locks),
        )


def serialize_state(state: StoreState) -> dict[str, Any]:
    """Encode `StoreState` into a versioned JSON-serializable dictionary."""
    return {
        "version": STATE_VERSION,
        "collections": {
            path: {
                "kind": col.kind.value,
                "sync_token_counter": col.sync_token_counter,
                "min_sync_token": col.min_sync_token,
                "created_at": _format_iso_datetime(col.created_at),
                "last_modified": _format_iso_datetime(col.last_modified),
            }
            for path, col in sorted(state.collections.items())
        },
        "resources": {
            path: {
                "collection_path": res.collection_path,
                "etag": res.etag,
                "uid": res.uid,
                "content_type": res.content_type,
                "content_length": res.content_length,
                "token_id": res.token_id,
                "content_sha256": res.content_sha256,
                "created_at": _format_iso_datetime(res.created_at),
                "last_modified": _format_iso_datetime(res.last_modified),
            }
            for path, res in sorted(state.resources.items())
        },
        "tombstones": {
            coll: {
                res: {
                    "token_id": tomb.token_id,
                    "deleted_at": _format_iso_datetime(tomb.deleted_at),
                }
                for res, tomb in sorted(items.items())
            }
            for coll, items in sorted(state.tombstones.items())
            if items
        },
        "properties": {
            path: [
                [tag.namespace, tag.name, val]
                for tag, val in sorted(
                    props.items(), key=lambda kv: (kv[0].namespace, kv[0].name)
                )
            ]
            for path, props in sorted(state.properties.items())
            if props
        },
        "acls": dict(sorted(state.acls.items())),
        "locks": {
            token: {
                "token": lk.token,
                "lock_root": lk.lock_root,
                "lock_root_href": lk.lock_root_href,
                "scope": lk.scope,
                "lock_type": lk.lock_type,
                "depth": lk.depth,
                "owner_xml": lk.owner_xml,
                "creator_user_id": lk.creator_user_id,
                "timeout_seconds": lk.timeout_seconds,
                "expires_at": lk.expires_at,
                "created_at": lk.created_at,
            }
            for token, lk in sorted(state.locks.items())
        },
    }


def _decode_collections(raw: object, root: Path) -> dict[str, CollectionState]:
    data = _require_dict(raw, "collections")
    collections: dict[str, CollectionState] = {}
    for path, entry in data.items():
        validate_storage_path(root, path)
        item = _require_dict(entry, f"collections[{path!r}]")
        kind_raw = _require_str(item.get("kind"), f"collections[{path!r}].kind")
        try:
            kind = CollectionKind(kind_raw)
        except ValueError as err:
            raise RuntimeError(
                f"Invalid collection kind {kind_raw!r} for {path!r} in state.json"
            ) from err
        collections[path] = CollectionState(
            kind=kind,
            sync_token_counter=_require_non_negative_int(
                item.get("sync_token_counter", 0),
                f"collections[{path!r}].sync_token_counter",
            ),
            min_sync_token=_require_non_negative_int(
                item.get("min_sync_token", 0),
                f"collections[{path!r}].min_sync_token",
            ),
            created_at=_parse_iso_datetime(
                item.get("created_at"), f"collections[{path!r}].created_at"
            ),
            last_modified=_parse_iso_datetime(
                item.get("last_modified"), f"collections[{path!r}].last_modified"
            ),
        )
    return collections


def _decode_resources(raw: object, root: Path) -> dict[str, ResourceState]:
    data = _require_dict(raw, "resources")
    resources: dict[str, ResourceState] = {}
    for path, entry in data.items():
        if path == "/":
            raise RuntimeError("Invalid resource path '/' in state.json")
        validate_storage_path(root, path)
        item = _require_dict(entry, f"resources[{path!r}]")
        coll_path = _require_str(
            item.get("collection_path"), f"resources[{path!r}].collection_path"
        )
        validate_storage_path(root, coll_path)
        if ResourcePath(path=path).collection_path.canonical != coll_path:
            raise RuntimeError(
                f"Mismatched collection_path {coll_path!r} for resource {path!r} in state.json"
            )
        resources[path] = ResourceState(
            collection_path=coll_path,
            etag=_require_str(item.get("etag"), f"resources[{path!r}].etag"),
            uid=_require_opt_str(item.get("uid"), f"resources[{path!r}].uid"),
            content_type=_require_str(
                item.get("content_type"), f"resources[{path!r}].content_type"
            ),
            content_length=_require_non_negative_int(
                item.get("content_length"), f"resources[{path!r}].content_length"
            ),
            token_id=_require_non_negative_int(
                item.get("token_id"), f"resources[{path!r}].token_id"
            ),
            content_sha256=_require_str(
                item.get("content_sha256"), f"resources[{path!r}].content_sha256"
            ),
            created_at=_parse_iso_datetime(
                item.get("created_at"), f"resources[{path!r}].created_at"
            ),
            last_modified=_parse_iso_datetime(
                item.get("last_modified"), f"resources[{path!r}].last_modified"
            ),
        )
    return resources


def _decode_tombstones(raw: object) -> dict[str, dict[str, TombstoneState]]:
    data = _require_dict(raw, "tombstones")
    tombstones: dict[str, dict[str, TombstoneState]] = {}
    for coll, items_raw in data.items():
        items = _require_dict(items_raw, f"tombstones[{coll!r}]")
        decoded_items: dict[str, TombstoneState] = {}
        for res, entry in items.items():
            item = _require_dict(entry, f"tombstones[{coll!r}][{res!r}]")
            deleted_at = _parse_iso_datetime(
                item.get("deleted_at"), f"tombstones[{coll!r}][{res!r}].deleted_at"
            )
            if deleted_at is None:
                raise RuntimeError(
                    f"Missing deleted_at for tombstone {res!r} in state.json"
                )
            decoded_items[res] = TombstoneState(
                token_id=_require_non_negative_int(
                    item.get("token_id"), f"tombstones[{coll!r}][{res!r}].token_id"
                ),
                deleted_at=deleted_at,
            )
        if decoded_items:
            tombstones[coll] = decoded_items
    return tombstones


def _decode_properties(raw: object) -> dict[str, dict[PropertyTag, str]]:
    data = _require_dict(raw, "properties")
    properties: dict[str, dict[PropertyTag, str]] = {}
    for path, entries_raw in data.items():
        if not isinstance(entries_raw, list):
            raise RuntimeError(
                f"Invalid properties[{path!r}] in state.json: expected list"
            )
        bucket: dict[PropertyTag, str] = {}
        for entry in entries_raw:
            if (
                not isinstance(entry, list)
                or len(entry) != 3
                or not all(isinstance(part, str) for part in entry)
            ):
                raise RuntimeError(f"Invalid property tuple for {path!r} in state.json")
            bucket[PropertyTag(entry[0], entry[1])] = entry[2]
        if bucket:
            properties[path] = bucket
    return properties


def _validate_enum_value(
    raw: object, enum_cls: type[LockScope] | type[LockType] | type[Depth], field: str
) -> str:
    value = _require_str(raw, field)
    try:
        return enum_cls(value).value
    except ValueError as err:
        raise RuntimeError(f"Invalid {field} {value!r} in state.json") from err


def _decode_locks(raw: object) -> dict[str, LockRecord]:
    data = _require_dict(raw, "locks")
    locks: dict[str, LockRecord] = {}
    for token, entry in data.items():
        item = _require_dict(entry, f"locks[{token!r}]")
        rec_token = _require_str(item.get("token"), f"locks[{token!r}].token")
        if rec_token != token:
            raise RuntimeError(
                f"Mismatched lock token key {token!r} vs {rec_token!r} in state.json"
            )
        lock_root = _require_str(item.get("lock_root"), f"locks[{token!r}].lock_root")
        if not lock_root.startswith("/") or (
            lock_root != "/"
            and not all(is_valid_path_segment(s) for s in lock_root[1:].split("/"))
        ):
            raise RuntimeError(
                f"Invalid lock_root {lock_root!r} for {token!r} in state.json"
            )
        timeout_raw = item.get("timeout_seconds")
        timeout_val = (
            None
            if timeout_raw is None
            else _require_non_negative_int(
                timeout_raw, f"locks[{token!r}].timeout_seconds"
            )
        )
        locks[token] = LockRecord(
            token=rec_token,
            lock_root=lock_root,
            lock_root_href=_require_str(
                item.get("lock_root_href"), f"locks[{token!r}].lock_root_href"
            ),
            scope=_validate_enum_value(
                item.get("scope"), LockScope, f"locks[{token!r}].scope"
            ),
            lock_type=_validate_enum_value(
                item.get("lock_type"), LockType, f"locks[{token!r}].lock_type"
            ),
            depth=_validate_enum_value(
                item.get("depth"), Depth, f"locks[{token!r}].depth"
            ),
            owner_xml=_require_opt_str(
                item.get("owner_xml"), f"locks[{token!r}].owner_xml"
            ),
            creator_user_id=_require_opt_str(
                item.get("creator_user_id"), f"locks[{token!r}].creator_user_id"
            ),
            timeout_seconds=timeout_val,
            expires_at=_require_opt_float(
                item.get("expires_at"), f"locks[{token!r}].expires_at"
            ),
            created_at=_require_float(
                item.get("created_at"), f"locks[{token!r}].created_at"
            ),
        )
    return locks


def deserialize_state(raw: object, root: Path) -> StoreState:
    """Validate and decode a parsed JSON object into `StoreState`."""
    data = _require_dict(raw, "root")
    version = data.get("version")
    if isinstance(version, bool) or not isinstance(version, int):
        raise RuntimeError(f"Invalid state.json version: {version!r}")
    if version != STATE_VERSION:
        raise RuntimeError(
            f"Unsupported FilesystemStore state version {version} "
            f"(expected {STATE_VERSION})"
        )
    collections = _decode_collections(data.get("collections", {}), root)
    resources = _decode_resources(data.get("resources", {}), root)
    overlap = set(collections) & set(resources)
    if overlap:
        raise RuntimeError(
            f"Path(s) listed as both collection and resource in state.json: {sorted(overlap)}"
        )
    acls_raw = _require_dict(data.get("acls", {}), "acls")
    acls = {k: _require_str(v, f"acls[{k!r}]") for k, v in acls_raw.items()}
    return StoreState(
        collections=collections,
        resources=resources,
        tombstones=_decode_tombstones(data.get("tombstones", {})),
        properties=_decode_properties(data.get("properties", {})),
        acls=acls,
        locks=_decode_locks(data.get("locks", {})),
    )


def load_state(root: Path) -> StoreState:
    """Load `.icaldav/state.json` from `root`, returning an empty state if absent."""
    _reject_symlink(root, "store root")
    _meta_dir, state_path, _tmp_dir, _backup_dir = meta_paths(root)
    if not state_path.exists():
        return StoreState()
    raw_text = read_utf8_file(state_path)
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as err:
        raise RuntimeError(f"Corrupt FilesystemStore state file {state_path}") from err
    return deserialize_state(parsed, root)


def write_state_atomic(root: Path, state: StoreState) -> None:
    """Atomically write and fsync `.icaldav/state.json`."""
    meta_dir, state_path, tmp_dir, _backup_dir = ensure_meta_dirs(root)
    payload = json.dumps(serialize_state(state), indent=2).encode("utf-8")
    tmp_path = write_bytes_to_temp(tmp_dir, payload)
    replaced = False
    try:
        os.replace(tmp_path, state_path)
        replaced = True
        fsync_dir(meta_dir)
    finally:
        if not replaced:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
