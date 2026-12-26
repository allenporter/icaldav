"""Atomic filesystem commit and undo-log rollback for `FilesystemStore` transactions."""

from __future__ import annotations

import asyncio
import codecs
import contextlib
import hashlib
import os
import tempfile
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from icaldav.store.filesystem_state import (
    StoreState,
    ensure_meta_dirs,
    fsync_dir,
    validate_storage_path,
    write_state_atomic,
)


def _path_depth(canonical: str) -> int:
    return 0 if canonical == "/" else canonical.count("/")


@dataclass
class FsTx:
    """Per-task ambient transaction state holding working metadata and staged files."""

    state: StoreState
    write: bool
    owner_task: asyncio.Task[Any] | None
    closed: bool = False
    dirty: bool = False
    staged_writes: dict[str, Path] = field(default_factory=dict)
    all_temp_files: list[Path] = field(default_factory=list)


def cleanup_temp_files(paths: list[Path]) -> None:
    """Best-effort removal of staged temporary files."""
    for tmp_path in paths:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)


def _cleanup_backup_dir(backup_dir: Path, backed_up: list[tuple[Path, Path]]) -> None:
    for _orig, bak in backed_up:
        with contextlib.suppress(OSError):
            bak.unlink(missing_ok=True)
    with contextlib.suppress(OSError):
        backup_dir.rmdir()


def _create_dir_chain(
    root: Path,
    target: Path,
    created_dirs_done: list[Path],
    touched_dirs: set[Path],
) -> None:
    """Create `target` and any missing intermediate directories beneath `root`."""
    missing: list[Path] = []
    cur = target
    while cur != root and not cur.exists():
        if cur.is_symlink():
            raise PermissionError(f"Refusing to traverse symlink: {cur}")
        missing.append(cur)
        cur = cur.parent
    for directory in reversed(missing):
        directory.mkdir()
        created_dirs_done.append(directory)
        touched_dirs.add(directory.parent)


def _rollback_fs_changes(
    placed_files: list[Path],
    created_dirs_done: list[Path],
    removed_dirs_done: list[Path],
    backed_up: list[tuple[Path, Path]],
    touched_dirs: set[Path],
) -> None:
    """Undo applied filesystem mutations in strict reverse dependency order."""
    # File<->dir replacements require unlinking new files and removing new dirs
    # before recreating removed dirs and restoring backed-up files.
    for target in reversed(placed_files):
        with contextlib.suppress(OSError):
            target.unlink(missing_ok=True)
    for directory in sorted(
        created_dirs_done, key=lambda p: len(p.parts), reverse=True
    ):
        with contextlib.suppress(OSError):
            directory.rmdir()
    for directory in sorted(removed_dirs_done, key=lambda p: len(p.parts)):
        with contextlib.suppress(OSError):
            directory.mkdir(exist_ok=True)
    for orig, bak in reversed(backed_up):
        with contextlib.suppress(OSError):
            if bak.exists():
                os.replace(bak, orig)
    for directory in touched_dirs:
        fsync_dir(directory)


def _backup_files(
    root: Path,
    backup_dir: Path,
    files_to_backup: list[str],
    backed_up: list[tuple[Path, Path]],
    touched_dirs: set[Path],
) -> None:
    for idx, res_str in enumerate(files_to_backup):
        orig = validate_storage_path(root, res_str)
        if not orig.exists():
            continue
        if not orig.is_file():
            raise IsADirectoryError(f"Expected file at {orig}")
        bak = backup_dir / f"backup_{idx}"
        os.replace(orig, bak)
        backed_up.append((orig, bak))
        touched_dirs.add(orig.parent)


def _remove_deleted_dirs(
    root: Path,
    removed_dirs: list[str],
    removed_dirs_done: list[Path],
    touched_dirs: set[Path],
) -> None:
    for coll_str in removed_dirs:
        directory = validate_storage_path(root, coll_str)
        if directory.exists():
            directory.rmdir()
            removed_dirs_done.append(directory)
            touched_dirs.add(directory.parent)


def _create_added_dirs(
    root: Path,
    created_dirs: list[str],
    created_dirs_done: list[Path],
    touched_dirs: set[Path],
) -> None:
    for coll_str in created_dirs:
        directory = validate_storage_path(root, coll_str)
        if not directory.exists():
            _create_dir_chain(root, directory, created_dirs_done, touched_dirs)


def _place_staged_files(
    root: Path,
    active_writes: dict[str, Path],
    created_dirs_done: list[Path],
    placed_files: list[Path],
    touched_dirs: set[Path],
) -> None:
    for res_str, tmp_path in sorted(active_writes.items()):
        target = validate_storage_path(root, res_str)
        if target.exists():
            raise FileExistsError(
                f"Refusing to overwrite untracked filesystem entry: {res_str}"
            )
        if not target.parent.exists():
            _create_dir_chain(root, target.parent, created_dirs_done, touched_dirs)
        os.replace(tmp_path, target)
        placed_files.append(target)
        touched_dirs.add(target.parent)


def commit_fs_transaction(
    root: Path,
    base_state: StoreState,
    new_state: StoreState,
    staged_writes: dict[str, Path],
) -> None:
    """Synchronously apply the diff `(base_state -> new_state)` and write `state.json`.

    Runs with zero `await` points so `asyncio.CancelledError` cannot interrupt
    commit mid-flight. Any OS error rolls back all applied filesystem mutations
    using an explicit undo log before re-raising.
    """
    _meta_dir, _state_path, _tmp_dir, backup_dir = ensure_meta_dirs(root)
    old_res = set(base_state.resources)
    new_res = set(new_state.resources)
    active_writes = {
        path: tmp for path, tmp in staged_writes.items() if path in new_res
    }
    files_to_backup = sorted((old_res - new_res) | (set(active_writes) & old_res))

    old_colls = {c for c in base_state.collections if c != "/"}
    new_colls = {c for c in new_state.collections if c != "/"}
    removed_dirs = sorted(old_colls - new_colls, key=_path_depth, reverse=True)
    created_dirs = sorted(new_colls - old_colls, key=_path_depth)

    backed_up: list[tuple[Path, Path]] = []
    removed_dirs_done: list[Path] = []
    created_dirs_done: list[Path] = []
    placed_files: list[Path] = []
    touched_dirs: set[Path] = set()
    committed = False

    try:
        _backup_files(root, backup_dir, files_to_backup, backed_up, touched_dirs)
        _remove_deleted_dirs(root, removed_dirs, removed_dirs_done, touched_dirs)
        _create_added_dirs(root, created_dirs, created_dirs_done, touched_dirs)
        _place_staged_files(
            root, active_writes, created_dirs_done, placed_files, touched_dirs
        )
        for directory in touched_dirs:
            fsync_dir(directory)
        write_state_atomic(root, new_state)
        committed = True
    except BaseException:
        _rollback_fs_changes(
            placed_files,
            created_dirs_done,
            removed_dirs_done,
            backed_up,
            touched_dirs,
        )
        raise
    finally:
        _cleanup_backup_dir(backup_dir, backed_up if committed else [])


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        written += os.write(fd, view[written:])


def _decode_utf8_chunk(
    decoder: codecs.IncrementalDecoder, chunk: bytes, *, final: bool
) -> None:
    try:
        decoder.decode(chunk, final=final)
    except UnicodeDecodeError as err:
        raise ValueError("Resource body must be valid UTF-8") from err


async def _stream_chunks_to_fd(
    stream: AsyncIterator[bytes],
    fd: int,
    *,
    decoder: codecs.IncrementalDecoder | None,
    expected_length: int | None,
) -> tuple[int, str]:
    hasher = hashlib.sha256()
    total = 0
    async for chunk in stream:
        if not chunk:
            continue
        total += len(chunk)
        if expected_length is not None and total > expected_length:
            raise ValueError(f"Upload exceeded expected_length={expected_length} bytes")
        if decoder is not None:
            _decode_utf8_chunk(decoder, chunk, final=False)
        hasher.update(chunk)
        _write_all(fd, chunk)
    if decoder is not None:
        _decode_utf8_chunk(decoder, b"", final=True)
    if expected_length is not None and total != expected_length:
        raise ValueError(
            f"Upload length mismatch: received {total} bytes, expected {expected_length}"
        )
    os.fsync(fd)
    return total, hasher.hexdigest()


async def stage_stream_to_temp(
    stream: AsyncIterator[bytes],
    tmp_dir: Path,
    *,
    expected_length: int | None,
    validate_utf8: bool,
) -> tuple[Path, int, str, str]:
    """Stream bytes directly to an fsynced temp file, returning `(path, len, sha256, etag)`."""
    if expected_length is not None and expected_length < 0:
        raise ValueError(
            f"expected_length must be non-negative or None, got {expected_length}"
        )
    decoder = codecs.getincrementaldecoder("utf-8")("strict") if validate_utf8 else None
    fd, tmp_name = tempfile.mkstemp(prefix=".upload-", suffix=".tmp", dir=tmp_dir)
    tmp_path = Path(tmp_name)
    ok = False
    try:
        try:
            total, digest = await _stream_chunks_to_fd(
                stream, fd, decoder=decoder, expected_length=expected_length
            )
        finally:
            os.close(fd)
        ok = True
        return tmp_path, total, digest, f'"{digest[:32]}"'
    finally:
        if not ok:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
