"""Atomic filesystem commit and undo-log rollback for `FilesystemStore` transactions."""

from __future__ import annotations

import codecs
import contextlib
import hashlib
import os
import tempfile
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path

from icaldav.store.filesystem_state import (
    ensure_meta_dirs,
    fsync_dir,
    validate_storage_path,
)


def _path_depth(canonical: str) -> int:
    return 0 if canonical == "/" else canonical.count("/")


@dataclass
class FsUndoLog:
    """Undo log captured by `apply_fs_diff` so a subsequent SQLite COMMIT failure can roll back."""

    backup_dir: Path
    placed_files: list[Path] = field(default_factory=list)
    created_dirs_done: list[Path] = field(default_factory=list)
    removed_dirs_done: list[Path] = field(default_factory=list)
    backed_up: list[tuple[Path, Path]] = field(default_factory=list)
    touched_dirs: set[Path] = field(default_factory=set)


@dataclass
class FsTxState:
    """Per-transaction staged file writes and pre-transaction path snapshot."""

    old_res: set[str]
    old_colls: set[str]
    staged_writes: dict[str, Path] = field(default_factory=dict)
    all_temp_files: list[Path] = field(default_factory=list)
    undo_log: FsUndoLog | None = None


def cleanup_temp_files(paths: list[Path]) -> None:
    """Best-effort removal of staged temporary files."""
    for tmp_path in paths:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)


def cleanup_backup_dir(undo: FsUndoLog) -> None:
    """Remove backed-up pre-commit files after SQLite COMMIT succeeds."""
    for _orig, bak in undo.backed_up:
        with contextlib.suppress(OSError):
            bak.unlink(missing_ok=True)
    with contextlib.suppress(OSError):
        undo.backup_dir.rmdir()


def rollback_fs_changes(undo: FsUndoLog) -> None:
    """Undo applied filesystem mutations in strict reverse dependency order."""
    # File<->dir replacements require unlinking new files and removing new dirs
    # before recreating removed dirs and restoring backed-up files.
    for target in reversed(undo.placed_files):
        with contextlib.suppress(OSError):
            target.unlink(missing_ok=True)
    for directory in sorted(
        undo.created_dirs_done, key=lambda p: len(p.parts), reverse=True
    ):
        with contextlib.suppress(OSError):
            directory.rmdir()
    for directory in sorted(undo.removed_dirs_done, key=lambda p: len(p.parts)):
        with contextlib.suppress(OSError):
            directory.mkdir(exist_ok=True)
    for orig, bak in reversed(undo.backed_up):
        with contextlib.suppress(OSError):
            if bak.exists():
                os.replace(bak, orig)
    for directory in undo.touched_dirs:
        fsync_dir(directory)
    with contextlib.suppress(OSError):
        undo.backup_dir.rmdir()


def _create_dir_chain(root: Path, target: Path, undo: FsUndoLog) -> None:
    missing: list[Path] = []
    cur = target
    while cur != root and not cur.exists():
        if cur.is_symlink():
            raise PermissionError(f"Refusing to traverse symlink: {cur}")
        missing.append(cur)
        cur = cur.parent
    for directory in reversed(missing):
        directory.mkdir()
        undo.created_dirs_done.append(directory)
        undo.touched_dirs.add(directory.parent)


def _backup_files(root: Path, files_to_backup: list[str], undo: FsUndoLog) -> None:
    for idx, res_str in enumerate(files_to_backup):
        orig = validate_storage_path(root, res_str)
        if not orig.exists():
            continue
        if not orig.is_file():
            raise IsADirectoryError(f"Expected file at {orig}")
        bak = undo.backup_dir / f"backup_{idx}"
        os.replace(orig, bak)
        undo.backed_up.append((orig, bak))
        undo.touched_dirs.add(orig.parent)


def _remove_deleted_dirs(root: Path, removed_dirs: list[str], undo: FsUndoLog) -> None:
    for coll_str in removed_dirs:
        directory = validate_storage_path(root, coll_str)
        if directory.exists():
            directory.rmdir()
            undo.removed_dirs_done.append(directory)
            undo.touched_dirs.add(directory.parent)


def _create_added_dirs(root: Path, created_dirs: list[str], undo: FsUndoLog) -> None:
    for coll_str in created_dirs:
        directory = validate_storage_path(root, coll_str)
        if not directory.exists():
            _create_dir_chain(root, directory, undo)


def _place_staged_files(
    root: Path, active_writes: dict[str, Path], undo: FsUndoLog
) -> None:
    for res_str, tmp_path in sorted(active_writes.items()):
        target = validate_storage_path(root, res_str)
        if target.exists():
            raise FileExistsError(
                f"Refusing to overwrite untracked filesystem entry: {res_str}"
            )
        if not target.parent.exists():
            _create_dir_chain(root, target.parent, undo)
        os.replace(tmp_path, target)
        undo.placed_files.append(target)
        undo.touched_dirs.add(target.parent)


def apply_fs_diff(
    root: Path,
    old_res: set[str],
    new_res: set[str],
    old_colls: set[str],
    new_colls: set[str],
    staged_writes: dict[str, Path],
) -> FsUndoLog:
    """Synchronously apply the filesystem diff `(old -> new)` and return an undo log.

    Runs with zero `await` points so `asyncio.CancelledError` cannot interrupt
    application mid-flight. Any OS error immediately rolls back applied mutations
    before re-raising.
    """
    _meta_dir, _db_path, _tmp_dir, backup_dir = ensure_meta_dirs(root)
    active_writes = {
        path: tmp for path, tmp in staged_writes.items() if path in new_res
    }
    files_to_backup = sorted((old_res - new_res) | (set(active_writes) & old_res))
    removed_dirs = sorted(old_colls - new_colls, key=_path_depth, reverse=True)
    created_dirs = sorted(new_colls - old_colls, key=_path_depth)

    tx_backup_dir = Path(tempfile.mkdtemp(prefix=".tx-", dir=backup_dir))
    undo = FsUndoLog(backup_dir=tx_backup_dir)
    try:
        _backup_files(root, files_to_backup, undo)
        _remove_deleted_dirs(root, removed_dirs, undo)
        _create_added_dirs(root, created_dirs, undo)
        _place_staged_files(root, active_writes, undo)
        for directory in undo.touched_dirs:
            fsync_dir(directory)
    except BaseException:
        rollback_fs_changes(undo)
        raise
    return undo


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
