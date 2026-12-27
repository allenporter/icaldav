"""On-disk path validation and symlink-safe file I/O helpers for `FilesystemStore`."""

from __future__ import annotations

import contextlib
import hashlib
import os
import stat
import sys
import tempfile
from pathlib import Path

from icaldav.webdav.protocol import is_valid_path_segment

META_DIR_NAME = ".icaldav"
INDEX_DB_NAME = "index.sqlite3"
TMP_DIR_NAME = "tmp"
BACKUP_DIR_NAME = "backup"


def reject_symlink(path: Path, label: str) -> None:
    """Raise `PermissionError` if `path` is a symlink."""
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
        reject_symlink(current, canonical)
    if not current.resolve().is_relative_to(root):
        raise PermissionError(f"Storage path escapes store root: {canonical!r}")
    return current


def ensure_meta_dirs(root: Path) -> tuple[Path, Path, Path, Path]:
    """Ensure `.icaldav`, `tmp`, and `backup` directories exist without following symlinks."""
    reject_symlink(root, "store root")
    meta_dir = root / META_DIR_NAME
    db_path = meta_dir / INDEX_DB_NAME
    tmp_dir = meta_dir / TMP_DIR_NAME
    backup_dir = meta_dir / BACKUP_DIR_NAME
    candidates = (
        meta_dir,
        db_path,
        meta_dir / f"{INDEX_DB_NAME}-wal",
        meta_dir / f"{INDEX_DB_NAME}-shm",
        meta_dir / f"{INDEX_DB_NAME}-journal",
        tmp_dir,
        backup_dir,
    )
    for candidate in candidates:
        reject_symlink(candidate, str(candidate))
    root.mkdir(parents=True, exist_ok=True)
    meta_dir.mkdir(exist_ok=True)
    tmp_dir.mkdir(exist_ok=True)
    backup_dir.mkdir(exist_ok=True)
    for candidate in candidates:
        reject_symlink(candidate, str(candidate))
    return meta_dir, db_path, tmp_dir, backup_dir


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
