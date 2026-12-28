"""Live passthrough `WebDavStore` backed directly by an existing OS directory."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import hashlib
import mimetypes
import os
import stat
import tempfile
from collections.abc import AsyncGenerator, AsyncIterator
from datetime import UTC, datetime
from pathlib import Path

from icaldav.webdav.protocol import is_valid_path_segment
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    ResourceMeta,
    ResourcePath,
    normalize_content_type,
    parent_collection,
    validate_byte_range,
)

_READ_CHUNK_SIZE = 64 * 1024
_TMP_PREFIX = ".icaldav-tmp-"


def _is_temp_artifact(name: str) -> bool:
    return name.startswith(_TMP_PREFIX)


def _reject_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise PermissionError(f"Refusing to follow symlink at {label}: {path}")


def _resolve_safe_path(root: Path, canonical: str) -> Path:
    """Validate canonical path segments and return a symlink-safe path beneath `root`."""
    if canonical == "/":
        return root
    if not canonical.startswith("/") or canonical.endswith("/"):
        raise ValueError(f"Invalid canonical storage path: {canonical!r}")
    current = root
    for seg in canonical[1:].split("/"):
        if not is_valid_path_segment(seg):
            raise ValueError(f"Invalid storage path segment {seg!r} in {canonical!r}")
        if _is_temp_artifact(seg):
            raise PermissionError(f"Reserved temporary filename: {seg!r}")
        current = current / seg
        _reject_symlink(current, canonical)
    if not current.resolve().is_relative_to(root):
        raise PermissionError(f"Storage path escapes store root: {canonical!r}")
    return current


def _lstat_or_none(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except OSError:
        return None


def _etag_from_stat(st: os.stat_result) -> str:
    raw = f"{st.st_dev}:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}".encode("ascii")
    return f'"{hashlib.sha256(raw).hexdigest()[:32]}"'


def _stat_timestamps(st: os.stat_result) -> tuple[datetime, datetime]:
    mtime = datetime.fromtimestamp(st.st_mtime, tz=UTC)
    birthtime = getattr(st, "st_birthtime", st.st_ctime)
    ctime = datetime.fromtimestamp(birthtime, tz=UTC)
    return ctime, mtime


def _guess_content_type(name: str) -> str:
    guessed, _ = mimetypes.guess_type(name)
    return guessed or "application/octet-stream"


def _stat_to_resource_meta(path: ResourcePath, st: os.stat_result) -> ResourceMeta:
    created_at, last_modified = _stat_timestamps(st)
    return ResourceMeta(
        path=path,
        etag=_etag_from_stat(st),
        content_type=_guess_content_type(path.filename),
        content_length=st.st_size,
        created_at=created_at,
        last_modified=last_modified,
    )


def _stat_to_collection_meta(
    path: CollectionPath, st: os.stat_result
) -> CollectionMeta:
    created_at, last_modified = _stat_timestamps(st)
    return CollectionMeta(
        path=path,
        created_at=created_at,
        last_modified=last_modified,
    )


def _open_regular_nofollow(path: Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as err:
        if err.errno == errno.ELOOP:
            raise PermissionError(f"Refusing to follow symlink at {path}") from err
        raise
    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            raise IsADirectoryError(f"Cannot read directory as a resource: {path}")
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Refusing to read non-regular file: {path}")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _write_all(fd: int, chunk: bytes) -> None:
    """Write every byte of `chunk` to `fd`, retrying on short writes."""
    view = memoryview(chunk)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("os.write returned 0 bytes")
        view = view[written:]


def _open_dir_nofollow(path: Path | str, *, dir_fd: int | None = None) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        return os.open(path, flags, dir_fd=dir_fd)
    except OSError as err:
        if err.errno == errno.ELOOP:
            raise PermissionError(f"Refusing to follow symlink at {path}") from err
        raise


def _remove_dir_contents_nofollow(dir_fd: int) -> None:
    """Delete all entries inside open directory `dir_fd` without following symlinks."""
    entries: list[tuple[str, int]] = []
    with os.scandir(dir_fd) as it:
        for entry in it:
            st = os.lstat(entry.name, dir_fd=dir_fd)
            entries.append((entry.name, st.st_mode))
    for name, mode in entries:
        if stat.S_ISDIR(mode):
            child_fd = _open_dir_nofollow(name, dir_fd=dir_fd)
            try:
                _remove_dir_contents_nofollow(child_fd)
            finally:
                os.close(child_fd)
            os.rmdir(name, dir_fd=dir_fd)
        else:
            os.unlink(name, dir_fd=dir_fd)


def _remove_tree_nofollow(target: Path) -> None:
    """Recursively delete a directory without following any symlinks inside it."""
    dir_fd = _open_dir_nofollow(target)
    try:
        _remove_dir_contents_nofollow(dir_fd)
    finally:
        os.close(dir_fd)
    os.rmdir(target)


def _ensure_writable_target(target: Path, canonical: str) -> None:
    """Reject overwriting a directory or non-regular file at `target`."""
    existing_st = _lstat_or_none(target)
    if existing_st is None:
        return
    if stat.S_ISDIR(existing_st.st_mode):
        raise IsADirectoryError(f"Cannot write resource over collection: {canonical}")
    if not stat.S_ISREG(existing_st.st_mode):
        raise PermissionError(f"Refusing to overwrite non-regular file: {target}")


def _scan_dir_entry(
    entry: os.DirEntry[str], prefix: str
) -> CollectionMeta | ResourceMeta | None:
    name = entry.name
    if _is_temp_artifact(name) or not is_valid_path_segment(name):
        return None
    try:
        entry_st = entry.stat(follow_symlinks=False)
    except OSError:
        return None
    child_canonical = f"{prefix}/{name}"
    if stat.S_ISDIR(entry_st.st_mode):
        return _stat_to_collection_meta(CollectionPath(path=child_canonical), entry_st)
    if stat.S_ISREG(entry_st.st_mode):
        return _stat_to_resource_meta(ResourcePath(path=child_canonical), entry_st)
    return None


def _scan_directory(
    root: Path, collection: CollectionPath
) -> list[CollectionMeta | ResourceMeta]:
    target = _resolve_safe_path(root, collection.canonical)
    st = _lstat_or_none(target)
    if st is None:
        raise FileNotFoundError(f"Collection does not exist: {collection.canonical}")
    if not stat.S_ISDIR(st.st_mode):
        raise NotADirectoryError(
            f"Path is a resource, not a collection: {collection.canonical}"
        )
    prefix = "" if collection.canonical == "/" else collection.canonical
    items: list[CollectionMeta | ResourceMeta] = []
    with os.scandir(target) as it:
        for entry in it:
            item = _scan_dir_entry(entry, prefix)
            if item is not None:
                items.append(item)
    items.sort(key=lambda item: item.path.canonical)
    return items


def _prepare_staged_write(root: Path, path: ResourcePath) -> tuple[int, Path, Path]:
    target = _resolve_safe_path(root, path.canonical)
    parent_dir = _resolve_safe_path(root, path.collection_path.canonical)
    parent_st = _lstat_or_none(parent_dir)
    if parent_st is None or not stat.S_ISDIR(parent_st.st_mode):
        raise FileNotFoundError(
            f"Parent collection does not exist: {path.collection_path.canonical}"
        )
    _ensure_writable_target(target, path.canonical)
    fd, tmp_name = tempfile.mkstemp(prefix=_TMP_PREFIX, dir=parent_dir)
    return fd, Path(tmp_name), target


def _commit_staged_write(
    root: Path, path: ResourcePath, tmp_path: Path, target: Path
) -> ResourceMeta:
    _resolve_safe_path(root, path.canonical)
    _ensure_writable_target(target, path.canonical)
    os.replace(tmp_path, target)
    return _stat_to_resource_meta(path, os.lstat(target))


async def _stream_to_fd(
    fd: int, stream: AsyncIterator[bytes], *, expected_length: int | None
) -> None:
    total = 0
    try:
        async for chunk in stream:
            if not chunk:
                continue
            total += len(chunk)
            if expected_length is not None and total > expected_length:
                raise ValueError(
                    f"Upload exceeded expected_length={expected_length} bytes"
                )
            await asyncio.to_thread(_write_all, fd, chunk)
        if expected_length is not None and total != expected_length:
            raise ValueError(
                f"Upload length mismatch: received {total} bytes, expected {expected_length}"
            )
        await asyncio.to_thread(os.fsync, fd)
    finally:
        await asyncio.to_thread(os.close, fd)


class DirectoryStore:
    """Live passthrough `WebDavStore` exposing an existing OS directory directly.

    Unlike indexed stores (`FilesystemStore` / `SQLiteStore`), `DirectoryStore`
    reads and writes `root_dir` directly with no metadata database (content
    types are inferred from filenames via `mimetypes`). Pre-existing files and
    out-of-band edits are visible immediately. Pair with standalone sidecars
    via `WebDavStorage(files=DirectoryStore(...), locks=...)` if you also want
    dead properties, locks, ACLs, or sync tokens.
    """

    def __init__(self, root_dir: str | Path, *, read_only: bool = False) -> None:
        raw_root = Path(root_dir)
        _reject_symlink(raw_root, "store root")
        if not raw_root.exists():
            raise FileNotFoundError(f"Directory does not exist: {raw_root}")
        if not raw_root.is_dir():
            raise NotADirectoryError(f"Path is not a directory: {raw_root}")
        self._root = raw_root.resolve()
        self._read_only = read_only

    @property
    def root_dir(self) -> Path:
        """Resolved root directory served by this store."""
        return self._root

    @property
    def read_only(self) -> bool:
        """Whether mutating operations are rejected with `PermissionError`."""
        return self._read_only

    def _require_writable(self) -> None:
        if self._read_only:
            raise PermissionError("DirectoryStore is read-only")

    async def get_resource_meta(self, path: ResourcePath) -> ResourceMeta | None:
        """Return lightweight metadata for `path`, or `None` if absent or a directory."""
        if path.canonical == "/":
            return None

        def _stat() -> ResourceMeta | None:
            target = _resolve_safe_path(self._root, path.canonical)
            st = _lstat_or_none(target)
            if st is None or not stat.S_ISREG(st.st_mode):
                return None
            return _stat_to_resource_meta(path, st)

        return await asyncio.to_thread(_stat)

    async def get_collection_meta(self, path: CollectionPath) -> CollectionMeta | None:
        """Return lightweight metadata for `path`, or `None` if absent or a file."""

        def _stat() -> CollectionMeta | None:
            target = _resolve_safe_path(self._root, path.canonical)
            st = _lstat_or_none(target)
            if st is None or not stat.S_ISDIR(st.st_mode):
                return None
            return _stat_to_collection_meta(path, st)

        return await asyncio.to_thread(_stat)

    async def list_children(
        self, collection: CollectionPath
    ) -> list[CollectionMeta | ResourceMeta]:
        """Return direct child directories and regular files sorted by canonical path."""
        return await asyncio.to_thread(_scan_directory, self._root, collection)

    async def create_collection(self, path: CollectionPath) -> CollectionMeta:
        """Create a new empty directory at `path`."""
        self._require_writable()
        if path.canonical == "/":
            raise FileExistsError("Root collection '/' already exists")
        parent = parent_collection(path)

        def _mkdir() -> CollectionMeta:
            target = _resolve_safe_path(self._root, path.canonical)
            parent_dir = _resolve_safe_path(self._root, parent.canonical)
            parent_st = _lstat_or_none(parent_dir)
            if parent_st is None or not stat.S_ISDIR(parent_st.st_mode):
                raise FileNotFoundError(
                    f"Parent collection does not exist: {parent.canonical}"
                )
            if _lstat_or_none(target) is not None:
                raise FileExistsError(f"Path already exists: {path.canonical}")
            os.mkdir(target)
            return _stat_to_collection_meta(path, os.lstat(target))

        return await asyncio.to_thread(_mkdir)

    async def open_read(
        self,
        path: ResourcePath,
        *,
        start: int = 0,
        end: int | None = None,
    ) -> AsyncGenerator[bytes]:
        """Stream bytes in `[start, end)` from `path` without following symlinks."""
        validate_byte_range(start, end)
        if path.canonical == "/":
            raise IsADirectoryError("Cannot read root collection '/' as a resource")

        def _open() -> int:
            target = _resolve_safe_path(self._root, path.canonical)
            return _open_regular_nofollow(target)

        fd = await asyncio.to_thread(_open)
        try:
            st = await asyncio.to_thread(os.fstat, fd)
            effective_end = st.st_size if end is None else min(end, st.st_size)
            remaining = max(0, effective_end - start)
            if remaining == 0:
                return
            await asyncio.to_thread(os.lseek, fd, start, os.SEEK_SET)
            while remaining > 0:
                to_read = min(_READ_CHUNK_SIZE, remaining)
                chunk = await asyncio.to_thread(os.read, fd, to_read)
                if not chunk:
                    break
                remaining -= len(chunk)
                yield chunk
        finally:
            await asyncio.to_thread(os.close, fd)

    async def write_resource(
        self,
        path: ResourcePath,
        stream: AsyncIterator[bytes],
        *,
        content_type: str,
        expected_length: int | None = None,
    ) -> ResourceMeta:
        """Atomically stream and commit `stream` to `path` via a temp file and `os.replace`."""
        self._require_writable()
        normalize_content_type(content_type)
        if expected_length is not None and expected_length < 0:
            raise ValueError(
                f"expected_length must be non-negative or None, got {expected_length}"
            )
        if path.canonical == "/":
            raise IsADirectoryError("Cannot write resource over collection: /")

        fd, tmp_path, target = await asyncio.to_thread(
            _prepare_staged_write, self._root, path
        )
        committed = False
        try:
            await _stream_to_fd(fd, stream, expected_length=expected_length)
            meta = await asyncio.to_thread(
                _commit_staged_write, self._root, path, tmp_path, target
            )
            committed = True
            return meta
        finally:
            if not committed:
                with contextlib.suppress(OSError):
                    await asyncio.to_thread(tmp_path.unlink, missing_ok=True)

    async def delete_resource(self, path: ResourcePath) -> bool:
        """Delete a regular file at `path`, returning `True` if removed or `False` if absent."""
        self._require_writable()
        if path.canonical == "/":
            raise IsADirectoryError("Cannot delete root collection '/' as a resource")

        def _unlink() -> bool:
            target = _resolve_safe_path(self._root, path.canonical)
            st = _lstat_or_none(target)
            if st is None:
                return False
            if stat.S_ISDIR(st.st_mode):
                raise IsADirectoryError(
                    f"Cannot delete collection as a resource: {path.canonical}"
                )
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError(f"Refusing to delete non-regular file: {target}")
            try:
                os.unlink(target)
            except FileNotFoundError:
                return False
            return True

        return await asyncio.to_thread(_unlink)

    async def delete_collection(self, path: CollectionPath) -> bool:
        """Recursively delete a directory at `path` without following symlinks."""
        self._require_writable()
        if path.canonical == "/":
            raise ValueError("Cannot delete root collection '/'")

        def _rmdir() -> bool:
            target = _resolve_safe_path(self._root, path.canonical)
            st = _lstat_or_none(target)
            if st is None:
                return False
            if not stat.S_ISDIR(st.st_mode):
                raise NotADirectoryError(
                    f"Cannot delete resource as a collection: {path.canonical}"
                )
            _remove_tree_nofollow(target)
            return True

        return await asyncio.to_thread(_rmdir)

    async def close(self) -> None:
        """No-op shutdown hook satisfying `WebDavStore`."""
