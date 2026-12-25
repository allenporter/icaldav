"""Ergonomics test proving a minimal virtual-FS backend implements WebDavStore cleanly."""

from __future__ import annotations

import ast
import contextlib
import hashlib
from collections.abc import AsyncGenerator, AsyncIterator
from pathlib import Path

import pytest

from icaldav.webdav.protocol import Depth, LockScope
from icaldav.webdav.store.memory_sidecars import (
    MemoryAclStore,
    MemoryPropertyStore,
    MemorySyncStore,
)
from icaldav.webdav.store.protocols import (
    AclStore,
    LockStore,
    PropertyStore,
    SyncStore,
    WebDavStore,
)
from icaldav.webdav.store.sqlite_sidecars import SQLiteLockStore
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    NewLock,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
    normalize_content_type,
    validate_byte_range,
)


class MinimalVirtualFsStore:
    """Compact virtual-FS backend using only WebDavStore (no ical or sidecar boilerplate)."""

    def __init__(self) -> None:
        self._folders: set[CollectionPath] = {CollectionPath(path="/")}
        self._files: dict[ResourcePath, tuple[ResourceMeta, bytes]] = {}

    async def get_resource_meta(self, path: ResourcePath) -> ResourceMeta | None:
        entry = self._files.get(path)
        return entry[0] if entry is not None else None

    async def get_collection_meta(self, path: CollectionPath) -> CollectionMeta | None:
        return CollectionMeta(path=path) if path in self._folders else None

    async def list_children(
        self, collection: CollectionPath
    ) -> list[CollectionMeta | ResourceMeta]:
        if collection not in self._folders:
            raise FileNotFoundError(collection.canonical)
        items: list[CollectionMeta | ResourceMeta] = [
            CollectionMeta(path=c)
            for c in self._folders
            if c.canonical != "/"
            and (c.canonical.rsplit("/", 1)[0] or "/") == collection.canonical
        ]
        items.extend(
            meta
            for p, (meta, _body) in self._files.items()
            if p.collection_path == collection
        )
        items.sort(key=lambda item: item.path.canonical)
        return items

    async def create_collection(self, path: CollectionPath) -> CollectionMeta:
        if path in self._folders or ResourcePath(path=path.canonical) in self._files:
            raise FileExistsError(path.canonical)
        parent = CollectionPath(path=path.canonical.rsplit("/", 1)[0] or "/")
        if parent not in self._folders:
            raise FileNotFoundError(parent.canonical)
        self._folders.add(path)
        return CollectionMeta(path=path)

    async def open_read(
        self, path: ResourcePath, *, start: int = 0, end: int | None = None
    ) -> AsyncGenerator[bytes]:
        validate_byte_range(start, end)
        if CollectionPath(path=path.canonical) in self._folders:
            raise IsADirectoryError(path.canonical)
        entry = self._files.get(path)
        if entry is None:
            raise FileNotFoundError(path.canonical)
        body = entry[1]
        slice_end = len(body) if end is None else min(end, len(body))
        for offset in range(start, slice_end, 256 * 1024):
            yield body[offset : min(offset + 256 * 1024, slice_end)]

    async def write_resource(
        self,
        path: ResourcePath,
        stream: AsyncIterator[bytes],
        *,
        content_type: str,
        expected_length: int | None = None,
    ) -> ResourceMeta:
        media_type = normalize_content_type(content_type)
        if CollectionPath(path=path.canonical) in self._folders:
            raise IsADirectoryError(path.canonical)
        if path.collection_path not in self._folders:
            raise FileNotFoundError(path.collection_path.canonical)
        if expected_length is not None and expected_length < 0:
            raise ValueError("expected_length must be non-negative")
        buf = bytearray()
        async for chunk in stream:
            buf.extend(chunk)
            if expected_length is not None and len(buf) > expected_length:
                raise ValueError("upload exceeded expected_length")
        if expected_length is not None and len(buf) != expected_length:
            raise ValueError("upload length mismatch")
        raw = bytes(buf)
        meta = ResourceMeta(
            path=path,
            etag=f'"{hashlib.sha256(raw).hexdigest()}"',
            content_type=media_type,
            content_length=len(raw),
        )
        self._files[path] = (meta, raw)
        return meta

    async def delete_resource(self, path: ResourcePath) -> bool:
        if CollectionPath(path=path.canonical) in self._folders:
            raise IsADirectoryError(path.canonical)
        return self._files.pop(path, None) is not None

    async def delete_collection(self, path: CollectionPath) -> bool:
        if path.canonical == "/":
            raise ValueError("cannot delete root")
        if path not in self._folders:
            return False
        prefix = f"{path.canonical}/"
        self._folders = {
            c for c in self._folders if c != path and not c.canonical.startswith(prefix)
        }
        self._files = {
            p: v for p, v in self._files.items() if not p.canonical.startswith(prefix)
        }
        return True

    async def close(self) -> None:
        return None


def test_minimal_virtual_fs_has_zero_ical_imports() -> None:
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    assert not any(
        mod == "ical" or mod.startswith(("ical.", "icaldav.store", "icaldav.engine"))
        for mod in imported
    )


async def test_minimal_virtual_fs_multi_mb_streaming_range_and_sidecars(
    tmp_path: Path,
) -> None:
    store = MinimalVirtualFsStore()
    assert isinstance(store, WebDavStore)
    props: PropertyStore = MemoryPropertyStore()
    acls: AclStore = MemoryAclStore()
    sync: SyncStore = MemorySyncStore()
    locks: LockStore = SQLiteLockStore(tmp_path / "locks.db")
    try:
        notes = CollectionPath.parse("/notes")
        note = ResourcePath.parse("/notes/sketch.note")
        await store.create_collection(notes)
        t0 = await sync.init_collection(notes)

        block = bytes(range(256)) * 1024  # 256 KiB
        payload_size = 4 * 1024 * 1024  # 4 MiB

        async def _upload() -> AsyncIterator[bytes]:
            for _ in range(payload_size // len(block)):
                yield block

        meta = await store.write_resource(
            note,
            _upload(),
            content_type="application/octet-stream",
            expected_length=payload_size,
        )
        assert meta.content_length == payload_size
        assert await store.get_resource_meta(note) == meta

        start = 1024 * 1024 + 17
        end = start + 65536
        out = bytearray()
        async with contextlib.aclosing(
            store.open_read(note, start=start, end=end)
        ) as it:
            async for chunk in it:
                out.extend(chunk)
        expected = (block * 16)[start:end]
        assert bytes(out) == expected

        tag = PropertyTag("http://supernote.local/ns", "page-count")
        await props.set_properties(note, {tag: "12"})
        await acls.set_acl(notes, "[]")
        lock = await locks.create_lock(
            NewLock("urn:uuid:note-1", note, LockScope.EXCLUSIVE, Depth.ZERO, 300)
        )
        await sync.record_change(notes, note, deleted=False)

        delta = await sync.get_sync_changes(notes, sync_token=t0)
        assert delta.changed_paths == [note]
        assert await props.get_properties(note) == {tag: "12"}
        assert await acls.get_acl(notes) == "[]"
        assert await locks.get_lock(lock.token) == lock

        # Aborted overwrite preserves the existing 4 MiB resource.
        async def _aborted() -> AsyncIterator[bytes]:
            yield b"oops"
            raise RuntimeError("network drop")

        with pytest.raises(RuntimeError, match="network drop"):
            await store.write_resource(
                note, _aborted(), content_type="application/octet-stream"
            )
        assert await store.get_resource_meta(note) == meta
    finally:
        await locks.close()
        await store.close()
