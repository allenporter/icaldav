"""Pure in-memory implementation of the streaming `WebDavStore` protocol."""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import AsyncGenerator, AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime

from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    ResourceMeta,
    ResourcePath,
    is_descendant_or_self,
    normalize_content_type,
    parent_collection,
    validate_byte_range,
)

_DEFAULT_CHUNK_SIZE = 256 * 1024


@dataclass(frozen=True)
class _MemoryResource:
    meta: ResourceMeta
    chunks: tuple[bytes, ...]


async def _stage_memory_stream(
    stream: AsyncIterator[bytes],
    *,
    expected_length: int | None,
    chunk_size: int,
) -> tuple[tuple[bytes, ...], int, str]:
    """Read `stream` into bounded chunks, hashing SHA-256 and checking exact length."""
    if expected_length is not None and expected_length < 0:
        raise ValueError(
            f"expected_length must be non-negative or None, got {expected_length}"
        )
    hasher = hashlib.sha256()
    chunks: list[bytes] = []
    pending = bytearray()
    total = 0
    async for raw_chunk in stream:
        if not raw_chunk:
            continue
        total += len(raw_chunk)
        if expected_length is not None and total > expected_length:
            raise ValueError(f"Upload exceeded expected_length={expected_length} bytes")
        hasher.update(raw_chunk)
        pending.extend(raw_chunk)
        while len(pending) >= chunk_size:
            chunks.append(bytes(pending[:chunk_size]))
            del pending[:chunk_size]
    if expected_length is not None and total != expected_length:
        raise ValueError(
            f"Upload length mismatch: received {total} bytes, expected {expected_length}"
        )
    if pending:
        chunks.append(bytes(pending))
    # 128-bit digest keeps ETags compact (litmus truncates complex If: headers at 199 bytes).
    return tuple(chunks), total, f'"{hasher.hexdigest()[:32]}"'


class MemoryWebDavStore:
    """Pure in-memory `WebDavStore` with streaming I/O and atomic writes."""

    def __init__(self, *, chunk_size: int = _DEFAULT_CHUNK_SIZE) -> None:
        if chunk_size <= 0:
            raise ValueError(f"chunk_size must be positive, got {chunk_size}")
        self._chunk_size = chunk_size
        self._lock = asyncio.Lock()
        now = datetime.now(UTC)
        root = CollectionPath(path="/")
        self._collections: dict[CollectionPath, CollectionMeta] = {
            root: CollectionMeta(path=root, created_at=now, last_modified=now)
        }
        self._resources: dict[ResourcePath, _MemoryResource] = {}

    async def get_resource_meta(self, path: ResourcePath) -> ResourceMeta | None:
        """Return lightweight metadata for `path`, or `None` if absent or a collection."""
        async with self._lock:
            entry = self._resources.get(path)
            return entry.meta if entry is not None else None

    async def get_collection_meta(self, path: CollectionPath) -> CollectionMeta | None:
        """Return lightweight metadata for `path`, or `None` if absent or a resource."""
        async with self._lock:
            return self._collections.get(path)

    async def list_children(
        self, collection: CollectionPath
    ) -> list[CollectionMeta | ResourceMeta]:
        """Return direct child collections and resources sorted by canonical path."""
        async with self._lock:
            if CollectionPath(path=collection.canonical) not in self._collections:
                if ResourcePath(path=collection.canonical) in self._resources:
                    raise NotADirectoryError(
                        f"Path is a resource, not a collection: {collection.canonical}"
                    )
                raise FileNotFoundError(f"Collection not found: {collection.canonical}")
            children: list[CollectionMeta | ResourceMeta] = [
                meta
                for c_path, meta in self._collections.items()
                if c_path.canonical != "/" and parent_collection(c_path) == collection
            ]
            children.extend(
                entry.meta
                for r_path, entry in self._resources.items()
                if r_path.collection_path == collection
            )
        children.sort(key=lambda item: item.path.canonical)
        return children

    async def create_collection(self, path: CollectionPath) -> CollectionMeta:
        """Create a new empty collection at `path`."""
        async with self._lock:
            if (
                path in self._collections
                or ResourcePath(path=path.canonical) in self._resources
            ):
                raise FileExistsError(f"Path already exists: {path.canonical}")
            parent = parent_collection(path)
            if parent not in self._collections:
                raise FileNotFoundError(
                    f"Parent collection does not exist: {parent.canonical}"
                )
            now = datetime.now(UTC)
            meta = CollectionMeta(path=path, created_at=now, last_modified=now)
            self._collections[path] = meta
            return meta

    async def open_read(
        self,
        path: ResourcePath,
        *,
        start: int = 0,
        end: int | None = None,
    ) -> AsyncGenerator[bytes]:
        """Stream bytes in the half-open range `[start, end)` from an immutable snapshot."""
        validate_byte_range(start, end)
        async with self._lock:
            if CollectionPath(path=path.canonical) in self._collections:
                raise IsADirectoryError(
                    f"Path is a collection, not a resource: {path.canonical}"
                )
            entry = self._resources.get(path)
            if entry is None:
                raise FileNotFoundError(f"Resource not found: {path.canonical}")
            chunks = entry.chunks
            total = entry.meta.content_length

        slice_end = total if end is None else min(end, total)
        if start >= slice_end:
            return
        offset = 0
        for chunk in chunks:
            chunk_end = offset + len(chunk)
            if chunk_end <= start:
                offset = chunk_end
                continue
            if offset >= slice_end:
                break
            lo = max(0, start - offset)
            hi = min(len(chunk), slice_end - offset)
            yield chunk[lo:hi]
            offset = chunk_end

    def _validate_write_target(self, path: ResourcePath) -> None:
        if CollectionPath(path=path.canonical) in self._collections:
            raise IsADirectoryError(
                f"Cannot write resource over collection: {path.canonical}"
            )
        if path.collection_path not in self._collections:
            raise FileNotFoundError(
                f"Parent collection does not exist: {path.collection_path.canonical}"
            )

    async def write_resource(
        self,
        path: ResourcePath,
        stream: AsyncIterator[bytes],
        *,
        content_type: str,
        expected_length: int | None = None,
    ) -> ResourceMeta:
        """Atomically stage `stream` outside the lock and commit metadata + chunks."""
        normalized_type = normalize_content_type(content_type)
        async with self._lock:
            self._validate_write_target(path)

        chunks, total, etag = await _stage_memory_stream(
            stream,
            expected_length=expected_length,
            chunk_size=self._chunk_size,
        )
        now = datetime.now(UTC)
        async with self._lock:
            self._validate_write_target(path)
            existing = self._resources.get(path)
            created_at = (
                existing.meta.created_at
                if existing is not None and existing.meta.created_at is not None
                else now
            )
            last_modified = (
                existing.meta.last_modified
                if (
                    existing is not None
                    and existing.meta.etag == etag
                    and existing.meta.content_type == normalized_type
                    and existing.meta.content_length == total
                    and existing.meta.last_modified is not None
                )
                else now
            )
            meta = ResourceMeta(
                path=path,
                etag=etag,
                content_type=normalized_type,
                content_length=total,
                created_at=created_at,
                last_modified=last_modified,
            )
            self._resources[path] = _MemoryResource(meta=meta, chunks=chunks)
            return meta

    async def delete_resource(self, path: ResourcePath) -> bool:
        """Delete a resource at `path`, returning `True` if removed."""
        async with self._lock:
            if CollectionPath(path=path.canonical) in self._collections:
                raise IsADirectoryError(
                    f"Cannot delete collection as resource: {path.canonical}"
                )
            return self._resources.pop(path, None) is not None

    async def delete_collection(self, path: CollectionPath) -> bool:
        """Delete a collection and all descendant collections and resources."""
        if path.canonical == "/":
            raise ValueError("Cannot delete root collection '/'")
        async with self._lock:
            if ResourcePath(path=path.canonical) in self._resources:
                raise NotADirectoryError(
                    f"Cannot delete resource as collection: {path.canonical}"
                )
            if path not in self._collections:
                return False
            for c_path in [
                c
                for c in self._collections
                if is_descendant_or_self(c.canonical, path.canonical)
            ]:
                del self._collections[c_path]
            for r_path in [
                r
                for r in self._resources
                if is_descendant_or_self(r.canonical, path.canonical)
            ]:
                del self._resources[r_path]
            return True

    async def close(self) -> None:
        """No-op close for in-memory storage."""
