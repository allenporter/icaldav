"""Contract tests for WebDavStore, streaming/Range I/O, and capability sidecars."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, AsyncIterator

import pytest

from icaldav.webdav.protocol import Depth, LockScope
from icaldav.webdav.store.memory import MemoryWebDavStore
from icaldav.webdav.store.memory_sidecars import (
    MemoryAclStore,
    MemoryLockStore,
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
from icaldav.webdav.store.sqlite_base import SQLiteBase
from icaldav.webdav.store.sqlite_sidecars import (
    SQLiteAclStore,
    SQLiteLockStore,
    SQLitePropertyStore,
)
from icaldav.webdav.store.sqlite_sync_sidecar import SQLiteSyncStore
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    InvalidSyncTokenError,
    LockConflictError,
    NewLock,
    PropertyTag,
    ResourceMeta,
    ResourcePath,
    SyncLimitError,
)


async def _chunks(data: bytes, size: int = 1024) -> AsyncIterator[bytes]:
    for offset in range(0, len(data), size):
        yield data[offset : offset + size]


async def _read_all(stream: AsyncIterator[bytes]) -> bytes:
    buf = bytearray()
    async for chunk in stream:
        buf.extend(chunk)
    return bytes(buf)


@pytest.fixture
async def dav_store() -> AsyncGenerator[WebDavStore]:
    store: WebDavStore = MemoryWebDavStore(chunk_size=1024)
    try:
        yield store
    finally:
        await store.close()


@pytest.fixture(params=["memory", "sqlite_mem", "sqlite_shared"])
async def sidecars(
    request: pytest.FixtureRequest,
) -> AsyncGenerator[tuple[PropertyStore, AclStore, LockStore, SyncStore]]:
    if request.param == "memory":
        yield (
            MemoryPropertyStore(),
            MemoryAclStore(),
            MemoryLockStore(),
            MemorySyncStore(),
        )
        return
    if request.param == "sqlite_mem":
        props = SQLitePropertyStore(":memory:")
        acls = SQLiteAclStore(":memory:")
        locks = SQLiteLockStore(":memory:")
        sync = SQLiteSyncStore(":memory:")
        try:
            yield props, acls, locks, sync
        finally:
            await props.close()
            await acls.close()
            await locks.close()
            await sync.close()
        return
    base = SQLiteBase(":memory:")
    props = SQLitePropertyStore(base=base)
    acls = SQLiteAclStore(base=base)
    locks = SQLiteLockStore(base=base)
    sync = SQLiteSyncStore(base=base)
    try:
        yield props, acls, locks, sync
    finally:
        await props.close()
        await acls.close()
        await locks.close()
        await sync.close()
        await base.close()


@pytest.fixture(params=["memory", "sqlite"])
async def sync_store(request: pytest.FixtureRequest) -> AsyncGenerator[SyncStore]:
    if request.param == "memory":
        yield MemorySyncStore(tombstone_max_per_collection=1)
        return
    store = SQLiteSyncStore(":memory:", tombstone_max_per_collection=1)
    try:
        yield store
    finally:
        await store.close()


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("/docs/a#b.txt", "/docs/a#b.txt"),
        ("/docs/a?b=1.txt", "/docs/a?b=1.txt"),
        ("/docs/100%25.txt", "/docs/100%.txt"),
        ("/work/my%20event.ics", "/work/my event.ics"),
        ("docs/sub/", "/docs/sub"),
        ("https://example.com/dav/my%20file.txt?v=1#top", "/dav/my file.txt"),
    ],
)
def test_resource_path_parse_preserves_special_chars_and_handles_urls(
    raw: str, expected: str
) -> None:
    assert ResourcePath.parse(raw).canonical == expected


async def test_root_invariants(dav_store: WebDavStore) -> None:
    assert isinstance(dav_store, WebDavStore)
    root = CollectionPath.parse("/")
    root_res = ResourcePath.parse("/")
    assert await dav_store.get_collection_meta(root) is not None
    assert await dav_store.get_resource_meta(root_res) is None
    assert await dav_store.list_children(root) == []

    with pytest.raises(FileExistsError):
        await dav_store.create_collection(root)
    with pytest.raises(IsADirectoryError):
        await dav_store.write_resource(
            root_res, _chunks(b"x"), content_type="text/plain"
        )
    with pytest.raises(IsADirectoryError):
        await dav_store.delete_resource(root_res)
    with pytest.raises(ValueError, match="root"):
        await dav_store.delete_collection(root)


async def test_collection_crud_and_sorted_children(dav_store: WebDavStore) -> None:
    docs = CollectionPath.parse("/docs")
    nested = CollectionPath.parse("/docs/sub")
    missing_parent = CollectionPath.parse("/missing/sub")

    with pytest.raises(FileNotFoundError):
        await dav_store.create_collection(missing_parent)
    with pytest.raises(FileNotFoundError):
        await dav_store.list_children(docs)

    meta = await dav_store.create_collection(docs)
    assert isinstance(meta, CollectionMeta)
    assert meta.path == docs
    assert meta.href == "/docs"
    with pytest.raises(FileExistsError):
        await dav_store.create_collection(docs)

    await dav_store.create_collection(nested)
    await dav_store.write_resource(
        ResourcePath.parse("/docs/z.txt"), _chunks(b"z"), content_type="text/plain"
    )
    await dav_store.write_resource(
        ResourcePath.parse("/docs/a.txt"), _chunks(b"a"), content_type="text/plain"
    )
    await dav_store.write_resource(
        ResourcePath.parse("/docs/sub/deep.txt"),
        _chunks(b"deep"),
        content_type="text/plain",
    )
    await dav_store.create_collection(CollectionPath.parse("/docs2"))
    await dav_store.write_resource(
        ResourcePath.parse("/docs2/sib.txt"), _chunks(b"s"), content_type="text/plain"
    )

    children = await dav_store.list_children(docs)
    assert [c.path.canonical for c in children] == [
        "/docs/a.txt",
        "/docs/sub",
        "/docs/z.txt",
    ]
    assert isinstance(children[0], ResourceMeta)
    assert isinstance(children[1], CollectionMeta)

    with pytest.raises(NotADirectoryError):
        await dav_store.list_children(CollectionPath.parse("/docs/a.txt"))
    with pytest.raises(IsADirectoryError):
        await dav_store.delete_resource(ResourcePath.parse("/docs/sub"))
    with pytest.raises(NotADirectoryError):
        await dav_store.delete_collection(CollectionPath.parse("/docs/a.txt"))

    assert await dav_store.delete_collection(docs) is True
    assert await dav_store.delete_collection(docs) is False
    assert await dav_store.get_collection_meta(nested) is None
    assert await dav_store.get_resource_meta(ResourcePath.parse("/docs/a.txt")) is None
    assert (
        await dav_store.get_resource_meta(ResourcePath.parse("/docs2/sib.txt"))
        is not None
    )


@pytest.mark.parametrize(
    ("start", "end", "expected_slice"),
    [
        (0, None, slice(0, None)),
        (0, 500, slice(0, 500)),
        (1020, 2050, slice(1020, 2050)),
        (500, 500, slice(500, 500)),
        (4000, 9999, slice(4000, None)),
        (9999, None, slice(9999, None)),
    ],
)
async def test_streaming_write_and_range_reads(
    dav_store: WebDavStore,
    start: int,
    end: int | None,
    expected_slice: slice,
) -> None:
    payload = bytes(range(256)) * 20  # 5120 bytes spanning 5 chunks + spool rollover
    target = ResourcePath.parse("/blob.bin")
    meta = await dav_store.write_resource(
        target,
        _chunks(payload, size=333),
        content_type="application/octet-stream",
        expected_length=len(payload),
    )
    assert meta.content_length == len(payload)
    assert meta.content_type == "application/octet-stream"
    assert meta.etag.startswith('"') and meta.etag.endswith('"')
    assert await dav_store.get_resource_meta(target) == meta

    got = await _read_all(dav_store.open_read(target, start=start, end=end))
    assert got == payload[expected_slice]


@pytest.mark.parametrize(("start", "end"), [(-1, 10), (10, 5)])
async def test_open_read_rejects_invalid_range(
    dav_store: WebDavStore, start: int, end: int
) -> None:
    target = ResourcePath.parse("/data.txt")
    await dav_store.write_resource(target, _chunks(b"hello"), content_type="text/plain")
    with pytest.raises(ValueError):
        await _read_all(dav_store.open_read(target, start=start, end=end))


async def test_open_read_missing_and_directory_errors(dav_store: WebDavStore) -> None:
    await dav_store.create_collection(CollectionPath.parse("/dir"))
    with pytest.raises(FileNotFoundError):
        await _read_all(dav_store.open_read(ResourcePath.parse("/missing.bin")))
    with pytest.raises(IsADirectoryError):
        await _read_all(dav_store.open_read(ResourcePath.parse("/dir")))


async def test_write_resource_atomic_discard_on_abort_and_length_mismatch(
    dav_store: WebDavStore,
) -> None:
    target = ResourcePath.parse("/file.bin")
    original = await dav_store.write_resource(
        target, _chunks(b"original-content"), content_type="application/octet-stream"
    )

    async def _aborting() -> AsyncIterator[bytes]:
        yield b"partial-1"
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        await dav_store.write_resource(
            target, _aborting(), content_type="application/octet-stream"
        )
    assert await dav_store.get_resource_meta(target) == original
    assert await _read_all(dav_store.open_read(target)) == b"original-content"

    # Overflow stops immediately before consuming trailing chunks.
    consumed = 0

    async def _too_long() -> AsyncIterator[bytes]:
        nonlocal consumed
        for part in (b"1234", b"5678", b"NEVER"):
            consumed += 1
            yield part

    with pytest.raises(ValueError, match="exceeded"):
        await dav_store.write_resource(
            target,
            _too_long(),
            content_type="application/octet-stream",
            expected_length=5,
        )
    assert consumed == 2

    with pytest.raises(ValueError, match="mismatch"):
        await dav_store.write_resource(
            target,
            _chunks(b"123"),
            content_type="application/octet-stream",
            expected_length=10,
        )
    assert await _read_all(dav_store.open_read(target)) == b"original-content"


@pytest.mark.parametrize(
    "bad_type", ["", "  \t ", "text/plain\r\n", "text/plain\n", "a\x00b"]
)
async def test_write_resource_rejects_invalid_content_type(
    dav_store: WebDavStore, bad_type: str
) -> None:
    with pytest.raises(ValueError, match="Content-Type"):
        await dav_store.write_resource(
            ResourcePath.parse("/bad.txt"), _chunks(b"x"), content_type=bad_type
        )


async def test_write_resource_zero_byte_lws_and_missing_parent(
    dav_store: WebDavStore,
) -> None:
    meta = await dav_store.write_resource(
        ResourcePath.parse("/empty.bin"),
        _chunks(b""),
        content_type=" \ttext/plain\t ",
        expected_length=0,
    )
    assert meta.content_length == 0
    assert meta.content_type == "text/plain"
    assert await _read_all(dav_store.open_read(meta.path)) == b""

    same = await dav_store.write_resource(
        meta.path, _chunks(b""), content_type="text/plain"
    )
    assert same.last_modified == meta.last_modified
    updated = await dav_store.write_resource(
        meta.path, _chunks(b"non-empty"), content_type="text/plain"
    )
    assert updated.created_at == meta.created_at
    assert updated.etag != meta.etag

    with pytest.raises(ValueError, match="expected_length"):
        await dav_store.write_resource(
            ResourcePath.parse("/bad.txt"),
            _chunks(b"x"),
            content_type="text/plain",
            expected_length=-1,
        )
    with pytest.raises(FileNotFoundError):
        await dav_store.write_resource(
            ResourcePath.parse("/nope/file.txt"),
            _chunks(b"x"),
            content_type="text/plain",
        )


async def test_write_resource_cancelled_discards_new_file(
    dav_store: WebDavStore,
) -> None:
    target = ResourcePath.parse("/cancelled.bin")

    async def _cancel_mid_stream() -> AsyncIterator[bytes]:
        yield b"abc"
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await dav_store.write_resource(
            target, _cancel_mid_stream(), content_type="application/octet-stream"
        )
    assert await dav_store.get_resource_meta(target) is None


async def test_open_read_survives_concurrent_overwrite_and_delete(
    dav_store: WebDavStore,
) -> None:
    payload_v1 = b"A" * 3000
    payload_v2 = b"B" * 3000
    target = ResourcePath.parse("/shared.bin")
    await dav_store.write_resource(
        target, _chunks(payload_v1, size=500), content_type="application/octet-stream"
    )

    stream = dav_store.open_read(target)
    first = await anext(stream)
    await dav_store.write_resource(
        target, _chunks(payload_v2, size=500), content_type="application/octet-stream"
    )
    rest = b"".join([chunk async for chunk in stream])
    assert first + rest == payload_v1

    # Pin across delete lets reader finish before blob reclamation.
    stream2 = dav_store.open_read(target)
    first2 = await anext(stream2)
    assert await dav_store.delete_resource(target) is True
    rest2 = b"".join([chunk async for chunk in stream2])
    assert first2 + rest2 == payload_v2


async def test_sqlite_sidecar_shared_tx_and_reopen_safety() -> None:
    base = SQLiteBase(":memory:")
    props = SQLitePropertyStore(base=base)
    tag = PropertyTag("http://example.com/ns", "k")
    path = CollectionPath.parse("/c")
    try:
        with pytest.raises(RuntimeError, match="initialize"):
            async with base.transaction(write=False):
                await props.get_properties(path)

        with pytest.raises(RuntimeError, match="rollback"):
            async with base.transaction(write=True):
                await props.set_properties(path, {tag: "v"})
                raise RuntimeError("rollback")

        assert await props.get_properties(path) == {}
        await props.set_properties(path, {tag: "persisted"})
        assert await props.get_properties(path) == {tag: "persisted"}
        await base.close()
        # Closing and reusing :memory: recreates an empty DB; sidecar re-initializes cleanly.
        assert await props.get_properties(path) == {}
    finally:
        await base.close()


async def test_property_and_acl_sidecars(
    sidecars: tuple[PropertyStore, AclStore, LockStore, SyncStore],
) -> None:
    props, acls, _locks, _sync = sidecars
    tag = PropertyTag("http://example.com/ns", "color")
    root = CollectionPath.parse("/")
    coll = CollectionPath.parse("/docs")
    item = ResourcePath.parse("/docs/a#b.txt")
    sibling = ResourcePath.parse("/docs2/c.txt")

    await props.set_properties(root, {tag: "root"})
    await props.set_properties(coll, {tag: "blue"})
    await props.set_properties(item, {tag: "green"})
    await props.set_properties(sibling, {tag: "red"})
    assert await props.get_properties(item) == {tag: "green"}
    await props.set_properties(item, {}, [tag])
    assert await props.get_properties(item) == {}
    await props.set_properties(item, {tag: "green"})
    await props.delete_properties(coll, recursive=True)
    assert await props.get_properties(root) == {tag: "root"}
    assert await props.get_properties(item) == {}
    assert await props.get_properties(sibling) == {tag: "red"}

    await acls.set_acl(root, '[{"root":true}]')
    await acls.set_acl(coll, '[{"coll":true}]')
    await acls.set_acl(item, '[{"item":true}]')
    await acls.set_acl(sibling, '[{"sib":true}]')
    await acls.delete_acl(coll, recursive=True)
    assert await acls.get_acl(root) == '[{"root":true}]'
    assert await acls.get_acl(item) is None
    assert await acls.get_acl(sibling) == '[{"sib":true}]'


async def test_sqlite_sidecar_empty_batch_skips_initialization() -> None:
    base = SQLiteBase(":memory:")
    props = SQLitePropertyStore(base=base)
    acls = SQLiteAclStore(base=base)
    locks = SQLiteLockStore(base=base)
    try:
        async with base.transaction(write=False):
            assert await props.get_properties_batch([]) == {}
            assert await acls.get_acls_batch([]) == {}
            assert await locks.get_locks_in_scope_batch([]) == {}
    finally:
        await base.close()


async def test_sidecar_batch_reads_normalization_omissions_and_isolation(
    sidecars: tuple[PropertyStore, AclStore, LockStore, SyncStore],
) -> None:
    props, acls, locks, _sync = sidecars
    tag = PropertyTag("http://example.com/ns", "color")
    root = CollectionPath.parse("/")
    docs = CollectionPath.parse("/docs")
    item = ResourcePath.parse("/docs/a.txt")
    empty_res = ResourcePath.parse("/docs/empty.txt")

    assert await props.get_properties_batch([]) == {}
    assert await acls.get_acls_batch([]) == {}
    assert await locks.get_locks_in_scope_batch([]) == {}

    await props.set_properties(docs, {tag: "blue"})
    await props.set_properties(item, {tag: "green"})
    batch_props = await props.get_properties_batch([docs, "/docs/", item, empty_res])
    assert batch_props == {"/docs": {tag: "blue"}, "/docs/a.txt": {tag: "green"}}
    batch_props["/docs"][tag] = "mutated"
    assert await props.get_properties(docs) == {tag: "blue"}

    await acls.set_acl(docs, "[]")
    await acls.set_acl(item, "")
    assert await acls.get_acls_batch([docs, "/docs/", item, empty_res]) == {
        "/docs": "[]",
        "/docs/a.txt": "",
    }

    await locks.create_lock(
        NewLock("urn:uuid:1-root-inf", "/", LockScope.SHARED, Depth.INFINITY, 60)
    )
    await locks.create_lock(
        NewLock("urn:uuid:2-docs-d0", "/docs", LockScope.SHARED, Depth.ZERO, 60)
    )
    await locks.create_lock(
        NewLock("urn:uuid:3-item-d0", "/docs/a.txt", LockScope.SHARED, Depth.ZERO, 60)
    )
    await locks.create_lock(
        NewLock("urn:uuid:expired", "/docs/a.txt", LockScope.SHARED, Depth.ZERO, -1)
    )
    batch_locks = await locks.get_locks_in_scope_batch(
        [root, docs, "/docs/", item, empty_res]
    )
    assert [lk.token for lk in batch_locks["/"]] == ["urn:uuid:1-root-inf"]
    assert [lk.token for lk in batch_locks["/docs"]] == [
        "urn:uuid:1-root-inf",
        "urn:uuid:2-docs-d0",
    ]
    assert [lk.token for lk in batch_locks["/docs/a.txt"]] == [
        "urn:uuid:1-root-inf",
        "urn:uuid:3-item-d0",
    ]
    assert [lk.token for lk in batch_locks["/docs/empty.txt"]] == [
        "urn:uuid:1-root-inf"
    ]


async def test_sidecar_batch_reads_across_chunk_boundary(
    sidecars: tuple[PropertyStore, AclStore, LockStore, SyncStore],
) -> None:
    props, acls, locks, _sync = sidecars
    tag = PropertyTag("http://example.com/ns", "k")
    paths = [f"/bulk/item-{i:04d}.txt" for i in range(950)]
    sampled = (paths[0], paths[899], paths[900], paths[949])
    for idx, p in enumerate(sampled):
        await props.set_properties(p, {tag: str(idx)})
        await acls.set_acl(p, f'[{{"i":{idx}}}]')
    await locks.create_lock(
        NewLock("urn:uuid:bulk-inf", "/bulk", LockScope.SHARED, Depth.INFINITY, 60)
    )
    await locks.create_lock(
        NewLock("urn:uuid:bulk-last", paths[949], LockScope.SHARED, Depth.ZERO, 60)
    )

    got_props = await props.get_properties_batch(paths)
    assert got_props == {p: {tag: str(idx)} for idx, p in enumerate(sampled)}
    got_acls = await acls.get_acls_batch(paths)
    assert got_acls == {p: f'[{{"i":{idx}}}]' for idx, p in enumerate(sampled)}
    got_locks = await locks.get_locks_in_scope_batch(paths)
    assert len(got_locks) == 950
    assert [lk.token for lk in got_locks[paths[0]]] == ["urn:uuid:bulk-inf"]
    assert [lk.token for lk in got_locks[paths[949]]] == [
        "urn:uuid:bulk-inf",
        "urn:uuid:bulk-last",
    ]


async def test_lock_sidecar_conflict_refresh_and_bulk_delete(
    sidecars: tuple[PropertyStore, AclStore, LockStore, SyncStore],
) -> None:
    _props, _acls, locks, _sync = sidecars
    await locks.create_lock(
        NewLock("urn:uuid:r", "/", LockScope.EXCLUSIVE, Depth.ZERO, 60)
    )
    await locks.create_lock(
        NewLock("urn:uuid:a", "/docs/a.txt", LockScope.EXCLUSIVE, Depth.ZERO, 60)
    )
    await locks.create_lock(
        NewLock("urn:uuid:b", "/docs2/b.txt", LockScope.EXCLUSIVE, Depth.ZERO, 60)
    )
    with pytest.raises(ValueError, match="already exists"):
        await locks.create_lock(
            NewLock("urn:uuid:a", "/other/x", LockScope.EXCLUSIVE, Depth.ZERO, 60)
        )
    with pytest.raises(LockConflictError):
        await locks.create_lock(
            NewLock("urn:uuid:dup", "/docs", LockScope.EXCLUSIVE, Depth.INFINITY, 60)
        )
    s1 = await locks.create_lock(
        NewLock("urn:uuid:s1", "/sh/a", LockScope.SHARED, Depth.ZERO, 60)
    )
    await locks.create_lock(
        NewLock("urn:uuid:s2", "/sh/a", LockScope.SHARED, Depth.ZERO, 60)
    )
    with pytest.raises(LockConflictError):
        await locks.create_lock(
            NewLock("urn:uuid:ex", "/sh/a", LockScope.EXCLUSIVE, Depth.ZERO, 60)
        )
    assert {lk.token for lk in await locks.get_locks_in_scope("/sh/a")} == {
        s1.token,
        "urn:uuid:s2",
    }
    assert await locks.delete_lock("urn:uuid:s1", "/other") is False
    assert await locks.delete_lock("urn:uuid:s1", "/sh/a") is True

    refreshed = await locks.refresh_lock("urn:uuid:a", "/docs/a.txt", None)
    assert refreshed is not None and refreshed.timeout_seconds == 60
    assert await locks.refresh_lock("urn:uuid:a", "/other", 30) is None
    assert len(await locks.get_locks_in_subtree("/docs")) == 1
    assert await locks.delete_locks_in_subtree("/docs") == 1
    assert await locks.get_lock("urn:uuid:a") is None
    assert await locks.get_lock("urn:uuid:r") is not None
    assert await locks.get_lock("urn:uuid:b") is not None


async def test_sync_sidecar_empty_delta_pagination_and_pruning(
    sync_store: SyncStore,
) -> None:
    coll = CollectionPath.parse("/docs")
    t0 = await sync_store.init_collection(coll)
    assert await sync_store.get_sync_token(coll) == t0
    init = await sync_store.get_sync_changes(coll, sync_token=t0)
    assert init.changed_paths == [] and init.deleted_paths == []

    a = ResourcePath.parse("/docs/a.txt")
    b = ResourcePath.parse("/docs/b.txt")
    await sync_store.record_change(coll, a, deleted=False)
    await sync_store.record_change(coll, b, deleted=False)
    page1 = await sync_store.get_sync_changes(coll, sync_token=t0, limit=1)
    assert page1.has_more is True and page1.changed_paths == [a]
    page2 = await sync_store.get_sync_changes(
        coll, sync_token=page1.sync_token, limit=1
    )
    assert page2.has_more is False and page2.changed_paths == [b]

    t1 = await sync_store.record_change(coll, a, deleted=True)
    await sync_store.record_change(coll, b, deleted=True)
    with pytest.raises(InvalidSyncTokenError):
        await sync_store.get_sync_changes(coll, sync_token=t0)
    delta_after_t1 = await sync_store.get_sync_changes(coll, sync_token=t1)
    assert delta_after_t1.changed_paths == [] and delta_after_t1.deleted_paths == [b]
    fresh = await sync_store.get_sync_changes(coll, sync_token=None)
    assert fresh.changed_paths == [] and fresh.deleted_paths == []

    await sync_store.delete_collection_sync(coll)
    assert await sync_store.get_sync_token(coll) is None


async def test_sync_sidecar_limit_error_on_pruned_history(
    sync_store: SyncStore,
) -> None:
    coll = CollectionPath.parse("/c")
    await sync_store.record_change(coll, ResourcePath.parse("/c/1"), deleted=False)
    await sync_store.record_change(coll, ResourcePath.parse("/c/2"), deleted=False)
    await sync_store.record_change(coll, ResourcePath.parse("/c/3"), deleted=True)
    await sync_store.record_change(coll, ResourcePath.parse("/c/4"), deleted=True)
    with pytest.raises(SyncLimitError):
        await sync_store.get_sync_changes(coll, sync_token=None, limit=1)
