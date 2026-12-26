"""Unit tests for WebDAV/CalDAV async post-commit mutation observers."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import patch

import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.store.sqlite import SQLiteStore
from icaldav.webdav.server import MutationObserver, WebDavRouter
from icaldav.webdav.server.observers import notify_resource_put
from icaldav.webdav.store.memory_sidecars import MemoryLockStore
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    ResourceMeta,
    ResourcePath,
)
from icaldav.webdav.xml.lock import build_lock_request_xml
from tests.webdav.test_minimal_virtual_fs import MinimalVirtualFsStore


class RecordingObserver(MutationObserver):
    """Test observer capturing ordered event tuples."""

    def __init__(self) -> None:
        self.events: list[tuple[object, ...]] = []

    async def on_resource_put(
        self, path: ResourcePath, meta: ResourceMeta, *, created: bool
    ) -> None:
        self.events.append(("put", path.canonical, meta.content_length, created))

    async def on_resource_delete(self, path: ResourcePath) -> None:
        self.events.append(("delete", path.canonical))

    async def on_collection_created(
        self, path: CollectionPath, meta: CollectionMeta
    ) -> None:
        self.events.append(("collection_created", path.canonical, type(meta).__name__))

    async def on_collection_deleted(self, path: CollectionPath) -> None:
        self.events.append(("collection_deleted", path.canonical))


class FailingObserver(MutationObserver):
    """Test observer raising RuntimeError on every hook."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    async def on_resource_put(
        self, path: ResourcePath, meta: ResourceMeta, *, created: bool
    ) -> None:
        del meta, created
        self.calls.append(f"put:{path.canonical}")
        raise RuntimeError("listener put boom")

    async def on_resource_delete(self, path: ResourcePath) -> None:
        self.calls.append(f"delete:{path.canonical}")
        raise RuntimeError("listener delete boom")

    async def on_collection_created(
        self, path: CollectionPath, meta: CollectionMeta
    ) -> None:
        del meta
        self.calls.append(f"collection_created:{path.canonical}")
        raise RuntimeError("listener collection_created boom")

    async def on_collection_deleted(self, path: CollectionPath) -> None:
        self.calls.append(f"collection_deleted:{path.canonical}")
        raise RuntimeError("listener collection_deleted boom")


async def test_put_create_overwrite_and_identical_bytes() -> None:
    """PUT emits created=True on insert and created=False on updates including identical bytes."""
    obs = RecordingObserver()
    router = WebDavRouter(SQLiteStore(":memory:"), observers=[obs])
    async with TestClient(TestServer(router.create_app())) as client:
        assert (await client.request("MKCOL", "/docs/")).status == 201
        obs.events.clear()

        resp1 = await client.put(
            "/docs/a.txt", data=b"hello", headers={"Content-Type": "text/plain"}
        )
        assert resp1.status == 201
        resp2 = await client.put(
            "/docs/a.txt", data=b"hello world", headers={"Content-Type": "text/plain"}
        )
        assert resp2.status == 204
        resp3 = await client.put(
            "/docs/a.txt", data=b"hello world", headers={"Content-Type": "text/plain"}
        )
        assert resp3.status == 204

    assert obs.events == [
        ("put", "/docs/a.txt", 5, True),
        ("put", "/docs/a.txt", 11, False),
        ("put", "/docs/a.txt", 11, False),
    ]


async def test_delete_resource_and_missing_404() -> None:
    """DELETE resource notifies once on 204 and stays silent on 404."""
    obs = RecordingObserver()
    router = WebDavRouter(SQLiteStore(":memory:"), observers=[obs])
    async with TestClient(TestServer(router.create_app())) as client:
        assert (await client.request("MKCOL", "/docs/")).status == 201
        assert (await client.put("/docs/a.txt", data=b"data")).status == 201
        obs.events.clear()

        assert (await client.delete("/docs/a.txt")).status == 204
        assert (await client.delete("/docs/missing.txt")).status == 404

    assert obs.events == [("delete", "/docs/a.txt")]


async def test_mkcol_and_delete_collection_and_rejections() -> None:
    """MKCOL/DELETE emit only on committed changes, and subtree DELETE emits root once."""
    obs = RecordingObserver()
    router = WebDavRouter(SQLiteStore(":memory:"), observers=[obs])
    async with TestClient(TestServer(router.create_app())) as client:
        assert (await client.request("MKCOL", "/bad/", data=b"body")).status == 415
        assert (await client.request("MKCOL", "/docs/")).status == 201
        assert (await client.request("MKCOL", "/docs/")).status == 405
        assert (await client.put("/docs/a.txt", data=b"1")).status == 201
        assert (await client.put("/docs/b.txt", data=b"2")).status == 201
        assert (await client.delete("/missing/")).status == 404
        assert (await client.delete("/docs/")).status == 204

    assert [ev[:2] for ev in obs.events] == [
        ("collection_created", "/docs"),
        ("put", "/docs/a.txt"),
        ("put", "/docs/b.txt"),
        ("collection_deleted", "/docs"),
    ]


async def test_copy_and_move_resource_new_and_overwrite() -> None:
    """Resource COPY and MOVE emit accurate created flags and delete-before-put ordering."""
    obs = RecordingObserver()
    router = WebDavRouter(SQLiteStore(":memory:"), observers=[obs])
    async with TestClient(TestServer(router.create_app())) as client:
        assert (await client.request("MKCOL", "/src/")).status == 201
        assert (await client.request("MKCOL", "/dst/")).status == 201
        assert (await client.put("/src/a.txt", data=b"alpha")).status == 201
        obs.events.clear()

        assert (
            await client.request(
                "COPY", "/src/a.txt", headers={"Destination": "/dst/b.txt"}
            )
        ).status == 201
        assert (
            await client.request(
                "COPY",
                "/src/a.txt",
                headers={"Destination": "/dst/b.txt", "Overwrite": "T"},
            )
        ).status == 204
        assert (
            await client.request(
                "MOVE",
                "/src/a.txt",
                headers={"Destination": "/dst/c.txt", "Overwrite": "F"},
            )
        ).status == 201
        assert (
            await client.request(
                "MOVE",
                "/dst/c.txt",
                headers={"Destination": "/dst/b.txt", "Overwrite": "T"},
            )
        ).status == 204

    assert obs.events == [
        ("put", "/dst/b.txt", 5, True),
        ("put", "/dst/b.txt", 5, False),
        ("delete", "/src/a.txt"),
        ("put", "/dst/c.txt", 5, True),
        ("delete", "/dst/c.txt"),
        ("put", "/dst/b.txt", 5, False),
    ]


async def test_cross_kind_overwrite_events() -> None:
    """Cross-kind COPY/MOVE emits target deletion before new target creation with HTTP 204."""
    obs = RecordingObserver()
    router = WebDavRouter(MinimalVirtualFsStore(), observers=[obs])
    async with TestClient(TestServer(router.create_app())) as client:
        assert (await client.request("MKCOL", "/src/")).status == 201
        assert (await client.put("/src/item.txt", data=b"payload")).status == 201
        assert (await client.put("/target", data=b"old")).status == 201
        assert (await client.put("/src/sub.txt", data=b"sub")).status == 201
        obs.events.clear()

        resp2 = await client.request(
            "MOVE",
            "/src/",
            headers={"Destination": "/target/", "Overwrite": "T"},
        )
        assert resp2.status == 204

    assert obs.events[0] == ("delete", "/target")
    assert obs.events[1] == ("collection_deleted", "/src")
    assert obs.events[2][:2] == ("collection_created", "/target")
    assert obs.events[3:] == [
        ("put", "/target/item.txt", 7, True),
        ("put", "/target/sub.txt", 3, True),
    ]


async def test_move_collection_overwrite_emits_deleted_dst_then_src_then_dst_tree() -> (
    None
):
    """MOVE collection over an existing collection emits dst delete, src delete, then dst tree."""
    obs = RecordingObserver()
    router = WebDavRouter(MinimalVirtualFsStore(), observers=[obs])
    async with TestClient(TestServer(router.create_app())) as client:
        assert (await client.request("MKCOL", "/src/")).status == 201
        assert (await client.request("MKCOL", "/dst/")).status == 201
        assert (await client.put("/src/a.txt", data=b"new")).status == 201
        assert (await client.put("/dst/old.txt", data=b"old")).status == 201
        obs.events.clear()

        resp = await client.request(
            "MOVE",
            "/src/",
            headers={"Destination": "/dst/", "Overwrite": "T"},
        )
        assert resp.status == 204

    assert [ev[:2] for ev in obs.events] == [
        ("collection_deleted", "/dst"),
        ("collection_deleted", "/src"),
        ("collection_created", "/dst"),
        ("put", "/dst/a.txt"),
    ]


async def test_copy_resource_over_collection_emits_collection_deleted_and_created_true() -> (
    None
):
    """COPY resource over an existing collection emits collection_deleted and put(created=True)."""
    obs = RecordingObserver()
    router = WebDavRouter(MinimalVirtualFsStore(), observers=[obs])
    async with TestClient(TestServer(router.create_app())) as client:
        assert (await client.request("MKCOL", "/oldcoll/")).status == 201
        assert (await client.put("/item.txt", data=b"abc")).status == 201
        obs.events.clear()

        resp = await client.request(
            "COPY",
            "/item.txt",
            headers={"Destination": "/oldcoll", "Overwrite": "T"},
        )
        assert resp.status == 204

    assert obs.events == [
        ("collection_deleted", "/oldcoll"),
        ("put", "/oldcoll", 3, True),
    ]


async def test_copy_collection_depth_zero_and_infinity() -> None:
    """COPY Depth:0 omits descendants while overwriting emits deleted dst; Depth:infinity walks tree."""
    obs = RecordingObserver()
    router = WebDavRouter(MinimalVirtualFsStore(), observers=[obs])
    async with TestClient(TestServer(router.create_app())) as client:
        assert (await client.request("MKCOL", "/src/")).status == 201
        assert (await client.request("MKCOL", "/src/sub/")).status == 201
        assert (await client.put("/src/a.txt", data=b"a")).status == 201
        assert (await client.put("/src/sub/b.txt", data=b"bb")).status == 201
        obs.events.clear()

        assert (
            await client.request(
                "COPY",
                "/src/",
                headers={"Destination": "/inf/", "Depth": "infinity"},
            )
        ).status == 201
        inf_events = list(obs.events)
        obs.events.clear()

        assert (
            await client.request(
                "COPY",
                "/src/",
                headers={"Destination": "/inf/", "Depth": "0", "Overwrite": "T"},
            )
        ).status == 204
        zero_events = list(obs.events)

    assert [ev[:2] for ev in inf_events] == [
        ("collection_created", "/inf"),
        ("put", "/inf/a.txt"),
        ("collection_created", "/inf/sub"),
        ("put", "/inf/sub/b.txt"),
    ]
    assert [ev[:2] for ev in zero_events] == [
        ("collection_deleted", "/inf"),
        ("collection_created", "/inf"),
    ]


async def test_lock_unmapped_commit_conflict_and_unobserved_methods() -> None:
    """Unmapped LOCK emits put on commit and nothing on conflict; mapped LOCK/PROPPATCH stay silent."""
    obs = RecordingObserver()
    store = SQLiteStore(":memory:")
    router = WebDavRouter(store, lock_store=MemoryLockStore(), observers=[obs])
    lock_body = build_lock_request_xml()
    proppatch_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:example:">'
        b"<D:set><D:prop><Z:tag>v</Z:tag></D:prop></D:set></D:propertyupdate>"
    )
    async with TestClient(TestServer(router.create_app())) as client:
        assert (await client.request("MKCOL", "/docs/")).status == 201
        obs.events.clear()

        resp = await client.request(
            "LOCK", "/docs/new.txt", data=lock_body, headers={"Depth": "0"}
        )
        assert resp.status == 201
        token = resp.headers["Lock-Token"].strip("<>")

        assert (
            await client.request(
                "LOCK", "/docs/new.txt", data=lock_body, headers={"Depth": "0"}
            )
        ).status == 423
        assert (
            await client.request(
                "LOCK",
                "/docs/",
                data=lock_body,
                headers={"Depth": "infinity"},
            )
        ).status == 207
        assert (
            await client.request(
                "UNLOCK",
                "/docs/new.txt",
                headers={"Lock-Token": f"<{token}>"},
            )
        ).status == 204
        assert (
            await client.request("PROPPATCH", "/docs/new.txt", data=proppatch_body)
        ).status == 207

        dir_lock = await client.request(
            "LOCK", "/docs/", data=lock_body, headers={"Depth": "infinity"}
        )
        assert dir_lock.status == 200
        assert (
            await client.request(
                "LOCK", "/docs/blocked.txt", data=lock_body, headers={"Depth": "0"}
            )
        ).status == 423

    assert obs.events == [("put", "/docs/new.txt", 0, True)]


async def test_observer_exception_isolation_and_cancelled_propagation() -> None:
    """Failing observers are logged and isolated without corrupting HTTP responses or sibling observers."""
    failing = FailingObserver()
    recording = RecordingObserver()
    router = WebDavRouter(SQLiteStore(":memory:"), observers=[failing, recording])
    async with TestClient(TestServer(router.create_app())) as client:
        assert (await client.request("MKCOL", "/a/")).status == 201
        assert (await client.put("/a/one.txt", data=b"1")).status == 201
        assert (
            await client.request(
                "MOVE", "/a/one.txt", headers={"Destination": "/a/two.txt"}
            )
        ).status == 201
        assert (await client.delete("/a/")).status == 204

    assert failing.calls == [
        "collection_created:/a",
        "put:/a/one.txt",
        "delete:/a/one.txt",
        "put:/a/two.txt",
        "collection_deleted:/a",
    ]
    assert [ev[:2] for ev in recording.events] == [
        ("collection_created", "/a"),
        ("put", "/a/one.txt"),
        ("delete", "/a/one.txt"),
        ("put", "/a/two.txt"),
        ("collection_deleted", "/a"),
    ]

    class CancellingObserver(MutationObserver):
        async def on_resource_put(
            self, path: ResourcePath, meta: ResourceMeta, *, created: bool
        ) -> None:
            del path, meta, created
            raise asyncio.CancelledError

    meta = ResourceMeta(
        path=ResourcePath("/a/one.txt"),
        etag="e1",
        content_type="text/plain",
        content_length=1,
    )
    with pytest.raises(asyncio.CancelledError):
        await notify_resource_put(
            (CancellingObserver(),), meta.path, meta, created=True
        )


async def test_observer_runs_after_commit_and_lock_release(tmp_path: Path) -> None:
    """Observers see committed writes from a separate connection and can re-enter without deadlocking."""
    db_path = tmp_path / "dav.db"
    store = SQLiteStore(db_path)
    reader = SQLiteStore(db_path)
    client_holder: list[TestClient] = []
    seen_after_commit: list[tuple[str, bytes]] = []

    class ReentrantObserver(MutationObserver):
        async def on_resource_put(
            self, path: ResourcePath, meta: ResourceMeta, *, created: bool
        ) -> None:
            del meta, created
            if path.canonical != "/docs/orig.txt":
                return
            chunks = [chunk async for chunk in reader.open_read(path)]
            seen_after_commit.append((path.canonical, b"".join(chunks)))
            resp = await asyncio.wait_for(
                client_holder[0].put("/docs/audit.txt", data=b"logged"),
                timeout=5.0,
            )
            assert resp.status == 201

    router = WebDavRouter(store, observers=[ReentrantObserver()])
    try:
        async with TestClient(TestServer(router.create_app())) as client:
            client_holder.append(client)
            assert (await client.request("MKCOL", "/docs/")).status == 201
            assert (await client.put("/docs/orig.txt", data=b"committed")).status == 201
            audit = await client.get("/docs/audit.txt")
            assert audit.status == 200
            assert await audit.read() == b"logged"
    finally:
        await reader.close()

    assert seen_after_commit == [("/docs/orig.txt", b"committed")]


async def test_rolled_back_transaction_does_not_fire_hooks() -> None:
    """A transaction that fails at commit never dispatches observer callbacks."""
    obs = RecordingObserver()
    store = SQLiteStore(":memory:")
    router = WebDavRouter(store, observers=[obs])
    real_transaction = store.transaction

    @asynccontextmanager
    async def failing_commit(*, write: bool = False) -> AsyncGenerator[None]:
        async with real_transaction(write=write):
            yield
            if write:
                raise RuntimeError("simulated commit failure")

    async with TestClient(TestServer(router.create_app())) as client:
        assert (await client.request("MKCOL", "/docs/")).status == 201
        obs.events.clear()
        with patch.object(store, "transaction", failing_commit):
            resp = await client.put("/docs/fail.txt", data=b"nope")
        assert resp.status == 500

    assert obs.events == []


async def test_base_path_canonical_paths_and_snapshot_registration() -> None:
    """Observers receive canonical paths under base_path and ignore post-init list mutations."""
    obs = RecordingObserver()
    extra = RecordingObserver()
    observers = [obs]
    router = WebDavRouter(
        SQLiteStore(":memory:"), base_path="/dav", observers=observers
    )
    observers.append(extra)

    async with TestClient(TestServer(router.create_app())) as client:
        assert (await client.request("MKCOL", "/dav/docs/")).status == 201
        assert (await client.put("/dav/docs/a.txt", data=b"hi")).status == 201

    assert [ev[:2] for ev in obs.events] == [
        ("collection_created", "/docs"),
        ("put", "/docs/a.txt"),
    ]
    assert extra.events == []
