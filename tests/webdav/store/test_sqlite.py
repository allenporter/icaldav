"""Tests for WebDAV-native `SQLiteStore` and `MemoryStore`."""

from __future__ import annotations

import sqlite3
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
    serialize_acl,
)
from icaldav.webdav.protocol import DAV, DavPrivilege, Depth, LockScope, LockType
from icaldav.webdav.server import HttpAuthConfig, WebDavRouter, dict_basic_verifier
from icaldav.webdav.store import (
    AclStore,
    CollectionPath,
    LockStore,
    MemoryStore,
    NewLock,
    PropertyStore,
    PropertyTag,
    ResourcePath,
    SQLitePrincipalStore,
    SQLiteStore,
    SyncStore,
    WebDavPrincipal,
    WebDavStore,
)
from icaldav.webdav.store.protocols import (
    OverwriteDeleteStore,
    TransactionalStore,
    WebDavStorageProvider,
)
from icaldav.webdav.xml.lock import build_lock_request_xml


async def _chunks(*parts: bytes) -> AsyncIterator[bytes]:
    for part in parts:
        yield part


async def _read_all(it: AsyncIterator[bytes]) -> bytes:
    out = bytearray()
    async for chunk in it:
        out.extend(chunk)
    return bytes(out)


async def test_sqlite_store_protocols_and_crud_persistence(tmp_path: Path) -> None:
    """`SQLiteStore` implements all WebDAV store protocols and persists across reopen."""
    db_path = tmp_path / "dav.db"
    store = SQLiteStore(db_path)
    try:
        for proto in (
            WebDavStore,
            PropertyStore,
            LockStore,
            AclStore,
            SyncStore,
            TransactionalStore,
            OverwriteDeleteStore,
            WebDavStorageProvider,
        ):
            assert isinstance(store, proto)

        assert await store.get_collection_meta(CollectionPath(path="/")) is not None
        assert await store.get_resource_meta(ResourcePath(path="/")) is None

        coll = await store.create_collection(CollectionPath(path="/docs"))
        assert coll.path == CollectionPath(path="/docs")
        await store.create_collection(CollectionPath(path="/docs/sub"))

        meta1 = await store.write_resource(
            ResourcePath(path="/docs/hello.bin"),
            _chunks(b"\x00\x01", b"\x02\x03\x04"),
            content_type="application/octet-stream",
            expected_length=5,
        )
        assert meta1.content_length == 5
        assert meta1.content_type == "application/octet-stream"
        assert meta1.etag.startswith('"') and meta1.etag.endswith('"')

        # Identical overwrite preserves created_at and last_modified.
        meta2 = await store.write_resource(
            ResourcePath(path="/docs/hello.bin"),
            _chunks(b"\x00\x01\x02\x03\x04"),
            content_type="application/octet-stream",
        )
        assert meta2.created_at == meta1.created_at
        assert meta2.last_modified == meta1.last_modified

        # Byte-range read works on arbitrary binary bytes.
        assert (
            await _read_all(
                store.open_read(ResourcePath(path="/docs/hello.bin"), start=1, end=4)
            )
            == b"\x01\x02\x03"
        )

        children = await store.list_children(CollectionPath(path="/docs"))
        assert [c.path.canonical for c in children] == [
            "/docs/hello.bin",
            "/docs/sub",
        ]

        # PRAGMA user_version stays 0 so other stores can share the DB file.
        with sqlite3.connect(db_path) as conn:
            assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
    finally:
        await store.close()

    reopened = SQLiteStore(db_path)
    try:
        assert (
            await _read_all(reopened.open_read(ResourcePath(path="/docs/hello.bin")))
            == b"\x00\x01\x02\x03\x04"
        )
    finally:
        await reopened.close()


async def test_root_and_error_invariants() -> None:
    """`MemoryStore` enforces root `'/'` and type-mismatch exceptions."""
    store = MemoryStore()
    try:
        with pytest.raises(FileExistsError):
            await store.create_collection(CollectionPath(path="/"))
        with pytest.raises(ValueError):
            await store.delete_collection(CollectionPath(path="/"))
        with pytest.raises(IsADirectoryError):
            await store.delete_resource(ResourcePath(path="/"))
        with pytest.raises(IsADirectoryError):
            await store.write_resource(
                ResourcePath(path="/"), _chunks(b"x"), content_type="text/plain"
            )
        with pytest.raises(FileNotFoundError):
            await store.write_resource(
                ResourcePath(path="/missing/a.txt"),
                _chunks(b"x"),
                content_type="text/plain",
            )
        with pytest.raises(ValueError):
            await store.write_resource(
                ResourcePath(path="/a.txt"),
                _chunks(b"123"),
                content_type="text/plain",
                expected_length=2,
            )
        assert await store.get_resource_meta(ResourcePath(path="/a.txt")) is None
    finally:
        await store.close()


async def test_delete_cleans_sidecars_and_overwrite_preserves_root_lock() -> None:
    """Delete cleans properties/ACLs/locks and records tombstones; overwrite preserves root lock."""
    store = MemoryStore()
    try:
        await store.create_collection(CollectionPath(path="/col"))
        res = ResourcePath(path="/col/a.txt")
        await store.write_resource(res, _chunks(b"v1"), content_type="text/plain")
        tag = PropertyTag("urn:example:", "note")
        await store.set_properties(res, {tag: "hello"}, None)
        await store.set_acl(res, "[]")
        lock = await store.create_lock(
            NewLock(
                token="urn:uuid:11111111-1111-1111-1111-111111111111",
                lock_root=res.canonical,
                lock_root_href="/col/a.txt",
                scope=LockScope.EXCLUSIVE,
                lock_type=LockType.WRITE,
                depth=Depth.ZERO,
                owner_xml=None,
                creator_user_id="alice",
                timeout_seconds=60,
            )
        )

        # Overwrite delete preserves direct root lock, cleans dead props/ACLs.
        assert await store.delete_resource_for_overwrite(res) is True
        assert await store.get_lock(lock.token) is not None
        assert await store.get_properties(res) == {}
        assert await store.get_acl(res) is None

        # Regular delete removes lock and records sync tombstone.
        await store.write_resource(res, _chunks(b"v2"), content_type="text/plain")
        initial = await store.get_sync_changes(CollectionPath(path="/col"))
        assert await store.delete_resource(res) is True
        assert await store.get_lock(lock.token) is None
        delta = await store.get_sync_changes(
            CollectionPath(path="/col"), sync_token=initial.sync_token
        )
        assert delta.deleted_paths == [res]
    finally:
        await store.close()


async def test_delete_collection_and_overwrite_sibling_isolation() -> None:
    """Deleting `/col` removes descendants & sidecars without touching `/col2`, and overwrite keeps root lock."""
    store = MemoryStore()
    try:
        col = CollectionPath(path="/col")
        sub = CollectionPath(path="/col/sub")
        col2 = CollectionPath(path="/col2")
        await store.create_collection(col)
        await store.create_collection(sub)
        await store.create_collection(col2)
        child = ResourcePath(path="/col/sub/a.txt")
        sibling = ResourcePath(path="/col2/keep.txt")
        await store.write_resource(child, _chunks(b"a"), content_type="text/plain")
        await store.write_resource(sibling, _chunks(b"keep"), content_type="text/plain")
        tag = PropertyTag("urn:example:", "k")
        await store.set_properties(col, {tag: "col"}, None)
        await store.set_properties(child, {tag: "child"}, None)
        await store.set_properties(sibling, {tag: "sibling"}, None)
        root_lock = await store.create_lock(
            NewLock(
                token="urn:uuid:22222222-2222-2222-2222-222222222222",
                lock_root=col.canonical,
                lock_root_href="/col/",
                scope=LockScope.SHARED,
                lock_type=LockType.WRITE,
                depth=Depth.INFINITY,
                owner_xml=None,
                creator_user_id="alice",
                timeout_seconds=60,
            )
        )
        child_lock = await store.create_lock(
            NewLock(
                token="urn:uuid:33333333-3333-3333-3333-333333333333",
                lock_root=child.canonical,
                lock_root_href="/col/sub/a.txt",
                scope=LockScope.SHARED,
                lock_type=LockType.WRITE,
                depth=Depth.ZERO,
                owner_xml=None,
                creator_user_id="alice",
                timeout_seconds=60,
            )
        )

        assert await store.delete_collection_for_overwrite(col) is True
        assert await store.get_collection_meta(col) is None
        assert await store.get_collection_meta(sub) is None
        assert await store.get_resource_meta(child) is None
        assert await store.get_properties(col) == {}
        assert await store.get_properties(child) == {}
        assert await store.get_lock(root_lock.token) is not None
        assert await store.get_lock(child_lock.token) is None
        # Sibling `/col2` and its resources/properties are untouched.
        assert await store.get_collection_meta(col2) is not None
        assert await store.get_resource_meta(sibling) is not None
        assert await store.get_properties(sibling) == {tag: "sibling"}
    finally:
        await store.close()


async def test_pure_webdav_end_to_end_with_sqlite_store_and_principals(
    tmp_path: Path, aiohttp_client
) -> None:
    """Pure `icaldav.webdav` stack runs files, locks, dead props, COPY/MOVE, and ACLs without `icaldav.store`."""
    db_path = tmp_path / "webdav.db"
    store = SQLiteStore(db_path)
    principals = SQLitePrincipalStore(db_path)
    try:
        alice = await principals.ensure_principal(
            WebDavPrincipal(user_id="alice", principal_path="/principals/alice/")
        )
        auth = HttpAuthConfig(
            basic_verifier=dict_basic_verifier({"alice": "secret"}),
            require_tls_for_basic=False,
        )
        router = WebDavRouter(
            store,
            principal_store=principals,
            auth=auth,
            owner_href=alice.principal_path,
        )
        client = await aiohttp_client(router.create_app())
        headers = {"Authorization": "Basic YWxpY2U6c2VjcmV0"}

        assert (await client.request("MKCOL", "/files/", headers=headers)).status == 201
        assert (
            await client.put("/files/doc.txt", data=b"hello", headers=headers)
        ).status == 201
        tag = PropertyTag("urn:example:", "label")
        await store.set_properties(
            ResourcePath(path="/files/doc.txt"), {tag: "important"}, None
        )
        custom_acl = serialize_acl(
            [
                AccessControlEntry(
                    principal_kind=PrincipalMatchKind.HREF,
                    principal_href="/principals/alice/",
                    grant=(PropertyTag(DAV, DavPrivilege.ALL),),
                )
            ]
        )
        await store.set_acl(ResourcePath(path="/files/doc.txt"), custom_acl)

        # COPY preserves dead properties and resets ACL to default (RFC 3744 §7.4).
        copy_resp = await client.request(
            "COPY",
            "/files/doc.txt",
            headers={**headers, "Destination": "/files/copied.txt"},
        )
        assert copy_resp.status == 201
        assert await store.get_properties(ResourcePath(path="/files/copied.txt")) == {
            tag: "important"
        }
        assert await store.get_acl(ResourcePath(path="/files/copied.txt")) is None

        # MOVE preserves dead properties and migrates mutable ACL (RFC 3744 §7.5).
        move_resp = await client.request(
            "MOVE",
            "/files/doc.txt",
            headers={**headers, "Destination": "/files/moved.txt"},
        )
        assert move_resp.status == 201
        assert await store.get_properties(ResourcePath(path="/files/moved.txt")) == {
            tag: "important"
        }
        assert await store.get_acl(ResourcePath(path="/files/moved.txt")) is not None

        lock_resp = await client.request(
            "LOCK",
            "/files/moved.txt",
            data=build_lock_request_xml(),
            headers={**headers, "Depth": "0"},
        )
        assert lock_resp.status == 200
        assert (await client.get("/files/moved.txt", headers=headers)).status == 200
    finally:
        await store.close()
        await principals.close()
