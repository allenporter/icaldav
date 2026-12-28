"""Tests for live passthrough `DirectoryStore`."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from icaldav.webdav.server import WebDavRouter
from icaldav.webdav.store import (
    CollectionPath,
    DirectoryStore,
    ResourcePath,
    SQLiteLockStore,
    WebDavStorage,
    WebDavStore,
)
from icaldav.webdav.xml.lock import build_lock_request_xml


async def _chunks(*parts: bytes) -> AsyncIterator[bytes]:
    for part in parts:
        yield part


async def _failing_chunks() -> AsyncIterator[bytes]:
    yield b"partial"
    raise RuntimeError("upload aborted")


async def _read_all(it: AsyncIterator[bytes]) -> bytes:
    out = bytearray()
    async for chunk in it:
        out.extend(chunk)
    return bytes(out)


async def test_directory_store_exposes_existing_files_and_out_of_band_edits(
    tmp_path: Path,
) -> None:
    """`DirectoryStore` exposes pre-existing files and reflects out-of-band disk edits immediately."""
    (tmp_path / "readme.txt").write_bytes(b"hello world")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "note.md").write_bytes(b"# Title\n")

    store = DirectoryStore(tmp_path)
    assert isinstance(store, WebDavStore)
    assert store.root_dir == tmp_path.resolve()
    assert store.read_only is False

    root_items = await store.list_children(CollectionPath(path="/"))
    assert [i.path.canonical for i in root_items] == ["/docs", "/readme.txt"]

    meta1 = await store.get_resource_meta(ResourcePath(path="/readme.txt"))
    assert meta1 is not None
    assert meta1.content_length == 11
    assert meta1.content_type == "text/plain"
    assert (
        await _read_all(store.open_read(ResourcePath(path="/readme.txt"), start=6))
        == b"world"
    )

    # Out-of-band edit on disk is visible immediately with a new ETag.
    (tmp_path / "readme.txt").write_bytes(b"updated content!")
    meta2 = await store.get_resource_meta(ResourcePath(path="/readme.txt"))
    assert meta2 is not None
    assert meta2.content_length == 16
    assert meta2.etag != meta1.etag


async def test_directory_store_crud_and_atomic_abort_cleanup(tmp_path: Path) -> None:
    """Writes are atomic, aborted uploads leave no temp files, and deletes work recursively."""
    store = DirectoryStore(tmp_path)
    await store.create_collection(CollectionPath(path="/sub"))
    res = ResourcePath(path="/sub/file.bin")
    meta = await store.write_resource(
        res, _chunks(b"abc", b"def"), content_type="application/octet-stream"
    )
    assert meta.content_length == 6
    assert await _read_all(store.open_read(res, start=1, end=5)) == b"bcde"

    # Aborted upload leaves existing file untouched and leaves no temp artifacts.
    with pytest.raises(RuntimeError, match="upload aborted"):
        await store.write_resource(
            res, _failing_chunks(), content_type="application/octet-stream"
        )
    assert await _read_all(store.open_read(res)) == b"abcdef"
    assert [p.name for p in (tmp_path / "sub").iterdir()] == ["file.bin"]

    # Length mismatch leaves existing file untouched.
    with pytest.raises(ValueError, match="expected_length"):
        await store.write_resource(
            res,
            _chunks(b"1234"),
            content_type="application/octet-stream",
            expected_length=2,
        )
    assert await _read_all(store.open_read(res)) == b"abcdef"

    assert await store.delete_resource(res) is True
    assert await store.delete_resource(res) is False
    assert await store.delete_collection(CollectionPath(path="/sub")) is True
    assert await store.delete_collection(CollectionPath(path="/sub")) is False


async def test_directory_store_init_and_root_invariants(tmp_path: Path) -> None:
    """Init validates existing directory; root `'/'` and type-mismatch invariants hold."""
    with pytest.raises(FileNotFoundError):
        DirectoryStore(tmp_path / "missing")
    file_path = tmp_path / "plain.txt"
    file_path.write_text("hi")
    with pytest.raises(NotADirectoryError):
        DirectoryStore(file_path)

    store = DirectoryStore(tmp_path)
    assert await store.get_collection_meta(CollectionPath(path="/")) is not None
    assert await store.get_resource_meta(ResourcePath(path="/")) is None
    with pytest.raises(FileExistsError):
        await store.create_collection(CollectionPath(path="/"))
    with pytest.raises(ValueError):
        await store.delete_collection(CollectionPath(path="/"))
    with pytest.raises(IsADirectoryError):
        await store.delete_resource(ResourcePath(path="/"))
    with pytest.raises(NotADirectoryError):
        await store.delete_collection(CollectionPath(path="/plain.txt"))


async def test_directory_store_symlink_safety(tmp_path: Path) -> None:
    """Symlinks are rejected at root, skipped in listings, refused on I/O, and never followed on delete."""
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret.txt"
    outside_file.write_text("top-secret")

    root = tmp_path / "root"
    root.mkdir()
    root_link = tmp_path / "root_link"
    root_link.symlink_to(root)
    with pytest.raises(PermissionError):
        DirectoryStore(root_link)

    (root / "ok.txt").write_text("ok")
    (root / "link_file.txt").symlink_to(outside_file)
    sub = root / "sub"
    sub.mkdir()
    (sub / "link_dir").symlink_to(outside_dir)

    store = DirectoryStore(root)
    items = await store.list_children(CollectionPath(path="/"))
    assert [i.path.canonical for i in items] == ["/ok.txt", "/sub"]

    with pytest.raises(PermissionError):
        await _read_all(store.open_read(ResourcePath(path="/link_file.txt")))
    with pytest.raises(PermissionError):
        await store.write_resource(
            ResourcePath(path="/link_file.txt"),
            _chunks(b"overwrite"),
            content_type="text/plain",
        )
    assert outside_file.read_text() == "top-secret"

    # Deleting `/sub` removes the symlink itself without deleting `outside_dir/secret.txt`.
    assert await store.delete_collection(CollectionPath(path="/sub")) is True
    assert outside_file.read_text() == "top-secret"


async def test_directory_store_read_only_and_lock_sidecar_over_router(
    tmp_path: Path, aiohttp_client
) -> None:
    """`read_only=True` returns 403 on mutations; writable store composes with `SQLiteLockStore`."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "existing.txt").write_text("read me")

    ro_router = WebDavRouter(DirectoryStore(data_dir, read_only=True))
    ro_client = await aiohttp_client(ro_router.create_app())
    assert (await ro_client.get("/existing.txt")).status == 200
    assert (await ro_client.put("/new.txt", data=b"nope")).status == 403
    assert (await ro_client.request("MKCOL", "/dir")).status == 403
    assert (await ro_client.delete("/existing.txt")).status == 403

    locks = SQLiteLockStore(tmp_path / "locks.db")
    rw_router = WebDavRouter(WebDavStorage(files=DirectoryStore(data_dir), locks=locks))
    rw_client = await aiohttp_client(rw_router.create_app())
    lock_resp = await rw_client.request(
        "LOCK",
        "/existing.txt",
        data=build_lock_request_xml(),
        headers={"Depth": "0"},
    )
    assert lock_resp.status == 200
    token = lock_resp.headers["Lock-Token"].strip("<>")
    assert (
        await rw_client.put(
            "/existing.txt",
            data=b"updated",
            headers={"If": f"(<{token}>)"},
        )
    ).status == 204
    assert (data_dir / "existing.txt").read_text() == "updated"


async def test_directory_store_rejects_fifo_and_reserved_temp_names(
    tmp_path: Path,
) -> None:
    """FIFOs and reserved `.icaldav-tmp-*` names are hidden from listings and refused on I/O."""
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    (tmp_path / ".icaldav-tmp-stale").write_text("temp")
    (tmp_path / "good.txt").write_text("ok")

    store = DirectoryStore(tmp_path)
    items = await store.list_children(CollectionPath(path="/"))
    assert [i.path.canonical for i in items] == ["/good.txt"]
    assert await store.get_resource_meta(ResourcePath(path="/pipe")) is None

    with pytest.raises(PermissionError):
        await _read_all(store.open_read(ResourcePath(path="/pipe")))
    with pytest.raises(PermissionError):
        await store.write_resource(
            ResourcePath(path="/pipe"), _chunks(b"x"), content_type="text/plain"
        )
    with pytest.raises(PermissionError):
        await store.delete_resource(ResourcePath(path="/pipe"))
    with pytest.raises(PermissionError):
        await store.get_resource_meta(ResourcePath(path="/.icaldav-tmp-stale"))
    with pytest.raises(ValueError, match="length mismatch"):
        await store.write_resource(
            ResourcePath(path="/short.txt"),
            _chunks(b"hi"),
            content_type="text/plain",
            expected_length=5,
        )
