"""End-to-end virtual-FS HTTP ergonomics test (supernote-style backend + custom policy)."""

from __future__ import annotations

import ast
from collections.abc import AsyncIterator
from pathlib import Path

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from icaldav.webdav.server import (
    DavHttpError,
    DefaultWebDavPolicy,
    WebDavRouter,
)
from icaldav.webdav.store.memory_sidecars import MemoryLockStore
from icaldav.webdav.store.types import CollectionPath, ResourceMeta, ResourcePath
from icaldav.webdav.xml.lock import build_lock_request_xml, parse_lock_response_xml
from tests.webdav.test_minimal_virtual_fs import MinimalVirtualFsStore

_ALLOWED_EXTENSIONS = (".note", ".pdf")


class SupernotePolicy(DefaultWebDavPolicy):
    """Example custom policy enforcing a read-only /Archive folder and extension allowlist."""

    def _reject_archive(self, path: CollectionPath | ResourcePath) -> None:
        if path.canonical == "/Archive" or path.canonical.startswith("/Archive/"):
            raise DavHttpError(403, "Forbidden: /Archive is read-only")

    def _check_extension(self, path: ResourcePath) -> None:
        if not path.filename.lower().endswith(_ALLOWED_EXTENSIONS):
            raise DavHttpError(
                415, "Unsupported Media Type: only .note and .pdf files are allowed"
            )

    async def check_put(
        self,
        request: web.Request,
        path: ResourcePath,
        *,
        content_type: str,
        content_length: int | None,
        existing: ResourceMeta | None,
    ) -> None:
        del request, content_type, content_length, existing
        self._reject_archive(path)
        self._check_extension(path)

    async def check_mkcol(
        self,
        request: web.Request,
        path: CollectionPath,
        *,
        parent_exists: bool,
    ) -> None:
        del request, parent_exists
        self._reject_archive(path)

    async def check_delete(
        self,
        request: web.Request,
        path: CollectionPath | ResourcePath,
        *,
        is_collection: bool,
    ) -> None:
        del request, is_collection
        self._reject_archive(path)

    async def check_lock_unmapped(
        self, request: web.Request, path: ResourcePath
    ) -> None:
        del request
        self._reject_archive(path)
        self._check_extension(path)


def test_supernote_ergonomics_has_zero_ical_imports() -> None:
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    assert not any(
        mod == "ical"
        or mod.startswith(
            (
                "ical.",
                "icaldav.store",
                "icaldav.engine",
                "icaldav.server",
                "icaldav.xml",
            )
        )
        for mod in imported
    )


async def test_virtual_fs_streaming_range_nosniff_locks_and_policy() -> None:
    store = MinimalVirtualFsStore()
    await store.create_collection(CollectionPath(path="/Note"))
    await store.create_collection(CollectionPath(path="/Archive"))

    router = WebDavRouter(
        store,
        lock_store=MemoryLockStore(),
        policy=SupernotePolicy(),
        max_resource_size=4 * 1024 * 1024,
    )
    async with TestServer(router.create_app()) as server, TestClient(server) as client:
        block = bytes(range(256)) * 1024  # 256 KiB
        payload = block * 6  # 1.5 MiB

        async def _chunks() -> AsyncIterator[bytes]:
            for _ in range(6):
                yield block

        put_resp = await client.put(
            "/Note/sketch.note",
            data=_chunks(),
            headers={"Content-Type": "application/octet-stream"},
        )
        assert put_resp.status == 201
        etag = put_resp.headers["ETag"]

        range_resp = await client.get(
            "/Note/sketch.note",
            headers={"Range": "bytes=1024-2047", "If-Range": etag},
        )
        assert range_resp.status == 206
        assert range_resp.headers["Accept-Ranges"] == "bytes"
        assert range_resp.headers["X-Content-Type-Options"] == "nosniff"
        assert range_resp.headers["Content-Range"] == f"bytes 1024-2047/{len(payload)}"
        assert await range_resp.read() == payload[1024:2048]

        # Policy rejections: read-only /Archive and disallowed extension.
        assert (await client.put("/Archive/old.pdf", data=b"%PDF")).status == 403
        assert (await client.request("MKCOL", "/Archive/sub")).status == 403
        assert (await client.delete("/Archive/old.pdf")).status == 403
        assert (
            await client.delete("/Archive/old.pdf", headers={"If-Match": '"stale"'})
        ).status == 403
        assert (await client.put("/Note/script.sh", data=b"#!/bin/sh")).status == 415

        # Unmapped LOCK creates empty .note resource (201) and collection LOCK supports indirect refresh.
        lock_body = build_lock_request_xml(scope="exclusive", owner="supernote")
        unmapped_resp = await client.request(
            "LOCK", "/Note/draft.note", data=lock_body, headers={"Depth": "0"}
        )
        assert unmapped_resp.status == 201
        draft_token = unmapped_resp.headers["Lock-Token"].strip("<>")
        assert (
            parse_lock_response_xml(await unmapped_resp.read())[0].token == draft_token
        )
        assert (
            await client.put(
                "/Note/draft.note",
                data=b"note-bytes",
                headers={"If": f"(<{draft_token}>)"},
            )
        ).status == 204
        assert (
            await client.request(
                "UNLOCK", "/Note/draft.note", headers={"Lock-Token": f"<{draft_token}>"}
            )
        ).status == 204

        coll_lock_resp = await client.request(
            "LOCK", "/Note/", data=lock_body, headers={"Depth": "infinity"}
        )
        assert coll_lock_resp.status == 200
        coll_token = coll_lock_resp.headers["Lock-Token"].strip("<>")
        refresh_resp = await client.request(
            "LOCK",
            "/Note/sketch.note",
            headers={"If": f"(<{coll_token}>)", "Depth": "0"},
        )
        assert refresh_resp.status == 200
        assert "Lock-Token" not in refresh_resp.headers
        assert parse_lock_response_xml(await refresh_resp.read())[0].token == coll_token
