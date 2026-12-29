"""Unit tests for RFC 4331 WebDAV quota validation and edge cases."""

from __future__ import annotations

import errno
from unittest.mock import patch

import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.server.router import CalDavRouter
from icaldav.store.memory import MemoryStore
from icaldav.webdav.server.quota import validate_quota_bytes
from icaldav.webdav.server.router import WebDavRouter, create_app
from icaldav.webdav.store.memory import MemoryWebDavStore
from icaldav.webdav.store.types import CollectionPath
from icaldav.webdav.xml.propfind import parse_multistatus_xml

_PROPFIND_QUOTA = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop>'
    b"<D:quota-available-bytes/><D:quota-used-bytes/>"
    b"</D:prop></D:propfind>"
)


@pytest.mark.parametrize("valid", [None, 0, 1, 1024 * 1024])
def test_validate_quota_bytes_accepts_valid_values(valid: int | None) -> None:
    validate_quota_bytes(valid)


@pytest.mark.parametrize("invalid", [-1, -100])
def test_validate_quota_bytes_rejects_invalid_values(invalid: int) -> None:
    with pytest.raises(ValueError, match="quota_bytes"):
        validate_quota_bytes(invalid)


def test_routers_reject_invalid_quota_bytes() -> None:
    with pytest.raises(ValueError, match="quota_bytes"):
        WebDavRouter(MemoryWebDavStore(), quota_bytes=-1)
    with pytest.raises(ValueError, match="quota_bytes"):
        CalDavRouter(MemoryStore(), default_user="alice", quota_bytes=-1)


async def test_put_collection_405_and_missing_parent_409_precede_quota_507() -> None:
    """Quota checks must not shadow 405 (target is collection) or 409 (missing parent)."""
    store = MemoryWebDavStore()
    await store.create_collection(CollectionPath(path="/docs"))
    app = create_app(store, quota_bytes=0)

    async with TestClient(TestServer(app)) as client:
        resp_coll = await client.put("/docs", data=b"abc")
        assert resp_coll.status == 405

        resp_missing = await client.put("/no-such-parent/file.txt", data=b"abc")
        assert resp_missing.status == 409


async def test_quota_available_clamps_to_zero_when_usage_exceeds_limit() -> None:
    """When existing store usage exceeds configured quota_bytes, available bytes clamps to 0."""
    store = MemoryWebDavStore()
    await store.create_collection(CollectionPath(path="/docs"))
    app_seed = create_app(store)
    async with TestClient(TestServer(app_seed)) as client:
        assert (await client.put("/docs/a.txt", data=b"a" * 200)).status == 201

    app_tight = create_app(store, quota_bytes=50)
    async with TestClient(TestServer(app_tight)) as client:
        resp = await client.request(
            "PROPFIND",
            "/docs/",
            data=_PROPFIND_QUOTA,
            headers={"Content-Type": "application/xml", "Depth": "0"},
        )
        assert resp.status == 207
        items = parse_multistatus_xml(await resp.read())
        assert len(items) == 1
        assert items[0].quota_used_bytes == 200
        assert items[0].quota_available_bytes == 0


async def test_copy_depth_zero_allowed_at_zero_available_bytes() -> None:
    """Collection COPY with Depth: 0 copies no member bytes and succeeds at 0 available bytes."""
    store = MemoryWebDavStore()
    await store.create_collection(CollectionPath(path="/docs"))
    app = create_app(store, quota_bytes=50)

    async with TestClient(TestServer(app)) as client:
        assert (await client.put("/docs/a.txt", data=b"a" * 50)).status == 201
        resp = await client.request(
            "COPY",
            "/docs/",
            headers={"Destination": "/docs-empty/", "Depth": "0"},
        )
        assert resp.status == 201


async def test_copy_overwrite_net_delta_at_zero_available_bytes() -> None:
    """COPY with Overwrite: T succeeds at 0 available bytes when src <= dst, and returns 507 when src > dst."""
    store = MemoryWebDavStore()
    await store.create_collection(CollectionPath(path="/src"))
    await store.create_collection(CollectionPath(path="/dst"))
    app = create_app(store, quota_bytes=100)

    async with TestClient(TestServer(app)) as client:
        assert (await client.put("/src/small.txt", data=b"s" * 40)).status == 201
        assert (await client.put("/dst/big.txt", data=b"b" * 60)).status == 201

        # Resource COPY Overwrite: T where src (40) <= dst (60) succeeds and frees 20 bytes.
        ok_res = await client.request(
            "COPY",
            "/src/small.txt",
            headers={"Destination": "/dst/big.txt", "Overwrite": "T"},
        )
        assert ok_res.status == 204

        # Fill remaining 20 bytes so available == 0 again (40 + 40 + 20 = 100).
        assert (await client.put("/src/extra.txt", data=b"e" * 20)).status == 201

        # Collection COPY Overwrite: T where src subtree (60) > dst subtree (40) fails 507.
        fail_coll = await client.request(
            "COPY",
            "/src/",
            headers={
                "Destination": "/dst/",
                "Depth": "infinity",
                "Overwrite": "T",
            },
        )
        assert fail_coll.status == 507

        # Collection COPY Overwrite: T where dst subtree (40) <= src subtree (60) succeeds.
        ok_coll = await client.request(
            "COPY",
            "/dst/",
            headers={
                "Destination": "/src/",
                "Depth": "infinity",
                "Overwrite": "T",
            },
        )
        assert ok_coll.status == 204


async def test_expand_property_report_returns_quota_properties() -> None:
    """REPORT DAV:expand-property requesting quota properties returns live values."""
    store = MemoryWebDavStore()
    await store.create_collection(CollectionPath(path="/docs"))
    app = create_app(store, quota_bytes=500)

    expand_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:expand-property xmlns:D="DAV:">'
        b'<D:property name="quota-available-bytes"/>'
        b'<D:property name="quota-used-bytes"/>'
        b"</D:expand-property>"
    )
    async with TestClient(TestServer(app)) as client:
        assert (await client.put("/docs/a.txt", data=b"a" * 125)).status == 201
        resp = await client.request(
            "REPORT",
            "/docs/",
            data=expand_body,
            headers={"Content-Type": "application/xml", "Depth": "0"},
        )
        assert resp.status == 207
        items = parse_multistatus_xml(await resp.read())
        assert len(items) == 1
        assert items[0].quota_used_bytes == 125
        assert items[0].quota_available_bytes == 375


@pytest.mark.skipif(
    not hasattr(errno, "EDQUOT"), reason="Platform does not define errno.EDQUOT"
)
async def test_edquot_returns_507_quota_not_exceeded() -> None:
    """RFC 4331 §6: storage OSError(EDQUOT) maps to 507 <DAV:quota-not-exceeded/>."""
    store = MemoryWebDavStore()
    await store.create_collection(CollectionPath(path="/docs"))
    app = create_app(store)

    async def _raise_edquot(*_args: object, **_kwargs: object) -> None:
        raise OSError(errno.EDQUOT, "Disk quota exceeded")

    async with TestClient(TestServer(app)) as client:
        with patch.object(store, "write_resource", side_effect=_raise_edquot):
            resp = await client.put("/docs/over.txt", data=b"hello")
        assert resp.status == 507
        body = await resp.read()
        assert b"quota-not-exceeded" in body
