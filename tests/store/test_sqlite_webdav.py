"""Contract and integration tests for direct WebDavStore implementation on SQLiteStore/MemoryStore."""

from __future__ import annotations

from collections.abc import AsyncGenerator, AsyncIterator
from pathlib import Path

import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.server.router import CalDavRouter
from icaldav.store.memory import MemoryStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CollectionKind
from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
    serialize_acl,
)
from icaldav.webdav.protocol import DAV, DavPrivilege, Depth, LockScope
from icaldav.webdav.store.protocols import (
    AclStore,
    LockStore,
    OverwriteDeleteStore,
    PropertyStore,
    SyncStore,
    TransactionalStore,
    WebDavStore,
)
from icaldav.webdav.store.types import (
    CollectionPath,
    InvalidSyncTokenError,
    NewLock,
    PropertyTag,
    ResourcePath,
    SyncToken,
)

_ICS_WITH_VTIMEZONE = (
    "BEGIN:VCALENDAR\r\n"
    "VERSION:2.0\r\n"
    "PRODID:-//Test//EN\r\n"
    "BEGIN:VTIMEZONE\r\n"
    "TZID:UTC\r\n"
    "BEGIN:STANDARD\r\n"
    "DTSTART:19700101T000000\r\n"
    "TZOFFSETFROM:+0000\r\n"
    "TZOFFSETTO:+0000\r\n"
    "END:STANDARD\r\n"
    "END:VTIMEZONE\r\n"
    "BEGIN:VEVENT\r\n"
    "UID:uid-café\r\n"
    "DTSTAMP:20260101T000000Z\r\n"
    "DTSTART:20260101T100000Z\r\n"
    "DTEND:20260101T110000Z\r\n"
    "SUMMARY:Café\r\n"
    "END:VEVENT\r\n"
    "END:VCALENDAR\r\n"
)


async def _chunks(payload: bytes) -> AsyncIterator[bytes]:
    yield payload


@pytest.fixture(params=["memory", "sqlite-file"])
async def store(
    request: pytest.FixtureRequest, tmp_path: Path
) -> AsyncGenerator[SQLiteStore]:
    backend = (
        MemoryStore()
        if request.param == "memory"
        else SQLiteStore(tmp_path / "webdav.db")
    )
    try:
        yield backend
    finally:
        await backend.close()


async def test_direct_webdav_and_sidecar_protocols(store: SQLiteStore) -> None:
    """SQLiteStore and MemoryStore satisfy WebDavStore and all sidecar protocols directly."""
    for proto in (
        WebDavStore,
        PropertyStore,
        LockStore,
        AclStore,
        SyncStore,
        OverwriteDeleteStore,
        TransactionalStore,
    ):
        assert isinstance(store, proto)

    root_meta = await store.get_collection_meta(CollectionPath(path="/"))
    assert root_meta is not None
    assert root_meta.path.canonical == "/"
    assert await store.list_collections() == []


async def test_root_write_keeps_root_collection_kind_and_omits_from_list(
    store: SQLiteStore,
) -> None:
    """Writing a root-level resource keeps '/' as COLLECTION and out of list_collections()."""
    meta = await store.write_resource(
        ResourcePath(path="/note.txt"),
        _chunks(b"hello"),
        content_type="text/plain",
        expected_length=5,
    )
    assert meta.content_length == 5
    assert await store.get_collection_kind(CollectionPath(path="/")) == (
        CollectionKind.COLLECTION
    )
    assert await store.list_collections() == []


async def test_write_resource_uid_utf8_slice_and_validation(
    store: SQLiteStore,
) -> None:
    """write_resource extracts calendar UIDs, validates UTF-8/length, and slices UTF-8 bytes."""
    cal = CollectionPath(path="/cal")
    await store.create_collection(cal, kind=CollectionKind.CALENDAR)
    payload = _ICS_WITH_VTIMEZONE.encode("utf-8")
    ev_path = ResourcePath(path="/cal/ev.ics")
    meta = await store.write_resource(
        ev_path,
        _chunks(payload),
        content_type="text/calendar",
        expected_length=len(payload),
    )
    assert meta.content_length == len(payload)
    stored = await store.get_resource(ev_path)
    assert stored is not None and stored.uid == "uid-café"

    sliced = bytearray()
    cafe_offset = payload.index("café".encode())
    async for chunk in store.open_read(ev_path, start=cafe_offset, end=cafe_offset + 5):
        sliced.extend(chunk)
    assert bytes(sliced) == "café".encode()

    with pytest.raises(FileNotFoundError):
        await store.write_resource(
            ResourcePath(path="/missing/a.ics"),
            _chunks(b"x"),
            content_type="text/plain",
        )
    with pytest.raises(ValueError, match="length"):
        await store.write_resource(
            ResourcePath(path="/cal/badlen.ics"),
            _chunks(b"abc"),
            content_type="text/calendar",
            expected_length=4,
        )
    with pytest.raises(ValueError, match="UTF-8"):
        await store.write_resource(
            ResourcePath(path="/cal/badutf8.ics"),
            _chunks(b"\xff\xfe"),
            content_type="text/plain",
        )


async def test_delete_collection_sync_invalidates_latest_token(
    store: SQLiteStore,
) -> None:
    """delete_collection_sync invalidates even the most recent token (including initial token 0)."""
    cal = CollectionPath(path="/cal")
    await store.create_collection(cal, kind=CollectionKind.CALENDAR)
    initial_token = await store.get_sync_token(cal)
    assert initial_token == SyncToken.for_collection(cal, 0).uri

    await store.delete_collection_sync(cal)
    with pytest.raises(InvalidSyncTokenError):
        await store.get_sync_changes(cal, sync_token=initial_token)


async def test_overwrite_delete_preserves_direct_root_lock_only(
    store: SQLiteStore,
) -> None:
    """Overwrite delete helpers keep the direct root lock while clearing descendant locks/props/ACLs."""
    cal = CollectionPath(path="/cal")
    await store.create_collection(cal, kind=CollectionKind.CALENDAR)
    ev = ResourcePath(path="/cal/ev.ics")
    await store.write_resource(ev, _chunks(b"body"), content_type="text/plain")
    prop_tag = PropertyTag("https://example.com/ns", "note")
    await store.set_properties(ev, {prop_tag: "val"})
    await store.set_acl(ev, "[]")
    res_lock = await store.create_lock(
        NewLock("urn:uuid:r1", ev.canonical, LockScope.EXCLUSIVE, Depth.ZERO, 60)
    )

    assert await store.delete_resource_for_overwrite(ev) is True
    assert await store.get_lock(res_lock.token) is not None
    assert await store.get_properties(ev) == {}
    assert await store.get_acl(ev) is None

    coll_lock = await store.create_lock(
        NewLock("urn:uuid:c1", cal.canonical, LockScope.EXCLUSIVE, Depth.ZERO, 60)
    )
    assert await store.delete_collection_for_overwrite(cal) is True
    assert await store.get_lock(coll_lock.token) is not None
    assert await store.get_lock(res_lock.token) is None


async def test_caldav_router_unified_store_single_sync_bump_and_move_sidecars(
    store: SQLiteStore,
) -> None:
    """CalDavRouter with a unified store bumps sync token once per mutation and preserves MOVE sidecars."""
    cal = CollectionPath(path="/cal")
    await store.create_collection(cal, kind=CollectionKind.CALENDAR)
    prop_tag = PropertyTag("https://example.com/ns", "tag")
    router = CalDavRouter(store, default_user="user")
    assert router.webdav_router.ctx.external_property_store is None
    assert router.webdav_router.ctx.external_lock_store is None
    assert router.webdav_router.ctx.external_acl_store is None
    assert router.webdav_router.ctx.external_sync_store is None

    async with TestClient(TestServer(router.create_app())) as client:
        put_resp = await client.put(
            "/cal/a.ics",
            data=_ICS_WITH_VTIMEZONE.encode("utf-8"),
            headers={"Content-Type": "text/calendar"},
        )
        assert put_resp.status == 201
        assert await store.get_sync_token(cal) == SyncToken.for_collection(cal, 1).uri

        auth_all_acl = serialize_acl(
            [
                AccessControlEntry(
                    principal_kind=PrincipalMatchKind.AUTHENTICATED,
                    grant=(PropertyTag(DAV, DavPrivilege.ALL),),
                )
            ]
        )
        await store.set_properties(ResourcePath(path="/cal/a.ics"), {prop_tag: "keep"})
        await store.set_acl(ResourcePath(path="/cal/a.ics"), auth_all_acl)

        dst_cal = CollectionPath(path="/dst")
        await store.create_collection(dst_cal, kind=CollectionKind.CALENDAR)
        copy_resp = await client.request(
            "COPY", "/cal/a.ics", headers={"Destination": "/dst/c.ics"}
        )
        assert copy_resp.status == 201
        assert (
            await store.get_sync_token(dst_cal)
            == SyncToken.for_collection(dst_cal, 1).uri
        )
        assert await store.get_properties(ResourcePath(path="/dst/c.ics")) == {
            prop_tag: "keep"
        }
        assert await store.get_acl(ResourcePath(path="/dst/c.ics")) is None

        move_resp = await client.request(
            "MOVE", "/cal/a.ics", headers={"Destination": "/cal/b.ics"}
        )
        assert move_resp.status == 201
        assert await store.get_properties(ResourcePath(path="/cal/b.ics")) == {
            prop_tag: "keep"
        }
        assert await store.get_acl(ResourcePath(path="/cal/b.ics")) == auth_all_acl

        del_resp = await client.delete("/cal/b.ics")
        assert del_resp.status == 204
        assert await store.get_sync_token(cal) == SyncToken.for_collection(cal, 4).uri
