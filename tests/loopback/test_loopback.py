"""Zero-I/O in-process loopback integration test connecting CalDavClient to CalDavRouter.

RFC References:
  - RFC 4918 Section 9.1: PROPFIND Method.
  - RFC 4918 Section 9.7: DELETE Method.
  - RFC 4791 Section 5.2: Calendar Object Resources (GET / PUT).
"""

from collections.abc import AsyncIterator

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import CalDavMultiStatusError
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.types import CollectionKind
from icaldav.webdav.protocol import Depth, Overwrite
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.namespaces import DAV, DavProp


async def test_in_process_loopback_sync_flow() -> None:
    """Test full client-server interaction in-process with zero network I/O."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")

    server = TestServer(app)
    async with (
        TestClient(server) as test_http_client,
        # Pass test_http_client.session to CalDavClient for zero-I/O loopback
        CalDavClient(session=test_http_client.session) as client,
    ):
        base_url = str(server.make_url("/work"))

        # 1. PROPFIND on empty collection
        items = await client.propfind(base_url, depth=1)
        assert len(items) == 1
        assert items[0].is_collection is True

        # 2. PUT a calendar resource
        event_url = f"{base_url}/event1.ics"
        ics_data = (
            "BEGIN:VCALENDAR\r\n"
            "VERSION:2.0\r\n"
            "BEGIN:VEVENT\r\n"
            "UID:meeting-42\r\n"
            "SUMMARY:Team Sync\r\n"
            "END:VEVENT\r\n"
            "END:VCALENDAR"
        )
        etag = await client.put_resource(event_url, ics_data)
        assert etag != ""

        # 3. GET the uploaded calendar resource
        fetched_ics, fetched_etag = await client.get_resource(event_url)
        assert fetched_ics == ics_data
        assert fetched_etag == etag

        # 4. PROPFIND listing now includes event1.ics
        items = await client.propfind(base_url, depth=1)
        assert len(items) == 2
        hrefs = [item.href for item in items]
        assert "/work/event1.ics" in hrefs

        # 5. DELETE the resource
        await client.delete_resource(event_url)

        # 6. Verify resource is removed
        items = await client.propfind(base_url, depth=1)
        assert len(items) == 1


def _sample_event(uid: str, summary: str) -> str:
    return (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "BEGIN:VEVENT\r\n"
        f"UID:{uid}\r\n"
        f"SUMMARY:{summary}\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR"
    )


@pytest.fixture
async def loopback_client() -> AsyncIterator[tuple[CalDavClient, TestServer]]:
    """Provide an in-process CalDavClient bound to a fresh MemoryStore-backed router."""
    app = create_app(MemoryStore(), default_user="user")
    server = TestServer(app)
    async with (
        TestClient(server) as test_http_client,
        CalDavClient(session=test_http_client.session) as client,
    ):
        yield client, server


async def test_loopback_calendar_collection_copy_depth_and_overwrite(
    loopback_client: tuple[CalDavClient, TestServer],
) -> None:
    """Calendar collection COPY supports Depth infinity/0, Overwrite F 412, and replacement."""
    client, server = loopback_client
    src_url = str(server.make_url("/src/"))
    shallow_url = str(server.make_url("/shallow/"))
    full_url = str(server.make_url("/full/"))

    await client.mkcalendar(src_url, displayname="Source")
    await client.put_resource(f"{src_url}e1.ics", _sample_event("uid-1", "Original"))

    # Depth: 0 copies the calendar collection and properties without members.
    assert await client.copy_collection(src_url, shallow_url, depth=Depth.ZERO) == 201
    shallow_items = await client.propfind(shallow_url, depth=1)
    assert len(shallow_items) == 1
    assert shallow_items[0].is_calendar is True
    assert shallow_items[0].displayname == "Source"

    # Depth: infinity copies members as well.
    assert await client.copy_collection(src_url, full_url, depth=Depth.INFINITY) == 201
    full_items = await client.propfind(full_url, depth=1)
    assert {item.href for item in full_items} == {"/full/", "/full/e1.ics"}

    # Overwrite: F fails with 412 when destination already exists.
    with pytest.raises(aiohttp.ClientResponseError) as exc_412:
        await client.copy_collection(src_url, full_url, overwrite=Overwrite.FALSE)
    assert exc_412.value.status == 412

    # Overwrite: T replaces destination membership instead of merging.
    await client.put_resource(
        f"{full_url}stale.ics", _sample_event("uid-stale", "Stale")
    )
    assert (
        await client.copy_collection(src_url, full_url, overwrite=Overwrite.TRUE) == 204
    )
    replaced_items = await client.propfind(full_url, depth=1)
    assert {item.href for item in replaced_items} == {"/full/", "/full/e1.ics"}


async def test_loopback_calendar_collection_move_and_overwrite(
    loopback_client: tuple[CalDavClient, TestServer],
) -> None:
    """Calendar collection MOVE relocates members, enforces Overwrite F 412, and overwrites on T."""
    client, server = loopback_client
    src_url = str(server.make_url("/cal-src/"))
    dst_url = str(server.make_url("/cal-dst/"))
    other_url = str(server.make_url("/cal-other/"))

    await client.mkcalendar(src_url, displayname="Moved")
    await client.put_resource(f"{src_url}a.ics", _sample_event("uid-a", "A"))

    assert await client.move_collection(src_url, dst_url) == 201
    with pytest.raises(aiohttp.ClientResponseError) as exc_404:
        await client.propfind(src_url, depth=0)
    assert exc_404.value.status == 404
    dst_items = await client.propfind(dst_url, depth=1)
    assert {item.href for item in dst_items} == {"/cal-dst/", "/cal-dst/a.ics"}

    await client.mkcalendar(other_url)
    with pytest.raises(aiohttp.ClientResponseError) as exc_412:
        await client.move_collection(dst_url, other_url, overwrite=Overwrite.FALSE)
    assert exc_412.value.status == 412

    assert (
        await client.move_collection(dst_url, other_url, overwrite=Overwrite.TRUE)
        == 204
    )
    other_items = await client.propfind(other_url, depth=1)
    assert {item.href for item in other_items} == {"/cal-other/", "/cal-other/a.ics"}


async def test_loopback_ordinary_collection_copy_and_move(
    loopback_client: tuple[CalDavClient, TestServer],
) -> None:
    """Ordinary WebDAV collections support COPY (Depth 0/infinity) and MOVE via CalDavClient."""
    client, server = loopback_client
    src_url = str(server.make_url("/dir-src/"))
    shallow_url = str(server.make_url("/dir-shallow/"))
    copy_url = str(server.make_url("/dir-copy/"))
    moved_url = str(server.make_url("/dir-moved/"))

    assert await client.webdav.mkcol(src_url) == 201
    await client.proppatch(
        src_url, set_props={PropertyTag(DAV, DavProp.DISPLAYNAME): "Files"}
    )
    await client.webdav.put_stream(
        f"{src_url}note.txt", b"hello", content_type="text/plain"
    )

    assert await client.copy_collection(src_url, shallow_url, depth=Depth.ZERO) == 201
    shallow_items = await client.propfind(shallow_url, depth=1)
    assert len(shallow_items) == 1
    assert shallow_items[0].displayname == "Files"

    assert await client.copy_collection(src_url, copy_url) == 201
    copy_items = await client.propfind(copy_url, depth=1)
    assert {item.href for item in copy_items} == {"/dir-copy/", "/dir-copy/note.txt"}

    assert await client.move_collection(copy_url, moved_url) == 201
    moved_items = await client.propfind(moved_url, depth=1)
    assert {item.href for item in moved_items} == {
        "/dir-moved/",
        "/dir-moved/note.txt",
    }
    with pytest.raises(aiohttp.ClientResponseError) as exc_404:
        await client.propfind(copy_url, depth=0)
    assert exc_404.value.status == 404


async def test_loopback_collection_copymove_207_locked_descendant(
    loopback_client: tuple[CalDavClient, TestServer],
) -> None:
    """Locked descendant resources yield 207 CalDavMultiStatusError until lock token is supplied."""
    client, server = loopback_client
    src_url = str(server.make_url("/lock-src/"))
    dst_url = str(server.make_url("/lock-dst/"))

    await client.mkcalendar(src_url)
    await client.mkcalendar(dst_url)
    await client.put_resource(f"{src_url}keep.ics", _sample_event("uid-k", "Keep"))
    locked_url = f"{dst_url}locked.ics"
    await client.put_resource(locked_url, _sample_event("uid-l", "Locked"))
    lock = await client.webdav.lock(locked_url, depth=Depth.ZERO)

    # COPY overwriting destination fails with 207 and leaves destination intact.
    with pytest.raises(CalDavMultiStatusError) as copy_exc:
        await client.copy_collection(src_url, dst_url)
    assert copy_exc.value.status == 207
    assert copy_exc.value.errors[0].href == "/lock-dst/locked.ics"
    assert copy_exc.value.errors[0].status == 423
    assert copy_exc.value.errors[0].conditions[0].tag == PropertyTag(
        DAV, "lock-token-submitted"
    )
    assert {i.href for i in await client.propfind(dst_url, depth=1)} == {
        "/lock-dst/",
        "/lock-dst/locked.ics",
    }

    # MOVE overwriting destination fails with 207 and leaves both collections intact.
    with pytest.raises(CalDavMultiStatusError) as move_exc:
        await client.move_collection(src_url, dst_url)
    assert move_exc.value.status == 207
    assert move_exc.value.errors[0].href == "/lock-dst/locked.ics"
    assert move_exc.value.errors[0].status == 423
    assert {i.href for i in await client.propfind(src_url, depth=1)} == {
        "/lock-src/",
        "/lock-src/keep.ics",
    }

    # Supplying the descendant lock token in a tagged If header allows MOVE to succeed.
    assert (
        await client.move_collection(
            src_url,
            dst_url,
            if_header=f"<{locked_url}> (<{lock.token}>)",
        )
        == 204
    )
    assert {i.href for i in await client.propfind(dst_url, depth=1)} == {
        "/lock-dst/",
        "/lock-dst/keep.ics",
    }
