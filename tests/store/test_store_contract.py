"""Shared CalendarStore contract test suite verifying in-memory and file-backed SQLite parity."""

from collections.abc import AsyncGenerator
from pathlib import Path

import pytest

from icaldav.store.memory import MemoryStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarResource, CalendarStore, CollectionKind
from icaldav.webdav.protocol import Depth, LockScope
from icaldav.webdav.store.protocols import WebDavStore
from icaldav.webdav.store.types import (
    CollectionPath,
    InvalidSyncTokenError,
    NewLock,
    PropertyTag,
    ResourcePath,
    SyncToken,
)

SAMPLE_ICS_1 = """BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Example Corp.//EN
BEGIN:VEVENT
UID:event-1
SUMMARY:Meeting 1
END:VEVENT
END:VCALENDAR"""

SAMPLE_ICS_2 = """BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Example Corp.//EN
BEGIN:VEVENT
UID:event-2
SUMMARY:Meeting 2
END:VEVENT
END:VCALENDAR"""


@pytest.fixture(params=["memory", "sqlite-file"])
async def store(
    request: pytest.FixtureRequest, tmp_path: Path
) -> AsyncGenerator[CalendarStore]:
    """Yield freshly initialized CalendarStore instances for in-memory and file-backed SQLite."""
    if request.param == "memory":
        backend: CalendarStore = MemoryStore()
    elif request.param == "sqlite-file":
        backend = SQLiteStore(tmp_path / "contract.db")
    else:
        raise ValueError(f"Unknown store backend: {request.param}")
    try:
        yield backend
    finally:
        await backend.close()


async def test_store_collection_lifecycle(store: CalendarStore) -> None:
    """Verify collection existence, kind classification, and creation across stores."""
    coll = CollectionPath.parse("/work")
    assert await store.collection_exists(coll) is False
    assert await store.get_collection_kind(coll) is None

    await store.create_collection(coll, kind=CollectionKind.CALENDAR)
    assert await store.collection_exists(coll) is True
    assert await store.get_collection_kind(coll) == CollectionKind.CALENDAR

    plain = CollectionPath.parse("/plain")
    await store.create_collection(plain)
    assert await store.collection_exists(plain) is True
    assert await store.get_collection_kind(plain) == CollectionKind.COLLECTION

    # Duplicate create_collection raises FileExistsError per WebDavStore contract.
    with pytest.raises(FileExistsError):
        await store.create_collection(plain, kind=CollectionKind.CALENDAR)
    assert await store.get_collection_kind(plain) == CollectionKind.COLLECTION


async def test_store_rejects_calendar_resources_in_ordinary_collection(
    store: CalendarStore,
) -> None:
    """Ordinary WebDAV collections reject save, copy, and move of calendar resources."""
    cal = CollectionPath.parse("/work")
    plain = CollectionPath.parse("/plain")
    await store.create_collection(cal, kind=CollectionKind.CALENDAR)
    await store.create_collection(plain, kind=CollectionKind.COLLECTION)
    src = ResourcePath.parse("/work/ev.ics")
    dst = ResourcePath.parse("/plain/ev.ics")
    await store.save_resource(
        CalendarResource(path=src, etag="e1", ics_data=SAMPLE_ICS_1, uid="uid-1")
    )

    with pytest.raises(PermissionError):
        await store.save_resource(
            CalendarResource(path=dst, etag="e2", ics_data=SAMPLE_ICS_2, uid="uid-2")
        )
    with pytest.raises(PermissionError):
        await store.copy_resource(src, dst)
    with pytest.raises(PermissionError):
        await store.move_resource(src, dst)


async def test_store_list_and_delete_collection(store: CalendarStore) -> None:
    """list_collections returns sorted paths; delete_collection cascades cleanly without prefix collisions."""
    assert await store.list_collections() == []

    work = CollectionPath.parse("/work")
    alpha = CollectionPath.parse("/alpha")
    work2 = CollectionPath.parse("/work2")
    work_a = CollectionPath.parse("/work_a")
    for coll in (work, alpha, work2, work_a):
        await store.create_collection(coll, kind=CollectionKind.CALENDAR)
    assert await store.list_collections() == [alpha, work, work2, work_a]

    ev1 = ResourcePath.parse("/work/ev1.ics")
    ev2 = ResourcePath.parse("/work/ev2.ics")
    other_ev = ResourcePath.parse("/work2/ev.ics")
    await store.save_resource(
        CalendarResource(path=ev1, etag="e1", ics_data=SAMPLE_ICS_1, uid="uid-1")
    )
    await store.save_resource(
        CalendarResource(path=ev2, etag="e2", ics_data=SAMPLE_ICS_2, uid="uid-2")
    )
    await store.save_resource(
        CalendarResource(path=other_ev, etag="e3", ics_data=SAMPLE_ICS_1, uid="uid-3")
    )
    assert await store.delete_resource(ev2) is True

    tag = PropertyTag("http://example.com/ns", "color")
    for target, val in (
        (CollectionPath.parse("/"), "root"),
        (work, "blue"),
        (ev1, "res-blue"),
        (work2, "green"),
        (other_ev, "res-green"),
        (work_a, "yellow"),
    ):
        await store.set_properties(target, {tag: val})
        await store.set_acl(target, f'[{{"t":"{val}"}}]')

    assert await store.delete_collection(CollectionPath.parse("/missing")) is False
    assert await store.delete_collection(CollectionPath.parse("/work/")) is True
    assert await store.delete_collection(work) is False
    assert await store.list_collections() == [alpha, work2, work_a]

    assert await store.collection_exists(work) is False
    assert await store.get_sync_token(work) is None
    assert await store.get_resources(work) == []
    assert await store.get_properties(work) == {}
    assert await store.get_properties(ev1) == {}
    assert await store.get_acl(work) is None
    assert await store.get_acl(ev1) is None

    # Sibling, prefix-colliding, and root rows remain untouched
    assert await store.get_properties(CollectionPath.parse("/")) == {tag: "root"}
    assert await store.get_acl(CollectionPath.parse("/")) == '[{"t":"root"}]'
    assert await store.get_properties(work2) == {tag: "green"}
    assert await store.get_properties(other_ev) == {tag: "res-green"}
    assert await store.get_acl(work2) == '[{"t":"green"}]'
    assert await store.get_acl(other_ev) == '[{"t":"res-green"}]'
    assert await store.get_properties(work_a) == {tag: "yellow"}
    assert await store.get_acl(work_a) == '[{"t":"yellow"}]'

    # Recreating starts clean with reset sync history and no leaked tombstones
    await store.create_collection(work, kind=CollectionKind.CALENDAR)
    assert await store.get_sync_token(work) == SyncToken.for_collection(work, 0).uri
    fresh = await store.get_changes_since(work, sync_token=None)
    assert fresh.changed == []
    assert fresh.deleted_hrefs == []


@pytest.mark.parametrize("raw_root", ["/", ""])
async def test_store_delete_collection_rejects_root(
    store: CalendarStore, raw_root: str
) -> None:
    """delete_collection refuses to delete the root collection or clear root metadata."""
    root = CollectionPath.parse("/")
    tag = PropertyTag("http://example.com/ns", "marker")
    await store.set_properties(root, {tag: "keep"})
    await store.set_acl(root, '[{"root":true}]')

    with pytest.raises(ValueError, match="root collection"):
        await store.delete_collection(CollectionPath.parse(raw_root))

    assert isinstance(store, WebDavStore)
    assert await store.get_collection_meta(root) is not None
    assert await store.get_properties(root) == {tag: "keep"}
    assert await store.get_acl(root) == '[{"root":true}]'


async def test_store_sync_token_management(store: CalendarStore) -> None:
    """Verify server-issued sync tokens advance monotonically across mutations."""
    coll = CollectionPath.parse("/work")
    assert await store.get_sync_token(coll) is None

    await store.create_collection(coll, kind=CollectionKind.CALENDAR)
    assert await store.get_sync_token(coll) == SyncToken.for_collection(coll, 0).uri

    res_path = ResourcePath.parse("/work/event1.ics")
    await store.save_resource(
        CalendarResource(path=res_path, etag="e1", ics_data=SAMPLE_ICS_1, uid="uid-1")
    )
    assert await store.get_sync_token(coll) == SyncToken.for_collection(coll, 1).uri

    assert await store.delete_resource(res_path) is True
    assert await store.get_sync_token(coll) == SyncToken.for_collection(coll, 2).uri


async def test_store_resource_crud(store: CalendarStore) -> None:
    """Verify complete CRUD lifecycle across store implementations."""
    res_path = ResourcePath.parse("/work/event1.ics")
    assert await store.get_resource(res_path) is None

    resource = CalendarResource(
        path=res_path,
        etag="etag-123",
        ics_data=SAMPLE_ICS_1,
        uid="event-1",
    )
    await store.save_resource(resource)

    fetched = await store.get_resource(res_path)
    assert fetched is not None
    assert fetched.path.canonical == "/work/event1.ics"
    assert fetched.etag == "etag-123"
    assert fetched.ics_data == SAMPLE_ICS_1
    assert fetched.uid == "event-1"

    coll = CollectionPath.parse("/work")
    etags = await store.get_etags(coll)
    assert etags == {"/work/event1.ics": "etag-123"}

    all_res = await store.get_resources(coll)
    assert len(all_res) == 1
    assert all_res[0].path.canonical == "/work/event1.ics"

    # Delete existing returns True
    assert await store.delete_resource(res_path) is True
    assert await store.get_resource(res_path) is None
    assert await store.get_etags(coll) == {}

    # Delete non-existent returns False
    assert await store.delete_resource(res_path) is False


async def test_store_get_changes_since_and_tombstones(store: CalendarStore) -> None:
    """Verify initial sync, delta sync, tombstones, and limits across store implementations."""
    coll = CollectionPath.parse("/work")

    # 1. Initial sync on empty collection
    init_changes = await store.get_changes_since(coll, sync_token=None)
    assert init_changes.changed == []
    assert init_changes.deleted_hrefs == []
    assert init_changes.has_more is False
    token_0 = init_changes.sync_token

    # 2. Add two resources
    event1_path = ResourcePath.parse("/work/event1.ics")
    event2_path = ResourcePath.parse("/work/event2.ics")
    await store.save_resource(
        CalendarResource(
            path=event1_path,
            etag="etag-1",
            ics_data=SAMPLE_ICS_1,
            uid="event-1",
        )
    )
    await store.save_resource(
        CalendarResource(
            path=event2_path,
            etag="etag-2",
            ics_data=SAMPLE_ICS_2,
            uid="event-2",
        )
    )

    # 3. Delta sync since token_0 returns both new events
    changes_1 = await store.get_changes_since(coll, sync_token=token_0)
    assert len(changes_1.changed) == 2
    assert changes_1.deleted_hrefs == []
    token_1 = changes_1.sync_token

    # 4. Limit testing
    limited = await store.get_changes_since(coll, sync_token=token_0, limit=1)
    assert len(limited.changed) == 1
    assert limited.has_more is True

    # 5. Delete event1
    assert await store.delete_resource(event1_path) is True

    # 6. Delta sync since token_1 returns event1 as tombstone
    changes_2 = await store.get_changes_since(coll, sync_token=token_1)
    assert len(changes_2.changed) == 0
    assert changes_2.deleted_hrefs == ["/work/event1.ics"]
    token_2 = changes_2.sync_token

    # 7. Delta sync since token_2 returns no modifications
    changes_3 = await store.get_changes_since(coll, sync_token=token_2)
    assert len(changes_3.changed) == 0
    assert len(changes_3.deleted_hrefs) == 0


async def test_store_multipage_sync_pagination(store: CalendarStore) -> None:
    """RFC 6578 §3.7: Verify multi-page sync token iteration for initial and delta sync."""
    coll = CollectionPath.parse("/work")
    await store.create_collection(coll, kind=CollectionKind.CALENDAR)

    # 1. Add 4 resources
    for i in range(1, 5):
        await store.save_resource(
            CalendarResource(
                path=ResourcePath.parse(f"/work/event{i}.ics"),
                etag=f"etag-{i}",
                ics_data=f"BEGIN:VCALENDAR\nUID:event-{i}\nEND:VCALENDAR",
                uid=f"event-{i}",
            )
        )

    # 2. Initial sync pagination with limit=2
    page1 = await store.get_changes_since(coll, sync_token=None, limit=2)
    assert len(page1.changed) == 2
    assert page1.deleted_hrefs == []
    assert page1.has_more is True
    token_p1 = page1.sync_token

    page2 = await store.get_changes_since(coll, sync_token=token_p1, limit=2)
    assert len(page2.changed) == 2
    assert page2.deleted_hrefs == []
    assert page2.has_more is False
    token_p2 = page2.sync_token

    # Verify all 4 resources were returned across pages
    all_hrefs = [r.path.canonical for r in page1.changed + page2.changed]
    assert all_hrefs == [f"/work/event{i}.ics" for i in range(1, 5)]

    # 3. Delta changes: modify 1, delete 1, add 1 (3 total delta changes)
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/event1.ics"),
            etag="etag-1-updated",
            ics_data="BEGIN:VCALENDAR\nUID:event-1\nSUMMARY:Updated\nEND:VCALENDAR",
            uid="event-1",
        )
    )
    await store.delete_resource(ResourcePath.parse("/work/event2.ics"))
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/event5.ics"),
            etag="etag-5",
            ics_data="BEGIN:VCALENDAR\nUID:event-5\nEND:VCALENDAR",
            uid="event-5",
        )
    )

    # 4. Delta sync pagination with limit=2
    d_page1 = await store.get_changes_since(coll, sync_token=token_p2, limit=2)
    assert len(d_page1.changed) + len(d_page1.deleted_hrefs) == 2
    assert d_page1.has_more is True
    token_dp1 = d_page1.sync_token

    d_page2 = await store.get_changes_since(coll, sync_token=token_dp1, limit=2)
    assert len(d_page2.changed) + len(d_page2.deleted_hrefs) == 1
    assert d_page2.has_more is False
    token_dp2 = d_page2.sync_token

    # Verify delta changes across pages
    all_d_changed = [r.path.canonical for r in d_page1.changed + d_page2.changed]
    all_d_deleted = d_page1.deleted_hrefs + d_page2.deleted_hrefs
    assert set(all_d_changed) == {"/work/event1.ics", "/work/event5.ics"}
    assert all_d_deleted == ["/work/event2.ics"]

    # 5. Delta sync with final token returns no changes
    d_page3 = await store.get_changes_since(coll, sync_token=token_dp2, limit=2)
    assert d_page3.changed == []
    assert d_page3.deleted_hrefs == []
    assert d_page3.has_more is False


async def test_store_copy_resource(store: CalendarStore) -> None:
    """Verify COPY method in CalendarStore implementations."""
    coll_src = CollectionPath.parse("/work")
    coll_dst = CollectionPath.parse("/archive")
    await store.create_collection(coll_src, kind=CollectionKind.CALENDAR)
    await store.create_collection(coll_dst, kind=CollectionKind.CALENDAR)

    src_res = ResourcePath.parse("/work/meeting.ics")
    dst_res = ResourcePath.parse("/archive/meeting.ics")

    # 1. Copy non-existent source raises FileNotFoundError
    with pytest.raises(FileNotFoundError):
        await store.copy_resource(src_res, dst_res)

    # Save source resource & custom property
    await store.save_resource(
        CalendarResource(
            path=src_res,
            etag="etag-meet",
            ics_data=SAMPLE_ICS_1,
            uid="event-1",
        )
    )

    await store.set_properties(
        src_res, {PropertyTag("http://example.com/ns", "priority"): "high"}
    )

    # 2. Copy to non-existent collection raises FileNotFoundError
    with pytest.raises(FileNotFoundError):
        await store.copy_resource(
            src_res, ResourcePath.parse("/nonexistent/meeting.ics")
        )

    # 3. Copy creates new resource (returns False for overwritten)
    overwritten = await store.copy_resource(src_res, dst_res)
    assert overwritten is False

    copied = await store.get_resource(dst_res)
    assert copied is not None
    assert copied.ics_data == SAMPLE_ICS_1
    assert copied.etag == "etag-meet"
    props = await store.get_properties(dst_res)
    assert props.get(PropertyTag("http://example.com/ns", "priority")) == "high"

    # Source still exists
    assert await store.get_resource(src_res) is not None

    # 4. Copy with overwrite=False on existing destination raises FileExistsError
    with pytest.raises(FileExistsError):
        await store.copy_resource(src_res, dst_res, overwrite=False)

    # 5. Copy with overwrite=True returns True
    overwritten2 = await store.copy_resource(src_res, dst_res, overwrite=True)
    assert overwritten2 is True


async def test_store_move_resource(store: CalendarStore) -> None:
    """Verify MOVE method in CalendarStore implementations."""
    coll_src = CollectionPath.parse("/work")
    coll_dst = CollectionPath.parse("/archive")
    await store.create_collection(coll_src, kind=CollectionKind.CALENDAR)
    await store.create_collection(coll_dst, kind=CollectionKind.CALENDAR)

    src_res = ResourcePath.parse("/work/task.ics")
    dst_res = ResourcePath.parse("/archive/task.ics")

    await store.save_resource(
        CalendarResource(
            path=src_res,
            etag="etag-task",
            ics_data=SAMPLE_ICS_2,
            uid="event-2",
        )
    )

    await store.set_properties(
        src_res, {PropertyTag("http://example.com/ns", "tag"): "important"}
    )

    # Move to destination
    overwritten = await store.move_resource(src_res, dst_res)
    assert overwritten is False

    # Source is deleted
    assert await store.get_resource(src_res) is None
    # Destination exists with properties
    dest_item = await store.get_resource(dst_res)
    assert dest_item is not None
    assert dest_item.ics_data == SAMPLE_ICS_2
    props = await store.get_properties(dst_res)
    assert props.get(PropertyTag("http://example.com/ns", "tag")) == "important"


async def test_store_custom_properties(store: CalendarStore) -> None:
    """Verify setting, getting, and removing custom dead properties."""

    coll = CollectionPath.parse("/work")
    await store.create_collection(coll, kind=CollectionKind.CALENDAR)

    tag1 = PropertyTag("http://example.com/ns", "description")
    tag2 = PropertyTag("http://example.com/ns", "color")

    # Initially empty
    assert await store.get_properties(coll) == {}

    # Set properties
    await store.set_properties(coll, {tag1: "My Calendar", tag2: "blue"})
    props = await store.get_properties(coll)
    assert props == {tag1: "My Calendar", tag2: "blue"}

    # Remove one property
    await store.set_properties(coll, {}, remove_props=[tag2])
    props2 = await store.get_properties(coll)
    assert props2 == {tag1: "My Calendar"}


async def test_store_tombstone_deduplication_and_recreation(
    store: CalendarStore,
) -> None:
    """Verify recreating and re-deleting a resource does not duplicate tombstones."""
    coll = CollectionPath.parse("/work")
    await store.create_collection(coll, kind=CollectionKind.CALENDAR)

    res_path = ResourcePath.parse("/work/event1.ics")
    res_v1 = CalendarResource(
        path=res_path,
        etag="etag-v1",
        ics_data=SAMPLE_ICS_1,
        uid="event-1",
    )

    await store.save_resource(res_v1)
    token_1 = (await store.get_changes_since(coll, sync_token=None)).sync_token
    assert await store.delete_resource(res_path) is True

    res_v2 = CalendarResource(
        path=res_path,
        etag="etag-v2",
        ics_data=SAMPLE_ICS_2,
        uid="event-1",
    )
    await store.save_resource(res_v2)
    assert await store.delete_resource(res_path) is True

    changes = await store.get_changes_since(coll, sync_token=token_1)
    assert changes.changed == []
    assert changes.deleted_hrefs == ["/work/event1.ics"]


async def test_store_delete_and_copy_overwrite_wipe_dead_properties(
    store: CalendarStore,
) -> None:
    """delete_resource and copy_resource(overwrite=True) MUST wipe stale dead properties."""
    coll = CollectionPath.parse("/work/")
    other = CollectionPath.parse("/other/")
    await store.create_collection(coll, kind=CollectionKind.CALENDAR)
    await store.create_collection(other, kind=CollectionKind.CALENDAR)
    p1 = ResourcePath.parse("/work/e1.ics")
    p2 = ResourcePath.parse("/work/e2.ics")
    p_other = ResourcePath.parse("/other/e1.ics")
    tag = PropertyTag(namespace="urn:example:spec", name="tag")

    await store.save_resource(
        CalendarResource(path=p1, etag="e1", ics_data=SAMPLE_ICS_1, uid="event-1")
    )
    await store.save_resource(
        CalendarResource(path=p2, etag="e2", ics_data=SAMPLE_ICS_2, uid="event-2")
    )
    await store.save_resource(
        CalendarResource(
            path=p_other, etag="e-old", ics_data=SAMPLE_ICS_1, uid="event-1"
        )
    )
    await store.set_properties(coll, {tag: "coll-keep"}, [])
    await store.set_properties(p1, {tag: "stale-1"}, [])
    await store.set_properties(p2, {tag: "stale-2"}, [])
    await store.set_properties(p_other, {tag: "stale-other"}, [])

    # Deleting p1 wipes p1's dead properties without touching collection or sibling p2
    assert await store.delete_resource(p1) is True
    assert await store.get_properties(p1) == {}
    assert await store.get_properties(coll) == {tag: "coll-keep"}
    assert await store.get_properties(p2) == {tag: "stale-2"}

    # Recreating p1 has no dead properties; copying p1 -> p_other (overwrite=True) clears stale dead props
    await store.save_resource(
        CalendarResource(path=p1, etag="e1-new", ics_data=SAMPLE_ICS_1, uid="event-1")
    )
    assert await store.copy_resource(p1, p_other, overwrite=True) is True
    assert await store.get_properties(p_other) == {}


async def test_store_sync_token_zero_reports_ephemeral_create_delete(
    store: CalendarStore,
) -> None:
    """RFC 6578 §3.5.2: explicit empty-collection token is incremental, not initial sync."""
    coll = CollectionPath.parse("/work/")
    await store.create_collection(coll, kind=CollectionKind.CALENDAR)

    tok0 = SyncToken.for_collection(coll, 0).uri
    init_empty = await store.get_changes_since(coll, sync_token=None)
    assert init_empty.sync_token == tok0

    noop = await store.get_changes_since(coll, sync_token=tok0)
    assert noop.changed == []
    assert noop.deleted_hrefs == []
    assert noop.sync_token == tok0

    res_path = ResourcePath.parse("/work/ephemeral.ics")
    await store.save_resource(
        CalendarResource(
            path=res_path, etag="e1", ics_data=SAMPLE_ICS_1, uid="ephemeral-1"
        )
    )
    assert await store.delete_resource(res_path) is True

    # Syncing with explicit initial collection token MUST report the ephemeral deletion as removed
    delta = await store.get_changes_since(coll, sync_token=init_empty.sync_token)
    assert delta.changed == []
    assert delta.deleted_hrefs == ["/work/ephemeral.ics"]
    assert delta.sync_token == SyncToken.for_collection(coll, 2).uri

    # Meanwhile an initial sync (sync_token=None, "", or whitespace) MUST NOT emit tombstones
    for empty_tok in (None, "", "   "):
        initial = await store.get_changes_since(coll, sync_token=empty_tok)
        assert initial.changed == []
        assert initial.deleted_hrefs == []


async def test_store_invalid_and_foreign_sync_tokens_raise(
    store: CalendarStore,
) -> None:
    """RFC 6578 §3.2: unrecognized, unissued future, and foreign-collection tokens raise InvalidSyncTokenError."""
    coll_work = CollectionPath.parse("/work/")
    coll_other = CollectionPath.parse("/other/")
    await store.create_collection(coll_work, kind=CollectionKind.CALENDAR)
    await store.create_collection(coll_other, kind=CollectionKind.CALENDAR)
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/other/x.ics"),
            etag="e-x",
            ics_data=SAMPLE_ICS_1,
            uid="uid-x",
        )
    )
    other_tok = (await store.get_changes_since(coll_other, sync_token=None)).sync_token

    for bad_token in (
        "https://example.com/bogus",
        "data:,0",
        "data:,999999",
        SyncToken.for_collection(coll_work, 999).uri,
        other_tok,
    ):
        with pytest.raises(InvalidSyncTokenError):
            await store.get_changes_since(coll_work, sync_token=bad_token)

    # Non-existent collection rejects even a matching seq=0 token
    missing_coll = CollectionPath.parse("/nonexistent/")
    with pytest.raises(InvalidSyncTokenError):
        await store.get_changes_since(
            missing_coll, sync_token=SyncToken.for_collection(missing_coll, 0).uri
        )


async def test_store_find_resource_by_uid(store: CalendarStore) -> None:
    """find_resource_by_uid performs collection-scoped UID lookup and tracks updates/deletes."""
    coll_a = CollectionPath.parse("/a/")
    coll_b = CollectionPath.parse("/b/")
    await store.create_collection(coll_a, kind=CollectionKind.CALENDAR)
    await store.create_collection(coll_b, kind=CollectionKind.CALENDAR)

    p1 = ResourcePath.parse("/a/1.ics")
    p2 = ResourcePath.parse("/b/1.ics")
    await store.save_resource(
        CalendarResource(path=p1, etag="e1", ics_data=SAMPLE_ICS_1, uid="uid-shared")
    )
    await store.save_resource(
        CalendarResource(path=p2, etag="e2", ics_data=SAMPLE_ICS_1, uid="uid-shared")
    )

    assert await store.find_resource_by_uid(coll_a, "uid-shared") == p1
    assert (
        await store.find_resource_by_uid(coll_a, "uid-shared", exclude_path=p1) is None
    )
    assert await store.find_resource_by_uid(coll_b, "uid-shared") == p2
    assert await store.find_resource_by_uid(coll_a, "missing-uid") is None

    # Updating UID updates the index
    await store.save_resource(
        CalendarResource(path=p1, etag="e3", ics_data=SAMPLE_ICS_2, uid="uid-renamed")
    )
    assert await store.find_resource_by_uid(coll_a, "uid-shared") is None
    assert await store.find_resource_by_uid(coll_a, "uid-renamed") == p1

    # Deleting removes from the index without affecting coll_b
    assert await store.delete_resource(p1) is True
    assert await store.find_resource_by_uid(coll_a, "uid-renamed") is None
    assert await store.find_resource_by_uid(coll_b, "uid-shared") == p2


async def test_store_same_collection_move_paginated_sync_lossless(
    store: CalendarStore,
) -> None:
    """Same-collection MOVE rename must remain lossless under limit=1 paginated sync."""
    coll = CollectionPath.parse("/work/")
    await store.create_collection(coll, kind=CollectionKind.CALENDAR)
    src = ResourcePath.parse("/work/old.ics")
    dst = ResourcePath.parse("/work/new.ics")
    await store.save_resource(
        CalendarResource(path=src, etag="e1", ics_data=SAMPLE_ICS_1, uid="event-1")
    )
    tok = (await store.get_changes_since(coll, sync_token=None)).sync_token

    assert await store.move_resource(src, dst, overwrite=False) is False

    seen_changed: list[str] = []
    seen_deleted: list[str] = []
    cur = tok
    for _ in range(5):
        page = await store.get_changes_since(coll, sync_token=cur, limit=1)
        seen_changed.extend(r.href for r in page.changed)
        seen_deleted.extend(page.deleted_hrefs)
        cur = page.sync_token
        if not page.has_more:
            break
    assert seen_changed == ["/work/new.ics"]
    assert seen_deleted == ["/work/old.ics"]


async def test_store_paginated_sync_orders_by_token_id_with_exact_tokens(
    store: CalendarStore,
) -> None:
    """CalendarStore contract (RFC 6578 §3.6/§3.7): paginate in token_id order with exact page tokens."""
    coll = CollectionPath.parse("/work")
    await store.create_collection(coll, kind=CollectionKind.CALENDAR)

    for name, uid in (("z.ics", "uid-z"), ("m.ics", "uid-m"), ("a.ics", "uid-a")):
        await store.save_resource(
            CalendarResource(
                path=ResourcePath.parse(f"/work/{name}"),
                etag=f"etag-{name}",
                ics_data=f"BEGIN:VCALENDAR\nUID:{uid}\nEND:VCALENDAR",
                uid=uid,
            )
        )

    init_p1 = await store.get_changes_since(coll, sync_token=None, limit=1)
    assert [r.href for r in init_p1.changed] == ["/work/z.ics"]
    assert init_p1.deleted_hrefs == []
    assert init_p1.has_more is True
    assert init_p1.sync_token == SyncToken.for_collection(coll, 1).uri

    init_p2 = await store.get_changes_since(
        coll, sync_token=init_p1.sync_token, limit=1
    )
    assert [r.href for r in init_p2.changed] == ["/work/m.ics"]
    assert init_p2.deleted_hrefs == []
    assert init_p2.has_more is True
    assert init_p2.sync_token == SyncToken.for_collection(coll, 2).uri

    init_p3 = await store.get_changes_since(
        coll, sync_token=init_p2.sync_token, limit=1
    )
    assert [r.href for r in init_p3.changed] == ["/work/a.ics"]
    assert init_p3.deleted_hrefs == []
    assert init_p3.has_more is False
    assert init_p3.sync_token == SyncToken.for_collection(coll, 3).uri

    # Non-alphabetical delta mutations: modify z (4), delete m (5), add b (6)
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/z.ics"),
            etag="etag-z-v2",
            ics_data="BEGIN:VCALENDAR\nUID:uid-z\nSUMMARY:Updated\nEND:VCALENDAR",
            uid="uid-z",
        )
    )
    assert await store.delete_resource(ResourcePath.parse("/work/m.ics")) is True
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/b.ics"),
            etag="etag-b",
            ics_data="BEGIN:VCALENDAR\nUID:uid-b\nEND:VCALENDAR",
            uid="uid-b",
        )
    )

    delta_p1 = await store.get_changes_since(
        coll, sync_token=init_p3.sync_token, limit=2
    )
    assert [r.href for r in delta_p1.changed] == ["/work/z.ics"]
    assert delta_p1.deleted_hrefs == ["/work/m.ics"]
    assert delta_p1.has_more is True
    assert delta_p1.sync_token == SyncToken.for_collection(coll, 5).uri

    delta_p2 = await store.get_changes_since(
        coll, sync_token=delta_p1.sync_token, limit=2
    )
    assert [r.href for r in delta_p2.changed] == ["/work/b.ics"]
    assert delta_p2.deleted_hrefs == []
    assert delta_p2.has_more is False
    assert delta_p2.sync_token == SyncToken.for_collection(coll, 6).uri

    delta_done = await store.get_changes_since(
        coll, sync_token=delta_p2.sync_token, limit=2
    )
    assert delta_done.changed == []
    assert delta_done.deleted_hrefs == []
    assert delta_done.has_more is False
    assert delta_done.sync_token == SyncToken.for_collection(coll, 6).uri


async def test_store_copy_and_move_collection_validation(store: CalendarStore) -> None:
    """copy_collection/move_collection enforce overlap, leaf, depth, existence, and overwrite."""
    src = CollectionPath.parse("/src")
    dst = CollectionPath.parse("/dst")
    cal_parent = CollectionPath.parse("/cal_parent")
    home = CollectionPath.parse("/home")
    nested = CollectionPath.parse("/home/child")
    await store.create_collection(src, kind=CollectionKind.CALENDAR)
    await store.create_collection(cal_parent, kind=CollectionKind.CALENDAR)
    await store.create_collection(home, kind=CollectionKind.COLLECTION)
    await store.create_collection(nested, kind=CollectionKind.COLLECTION)
    with pytest.raises(ValueError, match="root"):
        await store.copy_collection(CollectionPath.parse("/"), dst)
    with pytest.raises(ValueError, match="root"):
        await store.move_collection(src, CollectionPath.parse("/"))
    with pytest.raises(ValueError, match="ancestor/descendant"):
        await store.copy_collection(home, nested)
    with pytest.raises(ValueError, match="child collections"):
        await store.copy_collection(home, dst)
    with pytest.raises(FileNotFoundError):
        await store.copy_collection(src, CollectionPath.parse("/missing/sub"))
    with pytest.raises(PermissionError):
        await store.copy_collection(src, CollectionPath.parse("/cal_parent/sub"))
    with pytest.raises(ValueError, match="depth"):
        await store.copy_collection(src, dst, depth="1")
    with pytest.raises(FileNotFoundError):
        await store.copy_collection(CollectionPath.parse("/missing"), dst)
    with pytest.raises(FileNotFoundError):
        await store.move_collection(CollectionPath.parse("/missing"), dst)
    with pytest.raises(FileExistsError):
        await store.copy_collection(src, src, overwrite=False)
    with pytest.raises(FileExistsError):
        await store.move_collection(src, src, overwrite=False)
    assert await store.copy_collection(src, src, overwrite=True) is True
    assert await store.move_collection(src, src, overwrite=True) is True


async def test_store_copy_collection_depth_metadata_acl_locks_and_overwrite(
    store: CalendarStore,
) -> None:
    """copy_collection duplicates kind/props, omits ACL/locks, and clears overwritten dest members."""
    src = CollectionPath.parse("/src")
    dst = CollectionPath.parse("/dst")
    dst_shallow = CollectionPath.parse("/shallow")
    tag = PropertyTag("urn:example:spec", "color")
    stale_tag = PropertyTag("urn:example:spec", "stale")

    await store.create_collection(src, kind=CollectionKind.CALENDAR)
    await store.set_properties(src, {tag: "blue"})
    await store.set_acl(src, '[{"principal":"all","grant":["read"]}]')
    src_res = ResourcePath.parse("/src/one.ics")
    await store.save_resource(
        CalendarResource(path=src_res, etag="e1", ics_data=SAMPLE_ICS_1, uid="uid-1")
    )
    await store.set_properties(src_res, {tag: "item"})
    await store.create_lock(
        NewLock(
            token="urn:uuid:src-lock",
            lock_root=src,
            scope=LockScope.EXCLUSIVE,
            depth=Depth.ZERO,
            timeout_seconds=3600,
        )
    )

    assert await store.copy_collection(src, dst_shallow, depth="0") is False
    assert await store.get_collection_kind(dst_shallow) == CollectionKind.CALENDAR
    assert await store.get_resources(dst_shallow) == []
    assert await store.get_properties(dst_shallow) == {tag: "blue"}
    assert await store.get_acl(dst_shallow) is None
    assert await store.get_locks_in_scope(dst_shallow) == []

    await store.create_collection(dst, kind=CollectionKind.CALENDAR)
    await store.set_properties(dst, {stale_tag: "old"})
    dst_old = ResourcePath.parse("/dst/old.ics")
    await store.save_resource(
        CalendarResource(path=dst_old, etag="e-old", ics_data=SAMPLE_ICS_2, uid="uid-2")
    )
    await store.create_lock(
        NewLock(
            token="urn:uuid:dst-lock",
            lock_root=dst,
            scope=LockScope.EXCLUSIVE,
            depth=Depth.ZERO,
            timeout_seconds=3600,
        )
    )
    tok_before = (await store.get_changes_since(dst, sync_token=None)).sync_token

    assert (
        await store.copy_collection(src, dst, depth="infinity", overwrite=True) is True
    )
    assert [r.href for r in await store.get_resources(dst)] == ["/dst/one.ics"]
    assert await store.get_properties(dst) == {tag: "blue"}
    assert await store.get_properties(ResourcePath.parse("/dst/one.ics")) == {
        tag: "item"
    }
    assert await store.get_acl(dst) is None
    assert [lk.token for lk in await store.get_locks_in_scope(dst)] == [
        "urn:uuid:dst-lock"
    ]
    delta = await store.get_changes_since(dst, sync_token=tok_before)
    assert [r.href for r in delta.changed] == ["/dst/one.ics"]
    assert delta.deleted_hrefs == ["/dst/old.ics"]


async def test_store_move_collection_and_ordinary_overwrite_invalidates_sync_token(
    store: CalendarStore,
) -> None:
    """Ordinary overwrite of a calendar invalidates prior sync tokens even after calendar restore."""
    cal_src = CollectionPath.parse("/cal-src")
    cal_dst = CollectionPath.parse("/cal-dst")
    ordinary = CollectionPath.parse("/ord")
    tag = PropertyTag("urn:example:spec", "note")

    await store.create_collection(cal_dst, kind=CollectionKind.CALENDAR)
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/cal-dst/a.ics"),
            etag="e1",
            ics_data=SAMPLE_ICS_1,
            uid="uid-a",
        )
    )
    old_tok = (await store.get_changes_since(cal_dst, sync_token=None)).sync_token

    await store.create_collection(ordinary, kind=CollectionKind.COLLECTION)
    await store.set_properties(ordinary, {tag: "plain"})
    await store.set_acl(ordinary, "[]")
    await store.create_lock(
        NewLock(
            token="urn:uuid:ord-lock",
            lock_root=ordinary,
            scope=LockScope.EXCLUSIVE,
            depth=Depth.ZERO,
            timeout_seconds=3600,
        )
    )

    assert await store.move_collection(ordinary, cal_dst, overwrite=True) is True
    assert await store.collection_exists(ordinary) is False
    assert await store.get_collection_kind(cal_dst) == CollectionKind.COLLECTION
    assert await store.get_properties(cal_dst) == {tag: "plain"}
    assert await store.get_acl(cal_dst) == "[]"
    assert await store.get_locks_in_scope(cal_dst) == []

    await store.create_collection(cal_src, kind=CollectionKind.CALENDAR)
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/cal-src/b.ics"),
            etag="e2",
            ics_data=SAMPLE_ICS_2,
            uid="uid-b",
        )
    )
    assert await store.move_collection(cal_src, cal_dst, overwrite=True) is True
    assert await store.get_collection_kind(cal_dst) == CollectionKind.CALENDAR
    with pytest.raises(InvalidSyncTokenError):
        await store.get_changes_since(cal_dst, sync_token=old_tok)

    # Same sync-token invalidation invariant holds when COPY overwrites with an ordinary collection.
    copy_tok = (await store.get_changes_since(cal_dst, sync_token=None)).sync_token
    await store.create_collection(ordinary, kind=CollectionKind.COLLECTION)
    await store.create_collection(cal_src, kind=CollectionKind.CALENDAR)
    assert await store.copy_collection(ordinary, cal_dst, overwrite=True) is True
    assert await store.copy_collection(cal_src, cal_dst, overwrite=True) is True
    with pytest.raises(InvalidSyncTokenError):
        await store.get_changes_since(cal_dst, sync_token=copy_tok)


async def test_store_delete_collection_cascades_nested_subtree(
    store: CalendarStore,
) -> None:
    """delete_collection removes nested descendant collections and metadata without touching prefix siblings."""
    home = CollectionPath.parse("/calendars")
    user_home = CollectionPath.parse("/calendars/alice")
    bob_home = CollectionPath.parse("/calendars/bob")
    work = CollectionPath.parse("/calendars/alice/work")
    sibling = CollectionPath.parse("/calendars2")
    res = ResourcePath.parse("/calendars/alice/work/ev.ics")
    prop_tag = PropertyTag("DAV:", "displayname")

    await store.create_collection(home, kind=CollectionKind.COLLECTION)
    await store.create_collection(user_home, kind=CollectionKind.COLLECTION)
    await store.create_collection(bob_home, kind=CollectionKind.COLLECTION)
    await store.create_collection(work, kind=CollectionKind.CALENDAR)
    await store.create_collection(sibling, kind=CollectionKind.COLLECTION)
    await store.save_resource(
        CalendarResource(path=res, etag="e1", ics_data=SAMPLE_ICS_1, uid="uid-1")
    )
    await store.set_properties(work, {prop_tag: "Work"})
    await store.set_properties(res, {prop_tag: "Event"})
    await store.set_acl(work, "[]")
    await store.set_acl(res, "[]")
    await store.create_lock(
        NewLock(
            token="urn:uuid:nested-lock",
            lock_root=res,
            scope=LockScope.EXCLUSIVE,
            depth=Depth.ZERO,
            timeout_seconds=None,
        )
    )
    await store.set_properties(sibling, {prop_tag: "Keep"})

    assert await store.delete_collection(user_home) is True
    assert await store.collection_exists(user_home) is False
    assert await store.collection_exists(work) is False
    assert await store.get_resource(res) is None
    assert await store.get_properties(work) == {}
    assert await store.get_properties(res) == {}
    assert await store.get_acl(work) is None
    assert await store.get_acl(res) is None
    assert await store.get_lock("urn:uuid:nested-lock") is None
    assert await store.collection_exists(home) is True
    assert await store.collection_exists(bob_home) is True

    assert await store.delete_collection(home) is True
    assert await store.collection_exists(home) is False
    assert await store.collection_exists(bob_home) is False
    assert await store.collection_exists(sibling) is True
    assert await store.get_properties(sibling) == {prop_tag: "Keep"}


async def test_store_copy_and_move_nested_leaf_collection(store: CalendarStore) -> None:
    """copy_collection and move_collection support nested leaf collections under ordinary parents."""
    home = CollectionPath.parse("/home")
    src = CollectionPath.parse("/home/src")
    copied = CollectionPath.parse("/home/copied")
    moved = CollectionPath.parse("/home/moved")
    await store.create_collection(home, kind=CollectionKind.COLLECTION)
    await store.create_collection(src, kind=CollectionKind.CALENDAR)
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/home/src/ev.ics"),
            etag="e1",
            ics_data=SAMPLE_ICS_1,
            uid="uid-1",
        )
    )
    assert await store.copy_collection(src, copied) is False
    assert (
        await store.get_resource(ResourcePath.parse("/home/copied/ev.ics")) is not None
    )
    assert await store.move_collection(copied, moved) is False
    assert await store.collection_exists(copied) is False
    assert (
        await store.get_resource(ResourcePath.parse("/home/moved/ev.ics")) is not None
    )
