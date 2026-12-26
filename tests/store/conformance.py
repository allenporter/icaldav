"""Reusable conformance test suite for `CalendarStore` implementations.

Custom `CalendarStore` backends can verify protocol parity by subclassing
`CalendarStoreConformance` in a pytest module and defining a `store` fixture
that yields a fresh empty store per test:

    class TestMyStoreConformance(CalendarStoreConformance):
        @pytest.fixture
        async def store(self, tmp_path: Path) -> AsyncGenerator[CalendarStore]:
            backend = MyStore(tmp_path / "store")
            try:
                yield backend
            finally:
                await backend.close()

Only public `CalendarStore` protocol methods and shared domain types are used.
Sync tokens are treated as opaque RFC 6578 URIs; SQLite-specific token format
and exact counter cadence checks live in `tests/store/test_sqlite.py`.
"""

from __future__ import annotations

import asyncio

import pytest

from icaldav.store.types import CalendarResource, CalendarStore, CollectionKind
from icaldav.webdav.protocol import Depth, LockScope
from icaldav.webdav.store.types import (
    CollectionPath,
    InvalidSyncTokenError,
    LockConflictError,
    NewLock,
    PropertyTag,
    ResourcePath,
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


class CalendarStoreConformance:
    """Reusable contract tests covering the public `CalendarStore` protocol.

    Subclasses must define a `store` pytest fixture yielding a fresh empty
    `CalendarStore` instance for each test method.
    """

    async def test_store_collection_lifecycle(self, store: CalendarStore) -> None:
        """Verify collection existence, kind classification, and duplicate rejection."""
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

        # Duplicate create_collection raises FileExistsError per CalendarStore contract.
        with pytest.raises(FileExistsError):
            await store.create_collection(plain, kind=CollectionKind.CALENDAR)
        assert await store.get_collection_kind(plain) == CollectionKind.COLLECTION

    async def test_store_rejects_calendar_resources_in_ordinary_collection(
        self,
        store: CalendarStore,
    ) -> None:
        """Ordinary WebDAV collections reject save_resource while allowing COPY/MOVE with cleared UIDs."""
        cal = CollectionPath.parse("/work")
        plain = CollectionPath.parse("/plain")
        await store.create_collection(cal, kind=CollectionKind.CALENDAR)
        await store.create_collection(plain, kind=CollectionKind.COLLECTION)
        src = ResourcePath.parse("/work/ev.ics")
        dst1 = ResourcePath.parse("/plain/ev1.ics")
        dst2 = ResourcePath.parse("/plain/ev2.ics")
        await store.save_resource(
            CalendarResource(path=src, etag="e1", ics_data=SAMPLE_ICS_1, uid="event-1")
        )

        with pytest.raises(PermissionError):
            await store.save_resource(
                CalendarResource(
                    path=dst1, etag="e2", ics_data=SAMPLE_ICS_2, uid="event-2"
                )
            )
        assert await store.copy_resource(src, dst1) is False
        # Duplicate calendar UIDs are permitted inside ordinary collections.
        assert await store.move_resource(src, dst2) is False
        assert await store.find_resource_by_uid(plain, "event-1") is None
        assert await store.copy_resource(dst1, src) is False
        assert await store.find_resource_by_uid(cal, "event-1") == src

    async def test_store_list_and_delete_collection(self, store: CalendarStore) -> None:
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
            CalendarResource(
                path=other_ev, etag="e3", ics_data=SAMPLE_ICS_1, uid="uid-3"
            )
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
        reset_tok = await store.get_sync_token(work)
        assert reset_tok is not None
        fresh = await store.get_changes_since(work, sync_token=None)
        assert fresh.sync_token == reset_tok
        assert fresh.changed == []
        assert fresh.deleted_hrefs == []

    @pytest.mark.parametrize("raw_root", ["/", ""])
    async def test_store_delete_collection_rejects_root(
        self,
        store: CalendarStore,
        raw_root: str,
    ) -> None:
        """delete_collection refuses to delete the root collection or clear root metadata."""
        root = CollectionPath.parse("/")
        tag = PropertyTag("http://example.com/ns", "marker")
        await store.set_properties(root, {tag: "keep"})
        await store.set_acl(root, '[{"root":true}]')

        with pytest.raises(ValueError):
            await store.delete_collection(CollectionPath.parse(raw_root))

        assert await store.get_properties(root) == {tag: "keep"}
        assert await store.get_acl(root) == '[{"root":true}]'

    async def test_store_resource_crud(self, store: CalendarStore) -> None:
        """Verify the complete CalendarStore resource CRUD lifecycle."""
        coll = CollectionPath.parse("/work")
        await store.create_collection(coll, kind=CollectionKind.CALENDAR)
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
        assert await store.get_etags(coll) == {"/work/event1.ics": "etag-123"}

        all_res = await store.get_resources(coll)
        assert len(all_res) == 1
        assert all_res[0].path.canonical == "/work/event1.ics"

        assert await store.delete_resource(res_path) is True
        assert await store.get_resource(res_path) is None
        assert await store.get_etags(coll) == {}
        assert await store.delete_resource(res_path) is False

    async def test_store_resource_overwrite_updates_etag_and_isolates_collections(
        self,
        store: CalendarStore,
    ) -> None:
        """Overwriting updates ETag, body, UID, and UTF-8 byte length while isolating collection ETag maps."""
        work = CollectionPath.parse("/work")
        work2 = CollectionPath.parse("/work2")
        await store.create_collection(work, kind=CollectionKind.CALENDAR)
        await store.create_collection(work2, kind=CollectionKind.CALENDAR)

        ev = ResourcePath.parse("/work/ev.ics")
        sib = ResourcePath.parse("/work2/ev.ics")
        utf8_ics = SAMPLE_ICS_2.replace("Meeting 2", "Café meeting")
        await store.save_resource(
            CalendarResource(path=ev, etag="etag-v1", ics_data=SAMPLE_ICS_1, uid="u-1")
        )
        await store.save_resource(
            CalendarResource(
                path=sib, etag="etag-sib", ics_data=SAMPLE_ICS_1, uid="u-s"
            )
        )
        await store.save_resource(
            CalendarResource(
                path=ev,
                etag="etag-v2",
                ics_data=utf8_ics,
                uid="u-2",
                content_length=999999,
            )
        )

        fetched = await store.get_resource(ev)
        assert fetched is not None
        assert fetched.etag == "etag-v2"
        assert fetched.ics_data == utf8_ics
        assert fetched.uid == "u-2"
        assert fetched.content_length == len(utf8_ics.encode("utf-8"))
        assert await store.get_etags(work) == {"/work/ev.ics": "etag-v2"}
        assert await store.get_etags(work2) == {"/work2/ev.ics": "etag-sib"}

    @pytest.mark.parametrize(
        "bad_ct",
        [
            "",
            " \t ",
            "\r\ntext/calendar",
            "text/calendar\r\n",
            "text/calendar\r\nX-Injected: 1",
            "text/calendar\nfoo",
            "text/calendar\x00",
        ],
    )
    async def test_store_save_resource_rejects_invalid_content_type(
        self,
        store: CalendarStore,
        bad_ct: str,
    ) -> None:
        """save_resource rejects empty, CR/LF, or NUL Content-Type values before mutating storage."""
        coll = CollectionPath.parse("/work")
        src = ResourcePath.parse("/work/ev.ics")
        await store.create_collection(coll, kind=CollectionKind.CALENDAR)
        tok_before = await store.get_sync_token(coll)
        with pytest.raises(ValueError):
            await store.save_resource(
                CalendarResource(
                    path=src,
                    etag="bad",
                    ics_data=SAMPLE_ICS_1,
                    uid="bad-ct",
                    content_type=bad_ct,
                )
            )
        assert await store.get_resource(src) is None
        assert await store.get_sync_token(coll) == tok_before

    async def test_store_delete_resource_on_collection_raises(
        self,
        store: CalendarStore,
    ) -> None:
        """delete_resource raises IsADirectoryError when targeting root or an existing collection."""
        coll = CollectionPath.parse("/work")
        await store.create_collection(coll, kind=CollectionKind.CALENDAR)
        with pytest.raises(IsADirectoryError):
            await store.delete_resource(ResourcePath.parse("/"))
        with pytest.raises(IsADirectoryError):
            await store.delete_resource(ResourcePath.parse("/work"))
        assert await store.collection_exists(coll) is True

    async def test_store_get_changes_since_and_tombstones(
        self,
        store: CalendarStore,
    ) -> None:
        """Verify initial sync, delta sync, tombstones, and limit truncation."""
        coll = CollectionPath.parse("/work")
        await store.create_collection(coll, kind=CollectionKind.CALENDAR)

        init_changes = await store.get_changes_since(coll, sync_token=None)
        assert init_changes.changed == []
        assert init_changes.deleted_hrefs == []
        assert init_changes.has_more is False
        token_0 = init_changes.sync_token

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

        changes_1 = await store.get_changes_since(coll, sync_token=token_0)
        assert len(changes_1.changed) == 2
        assert changes_1.deleted_hrefs == []
        assert changes_1.sync_token != token_0
        token_1 = changes_1.sync_token

        limited = await store.get_changes_since(coll, sync_token=token_0, limit=1)
        assert len(limited.changed) == 1
        assert limited.has_more is True

        assert await store.delete_resource(event1_path) is True
        changes_2 = await store.get_changes_since(coll, sync_token=token_1)
        assert changes_2.changed == []
        assert changes_2.deleted_hrefs == ["/work/event1.ics"]
        assert changes_2.sync_token != token_1

        changes_3 = await store.get_changes_since(coll, sync_token=changes_2.sync_token)
        assert changes_3.changed == []
        assert changes_3.deleted_hrefs == []

    async def test_store_paginated_sync_initial_and_delta(
        self,
        store: CalendarStore,
    ) -> None:
        """RFC 6578 §3.7: Multi-page initial and delta sync return every change without loss."""
        coll = CollectionPath.parse("/work")
        await store.create_collection(coll, kind=CollectionKind.CALENDAR)

        for i in range(1, 5):
            await store.save_resource(
                CalendarResource(
                    path=ResourcePath.parse(f"/work/event{i}.ics"),
                    etag=f"etag-{i}",
                    ics_data=f"BEGIN:VCALENDAR\nUID:event-{i}\nEND:VCALENDAR",
                    uid=f"event-{i}",
                )
            )

        page1 = await store.get_changes_since(coll, sync_token=None, limit=2)
        assert len(page1.changed) == 2
        assert page1.deleted_hrefs == []
        assert page1.has_more is True

        page2 = await store.get_changes_since(
            coll, sync_token=page1.sync_token, limit=2
        )
        assert len(page2.changed) == 2
        assert page2.deleted_hrefs == []
        assert page2.has_more is False
        assert {r.href for r in page1.changed + page2.changed} == {
            f"/work/event{i}.ics" for i in range(1, 5)
        }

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

        d_page1 = await store.get_changes_since(
            coll, sync_token=page2.sync_token, limit=2
        )
        assert len(d_page1.changed) + len(d_page1.deleted_hrefs) == 2
        assert d_page1.has_more is True

        d_page2 = await store.get_changes_since(
            coll, sync_token=d_page1.sync_token, limit=2
        )
        assert len(d_page2.changed) + len(d_page2.deleted_hrefs) == 1
        assert d_page2.has_more is False
        assert {r.href for r in d_page1.changed + d_page2.changed} == {
            "/work/event1.ics",
            "/work/event5.ics",
        }
        assert d_page1.deleted_hrefs + d_page2.deleted_hrefs == ["/work/event2.ics"]

        d_done = await store.get_changes_since(
            coll, sync_token=d_page2.sync_token, limit=2
        )
        assert d_done.changed == []
        assert d_done.deleted_hrefs == []
        assert d_done.has_more is False

    async def test_store_copy_resource(self, store: CalendarStore) -> None:
        """Verify resource COPY validation, metadata transfer, and overwrite behavior."""
        coll_src = CollectionPath.parse("/work")
        coll_dst = CollectionPath.parse("/archive")
        await store.create_collection(coll_src, kind=CollectionKind.CALENDAR)
        await store.create_collection(coll_dst, kind=CollectionKind.CALENDAR)

        src_res = ResourcePath.parse("/work/meeting.ics")
        dst_res = ResourcePath.parse("/archive/meeting.ics")
        tag = PropertyTag("http://example.com/ns", "priority")

        with pytest.raises(FileNotFoundError):
            await store.copy_resource(src_res, dst_res)

        await store.save_resource(
            CalendarResource(
                path=src_res,
                etag="etag-meet",
                ics_data=SAMPLE_ICS_1,
                uid="event-1",
            )
        )
        await store.set_properties(src_res, {tag: "high"})

        with pytest.raises(FileNotFoundError):
            await store.copy_resource(
                src_res, ResourcePath.parse("/nonexistent/meeting.ics")
            )

        assert await store.copy_resource(src_res, dst_res) is False
        copied = await store.get_resource(dst_res)
        assert copied is not None
        assert copied.ics_data == SAMPLE_ICS_1
        assert copied.etag == "etag-meet"
        assert await store.get_properties(dst_res) == {tag: "high"}
        assert await store.get_resource(src_res) is not None

        with pytest.raises(FileExistsError):
            await store.copy_resource(src_res, dst_res, overwrite=False)
        assert await store.copy_resource(src_res, dst_res, overwrite=True) is True

    async def test_store_self_copy_semantics(self, store: CalendarStore) -> None:
        """copy_resource(p, p) errors if missing or overwrite=False, and is a no-op if overwrite=True."""
        coll = CollectionPath.parse("/work")
        res_path = ResourcePath.parse("/work/e1.ics")
        prop_tag = PropertyTag("http://example.com/ns", "color")
        await store.create_collection(coll, kind=CollectionKind.CALENDAR)

        with pytest.raises(FileNotFoundError):
            await store.copy_resource(res_path, res_path)

        await store.save_resource(
            CalendarResource(
                path=res_path, etag="etag-1", ics_data=SAMPLE_ICS_1, uid="123"
            )
        )
        await store.set_acl(res_path, '[{"custom":1}]')
        await store.set_properties(res_path, {prop_tag: "blue"})
        tok_before = await store.get_sync_token(coll)

        with pytest.raises(FileExistsError):
            await store.copy_resource(res_path, res_path, overwrite=False)

        assert await store.copy_resource(res_path, res_path) is True
        assert await store.get_sync_token(coll) == tok_before
        assert await store.get_acl(res_path) == '[{"custom":1}]'
        assert await store.get_properties(res_path) == {prop_tag: "blue"}

    async def test_store_move_resource(self, store: CalendarStore) -> None:
        """Verify resource MOVE validation, ETag/property transfer, and overwrite behavior."""
        coll_src = CollectionPath.parse("/work")
        coll_dst = CollectionPath.parse("/archive")
        await store.create_collection(coll_src, kind=CollectionKind.CALENDAR)
        await store.create_collection(coll_dst, kind=CollectionKind.CALENDAR)

        src_res = ResourcePath.parse("/work/task.ics")
        dst_res = ResourcePath.parse("/archive/task.ics")
        tag = PropertyTag("http://example.com/ns", "tag")

        with pytest.raises(FileNotFoundError):
            await store.move_resource(src_res, dst_res)

        await store.save_resource(
            CalendarResource(
                path=src_res,
                etag="etag-task",
                ics_data=SAMPLE_ICS_2,
                uid="event-2",
            )
        )
        with pytest.raises(FileNotFoundError):
            await store.move_resource(src_res, ResourcePath.parse("/missing/task.ics"))

        await store.set_properties(src_res, {tag: "important"})
        assert await store.move_resource(src_res, dst_res) is False
        assert await store.get_resource(src_res) is None
        dest_item = await store.get_resource(dst_res)
        assert dest_item is not None
        assert dest_item.etag == "etag-task"
        assert dest_item.ics_data == SAMPLE_ICS_2
        assert await store.get_properties(dst_res) == {tag: "important"}

        await store.save_resource(
            CalendarResource(
                path=src_res, etag="etag-task-2", ics_data=SAMPLE_ICS_1, uid="event-1"
            )
        )
        with pytest.raises(FileExistsError):
            await store.move_resource(src_res, dst_res, overwrite=False)
        assert await store.move_resource(src_res, dst_res, overwrite=True) is True
        replaced = await store.get_resource(dst_res)
        assert replaced is not None
        assert replaced.etag == "etag-task-2"

    async def test_store_self_move_semantics(self, store: CalendarStore) -> None:
        """move_resource(p, p) errors if missing or overwrite=False, and is a no-op if overwrite=True."""
        coll = CollectionPath.parse("/work")
        res_path = ResourcePath.parse("/work/e1.ics")
        await store.create_collection(coll, kind=CollectionKind.CALENDAR)

        with pytest.raises(FileNotFoundError):
            await store.move_resource(res_path, res_path)

        await store.save_resource(
            CalendarResource(
                path=res_path, etag="etag-1", ics_data=SAMPLE_ICS_1, uid="123"
            )
        )
        tok_before = await store.get_sync_token(coll)
        with pytest.raises(FileExistsError):
            await store.move_resource(res_path, res_path, overwrite=False)
        assert await store.move_resource(res_path, res_path) is True
        assert await store.get_sync_token(coll) == tok_before
        assert await store.get_resource(res_path) is not None

    async def test_store_move_clears_orphaned_destination_metadata(
        self,
        store: CalendarStore,
    ) -> None:
        """move_resource clears orphaned dead properties and ACLs at dst even when dst resource is absent."""
        coll = CollectionPath.parse("/work")
        src = ResourcePath.parse("/work/src.ics")
        dst = ResourcePath.parse("/work/dst.ics")
        shared_tag = PropertyTag("http://example.com/ns", "shared")
        orphan_tag = PropertyTag("http://example.com/ns", "orphan")
        await store.create_collection(coll, kind=CollectionKind.CALENDAR)
        await store.save_resource(
            CalendarResource(path=src, etag="etag-1", ics_data=SAMPLE_ICS_1, uid="123")
        )
        await store.set_properties(src, {shared_tag: "from-src"})
        await store.set_properties(dst, {shared_tag: "stale", orphan_tag: "leftover"})
        await store.set_acl(dst, '[{"stale":1}]')

        assert await store.move_resource(src, dst) is False
        assert await store.get_properties(dst) == {shared_tag: "from-src"}
        assert await store.get_acl(dst) is None

    async def test_store_custom_properties(self, store: CalendarStore) -> None:
        """Verify setting, getting, and removing custom dead properties."""
        coll = CollectionPath.parse("/work")
        await store.create_collection(coll, kind=CollectionKind.CALENDAR)

        tag1 = PropertyTag("http://example.com/ns", "description")
        tag2 = PropertyTag("http://example.com/ns", "color")

        assert await store.get_properties(coll) == {}
        await store.set_properties(coll, {tag1: "My Calendar", tag2: "blue"})
        assert await store.get_properties(coll) == {tag1: "My Calendar", tag2: "blue"}

        await store.set_properties(coll, {}, remove_props=[tag2])
        assert await store.get_properties(coll) == {tag1: "My Calendar"}

    async def test_store_tombstone_deduplication_and_recreation(
        self,
        store: CalendarStore,
    ) -> None:
        """Verify recreating and re-deleting a resource does not duplicate tombstones."""
        coll = CollectionPath.parse("/work")
        await store.create_collection(coll, kind=CollectionKind.CALENDAR)

        res_path = ResourcePath.parse("/work/event1.ics")
        await store.save_resource(
            CalendarResource(
                path=res_path, etag="etag-v1", ics_data=SAMPLE_ICS_1, uid="event-1"
            )
        )
        token_1 = (await store.get_changes_since(coll, sync_token=None)).sync_token
        assert await store.delete_resource(res_path) is True

        await store.save_resource(
            CalendarResource(
                path=res_path, etag="etag-v2", ics_data=SAMPLE_ICS_2, uid="event-1"
            )
        )
        assert await store.delete_resource(res_path) is True

        changes = await store.get_changes_since(coll, sync_token=token_1)
        assert changes.changed == []
        assert changes.deleted_hrefs == ["/work/event1.ics"]

    async def test_store_delete_and_copy_overwrite_wipe_dead_properties(
        self,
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
            CalendarResource(
                path=p1, etag="e1-new", ics_data=SAMPLE_ICS_1, uid="event-1"
            )
        )
        assert await store.copy_resource(p1, p_other, overwrite=True) is True
        assert await store.get_properties(p_other) == {}

    async def test_store_sync_token_zero_reports_ephemeral_create_delete(
        self,
        store: CalendarStore,
    ) -> None:
        """RFC 6578 §3.5.2: explicit empty-collection token is incremental, not initial sync."""
        coll = CollectionPath.parse("/work/")
        assert await store.get_sync_token(coll) is None
        await store.create_collection(coll, kind=CollectionKind.CALENDAR)

        tok0 = await store.get_sync_token(coll)
        assert tok0 is not None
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
        tok1 = await store.get_sync_token(coll)
        assert tok1 is not None
        assert tok1 != tok0

        assert await store.delete_resource(res_path) is True
        tok2 = await store.get_sync_token(coll)
        assert tok2 is not None
        assert tok2 not in {tok0, tok1}

        # Syncing with explicit initial collection token MUST report the ephemeral deletion as removed
        delta = await store.get_changes_since(coll, sync_token=init_empty.sync_token)
        assert delta.changed == []
        assert delta.deleted_hrefs == ["/work/ephemeral.ics"]
        assert delta.sync_token == tok2

        # Meanwhile an initial sync (sync_token=None, "", or whitespace) MUST NOT emit tombstones
        for empty_tok in (None, "", "   "):
            initial = await store.get_changes_since(coll, sync_token=empty_tok)
            assert initial.changed == []
            assert initial.deleted_hrefs == []

    async def test_store_invalid_and_foreign_sync_tokens_raise(
        self,
        store: CalendarStore,
    ) -> None:
        """RFC 6578 §3.2: unrecognized, foreign-collection, and missing-collection tokens raise InvalidSyncTokenError."""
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
        other_tok = (
            await store.get_changes_since(coll_other, sync_token=None)
        ).sync_token

        for bad_token in (
            "https://example.com/bogus",
            "data:,0",
            "data:,999999",
            other_tok,
        ):
            with pytest.raises(InvalidSyncTokenError):
                await store.get_changes_since(coll_work, sync_token=bad_token)

        missing_coll = CollectionPath.parse("/nonexistent/")
        with pytest.raises(InvalidSyncTokenError):
            await store.get_changes_since(missing_coll, sync_token=other_tok)

    async def test_store_find_resource_by_uid(self, store: CalendarStore) -> None:
        """find_resource_by_uid performs collection-scoped UID lookup and tracks updates/deletes."""
        coll_a = CollectionPath.parse("/a/")
        coll_b = CollectionPath.parse("/b/")
        await store.create_collection(coll_a, kind=CollectionKind.CALENDAR)
        await store.create_collection(coll_b, kind=CollectionKind.CALENDAR)

        p1 = ResourcePath.parse("/a/1.ics")
        p2 = ResourcePath.parse("/b/1.ics")
        await store.save_resource(
            CalendarResource(
                path=p1, etag="e1", ics_data=SAMPLE_ICS_1, uid="uid-shared"
            )
        )
        await store.save_resource(
            CalendarResource(
                path=p2, etag="e2", ics_data=SAMPLE_ICS_1, uid="uid-shared"
            )
        )

        assert await store.find_resource_by_uid(coll_a, "uid-shared") == p1
        assert (
            await store.find_resource_by_uid(coll_a, "uid-shared", exclude_path=p1)
            is None
        )
        assert await store.find_resource_by_uid(coll_b, "uid-shared") == p2
        assert await store.find_resource_by_uid(coll_a, "missing-uid") is None

        await store.save_resource(
            CalendarResource(
                path=p1, etag="e3", ics_data=SAMPLE_ICS_2, uid="uid-renamed"
            )
        )
        assert await store.find_resource_by_uid(coll_a, "uid-shared") is None
        assert await store.find_resource_by_uid(coll_a, "uid-renamed") == p1

        assert await store.delete_resource(p1) is True
        assert await store.find_resource_by_uid(coll_a, "uid-renamed") is None
        assert await store.find_resource_by_uid(coll_b, "uid-shared") == p2

    async def test_store_same_collection_move_paginated_sync_lossless(
        self,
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
        cur = (await store.get_changes_since(coll, sync_token=None)).sync_token

        assert await store.move_resource(src, dst, overwrite=False) is False

        seen_changed: list[str] = []
        seen_deleted: list[str] = []
        has_more = True
        steps = 0
        while has_more and steps < 5:
            page = await store.get_changes_since(coll, sync_token=cur, limit=1)
            seen_changed.extend(r.href for r in page.changed)
            seen_deleted.extend(page.deleted_hrefs)
            cur = page.sync_token
            has_more = page.has_more
            steps += 1
        assert has_more is False
        assert seen_changed == ["/work/new.ics"]
        assert seen_deleted == ["/work/old.ics"]

    async def test_store_copy_and_move_collection_validation(
        self,
        store: CalendarStore,
    ) -> None:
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
        with pytest.raises(ValueError):
            await store.copy_collection(CollectionPath.parse("/"), dst)
        with pytest.raises(ValueError):
            await store.move_collection(src, CollectionPath.parse("/"))
        with pytest.raises(ValueError):
            await store.copy_collection(home, nested)
        with pytest.raises(ValueError):
            await store.copy_collection(home, dst)
        with pytest.raises(FileNotFoundError):
            await store.copy_collection(src, CollectionPath.parse("/missing/sub"))
        with pytest.raises(PermissionError):
            await store.copy_collection(src, CollectionPath.parse("/cal_parent/sub"))
        with pytest.raises(ValueError):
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
        self,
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
            CalendarResource(
                path=src_res, etag="e1", ics_data=SAMPLE_ICS_1, uid="uid-1"
            )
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

        assert await store.copy_collection(src, dst_shallow, depth=Depth.ZERO) is False
        assert await store.get_collection_kind(dst_shallow) == CollectionKind.CALENDAR
        assert await store.get_resources(dst_shallow) == []
        assert await store.get_properties(dst_shallow) == {tag: "blue"}
        assert await store.get_acl(dst_shallow) is None
        assert await store.get_locks_in_scope(dst_shallow) == []

        await store.create_collection(dst, kind=CollectionKind.CALENDAR)
        await store.set_properties(dst, {stale_tag: "old"})
        dst_old = ResourcePath.parse("/dst/old.ics")
        await store.save_resource(
            CalendarResource(
                path=dst_old, etag="e-old", ics_data=SAMPLE_ICS_2, uid="uid-2"
            )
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
            await store.copy_collection(src, dst, depth=Depth.INFINITY, overwrite=True)
            is True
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
        self,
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

        copy_tok = (await store.get_changes_since(cal_dst, sync_token=None)).sync_token
        await store.create_collection(ordinary, kind=CollectionKind.COLLECTION)
        await store.create_collection(cal_src, kind=CollectionKind.CALENDAR)
        assert await store.copy_collection(ordinary, cal_dst, overwrite=True) is True
        assert await store.copy_collection(cal_src, cal_dst, overwrite=True) is True
        with pytest.raises(InvalidSyncTokenError):
            await store.get_changes_since(cal_dst, sync_token=copy_tok)

    async def test_store_delete_collection_cascades_nested_subtree(
        self,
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

    async def test_store_copy_and_move_nested_leaf_collection(
        self,
        store: CalendarStore,
    ) -> None:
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
            await store.get_resource(ResourcePath.parse("/home/copied/ev.ics"))
            is not None
        )
        assert await store.move_collection(copied, moved) is False
        assert await store.collection_exists(copied) is False
        assert (
            await store.get_resource(ResourcePath.parse("/home/moved/ev.ics"))
            is not None
        )

    async def test_store_acl_get_set_and_trailing_slash_normalization(
        self,
        store: CalendarStore,
    ) -> None:
        """get_acl/set_acl normalize trailing slashes and return None before first write."""
        assert await store.get_acl("/work/") is None
        await store.set_acl("/work/", "[]")
        assert await store.get_acl("/work") == "[]"
        assert await store.get_acl("/work/") == "[]"

    async def test_store_acl_delete_copy_and_move_semantics(
        self,
        store: CalendarStore,
    ) -> None:
        """DELETE clears ACL, COPY resets destination ACL (RFC 3744 §7.4), MOVE preserves ACL (§7.3)."""
        await store.create_collection(
            CollectionPath.parse("/cal"), kind=CollectionKind.CALENDAR
        )
        await store.create_collection(
            CollectionPath.parse("/dst"), kind=CollectionKind.CALENDAR
        )
        src = ResourcePath.parse("/cal/src.ics")
        copied = ResourcePath.parse("/dst/copied.ics")
        moved = ResourcePath.parse("/cal/moved.ics")
        await store.save_resource(
            CalendarResource(path=src, etag="e1", ics_data="ICS", uid="u1")
        )
        await store.set_acl(src, '[{"custom":1}]')

        await store.set_acl(copied, '[{"stale":1}]')
        await store.copy_resource(src, copied, overwrite=True)
        assert await store.get_acl(copied) is None
        assert await store.get_acl(src) == '[{"custom":1}]'

        await store.move_resource(src, moved, overwrite=True)
        assert await store.get_acl(src) is None
        assert await store.get_acl(moved) == '[{"custom":1}]'

        assert await store.delete_resource(moved) is True
        assert await store.get_acl(moved) is None

    async def test_store_acl_move_without_source_acl_clears_destination_acl(
        self,
        store: CalendarStore,
    ) -> None:
        """MOVE overwriting a resource with a custom ACL clears it when source has no custom ACL."""
        await store.create_collection(
            CollectionPath.parse("/cal"), kind=CollectionKind.CALENDAR
        )
        src = ResourcePath.parse("/cal/src.ics")
        dst = ResourcePath.parse("/cal/dst.ics")
        await store.save_resource(
            CalendarResource(path=src, etag="e1", ics_data="ICS1", uid="u1")
        )
        await store.save_resource(
            CalendarResource(path=dst, etag="e2", ics_data="ICS2", uid="u2")
        )
        await store.set_acl(dst, '[{"stale":1}]')

        await store.move_resource(src, dst, overwrite=True)
        assert await store.get_acl(dst) is None

    async def test_store_lock_crud_and_trailing_slash_normalization(
        self,
        store: CalendarStore,
    ) -> None:
        """Lock CRUD normalizes trailing slashes and enforces target scope on delete."""
        created = await store.create_lock(
            NewLock(
                token="urn:uuid:1",
                lock_root="/cal/",
                lock_root_href="/cal/",
                scope=LockScope.EXCLUSIVE,
                depth=Depth.INFINITY,
                timeout_seconds=3600,
                creator_user_id="alice",
            )
        )
        assert created.lock_root == "/cal"
        assert created.lock_root_href == "/cal/"
        assert (await store.get_lock("urn:uuid:1")) == created
        assert await store.get_locks_in_scope("/cal") == [created]
        assert await store.get_locks_in_scope("/cal/") == [created]
        assert await store.get_locks_in_scope("/cal/ev.ics") == [created]
        assert await store.get_locks_in_scope("/cal2/ev.ics") == []

        assert await store.delete_lock("urn:uuid:1", "/other/ev.ics") is False
        assert await store.delete_lock("urn:uuid:1", "/cal/ev.ics") is True
        assert await store.get_lock("urn:uuid:1") is None

    async def test_store_lock_conflict_matrix_and_ancestor_descendant(
        self,
        store: CalendarStore,
    ) -> None:
        """Shared locks coexist while exclusive locks conflict with direct and descendant locks."""
        s1 = await store.create_lock(
            NewLock("urn:uuid:s1", "/cal/a.ics", LockScope.SHARED, Depth.ZERO, 3600)
        )
        s2 = await store.create_lock(
            NewLock("urn:uuid:s2", "/cal/a.ics", LockScope.SHARED, Depth.ZERO, 3600)
        )
        assert len(await store.get_locks_in_scope("/cal/a.ics")) == 2

        with pytest.raises(LockConflictError) as exc_info:
            await store.create_lock(
                NewLock(
                    "urn:uuid:e1", "/cal/a.ics", LockScope.EXCLUSIVE, Depth.ZERO, 3600
                )
            )
        assert {lk.token for lk in exc_info.value.conflicting_locks} == {
            s1.token,
            s2.token,
        }

        with pytest.raises(LockConflictError) as exc_desc:
            await store.create_lock(
                NewLock(
                    "urn:uuid:col", "/cal/", LockScope.EXCLUSIVE, Depth.INFINITY, 3600
                )
            )
        assert {lk.token for lk in exc_desc.value.conflicting_locks} == {
            s1.token,
            s2.token,
        }

        # Depth:0 exclusive on / does NOT conflict with Depth:infinity exclusive on /cal2
        await store.create_lock(
            NewLock("urn:uuid:root0", "/", LockScope.EXCLUSIVE, Depth.ZERO, 3600)
        )
        await store.create_lock(
            NewLock("urn:uuid:c2", "/cal2/", LockScope.EXCLUSIVE, Depth.INFINITY, 3600)
        )
        # Sibling prefix /cal20 is isolated from /cal2 Depth:infinity lock
        await store.create_lock(
            NewLock(
                "urn:uuid:c20", "/cal20/ev.ics", LockScope.EXCLUSIVE, Depth.ZERO, 3600
            )
        )

    async def test_store_lock_root_infinity_covers_all_descendants(
        self,
        store: CalendarStore,
    ) -> None:
        """A Depth:infinity lock on '/' covers and conflicts with descendant resources."""
        root_lock = await store.create_lock(
            NewLock("urn:uuid:r", "/", LockScope.EXCLUSIVE, Depth.INFINITY, 3600)
        )
        assert await store.get_locks_in_scope("/cal/ev.ics") == [root_lock]
        with pytest.raises(LockConflictError):
            await store.create_lock(
                NewLock(
                    "urn:uuid:child",
                    "/cal/ev.ics",
                    LockScope.EXCLUSIVE,
                    Depth.ZERO,
                    3600,
                )
            )

    @pytest.mark.parametrize(
        ("lock_root", "matching_target", "non_matching_target"),
        [
            ("/a_b/", "/a_b/ev.ics", "/axb/ev.ics"),
            ("/a%b/", "/a%b/ev.ics", "/axb/ev.ics"),
        ],
    )
    async def test_store_lock_percent_and_underscore_paths_match_literally(
        self,
        store: CalendarStore,
        lock_root: str,
        matching_target: str,
        non_matching_target: str,
    ) -> None:
        """Wildcard characters in lock root paths match literally, not as LIKE patterns."""
        await store.create_lock(
            NewLock(
                "urn:uuid:lit", lock_root, LockScope.EXCLUSIVE, Depth.INFINITY, 3600
            )
        )
        assert await store.get_locks_in_scope(non_matching_target) == []
        assert len(await store.get_locks_in_scope(matching_target)) == 1

    async def test_store_get_locks_in_subtree_isolates_prefixes(
        self,
        store: CalendarStore,
    ) -> None:
        """get_locks_in_subtree returns direct and descendant locks without matching prefix siblings."""
        r_lock = await store.create_lock(
            NewLock("urn:uuid:r0", "/", LockScope.EXCLUSIVE, Depth.ZERO, 60)
        )
        c1_lock = await store.create_lock(
            NewLock("urn:uuid:c1", "/cal/ev.ics", LockScope.EXCLUSIVE, Depth.ZERO, 60)
        )
        c2_lock = await store.create_lock(
            NewLock("urn:uuid:c2", "/cal2/ev.ics", LockScope.EXCLUSIVE, Depth.ZERO, 60)
        )

        assert {lk.token for lk in await store.get_locks_in_subtree("/")} == {
            r_lock.token,
            c1_lock.token,
            c2_lock.token,
        }
        assert [lk.token for lk in await store.get_locks_in_subtree("/cal")] == [
            c1_lock.token
        ]
        assert [lk.token for lk in await store.get_locks_in_subtree("/cal/ev.ics")] == [
            c1_lock.token
        ]

    async def test_store_lock_refresh_preserves_timeout_and_enforces_scope(
        self,
        store: CalendarStore,
    ) -> None:
        """refresh_lock preserves timeout when None, updates when provided, and rejects wrong targets."""
        created = await store.create_lock(
            NewLock("urn:uuid:ref", "/cal/ev.ics", LockScope.EXCLUSIVE, Depth.ZERO, 120)
        )
        assert await store.refresh_lock("urn:uuid:ref", "/other/ev.ics", 600) is None
        kept = await store.refresh_lock("urn:uuid:ref", "/cal/ev.ics", None)
        assert kept is not None
        assert kept.timeout_seconds == 120
        assert kept.expires_at is not None and created.expires_at is not None
        assert kept.expires_at >= created.expires_at

        updated = await store.refresh_lock("urn:uuid:ref", "/cal/ev.ics", 600)
        assert updated is not None
        assert updated.timeout_seconds == 600

    async def test_store_delete_copy_move_lock_cleanup(
        self,
        store: CalendarStore,
    ) -> None:
        """COPY keeps dest lock, MOVE drops source lock, and DELETE removes only affected locks."""
        cal = CollectionPath.parse("/cal")
        cal2 = CollectionPath.parse("/cal2")
        await store.create_collection(cal, kind=CollectionKind.CALENDAR)
        await store.create_collection(cal2, kind=CollectionKind.CALENDAR)
        a = ResourcePath.parse("/cal/a.ics")
        b = ResourcePath.parse("/cal/b.ics")
        c = ResourcePath.parse("/cal2/c.ics")
        await store.save_resource(CalendarResource(a, "e1", "ics-a", "u1"))
        await store.save_resource(CalendarResource(b, "e2", "ics-b", "u2"))
        await store.save_resource(CalendarResource(c, "e3", "ics-c", "u3"))

        await store.create_lock(
            NewLock("urn:uuid:col0", "/cal", LockScope.EXCLUSIVE, Depth.ZERO, 60)
        )
        await store.create_lock(
            NewLock("urn:uuid:a", "/cal/a.ics", LockScope.EXCLUSIVE, Depth.ZERO, 60)
        )
        await store.create_lock(
            NewLock("urn:uuid:b", "/cal/b.ics", LockScope.EXCLUSIVE, Depth.ZERO, 60)
        )
        await store.create_lock(
            NewLock("urn:uuid:c", "/cal2/c.ics", LockScope.EXCLUSIVE, Depth.ZERO, 60)
        )
        await store.create_lock(
            NewLock(
                "urn:uuid:other", "/cal2/other.ics", LockScope.EXCLUSIVE, Depth.ZERO, 60
            )
        )
        await store.create_lock(
            NewLock("urn:uuid:root0", "/", LockScope.EXCLUSIVE, Depth.ZERO, 60)
        )

        # COPY preserves destination lock and does not duplicate source lock
        assert await store.copy_resource(a, c, overwrite=True) is True
        assert [lk.token for lk in await store.get_locks_in_scope(c)] == ["urn:uuid:c"]

        # MOVE drops source lock and preserves destination lock
        assert await store.move_resource(a, c, overwrite=True) is True
        assert await store.get_lock("urn:uuid:a") is None
        assert [lk.token for lk in await store.get_locks_in_scope(c)] == ["urn:uuid:c"]

        # Deleting resource removes its direct lock while keeping parent collection lock
        assert await store.delete_resource(b) is True
        assert await store.get_lock("urn:uuid:b") is None
        assert await store.get_lock("urn:uuid:col0") is not None

        # Deleting collection removes collection and descendant locks without touching / or /cal2
        await store.create_lock(
            NewLock("urn:uuid:d", "/cal/d.ics", LockScope.EXCLUSIVE, Depth.ZERO, 60)
        )
        assert await store.delete_collection(cal) is True
        assert await store.get_lock("urn:uuid:col0") is None
        assert await store.get_lock("urn:uuid:d") is None
        assert await store.get_lock("urn:uuid:other") is not None
        assert await store.get_lock("urn:uuid:root0") is not None

    async def test_store_transaction_commit_and_rollback(
        self,
        store: CalendarStore,
    ) -> None:
        """Multi-statement store.transaction() commits atomically and rolls back on error."""
        ok = CollectionPath.parse("/ok")
        rolled = CollectionPath.parse("/rolled-back")
        ev = ResourcePath.parse("/ok/ev.ics")
        tag = PropertyTag("urn:example:ns", "color")

        async with store.transaction(write=True):
            await store.create_collection(ok, kind=CollectionKind.CALENDAR)
            await store.set_properties(ok, {tag: "green"})
        assert await store.collection_exists(ok) is True
        assert await store.get_properties(ok) == {tag: "green"}
        tok_before = await store.get_sync_token(ok)

        with pytest.raises(RuntimeError, match="boom"):
            async with store.transaction(write=True):
                await store.create_collection(rolled, kind=CollectionKind.CALENDAR)
                await store.set_properties(rolled, {tag: "red"})
                await store.save_resource(
                    CalendarResource(
                        path=ev, etag="e1", ics_data=SAMPLE_ICS_1, uid="uid-1"
                    )
                )
                raise RuntimeError("boom")

        assert await store.collection_exists(rolled) is False
        assert await store.get_properties(rolled) == {}
        assert await store.get_resource(ev) is None
        assert await store.get_sync_token(ok) == tok_before

    async def test_store_transaction_rollback_on_cancellation(
        self,
        store: CalendarStore,
    ) -> None:
        """Cancelling a task mid-transaction rolls back all uncommitted writes."""
        cancelled = CollectionPath.parse("/cancelled")
        after = CollectionPath.parse("/after-cancel")
        entered = asyncio.Event()
        never = asyncio.Event()

        async def writer() -> None:
            async with store.transaction(write=True):
                await store.create_collection(cancelled, kind=CollectionKind.CALENDAR)
                entered.set()
                await never.wait()

        task = asyncio.create_task(writer())
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert await store.collection_exists(cancelled) is False
        await store.create_collection(after, kind=CollectionKind.CALENDAR)
        assert await store.collection_exists(after) is True

    async def test_store_nested_write_transaction_rollback(
        self,
        store: CalendarStore,
    ) -> None:
        """A caught failure inside a nested write transaction rolls back only inner writes."""
        outer = CollectionPath.parse("/outer-kept")
        inner = CollectionPath.parse("/inner-rolled-back")
        ev = ResourcePath.parse("/outer-kept/ev.ics")
        tag = PropertyTag("urn:example:ns", "note")

        async with store.transaction(write=True):
            await store.create_collection(outer, kind=CollectionKind.CALENDAR)
            tok_before = await store.get_sync_token(outer)
            with pytest.raises(RuntimeError, match="inner-boom"):
                async with store.transaction(write=True):
                    await store.create_collection(inner, kind=CollectionKind.CALENDAR)
                    await store.save_resource(
                        CalendarResource(
                            path=ev, etag="e1", ics_data=SAMPLE_ICS_1, uid="uid-1"
                        )
                    )
                    await store.set_properties(outer, {tag: "reverted"})
                    raise RuntimeError("inner-boom")

        assert await store.collection_exists(outer) is True
        assert await store.collection_exists(inner) is False
        assert await store.get_resource(ev) is None
        assert await store.get_properties(outer) == {}
        assert await store.get_sync_token(outer) == tok_before
