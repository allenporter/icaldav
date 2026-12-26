"""Conformance and FilesystemStore-specific tests (plain .ics layout, safety, atomicity)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator, AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.server.router import CalDavRouter
from icaldav.store import FilesystemStore
from icaldav.store.filesystem_state import META_DIR_NAME, STATE_FILE_NAME
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.principal_types import PrincipalInfo
from icaldav.store.types import CalDavCollectionMeta, CalendarResource, CollectionKind
from icaldav.webdav.protocol import Depth, LockScope
from icaldav.webdav.store.protocols import (
    AclStore,
    CollectionCopyMoveStore,
    LockStore,
    OverwriteDeleteStore,
    PropertyStore,
    ResourceCopyMoveStore,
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
    SyncLimitError,
    SyncToken,
)
from tests.store.conformance import SAMPLE_ICS_1, SAMPLE_ICS_2, CalendarStoreConformance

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


async def _chunks(*parts: bytes) -> AsyncIterator[bytes]:
    for part in parts:
        yield part


async def _drain(stream: AsyncIterator[bytes]) -> bytes:
    out = bytearray()
    async for chunk in stream:
        out.extend(chunk)
    return bytes(out)


class TestFilesystemStoreConformance(CalendarStoreConformance):
    """Run the reusable CalendarStore conformance suite against FilesystemStore."""

    @pytest.fixture
    async def store(self, tmp_path: Path) -> AsyncGenerator[FilesystemStore]:
        """Yield a fresh FilesystemStore rooted in a temp directory."""
        backend = FilesystemStore(tmp_path / "caldav")
        try:
            yield backend
        finally:
            await backend.close()


async def test_protocols_and_plain_ics_layout(tmp_path: Path) -> None:
    """FilesystemStore implements all WebDAV protocols and stores plain .ics files without body duplication."""
    root = tmp_path / "caldav"
    store = FilesystemStore(root)
    for proto in (
        WebDavStore,
        ResourceCopyMoveStore,
        CollectionCopyMoveStore,
        PropertyStore,
        LockStore,
        AclStore,
        SyncStore,
        OverwriteDeleteStore,
        TransactionalStore,
    ):
        assert isinstance(store, proto)

    coll = CollectionPath(path="/work")
    res_path = ResourcePath(path="/work/meeting.ics")
    await store.create_collection(coll, kind=CollectionKind.CALENDAR)
    await store.save_resource(
        CalendarResource(
            path=res_path, etag='"e1"', ics_data=SAMPLE_ICS_1, uid="event-1"
        )
    )

    ics_file = root / "work" / "meeting.ics"
    assert ics_file.is_file()
    assert ics_file.read_text(encoding="utf-8") == SAMPLE_ICS_1

    state_file = root / META_DIR_NAME / STATE_FILE_NAME
    raw_state = state_file.read_text(encoding="utf-8")
    assert "BEGIN:VCALENDAR" not in raw_state
    parsed = json.loads(raw_state)
    assert parsed["version"] == 1
    assert not list(root.rglob("*.db*"))
    await store.close()


async def test_restart_persistence_and_delete_removes_directory(tmp_path: Path) -> None:
    """State, files, props, ACLs, locks, sync tokens, and timestamps survive close/reopen."""
    root = tmp_path / "caldav"
    coll = CollectionPath(path="/work")
    res = ResourcePath(path="/work/ev1.ics")
    tag = PropertyTag("urn:example:ns", "color")

    store1 = FilesystemStore(root)
    await store1.create_collection(coll, kind=CollectionKind.CALENDAR)
    await store1.save_resource(
        CalendarResource(path=res, etag='"e1"', ics_data=SAMPLE_ICS_1, uid="u1")
    )
    await store1.set_properties(coll, {tag: "teal"})
    await store1.set_acl(coll, '[{"p":"all"}]')
    await store1.create_lock(
        NewLock("urn:uuid:persist", res, LockScope.EXCLUSIVE, Depth.ZERO, 3600)
    )
    tok1 = await store1.get_sync_token(coll)
    before = await store1.get_resource(res)
    assert before is not None
    await store1.close()

    store2 = FilesystemStore(root)
    fetched = await store2.get_resource(res)
    assert fetched is not None
    assert fetched.ics_data == SAMPLE_ICS_1
    assert fetched.created_at == before.created_at
    assert fetched.last_modified == before.last_modified
    assert await store2.get_properties(coll) == {tag: "teal"}
    assert await store2.get_acl(coll) == '[{"p":"all"}]'
    assert await store2.get_lock("urn:uuid:persist") is not None
    assert await store2.get_sync_token(coll) == tok1

    assert await store2.delete_collection(coll) is True
    assert not (root / "work").exists()
    await store2.close()


async def test_root_invariants_and_caldav_collection_meta(tmp_path: Path) -> None:
    """Root '/' synthesizes CalDavCollectionMeta and allows ordinary root-level files."""
    store = FilesystemStore(tmp_path / "caldav")
    root = CollectionPath(path="/")
    root_meta = await store.get_collection_meta(root)
    assert isinstance(root_meta, CalDavCollectionMeta)
    assert root_meta.kind == CollectionKind.COLLECTION
    assert await store.get_resource_meta(ResourcePath(path="/")) is None
    assert await store.get_sync_token(root) is None
    assert await store.init_collection(root) == SyncToken.for_collection(root, 0).uri
    assert await store.list_collections() == []

    with pytest.raises(FileExistsError):
        await store.create_collection(root)
    with pytest.raises(IsADirectoryError):
        await store.write_resource(
            ResourcePath(path="/"), _chunks(b"x"), content_type="text/plain"
        )

    note = await store.write_resource(
        ResourcePath(path="/note.txt"),
        _chunks(b"hello"),
        content_type="text/plain",
        expected_length=5,
    )
    assert note.content_length == 5
    assert (
        await _drain(store.open_read(ResourcePath(path="/note.txt"), start=1, end=4))
        == b"ell"
    )
    assert await store.list_collections() == []

    cal = CollectionPath(path="/cal")
    await store.create_collection(cal, kind=CollectionKind.CALENDAR)
    cal_meta = await store.get_collection_meta(cal)
    assert isinstance(cal_meta, CalDavCollectionMeta)
    assert cal_meta.kind == CollectionKind.CALENDAR
    children = await store.list_children(root)
    assert [c.path.canonical for c in children] == ["/cal", "/note.txt"]
    await store.close()


async def test_write_resource_vs_save_resource_semantics(tmp_path: Path) -> None:
    """write_resource normalizes calendar media type and extracts UID; save_resource keeps caller metadata."""
    store = FilesystemStore(tmp_path / "caldav")
    cal = CollectionPath(path="/cal")
    await store.create_collection(cal, kind=CollectionKind.CALENDAR)

    res_path = ResourcePath(path="/cal/tz.ics")
    raw = _ICS_WITH_VTIMEZONE.encode("utf-8")
    split_at = raw.index(b"\xc3\xa9") + 1
    meta = await store.write_resource(
        res_path,
        _chunks(raw[:split_at], raw[split_at:]),
        content_type="text/calendar",
        expected_length=len(raw),
    )
    assert meta.content_type == "text/calendar; charset=utf-8"
    assert meta.etag.startswith('"') and meta.etag.endswith('"')
    loaded = await store.get_resource(res_path)
    assert loaded is not None
    assert loaded.uid == "uid-café"

    # Re-writing identical content preserves created_at and last_modified.
    meta2 = await store.write_resource(
        res_path, _chunks(raw), content_type="text/calendar"
    )
    assert meta2.created_at == meta.created_at
    assert meta2.last_modified == meta.last_modified

    # save_resource preserves unnormalized content_type and caller ETag.
    res2 = ResourcePath(path="/cal/raw.ics")
    await store.save_resource(
        CalendarResource(
            path=res2,
            etag="raw-etag",
            ics_data=SAMPLE_ICS_1,
            uid="event-1",
            content_type="text/calendar",
        )
    )
    fetched2 = await store.get_resource(res2)
    assert fetched2 is not None
    assert fetched2.etag == "raw-etag"
    assert fetched2.content_type == "text/calendar"

    # Duplicate non-NULL UID in same collection is rejected.
    with pytest.raises(ValueError, match="Duplicate UID"):
        await store.save_resource(
            CalendarResource(
                path=ResourcePath(path="/cal/dup.ics"),
                etag="dup-etag",
                ics_data=SAMPLE_ICS_1,
                uid="event-1",
            )
        )

    # write_resource rejects missing parent, invalid UTF-8, and length mismatch.
    with pytest.raises(FileNotFoundError):
        await store.write_resource(
            ResourcePath(path="/missing/a.ics"),
            _chunks(b"x"),
            content_type="text/plain",
        )
    with pytest.raises(ValueError, match="UTF-8"):
        await store.write_resource(
            ResourcePath(path="/cal/bad.ics"),
            _chunks(b"\xff\xfe"),
            content_type="text/plain",
        )
    with pytest.raises(ValueError, match="exceeded"):
        await store.write_resource(
            ResourcePath(path="/cal/over.ics"),
            _chunks(b"ab"),
            content_type="text/plain",
            expected_length=1,
        )

    # save_resource rejects root '/' consistently as PermissionError before and after root writes.
    with pytest.raises(PermissionError):
        await store.save_resource(
            CalendarResource(
                path=ResourcePath(path="/root.ics"),
                etag="e0",
                ics_data=SAMPLE_ICS_1,
                uid="u0",
            )
        )
    await store.write_resource(
        ResourcePath(path="/note.txt"), _chunks(b"ok"), content_type="text/plain"
    )
    with pytest.raises(PermissionError):
        await store.save_resource(
            CalendarResource(
                path=ResourcePath(path="/root.ics"),
                etag="e0",
                ics_data=SAMPLE_ICS_1,
                uid="u0",
            )
        )
    await store.close()


async def test_save_resource_same_etag_changed_body_updates_last_modified(
    tmp_path: Path,
) -> None:
    """Overwriting with the same caller ETag and length but different body refreshes last_modified."""
    store = FilesystemStore(tmp_path / "caldav")
    cal = CollectionPath(path="/cal")
    res = ResourcePath(path="/cal/ev.ics")
    await store.create_collection(cal, kind=CollectionKind.CALENDAR)
    await store.save_resource(
        CalendarResource(path=res, etag="same", ics_data="AAAA", uid="u1")
    )
    first = await store.get_resource(res)
    assert first is not None
    await asyncio.sleep(0.01)
    await store.save_resource(
        CalendarResource(path=res, etag="same", ics_data="BBBB", uid="u1")
    )
    second = await store.get_resource(res)
    assert second is not None
    assert second.created_at == first.created_at
    assert second.last_modified is not None and first.last_modified is not None
    assert second.last_modified > first.last_modified
    await store.close()


@pytest.mark.parametrize(
    "bad_path",
    [
        "/.icaldav/state.json",
        "/work/.icaldav/x.ics",
        "/work/../escape.ics",
        "/work/bad\\name.ics",
        "/work/ctrl\x01.ics",
    ],
)
async def test_rejects_reserved_and_unsafe_paths(tmp_path: Path, bad_path: str) -> None:
    """Reserved .icaldav segment, traversal, backslashes, and control chars are rejected."""
    store = FilesystemStore(tmp_path / "caldav")
    await store.create_collection(
        CollectionPath(path="/work"), kind=CollectionKind.CALENDAR
    )
    with pytest.raises(ValueError):
        await store.save_resource(
            CalendarResource(
                path=ResourcePath(path=bad_path),
                etag="e1",
                ics_data=SAMPLE_ICS_1,
                uid="u1",
            )
        )
    with pytest.raises(ValueError):
        await store.write_resource(
            ResourcePath(path=bad_path), _chunks(b"x"), content_type="text/plain"
        )
    with pytest.raises(ValueError):
        await store.copy_collection(
            CollectionPath(path="/work"), CollectionPath(path=bad_path)
        )
    with pytest.raises(ValueError):
        await store.move_collection(
            CollectionPath(path="/work"), CollectionPath(path=bad_path)
        )
    await store.close()


async def test_rejects_symlinks_on_read_and_write(tmp_path: Path) -> None:
    """Symlinked metadata dirs, collection dirs, and leaf files are refused."""
    outside = tmp_path / "outside.ics"
    outside.write_text(SAMPLE_ICS_1, encoding="utf-8")

    root = tmp_path / "caldav"
    store = FilesystemStore(root)
    cal = CollectionPath(path="/work")
    res = ResourcePath(path="/work/ev.ics")
    await store.create_collection(cal, kind=CollectionKind.CALENDAR)
    await store.save_resource(
        CalendarResource(path=res, etag="e1", ics_data=SAMPLE_ICS_1, uid="u1")
    )
    target = root / "work" / "ev.ics"
    target.unlink()
    target.symlink_to(outside)

    with pytest.raises(OSError):
        await _drain(store.open_read(res))
    with pytest.raises(PermissionError):
        await store.get_resource(res)
    await store.close()

    # Symlinked collection directory
    col_dir_target = tmp_path / "outside-dir"
    col_dir_target.mkdir()
    col_root = tmp_path / "sym-col"
    col_store = FilesystemStore(col_root)
    await col_store.create_collection(cal, kind=CollectionKind.CALENDAR)
    (col_root / "work").rmdir()
    (col_root / "work").symlink_to(col_dir_target)
    with pytest.raises(PermissionError):
        await col_store.save_resource(
            CalendarResource(path=res, etag="e1", ics_data=SAMPLE_ICS_1, uid="u1")
        )
    with pytest.raises(PermissionError):
        await col_store.delete_collection(cal)
    await col_store.close()

    meta_root = tmp_path / "sym-meta"
    meta_root.mkdir()
    real_meta = tmp_path / "real-meta"
    real_meta.mkdir()
    (meta_root / META_DIR_NAME).symlink_to(real_meta)
    sym_store = FilesystemStore(meta_root)
    with pytest.raises(PermissionError):
        await sym_store.create_collection(cal, kind=CollectionKind.CALENDAR)
    await sym_store.close()


async def test_open_read_range_boundaries(tmp_path: Path) -> None:
    """open_read clamps end past EOF and returns empty streams when start >= end or EOF."""
    store = FilesystemStore(tmp_path / "caldav")
    res = ResourcePath(path="/data.txt")
    await store.write_resource(res, _chunks(b"abcdef"), content_type="text/plain")
    assert await _drain(store.open_read(res, start=6)) == b""
    assert await _drain(store.open_read(res, start=10)) == b""
    assert await _drain(store.open_read(res, start=2, end=2)) == b""
    assert await _drain(store.open_read(res, start=3, end=99)) == b"def"
    await store.close()


async def test_open_read_snapshot_isolation_during_overwrite(tmp_path: Path) -> None:
    """An open_read stream keeps reading the old inode when overwritten mid-stream."""
    store = FilesystemStore(tmp_path / "caldav")
    cal = CollectionPath(path="/work")
    res = ResourcePath(path="/work/big.ics")
    await store.create_collection(cal, kind=CollectionKind.CALENDAR)
    old_data = b"A" * 100_000
    await store.write_resource(res, _chunks(old_data), content_type="text/plain")

    stream = store.open_read(res)
    first = await anext(stream)
    await store.write_resource(res, _chunks(b"B" * 100_000), content_type="text/plain")
    rest = await _drain(stream)
    assert first + rest == old_data
    await store.close()


async def test_file_dir_replacement_rollback_on_commit_failure(tmp_path: Path) -> None:
    """A failure writing state.json rolls back file->dir and dir->file replacements cleanly."""
    root = tmp_path / "caldav"
    store = FilesystemStore(root)
    item = ResourcePath(path="/item")
    await store.write_resource(
        item, _chunks(SAMPLE_ICS_1.encode("utf-8")), content_type="text/calendar"
    )

    with (
        patch(
            "icaldav.store.filesystem_tx.write_state_atomic",
            side_effect=OSError("disk full"),
        ),
        pytest.raises(OSError, match="disk full"),
    ):
        async with store.transaction(write=True):
            await store.delete_resource(item)
            await store.create_collection(
                CollectionPath(path="/item"), kind=CollectionKind.CALENDAR
            )
            await store.save_resource(
                CalendarResource(
                    path=ResourcePath(path="/item/new.ics"),
                    etag="e2",
                    ics_data=SAMPLE_ICS_2,
                    uid="u2",
                )
            )
    assert (root / "item").is_file()
    assert (root / "item").read_text(encoding="utf-8") == SAMPLE_ICS_1
    assert await store.get_resource(item) is not None

    # Dir -> file replacement rollback
    folder = CollectionPath(path="/folder")
    member = ResourcePath(path="/folder/old.ics")
    await store.create_collection(folder, kind=CollectionKind.CALENDAR)
    await store.save_resource(
        CalendarResource(path=member, etag="e1", ics_data=SAMPLE_ICS_1, uid="u1")
    )
    with (
        patch(
            "icaldav.store.filesystem_tx.write_state_atomic",
            side_effect=OSError("disk full"),
        ),
        pytest.raises(OSError, match="disk full"),
    ):
        async with store.transaction(write=True):
            await store.delete_collection(folder)
            await store.write_resource(
                ResourcePath(path="/folder"),
                _chunks(b"replacement"),
                content_type="text/plain",
            )
    assert (root / "folder").is_dir()
    assert (root / "folder" / "old.ics").read_text(encoding="utf-8") == SAMPLE_ICS_1
    assert await store.get_resource(member) is not None

    # copy_collection and move_collection overwrite rollback
    src = CollectionPath(path="/src")
    await store.create_collection(src, kind=CollectionKind.CALENDAR)
    await store.save_resource(
        CalendarResource(
            path=ResourcePath(path="/src/new.ics"),
            etag="e2",
            ics_data=SAMPLE_ICS_2,
            uid="u2",
        )
    )
    with (
        patch(
            "icaldav.store.filesystem_tx.write_state_atomic",
            side_effect=OSError("disk full"),
        ),
        pytest.raises(OSError, match="disk full"),
    ):
        await store.copy_collection(src, folder, overwrite=True)
    assert (root / "folder" / "old.ics").read_text(encoding="utf-8") == SAMPLE_ICS_1
    assert not (root / "folder" / "new.ics").exists()
    with (
        patch(
            "icaldav.store.filesystem_tx.write_state_atomic",
            side_effect=OSError("disk full"),
        ),
        pytest.raises(OSError, match="disk full"),
    ):
        await store.move_collection(src, folder, overwrite=True)
    assert (root / "src" / "new.ics").read_text(encoding="utf-8") == SAMPLE_ICS_2
    assert (root / "folder" / "old.ics").read_text(encoding="utf-8") == SAMPLE_ICS_1
    await store.close()


async def test_nested_savepoint_keeps_outer_staged_file_readable(
    tmp_path: Path,
) -> None:
    """Rolling back an inner delete restores visibility of an uncommitted outer write."""
    store = FilesystemStore(tmp_path / "caldav")
    cal = CollectionPath(path="/work")
    res = ResourcePath(path="/work/ev.ics")
    await store.create_collection(cal, kind=CollectionKind.CALENDAR)

    async with store.transaction(write=True):
        await store.save_resource(
            CalendarResource(path=res, etag="e1", ics_data=SAMPLE_ICS_1, uid="u1")
        )
        with pytest.raises(RuntimeError, match="undo delete"):
            async with store.transaction(write=True):
                assert await store.delete_resource(res) is True
                assert await store.get_resource(res) is None
                raise RuntimeError("undo delete")
        restored = await store.get_resource(res)
        assert restored is not None
        assert restored.ics_data == SAMPLE_ICS_1

    persisted = await store.get_resource(res)
    assert persisted is not None
    assert persisted.ics_data == SAMPLE_ICS_1
    await store.close()


async def test_transaction_guards_cross_task_readonly_and_close(tmp_path: Path) -> None:
    """Active transactions reject child-task reuse, write escalation, and premature close."""
    root = tmp_path / "caldav"
    store = FilesystemStore(root)
    cal = CollectionPath(path="/work")
    consumed = False

    async def _tracked_stream() -> AsyncIterator[bytes]:
        nonlocal consumed
        consumed = True
        yield b"payload"

    async with store.transaction(write=False):
        with pytest.raises(RuntimeError, match="read-only"):
            async with store.transaction(write=True):
                pass
        with pytest.raises(RuntimeError, match="read-only"):
            await store.write_resource(
                ResourcePath(path="/note.txt"),
                _tracked_stream(),
                content_type="text/plain",
            )
        with pytest.raises(RuntimeError, match="active transaction"):
            await store.close()
        with pytest.raises(RuntimeError, match="concurrent tasks"):
            await asyncio.create_task(store.collection_exists(cal))
    assert consumed is False
    assert not (root / META_DIR_NAME).exists()
    await store.close()


async def test_record_change_synthesizes_missing_root_collection(
    tmp_path: Path,
) -> None:
    """record_change succeeds on '/' even when state.json omits an explicit root entry."""
    root = tmp_path / "caldav"
    store = FilesystemStore(root)
    note = ResourcePath(path="/note.txt")
    await store.write_resource(note, _chunks(b"hi"), content_type="text/plain")
    await store.close()

    state_path = root / META_DIR_NAME / STATE_FILE_NAME
    raw = json.loads(state_path.read_text(encoding="utf-8"))
    raw["collections"].pop("/", None)
    state_path.write_text(json.dumps(raw), encoding="utf-8")

    token = await store.record_change(CollectionPath(path="/"), note, deleted=False)
    assert token.endswith(":1")
    await store.close()


async def test_sync_changes_no_body_reads_tombstone_pruning_and_limits(
    tmp_path: Path,
) -> None:
    """get_sync_changes skips .ics reads, prunes tombstones, and raises SyncLimitError."""
    store = FilesystemStore(
        tmp_path / "caldav",
        tombstone_max_age=timedelta(days=30),
        tombstone_max_per_collection=1,
    )
    cal = CollectionPath(path="/cal")
    await store.create_collection(cal, kind=CollectionKind.CALENDAR)
    tok0 = await store.get_sync_token(cal)
    assert tok0 is not None

    p1 = ResourcePath(path="/cal/1.ics")
    p2 = ResourcePath(path="/cal/2.ics")
    await store.save_resource(
        CalendarResource(path=p1, etag="e1", ics_data=SAMPLE_ICS_1, uid="u1")
    )
    await store.save_resource(
        CalendarResource(path=p2, etag="e2", ics_data=SAMPLE_ICS_2, uid="u2")
    )

    with patch("icaldav.store.filesystem.read_utf8_file") as read_mock:
        delta = await store.get_sync_changes(cal, sync_token=tok0)
        read_mock.assert_not_called()
    assert [p.canonical for p in delta.changed_paths] == ["/cal/1.ics", "/cal/2.ics"]

    await store.delete_resource(p1)
    await store.delete_resource(p2)
    # Pruning keeps only 1 tombstone, advancing min_sync_token past tok0.
    with pytest.raises(InvalidSyncTokenError):
        await store.get_sync_changes(cal, sync_token=tok0)

    # delete_collection_sync invalidates even the latest issued token.
    latest = await store.get_sync_token(cal)
    await store.delete_collection_sync(cal)
    with pytest.raises(InvalidSyncTokenError):
        await store.get_sync_changes(cal, sync_token=latest)

    # Initial sync pagination below min_sync_token raises SyncLimitError.
    lim_cal = CollectionPath(path="/lim")
    await store.create_collection(lim_cal, kind=CollectionKind.CALENDAR)
    await store.save_resource(
        CalendarResource(
            path=ResourcePath(path="/lim/1.ics"),
            etag="e1",
            ics_data=SAMPLE_ICS_1,
            uid="u1",
        )
    )
    await store.save_resource(
        CalendarResource(
            path=ResourcePath(path="/lim/2.ics"),
            etag="e2",
            ics_data=SAMPLE_ICS_2,
            uid="u2",
        )
    )
    await store.save_resource(
        CalendarResource(
            path=ResourcePath(path="/lim/3.ics"),
            etag="e3",
            ics_data=SAMPLE_ICS_1,
            uid="u3",
        )
    )
    await store.save_resource(
        CalendarResource(
            path=ResourcePath(path="/lim/4.ics"),
            etag="e4",
            ics_data=SAMPLE_ICS_2,
            uid="u4",
        )
    )
    await store.delete_resource(ResourcePath(path="/lim/3.ics"))
    await store.delete_resource(ResourcePath(path="/lim/4.ics"))
    with pytest.raises(SyncLimitError):
        await store.get_sync_changes(lim_cal, sync_token=None, limit=1)
    await store.close()


async def test_overwrite_delete_and_expired_subtree_lock_cleanup(
    tmp_path: Path,
) -> None:
    """OverwriteDeleteStore keeps direct root locks; delete_locks_in_subtree removes expired locks."""
    store = FilesystemStore(tmp_path / "caldav")
    cal = CollectionPath(path="/cal")
    res = ResourcePath(path="/cal/ev.ics")
    await store.create_collection(cal, kind=CollectionKind.CALENDAR)
    await store.save_resource(
        CalendarResource(path=res, etag="e1", ics_data=SAMPLE_ICS_1, uid="u1")
    )
    await store.create_lock(
        NewLock("urn:uuid:root", cal, LockScope.EXCLUSIVE, Depth.ZERO, 3600)
    )
    await store.create_lock(
        NewLock("urn:uuid:child", res, LockScope.EXCLUSIVE, Depth.ZERO, 3600)
    )
    assert await store.delete_resource_for_overwrite(res) is True
    assert await store.get_lock("urn:uuid:child") is not None
    assert await store.delete_collection_for_overwrite(cal) is True
    assert await store.get_lock("urn:uuid:root") is not None
    assert await store.get_lock("urn:uuid:child") is None

    # Expire the remaining lock on disk and verify delete_locks_in_subtree still removes it.
    await store.close()
    state_path = tmp_path / "caldav" / META_DIR_NAME / STATE_FILE_NAME
    raw = json.loads(state_path.read_text(encoding="utf-8"))
    raw["locks"]["urn:uuid:root"]["expires_at"] = (
        datetime.now(UTC) - timedelta(hours=2)
    ).timestamp()
    state_path.write_text(json.dumps(raw), encoding="utf-8")
    assert await store.delete_locks_in_subtree(cal) == 1
    await store.close()


@pytest.mark.parametrize(
    ("content", "expected_exc"),
    [
        ("{not json", RuntimeError),
        ("[]", RuntimeError),
        (json.dumps({"version": True}), RuntimeError),
        (json.dumps({"version": 2}), RuntimeError),
        (
            json.dumps({"version": 1, "collections": {"/bad": {"kind": "bogus"}}}),
            RuntimeError,
        ),
        (
            json.dumps(
                {
                    "version": 1,
                    "collections": {
                        "/ok": {"kind": "calendar", "sync_token_counter": -1}
                    },
                }
            ),
            RuntimeError,
        ),
        (
            json.dumps(
                {"version": 1, "collections": {"/a/../b": {"kind": "calendar"}}}
            ),
            ValueError,
        ),
    ],
)
async def test_corrupt_or_invalid_state_json_raises(
    tmp_path: Path, content: str, expected_exc: type[Exception]
) -> None:
    """Corrupt, unsupported, or unsafe state.json contents fail loudly on load."""
    root = tmp_path / "caldav"
    meta_dir = root / META_DIR_NAME
    meta_dir.mkdir(parents=True)
    (meta_dir / STATE_FILE_NAME).write_text(content, encoding="utf-8")

    store = FilesystemStore(root)
    with pytest.raises(expected_exc):
        await store.list_collections()
    await store.close()


async def test_caldav_router_end_to_end_smoke(tmp_path: Path) -> None:
    """CalDavRouter mounts FilesystemStore end-to-end for MKCALENDAR, PUT, GET, PROPFIND, and REPORT."""
    root = tmp_path / "caldav"
    store = FilesystemStore(root)
    principals = InMemoryPrincipalStore(
        [
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/",
                email="mailto:alice@example.com",
            )
        ]
    )
    app = CalDavRouter(
        store,
        principal_store=principals,
        default_user="alice",
        owner_href="/principals/alice/",
    ).create_app()
    async with TestClient(TestServer(app)) as client:
        mk_resp = await client.request("MKCALENDAR", "/work/")
        assert mk_resp.status == 201

        put_resp = await client.put(
            "/work/ev.ics",
            data=_ICS_WITH_VTIMEZONE.encode("utf-8"),
            headers={"Content-Type": "text/calendar; charset=utf-8"},
        )
        assert put_resp.status == 201
        assert (root / "work" / "ev.ics").is_file()

        get_resp = await client.get("/work/ev.ics")
        assert get_resp.status == 200
        assert await get_resp.text() == _ICS_WITH_VTIMEZONE

        pf_body = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" '
            b'xmlns:CS="http://calendarserver.org/ns/">'
            b"<D:prop><D:resourcetype/><D:sync-token/><CS:getctag/>"
            b"<C:supported-calendar-component-set/></D:prop></D:propfind>"
        )
        pf_resp = await client.request(
            "PROPFIND", "/work/", data=pf_body, headers={"Depth": "0"}
        )
        assert pf_resp.status == 207
        pf_text = await pf_resp.text()
        assert "calendar" in pf_text
        assert "sync-token" in pf_text
        assert "getctag" in pf_text
        assert "supported-calendar-component-set" in pf_text

        sync_body = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:sync-collection xmlns:D="DAV:">'
            b"<D:sync-token/><D:sync-level>1</D:sync-level>"
            b"<D:prop><D:getetag/></D:prop></D:sync-collection>"
        )
        rep_resp = await client.request("REPORT", "/work/", data=sync_body)
        assert rep_resp.status == 207
        rep_text = await rep_resp.text()
        assert "/work/ev.ics" in rep_text
        assert "sync-token" in rep_text


async def test_filesystem_store_binary_ordinary_collection_and_principal_match(
    tmp_path: Path,
) -> None:
    """FilesystemStore persists raw binary bytes in ordinary collections and supports principal-match without decoding."""
    store = FilesystemStore(tmp_path / "fs-bin")
    principals = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/",
                email="mailto:alice@example.com",
            )
        ]
    )
    app = CalDavRouter(
        store,
        principal_store=principals,
        default_user="alice",
        owner_href="/principals/alice/",
    ).create_app()
    raw_bin = b"\x89PNG\r\n\x1a\n\x00\xff\xfe"

    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCOL", "/plain/")).status == 201
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        put_resp = await client.put(
            "/plain/photo.png", data=raw_bin, headers={"Content-Type": "image/png"}
        )
        assert put_resp.status == 201

        get_resp = await client.get("/plain/photo.png")
        assert get_resp.status == 200
        assert get_resp.headers["Content-Type"] == "image/png"
        assert await get_resp.read() == raw_bin

        # Moving binary bytes into a calendar fails with 403 and keeps source intact.
        bad_move = await client.request(
            "MOVE", "/plain/photo.png", headers={"Destination": "/cal/photo.ics"}
        )
        assert bad_move.status == 403
        assert (await client.get("/plain/photo.png")).status == 200

        # DAV:principal-match on '/' and '/plain/' succeeds without reading binary file bodies.
        pm_body = (
            b'<D:principal-match xmlns:D="DAV:"><D:self/><D:prop><D:getetag/></D:prop>'
            b"</D:principal-match>"
        )
        for target in ("/", "/plain/"):
            pm_resp = await client.request("REPORT", target, data=pm_body)
            assert pm_resp.status == 207

        # Duplicate UID validation runs before deleting source on MOVE from ordinary -> calendar.
        assert (
            await client.put(
                "/cal/existing.ics",
                data=_ICS_WITH_VTIMEZONE.encode("utf-8"),
                headers={"Content-Type": "text/calendar"},
            )
        ).status == 201
        assert (
            await client.put(
                "/plain/dup.ics",
                data=_ICS_WITH_VTIMEZONE.encode("utf-8"),
                headers={"Content-Type": "text/calendar"},
            )
        ).status == 201
        with pytest.raises(ValueError, match="Duplicate UID"):
            await store.move_resource(
                ResourcePath.parse("/plain/dup.ics"),
                ResourcePath.parse("/cal/other.ics"),
            )
        assert (
            await store.get_resource_meta(ResourcePath.parse("/plain/dup.ics"))
            is not None
        )
