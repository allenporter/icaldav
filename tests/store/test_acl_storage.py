"""Unit tests for ACL persistence across MemoryStore and PrincipalStores."""

from collections.abc import AsyncGenerator

import pytest

from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalInfo
from icaldav.store.sqlite_principal import SQLitePrincipalStore
from icaldav.store.types import CalendarResource, CalendarStore, CollectionKind
from icaldav.webdav.store.types import CollectionPath, ResourcePath


@pytest.fixture
async def store() -> AsyncGenerator[CalendarStore]:
    s: CalendarStore = MemoryStore()
    yield s
    await s.close()


async def test_acl_get_set_and_trailing_slash_normalization(
    store: CalendarStore,
) -> None:
    """get_acl/set_acl normalize trailing slashes and return None before first write."""
    assert await store.get_acl("/work/") is None
    await store.set_acl("/work/", "[]")
    assert await store.get_acl("/work") == "[]"
    assert await store.get_acl("/work/") == "[]"


async def test_acl_delete_copy_and_move_semantics(store: CalendarStore) -> None:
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

    # COPY resets destination ACL (even if destination previously had one)
    await store.set_acl(copied, '[{"stale":1}]')
    await store.copy_resource(src, copied, overwrite=True)
    assert await store.get_acl(copied) is None
    assert await store.get_acl(src) == '[{"custom":1}]'

    # MOVE preserves source ACL on destination and removes it from source
    await store.move_resource(src, moved, overwrite=True)
    assert await store.get_acl(src) is None
    assert await store.get_acl(moved) == '[{"custom":1}]'

    # DELETE cleans up resource ACL
    assert await store.delete_resource(moved) is True
    assert await store.get_acl(moved) is None


async def test_acl_move_without_source_acl_clears_destination_acl(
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


async def test_principal_stores_get_principal_by_path_trailing_slash() -> None:
    """Both InMemoryPrincipalStore and SQLitePrincipalStore match principal paths with or without trailing slash."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/",
        email="mailto:alice@example.com",
    )
    mem_ps = InMemoryPrincipalStore(principals=[alice])
    assert await mem_ps.get_principal_by_path("/principals/alice/") == alice
    assert await mem_ps.get_principal_by_path("/principals/alice") == alice
    assert await mem_ps.get_principal_by_path("/principals/nobody/") is None

    sql_ps = SQLitePrincipalStore(":memory:")
    try:
        await sql_ps.add_principal(alice)
        assert await sql_ps.get_principal_by_path("/principals/alice/") == alice
        assert await sql_ps.get_principal_by_path("/principals/alice") == alice
        assert await sql_ps.get_principal_by_path("/principals/nobody/") is None
    finally:
        await sql_ps.close()
