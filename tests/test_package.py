"""Tests for icaldav package and curated subpackage exports."""

import importlib
from datetime import UTC, datetime, timedelta

import pytest

import icaldav
from icaldav.client import CalDavClient, CalDavSyncManager
from icaldav.server import HttpAuthConfig, create_app
from icaldav.server.auth import dict_basic_verifier
from icaldav.store import SQLiteStore, SQLiteSyncCache
from icaldav.store.types import CalendarResource
from icaldav.webdav.client.auth import BasicAuth
from icaldav.webdav.store.types import CollectionPath, ResourcePath


def test_import() -> None:
    """Test package import keeps the top-level namespace minimal."""
    assert icaldav is not None
    assert not hasattr(icaldav, "__all__")


def test_store_type_exports() -> None:
    """`icaldav.store.types` exports shared metadata and path value types in `__all__`."""
    store_types = importlib.import_module("icaldav.store.types")
    for symbol in ("CollectionMeta", "CollectionPath", "ResourceMeta", "ResourcePath"):
        assert symbol in store_types.__all__
        assert hasattr(store_types, symbol)


@pytest.mark.parametrize(
    ("package_name", "expected_sources", "expected_submodules"),
    [
        pytest.param(
            "icaldav.client",
            {
                "icaldav.client.calendar": (
                    "CalDavCalendar",
                    "CalendarItem",
                ),
                "icaldav.client.client": ("CalDavClient",),
                "icaldav.client.discovery": ("CalendarInfo",),
                "icaldav.client.sync": (
                    "CalDavSyncManager",
                    "SyncItemError",
                    "SyncPath",
                    "SyncResult",
                ),
                "icaldav.client.synced_calendar": ("SyncedCalDavCalendar",),
                "icaldav.webdav.client.transport": ("RetryPolicy",),
                "icaldav.webdav.engine.acl": (
                    "AccessControlEntry",
                    "PrincipalMatchKind",
                    "SupportedPrivilege",
                ),
            },
            ("exceptions", "srv", "sync"),
            id="client",
        ),
        pytest.param(
            "icaldav.server",
            {
                "icaldav.engine.limits": ("CalendarLimits",),
                "icaldav.server.auth": ("HttpAuthConfig",),
                "icaldav.server.router": (
                    "CalDavRouter",
                    "create_app",
                    "create_asgi_app",
                    "register_well_known_redirect",
                ),
                "icaldav.webdav.server.asgi": ("AsgiApp",),
                "icaldav.webdav.server.observers": ("MutationObserver",),
            },
            ("auth", "policy"),
            id="server",
        ),
        pytest.param(
            "icaldav.store",
            {
                "icaldav.store.cache": (
                    "MemorySyncCache",
                    "SQLiteSyncCache",
                    "SyncCache",
                ),
                "icaldav.store.filesystem": ("FilesystemStore",),
                "icaldav.store.memory": ("MemoryStore",),
                "icaldav.store.principal": (
                    "MemoryPrincipalStore",
                    "default_principal",
                ),
                "icaldav.store.sqlite": ("SQLiteStore",),
                "icaldav.store.sqlite_principal": ("SQLitePrincipalStore",),
                "icaldav.store.types": (
                    "CalendarStore",
                    "PrincipalInfo",
                    "PrincipalStore",
                ),
            },
            ("principal", "sqlite_principal", "types"),
            id="store",
        ),
        pytest.param(
            "icaldav.webdav.client",
            {
                "icaldav.webdav.client.client": (
                    "AddMemberResult",
                    "WebDavClient",
                    "WebDavStreamResponse",
                ),
                "icaldav.webdav.client.lock": ("LockResult",),
                "icaldav.webdav.client.options": ("OptionsResult",),
                "icaldav.webdav.client.transport": ("RetryPolicy",),
                "icaldav.webdav.engine.acl": (
                    "AccessControlEntry",
                    "PrincipalMatchKind",
                    "SupportedPrivilege",
                ),
            },
            ("auth", "exceptions"),
            id="webdav_client",
        ),
        pytest.param(
            "icaldav.webdav.server",
            {
                "icaldav.webdav.server.asgi": ("AsgiApp",),
                "icaldav.webdav.server.auth": (
                    "DigestAlgorithm",
                    "DigestAuthProvider",
                    "DigestHa1Lookup",
                    "HttpAuthConfig",
                    "dict_basic_verifier",
                    "dict_bearer_verifier",
                    "dict_digest_verifier",
                ),
                "icaldav.webdav.server.http": ("DavHttpError",),
                "icaldav.webdav.server.observers": ("MutationObserver",),
                "icaldav.webdav.server.policy": (
                    "DefaultWebDavPolicy",
                    "WebDavExtensions",
                    "WebDavPolicy",
                ),
                "icaldav.webdav.server.router": (
                    "WebDavRouter",
                    "create_app",
                    "create_asgi_app",
                ),
            },
            ("asgi",),
            id="webdav_server",
        ),
    ],
)
def test_subpackage_public_exports(
    package_name: str,
    expected_sources: dict[str, tuple[str, ...]],
    expected_submodules: tuple[str, ...],
) -> None:
    """Each curated subpackage exports its exact sorted __all__ symbols and public submodules."""
    package = importlib.import_module(package_name)
    expected_all = sorted(
        [
            *(name for names in expected_sources.values() for name in names),
            *expected_submodules,
        ]
    )
    assert list(package.__all__) == expected_all
    for source_name, symbols in expected_sources.items():
        source = importlib.import_module(source_name)
        for name in symbols:
            assert getattr(package, name) is getattr(source, name)
    for submod in expected_submodules:
        assert getattr(package, submod) is importlib.import_module(
            f"{package_name}.{submod}"
        )


async def test_curated_quickstart_smoke() -> None:
    """Verify the curated subpackage imports and runtime APIs (README updates in #376)."""
    now = datetime.now(tz=UTC)
    start_str = now.strftime("%Y%m%dT%H%M%SZ")
    end_str = (now + timedelta(hours=1)).strftime("%Y%m%dT%H%M%SZ")
    ics_data = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:readme-smoke@example.com\r\n"
        f"DTSTART:{start_str}\r\nDTEND:{end_str}\r\n"
        "SUMMARY:Smoke Test Event\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )

    cache = SQLiteSyncCache(":memory:")
    server_store = SQLiteStore(":memory:")
    try:
        async with CalDavClient(auth=BasicAuth("user", "password")) as client:
            sync_manager = CalDavSyncManager(
                client=client,
                collection_url="https://caldav.example.com/calendars/user/work/",
                store=cache,
            )
            assert sync_manager.collection_path == CollectionPath(
                "/calendars/user/work"
            )
            await cache.save_resource(
                CalendarResource(
                    path=ResourcePath.parse("/calendars/user/work/ev.ics"),
                    etag='"e1"',
                    ics_data=ics_data,
                )
            )
            local_calendar = await sync_manager.get_calendar()
            today_events = list(local_calendar.timeline.today())
            assert len(today_events) == 1
            assert today_events[0].summary == "Smoke Test Event"
            assert today_events[0].start is not None

        auth = HttpAuthConfig(basic_verifier=dict_basic_verifier({"user": "password"}))
        assert auth.realm == "CalDAV"
        app = create_app(server_store, default_user="user")
        assert app is not None
    finally:
        await cache.close()
        await server_store.close()
