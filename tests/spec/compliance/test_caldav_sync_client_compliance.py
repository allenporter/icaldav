"""Live wire compliance suite for client `CalDavSyncManager` parsing, auto-pagination, and fallback (`I-SYNC-007`, `008`, `010`)."""

from __future__ import annotations

import pytest
from aiohttp import ClientResponseError, web
from aiohttp.test_utils import TestClient, TestServer
from aiohttp.typedefs import Handler

from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import CalDavAuthError, CalDavError
from icaldav.client.sync import CalDavSyncManager, SyncPath
from icaldav.server.router import create_app
from icaldav.store.cache import MemorySyncCache
from icaldav.store.memory import MemoryStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarResource, CalendarStore, CollectionKind
from icaldav.webdav.protocol import DAV
from icaldav.webdav.store.types import ResourcePath
from icaldav.webdav.xml.error import build_dav_error_xml
from icaldav.webdav.xml.sync import parse_sync_collection_page
from icaldav.xml.report import (
    parse_calendar_multiget,
    parse_sync_collection,
)

from ..caldav_bridge import (
    parse_multistatus_verbatim,
)
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import (
    BACKENDS,
    make_ics,
)


@pytest.mark.spec_invariant("I-SYNC-007")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_sync_007_parse_live_router_tombstones(
    backend: str, spec_policy: PolicyConfig
) -> None:
    """I-SYNC-007: CalDavClient.sync_collection classifies live router changes and 404 tombstones."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    captured_xml: list[bytes] = []

    @web.middleware
    async def capture_wire(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        is_sync = (
            request.method == "REPORT" and b"sync-collection" in await request.read()
        )
        resp = await handler(request)
        if is_sync:
            assert isinstance(resp, web.Response) and isinstance(resp.body, bytes)
            captured_xml.append(resp.body)
        return resp

    app = create_app(store, default_user="user")
    app.middlewares.append(capture_wire)
    try:
        async with (
            TestServer(app) as server,
            TestClient(server) as test_client,
            CalDavClient(session=test_client.session) as client,
        ):
            col_url = str(server.make_url("/work/"))
            await client.put_resource(
                str(server.make_url("/work/a.ics")), make_ics("u-a", "A").decode()
            )
            await client.put_resource(
                str(server.make_url("/work/b.ics")), make_ics("u-b", "B").decode()
            )
            init = await client.sync_collection(col_url, sync_token="")
            assert init.sync_token is not None
            await client.put_resource(
                str(server.make_url("/work/a.ics")), make_ics("u-a", "A2").decode()
            )
            await client.delete_resource(str(server.make_url("/work/b.ics")))
            delta = await client.sync_collection(col_url, sync_token=init.sync_token)
    finally:
        await store.close()

    assert (
        evaluate_raw(
            "sync_client_tombstone_handling",
            policy=spec_policy,
            operation={
                "kind": "parse_page",
                "collection_url": col_url,
                "response_xml": captured_xml[-1],
            },
            response={
                "changed_hrefs": [r.href for r in delta.resources],
                "deleted_hrefs": delta.deleted_hrefs,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-007")
@pytest.mark.parametrize(
    ("collection_url", "response_xml"),
    [
        pytest.param(
            "https://example.com/work/",
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>/work/c.ics</D:href>"
            '<D:propstat><D:prop><D:getetag>"e1"</D:getetag></D:prop>'
            "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
            "<D:response><D:href>/work/d1.ics</D:href>"
            "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>https://example.com:443/work/d2.ics</D:href>"
            "<D:status>HTTP/1.0 404</D:status></D:response>"
            "<D:response><D:href>/work/sub/</D:href>"
            "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:sync-token>data:,2</D:sync-token></D:multistatus>",
            id="valid-direct-404-shapes",
        ),
        pytest.param(
            "/work/",
            '<D:multistatus xmlns:D="DAV:" xmlns:X="urn:ex">'
            "<D:response><D:href>/work/mixed.ics</D:href>"
            '<D:propstat><D:prop><D:getetag>"e2"</D:getetag></D:prop>'
            "<D:status>HTTP/1.1 200 OK</D:status></D:propstat>"
            "<D:propstat><D:prop><X:note/></D:prop>"
            "<D:status>HTTP/1.1 404 Not Found</D:status></D:propstat></D:response>"
            "<D:response><D:href>/work/only404ps/</D:href>"
            "<D:propstat><D:prop><D:getetag/></D:prop>"
            "<D:status>HTTP/1.1 404 Not Found</D:status></D:propstat></D:response>"
            "</D:multistatus>",
            id="propstat-404-not-deleted",
        ),
        pytest.param(
            "/work/",
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>/work/m1.ics</D:href><D:href>/work/m2.ics</D:href>"
            "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "</D:multistatus>",
            id="multi-href-direct-404",
        ),
        pytest.param(
            "https://example.com/work/",
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>rel.ics</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>/work/../other/a.ics</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>/work/a%2Fb.ics</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>/work/a.ics?q=1</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>/work/a.ics#f</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>//example.com/work/a.ics</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>https://evil.example/work/a.ics</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>/work/</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>/work2/a.ics</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "</D:multistatus>",
            id="unsafe-and-out-of-scope-hrefs",
        ),
    ],
)
def test_i_sync_007_parse_edge_cases(
    collection_url: str, response_xml: str, spec_policy: PolicyConfig
) -> None:
    """I-SYNC-007: direct 404 tombstone edge cases match the clean-room RFC predicate."""
    page = parse_sync_collection_page(
        response_xml.encode(), collection_url=collection_url
    )
    assert (
        evaluate_raw(
            "sync_client_tombstone_handling",
            policy=spec_policy,
            operation={
                "kind": "parse_page",
                "collection_url": collection_url,
                "response_xml": response_xml,
            },
            response={
                "changed_hrefs": [r.href for r in page.resources],
                "deleted_hrefs": page.deleted_hrefs,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-007")
async def test_i_sync_007_apply_sync_scoping_and_foreign_tombstone(
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-007: sync manager removes in-scope tombstones and ignores foreign collection tombstones."""
    cache = MemorySyncCache()
    await cache.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/keep.ics"),
            etag="k1",
            ics_data=make_ics("u-k", "Keep").decode(),
        )
    )
    await cache.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/del.ics"),
            etag="d1",
            ics_data=make_ics("u-d", "Del").decode(),
        )
    )
    await cache.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/other/safe.ics"),
            etag="s1",
            ics_data=make_ics("u-s", "Safe").decode(),
        )
    )
    await cache.set_sync_token("/work", "data:,1")
    before_cached = [
        "/work/keep.ics",
        "/work/del.ics",
        "/other/safe.ics",
    ]
    new_ics = make_ics("u-n", "New").decode()

    async def handle_report(_request: web.Request) -> web.Response:
        xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            "<D:response><D:href>/work/new.ics</D:href>"
            '<D:propstat><D:prop><D:getetag>"n1"</D:getetag>'
            f"<C:calendar-data>{new_ics}</C:calendar-data></D:prop>"
            "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
            "<D:response><D:href>/work/del.ics</D:href>"
            "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>/other/safe.ics</D:href>"
            "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:sync-token>data:,2</D:sync-token></D:multistatus>"
        )
        return web.Response(status=207, text=xml, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        manager = CalDavSyncManager(client, str(server.make_url("/work/")), cache)
        result = await manager.sync()

    after_cached = [
        r.path.canonical
        for col in ("/work", "/other")
        for r in await cache.get_resources(col)
    ]
    assert (
        evaluate_raw(
            "sync_client_tombstone_handling",
            policy=spec_policy,
            before={"cached_hrefs": before_cached},
            operation={
                "kind": "apply_sync",
                "stored_token": "data:,1",
                "collection_path": "/work/",
                "changed_hrefs": ["/work/new.ics"],
                "deleted_hrefs": ["/work/del.ics", "/other/safe.ics"],
                "new_sync_token": "data:,2",
                "fail_on_delete": False,
            },
            after={
                "cached_hrefs": after_cached,
                "sync_token": result.sync_token,
                "raised": False,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-007")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_sync_007_apply_sync_empty_token_prunes_stale_entries(
    backend: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-007: empty-token full resync against live router prunes absent cached entries."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    cache = MemorySyncCache()
    await cache.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/live.ics"),
            etag="l1",
            ics_data=make_ics("u-live", "Live").decode(),
        )
    )
    await cache.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/ghost.ics"),
            etag="g1",
            ics_data=make_ics("u-ghost", "Ghost").decode(),
        )
    )
    captured_xml: list[bytes] = []

    @web.middleware
    async def capture_wire(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        is_sync = (
            request.method == "REPORT" and b"sync-collection" in await request.read()
        )
        resp = await handler(request)
        if is_sync:
            assert isinstance(resp, web.Response) and isinstance(resp.body, bytes)
            captured_xml.append(resp.body)
        return resp

    app = create_app(store, default_user="user")
    app.middlewares.append(capture_wire)
    try:
        async with (
            TestServer(app) as server,
            TestClient(server) as test_client,
            CalDavClient(session=test_client.session) as client,
        ):
            await client.put_resource(
                str(server.make_url("/work/live.ics")),
                make_ics("u-live", "Live").decode(),
            )
            await client.put_resource(
                str(server.make_url("/work/new.ics")),
                make_ics("u-new", "New").decode(),
            )
            manager = CalDavSyncManager(client, str(server.make_url("/work/")), cache)
            result = await manager.sync()
    finally:
        await store.close()

    after_cached = [r.path.canonical for r in await cache.get_resources("/work")]
    wire_ms = parse_multistatus_verbatim(captured_xml[-1])
    wire_changed = [e.href for e in wire_ms.entries if e.propstats and e.href]
    assert len(wire_ms.sync_tokens) == 1
    assert result.sync_token is not None
    assert (
        evaluate_raw(
            "sync_client_tombstone_handling",
            policy=spec_policy,
            before={
                "cached_hrefs": ["/work/live.ics", "/work/ghost.ics"],
            },
            operation={
                "kind": "apply_sync",
                "stored_token": "",
                "collection_path": "/work/",
                "changed_hrefs": wire_changed,
                "deleted_hrefs": [],
                "new_sync_token": wire_ms.sync_tokens[0],
                "fail_on_delete": False,
            },
            after={
                "cached_hrefs": after_cached,
                "sync_token": await cache.get_sync_token("/work"),
                "raised": False,
            },
        )
        == []
    )


class _FailingDeleteCache(MemorySyncCache):
    """Cache wrapper that fails deletes to verify sync-token reset on cache write failure."""

    async def delete_resource(self, path: ResourcePath | str) -> bool:
        label = path.canonical if isinstance(path, ResourcePath) else path
        raise RuntimeError(f"Simulated delete failure for {label}")


@pytest.mark.spec_invariant("I-SYNC-007")
async def test_i_sync_007_apply_sync_delete_failure_clears_token(
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-007: delete failure propagates and clears stored sync_token for recovery."""
    cache = _FailingDeleteCache()
    await cache.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/work/del.ics"),
            etag="d1",
            ics_data=make_ics("u-d", "Del").decode(),
        )
    )
    await cache.set_sync_token("/work", "data:,1")

    async def handle_report(_request: web.Request) -> web.Response:
        xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>/work/del.ics</D:href>"
            "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:sync-token>data:,2</D:sync-token></D:multistatus>"
        )
        return web.Response(status=207, text=xml, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    raised = False
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        manager = CalDavSyncManager(client, str(server.make_url("/work/")), cache)
        with pytest.raises(RuntimeError, match="Simulated delete failure"):
            await manager.sync()
        raised = True

    assert (
        evaluate_raw(
            "sync_client_tombstone_handling",
            policy=spec_policy,
            before={"cached_hrefs": ["/work/del.ics"]},
            operation={
                "kind": "apply_sync",
                "stored_token": "data:,1",
                "collection_path": "/work/",
                "changed_hrefs": [],
                "deleted_hrefs": ["/work/del.ics"],
                "new_sync_token": "data:,2",
                "fail_on_delete": True,
            },
            after={
                "cached_hrefs": [
                    r.path.canonical for r in await cache.get_resources("/work")
                ],
                "sync_token": await cache.get_sync_token("/work"),
                "raised": raised,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-008")
@pytest.mark.parametrize(
    ("collection_url", "response_xml"),
    [
        pytest.param(
            "https://example.com/work/",
            '<D:multistatus xmlns:D="DAV:"><D:response><D:href>/work/</D:href>'
            "<D:status>HTTP/1.1 507 Insufficient Storage</D:status>"
            "<D:error><D:number-of-matches-within-limits/></D:error></D:response>"
            "<D:sync-token>data:,1</D:sync-token></D:multistatus>",
            id="507-with-dav-error",
        ),
        pytest.param(
            "https://example.com/work/",
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>https://example.com:443/work</D:href>"
            "<D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>"
            "<D:sync-token>data:,2</D:sync-token></D:multistatus>",
            id="507-without-dav-error",
        ),
        pytest.param(
            "https://example.com/my calé/",
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>/other/</D:href><D:href>/my%20cal%c3%a9/</D:href>"
            "<D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>"
            "<D:sync-token>data:,3</D:sync-token></D:multistatus>",
            id="507-multi-href-percent-encoded",
        ),
        pytest.param(
            "https://example.com/work/",
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>/work/</D:href><D:propstat><D:prop><D:getetag/></D:prop>"
            "<D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:propstat></D:response>"
            "<D:response><D:href>/work/</D:href>"
            "<D:status>HTTP/1.1 507 Insufficient Storage</D:status>"
            "<D:status>HTTP/1.1 403 Forbidden</D:status></D:response>"
            "<D:response><D:href>/work/a.ics</D:href>"
            "<D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>"
            "<D:response><D:href>/work/b.ics</D:href>"
            "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
            "<D:response><D:href>//example.com/work/</D:href>"
            "<D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>"
            "<D:response><D:href>https://evil.example/work/</D:href>"
            "<D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>"
            "<D:sync-token>data:,4</D:sync-token></D:multistatus>",
            id="non-truncation-507-variants",
        ),
    ],
)
def test_i_sync_008_detect_507_edge_cases(
    collection_url: str,
    response_xml: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-008: parse_sync_collection_page detects valid direct 507s and ignores non-matches."""
    page = parse_sync_collection_page(
        response_xml.encode(), collection_url=collection_url
    )
    assert (
        evaluate_raw(
            "sync_client_truncation_handling",
            policy=spec_policy,
            operation={
                "kind": "detect_507",
                "collection_url": collection_url,
                "response_xml": response_xml,
            },
            response={
                "has_more": page.has_more,
                "sync_token": page.sync_token,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-008")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_sync_008_auto_paginate_live_router(
    backend: str, spec_policy: PolicyConfig
) -> None:
    """I-SYNC-008: CalDavClient.sync_collection(auto_paginate=True) paginates real 507 pages."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    sent_tokens: list[str] = []
    pages_xml: list[bytes] = []

    @web.middleware
    async def capture_wire(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        if request.method != "REPORT":
            return await handler(request)
        body = await request.read()
        sent_tokens.append(parse_sync_collection(body).sync_token)
        resp = await handler(request)
        assert isinstance(resp, web.Response) and isinstance(resp.body, bytes)
        pages_xml.append(resp.body)
        return resp

    app = create_app(store, default_user="user")
    app.middlewares.append(capture_wire)
    try:
        async with (
            TestServer(app) as server,
            TestClient(server) as test_client,
            CalDavClient(session=test_client.session) as client,
        ):
            for idx, name in enumerate(("a.ics", "b.ics", "c.ics")):
                await client.put_resource(
                    str(server.make_url(f"/work/{name}")),
                    make_ics(f"u-{idx}", f"E{idx}").decode(),
                )
            col_url = str(server.make_url("/work/"))
            init = await client.sync_collection(col_url, sync_token="")
            assert init.sync_token is not None
            await client.delete_resource(str(server.make_url("/work/b.ics")))
            await client.put_resource(
                str(server.make_url("/work/a.ics")), make_ics("u-0", "E0-v2").decode()
            )
            await client.put_resource(
                str(server.make_url("/work/d.ics")), make_ics("u-3", "E3").decode()
            )
            sent_tokens.clear()
            pages_xml.clear()
            page = await client.sync_collection(
                col_url, sync_token=init.sync_token, limit=1, auto_paginate=True
            )
    finally:
        await store.close()

    assert len(pages_xml) == 3
    assert len(page.deleted_hrefs) == 1
    assert (
        evaluate_raw(
            "sync_client_truncation_handling",
            policy=spec_policy,
            operation={
                "kind": "auto_paginate",
                "collection_url": col_url,
                "initial_token": init.sync_token,
                "pages_xml": pages_xml,
            },
            response={
                "sent_tokens": sent_tokens,
                "raised": False,
                "has_more": page.has_more,
                "sync_token": page.sync_token,
                "changed": [{"href": r.href, "etag": r.etag} for r in page.resources],
                "deleted_hrefs": page.deleted_hrefs,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-008")
async def test_i_sync_008_auto_paginate_empty_page_and_reconciliation(
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-008: follows empty 507 page, matches redirected URL, and reconciles last-wins."""
    pages_xml = [
        '<D:multistatus xmlns:D="DAV:">'
        "<D:response><D:href>/real/work/add-del.ics</D:href>"
        '<D:propstat><D:prop><D:getetag>"e1"</D:getetag></D:prop>'
        "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "<D:response><D:href>/real/work/del-add.ics</D:href>"
        "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
        "<D:response><D:href>/real/work/same%20page.ics</D:href>"
        '<D:propstat><D:prop><D:getetag>"s1"</D:getetag></D:prop>'
        "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "<D:response><D:href>/real/work/same page.ics</D:href>"
        "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
        "<D:response><D:href>/real/work/</D:href>"
        "<D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>"
        "<D:sync-token>data:,1</D:sync-token></D:multistatus>",
        '<D:multistatus xmlns:D="DAV:">'
        "<D:response><D:href>/real/work/</D:href>"
        "<D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>"
        "<D:sync-token>data:,2</D:sync-token></D:multistatus>",
        '<D:multistatus xmlns:D="DAV:">'
        "<D:response><D:href>/real/work/add-del.ics</D:href>"
        "<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"
        "<D:response><D:href>/real/work/del-add.ics</D:href>"
        '<D:propstat><D:prop><D:getetag>"r2"</D:getetag></D:prop>'
        "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "<D:response><D:href>/real/work/b.ics</D:href>"
        '<D:propstat><D:prop><D:getetag>"e2"</D:getetag></D:prop>'
        "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "<D:sync-token>data:,3</D:sync-token></D:multistatus>",
    ]
    sent_tokens: list[str] = []

    async def handle_redirect(_request: web.Request) -> web.Response:
        raise web.HTTPPermanentRedirect("/real/work/")

    async def handle_report(request: web.Request) -> web.Response:
        sent_tokens.append(parse_sync_collection(await request.read()).sync_token)
        return web.Response(
            status=207,
            text=pages_xml[len(sent_tokens) - 1],
            content_type="application/xml",
        )

    app = web.Application()
    app.router.add_route("REPORT", "/old/", handle_redirect)
    app.router.add_route("REPORT", "/real/work/", handle_report)
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        real_url = str(server.make_url("/real/work/"))
        page = await client.sync_collection(
            str(server.make_url("/old/")), sync_token="", auto_paginate=True
        )

    assert (
        evaluate_raw(
            "sync_client_truncation_handling",
            policy=spec_policy,
            operation={
                "kind": "auto_paginate",
                "collection_url": real_url,
                "initial_token": "",
                "pages_xml": pages_xml,
            },
            response={
                "sent_tokens": sent_tokens,
                "raised": False,
                "has_more": page.has_more,
                "sync_token": page.sync_token,
                "changed": [{"href": r.href, "etag": r.etag} for r in page.resources],
                "deleted_hrefs": page.deleted_hrefs,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-008")
async def test_i_sync_008_auto_paginate_stops_without_507_missing_token_none(
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-008: stops after one request without 507 and returns None when token omitted."""
    page_xml = (
        '<D:multistatus xmlns:D="DAV:">'
        "<D:response><D:href>/work/a.ics</D:href>"
        '<D:propstat><D:prop><D:getetag>"e1"</D:getetag></D:prop>'
        "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "</D:multistatus>"
    )
    sent_tokens: list[str] = []

    async def handle_report(request: web.Request) -> web.Response:
        sent_tokens.append(parse_sync_collection(await request.read()).sync_token)
        return web.Response(status=207, text=page_xml, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        col_url = str(server.make_url("/work/"))
        page = await client.sync_collection(
            col_url, sync_token="data:,1", auto_paginate=True
        )

    assert (
        evaluate_raw(
            "sync_client_truncation_handling",
            policy=spec_policy,
            operation={
                "kind": "auto_paginate",
                "collection_url": col_url,
                "initial_token": "data:,1",
                "pages_xml": [page_xml],
            },
            response={
                "sent_tokens": sent_tokens,
                "raised": False,
                "has_more": page.has_more,
                "sync_token": page.sync_token,
                "changed": [{"href": r.href, "etag": r.etag} for r in page.resources],
                "deleted_hrefs": page.deleted_hrefs,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-008")
@pytest.mark.parametrize(
    ("initial_token", "page_tokens"),
    [
        ("", [None]),
        ("", [""]),
        ("  data:,1  ", ["data:,1"]),
        ("", ["data:,1", "data:,2", "data:,1"]),
    ],
)
async def test_i_sync_008_auto_paginate_raises_on_omitted_or_repeated_token(
    initial_token: str,
    page_tokens: list[str | None],
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-008: truncated 507 omitting or repeating sync_token raises CalDavError."""
    pages_xml = [
        (
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>/work/</D:href>"
            "<D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>"
            + (f"<D:sync-token>{tok}</D:sync-token>" if tok is not None else "")
            + "</D:multistatus>"
        )
        for tok in page_tokens
    ]
    sent_tokens: list[str] = []

    async def handle_report(request: web.Request) -> web.Response:
        sent_tokens.append(parse_sync_collection(await request.read()).sync_token)
        return web.Response(
            status=207,
            text=pages_xml[len(sent_tokens) - 1],
            content_type="application/xml",
        )

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle_report)
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        col_url = str(server.make_url("/work/"))
        with pytest.raises(CalDavError, match="did not return a new sync token"):
            await client.sync_collection(
                col_url, sync_token=initial_token, auto_paginate=True
            )

    assert (
        evaluate_raw(
            "sync_client_truncation_handling",
            policy=spec_policy,
            operation={
                "kind": "auto_paginate",
                "collection_url": col_url,
                "initial_token": initial_token,
                "pages_xml": pages_xml,
            },
            response={
                "sent_tokens": sent_tokens,
                "raised": True,
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-010")
@pytest.mark.parametrize("backend", BACKENDS)
async def test_i_sync_010_live_empty_token_retry_on_pruned_or_expired_token(
    backend: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-010: expired stored token retries with empty token, skips unchanged cache, and prunes offline deletes."""
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    sent_tokens: list[str] = []
    multiget_hrefs: list[str] = []

    @web.middleware
    async def capture_wire(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        if request.method == "REPORT":
            raw = await request.read()
            if b"sync-collection" in raw:
                sent_tokens.append(parse_sync_collection(raw).sync_token)
            elif b"calendar-multiget" in raw:
                multiget_hrefs.extend(parse_calendar_multiget(raw).hrefs)
        return await handler(request)

    app = create_app(store, default_user="user")
    app.middlewares.append(capture_wire)
    cache = MemorySyncCache()
    try:
        async with (
            TestServer(app) as server,
            TestClient(server) as test_client,
            CalDavClient(session=test_client.session) as client,
        ):
            for name, uid in (
                ("keep.ics", "u-keep"),
                ("mod.ics", "u-mod"),
                ("gone.ics", "u-gone"),
            ):
                await client.put_resource(
                    str(server.make_url(f"/work/{name}")),
                    make_ics(uid, name).decode(),
                )
            manager = CalDavSyncManager(client, str(server.make_url("/work/")), cache)
            init = await manager.sync()
            assert init.sync_token is not None

            await client.put_resource(
                str(server.make_url("/work/mod.ics")),
                make_ics("u-mod", "Modified").decode(),
            )
            await client.put_resource(
                str(server.make_url("/work/new.ics")),
                make_ics("u-new", "New").decode(),
            )
            await client.delete_resource(str(server.make_url("/work/gone.ics")))

            cached_before = await cache.get_etags("/work")
            # Simulate an expired/out-of-date token stored locally.
            stale_tok = "data:,expired:0"
            await cache.set_sync_token("/work", stale_tok)

            sent_tokens.clear()
            multiget_hrefs.clear()
            recovered = await manager.sync()
            observed_tokens = list(sent_tokens)
            observed_multiget = list(multiget_hrefs)
            fresh_page = await client.sync_collection(
                str(server.make_url("/work/")), sync_token=""
            )
    finally:
        await store.close()

    after_cached = [r.path.canonical for r in await cache.get_resources("/work")]
    assert recovered.sync_token == fresh_page.sync_token
    assert (
        evaluate_raw(
            "sync_client_valid_token_retry",
            policy=spec_policy,
            before={
                "stored_token": stale_tok,
                "cached_etags": cached_before,
            },
            operation={
                "outcomes": [
                    {"status": 403, "condition": "valid-sync-token"},
                    {
                        "status": 207,
                        "sync_token": fresh_page.sync_token,
                        "resources": [
                            {"href": r.href, "etag": r.normalized_etag}
                            for r in fresh_page.resources
                        ],
                    },
                ]
            },
            response={
                "sent_sync_tokens": observed_tokens,
                "fetched_hrefs": observed_multiget,
                "fallback_propfind": False,
                "path_used": recovered.path_used.value,
                "raised": False,
            },
            after={
                "cached_hrefs": after_cached,
                "sync_token": await cache.get_sync_token("/work"),
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-010")
@pytest.mark.parametrize(
    ("outcomes", "expected_status"),
    [
        (
            [
                (403, build_dav_error_xml(DAV, "valid-sync-token")),
                (403, build_dav_error_xml(DAV, "valid-sync-token")),
            ],
            "etag_diff",
        ),
        (
            [(403, build_dav_error_xml(DAV, "supported-report"))],
            "etag_diff",
        ),
    ],
    ids=["retry-also-valid-sync-token-falls-back", "supported-report-skips-retry"],
)
async def test_i_sync_010_fallback_branches_and_no_infinite_retry(
    outcomes: list[tuple[int, bytes]],
    expected_status: str,
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-010: double valid-sync-token and supported-report fall back to ETag diff without looping."""
    sent_tokens: list[str] = []
    propfind_called = False
    new_ics = make_ics("u-a", "A").decode()

    async def handle_propfind(_request: web.Request) -> web.Response:
        nonlocal propfind_called
        propfind_called = True
        xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<D:multistatus xmlns:D="DAV:">'
            "<D:response><D:href>/work/a.ics</D:href>"
            '<D:propstat><D:prop><D:getetag>"e1"</D:getetag></D:prop>'
            "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
            "</D:multistatus>"
        )
        return web.Response(status=207, text=xml, content_type="application/xml")

    async def handle_report(request: web.Request) -> web.Response:
        raw = await request.read()
        if b"calendar-multiget" in raw:
            xml = (
                '<?xml version="1.0" encoding="utf-8"?>'
                '<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                "<D:response><D:href>/work/a.ics</D:href>"
                '<D:propstat><D:prop><D:getetag>"e1"</D:getetag>'
                f"<C:calendar-data>{new_ics}</C:calendar-data></D:prop>"
                "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
                "</D:multistatus>"
            )
            return web.Response(status=207, text=xml, content_type="application/xml")
        sent_tokens.append(parse_sync_collection(raw).sync_token)
        status, body = outcomes[len(sent_tokens) - 1]
        return web.Response(status=status, body=body, content_type="application/xml")

    app = web.Application()
    app.router.add_route("PROPFIND", "/work/", handle_propfind)
    app.router.add_route("REPORT", "/work/", handle_report)
    cache = MemorySyncCache()
    await cache.set_sync_token("/work", "data:,old")

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        manager = CalDavSyncManager(client, str(server.make_url("/work/")), cache)
        result = await manager.sync()

    assert result.path_used == SyncPath(expected_status)
    assert (
        evaluate_raw(
            "sync_client_valid_token_retry",
            policy=spec_policy,
            before={"stored_token": "data:,old", "cached_etags": {}},
            operation={
                "outcomes": [
                    {
                        "status": st,
                        "condition": (
                            "valid-sync-token"
                            if b"valid-sync-token" in body
                            else "supported-report"
                        ),
                    }
                    for st, body in outcomes
                ]
            },
            response={
                "sent_sync_tokens": sent_tokens,
                "fallback_propfind": propfind_called,
                "path_used": result.path_used.value,
                "raised": False,
            },
            after={"sync_token": await cache.get_sync_token("/work")},
        )
        == []
    )


@pytest.mark.spec_invariant("I-SYNC-010")
@pytest.mark.parametrize(
    ("outcomes", "expected_exc"),
    [
        ([(401, b"")], CalDavAuthError),
        (
            [
                (403, build_dav_error_xml(DAV, "valid-sync-token")),
                (503, b"unavailable"),
            ],
            ClientResponseError,
        ),
    ],
    ids=["auth-401-propagates", "retry-503-propagates-after-clearing-token"],
)
async def test_i_sync_010_auth_and_transient_errors_propagate(
    outcomes: list[tuple[int, bytes]],
    expected_exc: type[Exception],
    spec_policy: PolicyConfig,
) -> None:
    """I-SYNC-010: auth and transient errors propagate without ETag-diff fallback."""
    sent_tokens: list[str] = []
    propfind_called = False

    async def handle_propfind(_request: web.Request) -> web.Response:
        nonlocal propfind_called
        propfind_called = True
        return web.Response(status=500)

    async def handle_report(request: web.Request) -> web.Response:
        sent_tokens.append(parse_sync_collection(await request.read()).sync_token)
        status, body = outcomes[len(sent_tokens) - 1]
        return web.Response(status=status, body=body, content_type="application/xml")

    app = web.Application()
    app.router.add_route("PROPFIND", "/work/", handle_propfind)
    app.router.add_route("REPORT", "/work/", handle_report)
    cache = MemorySyncCache()
    await cache.set_sync_token("/work", "data:,old")

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        manager = CalDavSyncManager(client, str(server.make_url("/work/")), cache)
        with pytest.raises(expected_exc):
            await manager.sync()

    assert (
        evaluate_raw(
            "sync_client_valid_token_retry",
            policy=spec_policy,
            before={"stored_token": "data:,old", "cached_etags": {}},
            operation={
                "outcomes": [
                    {
                        "status": st,
                        **(
                            {"condition": "valid-sync-token"}
                            if b"valid-sync-token" in body
                            else {}
                        ),
                    }
                    for st, body in outcomes
                ]
            },
            response={
                "sent_sync_tokens": sent_tokens,
                "fallback_propfind": propfind_called,
                "raised": True,
            },
            after={"sync_token": await cache.get_sync_token("/work")},
        )
        == []
    )
