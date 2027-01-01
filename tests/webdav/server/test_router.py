"""Focused HTTP compliance and extension tests for `WebDavRouter`."""

from __future__ import annotations

import asyncio
import gzip
import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable
from pathlib import Path

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

import icaldav.webdav.store as webdav_store
from icaldav.store import SQLiteStore
from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
    deserialize_acl,
    serialize_acl,
)
from icaldav.webdav.engine.property_specs import PropertySpec
from icaldav.webdav.protocol import DAV, DavPrivilege, DavProp, DavReport, qname
from icaldav.webdav.server import (
    DavHttpError,
    DefaultWebDavPolicy,
    WebDavExtensions,
    WebDavRouter,
    create_asgi_app,
)
from icaldav.webdav.server.access import USER_REQUEST_KEY
from icaldav.webdav.server.asgi import AsgiMessage, AsgiScope
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.http import xml_response
from icaldav.webdav.store import (
    CollectionPath,
    MemoryAclStore,
    MemoryLockStore,
    MemoryPropertyStore,
    MemorySyncStore,
    PropertyTag,
    ResourcePath,
    SQLitePropertyStore,
    WebDavPrincipal,
    WebDavStorage,
)
from icaldav.webdav.store.memory import MemoryWebDavStore
from icaldav.webdav.xml.codec import parse_xml
from icaldav.webdav.xml.lock import build_lock_request_xml, parse_lock_response_xml
from icaldav.webdav.xml.propfind import (
    build_propfind_xml,
    parse_multistatus_xml,
)
from icaldav.webdav.xml.proppatch import (
    build_proppatch_xml,
    parse_proppatch_response,
)
from icaldav.webdav.xml.sync import (
    build_sync_collection_xml,
    parse_sync_collection_page,
)

from ..conftest import ANON_AUTH, DictPrincipalStore


class _ClosingTrackStore(MemoryWebDavStore):
    def __init__(self) -> None:
        super().__init__()
        self.closed_reads = 0

    async def open_read(
        self,
        path: ResourcePath,
        *,
        start: int = 0,
        end: int | None = None,
    ) -> AsyncGenerator[bytes]:
        inner = super().open_read(path, start=start, end=end)
        try:
            async for chunk in inner:
                yield chunk
        finally:
            self.closed_reads += 1
            await inner.aclose()


def test_router_rejects_acl_store_without_principal_store() -> None:
    with pytest.raises(ValueError, match="WebDavStorage.acls requires principal_store"):
        WebDavRouter(WebDavStorage(files=MemoryWebDavStore(), acls=MemoryAclStore()))


def test_router_rejects_acl_store_without_auth_or_default_user() -> None:
    with pytest.raises(
        ValueError, match=r"auth=HttpAuthConfig\(\.\.\.\).*default_user="
    ):
        WebDavRouter(
            WebDavStorage(files=MemoryWebDavStore(), acls=MemoryAclStore()),
            principal_store=DictPrincipalStore(()),
        )


async def test_router_closes_store_and_closable_principal_store_on_cleanup() -> None:
    class _TrackedStore(MemoryWebDavStore):
        def __init__(self) -> None:
            super().__init__()
            self.close_count = 0

        async def close(self) -> None:
            self.close_count += 1

    class _TrackedPrincipalStore(DictPrincipalStore):
        def __init__(self) -> None:
            super().__init__(
                (WebDavPrincipal(user_id="alice", principal_path="/principals/alice/"),)
            )
            self.close_count = 0

        async def close(self) -> None:
            self.close_count += 1

    store = _TrackedStore()
    principals = _TrackedPrincipalStore()
    app = WebDavRouter(
        WebDavStorage(files=store, acls=MemoryAclStore()),
        principal_store=principals,
        default_user="alice",
        owner_href="/principals/alice/",
    ).create_app()
    async with TestClient(TestServer(app)) as client:
        assert (await client.options("/")).status == 200
        assert store.close_count == 0
        assert principals.close_count == 0

    assert store.close_count == 1
    assert principals.close_count == 1


async def test_router_closes_sync_principal_store_on_cleanup() -> None:
    class _SyncClosablePrincipalStore(DictPrincipalStore):
        def __init__(self) -> None:
            super().__init__(
                (WebDavPrincipal(user_id="alice", principal_path="/principals/alice/"),)
            )
            self.close_count = 0

        def close(self) -> None:
            self.close_count += 1

    principals = _SyncClosablePrincipalStore()
    app = WebDavRouter(
        WebDavStorage(files=MemoryWebDavStore(), acls=MemoryAclStore()),
        principal_store=principals,
        default_user="alice",
        owner_href="/principals/alice/",
    ).create_app()
    async with TestClient(TestServer(app)) as client:
        assert (await client.options("/")).status == 200
        assert principals.close_count == 0

    assert principals.close_count == 1


@pytest.mark.parametrize(
    ("storage", "expected_dav"),
    [
        (MemoryWebDavStore(), "1, 3, extended-mkcol"),
        (
            WebDavStorage(files=MemoryWebDavStore(), locks=MemoryLockStore()),
            "1, 2, 3, extended-mkcol",
        ),
    ],
)
async def test_options_advertises_enabled_capabilities(
    aiohttp_client, storage: MemoryWebDavStore | WebDavStorage, expected_dav: str
) -> None:
    router = WebDavRouter(storage)
    client: TestClient = await aiohttp_client(router.create_app())
    resp = await client.options("/")
    assert resp.status == 200
    assert resp.headers["DAV"] == expected_dav
    assert "GET" in resp.headers["Allow"]
    star_resp = await client.options("*")
    assert star_resp.status == 200


async def test_options_acl_enforces_read_and_advertises_access_control(
    aiohttp_client,
) -> None:
    acls = MemoryAclStore()
    router = WebDavRouter(
        WebDavStorage(files=MemoryWebDavStore(), acls=acls),
        principal_store=DictPrincipalStore(()),
        auth=ANON_AUTH,
    )
    client: TestClient = await aiohttp_client(router.create_app())
    assert (await client.options("/")).status == 403
    await acls.set_acl(
        "/",
        serialize_acl(
            [
                AccessControlEntry(
                    principal_kind=PrincipalMatchKind.UNAUTHENTICATED,
                    grant=(PropertyTag(DAV, DavPrivilege.READ),),
                )
            ]
        ),
    )
    resp = await client.options("/")
    assert resp.status == 200
    assert resp.headers["DAV"] == "1, 3, access-control, extended-mkcol"
    assert "GET" in resp.headers["Allow"]


async def test_root_level_file_and_streaming_get_head_range(aiohttp_client) -> None:
    store = _ClosingTrackStore()
    router = WebDavRouter(store)
    client: TestClient = await aiohttp_client(router.create_app())

    data = b"0123456789abcdef"
    put = await client.put(
        "/hello.txt", data=data, headers={"Content-Type": "text/plain; charset=utf-8"}
    )
    assert put.status == 201
    etag = put.headers["ETag"]

    head = await client.head("/hello.txt", headers={"Range": "bytes=0-3"})
    assert head.status == 200
    assert head.headers["Content-Length"] == str(len(data))
    assert head.headers["Accept-Ranges"] == "bytes"
    assert head.headers["X-Content-Type-Options"] == "nosniff"
    assert head.headers["Content-Type"] == "text/plain; charset=utf-8"
    assert store.closed_reads == 0

    partial = await client.get("/hello.txt", headers={"Range": "bytes=-4"})
    assert partial.status == 206
    assert partial.headers["Content-Range"] == "bytes 12-15/16"
    assert await partial.read() == b"cdef"
    assert store.closed_reads == 1

    # Stale If-Range falls back to 200 full body; invalid range returns 416.
    fallback = await client.get(
        "/hello.txt", headers={"Range": "bytes=0-3", "If-Range": '"stale"'}
    )
    assert fallback.status == 200
    assert await fallback.read() == data

    unsat = await client.get("/hello.txt", headers={"Range": "bytes=99-"})
    assert unsat.status == 416
    assert unsat.headers["Content-Range"] == "bytes */16"

    not_mod = await client.get("/hello.txt", headers={"If-None-Match": etag})
    assert not_mod.status == 304

    mismatch = await client.get("/hello.txt", headers={"If-Match": '"wrong"'})
    assert mismatch.status == 412


async def test_streaming_put_mid_stream_limit_preserves_existing(
    aiohttp_client,
) -> None:
    store = MemoryWebDavStore()
    router = WebDavRouter(store, max_resource_size=1024)
    client: TestClient = await aiohttp_client(router.create_app())

    assert (await client.put("/doc.bin", data=b"original")).status == 201

    async def _too_big() -> AsyncIterator[bytes]:
        yield b"a" * 600
        yield b"b" * 600

    overflow = await client.put("/doc.bin", data=_too_big())
    assert overflow.status == 413
    assert await (await client.get("/doc.bin")).read() == b"original"

    bad_range = await client.put(
        "/doc.bin", data=b"abc", headers={"Content-Range": "bytes 0-2/10"}
    )
    assert bad_range.status == 400


@pytest.mark.parametrize("path", ["/missing.txt", "/missing/"])
@pytest.mark.parametrize("if_match", ['"never-issued"', "*"])
async def test_delete_missing_ignores_if_match(
    aiohttp_client,
    path: str,
    if_match: str,
) -> None:
    """RFC 9110 §13.2.1: WebDavRouter returns 404 for DELETE + If-Match on missing targets."""
    router = WebDavRouter(MemoryWebDavStore())
    client: TestClient = await aiohttp_client(router.create_app())
    resp = await client.delete(path, headers={"If-Match": if_match})
    assert resp.status == 404


async def test_mkcol_and_copy_move_fallback_with_sidecars(aiohttp_client) -> None:
    store = MemoryWebDavStore()
    props = MemoryPropertyStore()
    locks = MemoryLockStore()
    router = WebDavRouter(WebDavStorage(files=store, properties=props, locks=locks))
    client: TestClient = await aiohttp_client(router.create_app())

    assert (await client.request("MKCOL", "/missing/child")).status == 409
    assert (await client.request("MKCOL", "/a", data=b"unexpected")).status == 415
    assert (await client.request("MKCOL", "/a")).status == 201
    assert (await client.request("MKCOL", "/a")).status == 405
    assert (await client.put("/a/item.txt", data=b"payload")).status == 201

    tag = PropertyTag("https://example.com/ns", "color")
    patch_xml = build_proppatch_xml(set_props={tag: "blue"})
    assert (
        await client.request("PROPPATCH", "/a/item.txt", data=patch_xml)
    ).status == 207

    # Depth: 0 collection COPY copies collection + dead props without members.
    copy_resp = await client.request(
        "COPY",
        "/a/",
        headers={"Destination": "/b/", "Depth": "0"},
    )
    assert copy_resp.status == 201
    assert (await client.get("/b/item.txt")).status == 404

    # Single-segment resource COPY and ancestor-into-descendant rejection.
    res_copy = await client.request(
        "COPY", "/a/item.txt", headers={"Destination": "/copied.txt"}
    )
    assert res_copy.status == 201
    assert await (await client.get("/copied.txt")).read() == b"payload"
    assert (
        await client.request("COPY", "/a/", headers={"Destination": "/a/nested/"})
    ).status == 403
    assert (
        await client.request(
            "COPY", "/a/", headers={"Destination": "/copied.txt", "Overwrite": "F"}
        )
    ).status == 412

    # MOVE preserves dead properties at destination and clears locks on source.
    lock_resp = await client.request(
        "LOCK",
        "/a/item.txt",
        data=build_lock_request_xml(),
        headers={"Depth": "0"},
    )
    token = lock_resp.headers["Lock-Token"].strip("<>")
    move_resp = await client.request(
        "MOVE",
        "/a/item.txt",
        headers={"Destination": "/moved.txt", "If": f"(<{token}>)"},
    )
    assert move_resp.status == 201
    assert await (await client.get("/moved.txt")).read() == b"payload"
    assert await props.get_properties(ResourcePath(path="/moved.txt")) == {tag: "blue"}
    assert await locks.get_lock(token) is None


async def test_collection_move_preserves_sqlite_dead_props(
    aiohttp_client, tmp_path: Path
) -> None:
    store = MemoryWebDavStore()
    props = SQLitePropertyStore(tmp_path / "props.db")
    router = WebDavRouter(WebDavStorage(files=store, properties=props))
    try:
        client: TestClient = await aiohttp_client(router.create_app())
        assert (await client.request("MKCOL", "/src")).status == 201
        assert (await client.put("/src/f.txt", data=b"hi")).status == 201
        tag = PropertyTag("https://example.com/ns", "note")
        assert (
            await client.request(
                "PROPPATCH",
                "/src/f.txt",
                data=build_proppatch_xml(set_props={tag: "kept"}),
            )
        ).status == 207
        assert (
            await client.request("MOVE", "/src/", headers={"Destination": "/dst/"})
        ).status == 201
        assert await props.get_properties(ResourcePath(path="/dst/f.txt")) == {
            tag: "kept"
        }
        assert await props.get_properties(ResourcePath(path="/src/f.txt")) == {}
    finally:
        await props.close()
        await store.close()


async def test_propfind_depth_infinity_and_proppatch_without_store(
    aiohttp_client,
) -> None:
    router = WebDavRouter(MemoryWebDavStore())
    client: TestClient = await aiohttp_client(router.create_app())
    assert (await client.put("/x.txt", data=b"data")).status == 201

    inf_resp = await client.request(
        "PROPFIND", "/", data=build_propfind_xml(), headers={"Depth": "infinity"}
    )
    assert inf_resp.status == 403
    assert b"propfind-finite-depth" in await inf_resp.read()

    leaf_inf_resp = await client.request(
        "PROPFIND", "/x.txt", data=build_propfind_xml(), headers={"Depth": "infinity"}
    )
    assert leaf_inf_resp.status == 207
    assert [e.href for e in parse_multistatus_xml(await leaf_inf_resp.read())] == [
        "/x.txt"
    ]

    tag = PropertyTag("https://example.com/ns", "custom")
    pp_resp = await client.request(
        "PROPPATCH",
        "/x.txt",
        data=build_proppatch_xml(
            set_props={tag: "v", PropertyTag(DAV, DavProp.GETETAG): "x"}
        ),
    )
    assert pp_resp.status == 207
    assert pp_resp.headers["Cache-Control"] == "no-cache"
    pp_body = await pp_resp.read()
    assert parse_multistatus_xml(pp_body)[0].href == "/x.txt"
    assert parse_proppatch_response(pp_body) == {
        tag: 403,
        PropertyTag(DAV, DavProp.GETETAG): 403,
    }

    assert (await client.request("MKCOL", "/col")).status == 201
    coll_pp = await client.request(
        "PROPPATCH",
        "/col/",
        data=build_proppatch_xml(
            set_props={tag: "v", PropertyTag(DAV, DavProp.GETETAG): "x"}
        ),
    )
    assert coll_pp.status == 207
    assert coll_pp.headers["Cache-Control"] == "no-cache"
    coll_pp_body = await coll_pp.read()
    assert parse_multistatus_xml(coll_pp_body)[0].href == "/col/"
    assert parse_proppatch_response(coll_pp_body) == {
        tag: 403,
        PropertyTag(DAV, DavProp.GETETAG): 403,
    }


async def test_unmapped_lock_constraints_and_rollback(aiohttp_client) -> None:
    class _NoUnmappedLock(DefaultWebDavPolicy):
        async def check_lock_unmapped(
            self, request: web.Request, path: ResourcePath
        ) -> None:
            del request, path
            raise DavHttpError(403, "unmapped lock disabled")

    store = MemoryWebDavStore()
    locks = MemoryLockStore()
    router = WebDavRouter(WebDavStorage(files=store, locks=locks))
    client: TestClient = await aiohttp_client(router.create_app())

    body = build_lock_request_xml(scope="exclusive")
    assert (await client.request("LOCK", "/newcoll/", data=body)).status == 404
    resp = await client.request("LOCK", "/empty.txt", data=body, headers={"Depth": "0"})
    assert resp.status == 201
    token = resp.headers["Lock-Token"].strip("<>")
    assert parse_lock_response_xml(await resp.read())[0].token == token
    assert (await client.request("MKCOL", "/empty.txt")).status == 405
    get_empty = await client.get("/empty.txt")
    assert get_empty.status == 200
    assert get_empty.headers["Content-Length"] == "0"
    assert await get_empty.read() == b""
    assert (
        await client.get("/empty.txt", headers={"Range": "bytes=0-0"})
    ).status == 416

    # Conflicting unmapped LOCK under an exclusively locked collection leaves no orphan resource.
    await store.create_collection(CollectionPath(path="/locked"))
    coll_lock = await client.request(
        "LOCK", "/locked/", data=body, headers={"Depth": "infinity"}
    )
    assert coll_lock.status == 200
    conflict = await client.request("LOCK", "/locked/orphan.txt", data=body)
    assert conflict.status == 423
    assert (
        await store.get_resource_meta(ResourcePath(path="/locked/orphan.txt")) is None
    )

    restricted_client: TestClient = await aiohttp_client(
        WebDavRouter(
            WebDavStorage(files=store, locks=locks), policy=_NoUnmappedLock()
        ).create_app()
    )
    assert (
        await restricted_client.request("LOCK", "/blocked.txt", data=body)
    ).status == 403
    assert await store.get_resource_meta(ResourcePath(path="/blocked.txt")) is None


@pytest.mark.parametrize(
    (
        "parent_href",
        "target_href",
        "parent_depth",
        "parent_scope",
        "child_scope",
        "user",
    ),
    [
        ("/", "/new.txt", "0", "exclusive", "exclusive", "alice"),
        ("/dir/", "/dir/new.txt", "0", "exclusive", "exclusive", "alice"),
        ("/dir/", "/dir/new.txt", "0", "exclusive", "exclusive", "bob"),
        ("/dir/", "/dir/new.txt", "0", "shared", "shared", "alice"),
        ("/dir/", "/dir/new.txt", "infinity", "shared", "shared", "bob"),
    ],
    ids=[
        "root-depth0-excl-missing-token",
        "depth0-excl-missing-token",
        "depth0-excl-non-creator-missing-token",
        "depth0-shared-missing-token",
        "depth-inf-shared-missing-token",
    ],
)
async def test_unmapped_lock_enforces_parent_collection_write_lock(
    aiohttp_client,
    parent_href: str,
    target_href: str,
    parent_depth: str,
    parent_scope: str,
    child_scope: str,
    user: str,
) -> None:
    """RFC 4918 §7.4: unmapped LOCK requires any covering parent collection lock token."""
    store = MemoryWebDavStore()
    locks = MemoryLockStore()
    if parent_href != "/":
        await store.create_collection(CollectionPath(path=parent_href.rstrip("/")))

    @web.middleware
    async def _user_mw(
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        if (hdr_user := request.headers.get("X-User")) is not None:
            request[USER_REQUEST_KEY] = hdr_user
        return await handler(request)

    router = WebDavRouter(WebDavStorage(files=store, locks=locks))
    app = router.create_app()
    app.middlewares.append(_user_mw)
    client: TestClient = await aiohttp_client(app)

    parent_resp = await client.request(
        "LOCK",
        parent_href,
        data=build_lock_request_xml(scope=parent_scope),
        headers={"Depth": parent_depth, "X-User": "alice"},
    )
    assert parent_resp.status == 200
    parent_token = parent_resp.headers["Lock-Token"]

    blocked = await client.request(
        "LOCK",
        target_href,
        data=build_lock_request_xml(scope=child_scope),
        headers={"Depth": "0", "X-User": user},
    )
    assert blocked.status == 423
    err_root = ET.fromstring(await blocked.read())
    assert err_root.tag == "{DAV:}error"
    lts = err_root.find("{DAV:}lock-token-submitted")
    assert lts is not None
    assert [el.text for el in lts.findall("{DAV:}href")] == [parent_href]
    assert await store.get_resource_meta(ResourcePath(path=target_href)) is None

    # Submitting alice's token as bob fails with 403 (creator mismatch).
    wrong_creator = await client.request(
        "LOCK",
        target_href,
        data=build_lock_request_xml(scope=child_scope),
        headers={
            "Depth": "0",
            "X-User": "bob",
            "If": f"<{parent_href}> ({parent_token})",
        },
    )
    assert wrong_creator.status == 403
    assert await store.get_resource_meta(ResourcePath(path=target_href)) is None

    allowed = await client.request(
        "LOCK",
        target_href,
        data=build_lock_request_xml(scope=child_scope),
        headers={
            "Depth": "0",
            "X-User": "alice",
            "If": f"<{parent_href}> ({parent_token})",
        },
    )
    assert allowed.status == 201
    assert await store.get_resource_meta(ResourcePath(path=target_href)) is not None


async def test_unmapped_lock_allows_bind_only_caller_with_parent_tag(
    aiohttp_client,
) -> None:
    """RFC 4918 §7.4: bind-only caller without DAV:read may submit parent token on unmapped LOCK."""
    store = MemoryWebDavStore()
    locks = MemoryLockStore()
    acls = MemoryAclStore()
    principals = DictPrincipalStore(
        (
            WebDavPrincipal(
                user_id="alice",
                principal_path="/principals/alice/",
                display_name="Alice",
            ),
            WebDavPrincipal(
                user_id="bob",
                principal_path="/principals/bob/",
                display_name="Bob",
            ),
        )
    )
    await store.create_collection(CollectionPath(path="/dir"))
    await acls.set_acl(
        CollectionPath(path="/dir"),
        serialize_acl(
            [
                AccessControlEntry(
                    principal_kind=PrincipalMatchKind.HREF,
                    principal_href="/principals/bob/",
                    grant=(
                        PropertyTag(DAV, DavPrivilege.BIND),
                        PropertyTag(DAV, DavPrivilege.WRITE_CONTENT),
                    ),
                )
            ]
        ),
    )

    @web.middleware
    async def _user_mw(
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        if (hdr_user := request.headers.get("X-User")) is not None:
            request[USER_REQUEST_KEY] = hdr_user
        return await handler(request)

    router = WebDavRouter(
        WebDavStorage(files=store, locks=locks, acls=acls),
        principal_store=principals,
        auth=ANON_AUTH,
        owner_href="/principals/alice/",
    )
    app = router.create_app()
    app.middlewares.append(_user_mw)
    client: TestClient = await aiohttp_client(app)

    parent_resp = await client.request(
        "LOCK",
        "/dir/",
        data=build_lock_request_xml(scope="exclusive"),
        headers={"Depth": "0", "X-User": "bob"},
    )
    assert parent_resp.status == 200
    parent_token = parent_resp.headers["Lock-Token"]

    blocked = await client.request(
        "LOCK",
        "/dir/new.txt",
        data=build_lock_request_xml(scope="exclusive"),
        headers={"Depth": "0", "X-User": "bob"},
    )
    assert blocked.status == 423
    assert await store.get_resource_meta(ResourcePath(path="/dir/new.txt")) is None

    allowed = await client.request(
        "LOCK",
        "/dir/new.txt",
        data=build_lock_request_xml(scope="exclusive"),
        headers={
            "Depth": "0",
            "X-User": "bob",
            "If": f"</dir/> ({parent_token})",
        },
    )
    assert allowed.status == 201
    assert await store.get_resource_meta(ResourcePath(path="/dir/new.txt")) is not None


async def test_lock_and_acl_return_501_when_sidecars_absent(aiohttp_client) -> None:
    router = WebDavRouter(MemoryWebDavStore())
    client: TestClient = await aiohttp_client(router.create_app())
    assert (
        await client.request("LOCK", "/a", data=build_lock_request_xml())
    ).status == 501
    assert (
        await client.request("UNLOCK", "/a", headers={"Lock-Token": "<urn:uuid:1>"})
    ).status == 501
    assert (
        await client.request("ACL", "/a", data=b"<d:acl xmlns:d='DAV:'/>")
    ).status == 501


async def test_sync_collection_and_custom_extensions(aiohttp_client) -> None:
    custom_tag = PropertyTag("https://example.com/ext", "badge")
    report_ns = "https://example.com/ext"
    report_local = "ping-report"
    report_clark = qname(report_ns, report_local)

    async def _ping_report(
        ctx: WebDavContext, request: web.Request, body_bytes: bytes
    ) -> web.Response:
        del ctx, request, body_bytes
        return xml_response(
            f'<e:pong xmlns:e="{report_ns}">ok</e:pong>'.encode(),
            status=200,
        )

    def _badge_builder(tag: PropertyTag, val: object) -> ET.Element | None:
        if tag != custom_tag:
            return None
        el = ET.Element(qname(tag.namespace, tag.name))
        el.text = f"[{val}]"
        return el

    sync_store = MemorySyncStore()
    extensions = WebDavExtensions(
        property_specs={
            custom_tag: PropertySpec(resolver=lambda _ctx: "gold", protected=True)
        },
        property_builder=_badge_builder,
        report_handlers={report_clark: _ping_report},
        dav_capabilities=("custom-dav",),
        extra_allow_methods=("MKCUSTOM",),
    )
    router = WebDavRouter(
        WebDavStorage(files=MemoryWebDavStore(), sync=sync_store),
        extensions=extensions,
    )
    client: TestClient = await aiohttp_client(router.create_app())

    opts = await client.options("/")
    assert "custom-dav" in opts.headers["DAV"]
    assert "MKCUSTOM" in opts.headers["Allow"]

    assert (await client.request("MKCOL", "/s")).status == 201
    assert (await client.put("/s/one.txt", data=b"1")).status == 201

    page0_resp = await client.request(
        "REPORT", "/s/", data=build_sync_collection_xml(sync_token="")
    )
    assert page0_resp.status == 207
    page0 = parse_sync_collection_page(await page0_resp.read(), collection_url="/s/")
    assert [r.normalized_href for r in page0.resources] == ["/s/one.txt"]
    assert page0.sync_token

    assert (await client.delete("/s/one.txt")).status == 204
    page1_resp = await client.request(
        "REPORT", "/s/", data=build_sync_collection_xml(sync_token=page0.sync_token)
    )
    assert page1_resp.status == 207
    page1 = parse_sync_collection_page(await page1_resp.read(), collection_url="/s/")
    assert page1.deleted_hrefs == ["/s/one.txt"]

    inf_sync = await client.request(
        "REPORT",
        "/s/",
        data=build_sync_collection_xml(sync_token="", sync_level="infinite"),
    )
    assert inf_sync.status == 403
    assert b"sync-traversal-supported" in await inf_sync.read()

    # Custom live property + auto-advertised custom REPORT handler.
    pf = await client.request(
        "PROPFIND",
        "/s/",
        headers={"Depth": "0"},
        data=build_propfind_xml(
            [custom_tag, PropertyTag(DAV, DavProp.SUPPORTED_REPORT_SET)]
        ),
    )
    assert pf.status == 207
    pf_raw = await pf.read()
    assert b"[gold]" in pf_raw
    assert b"ping-report" in pf_raw
    items = parse_multistatus_xml(pf_raw)
    assert items[0].href == "/s/"

    rep = await client.request(
        "REPORT", "/s/", data=f'<{report_local} xmlns="{report_ns}"/>'.encode()
    )
    assert rep.status == 200
    assert parse_xml(await rep.read()).text == "ok"


async def test_acl_and_principal_reports(aiohttp_client) -> None:
    alice = WebDavPrincipal(
        user_id="alice",
        principal_path="/principals/alice/",
        display_name="Alice",
        email="mailto:alice@example.com",
    )
    bob = WebDavPrincipal(
        user_id="bob",
        principal_path="/principals/bob/",
        display_name="Bob",
        email="mailto:bob@example.com",
    )
    principals = DictPrincipalStore((alice, bob))
    router = WebDavRouter(
        WebDavStorage(files=MemoryWebDavStore(), acls=MemoryAclStore()),
        principal_store=principals,
        default_user="alice",
        owner_href="/principals/alice/",
    )
    client: TestClient = await aiohttp_client(router.create_app())

    acl_xml = (
        b'<d:acl xmlns:d="DAV:">'
        b"<d:ace><d:principal><d:href>/principals/alice/</d:href></d:principal>"
        b"<d:grant><d:privilege><d:all/></d:privilege></d:grant></d:ace>"
        b"</d:acl>"
    )
    assert (await client.request("ACL", "/", data=acl_xml)).status == 200

    # Principal search property set (RFC 3744 §9.5)
    psps = await client.request(
        "REPORT",
        "/principals/",
        data=b'<d:principal-search-property-set xmlns:d="DAV:"/>',
    )
    assert psps.status == 200
    assert b"displayname" in await psps.read()

    # Principal match self (RFC 3744 §9.3)
    pm = await client.request(
        "REPORT",
        "/principals/",
        data=b'<d:principal-match xmlns:d="DAV:"><d:self/></d:principal-match>',
    )
    assert pm.status == 207
    assert b"/principals/alice/" in await pm.read()

    # Principal property search (RFC 3744 §9.4)
    pps = await client.request(
        "REPORT",
        "/principals/",
        data=(
            b'<d:principal-property-search xmlns:d="DAV:">'
            b"<d:property-search><d:prop><d:displayname/></d:prop>"
            b"<d:match>Ali</d:match></d:property-search>"
            b"</d:principal-property-search>"
        ),
    )
    assert pps.status == 207
    assert b"/principals/alice/" in await pps.read()

    # ACL principal prop set (RFC 3744 §9.2)
    apps = await client.request(
        "REPORT",
        "/",
        data=(
            b'<d:acl-principal-prop-set xmlns:d="DAV:">'
            b"<d:prop><d:displayname/></d:prop>"
            b"</d:acl-principal-prop-set>"
        ),
    )
    assert apps.status == 207
    assert b"Alice" in await apps.read()

    # Also verify non-ACL routers do not reserve /principals as a special path
    # and reject principal reports with 403 supported-report.
    plain_client: TestClient = await aiohttp_client(
        WebDavRouter(MemoryWebDavStore()).create_app()
    )
    assert (await plain_client.put("/principals", data=b"regular-file")).status == 201
    assert await (await plain_client.get("/principals")).read() == b"regular-file"
    no_ps = await plain_client.request(
        "REPORT",
        "/",
        data=b'<d:principal-search-property-set xmlns:d="DAV:"/>',
    )
    assert no_ps.status == 403
    assert b"supported-report" in await no_ps.read()
    assert DavReport.SYNC_COLLECTION.value == "sync-collection"


async def test_security_and_rfc_edge_fixes(aiohttp_client) -> None:
    """Guard ACL leaks, overlap COPY data loss, ACL locks/ordering, UNLOCK oracle, MOVE ACLs, and /principals/."""
    alice = WebDavPrincipal(
        user_id="alice", principal_path="/principals/alice/", display_name="Alice"
    )
    bob = WebDavPrincipal(
        user_id="bob", principal_path="/principals/bob/", display_name="Bob"
    )
    principals = DictPrincipalStore((alice, bob))
    acls = MemoryAclStore()
    locks = MemoryLockStore()
    props = MemoryPropertyStore()
    sync = MemorySyncStore()
    store = MemoryWebDavStore()
    secret_tag = PropertyTag("https://example.com/ext", "secret")
    ext = WebDavExtensions(
        property_specs={
            secret_tag: PropertySpec(
                resolver=lambda _ctx: "hidden",
                include_in_allprop=True,
                read_privilege=PropertyTag(DAV, DavPrivilege.READ_ACL),
            )
        }
    )

    @web.middleware
    async def _header_user(request: web.Request, handler):
        if user := request.headers.get("X-User"):
            request[USER_REQUEST_KEY] = user
        return await handler(request)

    router = WebDavRouter(
        WebDavStorage(
            files=store,
            properties=props,
            locks=locks,
            acls=acls,
            sync=sync,
        ),
        principal_store=principals,
        extensions=ext,
        auth=ANON_AUTH,
        owner_href="/principals/alice/",
    )
    app = router.create_app()
    app.middlewares.insert(0, _header_user)
    client: TestClient = await aiohttp_client(app)
    as_alice = {"X-User": "alice"}
    as_bob = {"X-User": "bob"}

    # Descendant-to-ancestor COPY returns 403 and preserves data.
    assert (await client.request("MKCOL", "/a", headers=as_alice)).status == 201
    assert (await client.request("MKCOL", "/a/b", headers=as_alice)).status == 201
    assert (
        await client.put("/a/b/keep.txt", data=b"safe", headers=as_alice)
    ).status == 201
    assert (
        await client.request(
            "COPY",
            "/a/b/",
            headers={**as_alice, "Destination": "/a/", "Overwrite": "T"},
        )
    ).status == 403
    assert await (await client.get("/a/b/keep.txt", headers=as_alice)).read() == b"safe"

    # Non-identity Content-Encoding on PUT is rejected with 415.
    assert (
        await client.put(
            "/a/gz.bin",
            data=gzip.compress(b"abc"),
            headers={**as_alice, "Content-Encoding": "gzip"},
        )
    ).status == 415

    # PROPPATCH on collection without ETag enforces If-Match / If-None-Match: *.
    pp_xml = build_proppatch_xml(
        set_props={PropertyTag("https://example.com/ns", "k"): "v"}
    )
    assert (
        await client.request(
            "PROPPATCH", "/a/", data=pp_xml, headers={**as_alice, "If-Match": '"nope"'}
        )
    ).status == 412
    assert (
        await client.request(
            "PROPPATCH", "/a/", data=pp_xml, headers={**as_alice, "If-None-Match": "*"}
        )
    ).status == 412

    # Reserved /principals/ rejects MKCOL and COPY/MOVE destinations; PROPFIND surfaces sidecars.
    assert (
        await client.request("MKCOL", "/principals/new", headers=as_alice)
    ).status == 403
    assert (
        await client.request("MKCOL", "/principals", headers=as_alice)
    ).status == 405
    assert (
        await client.request("MKCOL", "/principals/alice", headers=as_alice)
    ).status == 405
    assert (
        await client.request(
            "COPY",
            "/a/b/keep.txt",
            headers={**as_alice, "Destination": "/principals/ghost.txt"},
        )
    ).status == 403
    p_tag = PropertyTag("https://example.com/ns", "pnote")
    await props.set_properties("/principals/", {p_tag: "dir-prop"})
    pf_princ = await client.request(
        "PROPFIND",
        "/principals/",
        data=build_propfind_xml([p_tag]),
        headers={**as_alice, "Depth": "0"},
    )
    assert b"dir-prop" in await pf_princ.read()

    # Grant Bob DAV:read only on /a/ and /a/b/keep.txt; verify sync-collection and allprop do not leak restricted props.
    read_only_acl = serialize_acl(
        [
            AccessControlEntry(
                principal_href="/principals/alice/",
                grant=(PropertyTag(DAV, DavPrivilege.ALL),),
            ),
            AccessControlEntry(
                principal_href="/principals/bob/",
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
            ),
        ]
    )
    await acls.set_acl("/a", read_only_acl)
    await acls.set_acl("/a/b", read_only_acl)
    await acls.set_acl("/a/b/keep.txt", read_only_acl)
    sync_bob = await client.request(
        "REPORT",
        "/a/b/",
        headers=as_bob,
        data=build_sync_collection_xml(
            sync_token="",
            props=[PropertyTag(DAV, DavProp.GETETAG), PropertyTag(DAV, DavProp.ACL)],
        ),
    )
    assert sync_bob.status == 207
    sync_raw = await sync_bob.read()
    assert b"403 Forbidden" in sync_raw
    assert b"<d:ace>" not in sync_raw

    allprop_bob = await client.request(
        "PROPFIND",
        "/a/b/keep.txt",
        headers={**as_bob, "Depth": "0"},
        data=build_propfind_xml(),
    )
    assert b"hidden" not in await allprop_bob.read()

    # UNLOCK returns 403 (not 409 token-existence oracle) for unknown token without DAV:unlock.
    assert (
        await client.request(
            "UNLOCK",
            "/a/b/keep.txt",
            headers={**as_bob, "Lock-Token": "<urn:uuid:missing>"},
        )
    ).status == 403

    # ACL enforces write locks (RFC 3744 §7.5) and keeps protected ACEs ahead of mutable ACEs.
    protected_alice = AccessControlEntry(
        principal_href="/principals/alice/",
        grant=(PropertyTag(DAV, DavPrivilege.ALL),),
        protected=True,
    )
    await acls.set_acl("/a/b/keep.txt", serialize_acl([protected_alice]))
    lk = await client.request(
        "LOCK",
        "/a/b/keep.txt",
        data=build_lock_request_xml(),
        headers={**as_alice, "Depth": "0"},
    )
    token = lk.headers["Lock-Token"].strip("<>")
    deny_alice_acl = (
        b'<d:acl xmlns:d="DAV:">'
        b"<d:ace><d:principal><d:href>/principals/alice/</d:href></d:principal>"
        b"<d:deny><d:privilege><d:read/></d:privilege></d:deny></d:ace>"
        b"</d:acl>"
    )
    assert (
        await client.request(
            "ACL", "/a/b/keep.txt", data=deny_alice_acl, headers=as_alice
        )
    ).status == 423
    conflict_resp = await client.request(
        "ACL",
        "/a/b/keep.txt",
        data=deny_alice_acl,
        headers={**as_alice, "If": f"(<{token}>)"},
    )
    assert conflict_resp.status == 403
    assert b"no-protected-ace-conflict" in await conflict_resp.read()
    grant_bob_acl = (
        b'<d:acl xmlns:d="DAV:">'
        b"<d:ace><d:principal><d:href>/principals/bob/</d:href></d:principal>"
        b"<d:grant><d:privilege><d:read/></d:privilege></d:grant></d:ace>"
        b"</d:acl>"
    )
    assert (
        await client.request(
            "ACL",
            "/a/b/keep.txt",
            data=grant_bob_acl,
            headers={**as_alice, "If": f"(<{token}>)"},
        )
    ).status == 200
    raw_keep = await acls.get_acl("/a/b/keep.txt")
    assert raw_keep is not None
    assert deserialize_acl(raw_keep)[0] == protected_alice
    assert (await client.get("/a/b/keep.txt", headers=as_alice)).status == 200
    assert (
        await client.request(
            "UNLOCK",
            "/a/b/keep.txt",
            headers={**as_alice, "Lock-Token": f"<{token}>"},
        )
    ).status == 204

    # UNLOCK on child requires DAV:unlock on lock root.
    parent_lk = await client.request(
        "LOCK",
        "/a/b/",
        data=build_lock_request_xml(),
        headers={**as_alice, "Depth": "infinity"},
    )
    p_token = parent_lk.headers["Lock-Token"].strip("<>")
    await acls.set_acl(
        "/a/b/keep.txt",
        serialize_acl(
            [
                AccessControlEntry(
                    principal_href="/principals/bob/",
                    grant=(PropertyTag(DAV, DavPrivilege.UNLOCK),),
                ),
            ]
        ),
    )
    assert (
        await client.request(
            "UNLOCK",
            "/a/b/keep.txt",
            headers={**as_bob, "Lock-Token": f"<{p_token}>"},
        )
    ).status == 403

    # MOVE preserves mutable ACLs on destination.
    await acls.set_acl("/a/b/keep.txt", read_only_acl)
    assert (
        await client.request(
            "MOVE",
            "/a/b/keep.txt",
            headers={**as_alice, "Destination": "/a/moved.txt", "If": f"(<{p_token}>)"},
        )
    ).status == 201
    assert (await client.get("/a/moved.txt", headers=as_bob)).status == 200

    # DAV:principal-match with DAV:principal-property finds owned store resources.
    pm_owner = await client.request(
        "REPORT",
        "/a/",
        headers=as_alice,
        data=(
            b'<d:principal-match xmlns:d="DAV:">'
            b"<d:principal-property><d:owner/></d:principal-property>"
            b"</d:principal-match>"
        ),
    )
    assert pm_owner.status == 207
    assert b"/a/moved.txt" in await pm_owner.read()


async def test_wrap_put_stream_validates_body_before_commit(
    aiohttp_client,
) -> None:
    class _MagicHeaderPolicy(DefaultWebDavPolicy):
        def wrap_put_stream(
            self,
            request: web.Request,
            path: ResourcePath,
            stream: AsyncIterator[bytes],
            *,
            content_type: str,
            content_length: int | None,
            existing,
        ) -> AsyncIterator[bytes]:
            del request, path, content_type, content_length, existing

            async def _checked() -> AsyncGenerator[bytes]:
                buf = bytearray()
                async for chunk in stream:
                    buf.extend(chunk)
                if not buf.startswith(b"MAGIC:"):
                    raise DavHttpError(403, "Forbidden: missing MAGIC header")
                yield bytes(buf)

            return _checked()

    router = WebDavRouter(MemoryWebDavStore(), policy=_MagicHeaderPolicy())
    client = await aiohttp_client(router.create_app())

    assert (await client.put("/note.bin", data=b"MAGIC:v1")).status == 201
    assert (await client.put("/note.bin", data=b"BAD:v2")).status == 403
    assert await (await client.get("/note.bin")).read() == b"MAGIC:v1"


async def test_cross_kind_copymove_overwrite_and_lock_rules(aiohttp_client) -> None:
    """Cross-kind COPY/MOVE enforces Overwrite, parent/descendant/direct locks, sidecars, and ancestors."""
    store = MemoryWebDavStore()
    props = MemoryPropertyStore()
    locks = MemoryLockStore()
    sync = MemorySyncStore()
    router = WebDavRouter(
        WebDavStorage(files=store, properties=props, locks=locks, sync=sync)
    )
    client: TestClient = await aiohttp_client(router.create_app())

    old_tag = PropertyTag("https://example.com/ns", "old")
    src_tag = PropertyTag("https://example.com/ns", "src")
    assert (await client.request("MKCOL", "/src")).status == 201
    assert (await client.put("/src/a.txt", data=b"from-coll")).status == 201
    assert (await client.put("/file.txt", data=b"from-res")).status == 201
    assert (await client.put("/target_res", data=b"old-res")).status == 201
    assert (await client.request("MKCOL", "/target_coll")).status == 201
    assert (await client.put("/target_coll/child.txt", data=b"old-child")).status == 201
    await props.set_properties("/src", {src_tag: "coll"})
    await props.set_properties("/file.txt", {src_tag: "res"})
    await props.set_properties("/target_res", {old_tag: "stale-res"})
    await props.set_properties("/target_coll", {old_tag: "stale-coll"})
    await props.set_properties("/target_coll/child.txt", {old_tag: "stale-child"})
    root_sync_before = await sync.get_sync_token(CollectionPath(path="/"))

    # Ancestor collection cannot be overwritten by a descendant resource.
    assert (
        await client.request(
            "COPY",
            "/target_coll/child.txt",
            headers={"Destination": "/target_coll/", "Overwrite": "T"},
        )
    ).status == 403

    # Resource -> collection: Overwrite:F -> 412; locked descendant -> 207; Overwrite:T -> 204.
    assert (
        await client.request(
            "COPY",
            "/file.txt",
            headers={"Destination": "/target_coll/", "Overwrite": "F"},
        )
    ).status == 412
    child_lk = await client.request(
        "LOCK",
        "/target_coll/child.txt",
        data=build_lock_request_xml(),
        headers={"Depth": "0"},
    )
    child_token = child_lk.headers["Lock-Token"].strip("<>")
    coll_lk = await client.request(
        "LOCK",
        "/target_coll/",
        data=build_lock_request_xml(),
        headers={"Depth": "0"},
    )
    coll_token = coll_lk.headers["Lock-Token"].strip("<>")
    blocked = await client.request(
        "COPY",
        "/file.txt",
        headers={
            "Destination": "/target_coll/",
            "Overwrite": "T",
            "If": f"</target_coll/> (<{coll_token}>)",
        },
    )
    assert blocked.status == 207
    blocked_root = parse_xml(await blocked.read())
    assert blocked_root.findtext(f".//{qname(DAV, 'href')}") == "/target_coll/child.txt"
    assert (
        blocked_root.find(
            f".//{qname(DAV, 'error')}/{qname(DAV, 'lock-token-submitted')}"
        )
        is not None
    )
    assert (await client.get("/target_coll/child.txt")).status == 200

    # Parent Depth:0 lock blocks cross-kind COPY overwrite until its token is supplied.
    root_lk = await client.request(
        "LOCK",
        "/",
        data=build_lock_request_xml(),
        headers={"Depth": "0"},
    )
    root_token = root_lk.headers["Lock-Token"].strip("<>")
    assert (
        await client.request(
            "COPY",
            "/file.txt",
            headers={
                "Destination": "/target_coll/",
                "Overwrite": "T",
                "If": (
                    f"</target_coll/> (<{coll_token}>) "
                    f"</target_coll/child.txt> (<{child_token}>)"
                ),
            },
        )
    ).status == 423
    replaced_coll = await client.request(
        "COPY",
        "/file.txt",
        headers={
            "Destination": "/target_coll/",
            "Overwrite": "T",
            "If": (
                f"</target_coll/> (<{coll_token}>) "
                f"</target_coll/child.txt> (<{child_token}>) "
                f"</> (<{root_token}>)"
            ),
        },
    )
    assert replaced_coll.status == 204
    assert await (await client.get("/target_coll")).read() == b"from-res"
    assert await props.get_properties("/target_coll") == {src_tag: "res"}
    assert await props.get_properties("/target_coll/child.txt") == {}
    assert await locks.get_lock(child_token) is None
    assert await locks.get_lock(coll_token) is not None

    # MOVE resource -> collection replaces destination cleanly.
    assert (
        await client.request(
            "MKCOL", "/mv_coll", headers={"If": f"</> (<{root_token}>)"}
        )
    ).status == 201
    mv_res = await client.request(
        "MOVE",
        "/file.txt",
        headers={
            "Destination": "/mv_coll/",
            "Overwrite": "T",
            "If": f"</> (<{root_token}>)",
        },
    )
    assert mv_res.status == 204
    assert await (await client.get("/mv_coll")).read() == b"from-res"
    assert await store.get_resource_meta(ResourcePath(path="/file.txt")) is None

    # Collection -> resource COPY: Overwrite:F -> 412; parent Depth:0 lock -> 423; Overwrite:T -> 204.
    res_lk = await client.request(
        "LOCK",
        "/target_res",
        data=build_lock_request_xml(),
        headers={"Depth": "0"},
    )
    res_token = res_lk.headers["Lock-Token"].strip("<>")
    assert (
        await client.request(
            "COPY",
            "/src/",
            headers={
                "Destination": "/target_res",
                "Overwrite": "F",
                "If": f"</target_res> (<{res_token}>) </> (<{root_token}>)",
            },
        )
    ).status == 412
    assert (
        await client.request(
            "COPY",
            "/src/",
            headers={
                "Destination": "/target_res",
                "Overwrite": "T",
                "If": f"</target_res> (<{res_token}>)",
            },
        )
    ).status == 423
    copied_over_res = await client.request(
        "COPY",
        "/src/",
        headers={
            "Destination": "/target_res",
            "Overwrite": "T",
            "If": f"</target_res> (<{res_token}>) </> (<{root_token}>)",
        },
    )
    assert copied_over_res.status == 204
    assert await (await client.get("/target_res/a.txt")).read() == b"from-coll"
    assert await props.get_properties("/target_res") == {src_tag: "coll"}
    assert await locks.get_lock(res_token) is not None
    delta = await sync.get_sync_changes(
        CollectionPath(path="/"), sync_token=root_sync_before
    )
    assert ResourcePath(path="/target_res") in delta.deleted_paths

    # Collection -> resource MOVE replaces destination resource and removes source.
    assert (
        await client.put(
            "/mv_res", data=b"bye", headers={"If": f"</> (<{root_token}>)"}
        )
    ).status == 201
    replaced_res = await client.request(
        "MOVE",
        "/src/",
        headers={
            "Destination": "/mv_res",
            "Overwrite": "T",
            "If": f"</> (<{root_token}>)",
        },
    )
    assert replaced_res.status == 204
    assert await (await client.get("/mv_res/a.txt")).read() == b"from-coll"
    assert await store.get_collection_meta(CollectionPath(path="/src")) is None


async def test_null_namespace_property_proppatch_and_propfind(aiohttp_client) -> None:
    """Null-namespace properties round-trip cleanly without invalid prefixes or DAV: spoofing."""
    router = WebDavRouter(
        WebDavStorage(files=MemoryWebDavStore(), properties=MemoryPropertyStore())
    )
    client: TestClient = await aiohttp_client(router.create_app())
    assert (await client.put("/item.txt", data=b"x")).status == 201

    patch_xml = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<propertyupdate xmlns="DAV:"><set><prop>'
        b'<nonamespace xmlns="">randomvalue</nonamespace>'
        b'<displayname xmlns="">not-dav</displayname>'
        b"</prop></set></propertyupdate>"
    )
    pp_resp = await client.request("PROPPATCH", "/item.txt", data=patch_xml)
    assert pp_resp.status == 207
    pp_raw = await pp_resp.read()
    assert b"<nonamespace />" in pp_raw
    assert b"xmlns:ns" not in pp_raw

    pf_xml = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<propfind xmlns="DAV:"><prop>'
        b'<nonamespace xmlns=""/>'
        b"<displayname/>"
        b"</prop></propfind>"
    )
    pf_resp = await client.request(
        "PROPFIND", "/item.txt", data=pf_xml, headers={"Depth": "0"}
    )
    assert pf_resp.status == 207
    pf_raw = await pf_resp.read()
    assert b"<nonamespace>randomvalue</nonamespace>" in pf_raw
    assert b"not-dav" not in pf_raw
    assert b"xmlns:ns" not in pf_raw


async def test_storage_provider_enables_capabilities_and_respects_opt_out() -> None:
    """All-in-one stores enable properties, locks, sync, and tx via `as_storage()` and allow opt-out."""
    store = SQLiteStore(":memory:")
    try:
        router = WebDavRouter(store)
        assert router.ctx.store is store
        assert router.ctx.property_store is store
        assert router.ctx.lock_store is store
        assert router.ctx.sync_store is store
        assert router.ctx.transaction is store
        assert router.ctx.acl_store is None

        no_locks = WebDavRouter(store.as_storage(locks=False))
        assert no_locks.ctx.lock_store is None
        assert no_locks.ctx.property_store is store
        assert no_locks.ctx.transaction is store
    finally:
        await store.close()


async def test_storage_provider_enables_acls_when_principal_store_provided() -> None:
    """All-in-one stores enable fail-closed ACLs with `principal_store`, and mismatched ACL/principal configs fail fast."""
    principals = DictPrincipalStore(
        (WebDavPrincipal(user_id="alice", principal_path="/principals/alice/"),)
    )
    store = SQLiteStore(":memory:")
    try:
        with pytest.raises(ValueError, match="ACL enforcement is active"):
            WebDavRouter(store, principal_store=principals)

        router = WebDavRouter(store, principal_store=principals, default_user="alice")
        assert router.ctx.acl_store is store

        # Passing principal_store without active ACLs fails loudly rather than silently disabling ACLs.
        with pytest.raises(
            ValueError, match="principal_store requires WebDavStorage.acls"
        ):
            WebDavRouter(
                store.as_storage(locks=False),
                principal_store=principals,
                default_user="alice",
            )
        with pytest.raises(
            ValueError, match="principal_store requires WebDavStorage.acls"
        ):
            WebDavRouter(
                MemoryWebDavStore(),
                principal_store=principals,
                default_user="alice",
            )

        explicit = WebDavRouter(
            store.as_storage(locks=False, acls=True),
            principal_store=principals,
            default_user="alice",
        )
        assert explicit.ctx.lock_store is None
        assert explicit.ctx.acl_store is store

        manual = WebDavRouter(WebDavStorage(files=store, locks=store))
        assert manual.ctx.transaction is store
    finally:
        await store.close()


async def test_router_closes_remaining_sidecars_on_cancelled_error() -> None:
    """Shutdown still closes remaining sidecars and preserves `CancelledError`."""
    closed: list[str] = []

    class _CancellingStore(MemoryWebDavStore):
        async def close(self) -> None:
            closed.append("files")
            raise asyncio.CancelledError

    class _TrackedLocks(MemoryLockStore):
        async def close(self) -> None:
            closed.append("locks")

    router = WebDavRouter(
        WebDavStorage(files=_CancellingStore(), locks=_TrackedLocks())
    )
    app = router.create_app()
    app.freeze()
    await app.startup()
    with pytest.raises(asyncio.CancelledError):
        await app.cleanup()
    assert closed == ["files", "locks"]


async def test_router_closes_all_distinct_closable_sidecars_on_cleanup() -> None:
    """Shutdown closes every distinct closable sidecar even if an earlier close raises."""
    closed: list[str] = []

    class _TrackedStore(MemoryWebDavStore):
        async def close(self) -> None:
            closed.append("files")

    class _FailingProps(MemoryPropertyStore):
        async def close(self) -> None:
            closed.append("properties")
            raise RuntimeError("boom")

    class _TrackedLocks(MemoryLockStore):
        async def close(self) -> None:
            closed.append("locks")

    class _TrackedSync(MemorySyncStore):
        async def close(self) -> None:
            closed.append("sync")

    router = WebDavRouter(
        WebDavStorage(
            files=_TrackedStore(),
            properties=_FailingProps(),
            locks=_TrackedLocks(),
            sync=_TrackedSync(),
        )
    )
    app = router.create_app()
    app.freeze()
    await app.startup()
    with pytest.raises(RuntimeError, match="boom"):
        await app.cleanup()
    assert closed == ["files", "properties", "locks", "sync"]


def test_webdav_store_public_facade_exports() -> None:
    """`icaldav.webdav.store` exposes user-facing stores, contracts, and sidecars via `__all__`."""
    for name in (
        "DirectoryStore",
        "MemoryStore",
        "SQLiteStore",
        "MemoryPrincipalStore",
        "SQLitePrincipalStore",
        "WebDavStorage",
        "WebDavStorageProvider",
        "WebDavStore",
        "TransactionalStore",
        "OverwriteDeleteStore",
        "ResourceCopyMoveStore",
        "CollectionCopyMoveStore",
        "PropertyStore",
        "LockStore",
        "AclStore",
        "SyncStore",
        "MemoryPropertyStore",
        "MemoryLockStore",
        "MemoryAclStore",
        "MemorySyncStore",
        "SQLitePropertyStore",
        "SQLiteLockStore",
        "SQLiteAclStore",
        "SQLiteSyncStore",
    ):
        assert name in webdav_store.__all__
        assert hasattr(webdav_store, name)

    assert "MemoryWebDavStore" not in webdav_store.__all__


async def test_create_asgi_app_put_and_get() -> None:
    """`icaldav.webdav.server.create_asgi_app` serves WebDAV directly over ASGI 3.0."""
    asgi_app = create_asgi_app(MemoryWebDavStore(), base_path="/dav")

    async def _request(
        method: str,
        path: str,
        body: bytes = b"",
        headers: list[tuple[bytes, bytes]] | None = None,
    ) -> tuple[int, bytes]:
        sent_body = False
        status = 0
        chunks: list[bytes] = []

        async def receive() -> AsgiMessage:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message: AsgiMessage) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                raw_status = message["status"]
                assert isinstance(raw_status, int)
                status = raw_status
            elif message["type"] == "http.response.body":
                raw_body = message.get("body", b"")
                assert isinstance(raw_body, bytes)
                chunks.append(raw_body)

        scope: AsgiScope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": b"",
            "headers": headers or [],
        }
        await asgi_app(scope, receive, send)
        return status, b"".join(chunks)

    try:
        assert (await _request("MKCOL", "/dav/docs/"))[0] == 201
        assert (
            await _request(
                "PUT",
                "/dav/docs/hello.txt",
                body=b"hello webdav",
                headers=[(b"content-type", b"text/plain")],
            )
        )[0] == 201
        status, payload = await _request("GET", "/dav/docs/hello.txt")
        assert status == 200
        assert payload == b"hello webdav"
    finally:
        await asgi_app.cleanup()
