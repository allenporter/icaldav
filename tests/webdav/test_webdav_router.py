"""Focused HTTP compliance and extension tests for `WebDavRouter`."""

from __future__ import annotations

import asyncio
import gzip
import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable, Sequence
from contextlib import AsyncExitStack
from pathlib import Path

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from icaldav.store.sqlite import SQLiteStore
from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
    deserialize_acl,
    serialize_acl,
)
from icaldav.webdav.engine.models import (
    ExpandedPropertyValue,
    PropstatBlock,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.engine.paths import strip_base_path
from icaldav.webdav.engine.principals import (
    collect_principal_collection_children,
    is_principal_collection_prefix,
)
from icaldav.webdav.engine.property_specs import PropertySpec
from icaldav.webdav.protocol import DAV, DavPrivilege, DavProp, DavReport, qname
from icaldav.webdav.server import (
    DavHttpError,
    DefaultWebDavPolicy,
    HttpAuthConfig,
    WebDavExtensions,
    WebDavRouter,
    dict_basic_verifier,
    dict_bearer_verifier,
)
from icaldav.webdav.server.access import USER_REQUEST_KEY
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.http import xml_response
from icaldav.webdav.store.memory import MemoryWebDavStore
from icaldav.webdav.store.memory_sidecars import (
    MemoryAclStore,
    MemoryLockStore,
    MemoryPropertyStore,
    MemorySyncStore,
)
from icaldav.webdav.store.principals import WebDavPrincipal
from icaldav.webdav.store.sqlite_sidecars import (
    SQLiteAclStore,
    SQLiteLockStore,
    SQLitePropertyStore,
)
from icaldav.webdav.store.sqlite_sync_sidecar import SQLiteSyncStore
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath
from icaldav.webdav.xml.codec import parse_xml
from icaldav.webdav.xml.lock import build_lock_request_xml, parse_lock_response_xml
from icaldav.webdav.xml.propfind import (
    build_propfind_response_xml,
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

_ANON_AUTH = HttpAuthConfig(
    basic_verifier=dict_basic_verifier({}),
    allow_anonymous=True,
    require_tls_for_basic=False,
)


class _DictPrincipalStore:
    def __init__(self, principals: Sequence[WebDavPrincipal]) -> None:
        self._by_id = {p.user_id: p for p in principals}
        self._by_path = {p.principal_path: p for p in principals}

    async def get_principal(self, user_id: str) -> WebDavPrincipal:
        return self._by_id[user_id]

    async def get_principal_by_path(
        self, principal_path: str
    ) -> WebDavPrincipal | None:
        return self._by_path.get(principal_path)

    async def list_principals(self) -> Sequence[WebDavPrincipal]:
        return sorted(self._by_path.values(), key=lambda p: p.principal_path)

    async def get_group_members(self, principal_path: str) -> list[str]:
        p = self._by_path.get(principal_path)
        return sorted(p.group_members) if p is not None else []

    async def get_group_membership(self, principal_path: str) -> list[str]:
        return sorted(
            p.principal_path
            for p in self._by_path.values()
            if principal_path in p.group_members
        )

    async def get_recursive_group_membership(
        self, principal_path: str
    ) -> frozenset[str]:
        return frozenset(await self.get_group_membership(principal_path))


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


type _ClientFactory = Callable[[web.Application], Awaitable[TestClient]]


@pytest.fixture
async def aiohttp_client() -> AsyncGenerator[_ClientFactory]:
    """Local `TestServer`/`TestClient` factory without requiring `pytest-aiohttp`."""
    async with AsyncExitStack() as stack:

        async def _factory(app: web.Application) -> TestClient:
            server = await stack.enter_async_context(TestServer(app))
            return await stack.enter_async_context(TestClient(server))

        yield _factory


def test_router_rejects_acl_store_without_principal_store() -> None:
    with pytest.raises(ValueError, match="acl_store requires principal_store"):
        WebDavRouter(MemoryWebDavStore(), acl_store=MemoryAclStore())


def test_router_rejects_acl_store_without_auth_or_default_user() -> None:
    with pytest.raises(
        ValueError, match=r"auth=HttpAuthConfig\(\.\.\.\).*default_user="
    ):
        WebDavRouter(
            MemoryWebDavStore(),
            acl_store=MemoryAclStore(),
            principal_store=_DictPrincipalStore(()),
        )


async def test_router_closes_store_and_closable_principal_store_on_cleanup() -> None:
    class _TrackedStore(MemoryWebDavStore):
        def __init__(self) -> None:
            super().__init__()
            self.close_count = 0

        async def close(self) -> None:
            self.close_count += 1

    class _TrackedPrincipalStore(_DictPrincipalStore):
        def __init__(self) -> None:
            super().__init__(())
            self.close_count = 0

        async def close(self) -> None:
            self.close_count += 1

    store = _TrackedStore()
    principals = _TrackedPrincipalStore()
    app = WebDavRouter(
        store, principal_store=principals, default_user="alice"
    ).create_app()
    async with TestClient(TestServer(app)) as client:
        assert (await client.options("/")).status == 200
        assert store.close_count == 0
        assert principals.close_count == 0

    assert store.close_count == 1
    assert principals.close_count == 1


async def test_router_closes_sync_principal_store_on_cleanup() -> None:
    class _SyncClosablePrincipalStore(_DictPrincipalStore):
        def __init__(self) -> None:
            super().__init__(())
            self.close_count = 0

        def close(self) -> None:
            self.close_count += 1

    principals = _SyncClosablePrincipalStore()
    app = WebDavRouter(
        MemoryWebDavStore(), principal_store=principals, default_user="alice"
    ).create_app()
    async with TestClient(TestServer(app)) as client:
        assert (await client.options("/")).status == 200
        assert principals.close_count == 0

    assert principals.close_count == 1


@pytest.mark.parametrize(
    ("kwargs", "expected_dav"),
    [
        ({}, "1"),
        ({"lock_store": MemoryLockStore()}, "1, 2"),
    ],
)
async def test_options_advertises_enabled_capabilities(
    aiohttp_client, kwargs: dict, expected_dav: str
) -> None:
    router = WebDavRouter(MemoryWebDavStore(), **kwargs)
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
        MemoryWebDavStore(),
        acl_store=acls,
        principal_store=_DictPrincipalStore(()),
        auth=_ANON_AUTH,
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
    assert resp.headers["DAV"] == "1, access-control"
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
    router = WebDavRouter(store, property_store=props, lock_store=locks)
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
    router = WebDavRouter(store, property_store=props)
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
    router = WebDavRouter(store, lock_store=locks)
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
        WebDavRouter(store, lock_store=locks, policy=_NoUnmappedLock()).create_app()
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

    router = WebDavRouter(store, lock_store=locks)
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
    principals = _DictPrincipalStore(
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
        store,
        lock_store=locks,
        acl_store=acls,
        principal_store=principals,
        auth=_ANON_AUTH,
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
        MemoryWebDavStore(), sync_store=sync_store, extensions=extensions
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
    principals = _DictPrincipalStore((alice, bob))
    router = WebDavRouter(
        MemoryWebDavStore(),
        acl_store=MemoryAclStore(),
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
    principals = _DictPrincipalStore((alice, bob))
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
        store,
        property_store=props,
        lock_store=locks,
        acl_store=acls,
        sync_store=sync,
        principal_store=principals,
        extensions=ext,
        auth=_ANON_AUTH,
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
        store, property_store=props, lock_store=locks, sync_store=sync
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
    router = WebDavRouter(MemoryWebDavStore(), property_store=MemoryPropertyStore())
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


async def test_http_auth_config_basic_and_bearer(aiohttp_client) -> None:
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret"}),
        bearer_verifier=dict_bearer_verifier({"tok-1": "alice"}),
        require_tls_for_basic=False,
    )
    with pytest.raises(ValueError, match="Cannot combine auth with default_user"):
        WebDavRouter(MemoryWebDavStore(), auth=auth, default_user="alice")

    router = WebDavRouter(MemoryWebDavStore(), auth=auth)
    client = await aiohttp_client(router.create_app())

    unauth = await client.get("/doc.txt")
    assert unauth.status == 401
    assert unauth.headers.getall("WWW-Authenticate") == [
        'Bearer realm="WebDAV"',
        'Basic realm="WebDAV", charset="UTF-8"',
    ]

    ok = await client.put(
        "/doc.txt",
        data=b"hello",
        headers={"Authorization": "Bearer tok-1"},
    )
    assert ok.status == 201
    bad = await client.get("/doc.txt", headers={"Authorization": "Bearer wrong"})
    assert bad.status == 401


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("", ""),
        ("/", ""),
        ("/dav", "/dav"),
        ("/dav/", "/dav"),
        ("/api/v1/dav", "/api/v1/dav"),
        ("/api/v1/dav/", "/api/v1/dav"),
        ("/my dav", "/my dav"),
    ],
)
def test_router_normalizes_base_path(raw: str, expected: str) -> None:
    router = WebDavRouter(MemoryWebDavStore(), base_path=raw)
    assert router.base_path == expected
    assert router.ctx.base_path == expected


@pytest.mark.parametrize(
    "bad_base_path",
    [
        "dav",
        "//",
        "/dav//",
        "/dav//v1",
        "/dav/.",
        "/dav/../other",
        "/dav?x=1",
        "/dav#frag",
        "/dav%20x",
        "/dav\\x",
        " /dav",
        "/dav ",
        "/a /b",
        "/dav\x7f",
        "/dav\x00",
    ],
)
def test_router_rejects_invalid_base_path(bad_base_path: str) -> None:
    with pytest.raises(ValueError, match="base_path|Invalid segment"):
        WebDavRouter(MemoryWebDavStore(), base_path=bad_base_path)


async def test_router_base_path_subapp_full_lifecycle(aiohttp_client) -> None:
    """Mounted under /dav, WebDavRouter prefixes wire hrefs while keeping store/ACL keys canonical."""
    alice = WebDavPrincipal(
        user_id="alice",
        principal_path="/principals/alice/",
        display_name="Alice",
        email="mailto:alice@example.com",
    )
    store = MemoryWebDavStore()
    acls = MemoryAclStore()
    locks = MemoryLockStore()
    props = MemoryPropertyStore()
    sync = MemorySyncStore()
    principals = _DictPrincipalStore((alice,))
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret"}),
        exempt_paths=frozenset({"/public.txt"}),
        require_tls_for_basic=False,
    )
    dav_app = WebDavRouter(
        store,
        property_store=props,
        lock_store=locks,
        acl_store=acls,
        sync_store=sync,
        principal_store=principals,
        auth=auth,
        owner_href="/principals/alice/",
        base_path="/dav/",
    ).create_app()

    async def _health(_request: web.Request) -> web.Response:
        return web.Response(text="ok")

    parent = web.Application()
    parent.router.add_get("/health", _health)
    parent.add_subapp("/dav", dav_app)
    client: TestClient = await aiohttp_client(parent)
    hdrs = {"Authorization": "Basic YWxpY2U6c2VjcmV0"}

    assert (await client.get("/health")).status == 200
    assert (await client.options("/dav", headers=hdrs)).status == 200
    assert (await client.options("/dav/", headers=hdrs)).status == 200

    # Bare /dav (no trailing slash) and /dav/ both route to root; DELETE and MKCOL reject with 405.
    assert (await client.delete("/dav", headers=hdrs)).status == 405
    assert (await client.request("MKCOL", "/dav", headers=hdrs)).status == 405
    pf_body = build_propfind_xml(
        [
            PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL),
            PropertyTag(DAV, DavProp.OWNER),
            PropertyTag(DAV, DavProp.PRINCIPAL_COLLECTION_SET),
        ]
    )
    for root_url in ("/dav", "/dav/"):
        pf_root = await client.request(
            "PROPFIND", root_url, data=pf_body, headers={**hdrs, "Depth": "0"}
        )
        assert pf_root.status == 207
        pf_xml = await pf_root.read()
        items = parse_multistatus_xml(pf_xml)
        assert items[0].href == "/dav/"
        props_200 = items[0].propstats[0].properties
        assert (
            props_200[PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL)]
            == "/dav/principals/alice/"
        )
        assert props_200[PropertyTag(DAV, DavProp.OWNER)] == "/dav/principals/alice/"
        assert props_200[PropertyTag(DAV, DavProp.PRINCIPAL_COLLECTION_SET)] == [
            "/dav/principals/"
        ]

    # MKCOL, PUT (including percent-encoded space), GET, PROPPATCH, and exempt_paths.
    assert (await client.request("MKCOL", "/dav/docs", headers=hdrs)).status == 201
    assert await store.get_collection_meta(CollectionPath(path="/docs")) is not None
    assert (
        await client.put("/dav/docs/a%20b.txt", data=b"hello", headers=hdrs)
    ).status == 201
    assert await store.get_resource_meta(ResourcePath(path="/docs/a b.txt")) is not None
    assert (
        await (await client.get("/dav/docs/a%20b.txt", headers=hdrs)).read() == b"hello"
    )
    assert (
        await client.put("/dav/public.txt", data=b"pub", headers=hdrs)
    ).status == 201
    # exempt_paths skips HTTP 401; ACL still fails closed with 403 until read is granted.
    exempt_resp = await client.get("/dav/public.txt")
    assert exempt_resp.status == 403
    exempt_xml = parse_xml(await exempt_resp.read())
    assert (
        exempt_xml.findtext(f".//{qname(DAV, 'resource')}/{qname(DAV, 'href')}")
        == "/dav/public.txt"
    )
    # Encoded slash must not bypass auth via exempt_paths.
    assert (await client.get("/dav/public%2Etxt")).status == 403
    assert (await client.get("/dav/sub%2Fpublic.txt")).status == 401

    note_tag = PropertyTag("https://example.com/ns", "note")
    pp = await client.request(
        "PROPPATCH",
        "/dav/docs/a%20b.txt",
        data=build_proppatch_xml(set_props={note_tag: "v"}),
        headers=hdrs,
    )
    assert pp.status == 207
    assert parse_multistatus_xml(await pp.read())[0].href == "/dav/docs/a%20b.txt"

    coll_pp = await client.request(
        "PROPPATCH",
        "/dav/docs/",
        data=build_proppatch_xml(set_props={note_tag: "coll"}),
        headers=hdrs,
    )
    assert coll_pp.status == 207
    assert coll_pp.headers["Cache-Control"] == "no-cache"
    assert parse_multistatus_xml(await coll_pp.read())[0].href == "/dav/docs/"

    # COPY/MOVE accept path-absolute and same-origin absolute URLs, reject cross-prefix with 502.
    abs_dest = str(client.make_url("/dav/docs/moved.txt"))
    assert (
        await client.request(
            "COPY",
            "/dav/docs/a%20b.txt",
            headers={**hdrs, "Destination": "/dav/docs/copied.txt"},
        )
    ).status == 201
    assert (
        await client.request(
            "COPY",
            "/dav/docs/a%20b.txt",
            headers={**hdrs, "Destination": "/other/copied.txt"},
        )
    ).status == 502
    assert (
        await client.request(
            "COPY",
            "/dav/docs/a%20b.txt",
            headers={**hdrs, "Destination": "/dav2/copied.txt"},
        )
    ).status == 502
    assert (
        await client.request(
            "MOVE",
            "/dav/docs/copied.txt",
            headers={**hdrs, "Destination": abs_dest},
        )
    ).status == 201
    assert (
        await store.get_resource_meta(ResourcePath(path="/docs/moved.txt")) is not None
    )

    # LOCK, lockroot prefix, locked-PUT error href, tagged If (valid + cross-prefix), refresh, UNLOCK.
    lock_resp = await client.request(
        "LOCK",
        "/dav/docs/moved.txt",
        data=build_lock_request_xml(scope="exclusive"),
        headers={**hdrs, "Depth": "0"},
    )
    assert lock_resp.status == 200
    token = lock_resp.headers["Lock-Token"].strip("<>")
    active_locks = parse_lock_response_xml(await lock_resp.read())
    assert active_locks[0].token == token
    assert active_locks[0].lock_root == "/dav/docs/moved.txt"
    stored_lock = await locks.get_lock(token)
    assert stored_lock is not None and stored_lock.lock_root == "/docs/moved.txt"

    locked_put = await client.put("/dav/docs/moved.txt", data=b"x", headers=hdrs)
    assert locked_put.status == 423
    locked_xml = parse_xml(await locked_put.read())
    assert (
        locked_xml.findtext(
            f".//{qname(DAV, 'lock-token-submitted')}/{qname(DAV, 'href')}"
        )
        == "/dav/docs/moved.txt"
    )

    conflict_lock = await client.request(
        "LOCK",
        "/dav/docs/moved.txt",
        data=build_lock_request_xml(scope="exclusive"),
        headers={**hdrs, "Depth": "0"},
    )
    assert conflict_lock.status == 423
    assert (
        parse_xml(await conflict_lock.read()).findtext(
            f".//{qname(DAV, 'no-conflicting-lock')}/{qname(DAV, 'href')}"
        )
        == "/dav/docs/moved.txt"
    )

    # PROPFIND lockdiscovery prefixes lockroot while leaving urn:uuid locktoken untouched.
    pf_lock = await client.request(
        "PROPFIND",
        "/dav/docs/moved.txt",
        data=build_propfind_xml([PropertyTag(DAV, DavProp.LOCKDISCOVERY)]),
        headers={**hdrs, "Depth": "0"},
    )
    assert pf_lock.status == 207
    pf_lock_xml = parse_xml(await pf_lock.read())
    assert (
        pf_lock_xml.findtext(f".//{qname(DAV, 'locktoken')}/{qname(DAV, 'href')}")
        == token
    )
    assert (
        pf_lock_xml.findtext(f".//{qname(DAV, 'lockroot')}/{qname(DAV, 'href')}")
        == "/dav/docs/moved.txt"
    )

    # Collection COPY over a locked descendant returns 207 with prefixed error hrefs.
    assert (await client.request("MKCOL", "/dav/dst", headers=hdrs)).status == 201
    assert (
        await client.put("/dav/dst/moved.txt", data=b"d", headers=hdrs)
    ).status == 201
    dst_lock = await client.request(
        "LOCK",
        "/dav/dst/moved.txt",
        data=build_lock_request_xml(scope="exclusive"),
        headers={**hdrs, "Depth": "0"},
    )
    assert dst_lock.status == 200
    dst_token = dst_lock.headers["Lock-Token"].strip("<>")
    copy_207 = await client.request(
        "COPY",
        "/dav/docs/",
        headers={**hdrs, "Destination": "/dav/dst/", "Overwrite": "T"},
    )
    assert copy_207.status == 207
    copy_207_xml = parse_xml(await copy_207.read())
    assert (
        copy_207_xml.findtext(f".//{qname(DAV, 'response')}/{qname(DAV, 'href')}")
        == "/dav/dst/moved.txt"
    )
    assert (
        copy_207_xml.findtext(
            f".//{qname(DAV, 'lock-token-submitted')}/{qname(DAV, 'href')}"
        )
        == "/dav/dst/moved.txt"
    )
    assert (
        await client.request(
            "UNLOCK",
            "/dav/dst/moved.txt",
            headers={**hdrs, "Lock-Token": f"<{dst_token}>"},
        )
    ).status == 204

    assert (
        await client.put(
            "/dav/docs/moved.txt",
            data=b"x",
            headers={**hdrs, "If": f"</other/docs/moved.txt> (<{token}>)"},
        )
    ).status == 400
    assert (
        await client.put(
            "/dav/docs/moved.txt",
            data=b"updated",
            headers={**hdrs, "If": f"</dav/docs/moved.txt> (<{token}>)"},
        )
    ).status == 204
    assert (
        await client.request(
            "LOCK",
            "/dav/docs/moved.txt",
            headers={**hdrs, "If": f"</other/docs/moved.txt> (<{token}>)"},
        )
    ).status == 412
    assert (
        await client.request(
            "LOCK",
            "/dav/docs/moved.txt",
            headers={**hdrs, "If": f"</dav/docs/moved.txt> (<{token}>)"},
        )
    ).status == 200
    assert (
        await client.request(
            "UNLOCK",
            "/dav/docs/moved.txt",
            headers={**hdrs, "Lock-Token": f"<{token}>"},
        )
    ).status == 204

    # ACL accepts prefixed principal hrefs, rejects cross-prefix, and stores canonical keys.
    bad_acl = (
        b'<d:acl xmlns:d="DAV:"><d:ace><d:principal>'
        b"<d:href>/other/principals/alice/</d:href></d:principal>"
        b"<d:grant><d:privilege><d:all/></d:privilege></d:grant></d:ace></d:acl>"
    )
    assert (
        await client.request("ACL", "/dav/docs/", data=bad_acl, headers=hdrs)
    ).status == 403
    double_slash_acl = bad_acl.replace(b"/other/", b"/dav//")
    assert (
        await client.request("ACL", "/dav/docs/", data=double_slash_acl, headers=hdrs)
    ).status == 403
    good_acl = bad_acl.replace(b"/other/", b"/dav/")
    assert (
        await client.request("ACL", "/dav/docs/", data=good_acl, headers=hdrs)
    ).status == 200
    stored_acl = await acls.get_acl(CollectionPath(path="/docs"))
    assert stored_acl is not None
    assert "/principals/alice/" in stored_acl and "/dav/" not in stored_acl
    pf_acl = await client.request(
        "PROPFIND",
        "/dav/docs/",
        data=build_propfind_xml([PropertyTag(DAV, DavProp.ACL)]),
        headers={**hdrs, "Depth": "0"},
    )
    assert pf_acl.status == 207
    assert (
        parse_xml(await pf_acl.read()).findtext(
            f".//{qname(DAV, 'principal')}/{qname(DAV, 'href')}"
        )
        == "/dav/principals/alice/"
    )

    # sync-collection prefixes changed and deleted hrefs.
    page = await client.request(
        "REPORT",
        "/dav/docs/",
        data=build_sync_collection_xml(sync_token=""),
        headers=hdrs,
    )
    assert page.status == 207
    parsed_page = parse_sync_collection_page(
        await page.read(), collection_url="/dav/docs/"
    )
    assert sorted(r.href for r in parsed_page.resources) == [
        "/dav/docs/a%20b.txt",
        "/dav/docs/moved.txt",
    ]
    assert (await client.delete("/dav/docs/moved.txt", headers=hdrs)).status == 204
    assert parsed_page.sync_token is not None
    page2 = await client.request(
        "REPORT",
        "/dav/docs/",
        data=build_sync_collection_xml(sync_token=parsed_page.sync_token),
        headers=hdrs,
    )
    assert page2.status == 207
    parsed_page2 = parse_sync_collection_page(
        await page2.read(), collection_url="/dav/docs/"
    )
    assert parsed_page2.deleted_hrefs == ["/dav/docs/moved.txt"]

    # Unauthorized request emits prefixed <D:need-privileges><D:resource><D:href>.
    denied = await client.get("/dav/docs/a%20b.txt")
    assert denied.status == 401
    bob_auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"bob": "pw"}),
        allow_anonymous=True,
        require_tls_for_basic=False,
    )
    bob_app = WebDavRouter(
        store,
        acl_store=acls,
        principal_store=principals,
        auth=bob_auth,
        owner_href="/principals/alice/",
        base_path="/dav",
    ).create_app()
    bob_parent = web.Application()
    bob_parent.add_subapp("/dav", bob_app)
    bob_client: TestClient = await aiohttp_client(bob_parent)
    need_priv = await bob_client.get("/dav/docs/a%20b.txt")
    assert need_priv.status == 403
    assert (
        parse_xml(await need_priv.read()).findtext(
            f".//{qname(DAV, 'resource')}/{qname(DAV, 'href')}"
        )
        == "/dav/docs/a%20b.txt"
    )


async def test_router_base_path_standalone_and_space_encoding(aiohttp_client) -> None:
    """Standalone base_path routes bare /dav and /dav/, rejects cross-prefix paths, and encodes spaces."""
    assert strip_base_path("/dav", "/dav") == "/"
    assert strip_base_path("/other", "/dav") is None

    store = MemoryWebDavStore()
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret"}),
        exempt_paths=frozenset({"/public.txt"}),
        require_tls_for_basic=False,
    )
    standalone_app = WebDavRouter(store, auth=auth, base_path="/dav").create_app()
    client: TestClient = await aiohttp_client(standalone_app)
    hdrs = {"Authorization": "Basic YWxpY2U6c2VjcmV0"}
    for url in ("/dav", "/dav/"):
        pf = await client.request(
            "PROPFIND", url, data=build_propfind_xml(), headers={**hdrs, "Depth": "0"}
        )
        assert pf.status == 207
        assert parse_multistatus_xml(await pf.read())[0].href == "/dav/"
        assert (await client.delete(url, headers=hdrs)).status == 405
    assert (await client.get("/other/x", headers=hdrs)).status == 404
    outside_pp = await client.request("PROPPATCH", "/other/x", headers=hdrs)
    assert outside_pp.status == 404
    assert outside_pp.headers["Cache-Control"] == "no-cache"
    assert (await client.get("/other/public.txt")).status == 401

    # Live expand-property keeps canonical /foo distinct from /dav/foo under base_path="/dav".
    gms_tag = PropertyTag(DAV, DavProp.GROUP_MEMBER_SET)
    expanded_ms = WebDavMultiStatus(
        responses=[
            WebDavResourceStatus(
                href="/principals/g/",
                propstats=[
                    PropstatBlock(
                        status_code=200,
                        properties={
                            gms_tag: ExpandedPropertyValue(
                                raw_value=["/foo", "/dav/foo"],
                                expanded_hrefs={
                                    "/foo": WebDavResourceStatus(
                                        href="/foo",
                                        propstats=[
                                            PropstatBlock(
                                                status_code=200,
                                                properties={
                                                    PropertyTag(
                                                        DAV, DavProp.DISPLAYNAME
                                                    ): "root-foo"
                                                },
                                            )
                                        ],
                                    ),
                                    "/dav/foo": WebDavResourceStatus(
                                        href="/dav/foo",
                                        propstats=[
                                            PropstatBlock(
                                                status_code=200,
                                                properties={
                                                    PropertyTag(
                                                        DAV, DavProp.DISPLAYNAME
                                                    ): "nested-dav-foo"
                                                },
                                            )
                                        ],
                                    ),
                                },
                            )
                        },
                    )
                ],
            )
        ]
    )
    exp_xml = parse_xml(build_propfind_response_xml(expanded_ms, base_path="/dav"))
    nested = exp_xml.findall(
        f".//{qname(DAV, 'group-member-set')}/{qname(DAV, 'response')}"
    )
    assert [
        (
            el.findtext(qname(DAV, "href")),
            el.findtext(f".//{qname(DAV, 'displayname')}"),
        )
        for el in nested
    ] == [("/dav/foo", "root-foo"), ("/dav/dav/foo", "nested-dav-foo")]

    # Space-containing base_path percent-encodes wire hrefs cleanly.
    space_ms = WebDavMultiStatus(
        responses=[WebDavResourceStatus(href="/docs/a b.txt", status_code=200)]
    )
    space_xml = parse_xml(build_propfind_response_xml(space_ms, base_path="/my dav"))
    assert (
        space_xml.findtext(f".//{qname(DAV, 'response')}/{qname(DAV, 'href')}")
        == "/my%20dav/docs/a%20b.txt"
    )


async def test_same_file_sqlite_sidecars_without_base_do_not_deadlock(
    aiohttp_client, tmp_path: Path
) -> None:
    """Separate SQLite sidecars sharing a DB file without base= complete mutations without SQLITE_BUSY."""
    db_path = tmp_path / "shared-sidecars.db"
    store = SQLiteStore(db_path)
    props = SQLitePropertyStore(db_path)
    locks = SQLiteLockStore(db_path)
    acls = SQLiteAclStore(db_path)
    sync = SQLiteSyncStore(db_path)
    alice = WebDavPrincipal(
        user_id="alice",
        principal_path="/principals/alice/",
        display_name="Alice",
    )
    router = WebDavRouter(
        store,
        property_store=props,
        lock_store=locks,
        acl_store=acls,
        sync_store=sync,
        principal_store=_DictPrincipalStore([alice]),
        default_user="alice",
    )
    try:
        client: TestClient = await aiohttp_client(router.create_app())
        tag = PropertyTag("https://example.com/ns", "color")
        acl_xml = (
            b'<D:acl xmlns:D="DAV:">'
            b"<D:ace><D:principal><D:all/></D:principal>"
            b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
            b"</D:acl>"
        )
        assert (
            await asyncio.wait_for(client.request("MKCOL", "/dir/"), timeout=2.0)
        ).status == 201
        assert (
            await asyncio.wait_for(
                client.put("/dir/file.txt", data=b"hello"), timeout=2.0
            )
        ).status == 201
        assert (
            await asyncio.wait_for(
                client.request(
                    "PROPPATCH",
                    "/dir/file.txt",
                    data=build_proppatch_xml(set_props={tag: "blue"}),
                ),
                timeout=2.0,
            )
        ).status == 207
        assert (
            await asyncio.wait_for(
                client.request("ACL", "/dir/file.txt", data=acl_xml), timeout=2.0
            )
        ).status == 200
        lock_resp = await asyncio.wait_for(
            client.request("LOCK", "/dir/file.txt", data=build_lock_request_xml()),
            timeout=2.0,
        )
        assert lock_resp.status == 200
        token = lock_resp.headers["Lock-Token"]
        assert (
            await asyncio.wait_for(
                client.request(
                    "UNLOCK", "/dir/file.txt", headers={"Lock-Token": token}
                ),
                timeout=2.0,
            )
        ).status == 204
        assert (
            await asyncio.wait_for(client.delete("/dir/file.txt"), timeout=2.0)
        ).status == 204
    finally:
        await sync.close()
        await acls.close()
        await locks.close()
        await props.close()
        await store.close()


async def test_uninitialized_shared_base_sidecars_handle_get_put_and_reserved_copy(
    aiohttp_client, tmp_path: Path
) -> None:
    """Uninitialized base=store sidecars work across GET, PUT, and reserved COPY without RuntimeError."""
    db_path = tmp_path / "shared-base.db"
    store = SQLiteStore(db_path)
    props = SQLitePropertyStore(base=store)
    locks = SQLiteLockStore(base=store)
    acls = SQLiteAclStore(base=store)
    sync = SQLiteSyncStore(base=store)
    alice = WebDavPrincipal(
        user_id="alice",
        principal_path="/principals/alice/",
        display_name="Alice",
    )
    router = WebDavRouter(
        store,
        property_store=props,
        lock_store=locks,
        acl_store=acls,
        sync_store=sync,
        principal_store=_DictPrincipalStore([alice]),
        default_user="alice",
    )
    try:
        client: TestClient = await aiohttp_client(router.create_app())
        # Exercise lock-free GET and reserved COPY (write=False) before PUT initializes sidecars.
        assert (await client.get("/note.txt")).status == 404
        assert (
            await client.request(
                "COPY", "/src/", headers={"Destination": "/principals/alice/"}
            )
        ).status == 403
        assert (await client.put("/note.txt", data=b"v1")).status == 201
        assert (await client.get("/note.txt")).status == 200
        assert (await client.request("MKCOL", "/src/")).status == 201
    finally:
        await store.close()


@pytest.mark.parametrize(
    "depth_headers",
    [
        [("Depth", "0")],
        [("Depth", "1")],
        [("Depth", "infinity")],
        [("Depth", "bogus")],
        [("Depth", "0"), ("Depth", "1")],
    ],
    ids=["0", "1", "infinity", "bogus", "duplicate"],
)
async def test_leaf_delete_copy_move_ignore_depth_header(
    aiohttp_client, depth_headers: list[tuple[str, str]]
) -> None:
    """RFC 4918 §10.2: COPY, MOVE, and DELETE on leaf resources ignore Depth."""
    router = WebDavRouter(MemoryWebDavStore())
    client: TestClient = await aiohttp_client(router.create_app())
    assert (await client.request("MKCOL", "/src/")).status == 201
    assert (await client.put("/src/a.txt", data=b"hello")).status == 201

    copy_resp = await client.request(
        "COPY",
        "/src/a.txt",
        headers=[("Destination", "/src/b.txt"), *depth_headers],
    )
    assert copy_resp.status == 201

    move_resp = await client.request(
        "MOVE",
        "/src/b.txt",
        headers=[("Destination", "/src/c.txt"), *depth_headers],
    )
    assert move_resp.status == 201

    del_resp = await client.delete("/src/c.txt", headers=depth_headers)
    assert del_resp.status == 204


async def test_virtual_principal_collections_reports_acl_if_and_mkcol(
    aiohttp_client,
) -> None:
    """Virtual intermediate principal collections stay consistent across REPORT, ACL, If, and MKCOL."""
    alice = WebDavPrincipal(
        user_id="alice",
        principal_path="/principals/users/alice/",
        display_name="Alice",
    )
    bob = WebDavPrincipal(
        user_id="bob",
        principal_path="/principals/groups/bob/",
        display_name="Bob",
    )
    malformed = WebDavPrincipal(
        user_id="bad",
        principal_path="/principals/broken//path/",
        display_name="Broken",
    )
    principals = _DictPrincipalStore((alice, bob, malformed))
    acls = MemoryAclStore()
    read_priv = PropertyTag(DAV, DavPrivilege.READ)
    all_priv = PropertyTag(DAV, DavPrivilege.ALL)
    await acls.set_acl(
        "/principals/users/",
        serialize_acl(
            [
                AccessControlEntry(
                    principal_href="/principals/users/alice/",
                    grant=(all_priv,),
                    protected=True,
                ),
                AccessControlEntry(
                    principal_kind=PrincipalMatchKind.SELF,
                    deny=(read_priv,),
                    protected=True,
                ),
            ]
        ),
    )
    router = WebDavRouter(
        MemoryWebDavStore(),
        acl_store=acls,
        principal_store=principals,
        default_user="alice",
        owner_href="/principals/users/alice/",
    )
    client: TestClient = await aiohttp_client(router.create_app())

    # Malformed // path does not synthesize a prefix.
    users_pf = await client.request(
        "PROPFIND",
        "/principals/users/",
        headers={"Depth": "1"},
        data=b'<d:propfind xmlns:d="DAV:"><d:prop><d:displayname/></d:prop></d:propfind>',
    )
    assert users_pf.status == 207
    users_text = await users_pf.text()
    assert users_text.count("/principals/users/alice/") == 1
    assert "Alice" in users_text
    assert (
        await client.request("PROPFIND", "/principals/broken/", headers={"Depth": "0"})
    ).status == 404

    # principal-match on /principals/users/ scopes strictly under /principals/users/.
    pm_users = await client.request(
        "REPORT",
        "/principals/users",
        data=b'<d:principal-match xmlns:d="DAV:"><d:self/></d:principal-match>',
    )
    assert pm_users.status == 207
    assert pm_users.headers.get("Content-Location") == "/principals/users/"
    assert b"/principals/users/alice/" in await pm_users.read()

    pm_groups = await client.request(
        "REPORT",
        "/principals/groups/",
        data=b'<d:principal-match xmlns:d="DAV:"><d:self/></d:principal-match>',
    )
    assert pm_groups.status == 207
    assert b"/principals/users/alice/" not in await pm_groups.read()

    # If header treats virtual intermediate principal collection as existing.
    if_ok = await client.request(
        "PROPFIND",
        "/principals/users/",
        headers={"Depth": "0", "If": '</principals/users/> (Not ["bogus"])'},
    )
    assert if_ok.status == 207

    # ACL grant(DAV:all, read) must not conflict with protected deny(DAV:self, read) because
    # /principals/users/ is a virtual collection, not a principal (resource_is_principal=False).
    acl_body = (
        b'<d:acl xmlns:d="DAV:">'
        b"<d:ace><d:principal><d:all/></d:principal>"
        b"<d:grant><d:privilege><d:read/></d:privilege></d:grant></d:ace>"
        b"</d:acl>"
    )
    assert (
        await client.request("ACL", "/principals/users/", data=acl_body)
    ).status == 200

    # COPY with Overwrite: F onto an existing virtual intermediate collection returns 412.
    assert (await client.request("MKCOL", "/work/")).status == 201
    copy_conflict = await client.request(
        "COPY",
        "/work/",
        headers={"Destination": "/principals/users/", "Overwrite": "F"},
    )
    assert copy_conflict.status == 412

    # MKCOL returns 405 on virtual intermediate collection and 403 (not 409) beneath it.
    mk_existing = await client.request("MKCOL", "/principals/users/")
    assert mk_existing.status == 405
    assert "Allow" in mk_existing.headers
    mk_child = await client.request("MKCOL", "/principals/users/ghost/")
    assert mk_child.status == 403
    mk_missing_parent = await client.request("MKCOL", "/principals/nobody/ghost/")
    assert mk_missing_parent.status == 409


async def test_content_location_methods_and_base_path(aiohttp_client) -> None:
    """Content-Location emits on 200/207 PROPFIND/PROPPATCH/REPORT/LOCK and omits on non-representation methods."""
    alice = WebDavPrincipal(
        user_id="alice", principal_path="/principals/users/alice/", display_name="Alice"
    )
    router = WebDavRouter(
        MemoryWebDavStore(),
        property_store=MemoryPropertyStore(),
        lock_store=MemoryLockStore(),
        acl_store=MemoryAclStore(),
        principal_store=_DictPrincipalStore((alice,)),
        default_user="alice",
        owner_href="/principals/users/alice/",
        base_path="/dav",
    )
    parent = web.Application()
    parent.add_subapp("/dav", router.create_app())
    client: TestClient = await aiohttp_client(parent)

    assert (await client.request("MKCOL", "/dav/work/")).status == 201
    assert (await client.request("MKCOL", "/dav/my%20work/")).status == 201

    # Slashless mount root and percent-encoded collection under base_path emit canonical Content-Location.
    root_pf = await client.request("PROPFIND", "/dav", headers={"Depth": "0"})
    assert root_pf.status == 207
    assert root_pf.headers.get("Content-Location") == "/dav/"

    encoded_pf = await client.request(
        "PROPFIND", "/dav/my%20work", headers={"Depth": "0"}
    )
    assert encoded_pf.status == 207
    assert encoded_pf.headers.get("Content-Location") == "/dav/my%20work/"

    # PROPPATCH and LOCK on slashless collection emit Content-Location.
    pp = await client.request(
        "PROPPATCH",
        "/dav/work",
        data=(
            b'<d:propertyupdate xmlns:d="DAV:"><d:set><d:prop>'
            b"<d:displayname>Work</d:displayname></d:prop></d:set></d:propertyupdate>"
        ),
    )
    assert pp.status == 207
    assert pp.headers.get("Content-Location") == "/dav/work/"

    lk = await client.request(
        "LOCK",
        "/dav/work",
        headers={"Depth": "0"},
        data=(
            b'<d:lockinfo xmlns:d="DAV:"><d:lockscope><d:exclusive/></d:lockscope>'
            b"<d:locktype><d:write/></d:locktype></d:lockinfo>"
        ),
    )
    assert lk.status == 200
    assert lk.headers.get("Content-Location") == "/dav/work/"
    token = lk.headers["Lock-Token"]

    # UNLOCK (204), ACL (200 empty), COPY (201), MOVE (201), DELETE (204) omit Content-Location.
    ul = await client.request("UNLOCK", "/dav/work", headers={"Lock-Token": token})
    assert ul.status == 204
    assert "Content-Location" not in ul.headers

    acl_resp = await client.request(
        "ACL",
        "/dav/work",
        data=(
            b'<d:acl xmlns:d="DAV:">'
            b"<d:ace><d:principal><d:href>/dav/principals/users/alice/</d:href></d:principal>"
            b"<d:grant><d:privilege><d:all/></d:privilege></d:grant></d:ace>"
            b"</d:acl>"
        ),
    )
    assert acl_resp.status == 200
    assert "Content-Location" not in acl_resp.headers

    cp = await client.request(
        "COPY", "/dav/work", headers={"Destination": "/dav/copy/"}
    )
    assert cp.status == 201
    assert "Content-Location" not in cp.headers

    mv = await client.request(
        "MOVE", "/dav/copy", headers={"Destination": "/dav/moved/"}
    )
    assert mv.status == 201
    assert "Content-Location" not in mv.headers

    dl = await client.delete("/dav/moved")
    assert dl.status == 204
    assert "Content-Location" not in dl.headers


def test_principal_collection_hierarchy_helpers() -> None:
    """Prefix and child helpers normalize slashes, skip malformed //, and deduplicate."""
    alice_1 = WebDavPrincipal(
        user_id="alice1", principal_path="/principals/users/alice/", display_name="A1"
    )
    alice_2 = WebDavPrincipal(
        user_id="alice2", principal_path="/principals/users/alice", display_name="A2"
    )
    team = WebDavPrincipal(
        user_id="team", principal_path="/principals/team/", display_name="Team"
    )
    sub = WebDavPrincipal(
        user_id="sub", principal_path="/principals/team/sub/", display_name="Sub"
    )
    malformed = WebDavPrincipal(
        user_id="bad", principal_path="/principals/broken//x/", display_name="Bad"
    )
    items = (alice_1, alice_2, team, sub, malformed)

    assert is_principal_collection_prefix(items, "/principals/users/") is True
    assert is_principal_collection_prefix(items, "/principals/user/") is False
    assert is_principal_collection_prefix(items, "/principals/") is False
    assert is_principal_collection_prefix(items, "/principals/broken/") is False
    assert is_principal_collection_prefix(items, "/principals/users//") is False
    assert is_principal_collection_prefix(items, "/other/") is False

    assert collect_principal_collection_children(items, "/principals/") == [
        (team, "/principals/team"),
        (None, "/principals/users"),
    ]
    assert collect_principal_collection_children(items, "/principals/users/") == [
        (alice_1, "/principals/users/alice")
    ]
    assert collect_principal_collection_children(items, "/principals/users//") == []
    assert collect_principal_collection_children(items, "/principals/team") == [
        (sub, "/principals/team/sub")
    ]
    assert collect_principal_collection_children(items, "/") == []
    assert collect_principal_collection_children(items, "/other/") == []
