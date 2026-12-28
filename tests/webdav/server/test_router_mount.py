"""Tests for `WebDavRouter` auth, `base_path` mounting, SQLite sidecars, and virtual principals."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient

from icaldav.store.sqlite import SQLiteStore
from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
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
from icaldav.webdav.protocol import DAV, DavPrivilege, DavProp, qname
from icaldav.webdav.server import (
    HttpAuthConfig,
    WebDavRouter,
    dict_basic_verifier,
    dict_bearer_verifier,
)
from icaldav.webdav.store import (
    CollectionPath,
    MemoryAclStore,
    MemoryLockStore,
    MemoryPropertyStore,
    MemorySyncStore,
    PropertyTag,
    ResourcePath,
    SQLiteAclStore,
    SQLiteLockStore,
    SQLitePropertyStore,
    SQLiteSyncStore,
    WebDavPrincipal,
    WebDavStorage,
)
from icaldav.webdav.store.memory import MemoryWebDavStore
from icaldav.webdav.xml.codec import parse_xml
from icaldav.webdav.xml.lock import build_lock_request_xml, parse_lock_response_xml
from icaldav.webdav.xml.propfind import (
    build_propfind_response_xml,
    build_propfind_xml,
    parse_multistatus_xml,
)
from icaldav.webdav.xml.proppatch import (
    build_proppatch_xml,
)
from icaldav.webdav.xml.sync import (
    build_sync_collection_xml,
    parse_sync_collection_page,
)

from ..conftest import DictPrincipalStore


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
    principals = DictPrincipalStore((alice,))
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret"}),
        exempt_paths=frozenset({"/public.txt"}),
        require_tls_for_basic=False,
    )
    dav_app = WebDavRouter(
        WebDavStorage(
            files=store,
            properties=props,
            locks=locks,
            acls=acls,
            sync=sync,
        ),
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
        WebDavStorage(files=store, acls=acls),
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
        WebDavStorage(
            files=store,
            properties=props,
            locks=locks,
            acls=acls,
            sync=sync,
        ),
        principal_store=DictPrincipalStore([alice]),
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
        WebDavStorage(
            files=store,
            properties=props,
            locks=locks,
            acls=acls,
            sync=sync,
        ),
        principal_store=DictPrincipalStore([alice]),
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
    principals = DictPrincipalStore((alice, bob, malformed))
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
        WebDavStorage(files=MemoryWebDavStore(), acls=acls),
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
        WebDavStorage(
            files=MemoryWebDavStore(),
            properties=MemoryPropertyStore(),
            locks=MemoryLockStore(),
            acls=MemoryAclStore(),
        ),
        principal_store=DictPrincipalStore((alice,)),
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
