"""Unit tests for WebDAV Level 2 LockHandler, routes, ACLs, and PROPFIND integration."""

import xml.etree.ElementTree as ET
from unittest.mock import patch

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from aiohttp.typedefs import Handler

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalInfo
from icaldav.store.types import CollectionKind
from icaldav.webdav.engine.acl import AccessControlEntry, serialize_acl
from icaldav.webdav.server.access import USER_REQUEST_KEY
from icaldav.webdav.store.types import CollectionPath, NewLock, PropertyTag
from icaldav.webdav.xml.namespaces import DAV, DavPrivilege, qname

from ..conftest import ANON_AUTH

_ICS_HEADERS = {"Content-Type": "text/calendar"}
_ICS = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:lock-unit-1\r\nDTSTART:20260715T100000Z\r\n"
    b"END:VEVENT\r\nEND:VCALENDAR\r\n"
)

_EXCLUSIVE_LOCK = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:lockinfo xmlns:D="DAV:">'
    b"<D:lockscope><D:exclusive/></D:lockscope>"
    b"<D:locktype><D:write/></D:locktype>"
    b"</D:lockinfo>"
)

_LOCK_PROPFIND = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop>'
    b"<D:supportedlock/><D:lockdiscovery/>"
    b"</D:prop></D:propfind>"
)

_ALICE = PrincipalInfo(
    user_id="alice",
    principal_path="/principals/alice/",
    calendar_home_path="/",
    email="mailto:alice@example.com",
)
_BOB = PrincipalInfo(
    user_id="bob",
    principal_path="/principals/bob/",
    calendar_home_path="/",
    email="mailto:bob@example.com",
)


def _grant_bob_acl(privilege: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:acl xmlns:D="DAV:">'
        "<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        "<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        "<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        f"<D:grant><D:privilege><D:{privilege}/></D:privilege></D:grant></D:ace>"
        "</D:acl>"
    ).encode()


async def test_lock_collection_preserves_trailing_slash_and_child_propfind() -> None:
    app = create_app(MemoryStore(), default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        assert (
            await client.put("/cal/ev.ics", data=_ICS, headers=_ICS_HEADERS)
        ).status == 201

        lock_resp = await client.request(
            "LOCK", "/cal/", headers={"Depth": "infinity"}, data=_EXCLUSIVE_LOCK
        )
        assert lock_resp.status == 200
        assert lock_resp.headers["Cache-Control"] == "no-cache"
        token_hdr = lock_resp.headers["Lock-Token"]

        body_root = ET.fromstring(await lock_resp.read())
        lockroot = body_root.find(f".//{qname(DAV, 'lockroot')}/{qname(DAV, 'href')}")
        assert lockroot is not None and lockroot.text == "/cal/"

        # Depth: 1 PROPFIND surfaces the indirect lock on /cal/ev.ics
        pf = await client.request(
            "PROPFIND", "/cal/", headers={"Depth": "1"}, data=_LOCK_PROPFIND
        )
        assert pf.status == 207
        pf_root = ET.fromstring(await pf.read())
        child_tokens = [
            el.text
            for resp in pf_root.findall(qname(DAV, "response"))
            if (href := resp.find(qname(DAV, "href"))) is not None
            and href.text == "/cal/ev.ics"
            for el in resp.findall(f".//{qname(DAV, 'locktoken')}/{qname(DAV, 'href')}")
        ]
        assert child_tokens == [token_hdr[1:-1]]


async def test_lock_refresh_tagged_if_header_and_validation() -> None:
    app = create_app(MemoryStore(), default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        assert (
            await client.put("/cal/ev.ics", data=_ICS, headers=_ICS_HEADERS)
        ).status == 201

        col_lock = await client.request(
            "LOCK", "/cal/", headers={"Depth": "infinity"}, data=_EXCLUSIVE_LOCK
        )
        assert col_lock.status == 200
        token_hdr = col_lock.headers["Lock-Token"]

        # Valid collection-tagged refresh on child resource (RFC 4918 §10.4.10)
        ok_ref = await client.request(
            "LOCK",
            "/cal/ev.ics",
            headers={"If": f"</cal/> ({token_hdr})", "Depth": "1"},
        )
        assert ok_ref.status == 200
        assert "Lock-Token" not in ok_ref.headers

        # Mismatched Resource-Tag MUST fail with 412
        bad_tag = await client.request(
            "LOCK", "/cal/ev.ics", headers={"If": f"</other/> ({token_hdr})"}
        )
        assert bad_tag.status == 412

        # Cross-origin Resource-Tag MUST fail with 412
        ext_tag = await client.request(
            "LOCK",
            "/cal/ev.ics",
            headers={"If": f"<http://evil.example/cal/> ({token_hdr})"},
        )
        assert ext_tag.status == 412

        # Whitespace-only body is rejected (MUST NOT have a body per §9.10.2)
        ws_body = await client.request(
            "LOCK", "/cal/ev.ics", headers={"If": f"({token_hdr})"}, data=b"   "
        )
        assert ws_body.status == 400

        # Empty body without If header returns 400
        no_if = await client.request("LOCK", "/cal/ev.ics")
        assert no_if.status == 400


async def test_lock_routes_root_principal_and_missing_collection() -> None:
    p_store = InMemoryPrincipalStore(principals=[_ALICE])
    app = create_app(MemoryStore(), principal_store=p_store, default_user="alice")
    try:
        async with TestClient(TestServer(app)) as client:
            missing = await client.request("LOCK", "/missing/", data=_EXCLUSIVE_LOCK)
            assert missing.status == 404

            root_lock = await client.request(
                "LOCK", "/", headers={"Depth": "0"}, data=_EXCLUSIVE_LOCK
            )
            assert root_lock.status == 200
            assert (
                await client.request(
                    "UNLOCK",
                    "/",
                    headers={"Lock-Token": root_lock.headers["Lock-Token"]},
                )
            ).status == 204

            # Slashless /principals must not map onto the root "/" lock target
            assert (
                await client.request(
                    "LOCK", "/principals", headers={"Depth": "0"}, data=_EXCLUSIVE_LOCK
                )
            ).status == 404
            root_lock2 = await client.request(
                "LOCK", "/", headers={"Depth": "0"}, data=_EXCLUSIVE_LOCK
            )
            assert root_lock2.status == 200
            assert (
                await client.request(
                    "UNLOCK",
                    "/principals",
                    headers={"Lock-Token": root_lock2.headers["Lock-Token"]},
                )
            ).status == 409
            assert (
                await client.request(
                    "UNLOCK",
                    "/",
                    headers={"Lock-Token": root_lock2.headers["Lock-Token"]},
                )
            ).status == 204

            p_lock = await client.request(
                "LOCK",
                "/principals/alice/",
                headers={"Depth": "0"},
                data=_EXCLUSIVE_LOCK,
            )
            assert p_lock.status == 200
            assert (
                await client.request(
                    "UNLOCK",
                    "/principals/alice/",
                    headers={"Lock-Token": p_lock.headers["Lock-Token"]},
                )
            ).status == 204
    finally:
        await p_store.close()


@web.middleware
async def _user_mw(request: web.Request, handler: Handler) -> web.StreamResponse:
    if user := request.headers.get("X-User"):
        request[USER_REQUEST_KEY] = user
    return await handler(request)


async def test_propfind_allprop_includes_lock_properties() -> None:
    app = create_app(MemoryStore(), default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        pf = await client.request("PROPFIND", "/cal/", headers={"Depth": "0"})
        assert pf.status == 207
        root = ET.fromstring(await pf.read())
        assert root.find(f".//{qname(DAV, 'supportedlock')}") is not None
        assert root.find(f".//{qname(DAV, 'lockdiscovery')}") is not None


async def test_unlock_and_refresh_acl_semantics() -> None:
    p_store = InMemoryPrincipalStore(principals=[_ALICE, _BOB])
    app = create_app(
        MemoryStore(),
        principal_store=p_store,
        auth=ANON_AUTH,
        owner_href=_ALICE.principal_path,
    )
    app.middlewares.append(_user_mw)
    try:
        async with TestClient(TestServer(app)) as client:
            alice_hdr = {"X-User": "alice"}
            bob_hdr = {"X-User": "bob"}
            assert (
                await client.request("MKCALENDAR", "/cal/", headers=alice_hdr)
            ).status == 201
            assert (
                await client.put(
                    "/cal/ev.ics", headers={**alice_hdr, **_ICS_HEADERS}, data=_ICS
                )
            ).status == 201

            # Bob cannot probe unmapped URL or lock existing resource without privilege
            unmapped_bob = await client.request(
                "LOCK", "/cal/new.ics", headers=bob_hdr, data=_EXCLUSIVE_LOCK
            )
            assert unmapped_bob.status == 403
            assert "need-privileges" in await unmapped_bob.text()

            # Alice locks /cal/ev.ics
            lock_resp = await client.request(
                "LOCK",
                "/cal/ev.ics",
                headers={**alice_hdr, "Depth": "0"},
                data=_EXCLUSIVE_LOCK,
            )
            assert lock_resp.status == 200
            tok = lock_resp.headers["Lock-Token"]

            # Grant Bob write-content only (passing Alice's lock token per RFC 3744 §7.5):
            # Bob still cannot refresh Alice's lock (non-creator)
            assert (
                await client.request(
                    "ACL",
                    "/cal/ev.ics",
                    headers={**alice_hdr, "If": f"({tok})"},
                    data=_grant_bob_acl("write-content"),
                )
            ).status == 200
            bob_ref = await client.request(
                "LOCK", "/cal/ev.ics", headers={**bob_hdr, "If": f"({tok})"}
            )
            assert bob_ref.status == 403

            # Grant Bob DAV:unlock: Bob can UNLOCK Alice's lock (RFC 3744 §3.5)
            assert (
                await client.request(
                    "ACL",
                    "/cal/ev.ics",
                    headers={**alice_hdr, "If": f"({tok})"},
                    data=_grant_bob_acl("unlock"),
                )
            ).status == 200
            bob_unlock = await client.request(
                "UNLOCK", "/cal/ev.ics", headers={**bob_hdr, "Lock-Token": tok}
            )
            assert bob_unlock.status == 204
    finally:
        await p_store.close()


async def test_creator_can_unlock_without_unlock_privilege_but_not_lock_without_write() -> (
    None
):
    p_store = InMemoryPrincipalStore(principals=[_ALICE, _BOB])
    app = create_app(
        MemoryStore(),
        principal_store=p_store,
        auth=ANON_AUTH,
        owner_href=_ALICE.principal_path,
    )
    app.middlewares.append(_user_mw)
    try:
        async with TestClient(TestServer(app)) as client:
            alice_hdr = {"X-User": "alice"}
            bob_hdr = {"X-User": "bob"}
            assert (
                await client.request("MKCALENDAR", "/cal/", headers=alice_hdr)
            ).status == 201
            assert (
                await client.put(
                    "/cal/ev.ics", headers={**alice_hdr, **_ICS_HEADERS}, data=_ICS
                )
            ).status == 201
            # Grant Bob write-content (NOT unlock) on /cal/ev.ics.
            assert (
                await client.request(
                    "ACL",
                    "/cal/ev.ics",
                    headers=alice_hdr,
                    data=_grant_bob_acl("write-content"),
                )
            ).status == 200

            # Bob holds write-content (NOT unlock): can LOCK and can still UNLOCK own lock (§3.5)
            bob_lock = await client.request(
                "LOCK",
                "/cal/ev.ics",
                headers={**bob_hdr, "Depth": "0"},
                data=_EXCLUSIVE_LOCK,
            )
            assert bob_lock.status == 200
            tok = bob_lock.headers["Lock-Token"]

            # Direct ACL on locked /cal/ev.ics without Bob's token fails 423 (RFC 3744 §7.5).
            assert (
                await client.request(
                    "ACL",
                    "/cal/ev.ics",
                    headers=alice_hdr,
                    data=_grant_bob_acl("read"),
                )
            ).status == 423

            # Bob can STILL UNLOCK his own lock without DAV:unlock (§3.5)
            assert (
                await client.request(
                    "UNLOCK", "/cal/ev.ics", headers={**bob_hdr, "Lock-Token": tok}
                )
            ).status == 204

            # After revoking Bob's write-content, Bob cannot LOCK again.
            assert (
                await client.request(
                    "ACL",
                    "/cal/ev.ics",
                    headers=alice_hdr,
                    data=_grant_bob_acl("read"),
                )
            ).status == 200
            assert (
                await client.request(
                    "LOCK",
                    "/cal/ev.ics",
                    headers={**bob_hdr, "Depth": "0"},
                    data=_EXCLUSIVE_LOCK,
                )
            ).status == 403
    finally:
        await p_store.close()


async def test_lock_refresh_percent_encoded_tag_and_userinfo_rejected() -> None:
    app = create_app(MemoryStore(), default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        assert (
            await client.put("/cal/my%20event.ics", data=_ICS, headers=_ICS_HEADERS)
        ).status == 201

        lock_resp = await client.request(
            "LOCK",
            "/cal/my%20event.ics",
            headers={"Depth": "0"},
            data=_EXCLUSIVE_LOCK,
        )
        assert lock_resp.status == 200
        tok = lock_resp.headers["Lock-Token"]

        rel_ref = await client.request(
            "LOCK",
            "/cal/my%20event.ics",
            headers={"If": f"</cal/my%20event.ics> ({tok})"},
        )
        assert rel_ref.status == 200

        abs_url = str(client.make_url("/cal/my%20event.ics"))
        abs_ref = await client.request(
            "LOCK",
            "/cal/my%20event.ics",
            headers={"If": f"<{abs_url}> ({tok})"},
        )
        assert abs_ref.status == 200

        host_port = f"{client.server.host}:{client.server.port}"
        userinfo_ref = await client.request(
            "LOCK",
            "/cal/my%20event.ics",
            headers={"If": f"<http://evil:pw@{host_port}/cal/my%20event.ics> ({tok})"},
        )
        assert userinfo_ref.status == 412


async def test_anonymous_lock_refresh_denied_and_authz_precedes_token_lookup() -> None:
    p_store = InMemoryPrincipalStore(principals=[_ALICE, _BOB])
    app = create_app(
        MemoryStore(),
        principal_store=p_store,
        auth=ANON_AUTH,
        owner_href=_ALICE.principal_path,
    )
    app.middlewares.append(_user_mw)
    try:
        async with TestClient(TestServer(app)) as client:
            alice_hdr = {"X-User": "alice"}
            bob_hdr = {"X-User": "bob"}
            assert (
                await client.request("MKCALENDAR", "/cal/", headers=alice_hdr)
            ).status == 201
            assert (
                await client.put(
                    "/cal/ev.ics", headers={**alice_hdr, **_ICS_HEADERS}, data=_ICS
                )
            ).status == 201

            # Bob without write-content gets 403 even on a bogus token (no token oracle)
            bogus_ref = await client.request(
                "LOCK",
                "/cal/ev.ics",
                headers={
                    **bob_hdr,
                    "If": "(<urn:uuid:99999999-9999-9999-9999-999999999999>)",
                },
            )
            assert bogus_ref.status == 403

            # Grant DAV:all write-content so an anonymous caller can create a lock
            anon_acl = (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<D:acl xmlns:D="DAV:">'
                b"<D:ace><D:principal><D:all/></D:principal>"
                b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
                b"</D:acl>"
            )
            assert (
                await client.request(
                    "ACL", "/cal/ev.ics", headers=alice_hdr, data=anon_acl
                )
            ).status == 200
            anon_lock = await client.request(
                "LOCK", "/cal/ev.ics", headers={"Depth": "0"}, data=_EXCLUSIVE_LOCK
            )
            assert anon_lock.status == 200
            tok = anon_lock.headers["Lock-Token"]

            # Authenticated non-creator Bob MUST NOT refresh the anonymous lock (§6.4)
            bob_ref = await client.request(
                "LOCK", "/cal/ev.ics", headers={**bob_hdr, "If": f"({tok})"}
            )
            assert bob_ref.status == 403
    finally:
        await p_store.close()


def _ics_with_uid(uid: str) -> bytes:
    return (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        f"BEGIN:VEVENT\r\nUID:{uid}\r\nDTSTART:20260715T100000Z\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    ).encode()


_SHARED_LOCK = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:lockinfo xmlns:D="DAV:">'
    b"<D:lockscope><D:shared/></D:lockscope>"
    b"<D:locktype><D:write/></D:locktype>"
    b"</D:lockinfo>"
)

_DEAD_PATCH = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:example:spec">'
    b"<D:set><D:prop><X:note>val</X:note></D:prop></D:set>"
    b"</D:propertyupdate>"
)


def _error_hrefs(body: bytes, condition: str) -> list[str]:
    root = ET.fromstring(body)
    return [
        el.text
        for el in root.findall(f"{qname(DAV, condition)}/{qname(DAV, 'href')}")
        if el.text is not None
    ]


def _has_error_condition(body: bytes, condition: str) -> bool:
    root = ET.fromstring(body)
    return root.find(qname(DAV, condition)) is not None


async def test_non_creator_with_write_content_rejected_and_nested_shared_locks() -> (
    None
):
    p_store = InMemoryPrincipalStore(principals=[_ALICE, _BOB])
    app = create_app(
        MemoryStore(),
        principal_store=p_store,
        auth=ANON_AUTH,
        owner_href=_ALICE.principal_path,
    )
    app.middlewares.append(_user_mw)
    try:
        async with TestClient(TestServer(app)) as client:
            alice_hdr = {"X-User": "alice"}
            bob_hdr = {"X-User": "bob"}
            assert (
                await client.request("MKCALENDAR", "/cal/", headers=alice_hdr)
            ).status == 201
            assert (
                await client.put(
                    "/cal/ev.ics", headers={**alice_hdr, **_ICS_HEADERS}, data=_ICS
                )
            ).status == 201
            assert (
                await client.request(
                    "ACL",
                    "/cal/ev.ics",
                    headers=alice_hdr,
                    data=_grant_bob_acl("write-content"),
                )
            ).status == 200

            # Exclusive lock held by Alice: Bob holds write-content yet cannot use Alice's token
            ex_lock = await client.request(
                "LOCK",
                "/cal/ev.ics",
                headers={**alice_hdr, "Depth": "0"},
                data=_EXCLUSIVE_LOCK,
            )
            assert ex_lock.status == 200
            ex_tok = ex_lock.headers["Lock-Token"]
            bob_put = await client.put(
                "/cal/ev.ics",
                headers={**bob_hdr, **_ICS_HEADERS, "If": f"({ex_tok})"},
                data=_ICS,
            )
            assert bob_put.status == 403
            assert (
                await client.request(
                    "UNLOCK", "/cal/ev.ics", headers={**alice_hdr, "Lock-Token": ex_tok}
                )
            ).status == 204

            # Nested shared locks: Alice infinity on /cal/, Bob depth:0 on /cal/ev.ics
            a_col = await client.request(
                "LOCK",
                "/cal/",
                headers={**alice_hdr, "Depth": "infinity"},
                data=_SHARED_LOCK,
            )
            b_child = await client.request(
                "LOCK",
                "/cal/ev.ics",
                headers={**bob_hdr, "Depth": "0"},
                data=_SHARED_LOCK,
            )
            assert a_col.status == 200 and b_child.status == 200
            a_tok = a_col.headers["Lock-Token"]
            b_tok = b_child.headers["Lock-Token"]

            # Bob submitting only his Depth:0 child token still misses /cal/ lock (423)
            miss_col = await client.put(
                "/cal/ev.ics",
                headers={**bob_hdr, **_ICS_HEADERS, "If": f"({b_tok})"},
                data=_ICS,
            )
            assert miss_col.status == 423
            assert _error_hrefs(await miss_col.read(), "lock-token-submitted") == [
                "/cal/"
            ]

            # Bob submitting Alice's collection token fails non-creator check (403)
            wrong_creator = await client.put(
                "/cal/ev.ics",
                headers={**bob_hdr, **_ICS_HEADERS, "If": f"({a_tok}) ({b_tok})"},
                data=_ICS,
            )
            assert wrong_creator.status == 403
    finally:
        await p_store.close()


async def test_if_header_foreign_tag_acl_and_ancestor_oracle_blocked() -> None:
    p_store = InMemoryPrincipalStore(principals=[_ALICE, _BOB])
    app = create_app(
        MemoryStore(),
        principal_store=p_store,
        auth=ANON_AUTH,
        owner_href=_ALICE.principal_path,
    )
    app.middlewares.append(_user_mw)
    try:
        async with TestClient(TestServer(app)) as client:
            alice_hdr = {"X-User": "alice"}
            bob_hdr = {"X-User": "bob"}
            assert (
                await client.request("MKCALENDAR", "/cal/", headers=alice_hdr)
            ).status == 201
            put_res = await client.put(
                "/cal/ev.ics", headers={**alice_hdr, **_ICS_HEADERS}, data=_ICS
            )
            assert put_res.status == 201
            etag = put_res.headers["ETag"]
            assert (
                await client.put(
                    "/cal/secret.ics",
                    headers={**alice_hdr, **_ICS_HEADERS},
                    data=_ics_with_uid("sec-1"),
                )
            ).status == 201
            assert (
                await client.request(
                    "ACL",
                    "/cal/ev.ics",
                    headers=alice_hdr,
                    data=_grant_bob_acl("read"),
                )
            ).status == 200
            assert (
                await client.request(
                    "ACL",
                    "/cal/",
                    headers=alice_hdr,
                    data=_grant_bob_acl("write-properties"),
                )
            ).status == 200
            root_lock = await client.request(
                "LOCK", "/", headers={**alice_hdr, "Depth": "0"}, data=_EXCLUSIVE_LOCK
            )
            col_lock = await client.request(
                "LOCK",
                "/cal/",
                headers={**alice_hdr, "Depth": "0"},
                data=_EXCLUSIVE_LOCK,
            )
            assert root_lock.status == 200 and col_lock.status == 200

            # Bob cannot probe /cal/secret.ics via foreign Resource-Tag on GET
            probe = await client.get(
                "/cal/ev.ics",
                headers={**bob_hdr, "If": f"</cal/secret.ics> ([{etag}])"},
            )
            assert probe.status == 403
            assert _has_error_condition(await probe.read(), "need-privileges")

            # Bob with write-properties on /cal/ (no read on /) cannot probe / via PROPPATCH
            col_probe = await client.request(
                "PROPPATCH",
                "/cal/",
                headers={**bob_hdr, "If": f"</> ({root_lock.headers['Lock-Token']})"},
                data=_DEAD_PATCH,
            )
            assert col_probe.status == 403
            assert _has_error_condition(await col_probe.read(), "need-privileges")

            # Bob with write-content on /cal/ev.ics (no read on /cal/) cannot probe /cal/ via PUT
            assert (
                await client.request(
                    "ACL",
                    "/cal/ev.ics",
                    headers=alice_hdr,
                    data=_grant_bob_acl("write-content"),
                )
            ).status == 200
            put_probe = await client.put(
                "/cal/ev.ics",
                headers={
                    **bob_hdr,
                    **_ICS_HEADERS,
                    "If": f"</cal/> ({col_lock.headers['Lock-Token']})",
                },
                data=_ICS,
            )
            assert put_probe.status == 403
            assert _has_error_condition(await put_probe.read(), "need-privileges")
    finally:
        await p_store.close()


async def test_if_header_percent_encoding_double_encoded_tag_and_bounds() -> None:
    app = create_app(MemoryStore(), default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        put_res = await client.put(
            "/cal/my%20event.ics", data=_ICS, headers=_ICS_HEADERS
        )
        assert put_res.status == 201
        etag = put_res.headers["ETag"]
        put_dbl = await client.put(
            "/cal/a%2520b.ics", data=_ics_with_uid("dbl-1"), headers=_ICS_HEADERS
        )
        assert put_dbl.status == 201
        dbl_lock = await client.request(
            "LOCK", "/cal/a%2520b.ics", headers={"Depth": "0"}, data=_EXCLUSIVE_LOCK
        )
        assert dbl_lock.status == 200
        dbl_tok = dbl_lock.headers["Lock-Token"]

        assert (
            await client.get(
                "/cal/my%20event.ics",
                headers={"If": f"</cal/my%20event.ics> ([{etag}])"},
            )
        ).status == 200
        assert (
            await client.get(
                "/cal/my%20event.ics",
                headers={"If": '</cal/my%20event.ics> (["wrong"])'},
            )
        ).status == 412
        assert (
            await client.delete(
                "/cal/a%2520b.ics",
                headers={"If": f"</cal/a%2520b.ics> ({dbl_tok})"},
            )
        ).status == 204
        assert (
            await client.get(
                "/cal/my%20event.ics",
                headers={"If": f"<http://other.example/cal/my%20event.ics> ([{etag}])"},
            )
        ).status == 400
        assert (
            await client.get(
                "/cal/my%20event.ics",
                headers={"If": '</a"b> (<urn:uuid:1>)'},
            )
        ).status == 400
        too_many = " ".join(f'</cal/t{i}.ics> (["e"])' for i in range(33))
        assert (
            await client.get("/cal/my%20event.ics", headers={"If": too_many})
        ).status == 400


async def test_delete_collection_respects_root_and_descendant_locks() -> None:
    app = create_app(MemoryStore(), default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        assert (
            await client.put("/cal/ev.ics", data=_ICS, headers=_ICS_HEADERS)
        ).status == 201

        root_lock = await client.request(
            "LOCK", "/", headers={"Depth": "0"}, data=_EXCLUSIVE_LOCK
        )
        child_lock = await client.request(
            "LOCK", "/cal/ev.ics", headers={"Depth": "0"}, data=_EXCLUSIVE_LOCK
        )
        assert root_lock.status == 200 and child_lock.status == 200
        root_tok = root_lock.headers["Lock-Token"]
        child_tok = child_lock.headers["Lock-Token"]

        blocked = await client.delete("/cal/")
        assert blocked.status == 423
        assert _error_hrefs(await blocked.read(), "lock-token-submitted") == [
            "/",
            "/cal/ev.ics",
        ]

        miss_root = await client.delete(
            "/cal/", headers={"If": f"</cal/ev.ics> ({child_tok})"}
        )
        assert miss_root.status == 423
        assert _error_hrefs(await miss_root.read(), "lock-token-submitted") == ["/"]

        assert (
            await client.delete(
                "/cal/",
                headers={"If": f"</> ({root_tok}) </cal/ev.ics> ({child_tok})"},
            )
        ).status == 204
        assert (
            await client.request(
                "UNLOCK", "/cal/ev.ics", headers={"Lock-Token": child_tok}
            )
        ).status == 409


async def test_delete_unmapped_and_collection_proppatch_respect_locks() -> None:
    app = create_app(MemoryStore(), default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        col_lock = await client.request(
            "LOCK", "/cal/", headers={"Depth": "0"}, data=_EXCLUSIVE_LOCK
        )
        assert col_lock.status == 200
        col_tok = col_lock.headers["Lock-Token"]

        assert (await client.delete("/cal/missing.ics")).status == 423
        assert (
            await client.delete("/cal/missing.ics", headers={"If-Match": '"stale"'})
        ).status == 423
        assert (
            await client.delete(
                "/cal/missing.ics", headers={"If": f"</cal/> ({col_tok})"}
            )
        ).status == 404
        assert (
            await client.request("PROPPATCH", "/cal/", data=_DEAD_PATCH)
        ).status == 423
        assert (
            await client.request(
                "PROPPATCH", "/cal/", headers={"If": f"({col_tok})"}, data=_DEAD_PATCH
            )
        ).status == 207


async def test_lock_conflict_order_and_if_header_behavior() -> None:
    app = create_app(MemoryStore(), default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        assert (
            await client.put("/cal/ev.ics", data=_ICS, headers=_ICS_HEADERS)
        ).status == 201
        col_lock = await client.request(
            "LOCK", "/cal/", headers={"Depth": "0"}, data=_EXCLUSIVE_LOCK
        )
        child_lock = await client.request(
            "LOCK", "/cal/ev.ics", headers={"Depth": "0"}, data=_EXCLUSIVE_LOCK
        )
        assert col_lock.status == 200 and child_lock.status == 200

        # LOCK Depth:infinity hitting both direct /cal/ and descendant /cal/ev.ics
        # deterministically reports the direct /cal/ conflict as 423
        conflict = await client.request(
            "LOCK", "/cal/", headers={"Depth": "infinity"}, data=_EXCLUSIVE_LOCK
        )
        assert conflict.status == 423
        assert _error_hrefs(await conflict.read(), "no-conflicting-lock") == ["/cal/"]

        # LOCK create rejects false If with 412; refresh keeps lock-token-matches-request-uri
        bad_create = await client.request(
            "LOCK",
            "/cal/ev.ics",
            headers={"Depth": "0", "If": '(["wrong"])'},
            data=_EXCLUSIVE_LOCK,
        )
        assert bad_create.status == 412
        bad_ref = await client.request(
            "LOCK",
            "/cal/ev.ics",
            headers={"If": "(<urn:uuid:99999999-9999-9999-9999-999999999999>)"},
        )
        assert bad_ref.status == 412
        assert _has_error_condition(
            await bad_ref.read(), "lock-token-matches-request-uri"
        )


async def test_copymove_lock_enforcement_and_no_uid_oracle() -> None:
    app = create_app(MemoryStore(), default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        assert (await client.request("MKCALENDAR", "/cal2/")).status == 201
        assert (
            await client.put(
                "/cal/a.ics", data=_ics_with_uid("uid-a"), headers=_ICS_HEADERS
            )
        ).status == 201
        assert (
            await client.put(
                "/cal2/dup.ics", data=_ics_with_uid("uid-a"), headers=_ICS_HEADERS
            )
        ).status == 201
        assert (
            await client.put(
                "/cal2/dst.ics", data=_ics_with_uid("uid-dst"), headers=_ICS_HEADERS
            )
        ).status == 201

        dst_lock = await client.request(
            "LOCK", "/cal2/dst.ics", headers={"Depth": "0"}, data=_EXCLUSIVE_LOCK
        )
        col2_lock = await client.request(
            "LOCK", "/cal2/", headers={"Depth": "0"}, data=_EXCLUSIVE_LOCK
        )
        assert dst_lock.status == 200 and col2_lock.status == 200
        dst_tok = dst_lock.headers["Lock-Token"]
        col2_tok = col2_lock.headers["Lock-Token"]

        # COPY new member into locked /cal2/ returns 423 before revealing no-uid-conflict
        copy_new = await client.request(
            "COPY", "/cal/a.ics", headers={"Destination": "/cal2/new.ics"}
        )
        assert copy_new.status == 423

        # MOVE overwriting locked destination requires src + dst + col2 tokens,
        # drops source lock, and preserves destination lock
        assert (
            await client.request(
                "PUT",
                "/cal/b.ics",
                data=_ics_with_uid("uid-dst"),
                headers=_ICS_HEADERS,
            )
        ).status == 201
        b_lock = await client.request(
            "LOCK", "/cal/b.ics", headers={"Depth": "0"}, data=_EXCLUSIVE_LOCK
        )
        assert b_lock.status == 200
        b_tok = b_lock.headers["Lock-Token"]
        move_ok = await client.request(
            "MOVE",
            "/cal/b.ics",
            headers={
                "Destination": "/cal2/dst.ics",
                "If": f"</cal/b.ics> ({b_tok}) </cal2/dst.ics> ({dst_tok}) </cal2/> ({col2_tok})",
            },
        )
        assert move_ok.status == 204
        assert (
            await client.request("UNLOCK", "/cal/b.ics", headers={"Lock-Token": b_tok})
        ).status == 409
        assert (
            await client.put(
                "/cal2/dst.ics", data=_ics_with_uid("uid-dst"), headers=_ICS_HEADERS
            )
        ).status == 423
        assert (
            await client.put(
                "/cal2/dst.ics",
                headers={**_ICS_HEADERS, "If": f"({dst_tok})"},
                data=_ics_with_uid("uid-dst"),
            )
        ).status == 204


async def test_mkcol_and_mkcalendar_if_header_and_root_lock() -> None:
    app = create_app(MemoryStore(), default_user="user")
    async with TestClient(TestServer(app)) as client:
        for path in (
            "/",
            "/principals/alice/",
            "/.well-known/caldav",
            "/cal/sub",
            "/new/",
        ):
            assert (
                await client.request("MKCOL", path, headers={"If": "(bad)"})
            ).status == 400
            assert (
                await client.request("MKCOL", path, headers={"If": '(["wrong"])'})
            ).status == 412

        root_lock = await client.request(
            "LOCK", "/", headers={"Depth": "0"}, data=_EXCLUSIVE_LOCK
        )
        assert root_lock.status == 200
        root_tok = root_lock.headers["Lock-Token"]

        assert (await client.request("MKCOL", "/ord/")).status == 423
        assert (await client.request("MKCALENDAR", "/cal/")).status == 423
        assert (
            await client.request("MKCOL", "/ord/", headers={"If": f"</> ({root_tok})"})
        ).status == 201
        assert (
            await client.request(
                "MKCALENDAR", "/cal/", headers={"If": f"</> ({root_tok})"}
            )
        ).status == 201


async def test_if_header_on_nested_collection_and_resource() -> None:
    """If headers validate lock tokens, sync tokens, ETags, and ACL hrefs on nested paths."""
    store = MemoryStore()
    p_store = InMemoryPrincipalStore(
        principals=[
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/calendars/alice/",
                email="mailto:alice@example.com",
            ),
            PrincipalInfo(
                user_id="bob",
                principal_path="/principals/bob/",
                calendar_home_path="/calendars/bob/",
                email="mailto:bob@example.com",
            ),
        ]
    )
    app = create_app(
        store,
        principal_store=p_store,
        default_user="alice",
        owner_href="/principals/alice/",
    )
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCOL", "/calendars/")).status == 201
        assert (await client.request("MKCOL", "/calendars/alice/")).status == 201
        assert (
            await client.request("MKCALENDAR", "/calendars/alice/work/")
        ).status == 201
        put_resp = await client.put(
            "/calendars/alice/work/ev.ics", data=_ICS, headers=_ICS_HEADERS
        )
        assert put_resp.status == 201
        etag = put_resp.headers["ETag"]
        sync_tok = await store.get_sync_token(
            CollectionPath(path="/calendars/alice/work")
        )
        assert sync_tok is not None
        lock_resp = await client.request(
            "LOCK",
            "/calendars/alice/work/",
            headers={"Depth": "infinity"},
            data=_EXCLUSIVE_LOCK,
        )
        assert lock_resp.status == 200
        tok = lock_resp.headers["Lock-Token"]

        assert (
            await client.get(
                "/calendars/alice/work/ev.ics",
                headers={
                    "If": f"</calendars/alice/work/> (<{sync_tok}>) </calendars/alice/work/ev.ics> ([{etag}])"
                },
            )
        ).status == 200
        assert (
            await client.put(
                "/calendars/alice/work/ev2.ics",
                data=_ICS.replace(b"lock-unit-1", b"lock-unit-2"),
                headers={"If": f"</calendars/alice/work/> ({tok})", **_ICS_HEADERS},
            )
        ).status == 201
        assert (
            await client.delete(
                "/calendars/alice/work/ev.ics",
                headers={"If": f"</calendars/alice/work/> ({tok})"},
            )
        ).status == 204

        bob_app = create_app(
            store,
            principal_store=p_store,
            default_user="bob",
            owner_href="/principals/alice/",
        )
        await store.create_collection(
            "/calendars/alice/secret", kind=CollectionKind.CALENDAR
        )
        await store.set_acl(
            "/calendars/alice/work/ev2.ics",
            serialize_acl(
                [
                    AccessControlEntry(
                        principal_href="/principals/bob/",
                        grant=(PropertyTag(DAV, DavPrivilege.READ),),
                    )
                ]
            ),
        )
        async with TestClient(TestServer(bob_app)) as bob:
            for suffix in ("/", ""):
                secret_resp = await bob.get(
                    "/calendars/alice/work/ev2.ics",
                    headers={
                        "If": f"</calendars/alice/secret{suffix}> (<urn:uuid:missing>)"
                    },
                )
                missing_resp = await bob.get(
                    "/calendars/alice/work/ev2.ics",
                    headers={
                        "If": f"</calendars/alice/missing{suffix}> (<urn:uuid:missing>)"
                    },
                )
                assert secret_resp.status == missing_resp.status == 403
                assert (
                    ET.fromstring(await secret_resp.read()).findtext(
                        f".//{qname(DAV, 'href')}"
                    )
                    == f"/calendars/alice/secret{suffix}"
                )
                assert (
                    ET.fromstring(await missing_resp.read()).findtext(
                        f".//{qname(DAV, 'href')}"
                    )
                    == f"/calendars/alice/missing{suffix}"
                )


async def test_lock_and_unlock_hold_write_transaction() -> None:
    """LOCK create/refresh and UNLOCK execute checks and mutations in a write transaction."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (
            await client.put("/work/ev.ics", data=_ICS, headers=_ICS_HEADERS)
        ).status == 201

        events: list[tuple[str, bool]] = []
        orig_get_lock = store.get_lock
        orig_create_lock = store.create_lock
        orig_refresh_lock = store.refresh_lock
        orig_delete_lock = store.delete_lock

        def _record(name: str) -> None:
            events.append(
                (name, store.in_transaction() and not store.in_read_only_transaction())
            )

        async def _wrap_get_lock(token: str) -> object:
            _record("get_lock")
            return await orig_get_lock(token)

        async def _wrap_create_lock(lock: NewLock) -> object:
            _record("create_lock")
            return await orig_create_lock(lock)

        async def _wrap_refresh_lock(
            token: str, target: str, timeout: int | None
        ) -> object:
            _record("refresh_lock")
            return await orig_refresh_lock(token, target, timeout)

        async def _wrap_delete_lock(token: str, target: str) -> object:
            _record("delete_lock")
            return await orig_delete_lock(token, target)

        with (
            patch.object(store, "get_lock", side_effect=_wrap_get_lock),
            patch.object(store, "create_lock", side_effect=_wrap_create_lock),
            patch.object(store, "refresh_lock", side_effect=_wrap_refresh_lock),
            patch.object(store, "delete_lock", side_effect=_wrap_delete_lock),
        ):
            lock_resp = await client.request(
                "LOCK", "/work/ev.ics", data=_EXCLUSIVE_LOCK
            )
            assert lock_resp.status == 200
            token = lock_resp.headers["Lock-Token"].strip("<>")

            refresh_resp = await client.request(
                "LOCK", "/work/ev.ics", headers={"If": f"(<{token}>)"}
            )
            assert refresh_resp.status == 200

            unlock_resp = await client.request(
                "UNLOCK", "/work/ev.ics", headers={"Lock-Token": f"<{token}>"}
            )
            assert unlock_resp.status == 204

    assert events == [
        ("create_lock", True),
        ("get_lock", True),
        ("refresh_lock", True),
        # Pre-lock read verifies caller privilege before probing for unexpected body bytes.
        ("get_lock", False),
        ("get_lock", True),
        ("delete_lock", True),
    ]


_BOB_ONLY_ACL = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:acl xmlns:D="DAV:">'
    b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
    b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
    b"</D:acl>"
)


async def test_lock_depth_infinity_descendant_acl_denied_returns_207() -> None:
    """LOCK Depth: infinity returns 207 (403 need-privileges + 424) before 400/423 (RFC 4918 §8.1, §9.10.3)."""
    p_store = InMemoryPrincipalStore(principals=[_ALICE, _BOB])
    app = create_app(
        MemoryStore(),
        principal_store=p_store,
        auth=ANON_AUTH,
        owner_href=_ALICE.principal_path,
    )
    app.middlewares.append(_user_mw)
    try:
        async with TestClient(TestServer(app)) as client:
            alice_hdr = {"X-User": "alice"}
            bob_hdr = {"X-User": "bob"}
            assert (
                await client.request("MKCALENDAR", "/cal/", headers=alice_hdr)
            ).status == 201
            assert (
                await client.put(
                    "/cal/locked.ics", headers={**alice_hdr, **_ICS_HEADERS}, data=_ICS
                )
            ).status == 201
            assert (
                await client.put(
                    "/cal/denied.ics",
                    headers={**alice_hdr, **_ICS_HEADERS},
                    data=_ics_with_uid("denied-1"),
                )
            ).status == 201
            assert (
                await client.request(
                    "ACL",
                    "/cal/locked.ics",
                    headers=alice_hdr,
                    data=_grant_bob_acl("write-content"),
                )
            ).status == 200
            assert (
                await client.request(
                    "LOCK",
                    "/cal/locked.ics",
                    headers={**bob_hdr, "Depth": "0"},
                    data=_EXCLUSIVE_LOCK,
                )
            ).status == 200
            assert (
                await client.request(
                    "ACL", "/cal/denied.ics", headers=alice_hdr, data=_BOB_ONLY_ACL
                )
            ).status == 200

            # Malformed XML body must still return 207/403 (not 400 or 423) per RFC 4918 §8.1.
            resp = await client.request(
                "LOCK",
                "/cal/",
                headers={
                    **alice_hdr,
                    "Depth": "infinity",
                    "Content-Type": "application/xml",
                },
                data=b"<broken",
            )
            assert resp.status == 207
            assert resp.headers["Cache-Control"] == "no-cache"
            entries = {
                el.findtext(qname(DAV, "href")): el
                for el in ET.fromstring(await resp.read()).findall(
                    qname(DAV, "response")
                )
            }
            assert set(entries) == {"/cal/denied.ics", "/cal/"}
            denied_el = entries["/cal/denied.ics"]
            assert denied_el.findtext(qname(DAV, "status")) == "HTTP/1.1 403 Forbidden"
            assert (
                denied_el.findtext(
                    f".//{qname(DAV, 'need-privileges')}/{qname(DAV, 'resource')}/{qname(DAV, 'href')}"
                )
                == "/cal/denied.ics"
            )
            assert (
                denied_el.find(
                    f".//{qname(DAV, 'need-privileges')}/{qname(DAV, 'resource')}/{qname(DAV, 'privilege')}/{qname(DAV, 'write-content')}"
                )
                is not None
            )
            assert (
                entries["/cal/"].findtext(qname(DAV, "status"))
                == "HTTP/1.1 424 Failed Dependency"
            )

            pf = await client.request(
                "PROPFIND",
                "/cal/",
                headers={**alice_hdr, "Depth": "0"},
                data=_LOCK_PROPFIND,
            )
            assert pf.status == 207
            assert (
                ET.fromstring(await pf.read()).findall(f".//{qname(DAV, 'activelock')}")
                == []
            )
            assert (
                await client.request(
                    "LOCK",
                    "/cal/",
                    headers={**alice_hdr, "Depth": "0"},
                    data=_EXCLUSIVE_LOCK,
                )
            ).status == 200
    finally:
        await p_store.close()


async def test_lock_root_depth_infinity_principal_acl_denied_returns_207() -> None:
    """LOCK / Depth: infinity enforces DAV:write-content on /principals/* too."""
    p_store = InMemoryPrincipalStore(principals=[_ALICE, _BOB])
    app = create_app(
        MemoryStore(),
        principal_store=p_store,
        auth=ANON_AUTH,
        owner_href=_ALICE.principal_path,
    )
    app.middlewares.append(_user_mw)
    try:
        async with TestClient(TestServer(app)) as client:
            alice_hdr = {"X-User": "alice"}
            assert (
                await client.request(
                    "ACL", "/principals/bob/", headers=alice_hdr, data=_BOB_ONLY_ACL
                )
            ).status == 200
            resp = await client.request(
                "LOCK",
                "/",
                headers={**alice_hdr, "Depth": "infinity"},
                data=_EXCLUSIVE_LOCK,
            )
            assert resp.status == 207
            assert resp.headers["Cache-Control"] == "no-cache"
            entries = {
                el.findtext(qname(DAV, "href")): el
                for el in ET.fromstring(await resp.read()).findall(
                    qname(DAV, "response")
                )
            }
            assert set(entries) == {"/principals/bob/", "/"}
            denied_el = entries["/principals/bob/"]
            assert denied_el.findtext(qname(DAV, "status")) == "HTTP/1.1 403 Forbidden"
            assert (
                denied_el.findtext(
                    f".//{qname(DAV, 'need-privileges')}/{qname(DAV, 'resource')}/{qname(DAV, 'href')}"
                )
                == "/principals/bob/"
            )
            assert (
                denied_el.find(
                    f".//{qname(DAV, 'need-privileges')}/{qname(DAV, 'resource')}/{qname(DAV, 'privilege')}/{qname(DAV, 'write-content')}"
                )
                is not None
            )
            assert (
                entries["/"].findtext(qname(DAV, "status"))
                == "HTTP/1.1 424 Failed Dependency"
            )
            pf = await client.request(
                "PROPFIND",
                "/",
                headers={**alice_hdr, "Depth": "0"},
                data=_LOCK_PROPFIND,
            )
            assert pf.status == 207
            assert (
                ET.fromstring(await pf.read()).findall(f".//{qname(DAV, 'activelock')}")
                == []
            )
    finally:
        await p_store.close()
