"""Unit tests for WebDAV Level 2 LockHandler, routes, ACLs, and PROPFIND integration."""

import xml.etree.ElementTree as ET

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from aiohttp.typedefs import Handler

from icaldav.server.access import USER_REQUEST_KEY
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalInfo
from icaldav.xml.namespaces import DAV, qname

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
        assert (await client.put("/cal/ev.ics", data=_ICS)).status == 201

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
        assert (await client.put("/cal/ev.ics", data=_ICS)).status == 201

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
        MemoryStore(), principal_store=p_store, owner_href=_ALICE.principal_path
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
                await client.put("/cal/ev.ics", headers=alice_hdr, data=_ICS)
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

            # Grant Bob write-content only: Bob still cannot refresh Alice's lock (non-creator)
            assert (
                await client.request(
                    "ACL",
                    "/cal/ev.ics",
                    headers=alice_hdr,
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
                    headers=alice_hdr,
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
        MemoryStore(), principal_store=p_store, owner_href=_ALICE.principal_path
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
                await client.put("/cal/ev.ics", headers=alice_hdr, data=_ICS)
            ).status == 201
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

            # Revoke Bob's write-content: Bob cannot refresh without write-content (§6.4)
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
                    "LOCK", "/cal/ev.ics", headers={**bob_hdr, "If": f"({tok})"}
                )
            ).status == 403

            # Bob can STILL UNLOCK his own lock without DAV:unlock or write-content (§3.5)
            assert (
                await client.request(
                    "UNLOCK", "/cal/ev.ics", headers={**bob_hdr, "Lock-Token": tok}
                )
            ).status == 204
    finally:
        await p_store.close()


async def test_lock_refresh_percent_encoded_tag_and_userinfo_rejected() -> None:
    app = create_app(MemoryStore(), default_user="user")
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/cal/")).status == 201
        assert (await client.put("/cal/my%20event.ics", data=_ICS)).status == 201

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
        MemoryStore(), principal_store=p_store, owner_href=_ALICE.principal_path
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
                await client.put("/cal/ev.ics", headers=alice_hdr, data=_ICS)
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
