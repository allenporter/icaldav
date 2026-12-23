"""Integration tests for RFC 3744 §6/§7 ACL enforcement across all WebDAV/CalDAV handlers."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request
from aiohttp.typedefs import Handler

from icaldav.engine.models import PropfindQuery
from icaldav.engine.properties import evaluate_propfind
from icaldav.server.access import (
    USER_REQUEST_KEY,
    check_privileges,
    current_user,
    filter_hrefs_by_privileges,
    resolve_effective_privileges,
)
from icaldav.server.auth import HttpAuthConfig, dict_bearer_verifier
from icaldav.server.context import ServerContext
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore, PrincipalInfo
from icaldav.store.types import PropertyTag
from icaldav.xml.namespaces import DAV, DavPrivilege, DavProp, qname

_XML_HEADERS = {"Content-Type": "application/xml; charset=utf-8"}

_ALICE = PrincipalInfo(
    user_id="alice",
    principal_path="/principals/alice/",
    calendar_home_path="/",
    email="mailto:alice@example.com",
    display_name="Alice",
)
_BOB = PrincipalInfo(
    user_id="bob",
    principal_path="/principals/bob/",
    calendar_home_path="/",
    email="mailto:bob@example.com",
    display_name="Bob",
)

_ICS_PUBLIC = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:pub-1\r\nDTSTAMP:20260101T000000Z\r\n"
    b"DTSTART:20260104T100000Z\r\nDTEND:20260104T110000Z\r\n"
    b"SUMMARY:Public\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)
_ICS_SECRET = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:sec-1\r\nDTSTAMP:20260101T000000Z\r\n"
    b"DTSTART:20260104T140000Z\r\nDTEND:20260104T150000Z\r\n"
    b"SUMMARY:Secret\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)

_ALICE_AND_BOB_READ = (
    b'<D:acl xmlns:D="DAV:">'
    b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
    b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
    b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
    b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
    b"</D:acl>"
)
_ALICE_ONLY = (
    b'<D:acl xmlns:D="DAV:">'
    b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
    b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
    b"</D:acl>"
)


@web.middleware
async def _user_middleware(
    request: web.Request, handler: Handler
) -> web.StreamResponse:
    user = request.headers.get("X-Test-User")
    if user:
        request[USER_REQUEST_KEY] = user
    return await handler(request)


def _hdrs(
    user: str, *, xml: bool = False, extra: dict[str, str] | None = None
) -> dict[str, str]:
    headers: dict[str, str] = {"X-Test-User": user}
    if xml:
        headers.update(_XML_HEADERS)
    if extra:
        headers.update(extra)
    return headers


_TestClient = TestClient[web.Request, web.Application]


@asynccontextmanager
async def _multi_user_client() -> AsyncGenerator[_TestClient]:
    store = MemoryStore()
    ps = InMemoryPrincipalStore(principals=[_ALICE, _BOB])
    app = create_app(store, principal_store=ps)
    app.middlewares.append(_user_middleware)
    async with TestClient(TestServer(app)) as client:
        yield client


def _response_hrefs(body: bytes) -> set[str]:
    root = ET.fromstring(body)
    return {
        (r.findtext(qname(DAV, "href")) or "")
        for r in root.findall(qname(DAV, "response"))
    }


async def test_propfind_and_reports_filter_unauthorized_child_resources() -> None:
    """PROPFIND Depth: 1, calendar-query, calendar-multiget, sync-collection, and free-busy-query exclude denied children."""
    async with _multi_user_client() as client:
        assert (
            await client.request("MKCALENDAR", "/cal/", headers=_hdrs("alice"))
        ).status == 201
        assert (
            await client.request(
                "PUT", "/cal/public.ics", headers=_hdrs("alice"), data=_ICS_PUBLIC
            )
        ).status == 201
        assert (
            await client.request(
                "PUT", "/cal/secret.ics", headers=_hdrs("alice"), data=_ICS_SECRET
            )
        ).status == 201
        # Grant bob read on /cal/ and /cal/public.ics, but NOT /cal/secret.ics
        assert (
            await client.request(
                "ACL",
                "/cal/",
                headers=_hdrs("alice", xml=True),
                data=_ALICE_AND_BOB_READ,
            )
        ).status == 200
        assert (
            await client.request(
                "ACL",
                "/cal/public.ics",
                headers=_hdrs("alice", xml=True),
                data=_ALICE_AND_BOB_READ,
            )
        ).status == 200
        assert (
            await client.request(
                "ACL",
                "/cal/secret.ics",
                headers=_hdrs("alice", xml=True),
                data=_ALICE_ONLY,
            )
        ).status == 200

        # 1. PROPFIND Depth: 1 excludes /cal/secret.ics
        pf = await client.request(
            "PROPFIND",
            "/cal/",
            headers=_hdrs("bob", xml=True, extra={"Depth": "1"}),
            data=b'<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>',
        )
        assert pf.status == 207
        pf_hrefs = _response_hrefs(await pf.read())
        assert "/cal/public.ics" in pf_hrefs
        assert "/cal/secret.ics" not in pf_hrefs

        # 2. calendar-query excludes /cal/secret.ics
        cq = await client.request(
            "REPORT",
            "/cal/",
            headers=_hdrs("bob", xml=True, extra={"Depth": "1"}),
            data=(
                b'<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
                b"<D:prop><D:getetag/><C:calendar-data/></D:prop>"
                b'<C:filter><C:comp-filter name="VCALENDAR"/></C:filter>'
                b"</C:calendar-query>"
            ),
        )
        assert cq.status == 207
        cq_body = await cq.read()
        assert b"Public" in cq_body
        assert b"Secret" not in cq_body

        # 3. calendar-multiget on /cal/ denies /cal/secret.ics data, and REPORT / checks '/' DAV:read
        mg_body = (
            b'<C:calendar-multiget xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:">'
            b"<D:prop><D:getetag/><C:calendar-data/></D:prop>"
            b"<D:href>/cal/public.ics</D:href><D:href>/cal/secret.ics</D:href>"
            b"</C:calendar-multiget>"
        )
        mg_cal = await client.request(
            "REPORT", "/cal/", headers=_hdrs("bob", xml=True), data=mg_body
        )
        assert mg_cal.status == 207
        mg_cal_bytes = await mg_cal.read()
        assert b"Public" in mg_cal_bytes
        assert b"Secret" not in mg_cal_bytes

        mg_root = await client.request(
            "REPORT", "/", headers=_hdrs("bob", xml=True), data=mg_body
        )
        assert mg_root.status == 403

        # 4. sync-collection excludes /cal/secret.ics
        sc = await client.request(
            "REPORT",
            "/cal/",
            headers=_hdrs("bob", xml=True, extra={"Depth": "0"}),
            data=(
                b'<D:sync-collection xmlns:D="DAV:">'
                b"<D:sync-token/><D:sync-level>1</D:sync-level>"
                b"<D:prop><D:getetag/></D:prop></D:sync-collection>"
            ),
        )
        assert sc.status == 207
        sc_hrefs = _response_hrefs(await sc.read())
        assert "/cal/public.ics" in sc_hrefs
        assert "/cal/secret.ics" not in sc_hrefs

        # 5. free-busy-query includes only /cal/public.ics busy interval, excluding /cal/secret.ics
        fb = await client.request(
            "REPORT",
            "/cal/",
            headers=_hdrs("bob", xml=True, extra={"Depth": "1"}),
            data=(
                b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b'<C:time-range start="20260104T000000Z" end="20260105T000000Z"/>'
                b"</C:free-busy-query>"
            ),
        )
        assert fb.status == 200
        fb_text = await fb.text()
        assert "20260104T100000Z/20260104T110000Z" in fb_text
        assert "20260104T140000Z" not in fb_text


def _has_dav_tag(body: bytes, local: str) -> bool:
    return ET.fromstring(body).find(f".//{qname(DAV, local)}") is not None


async def test_mkcalendar_proppatch_copy_move_return_403_need_privileges() -> None:
    """MKCALENDAR, PROPPATCH, COPY, and MOVE enforce RFC 3744 Appendix B privileges with 403 <D:need-privileges>."""
    async with _multi_user_client() as client:
        assert (
            await client.request("MKCALENDAR", "/cal/", headers=_hdrs("alice"))
        ).status == 201
        assert (
            await client.request(
                "PUT", "/cal/a.ics", headers=_hdrs("alice"), data=_ICS_PUBLIC
            )
        ).status == 201
        assert (
            await client.request(
                "ACL",
                "/cal/",
                headers=_hdrs("alice", xml=True),
                data=_ALICE_AND_BOB_READ,
            )
        ).status == 200
        assert (
            await client.request(
                "ACL",
                "/cal/a.ics",
                headers=_hdrs("alice", xml=True),
                data=_ALICE_AND_BOB_READ,
            )
        ).status == 200

        # MKCALENDAR requires DAV:bind on /
        mk = await client.request("MKCALENDAR", "/bobcal/", headers=_hdrs("bob"))
        assert mk.status == 403
        assert _has_dav_tag(await mk.read(), "bind")

        # PROPPATCH requires DAV:write-properties
        pp = await client.request(
            "PROPPATCH",
            "/cal/",
            headers=_hdrs("bob", xml=True),
            data=b'<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><D:displayname>X</D:displayname></D:prop></D:set></D:propertyupdate>',
        )
        assert pp.status == 403
        assert _has_dav_tag(await pp.read(), "write-properties")

        # COPY to new target requires DAV:bind on destination collection
        cp = await client.request(
            "COPY",
            "/cal/a.ics",
            headers=_hdrs("bob", extra={"Destination": "/cal/b.ics"}),
        )
        assert cp.status == 403
        assert _has_dav_tag(await cp.read(), "bind")

        # MOVE requires DAV:unbind on source collection
        mv = await client.request(
            "MOVE",
            "/cal/a.ics",
            headers=_hdrs("bob", extra={"Destination": "/cal/b.ics"}),
        )
        assert mv.status == 403
        assert _has_dav_tag(await mv.read(), "unbind")


async def test_unknown_user_with_all_ace_and_absolute_principal_url_in_acl() -> None:
    """Unknown request['user'] fails closed with 403 (not 500) on <D:all/>, and absolute principal URLs match during evaluation."""
    async with _multi_user_client() as client:
        assert (
            await client.request("MKCALENDAR", "/cal/", headers=_hdrs("alice"))
        ).status == 201
        assert (
            await client.request(
                "PUT", "/cal/a.ics", headers=_hdrs("alice"), data=_ICS_PUBLIC
            )
        ).status == 201

        # Grant <D:all/> DAV:read -> unknown user fails closed with 403 (not 500 KeyError)
        all_read = (
            b'<D:acl xmlns:D="DAV:">'
            b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
            b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
            b"<D:ace><D:principal><D:all/></D:principal>"
            b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
            b"</D:acl>"
        )
        assert (
            await client.request(
                "ACL", "/cal/", headers=_hdrs("alice", xml=True), data=all_read
            )
        ).status == 200
        pf = await client.request(
            "PROPFIND",
            "/cal/",
            headers=_hdrs("ghost", xml=True, extra={"Depth": "0"}),
            data=b'<D:propfind xmlns:D="DAV:"><D:prop><D:displayname/></D:prop></D:propfind>',
        )
        assert pf.status == 403

        # Same-origin absolute principal URL for bob in <D:deny> must actually deny bob!
        bob_abs = str(client.make_url("/principals/bob/"))
        abs_deny_bob = (
            '<D:acl xmlns:D="DAV:">'
            f"<D:ace><D:principal><D:href>{bob_abs}</D:href></D:principal>"
            "<D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace>"
            "<D:ace><D:principal><D:all/></D:principal>"
            "<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
            "</D:acl>"
        ).encode()
        assert (
            await client.request(
                "ACL", "/cal/a.ics", headers=_hdrs("alice", xml=True), data=abs_deny_bob
            )
        ).status == 200
        assert (
            await client.request("GET", "/cal/a.ics", headers=_hdrs("bob"))
        ).status == 403
        assert (
            await client.request("GET", "/cal/a.ics", headers=_hdrs("alice"))
        ).status == 200


async def test_unauthenticated_requests_fail_closed_and_evaluate_unauthenticated_aces() -> (
    None
):
    """Unauthenticated requests fail closed by default and evaluate <D:unauthenticated/> ACEs."""
    async with _multi_user_client() as client:
        assert (
            await client.request("MKCALENDAR", "/cal/", headers=_hdrs("alice"))
        ).status == 201
        assert (
            await client.request(
                "PUT", "/cal/public.ics", headers=_hdrs("alice"), data=_ICS_PUBLIC
            )
        ).status == 201
        assert (
            await client.request(
                "PUT", "/cal/secret.ics", headers=_hdrs("alice"), data=_ICS_SECRET
            )
        ).status == 201

        # Without X-Test-User (unauthenticated), default owner-only ACL fails closed
        assert (await client.request("GET", "/cal/public.ics")).status == 403
        assert (
            await client.request("PUT", "/cal/new.ics", data=_ICS_PUBLIC)
        ).status == 403
        assert (await client.request("DELETE", "/cal/public.ics")).status == 403
        assert (await client.request("MKCALENDAR", "/anon/")).status == 403
        assert (await client.request("PROPFIND", "/cal/")).status == 403
        fb_denied = await client.request(
            "REPORT",
            "/cal/",
            headers=_XML_HEADERS,
            data=(
                b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
                b'<C:time-range start="20260104T000000Z" end="20260105T000000Z"/>'
                b"</C:free-busy-query>"
            ),
        )
        assert fb_denied.status == 404

        # Grant <D:unauthenticated/> read + read-current-user-privilege-set on /cal/ and /cal/public.ics
        unauth_read = (
            b'<D:acl xmlns:D="DAV:">'
            b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
            b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
            b"<D:ace><D:principal><D:unauthenticated/></D:principal>"
            b"<D:grant><D:privilege><D:read/></D:privilege>"
            b"<D:privilege><D:read-current-user-privilege-set/></D:privilege></D:grant></D:ace>"
            b"</D:acl>"
        )
        for target in ("/", "/cal/", "/cal/public.ics"):
            assert (
                await client.request(
                    "ACL", target, headers=_hdrs("alice", xml=True), data=unauth_read
                )
            ).status == 200

        # Unauthenticated GET succeeds on public.ics, still 403 on secret.ics
        assert (await client.request("GET", "/cal/public.ics")).status == 200
        assert (await client.request("GET", "/cal/secret.ics")).status == 403
        # Write still fails closed
        assert (
            await client.request("PUT", "/cal/public.ics", data=_ICS_PUBLIC)
        ).status == 403

        # Unauthenticated PROPFIND Depth: 1 filters out secret.ics, reports <D:unauthenticated/>
        # for current-user-principal, 404 for principal-URL, and only unauthenticated privileges
        pf = await client.request(
            "PROPFIND",
            "/cal/",
            headers={**_XML_HEADERS, "Depth": "1"},
            data=(
                b'<D:propfind xmlns:D="DAV:"><D:prop>'
                b"<D:current-user-principal/><D:principal-URL/><D:current-user-privilege-set/>"
                b"</D:prop></D:propfind>"
            ),
        )
        assert pf.status == 207
        pf_body = await pf.read()
        pf_hrefs = _response_hrefs(pf_body)
        assert "/cal/public.ics" in pf_hrefs
        assert "/cal/secret.ics" not in pf_hrefs

        root = ET.fromstring(pf_body)
        cal_resp = next(
            r
            for r in root.findall(qname(DAV, "response"))
            if r.findtext(qname(DAV, "href")) == "/cal/"
        )
        cup = cal_resp.find(f".//{qname(DAV, 'current-user-principal')}")
        assert cup is not None
        assert cup.find(qname(DAV, "unauthenticated")) is not None
        assert cup.find(qname(DAV, "href")) is None

        cups = cal_resp.find(f".//{qname(DAV, 'current-user-privilege-set')}")
        assert cups is not None
        assert cups.find(f".//{qname(DAV, 'read')}") is not None
        assert cups.find(f".//{qname(DAV, 'write')}") is None

        # principal-URL must be in a 404 propstat, never <D:unauthenticated/> or owner href
        err_propstats = [
            ps
            for ps in cal_resp.findall(qname(DAV, "propstat"))
            if "404" in (ps.findtext(qname(DAV, "status")) or "")
        ]
        assert any(
            ps.find(f".//{qname(DAV, 'principal-URL')}") is not None
            for ps in err_propstats
        )

        # Unauthenticated principal-property-search with empty criteria must NOT leak owner principal
        pps = await client.request(
            "REPORT",
            "/",
            headers=_XML_HEADERS,
            data=b'<D:principal-property-search xmlns:D="DAV:"><D:prop><D:displayname/></D:prop></D:principal-property-search>',
        )
        assert pps.status == 207
        assert _response_hrefs(await pps.read()) == set()


async def test_authenticated_unregistered_user_is_rejected_fail_closed() -> None:
    """Authenticated user_id missing from PrincipalStore is rejected fail-closed on all ACLs."""
    unauth_grant_acl = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:unauthenticated/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    all_and_auth_grant_acl = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:authenticated/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:all/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )

    async with _multi_user_client() as client:
        assert (
            await client.request("MKCALENDAR", "/cal/", headers=_hdrs("alice"))
        ).status == 201
        assert (
            await client.request(
                "PUT", "/cal/ev.ics", headers=_hdrs("alice"), data=_ICS_PUBLIC
            )
        ).status == 201

        # 1. DAV:unauthenticated grant allows anonymous, but rejects unregistered "charlie"
        assert (
            await client.request(
                "ACL",
                "/cal/ev.ics",
                headers=_hdrs("alice", xml=True),
                data=unauth_grant_acl,
            )
        ).status == 200
        assert (await client.request("GET", "/cal/ev.ics")).status == 200
        charlie_get = await client.request(
            "GET", "/cal/ev.ics", headers=_hdrs("charlie")
        )
        assert charlie_get.status == 403
        assert (
            ET.fromstring(await charlie_get.read()).find(qname(DAV, "need-privileges"))
            is not None
        )

        # 2. Even DAV:authenticated and DAV:all grants reject unregistered "charlie" (registered "bob" succeeds)
        for target in ("/cal/", "/cal/ev.ics"):
            assert (
                await client.request(
                    "ACL",
                    target,
                    headers=_hdrs("alice", xml=True),
                    data=all_and_auth_grant_acl,
                )
            ).status == 200

        assert (
            await client.request("GET", "/cal/ev.ics", headers=_hdrs("bob"))
        ).status == 200
        assert (
            await client.request("GET", "/cal/ev.ics", headers=_hdrs("charlie"))
        ).status == 403
        assert (
            await client.request(
                "PROPFIND",
                "/cal/",
                headers=_hdrs("charlie", xml=True, extra={"Depth": "0"}),
                data=b'<D:propfind xmlns:D="DAV:"><D:prop><D:displayname/></D:prop></D:propfind>',
            )
        ).status == 403
        # free-busy-query uses has_any_privilege and fails closed with 404 on collection (RFC 4791 §7.10)
        assert (
            await client.request(
                "REPORT",
                "/cal/",
                headers=_hdrs("charlie", xml=True),
                data=(
                    b'<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">'
                    b'<C:time-range start="20260104T000000Z" end="20260105T000000Z"/>'
                    b"</C:free-busy-query>"
                ),
            )
        ).status == 404


async def test_unregistered_bearer_user_rejected_with_403_and_blank_user_normalized() -> (
    None
):
    """Bearer-authenticated unregistered user gets 403; blank/whitespace request['user'] normalizes to None."""
    store = MemoryStore()
    ps = InMemoryPrincipalStore(principals=[_ALICE])
    ctx = ServerContext(store=store, principal_store=ps)

    # current_user normalizes empty/whitespace strings to None
    for raw in ("", "   "):
        req = make_mocked_request("GET", "/cal/")
        req[USER_REQUEST_KEY] = raw
        assert current_user(req) is None

    # Direct access helpers fail closed for unregistered user_id
    unreg_req = make_mocked_request("GET", "/cal/")
    unreg_req[USER_REQUEST_KEY] = "charlie"
    assert await resolve_effective_privileges(store, ps, "/cal/", "charlie") == set()
    assert (
        await filter_hrefs_by_privileges(
            unreg_req, ctx, ["/cal/"], [PropertyTag(DAV, DavPrivilege.READ)]
        )
        == set()
    )
    empty_check_resp = await check_privileges(unreg_req, ctx, [])
    assert empty_check_resp is not None
    assert empty_check_resp.status == 403

    # evaluate_propfind with blank user_id must not leak owner principal
    ms = await evaluate_propfind(
        store,
        ps,
        PropfindQuery(
            href="/",
            depth=0,
            requested_props=[PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL)],
            user_id="",
        ),
    )
    assert ms.responses[0].propstats[0].properties == {
        PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL): ""
    }

    # HTTP Bearer auth returning an unregistered user_id fails closed with 403 <D:need-privileges>
    auth = HttpAuthConfig(bearer_verifier=dict_bearer_verifier({"tok": "charlie"}))
    app = create_app(store, principal_store=ps, auth=auth)
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "PROPFIND",
            "/",
            headers={**_XML_HEADERS, "Authorization": "Bearer tok"},
            data=b'<D:propfind xmlns:D="DAV:"><D:prop><D:displayname/></D:prop></D:propfind>',
        )
        assert resp.status == 403
        assert (
            ET.fromstring(await resp.read()).find(qname(DAV, "need-privileges"))
            is not None
        )
