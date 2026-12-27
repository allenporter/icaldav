"""Integration tests for RFC 3744 §6/§7 ACL enforcement across all WebDAV/CalDAV handlers."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request
from aiohttp.typedefs import Handler

from icaldav.engine.property_specs import PROPERTY_SPECS
from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.types import PrincipalInfo
from icaldav.webdav.engine.models import (
    PropfindMode,
    PropfindQuery,
    PropfindRequest,
    SpecialPropertyValue,
)
from icaldav.webdav.engine.propfind import evaluate_webdav_propfind
from icaldav.webdav.engine.propfind_targets import PropfindDeps
from icaldav.webdav.protocol import DAV, DavPrivilege, DavProp, qname
from icaldav.webdav.server.access import (
    USER_REQUEST_KEY,
    check_privileges,
    current_user,
    filter_hrefs_by_privileges,
    resolve_effective_privileges,
)
from icaldav.webdav.server.auth import dict_bearer_verifier
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.http import DavHttpError
from icaldav.webdav.server.policy import WebDavExtensions, WebDavPolicy
from icaldav.webdav.store.types import PropertyTag

from .conftest import ANON_AUTH

_XML_HEADERS = {"Content-Type": "application/xml; charset=utf-8"}
_ICS_HEADERS = {"Content-Type": "text/calendar"}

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
    app = create_app(
        store,
        principal_store=ps,
        auth=ANON_AUTH,
        owner_href=_ALICE.principal_path,
    )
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
                "PUT",
                "/cal/public.ics",
                headers=_hdrs("alice", extra=_ICS_HEADERS),
                data=_ICS_PUBLIC,
            )
        ).status == 201
        assert (
            await client.request(
                "PUT",
                "/cal/secret.ics",
                headers=_hdrs("alice", extra=_ICS_HEADERS),
                data=_ICS_SECRET,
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
                "PUT",
                "/cal/a.ics",
                headers=_hdrs("alice", extra=_ICS_HEADERS),
                data=_ICS_PUBLIC,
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

        # MKCOL requires DAV:bind on parent collection (/ or /cal/) with Cache-Control: no-store
        mkcol_root = await client.request("MKCOL", "/bobdir/", headers=_hdrs("bob"))
        assert mkcol_root.status == 403
        assert mkcol_root.headers.get("Cache-Control") == "no-store"
        assert _has_dav_tag(await mkcol_root.read(), "bind")

        mkcol_nested = await client.request("MKCOL", "/cal/sub/", headers=_hdrs("bob"))
        assert mkcol_nested.status == 403
        assert mkcol_nested.headers.get("Cache-Control") == "no-store"
        assert _has_dav_tag(await mkcol_nested.read(), "bind")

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
                "PUT",
                "/cal/a.ics",
                headers=_hdrs("alice", extra=_ICS_HEADERS),
                data=_ICS_PUBLIC,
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
                "PUT",
                "/cal/public.ics",
                headers=_hdrs("alice", extra=_ICS_HEADERS),
                data=_ICS_PUBLIC,
            )
        ).status == 201
        assert (
            await client.request(
                "PUT",
                "/cal/secret.ics",
                headers=_hdrs("alice", extra=_ICS_HEADERS),
                data=_ICS_SECRET,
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

        # RFC 6764 §7: anonymous PROPFIND requesting current-user-principal forces 401.
        cup_pf = await client.request(
            "PROPFIND",
            "/cal/",
            headers={**_XML_HEADERS, "Depth": "0"},
            data=b'<D:propfind xmlns:D="DAV:"><D:prop><D:current-user-principal/></D:prop></D:propfind>',
        )
        assert cup_pf.status == 401
        assert cup_pf.headers.getall("WWW-Authenticate")

        # Unauthenticated PROPFIND Depth: 1 filters out secret.ics, returns 404 for
        # principal-URL, and reports only unauthenticated privileges.
        pf = await client.request(
            "PROPFIND",
            "/cal/",
            headers={**_XML_HEADERS, "Depth": "1"},
            data=(
                b'<D:propfind xmlns:D="DAV:"><D:prop>'
                b"<D:principal-URL/><D:current-user-privilege-set/>"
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

        # Empty principal-property-search (missing <D:property-search>) returns 400 per RFC 3744 §9.4
        bad_pps = await client.request(
            "REPORT",
            "/",
            headers=_XML_HEADERS,
            data=b'<D:principal-property-search xmlns:D="DAV:"><D:prop><D:displayname/></D:prop></D:principal-property-search>',
        )
        assert bad_pps.status == 400

        # Unauthenticated principal-property-search must NOT leak owner principal
        pps = await client.request(
            "REPORT",
            "/",
            headers=_XML_HEADERS,
            data=(
                b'<D:principal-property-search xmlns:D="DAV:">'
                b"<D:property-search><D:prop><D:displayname/></D:prop><D:match>Alice</D:match></D:property-search>"
                b"<D:prop><D:displayname/></D:prop></D:principal-property-search>"
            ),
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
                "PUT",
                "/cal/ev.ics",
                headers=_hdrs("alice", extra=_ICS_HEADERS),
                data=_ICS_PUBLIC,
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
        pps_body = (
            b'<D:principal-property-search xmlns:D="DAV:">'
            b"<D:property-search><D:prop><D:displayname/></D:prop>"
            b"<D:match>Alice</D:match></D:property-search>"
            b"</D:principal-property-search>"
        )
        assert (
            await client.request(
                "REPORT",
                "/cal/",
                headers=_hdrs("charlie", xml=True),
                data=pps_body,
            )
        ).status == 403


async def test_unregistered_bearer_user_rejected_with_403_and_blank_user_normalized() -> (
    None
):
    """Bearer-authenticated unregistered user gets 403; blank/whitespace request['user'] normalizes to None."""
    store = MemoryStore()
    ps = InMemoryPrincipalStore(principals=[_ALICE])
    ctx = WebDavContext(
        store=store,
        acl_store=store,
        principal_store=ps,
        policy=WebDavPolicy(),
        extensions=WebDavExtensions(),
        property_specs={},
    )

    # current_user normalizes empty/whitespace strings to None
    for raw in ("", "   "):
        req = make_mocked_request("GET", "/cal/")
        req[USER_REQUEST_KEY] = raw
        assert current_user(req) is None

    # Direct access helpers fail closed for unregistered user_id
    unreg_req = make_mocked_request("GET", "/cal/")
    unreg_req[USER_REQUEST_KEY] = "charlie"
    assert await resolve_effective_privileges(ctx, "/cal/", "charlie") == set()
    assert (
        await filter_hrefs_by_privileges(
            unreg_req, ctx, ["/cal/"], [PropertyTag(DAV, DavPrivilege.READ)]
        )
        == set()
    )
    with pytest.raises(DavHttpError) as exc_info:
        await check_privileges(unreg_req, ctx, [])
    assert exc_info.value.status == 403

    # evaluate_webdav_propfind with blank user_id must not leak owner principal
    ms = await evaluate_webdav_propfind(
        PropfindDeps(
            store=store,
            specs=PROPERTY_SPECS,
            principal_store=ps,
        ),
        PropfindQuery(
            href="/",
            depth=0,
            request=PropfindRequest(
                mode=PropfindMode.PROP,
                props=(PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL),),
            ),
            user_id="",
        ),
    )
    assert ms.responses[0].propstats[0].properties == {
        PropertyTag(
            DAV, DavProp.CURRENT_USER_PRINCIPAL
        ): SpecialPropertyValue.UNAUTHENTICATED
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


@pytest.mark.parametrize(
    ("method", "path", "extra_headers", "data"),
    [
        ("GET", "/cal/missing.ics", None, None),
        ("GET", "/cal/secret.ics", None, None),
        (
            "PROPPATCH",
            "/missing-col/",
            None,
            b'<D:propertyupdate xmlns:D="DAV:"/>',
        ),
        (
            "PROPPATCH",
            "/cal/missing.ics",
            None,
            b'<D:propertyupdate xmlns:D="DAV:"/>',
        ),
        (
            "PROPPATCH",
            "/cal/secret.ics",
            {"If-Match": '"stale"'},
            b'<D:propertyupdate xmlns:D="DAV:"/>',
        ),
        ("ACL", "/missing-col/", None, b'<D:acl xmlns:D="DAV:"/>'),
        ("ACL", "/cal/missing.ics", None, b'<D:acl xmlns:D="DAV:"/>'),
        ("ACL", "/principals/nobody/", None, b'<D:acl xmlns:D="DAV:"/>'),
        ("COPY", "/cal/missing.ics", {"Destination": "/dst/x.ics"}, None),
        ("COPY", "/cal/secret.ics", {"Destination": "/missing-dst/x.ics"}, None),
        (
            "COPY",
            "/cal/secret.ics",
            {"Destination": "/dst/existing.ics", "Overwrite": "F"},
            None,
        ),
        ("MOVE", "/cal/missing.ics", {"Destination": "/dst/x.ics"}, None),
        ("MOVE", "/cal/secret.ics", {"Destination": "/missing-dst/x.ics"}, None),
        (
            "MOVE",
            "/cal/secret.ics",
            {"Destination": "/dst/existing.ics", "Overwrite": "F"},
            None,
        ),
    ],
)
async def test_acl_denied_beats_existence_and_precondition_checks(
    method: str,
    path: str,
    extra_headers: dict[str, str] | None,
    data: bytes | None,
) -> None:
    """Denied callers receive 403 need-privileges rather than 404/409/412 existence signals."""
    async with _multi_user_client() as client:
        assert (
            await client.request("MKCALENDAR", "/cal/", headers=_hdrs("alice"))
        ).status == 201
        assert (
            await client.request("MKCALENDAR", "/dst/", headers=_hdrs("alice"))
        ).status == 201
        assert (
            await client.request(
                "PUT",
                "/cal/secret.ics",
                headers=_hdrs("alice", extra=_ICS_HEADERS),
                data=_ICS_SECRET,
            )
        ).status == 201
        assert (
            await client.request(
                "PUT",
                "/dst/existing.ics",
                headers=_hdrs("alice", extra=_ICS_HEADERS),
                data=_ICS_PUBLIC,
            )
        ).status == 201

        resp = await client.request(
            method,
            path,
            headers=_hdrs("bob", xml=data is not None, extra=extra_headers),
            data=data,
        )
        assert resp.status == 403
        assert _has_dav_tag(await resp.read(), "need-privileges")


async def test_copy_destination_acl_hides_existence_without_bind_and_allows_direct_overwrite() -> (
    None
):
    """COPY reports uniform BIND denial without BIND, yet permits Appendix B overwrite with write ACL."""
    bob_write_acl = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:href>/principals/bob/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:write-content/></D:privilege>"
        b"<D:privilege><D:write-properties/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    async with _multi_user_client() as client:
        for coll in ("/src/", "/dst/"):
            assert (
                await client.request("MKCALENDAR", coll, headers=_hdrs("alice"))
            ).status == 201
        assert (
            await client.request(
                "PUT",
                "/src/a.ics",
                headers=_hdrs("alice", extra=_ICS_HEADERS),
                data=_ICS_PUBLIC,
            )
        ).status == 201
        assert (
            await client.request(
                "PUT",
                "/dst/secret.ics",
                headers=_hdrs("alice", extra=_ICS_HEADERS),
                data=_ICS_SECRET,
            )
        ).status == 201
        assert (
            await client.request(
                "PUT",
                "/dst/shared.ics",
                headers=_hdrs("alice", extra=_ICS_HEADERS),
                data=_ICS_PUBLIC,
            )
        ).status == 201
        assert (
            await client.request(
                "ACL",
                "/src/a.ics",
                headers=_hdrs("alice", xml=True),
                data=_ALICE_AND_BOB_READ,
            )
        ).status == 200
        assert (
            await client.request(
                "ACL",
                "/dst/shared.ics",
                headers=_hdrs("alice", xml=True),
                data=bob_write_acl,
            )
        ).status == 200

        existing_resp = await client.request(
            "COPY",
            "/src/a.ics",
            headers=_hdrs(
                "bob", extra={"Destination": "/dst/secret.ics", "Overwrite": "F"}
            ),
        )
        missing_resp = await client.request(
            "COPY",
            "/src/a.ics",
            headers=_hdrs(
                "bob", extra={"Destination": "/dst/missing.ics", "Overwrite": "F"}
            ),
        )
        assert existing_resp.status == 403
        assert missing_resp.status == 403
        assert await existing_resp.read() == await missing_resp.read()

        missing_coll_resp = await client.request(
            "COPY",
            "/src/a.ics",
            headers=_hdrs("bob", extra={"Destination": "/missing-dst/x.ics"}),
        )
        assert missing_coll_resp.status == 403
        assert _has_dav_tag(await missing_coll_resp.read(), "bind")

        overwrite_ok = await client.request(
            "COPY",
            "/src/a.ics",
            headers=_hdrs("bob", extra={"Destination": "/dst/shared.ics"}),
        )
        assert overwrite_ok.status == 204


async def test_expand_property_enforces_per_target_acls_without_leaks() -> None:
    """DAV:expand-property enforces top-level, Depth:1 child, and per-expanded-target ACLs."""
    expand_owner = (
        b'<D:expand-property xmlns:D="DAV:">'
        b'<D:property name="owner">'
        b'<D:property name="displayname"/>'
        b'<D:property name="acl"/>'
        b"</D:property></D:expand-property>"
    )
    expand_refs = (
        b'<D:expand-property xmlns:D="DAV:">'
        b'<D:property name="refs" namespace="urn:x">'
        b'<D:property name="getetag"/>'
        b"</D:property></D:expand-property>"
    )
    async with _multi_user_client() as client:
        assert (
            await client.request("MKCALENDAR", "/cal/", headers=_hdrs("alice"))
        ).status == 201
        assert (
            await client.request(
                "PUT",
                "/cal/public.ics",
                headers=_hdrs("alice", extra=_ICS_HEADERS),
                data=_ICS_PUBLIC,
            )
        ).status == 201
        assert (
            await client.request(
                "PUT",
                "/cal/secret.ics",
                headers=_hdrs("alice", extra=_ICS_HEADERS),
                data=_ICS_SECRET,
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
        refs_patch = (
            b'<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:x">'
            b"<D:set><D:prop><X:refs>"
            b"<D:href>/cal/secret.ics</D:href><D:href>/cal/missing.ics</D:href>"
            b"</X:refs></D:prop></D:set></D:propertyupdate>"
        )
        assert (
            await client.request(
                "PROPPATCH", "/cal/", headers=_hdrs("alice", xml=True), data=refs_patch
            )
        ).status == 207

        # 1. Top-level ACL denial returns 403 <D:need-privileges>.
        top_denied = await client.request(
            "REPORT",
            "/cal/",
            headers=_hdrs("bob", xml=True),
            data=b'<D:expand-property xmlns:D="DAV:"><D:property name="acl"/></D:expand-property>',
        )
        assert top_denied.status == 403
        assert _has_dav_tag(await top_denied.read(), "need-privileges")

        # 2. Bob lacks DAV:read on /principals/alice/: direct 403, no displayname leak; Depth:1 hides secret.ics.
        denied_owner = await client.request(
            "REPORT",
            "/cal/",
            headers=_hdrs("bob", xml=True, extra={"Depth": "1"}),
            data=expand_owner,
        )
        assert denied_owner.status == 207
        denied_bytes = await denied_owner.read()
        assert b"Alice" not in denied_bytes
        denied_root = ET.fromstring(denied_bytes)
        assert _response_hrefs(denied_bytes) == {"/cal/", "/cal/public.ics"}
        alice_sub = denied_root.find(
            f".//{qname(DAV, 'owner')}/{qname(DAV, 'response')}"
        )
        assert alice_sub is not None
        assert alice_sub.findtext(qname(DAV, "status")) == "HTTP/1.1 403 Forbidden"

        # 3. Grant bob READ (not READ_ACL) on /principals/alice/: partial 200 (displayname) + 403 (acl).
        assert (
            await client.request(
                "ACL",
                "/principals/alice/",
                headers=_hdrs("alice", xml=True),
                data=_ALICE_AND_BOB_READ,
            )
        ).status == 200
        partial = await client.request(
            "REPORT",
            "/cal/",
            headers=_hdrs("bob", xml=True, extra={"Depth": "0"}),
            data=expand_owner,
        )
        assert partial.status == 207
        alice_partial = ET.fromstring(await partial.read()).find(
            f".//{qname(DAV, 'owner')}/{qname(DAV, 'response')}"
        )
        assert alice_partial is not None
        by_code = {
            ps.findtext(qname(DAV, "status")): ps
            for ps in alice_partial.findall(qname(DAV, "propstat"))
        }
        assert (
            by_code["HTTP/1.1 200 OK"].findtext(f".//{qname(DAV, 'displayname')}")
            == "Alice"
        )
        assert (
            by_code["HTTP/1.1 403 Forbidden"].find(f".//{qname(DAV, 'acl')}")
            is not None
        )

        # 4. Existing secret.ics and missing.ics both yield identical 403 for Bob (no existence oracle).
        refs_resp = await client.request(
            "REPORT",
            "/cal/",
            headers=_hdrs("bob", xml=True, extra={"Depth": "0"}),
            data=expand_refs,
        )
        assert refs_resp.status == 207
        refs_el = ET.fromstring(await refs_resp.read()).find(
            f".//{qname('urn:x', 'refs')}"
        )
        assert refs_el is not None
        assert [
            (r.findtext(qname(DAV, "href")), r.findtext(qname(DAV, "status")))
            for r in refs_el.findall(qname(DAV, "response"))
        ] == [
            ("/cal/secret.ics", "HTTP/1.1 403 Forbidden"),
            ("/cal/missing.ics", "HTTP/1.1 403 Forbidden"),
        ]


async def test_expand_property_unauthenticated_principal_does_not_leak_caller() -> None:
    """Unauthenticated expand-property on a readable principal emits <D:unauthenticated/>."""
    unauth_read = (
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:unauthenticated/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    body = (
        b'<D:expand-property xmlns:D="DAV:">'
        b'<D:property name="principal-URL">'
        b'<D:property name="displayname"/>'
        b'<D:property name="current-user-principal"/>'
        b"</D:property></D:expand-property>"
    )
    async with _multi_user_client() as client:
        assert (
            await client.request(
                "ACL",
                "/principals/alice/",
                headers=_hdrs("alice", xml=True),
                data=unauth_read,
            )
        ).status == 200
        resp = await client.request(
            "REPORT", "/principals/alice/", headers=_XML_HEADERS, data=body
        )
        assert resp.status == 207
        sub = ET.fromstring(await resp.read()).find(
            f".//{qname(DAV, 'principal-URL')}/{qname(DAV, 'response')}"
        )
        assert sub is not None
        assert sub.findtext(f".//{qname(DAV, 'displayname')}") == "Alice"
        cup = sub.find(f".//{qname(DAV, 'current-user-principal')}")
        assert cup is not None
        assert cup.find(qname(DAV, "unauthenticated")) is not None
        assert cup.find(qname(DAV, "href")) is None


async def test_trailing_space_resource_acl_not_confused_with_sibling_or_parent() -> (
    None
):
    """Trailing whitespace in resource paths does not collapse onto sibling or parent ACLs."""
    async with _multi_user_client() as client:
        assert (
            await client.request(
                "MKCALENDAR", "/cal/", headers=_hdrs("alice", xml=True)
            )
        ).status == 201
        assert (
            await client.request(
                "ACL", "/cal/", headers=_hdrs("alice", xml=True), data=_ALICE_ONLY
            )
        ).status == 200
        # Public sibling readable by Bob
        assert (
            await client.put(
                "/cal/public.ics",
                headers=_hdrs("alice", extra=_ICS_HEADERS),
                data=_ICS_PUBLIC,
            )
        ).status == 201
        assert (
            await client.request(
                "ACL",
                "/cal/public.ics",
                headers=_hdrs("alice", xml=True),
                data=_ALICE_AND_BOB_READ,
            )
        ).status == 200
        # Secret resource whose filename ends with a space (%20), Alice-only
        assert (
            await client.put(
                "/cal/public.ics%20",
                headers=_hdrs("alice", extra=_ICS_HEADERS),
                data=_ICS_SECRET,
            )
        ).status == 201
        assert (
            await client.request(
                "ACL",
                "/cal/public.ics%20",
                headers=_hdrs("alice", xml=True),
                data=_ALICE_ONLY,
            )
        ).status == 200

        # Bob can read /cal/public.ics, but MUST get 403 on /cal/public.ics%20
        assert (await client.get("/cal/public.ics", headers=_hdrs("bob"))).status == 200
        assert (
            await client.get("/cal/public.ics%20", headers=_hdrs("bob"))
        ).status == 403


async def test_lock_refresh_put_and_sync_do_not_leak_existence() -> None:
    """Unauthorized LOCK refresh, PUT, and sync-collection return identical 403s for existing vs missing targets."""
    async with _multi_user_client() as client:
        assert (
            await client.request(
                "MKCALENDAR", "/secret/", headers=_hdrs("alice", xml=True)
            )
        ).status == 201
        assert (
            await client.request(
                "ACL", "/secret/", headers=_hdrs("alice", xml=True), data=_ALICE_ONLY
            )
        ).status == 200
        assert (
            await client.put(
                "/secret/exists.ics",
                headers=_hdrs("alice", extra=_ICS_HEADERS),
                data=_ICS_SECRET,
            )
        ).status == 201

        # 1. LOCK refresh: existing vs missing both return 403 (not 412 vs 403)
        if_hdr = {"If": "(<urn:uuid:00000000-0000-0000-0000-000000000000>)"}
        r_exist = await client.request(
            "LOCK", "/secret/exists.ics", headers=_hdrs("bob", extra=if_hdr)
        )
        r_miss = await client.request(
            "LOCK", "/secret/missing.ics", headers=_hdrs("bob", extra=if_hdr)
        )
        assert r_exist.status == 403
        assert r_miss.status == 403

        # 2. PUT: existing vs missing return identical 403 need-privileges (both cite parent bind)
        p_exist = await client.put(
            "/secret/exists.ics",
            headers=_hdrs("bob", extra=_ICS_HEADERS),
            data=_ICS_PUBLIC,
        )
        p_miss = await client.put(
            "/secret/missing.ics",
            headers=_hdrs("bob", extra=_ICS_HEADERS),
            data=_ICS_PUBLIC,
        )
        assert p_exist.status == 403
        assert p_miss.status == 403
        assert await p_exist.read() == await p_miss.read()

        # 3. sync-collection REPORT on non-collection returns 403 (not 405) before revealing target kind
        sync_body = (
            b'<D:sync-collection xmlns:D="DAV:">'
            b"<D:sync-token/><D:sync-level>1</D:sync-level>"
            b"<D:prop><D:getetag/></D:prop></D:sync-collection>"
        )
        s_exist = await client.request(
            "REPORT",
            "/secret/exists.ics",
            headers=_hdrs("bob", xml=True),
            data=sync_body,
        )
        assert s_exist.status == 403
