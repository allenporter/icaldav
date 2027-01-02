"""Unit and loopback tests for RFC 3744 WebDAV ACL client operations."""

from __future__ import annotations

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from icaldav.webdav.client import AccessControlEntry, WebDavClient
from icaldav.webdav.client.auth import BasicAuth
from icaldav.webdav.client.exceptions import (
    WebDavAuthError,
    WebDavError,
    WebDavNeedPrivilegesError,
    WebDavPreconditionError,
    classify_dav_error,
)
from icaldav.webdav.protocol import (
    DAV,
    DavError,
    DavPrivilege,
    HttpHeader,
    HttpMethod,
)
from icaldav.webdav.server.auth import HttpAuthConfig, dict_basic_verifier
from icaldav.webdav.server.router import WebDavRouter
from icaldav.webdav.store.memory import MemoryWebDavStore
from icaldav.webdav.store.memory_sidecars import MemoryAclStore, MemoryLockStore
from icaldav.webdav.store.principals import WebDavPrincipal
from icaldav.webdav.store.protocols import WebDavStorage
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.error import build_dav_error_xml, parse_dav_error
from tests.webdav.conftest import DictPrincipalStore

_ALL_ACL_PRECONDITIONS = (
    DavError.NO_ACE_CONFLICT,
    DavError.NO_PROTECTED_ACE_CONFLICT,
    DavError.NO_INHERITED_ACE_CONFLICT,
    DavError.LIMITED_NUMBER_OF_ACES,
    DavError.DENY_BEFORE_GRANT,
    DavError.GRANT_ONLY,
    DavError.NO_INVERT,
    DavError.NO_ABSTRACT,
    DavError.NOT_SUPPORTED_PRIVILEGE,
    DavError.MISSING_REQUIRED_PRINCIPAL,
    DavError.RECOGNIZED_PRINCIPAL,
    DavError.ALLOWED_PRINCIPAL,
)


def _acl_router(*, base_path: str = "") -> WebDavRouter:
    alice = WebDavPrincipal(
        user_id="alice",
        principal_path="/principals/alice/",
        display_name="Alice",
    )
    alice_space = WebDavPrincipal(
        user_id="alice_space",
        principal_path="/principals/alice smith/",
        display_name="Alice Smith",
    )
    bob = WebDavPrincipal(
        user_id="bob",
        principal_path="/principals/bob/",
        display_name="Bob",
    )
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier(
            {"alice": "secret", "bob": "secret", "alice_space": "secret"}
        ),
        require_tls_for_basic=False,
    )
    return WebDavRouter(
        WebDavStorage(
            files=MemoryWebDavStore(),
            locks=MemoryLockStore(),
            acls=MemoryAclStore(),
        ),
        principal_store=DictPrincipalStore((alice, alice_space, bob)),
        auth=auth,
        owner_href="/principals/alice/",
        base_path=base_path,
    )


async def test_webdav_acl_round_trip_lock_and_percent_encoded_principal() -> None:
    """Client reads ACL metadata, updates ACLs under a lock, and round-trips `%20` hrefs."""
    app = _acl_router().create_app()
    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(
            session=http.session,
            auth=BasicAuth("alice", "secret", require_tls=False),
        ) as alice_client,
        WebDavClient(
            session=http.session,
            auth=BasicAuth("bob", "secret", require_tls=False),
        ) as bob_client,
    ):
        col_url = str(server.make_url("/shared/"))
        assert await alice_client.mkcol(col_url) == 201
        assert await alice_client.get_owner(col_url) == "/principals/alice/"

        supported = await alice_client.get_supported_privilege_set(col_url)
        assert len(supported) == 1
        assert supported[0].tag == PropertyTag(DAV, DavPrivilege.ALL)

        owner_privs = await alice_client.get_current_user_privilege_set(col_url)
        assert PropertyTag(DAV, DavPrivilege.WRITE_ACL) in owner_privs
        assert await alice_client.get_acl(col_url) == [
            AccessControlEntry(
                principal_href="/principals/alice/",
                grant=(PropertyTag(DAV, DavPrivilege.ALL),),
            )
        ]

        # Lock and update ACL granting Bob read-only and Alice Smith read/write.
        lock = await alice_client.lock(col_url)
        try:
            desired = [
                AccessControlEntry(
                    principal_href="/principals/alice/",
                    grant=(PropertyTag(DAV, DavPrivilege.ALL),),
                ),
                AccessControlEntry(
                    principal_href="/principals/bob/",
                    grant=(
                        PropertyTag(DAV, DavPrivilege.READ),
                        PropertyTag(DAV, DavPrivilege.READ_CURRENT_USER_PRIVILEGE_SET),
                    ),
                ),
                AccessControlEntry(
                    principal_href="/principals/alice%20smith/",
                    grant=(PropertyTag(DAV, DavPrivilege.READ),),
                ),
            ]
            assert (
                await alice_client.set_acl(
                    col_url, desired, if_header=f"(<{lock.token}>)"
                )
                == 200
            )
        finally:
            await alice_client.unlock(col_url, lock.token)

        # Round-tripping the server response preserves `/principals/alice%20smith/`.
        fetched = await alice_client.get_acl(col_url)
        assert fetched == desired
        assert await alice_client.set_acl(col_url, fetched) == 200

        bob_privs = await bob_client.get_current_user_privilege_set(col_url)
        assert PropertyTag(DAV, DavPrivilege.READ) in bob_privs
        assert PropertyTag(DAV, DavPrivilege.WRITE) not in bob_privs
        with pytest.raises(WebDavNeedPrivilegesError) as exc:
            await bob_client.get_acl(col_url)
        assert exc.value.status == 403

        # Revoking Bob removes read access.
        await alice_client.set_acl(
            col_url,
            [
                AccessControlEntry(
                    principal_href="/principals/alice/",
                    grant=(PropertyTag(DAV, DavPrivilege.ALL),),
                )
            ],
        )
        with pytest.raises(WebDavNeedPrivilegesError):
            await bob_client.get_current_user_privilege_set(col_url)


async def test_webdav_acl_round_trip_with_mounted_base_path() -> None:
    """Percent-encoded principal hrefs round-trip cleanly under a mounted `base_path`."""
    app = _acl_router(base_path="/dav").create_app()
    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(
            session=http.session,
            auth=BasicAuth("alice", "secret", require_tls=False),
        ) as client,
    ):
        col_url = str(server.make_url("/dav/team/"))
        assert await client.mkcol(col_url) == 201
        assert await client.get_owner(col_url) == "/dav/principals/alice/"

        desired = [
            AccessControlEntry(
                principal_href="/dav/principals/alice/",
                grant=(PropertyTag(DAV, DavPrivilege.ALL),),
            ),
            AccessControlEntry(
                principal_href="/dav/principals/alice%20smith/",
                grant=(PropertyTag(DAV, DavPrivilege.READ),),
            ),
        ]
        assert await client.set_acl(col_url, desired) == 200
        fetched = await client.get_acl(col_url)
        assert fetched == desired
        assert await client.set_acl(col_url, fetched) == 200


@pytest.mark.parametrize("status", [403, 409])
@pytest.mark.parametrize("condition", _ALL_ACL_PRECONDITIONS)
def test_classify_dav_error_all_rfc3744_preconditions(
    status: int, condition: DavError
) -> None:
    """All 12 RFC 3744 §8.1.1 preconditions classify as WebDavPreconditionError on 403/409."""
    details = parse_dav_error(build_dav_error_xml(DAV, condition))
    exc = classify_dav_error("http://example.test/doc", status, details)
    assert isinstance(exc, WebDavPreconditionError)
    assert exc.status == status
    assert exc.conditions == (PropertyTag(DAV, condition),)


@pytest.mark.parametrize(
    ("status", "condition"),
    [
        (403, DavError.RECOGNIZED_PRINCIPAL),
        (409, DavError.NO_PROTECTED_ACE_CONFLICT),
    ],
)
async def test_set_acl_raises_precondition_error_over_http(
    status: int, condition: DavError
) -> None:
    """set_acl raises WebDavPreconditionError on HTTP 403/409 ACL `<DAV:error>` responses."""

    async def handle_acl(_request: web.Request) -> web.Response:
        return web.Response(
            status=status,
            body=build_dav_error_xml(DAV, condition),
            content_type="application/xml",
        )

    app = web.Application()
    app.router.add_route(HttpMethod.ACL, "/doc", handle_acl)
    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session) as client,
    ):
        with pytest.raises(WebDavPreconditionError) as exc:
            await client.set_acl(str(server.make_url("/doc")), [])
    assert exc.value.status == status
    assert exc.value.conditions == (PropertyTag(DAV, condition),)


async def test_set_acl_accepts_204_and_sends_if_header() -> None:
    """set_acl accepts HTTP 204 and forwards the optional `If` header verbatim."""
    seen: list[tuple[str | None, str | None]] = []

    async def handle_acl(request: web.Request) -> web.Response:
        seen.append(
            (
                request.headers.get(HttpHeader.CONTENT_TYPE),
                request.headers.get(HttpHeader.IF),
            )
        )
        return web.Response(status=204)

    app = web.Application()
    app.router.add_route(HttpMethod.ACL, "/doc", handle_acl)
    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session) as client,
    ):
        status = await client.set_acl(
            str(server.make_url("/doc")),
            [],
            if_header="(<urn:uuid:11111111-1111-1111-1111-111111111111>)",
        )
    assert status == 204
    assert seen == [
        (
            "application/xml; charset=utf-8",
            "(<urn:uuid:11111111-1111-1111-1111-111111111111>)",
        )
    ]


async def test_acl_getters_handle_redirect_empty_owner_and_error_propstats() -> None:
    """Getters follow redirects, return None for empty owner, and reject 403/404/bad responses."""
    cases = {
        "/empty-owner/": (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:multistatus xmlns:D="DAV:"><D:response><D:href>/empty-owner/</D:href>'
            b"<D:propstat><D:prop><D:owner/></D:prop>"
            b"<D:status>HTTP/1.1 200 OK</D:status></D:propstat>"
            b"</D:response></D:multistatus>"
        ),
        "/forbidden/": (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:multistatus xmlns:D="DAV:"><D:response><D:href>/forbidden/</D:href>'
            b"<D:propstat><D:prop><D:acl/></D:prop>"
            b"<D:status>HTTP/1.1 403 Forbidden</D:status></D:propstat>"
            b"</D:response></D:multistatus>"
        ),
        "/missing/": (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:multistatus xmlns:D="DAV:"><D:response><D:href>/missing/</D:href>'
            b"<D:propstat><D:prop><D:owner/></D:prop>"
            b"<D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>"
            b"</D:response></D:multistatus>"
        ),
        "/duplicate/": (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:multistatus xmlns:D="DAV:"><D:response><D:href>/duplicate/</D:href>'
            b"<D:propstat><D:prop><D:owner><D:href>/p/a/</D:href></D:owner></D:prop>"
            b"<D:status>HTTP/1.1 200 OK</D:status></D:propstat>"
            b"<D:propstat><D:prop><D:owner/></D:prop>"
            b"<D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>"
            b"</D:response></D:multistatus>"
        ),
        "/wrong-href/": (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:multistatus xmlns:D="DAV:"><D:response><D:href>/other/</D:href>'
            b"<D:propstat><D:prop><D:owner><D:href>/p/a/</D:href></D:owner></D:prop>"
            b"<D:status>HTTP/1.1 200 OK</D:status></D:propstat>"
            b"</D:response></D:multistatus>"
        ),
        "/relative-href/": (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:multistatus xmlns:D="DAV:"><D:response><D:href>./</D:href>'
            b"<D:propstat><D:prop><D:owner><D:href>/principals/alice/</D:href></D:owner></D:prop>"
            b"<D:status>HTTP/1.1 200 OK</D:status></D:propstat>"
            b"</D:response></D:multistatus>"
        ),
        "/response-403/": (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:multistatus xmlns:D="DAV:"><D:response><D:href>/response-403/</D:href>'
            b"<D:status>HTTP/1.1 403 Forbidden</D:status>"
            b"</D:response></D:multistatus>"
        ),
    }

    async def handle_propfind(request: web.Request) -> web.Response:
        if request.path == "/empty-owner":
            raise web.HTTPPermanentRedirect("/empty-owner/")
        return web.Response(
            status=207, body=cases[request.path], content_type="application/xml"
        )

    app = web.Application()
    for path in ("/empty-owner", *cases):
        app.router.add_route(HttpMethod.PROPFIND, path, handle_propfind)

    async with (
        TestServer(app) as server,
        TestClient(server) as http,
        WebDavClient(session=http.session) as client,
    ):
        assert await client.get_owner(str(server.make_url("/empty-owner"))) is None
        with pytest.raises(WebDavAuthError) as auth_exc:
            await client.get_acl(str(server.make_url("/forbidden/")))
        assert auth_exc.value.status == 403
        with pytest.raises(WebDavError, match="HTTP 404"):
            await client.get_owner(str(server.make_url("/missing/")))
        with pytest.raises(WebDavError, match="2 propstats"):
            await client.get_owner(str(server.make_url("/duplicate/")))
        with pytest.raises(WebDavError, match="matched 0 responses"):
            await client.get_owner(str(server.make_url("/wrong-href/")))
        assert (
            await client.get_owner(str(server.make_url("/relative-href/")))
            == "/principals/alice/"
        )
        with pytest.raises(WebDavAuthError) as resp_auth_exc:
            await client.get_acl(str(server.make_url("/response-403/")))
        assert resp_auth_exc.value.status == 403
