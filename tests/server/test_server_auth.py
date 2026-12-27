"""Unit and integration tests for opt-in HTTP Basic/Bearer auth middleware."""

from __future__ import annotations

import base64
import gzip

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from aiohttp.typedefs import Handler

from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import CalDavAuthError
from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import CalDavRouter, create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.types import CollectionKind, PrincipalInfo
from icaldav.webdav.client.auth import BasicAuth, BearerAuth
from icaldav.webdav.server.access import USER_REQUEST_KEY
from icaldav.webdav.server.auth import (
    DigestAuthProvider,
    dict_basic_verifier,
    dict_bearer_verifier,
    dict_digest_verifier,
)

_ALICE = PrincipalInfo(
    user_id="alice",
    principal_path="/principals/alice/",
    calendar_home_path="/",
    email="mailto:alice@example.com",
    display_name="Alice",
)


def _basic_header(username: str, password: str) -> str:
    raw = f"{username}:{password}".encode()
    return f"Basic {base64.b64encode(raw).decode('ascii')}"


def test_auth_config_and_router_validation() -> None:
    """HttpAuthConfig, dict_bearer_verifier, and CalDavRouter reject invalid configs."""
    with pytest.raises(ValueError, match="at least one"):
        HttpAuthConfig()

    for bad_realm in (
        "bad\r\nrealm",
        "bad\x00realm",
        "bad\x7frealm",
        "bad\trealm",
        "CalDAV €",
    ):
        with pytest.raises(ValueError, match="printable ASCII"):
            HttpAuthConfig(
                basic_verifier=dict_basic_verifier({"alice": "secret"}),
                realm=bad_realm,
            )

    for bad_user_key in ("", "   ", "alice:bob"):
        with pytest.raises(ValueError, match="non-empty"):
            dict_basic_verifier({bad_user_key: "secret"})

    for bad_token in ("", "has space", "non-ascii-€"):
        with pytest.raises(ValueError, match="printable ASCII"):
            dict_bearer_verifier({bad_token: "alice"})

    for bad_uid in ("", "   "):
        with pytest.raises(ValueError, match="user_id"):
            dict_bearer_verifier({"valid-tok": bad_uid})

    auth = HttpAuthConfig(basic_verifier=dict_basic_verifier({"alice": "secret"}))
    with pytest.raises(ValueError, match="Cannot combine auth with default_user"):
        CalDavRouter(MemoryStore(), auth=auth, default_user="alice")

    digest_wrong_realm = DigestAuthProvider(
        dict_digest_verifier({"alice": "secret"}, realm="WrongRealm"),
        realm="WrongRealm",
    )
    with pytest.raises(ValueError, match="realm must match"):
        HttpAuthConfig(digest_provider=digest_wrong_realm)

    for bad_user in ("", "   "):
        with pytest.raises(ValueError, match="non-empty"):
            CalDavRouter(MemoryStore(), default_user=bad_user)


async def test_basic_auth_utf8_and_snapshot_isolation() -> None:
    """Basic auth supports UTF-8 passwords, escapes realms, and snapshots user dicts."""
    users = {"alice": "pässwörd:with:colons"}
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier(users),
        realm='CalDAV "Prod" \\ 1',
        require_tls_for_basic=False,
    )
    users["alice"] = "mutated"

    ps = InMemoryPrincipalStore(principals=[_ALICE])
    app = create_app(
        MemoryStore(),
        principal_store=ps,
        auth=auth,
        owner_href=_ALICE.principal_path,
    )
    async with TestClient(TestServer(app)) as client:
        # Missing credentials -> 401 with escaped realm and charset="UTF-8"
        unauth = await client.request("PROPFIND", "/")
        assert unauth.status == 401
        assert unauth.headers["Cache-Control"] == "no-store"
        challenges = unauth.headers.getall("WWW-Authenticate")
        assert challenges == ['Basic realm="CalDAV \\"Prod\\" \\\\ 1", charset="UTF-8"']

        # OPTIONS also requires auth when allow_anonymous=False
        opt = await client.options("/")
        assert opt.status == 401

        # Exempt paths /.well-known/caldav and /.well-known/caldav/ pass through ONLY for GET/HEAD
        for wk_path in ("/.well-known/caldav", "/.well-known/caldav/"):
            wk_get = await client.get(wk_path, allow_redirects=False)
            assert wk_get.status == 301
            wk_head = await client.head(wk_path, allow_redirects=False)
            assert wk_head.status == 301
            for method in ("OPTIONS", "PROPFIND", "PUT", "DELETE", "ACL"):
                wk_blocked = await client.request(method, wk_path)
                assert wk_blocked.status == 401

        # Wrong password -> 401
        bad = await client.request(
            "PROPFIND",
            "/",
            headers={"Authorization": _basic_header("alice", "mutated")},
        )
        assert bad.status == 401

        # Unknown user with non-ASCII password -> 401 (no TypeError / 500)
        ghost = await client.request(
            "PROPFIND",
            "/",
            headers={"Authorization": _basic_header("ghost", "ünicode")},
        )
        assert ghost.status == 401

        # Valid UTF-8 password with colons (case-insensitive scheme) -> 207
        ok_hdr = _basic_header("alice", "pässwörd:with:colons").replace(
            "Basic ", "bAsIc ", 1
        )
        ok = await client.request("PROPFIND", "/", headers={"Authorization": ok_hdr})
        assert ok.status == 207

        # Authenticated OPTIONS/PROPFIND on /.well-known/caldav (with or without trailing slash) redirect to /
        for wk_path in ("/.well-known/caldav", "/.well-known/caldav/"):
            for method in ("OPTIONS", "PROPFIND"):
                wk_auth = await client.request(
                    method,
                    wk_path,
                    headers={"Authorization": ok_hdr},
                    allow_redirects=False,
                )
                assert wk_auth.status == 301
                assert wk_auth.headers["Location"] == "/"


async def test_bearer_and_dual_scheme_challenges() -> None:
    """Dual Basic+Bearer auth emits separate WWW-Authenticate headers and RFC 6750 error="invalid_token" only on rejected Bearer."""
    tokens = {"tok-123": "alice"}
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret"}),
        bearer_verifier=dict_bearer_verifier(tokens),
        realm="DualRealm",
        require_tls_for_basic=False,
    )
    tokens["tok-123"] = "mutated"

    ps = InMemoryPrincipalStore(principals=[_ALICE])
    app = create_app(
        MemoryStore(),
        principal_store=ps,
        auth=auth,
        owner_href=_ALICE.principal_path,
    )
    async with TestClient(TestServer(app)) as client:
        # Missing auth -> two separate headers (strongest first), NO error="invalid_token"
        unauth = await client.request("PROPFIND", "/")
        assert unauth.status == 401
        assert unauth.headers.getall("WWW-Authenticate") == [
            'Bearer realm="DualRealm"',
            'Basic realm="DualRealm", charset="UTF-8"',
        ]

        # Failed Basic auth -> NO error="invalid_token" on Bearer challenge
        bad_basic = await client.request(
            "PROPFIND",
            "/",
            headers={"Authorization": _basic_header("alice", "wrong")},
        )
        assert bad_basic.status == 401
        assert bad_basic.headers.getall("WWW-Authenticate") == [
            'Bearer realm="DualRealm"',
            'Basic realm="DualRealm", charset="UTF-8"',
        ]

        # Failed Bearer auth -> Bearer challenge includes error="invalid_token"
        bad_bearer = await client.request(
            "PROPFIND",
            "/",
            headers={"Authorization": "Bearer wrong-token"},
        )
        assert bad_bearer.status == 401
        assert bad_bearer.headers.getall("WWW-Authenticate") == [
            'Bearer realm="DualRealm", error="invalid_token"',
            'Basic realm="DualRealm", charset="UTF-8"',
        ]

        # Valid Bearer auth -> 207
        ok = await client.request(
            "PROPFIND",
            "/",
            headers={"Authorization": "bearer tok-123"},
        )
        assert ok.status == 207


@pytest.mark.parametrize(
    "auth_header",
    [
        "",
        "   ",
        "Basic",
        "Basic ",
        "Basic not-valid-base64!!!",
        f"Basic {base64.b64encode(b'no-colon').decode('ascii')}",
        f"Basic {base64.b64encode(b'alice:\xff\xfe').decode('ascii')}",
        "Basic\tYWxpY2U6c2VjcmV0",
        "Bearer ",
        "Bearer tok with space",
        "Bearer tok\u00a0nbsp",
        "Digest username=alice",
    ],
)
async def test_malformed_authorization_always_returns_401_even_when_allow_anonymous(
    auth_header: str,
) -> None:
    """Malformed or invalid Authorization headers never downgrade to anonymous."""
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret"}),
        bearer_verifier=dict_bearer_verifier({"tok-1": "alice"}),
        allow_anonymous=True,
        require_tls_for_basic=False,
    )
    ps = InMemoryPrincipalStore(principals=[_ALICE])
    app = create_app(
        MemoryStore(),
        principal_store=ps,
        auth=auth,
        owner_href=_ALICE.principal_path,
    )
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "PROPFIND", "/", headers={"Authorization": auth_header}
        )
        assert resp.status == 401


async def test_duplicate_authorization_headers_and_single_scheme_mismatch() -> None:
    """Duplicate Authorization headers and unconfigured schemes return 401 without wrong challenges."""
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret"}),
        require_tls_for_basic=False,
    )
    ps = InMemoryPrincipalStore(principals=[_ALICE])
    app = create_app(
        MemoryStore(),
        principal_store=ps,
        auth=auth,
        owner_href=_ALICE.principal_path,
    )
    async with TestClient(TestServer(app)) as client:
        dup = await client.request(
            "PROPFIND",
            "/",
            headers=[
                ("Authorization", _basic_header("alice", "secret")),
                ("Authorization", _basic_header("alice", "secret")),
            ],
        )
        assert dup.status == 401

        mismatch = await client.request(
            "PROPFIND",
            "/",
            headers={"Authorization": "Bearer some-token"},
        )
        assert mismatch.status == 401
        assert mismatch.headers.getall("WWW-Authenticate") == [
            'Basic realm="CalDAV", charset="UTF-8"'
        ]

    # Bearer-only server receiving Basic auth -> 401 Bearer realm="..." without error="invalid_token"
    bearer_only = HttpAuthConfig(bearer_verifier=dict_bearer_verifier({"tok": "alice"}))
    app_bearer = create_app(MemoryStore(), principal_store=ps, auth=bearer_only)
    async with TestClient(TestServer(app_bearer)) as client:
        mismatch_basic = await client.request(
            "PROPFIND",
            "/",
            headers={"Authorization": _basic_header("alice", "secret")},
        )
        assert mismatch_basic.status == 401
        assert mismatch_basic.headers.getall("WWW-Authenticate") == [
            'Bearer realm="CalDAV"'
        ]


@pytest.mark.parametrize("bad_user_id", ["", "   "])
async def test_empty_or_blank_verifier_user_id_treated_as_unauthorized(
    bad_user_id: str,
) -> None:
    """A verifier returning empty or whitespace-only user_id is rejected with 401."""

    async def _bad_verifier(_token: str) -> str | None:
        return bad_user_id

    auth = HttpAuthConfig(bearer_verifier=_bad_verifier)
    app = create_app(MemoryStore(), auth=auth)
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "PROPFIND", "/", headers={"Authorization": "Bearer anything"}
        )
        assert resp.status == 401


async def test_allow_anonymous_enforces_options_and_evaluates_unauthenticated_acl() -> (
    None
):
    """With allow_anonymous=True, OPTIONS and PROPFIND enforce DAV:read fail-closed (RFC 3744 §3.1)."""
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret"}),
        allow_anonymous=True,
        require_tls_for_basic=False,
    )
    ps = InMemoryPrincipalStore(principals=[_ALICE])
    app = create_app(
        MemoryStore(),
        principal_store=ps,
        auth=auth,
        owner_href=_ALICE.principal_path,
    )
    async with TestClient(TestServer(app)) as client:
        # Default ACL grants only /principals/alice/ -> unauthenticated OPTIONS and PROPFIND get 403
        anon_opt = await client.options("/")
        assert anon_opt.status == 403
        assert b"need-privileges" in await anon_opt.read()
        assert (await client.request("PROPFIND", "/")).status == 403
        # Authenticated alice gets 200 on OPTIONS and 207 on PROPFIND
        alice_hdrs = {"Authorization": _basic_header("alice", "secret")}
        assert (await client.options("/", headers=alice_hdrs)).status == 200
        ok = await client.request("PROPFIND", "/", headers=alice_hdrs)
        assert ok.status == 207
        # Granting DAV:unauthenticated DAV:read allows anonymous OPTIONS
        acl_body = (
            b'<D:acl xmlns:D="DAV:">'
            b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
            b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
            b"<D:ace><D:principal><D:unauthenticated/></D:principal>"
            b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
            b"</D:acl>"
        )
        assert (
            await client.request(
                "ACL",
                "/",
                headers={**alice_hdrs, "Content-Type": "application/xml"},
                data=acl_body,
            )
        ).status == 200
        assert (await client.options("/")).status == 200


async def test_allow_anonymous_forces_401_on_current_user_principal_propfind() -> None:
    """RFC 6764 §7: allow_anonymous=True still returns 401 for PROPFIND requesting DAV:current-user-principal."""
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret"}),
        allow_anonymous=True,
        require_tls_for_basic=False,
    )
    store = MemoryStore()
    await store.create_collection("/public", kind=CollectionKind.CALENDAR)
    ps = InMemoryPrincipalStore(principals=[_ALICE])
    app = create_app(
        store,
        principal_store=ps,
        auth=auth,
        owner_href=_ALICE.principal_path,
    )
    alice_hdrs = {"Authorization": _basic_header("alice", "secret")}
    unauth_acl = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:unauthenticated/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    async with TestClient(TestServer(app)) as client:
        assert (
            await client.request(
                "ACL",
                "/public/",
                headers={**alice_hdrs, "Content-Type": "application/xml"},
                data=unauth_acl,
            )
        ).status == 200

        for body in (
            b'<D:propfind xmlns:D="DAV:"><D:prop><D:current-user-principal/></D:prop></D:propfind>',
            b'<D:propfind xmlns:D="DAV:"><D:allprop/><D:include><D:current-user-principal/></D:include></D:propfind>',
        ):
            for path in ("/", "/public/", "/.well-known/caldav"):
                resp = await client.request("PROPFIND", path, data=body)
                assert resp.status == 401
                assert resp.headers.getall("WWW-Authenticate")

        # Public non-principal PROPFIND and propname still proceed anonymously with cached body.
        pub_rt = await client.request(
            "PROPFIND",
            "/public/",
            headers={"Depth": "0", "Content-Type": "application/xml"},
            data=b'<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/></D:prop></D:propfind>',
        )
        assert pub_rt.status == 207
        assert "current-user-principal" not in await pub_rt.text()

        pub_allprop = await client.request(
            "PROPFIND",
            "/public/",
            headers={"Depth": "0", "Content-Type": "application/xml"},
            data=b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>',
        )
        assert pub_allprop.status == 207
        assert "current-user-principal" not in await pub_allprop.text()

        pub_propname = await client.request(
            "PROPFIND",
            "/public/",
            headers={"Depth": "0", "Content-Type": "application/xml"},
            data=b'<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>',
        )
        assert pub_propname.status == 207

        # Malformed XML PROPFIND still reaches PropfindHandler and returns 400.
        bad_xml = await client.request(
            "PROPFIND",
            "/public/",
            headers={"Depth": "0", "Content-Type": "application/xml"},
            data=b"<not-valid-xml",
        )
        assert bad_xml.status == 400


async def test_default_user_middleware_preserves_upstream_legacy_user() -> None:
    """default_user middleware does not overwrite an upstream USER_REQUEST_KEY."""
    ps = InMemoryPrincipalStore(
        principals=[
            _ALICE,
            PrincipalInfo(
                user_id="bob",
                principal_path="/principals/bob/",
                calendar_home_path="/",
                email="mailto:bob@example.com",
            ),
        ]
    )
    app = create_app(MemoryStore(), principal_store=ps, default_user="alice")

    @web.middleware
    async def _upstream_bob(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        request[USER_REQUEST_KEY] = "bob"
        return await handler(request)

    app.middlewares.insert(0, _upstream_bob)
    async with TestClient(TestServer(app)) as client:
        # Bob does not hold DAV:read on / (owned by alice) -> must be 403, not overwritten to alice
        resp = await client.request("PROPFIND", "/")
        assert resp.status == 403


async def test_caldav_client_interop_with_basic_and_bearer_auth() -> None:
    """CalDavClient raises CalDavAuthError on 401 and succeeds with Basic and Bearer AuthProfiles."""
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret"}),
        bearer_verifier=dict_bearer_verifier({"tok-xyz": "alice"}),
        realm="Interop",
        require_tls_for_basic=False,
    )
    ps = InMemoryPrincipalStore(principals=[_ALICE])
    app = create_app(
        MemoryStore(),
        principal_store=ps,
        auth=auth,
        owner_href=_ALICE.principal_path,
    )
    async with TestServer(app) as server:
        url = str(server.make_url("/"))

        async with CalDavClient() as anon_client:
            with pytest.raises(CalDavAuthError) as exc_info:
                await anon_client.propfind(url, depth=0)
            assert exc_info.value.status == 401
            assert len(exc_info.value.challenges) == 2

        async with CalDavClient(
            auth=BasicAuth("alice", "secret", require_tls=False)
        ) as basic_client:
            items = await basic_client.propfind(url, depth=0)
            assert len(items) == 1

        async with CalDavClient(auth=BearerAuth("tok-xyz")) as bearer_client:
            items = await bearer_client.propfind(url, depth=0)
            assert len(items) == 1


async def test_xml_endpoints_reject_non_identity_content_encoding() -> None:
    """XML control endpoints reject non-identity Content-Encoding headers with 415."""
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret"}),
        allow_anonymous=True,
        require_tls_for_basic=False,
    )
    ps = InMemoryPrincipalStore(principals=[_ALICE])
    app = create_app(
        MemoryStore(),
        principal_store=ps,
        auth=auth,
        owner_href=_ALICE.principal_path,
    )
    async with TestClient(TestServer(app)) as client:
        alice_auth = f"Basic {base64.b64encode(b'alice:secret').decode('ascii')}"
        for encoding in ("gzip", "identity, gzip"):
            # RFC 4918 §8.1: anonymous caller lacks DAV:read, so 403 precedes 415.
            denied = await client.request(
                "PROPFIND",
                "/",
                headers={"Content-Encoding": encoding},
                data=gzip.compress(b""),
            )
            assert denied.status == 403
            resp = await client.request(
                "PROPFIND",
                "/",
                headers={"Content-Encoding": encoding, "Authorization": alice_auth},
                data=gzip.compress(b""),
            )
            assert resp.status == 415
        ok = await client.request(
            "PROPFIND",
            "/",
            headers={"Content-Encoding": "identity"},
            data=b"",
        )
        assert ok.status == 403


async def test_basic_require_tls_and_forwarded_proto() -> None:
    """require_tls_for_basic blocks plaintext HTTP and trusts only single X-Forwarded-Proto: https."""
    ps = InMemoryPrincipalStore(principals=[_ALICE])
    untrusted_app = create_app(
        MemoryStore(),
        principal_store=ps,
        auth=HttpAuthConfig(
            basic_verifier=dict_basic_verifier({"alice": "secret"}),
            trust_forwarded_proto=False,
        ),
        owner_href=_ALICE.principal_path,
    )
    alice_hdrs = {"Authorization": _basic_header("alice", "secret")}
    async with TestClient(TestServer(untrusted_app)) as client:
        resp = await client.request(
            "PROPFIND",
            "/",
            headers={**alice_hdrs, "X-Forwarded-Proto": "https"},
        )
        assert resp.status == 403
        assert resp.headers["Cache-Control"] == "no-store"
        assert "WWW-Authenticate" not in resp.headers

    trusted_app = create_app(
        MemoryStore(),
        principal_store=ps,
        auth=HttpAuthConfig(
            basic_verifier=dict_basic_verifier({"alice": "secret"}),
            require_tls_for_basic=True,
            trust_forwarded_proto=True,
        ),
        owner_href=_ALICE.principal_path,
    )
    async with TestClient(TestServer(trusted_app)) as client:
        ok = await client.request(
            "PROPFIND",
            "/",
            headers={**alice_hdrs, "X-Forwarded-Proto": "https"},
        )
        assert ok.status == 207
        for bad_headers in (
            [
                ("Authorization", alice_hdrs["Authorization"]),
                ("X-Forwarded-Proto", "http, https"),
            ],
            [
                ("Authorization", alice_hdrs["Authorization"]),
                ("X-Forwarded-Proto", "https"),
                ("X-Forwarded-Proto", "https"),
            ],
        ):
            blocked = await client.request("PROPFIND", "/", headers=bad_headers)
            assert blocked.status == 403
            assert "WWW-Authenticate" not in blocked.headers


async def test_basic_require_tls_with_allow_anonymous_keeps_public_and_blocks_cup() -> (
    None
):
    """Basic-only require_tls_for_basic with allow_anonymous allows public reads and returns 403 on CUP/Basic."""
    ps = InMemoryPrincipalStore(principals=[_ALICE])
    store = MemoryStore()
    await store.create_collection("/public", kind=CollectionKind.CALENDAR)
    app = create_app(
        store,
        principal_store=ps,
        auth=HttpAuthConfig(
            basic_verifier=dict_basic_verifier({"alice": "secret"}),
            require_tls_for_basic=True,
            trust_forwarded_proto=True,
            allow_anonymous=True,
        ),
        owner_href=_ALICE.principal_path,
    )
    unauth_acl = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:acl xmlns:D="DAV:">'
        b"<D:ace><D:principal><D:href>/principals/alice/</D:href></D:principal>"
        b"<D:grant><D:privilege><D:all/></D:privilege></D:grant></D:ace>"
        b"<D:ace><D:principal><D:unauthenticated/></D:principal>"
        b"<D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        b"</D:acl>"
    )
    async with TestClient(TestServer(app)) as client:
        assert (
            await client.request(
                "ACL",
                "/public/",
                headers={
                    "Authorization": _basic_header("alice", "secret"),
                    "Content-Type": "application/xml",
                    "X-Forwarded-Proto": "https",
                },
                data=unauth_acl,
            )
        ).status == 200

        pub = await client.request(
            "PROPFIND",
            "/public/",
            headers={"Depth": "0", "Content-Type": "application/xml"},
            data=b'<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/></D:prop></D:propfind>',
        )
        assert pub.status == 207

        dup = await client.request(
            "PROPFIND",
            "/",
            headers=[
                ("Authorization", _basic_header("alice", "secret")),
                ("Authorization", _basic_header("alice", "secret")),
            ],
        )
        assert dup.status == 403
        assert "WWW-Authenticate" not in dup.headers

        cup = await client.request(
            "PROPFIND",
            "/",
            data=b'<D:propfind xmlns:D="DAV:"><D:prop><D:current-user-principal/></D:prop></D:propfind>',
        )
        assert cup.status == 403
        assert "WWW-Authenticate" not in cup.headers
