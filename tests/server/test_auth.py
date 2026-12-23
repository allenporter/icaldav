"""Unit and integration tests for opt-in HTTP Basic/Bearer auth middleware."""

from __future__ import annotations

import base64

import pytest
from aiohttp import web
from aiohttp.typedefs import Handler

from icaldav.client.auth.models import AuthProfile
from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import CalDavAuthError
from icaldav.server.auth import (
    HttpAuthConfig,
    dict_basic_verifier,
    dict_bearer_verifier,
)
from icaldav.server.router import CalDavRouter
from icaldav.store.memory import MemoryStore
from tests.conftest import (
    ALICE_PRINCIPAL,
    BOB_PRINCIPAL,
    ServerClientFactory,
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

    for bad_user in ("", "   "):
        with pytest.raises(ValueError, match="non-empty"):
            CalDavRouter(MemoryStore(), default_user=bad_user)


async def test_basic_auth_utf8_and_snapshot_isolation(
    make_server_client: ServerClientFactory,
) -> None:
    """Basic auth supports UTF-8 passwords, escapes realms, and snapshots user dicts."""
    users = {"alice": "pässwörd:with:colons"}
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier(users),
        realm='CalDAV "Prod" \\ 1',
    )
    users["alice"] = "mutated"

    client = await make_server_client(principals=[ALICE_PRINCIPAL], auth=auth)

    # Missing credentials -> 401 with escaped realm and charset="UTF-8"
    unauth = await client.request("PROPFIND", "/")
    assert unauth.status == 401
    assert unauth.headers["Cache-Control"] == "no-store"
    challenges = unauth.headers.getall("WWW-Authenticate")
    assert challenges == ['Basic realm="CalDAV \\"Prod\\" \\\\ 1", charset="UTF-8"']

    # OPTIONS also requires auth when allow_anonymous=False
    opt = await client.options("/")
    assert opt.status == 401

    # Exempt path /.well-known/caldav passes through ONLY for GET/HEAD
    wk_get = await client.get("/.well-known/caldav", allow_redirects=False)
    assert wk_get.status == 301
    wk_head = await client.head("/.well-known/caldav", allow_redirects=False)
    assert wk_head.status == 301
    for method in ("OPTIONS", "PROPFIND", "PUT", "DELETE", "ACL"):
        wk_blocked = await client.request(method, "/.well-known/caldav")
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


async def test_bearer_and_dual_scheme_challenges(
    make_server_client: ServerClientFactory,
) -> None:
    """Dual Basic+Bearer auth emits separate WWW-Authenticate headers and RFC 6750 error="invalid_token" only on rejected Bearer."""
    tokens = {"tok-123": "alice"}
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret"}),
        bearer_verifier=dict_bearer_verifier(tokens),
        realm="DualRealm",
    )
    tokens["tok-123"] = "mutated"

    client = await make_server_client(principals=[ALICE_PRINCIPAL], auth=auth)

    # Missing auth -> two separate headers, NO error="invalid_token"
    unauth = await client.request("PROPFIND", "/")
    assert unauth.status == 401
    assert unauth.headers.getall("WWW-Authenticate") == [
        'Basic realm="DualRealm", charset="UTF-8"',
        'Bearer realm="DualRealm"',
    ]

    # Failed Basic auth -> NO error="invalid_token" on Bearer challenge
    bad_basic = await client.request(
        "PROPFIND",
        "/",
        headers={"Authorization": _basic_header("alice", "wrong")},
    )
    assert bad_basic.status == 401
    assert bad_basic.headers.getall("WWW-Authenticate") == [
        'Basic realm="DualRealm", charset="UTF-8"',
        'Bearer realm="DualRealm"',
    ]

    # Failed Bearer auth -> Bearer challenge includes error="invalid_token"
    bad_bearer = await client.request(
        "PROPFIND",
        "/",
        headers={"Authorization": "Bearer wrong-token"},
    )
    assert bad_bearer.status == 401
    assert bad_bearer.headers.getall("WWW-Authenticate") == [
        'Basic realm="DualRealm", charset="UTF-8"',
        'Bearer realm="DualRealm", error="invalid_token"',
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
    make_server_client: ServerClientFactory,
    auth_header: str,
) -> None:
    """Malformed or invalid Authorization headers never downgrade to anonymous."""
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret"}),
        bearer_verifier=dict_bearer_verifier({"tok-1": "alice"}),
        allow_anonymous=True,
    )
    client = await make_server_client(principals=[ALICE_PRINCIPAL], auth=auth)
    resp = await client.request("PROPFIND", "/", headers={"Authorization": auth_header})
    assert resp.status == 401


async def test_duplicate_authorization_headers_and_single_scheme_mismatch(
    make_server_client: ServerClientFactory,
) -> None:
    """Duplicate Authorization headers and unconfigured schemes return 401 without wrong challenges."""
    auth = HttpAuthConfig(basic_verifier=dict_basic_verifier({"alice": "secret"}))
    client = await make_server_client(principals=[ALICE_PRINCIPAL], auth=auth)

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
    bearer_client = await make_server_client(
        principals=[ALICE_PRINCIPAL], auth=bearer_only
    )
    mismatch_basic = await bearer_client.request(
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
    make_server_client: ServerClientFactory,
    bad_user_id: str,
) -> None:
    """A verifier returning empty or whitespace-only user_id is rejected with 401."""

    async def _bad_verifier(_token: str) -> str | None:
        return bad_user_id

    auth = HttpAuthConfig(bearer_verifier=_bad_verifier)
    client = await make_server_client(auth=auth)
    resp = await client.request(
        "PROPFIND", "/", headers={"Authorization": "Bearer anything"}
    )
    assert resp.status == 401


async def test_allow_anonymous_passes_options_and_evaluates_unauthenticated_acl(
    make_server_client: ServerClientFactory,
) -> None:
    """With allow_anonymous=True, OPTIONS succeeds and unauthenticated requests evaluate ACLs fail-closed."""
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret"}),
        allow_anonymous=True,
    )
    client = await make_server_client(principals=[ALICE_PRINCIPAL], auth=auth)
    assert (await client.options("/")).status == 200
    # Default ACL grants only /principals/alice/ -> unauthenticated PROPFIND gets 403
    assert (await client.request("PROPFIND", "/")).status == 403
    # Authenticated alice gets 207
    ok = await client.request(
        "PROPFIND",
        "/",
        headers={"Authorization": _basic_header("alice", "secret")},
    )
    assert ok.status == 207


async def test_default_user_middleware_preserves_upstream_legacy_user(
    make_server_client: ServerClientFactory,
) -> None:
    """default_user middleware does not overwrite an upstream legacy request['user']."""

    @web.middleware
    async def _legacy_bob(request: web.Request, handler: Handler) -> web.StreamResponse:
        request["user"] = "bob"
        return await handler(request)

    client = await make_server_client(
        principals=[ALICE_PRINCIPAL, BOB_PRINCIPAL],
        default_user="alice",
        prepend_middlewares=[_legacy_bob],
    )
    # Bob does not hold DAV:read on / (owned by alice) -> must be 403, not overwritten to alice
    resp = await client.request("PROPFIND", "/")
    assert resp.status == 403


async def test_caldav_client_interop_with_basic_and_bearer_auth(
    make_server_client: ServerClientFactory,
) -> None:
    """CalDavClient raises CalDavAuthError on 401 and succeeds with Basic and Bearer AuthProfiles."""
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "secret"}),
        bearer_verifier=dict_bearer_verifier({"tok-xyz": "alice"}),
        realm="Interop",
    )
    client = await make_server_client(principals=[ALICE_PRINCIPAL], auth=auth)
    url = str(client.make_url("/"))

    async with CalDavClient() as anon_client:
        with pytest.raises(CalDavAuthError) as exc_info:
            await anon_client.propfind(url, depth=0)
        assert exc_info.value.status == 401
        assert len(exc_info.value.challenges) == 2

    basic_profile = AuthProfile(server_url=url, username="alice", password="secret")
    async with CalDavClient(auth_profile=basic_profile) as basic_client:
        items = await basic_client.propfind(url, depth=0)
        assert len(items) == 1

    bearer_profile = AuthProfile(server_url=url, token="tok-xyz")
    async with CalDavClient(auth_profile=bearer_profile) as bearer_client:
        items = await bearer_client.propfind(url, depth=0)
        assert len(items) == 1
