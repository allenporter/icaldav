"""Unit and loopback integration tests for client `DigestAuth` and `BasicAuth(require_tls=True)`."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer
from ical.event import Event

from icaldav.client.calendar import CalDavCalendar
from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import CalDavAuthError
from icaldav.server.auth import HttpAuthConfig
from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import InMemoryPrincipalStore
from icaldav.store.types import PrincipalInfo
from icaldav.webdav.auth import parse_www_authenticate
from icaldav.webdav.client import RetryPolicy, WebDavClient
from icaldav.webdav.client.auth import BasicAuth, DigestAuth
from icaldav.webdav.client.exceptions import WebDavAuthError
from icaldav.webdav.server.auth import (
    DigestAlgorithm,
    DigestAuthProvider,
    dict_digest_verifier,
)

_ALICE = PrincipalInfo(
    user_id="alice",
    principal_path="/principals/alice/",
    calendar_home_path="/",
    email="mailto:alice@example.com",
    display_name="Alice",
)


def test_digest_auth_validation_and_repr_redaction() -> None:
    """DigestAuth rejects bad usernames and redacts passwords in repr()."""
    for bad_user in ("", "   ", "alice:bob", "alice\r"):
        with pytest.raises(ValueError, match="non-empty"):
            DigestAuth(bad_user, "secret")
    auth = DigestAuth("alice", "super-secret-password")
    assert "super-secret-password" not in repr(auth)
    assert "alice" in repr(auth)


async def test_digest_auth_prefers_sha256_and_handles_md5_default() -> None:
    """Select SHA-256 over MD5 and default omitted algorithm to MD5."""
    auth = DigestAuth("alice", "secret")
    challenges = [
        'Digest realm="R", nonce="n-md5", opaque="op1", algorithm=MD5, qop="auth"',
        'Digest realm="R", nonce="n-sha", opaque="op2", algorithm=SHA-256, qop="auth"',
    ]
    res = await auth.handle_challenge(
        "PROPFIND",
        "http://example.com/cal/my%20ev.ics?a=1",
        challenges,
        sent_nonce=None,
        sent_digest_header=False,
    )
    assert res is not None
    hdr, nonce = res
    assert nonce == "n-sha"
    assert "algorithm=SHA-256" in hdr
    assert "nc=00000001" in hdr
    assert 'uri="/cal/my%20ev.ics?a=1"' in hdr
    assert 'opaque="op2"' in hdr

    md5_res = await DigestAuth("alice", "secret").handle_challenge(
        "GET",
        "http://example.com/",
        ['Digest realm="R", nonce="n1", qop="auth"'],
        sent_nonce=None,
        sent_digest_header=False,
    )
    assert md5_res is not None
    assert "algorithm=MD5" in md5_res[0]


@pytest.mark.parametrize(
    "unsupported",
    [
        'Digest realm="R", nonce="n1"',
        'Digest realm="R", nonce="n1", qop="auth-int"',
        'Digest realm="R", nonce="n1", qop="auth", charset=ISO-8859-1',
    ],
)
async def test_digest_auth_rejects_unsupported_challenges(unsupported: str) -> None:
    """Challenges missing qop=auth or using unsupported charset are ignored."""
    assert (
        await DigestAuth("alice", "secret").handle_challenge(
            "GET",
            "http://example.com/",
            [unsupported],
            sent_nonce=None,
            sent_digest_header=False,
        )
        is None
    )


async def test_digest_auth_concurrent_stale_preserves_fresher_nonce() -> None:
    """Concurrent stale=true response keeps a newer cached nonce instead of overwriting it."""
    auth = DigestAuth("alice", "secret")
    first = await auth.handle_challenge(
        "GET",
        "http://example.com/",
        ['Digest realm="R", nonce="n1", algorithm=SHA-256, qop="auth"'],
        sent_nonce=None,
        sent_digest_header=False,
    )
    assert first is not None and first[1] == "n1"

    r1 = await auth.handle_challenge(
        "GET",
        "http://example.com/",
        ['Digest realm="R", nonce="n2", algorithm=SHA-256, qop="auth", stale=true'],
        sent_nonce="n1",
        sent_digest_header=True,
    )
    assert r1 is not None and r1[1] == "n2" and "nc=00000001" in r1[0]

    r2 = await auth.handle_challenge(
        "GET",
        "http://example.com/",
        ['Digest realm="R", nonce="n3", algorithm=SHA-256, qop="auth", stale=true'],
        sent_nonce="n1",
        sent_digest_header=True,
    )
    assert r2 is not None and r2[1] == "n2" and "nc=00000002" in r2[0]


async def test_digest_auth_origin_isolation_and_stale_md5_detection() -> None:
    """Nonce cache is isolated per origin and detects stale=true on secondary MD5 challenge."""
    auth = DigestAuth("alice", "secret")
    await auth.handle_challenge(
        "GET",
        "https://a.example/",
        ['Digest realm="R", nonce="na", algorithm=SHA-256, qop="auth"'],
        sent_nonce=None,
        sent_digest_header=False,
    )
    assert await auth.build_header("GET", "https://b.example/") is None

    res = await auth.handle_challenge(
        "GET",
        "https://a.example/",
        [
            'Digest realm="R", nonce="n-sha-new", algorithm=SHA-256, qop="auth"',
            'Digest realm="R", nonce="n-md5-new", algorithm=MD5, qop="auth", stale=true',
        ],
        sent_nonce="na",
        sent_digest_header=True,
    )
    assert res is not None and res[1] == "n-sha-new"


async def test_basic_auth_require_tls_blocks_http_before_network() -> None:
    """BasicAuth(require_tls=True) raises WebDavAuthError on plaintext http:// without sending a request."""
    called = False

    async def handler(_request: web.Request) -> web.Response:
        nonlocal called
        called = True
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_get("/", handler)
    async with TestServer(app) as server:
        url = str(server.make_url("/"))
        async with WebDavClient(
            auth=BasicAuth("alice", "secret", require_tls=True)
        ) as client:
            with pytest.raises(WebDavAuthError, match="non-HTTPS"):
                async with client.open_get(url):
                    pass
    assert called is False


async def test_digest_loopback_caldav_and_stale_rotation() -> None:
    """CalDavClient with DigestAuth works end-to-end against CalDavRouter across methods and nonce rotation."""
    now = [100.0]
    provider = DigestAuthProvider(
        dict_digest_verifier({"alice": "secret"}, realm="CalDAV"),
        realm="CalDAV",
        nonce_ttl_seconds=60.0,
        clock=lambda: now[0],
    )
    app = create_app(
        MemoryStore(),
        principal_store=InMemoryPrincipalStore(principals=[_ALICE]),
        auth=HttpAuthConfig(digest_provider=provider),
        owner_href=_ALICE.principal_path,
    )
    async with TestServer(app) as server:
        base_url = str(server.make_url("/"))
        async with CalDavClient(auth=DigestAuth("alice", "secret")) as client:
            items = await client.propfind(base_url, depth=0)
            assert len(items) == 1

            cal_url = f"{base_url}work/"
            await client.mkcalendar(cal_url, displayname="Work")
            cal = CalDavCalendar(client, cal_url)
            ev = Event(
                uid="digest-ev-1",
                summary="Digest Event",
                start=datetime(2026, 7, 15, 10, 0, tzinfo=UTC),
                end=datetime(2026, 7, 15, 11, 0, tzinfo=UTC),
            )
            created = await cal.add_event(ev)
            assert created.item.summary == "Digest Event"

            # Expire nonce -> client transparently rotates on stale=true.
            now[0] = 200.0
            events = await cal.list_events()
            assert [e.item.uid for e in events] == ["digest-ev-1"]

            # Concurrent requests reuse rotated nonce safely.
            results = await asyncio.gather(
                client.propfind(base_url, depth=0),
                client.propfind(cal_url, depth=0),
            )
            assert all(len(r) == 1 for r in results)
            await cal.delete_event("digest-ev-1")

        async with CalDavClient(auth=DigestAuth("alice", "wrong")) as bad_client:
            with pytest.raises(CalDavAuthError) as exc_info:
                await bad_client.propfind(base_url, depth=0)
            assert exc_info.value.status == 401


async def _verify_digest_request(
    provider: DigestAuthProvider, request: web.Request
) -> bool:
    auth_hdr = request.headers.get("Authorization", "")
    if not auth_hdr.lower().startswith("digest "):
        return False
    res = await provider.authenticate(
        request.method, request.raw_path, auth_hdr.partition(" ")[2].lstrip()
    )
    return res.user_id == "alice"


def _digest_401(provider: DigestAuthProvider) -> web.Response:
    return web.Response(
        status=401,
        headers=[("WWW-Authenticate", c) for c in provider.build_challenges()],
    )


async def test_digest_same_origin_redirect_303_and_retry_policy() -> None:
    """Same-origin 301/303 strips stale Digest header and re-authenticates; 503 retry reuses nonce."""
    provider = DigestAuthProvider(
        dict_digest_verifier({"alice": "secret"}, realm="WebDAV"),
        realm="WebDAV",
        algorithms=(DigestAlgorithm.SHA256,),
    )
    attempts = {"target_503": 0}

    async def old_handler(_request: web.Request) -> web.Response:
        raise web.HTTPMovedPermanently("/new")

    async def post_303_handler(_request: web.Request) -> web.Response:
        raise web.HTTPSeeOther("/final")

    async def auth_ok(request: web.Request) -> web.Response:
        if await _verify_digest_request(provider, request):
            return web.Response(text=f"{request.method}:{request.raw_path}")
        return _digest_401(provider)

    async def flaky_handler(request: web.Request) -> web.Response:
        if not await _verify_digest_request(provider, request):
            return _digest_401(provider)
        attempts["target_503"] += 1
        if attempts["target_503"] == 1:
            return web.Response(status=503, headers={"Retry-After": "0"})
        return web.Response(text="recovered")

    app = web.Application()
    app.router.add_get("/old", old_handler)
    app.router.add_get("/new", auth_ok)
    app.router.add_post("/submit", post_303_handler)
    app.router.add_get("/final", auth_ok)
    app.router.add_get("/flaky", flaky_handler)

    async with (
        TestServer(app) as server,
        WebDavClient(
            auth=DigestAuth("alice", "secret"),
            retry_policy=RetryPolicy(max_retries=1, backoff_factor=0.0, jitter=0.0),
        ) as client,
    ):
        async with client.request(
            "GET", str(server.make_url("/old")), expected_status=200
        ) as resp:
            assert await resp.text() == "GET:/new"
        async with client.request(
            "POST",
            str(server.make_url("/submit")),
            data=b"payload",
            expected_status=200,
        ) as resp:
            assert await resp.text() == "GET:/final"
        async with client.request(
            "GET", str(server.make_url("/flaky")), expected_status=200
        ) as resp:
            assert await resp.text() == "recovered"
    assert attempts["target_503"] == 2


async def test_digest_cross_origin_redirect_does_not_replay_credentials() -> None:
    """Cross-origin redirect returning 401 never triggers Digest retry or credential leak."""
    seen_target_auth: list[str] = []

    async def target_handler(request: web.Request) -> web.Response:
        if "Authorization" in request.headers:
            seen_target_auth.append(request.headers["Authorization"])
        return web.Response(
            status=401,
            headers={
                "WWW-Authenticate": 'Digest realm="Other", nonce="n-other", algorithm=SHA-256, qop="auth"'
            },
        )

    async def source_handler(_request: web.Request) -> web.Response:
        raise web.HTTPFound(target_url)

    target_app = web.Application()
    target_app.router.add_get("/secret", target_handler)
    async with TestServer(target_app) as target_server:
        target_url = str(target_server.make_url("/secret"))
        source_app = web.Application()
        source_app.router.add_get("/go", source_handler)
        async with (
            TestServer(source_app) as source_server,
            WebDavClient(auth=DigestAuth("alice", "secret")) as client,
        ):
            with pytest.raises(WebDavAuthError) as exc_info:
                async with client.open_get(str(source_server.make_url("/go"))):
                    pass
            assert exc_info.value.status == 401
    assert seen_target_auth == []


async def test_digest_streaming_body_cold_vs_warm_cache() -> None:
    """Non-replayable streaming PUT fails without retry on cold cache and succeeds on warm cache."""
    provider = DigestAuthProvider(
        dict_digest_verifier({"alice": "secret"}, realm="WebDAV"),
        realm="WebDAV",
        algorithms=(DigestAlgorithm.SHA256,),
    )
    app = create_app(
        MemoryStore(),
        principal_store=InMemoryPrincipalStore(principals=[_ALICE]),
        auth=HttpAuthConfig(digest_provider=provider, realm="WebDAV"),
        owner_href=_ALICE.principal_path,
    )

    async def _stream() -> AsyncIterator[bytes]:
        yield b"hello "
        yield b"digest"

    async with TestServer(app) as server:
        col_url = str(server.make_url("/docs/"))
        url = f"{col_url}doc.txt"
        async with WebDavClient(auth=DigestAuth("alice", "secret")) as client:
            with pytest.raises(WebDavAuthError):
                await client.put_stream(url, _stream())
            await client.mkcol(col_url)
            await client.put_stream(url, _stream())
            async with client.request("GET", url, expected_status=200) as resp:
                assert await resp.read() == b"hello digest"

    # Smoke-check challenge parser round-trip with server output.
    parsed = parse_www_authenticate(provider.build_challenges())
    assert parsed[0].params["algorithm"] == "SHA-256"


@pytest.mark.parametrize("username", ["用户", "€uro"])
async def test_digest_non_latin1_utf8_username_loopback(username: str) -> None:
    """Non-Latin-1 UTF-8 usernames authenticate end-to-end when charset=UTF-8."""
    principal = PrincipalInfo(
        user_id=username,
        principal_path=f"/principals/{username}/",
        calendar_home_path="/",
        email="mailto:utf8@example.com",
        display_name=username,
    )
    provider = DigestAuthProvider(
        dict_digest_verifier({username: "pässwörd"}, realm="CalDAV"),
        realm="CalDAV",
    )
    app = create_app(
        MemoryStore(),
        principal_store=InMemoryPrincipalStore(principals=[principal]),
        auth=HttpAuthConfig(digest_provider=provider),
        owner_href=principal.principal_path,
    )
    async with (
        TestServer(app) as server,
        CalDavClient(auth=DigestAuth(username, "pässwörd")) as client,
    ):
        items = await client.propfind(str(server.make_url("/")), depth=0)
        assert len(items) == 1


@pytest.mark.parametrize("target_requires_auth", [False, True])
async def test_digest_cold_cache_auth_before_redirect(
    target_requires_auth: bool,
) -> None:
    """Cold-cache DigestAuth follows 301 after authenticating /old, and re-authenticates /new when required."""
    provider = DigestAuthProvider(
        dict_digest_verifier({"alice": "secret"}, realm="WebDAV"),
        realm="WebDAV",
        algorithms=(DigestAlgorithm.SHA256,),
    )

    async def old_handler(request: web.Request) -> web.Response:
        if not await _verify_digest_request(provider, request):
            return _digest_401(provider)
        raise web.HTTPMovedPermanently("/new/")

    async def new_handler(request: web.Request) -> web.Response:
        if target_requires_auth and not await _verify_digest_request(provider, request):
            return _digest_401(provider)
        return web.Response(text=f"ok:{request.raw_path}")

    app = web.Application()
    app.router.add_get("/old", old_handler)
    app.router.add_get("/new/", new_handler)
    async with (
        TestServer(app) as server,
        WebDavClient(auth=DigestAuth("alice", "secret")) as client,
    ):
        async with client.request(
            "GET", str(server.make_url("/old")), expected_status=200
        ) as resp:
            assert await resp.text() == "ok:/new/"
