"""Unit tests for authentication negotiation and server probing."""

from unittest.mock import patch

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from icaldav.webdav.client.auth import KNOWN_OAUTH_ISSUERS, probe_auth
from icaldav.webdav.client.exceptions import WebDavError


async def test_probe_no_auth_required() -> None:
    """Test that a 200 PROPFIND response is detected as no authentication required."""

    async def handle_propfind(request: web.Request) -> web.Response:
        return web.Response(status=200, text="OK")

    app = web.Application()
    app.router.add_route("PROPFIND", "/dav/", handle_propfind)

    async with TestServer(app) as server:
        url = str(server.make_url("/dav/"))
        methods = await probe_auth(url)

    assert len(methods) == 1
    assert methods[0].scheme == "none"


async def test_probe_basic_auth() -> None:
    """Test that 401 response with Basic WWW-Authenticate returns basic AuthMethod."""

    async def handle_propfind(request: web.Request) -> web.Response:
        return web.Response(
            status=401,
            headers={"WWW-Authenticate": 'Basic realm="TestRealm"'},
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/dav/", handle_propfind)

    async with TestServer(app) as server:
        url = str(server.make_url("/dav/"))
        methods = await probe_auth(url)

    assert len(methods) == 1
    assert methods[0].scheme == "basic"
    assert methods[0].realm == "TestRealm"


async def test_probe_bearer_known_provider() -> None:
    """Test Bearer challenge with known OAuth provider triggers OpenID discovery."""

    async def handle_discovery(request: web.Request) -> web.Response:
        return web.json_response(
            {
                "issuer": "https://auth.example.com",
                "authorization_endpoint": "https://auth.example.com/authorize",
                "token_endpoint": "https://auth.example.com/token",
            }
        )

    discovery_app = web.Application()
    discovery_app.router.add_get("/.well-known/openid-configuration", handle_discovery)

    async def handle_propfind(request: web.Request) -> web.Response:
        return web.Response(
            status=401,
            headers={"WWW-Authenticate": 'Bearer realm="Google"'},
        )

    caldav_app = web.Application()
    caldav_app.router.add_route("PROPFIND", "/dav/", handle_propfind)

    async with TestServer(discovery_app) as discovery_server:
        discovery_url = str(discovery_server.make_url(""))

        async with TestServer(caldav_app) as caldav_server:
            caldav_url = str(caldav_server.make_url("/dav/"))
            caldav_host = caldav_server.host

            # Patch KNOWN_OAUTH_ISSUERS to map the test CalDAV hostname to the
            # test discovery server URL.
            with patch.dict(KNOWN_OAUTH_ISSUERS, {caldav_host: discovery_url}):
                methods = await probe_auth(caldav_url)

    assert len(methods) == 1
    assert methods[0].scheme == "oauth"
    assert methods[0].realm == "Google"
    assert methods[0].oauth_config is not None
    assert methods[0].oauth_config.auth_uri == "https://auth.example.com/authorize"
    assert methods[0].oauth_config.token_uri == "https://auth.example.com/token"


async def test_probe_bearer_unknown_provider() -> None:
    """Test Bearer challenge with unknown hostname and no discovery falls back to 'bearer'."""

    async def handle_propfind(request: web.Request) -> web.Response:
        return web.Response(
            status=401,
            headers={"WWW-Authenticate": 'Bearer realm="Unknown"'},
        )

    # Discovery will fail because the server doesn't serve /.well-known/
    async def handle_not_found(request: web.Request) -> web.Response:
        return web.Response(status=404)

    app = web.Application()
    app.router.add_route("PROPFIND", "/dav/", handle_propfind)
    app.router.add_get("/.well-known/openid-configuration", handle_not_found)

    async with TestServer(app) as server:
        url = str(server.make_url("/dav/"))
        methods = await probe_auth(url)

    assert len(methods) == 1
    assert methods[0].scheme == "bearer"
    assert methods[0].realm == "Unknown"
    assert methods[0].oauth_config is None


async def test_probe_multiple_challenges() -> None:
    """Test 401 with multiple WWW-Authenticate challenges returns all methods."""

    async def handle_propfind(request: web.Request) -> web.Response:
        return web.Response(
            status=401,
            headers={
                "WWW-Authenticate": 'Basic realm="Test", Bearer realm="OAuth"',
            },
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/dav/", handle_propfind)

    async with TestServer(app) as server:
        url = str(server.make_url("/dav/"))
        methods = await probe_auth(url)

    assert len(methods) == 2
    schemes = [m.scheme for m in methods]
    assert "basic" in schemes
    # Bearer resolves to either 'oauth' or 'bearer' depending on discovery;
    # with an unknown test host and no discovery endpoint it falls back.
    assert "bearer" in schemes or "oauth" in schemes


async def test_probe_no_www_authenticate() -> None:
    """Test 401 with no WWW-Authenticate header returns scheme='unknown'."""

    async def handle_propfind(request: web.Request) -> web.Response:
        return web.Response(status=401)

    app = web.Application()
    app.router.add_route("PROPFIND", "/dav/", handle_propfind)

    async with TestServer(app) as server:
        url = str(server.make_url("/dav/"))
        methods = await probe_auth(url)

    assert len(methods) == 1
    assert methods[0].scheme == "unknown"


def test_known_oauth_issuers_mapping() -> None:
    """Test that KNOWN_OAUTH_ISSUERS contains expected provider entries."""
    # Google
    assert "apidata.googleusercontent.com" in KNOWN_OAUTH_ISSUERS
    assert "www.googleapis.com" in KNOWN_OAUTH_ISSUERS
    assert (
        KNOWN_OAUTH_ISSUERS["apidata.googleusercontent.com"]
        == "https://accounts.google.com"
    )
    assert KNOWN_OAUTH_ISSUERS["www.googleapis.com"] == "https://accounts.google.com"

    # Microsoft
    assert "outlook.office365.com" in KNOWN_OAUTH_ISSUERS
    assert (
        KNOWN_OAUTH_ISSUERS["outlook.office365.com"]
        == "https://login.microsoftonline.com/common/v2.0"
    )

    # iCloud (Basic auth only — empty issuer string)
    assert "caldav.icloud.com" in KNOWN_OAUTH_ISSUERS
    assert KNOWN_OAUTH_ISSUERS["caldav.icloud.com"] == ""

    # Fastmail (Basic auth only — empty issuer string)
    assert "caldav.fastmail.com" in KNOWN_OAUTH_ISSUERS
    assert KNOWN_OAUTH_ISSUERS["caldav.fastmail.com"] == ""


async def test_probe_bearer_missing_header_known_provider() -> None:
    """Test 401 response missing WWW-Authenticate header still resolves OAuth for known host."""

    async def handle_discovery(request: web.Request) -> web.Response:
        return web.json_response(
            {
                "issuer": "https://auth.example.com",
                "authorization_endpoint": "https://auth.example.com/authorize",
                "token_endpoint": "https://auth.example.com/token",
            }
        )

    discovery_app = web.Application()
    discovery_app.router.add_get("/.well-known/openid-configuration", handle_discovery)

    async def handle_propfind(request: web.Request) -> web.Response:
        # 401 response without WWW-Authenticate header (like Google CalDAV)
        return web.Response(status=401)

    caldav_app = web.Application()
    caldav_app.router.add_route("PROPFIND", "/dav/", handle_propfind)

    async with TestServer(discovery_app) as discovery_server:
        discovery_url = str(discovery_server.make_url(""))

        async with TestServer(caldav_app) as caldav_server:
            caldav_url = str(caldav_server.make_url("/dav/"))
            caldav_host = caldav_server.host

            with patch.dict(KNOWN_OAUTH_ISSUERS, {caldav_host: discovery_url}):
                methods = await probe_auth(caldav_url)

    assert len(methods) == 1
    assert methods[0].scheme == "oauth"
    assert methods[0].oauth_config is not None
    assert methods[0].oauth_config.auth_uri == "https://auth.example.com/authorize"


async def test_probe_lowercase_and_quoted_comma_challenges() -> None:
    """Test probe_auth handles lowercase schemes and commas/escapes inside quoted realms."""

    async def handle_propfind(request: web.Request) -> web.Response:
        return web.Response(
            status=401,
            headers={
                "WWW-Authenticate": (
                    'basic realm="Acme, \\"Inc\\"", bearer realm="OAuth, v2"'
                ),
            },
        )

    async def handle_not_found(request: web.Request) -> web.Response:
        return web.Response(status=404)

    app = web.Application()
    app.router.add_route("PROPFIND", "/dav/", handle_propfind)
    app.router.add_get("/.well-known/openid-configuration", handle_not_found)

    async with TestServer(app) as server:
        methods = await probe_auth(str(server.make_url("/dav/")))

    assert [(m.scheme, m.realm) for m in methods] == [
        ("basic", 'Acme, "Inc"'),
        ("bearer", "OAuth, v2"),
    ]


async def test_probe_follows_redirects_to_challenge() -> None:
    """probe_auth follows safe 3xx redirects before inspecting WWW-Authenticate."""

    async def well_known(_req: web.Request) -> web.Response:
        return web.Response(status=301, headers={"Location": "/dav"})

    async def dav_no_slash(_req: web.Request) -> web.Response:
        return web.Response(status=308, headers={"Location": "/dav/"})

    async def dav_root(_req: web.Request) -> web.Response:
        return web.Response(
            status=401,
            headers={"WWW-Authenticate": 'Basic realm="Radicale"'},
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/.well-known/caldav", well_known)
    app.router.add_route("PROPFIND", "/dav", dav_no_slash)
    app.router.add_route("PROPFIND", "/dav/", dav_root)

    async with TestServer(app) as server:
        url = str(server.make_url("/.well-known/caldav"))
        methods = await probe_auth(url)
        assert [(m.scheme, m.realm) for m in methods] == [("basic", "Radicale")]

        no_redirect = await probe_auth(url, allow_redirects=False)
        assert [m.scheme for m in no_redirect] == ["unknown"]


async def test_probe_rejects_redirect_loop_and_userinfo() -> None:
    """probe_auth caps redirect hops and rejects redirects carrying userinfo."""

    async def loop(_req: web.Request) -> web.Response:
        return web.Response(status=302, headers={"Location": "/loop"})

    async def userinfo(_req: web.Request) -> web.Response:
        return web.Response(
            status=302, headers={"Location": "http://user:pass@127.0.0.1/dav/"}
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/loop", loop)
    app.router.add_route("PROPFIND", "/userinfo", userinfo)

    async with TestServer(app) as server:
        with pytest.raises(WebDavError, match="Too many redirects"):
            await probe_auth(str(server.make_url("/loop")))
        with pytest.raises(WebDavError, match="userinfo"):
            await probe_auth(str(server.make_url("/userinfo")))


async def test_probe_reuses_caller_session_and_timeout() -> None:
    """probe_auth uses caller-supplied session and timeout without closing the session."""

    async def handle_propfind(_req: web.Request) -> web.Response:
        return web.Response(
            status=401,
            headers={"WWW-Authenticate": 'Digest realm="Baikal", qop="auth"'},
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/dav/", handle_propfind)

    async with TestServer(app) as server, aiohttp.ClientSession() as session:
        methods = await probe_auth(
            str(server.make_url("/dav/")),
            session=session,
            timeout=aiohttp.ClientTimeout(total=5.0),
        )
        assert not session.closed
        assert [(m.scheme, m.realm) for m in methods] == [("digest", "Baikal")]


@pytest.mark.parametrize(
    ("challenge", "expected"),
    [
        pytest.param("Basic", "basic", id="basic"),
        pytest.param("Bearer", "oauth", id="oidc-discovery"),
    ],
)
async def test_probe_keeps_cookies_apart_from_caller_session(
    challenge: str, expected: str
) -> None:
    """The probe neither sends the cookies of the caller session nor changes them."""
    received: list[dict[str, str]] = []

    async def handle_propfind(req: web.Request) -> web.Response:
        received.append(dict(req.cookies))
        response = web.Response(
            status=401, headers={"WWW-Authenticate": f'{challenge} realm="Test"'}
        )
        response.set_cookie("login", "probe")
        return response

    async def handle_discovery(req: web.Request) -> web.Response:
        received.append(dict(req.cookies))
        response = web.json_response(
            {
                "authorization_endpoint": "https://auth.example.com/authorize",
                "token_endpoint": "https://auth.example.com/token",
            }
        )
        response.set_cookie("login", "discovery")
        return response

    app = web.Application()
    app.router.add_route("PROPFIND", "/dav/", handle_propfind)
    app.router.add_get("/.well-known/openid-configuration", handle_discovery)

    # The default cookie jar ignores cookies of IP address hosts.
    jar = aiohttp.CookieJar(unsafe=True)
    async with (
        TestServer(app) as server,
        aiohttp.ClientSession(cookie_jar=jar) as session,
    ):
        jar.update_cookies({"login": "bob"}, server.make_url("/"))
        methods = await probe_auth(str(server.make_url("/dav/")), session=session)

    assert [(m.scheme, m.realm) for m in methods] == [(expected, "Test")]
    assert not any(received)
    assert [(cookie.key, cookie.value) for cookie in jar] == [("login", "bob")]


async def test_probe_303_switches_to_get_without_body() -> None:
    """303 See Other switches probe to GET without request body or Depth/Content-Type (RFC 9110 §15.4.4)."""
    seen: list[tuple[str, bytes, str | None, str | None]] = []

    async def start(_req: web.Request) -> web.Response:
        return web.Response(status=303, headers={"Location": "/target"})

    async def target(req: web.Request) -> web.Response:
        seen.append(
            (
                req.method,
                await req.read(),
                req.headers.get("Content-Type"),
                req.headers.get("Depth"),
            )
        )
        return web.Response(
            status=401,
            headers={"WWW-Authenticate": 'Basic realm="Target"'},
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/start", start)
    app.router.add_route("*", "/target", target)

    async with TestServer(app) as server:
        methods = await probe_auth(str(server.make_url("/start")))

    assert [(m.scheme, m.realm) for m in methods] == [("basic", "Target")]
    assert seen == [("GET", b"", None, None)]


async def test_probe_rejects_https_to_http_downgrade() -> None:
    """probe_auth refuses HTTPS-to-HTTP redirect downgrades."""
    resp = web.Response(status=301, headers={"Location": "http://example.com/dav/"})

    class _FakeRespCtx:
        async def __aenter__(self) -> web.Response:
            return resp

        async def __aexit__(self, *_args: object) -> None:
            return None

    async with aiohttp.ClientSession() as session:
        with (
            patch.object(session, "request", return_value=_FakeRespCtx()),
            pytest.raises(WebDavError, match="HTTPS-to-HTTP"),
        ):
            await probe_auth("https://example.com/.well-known/caldav", session=session)


async def test_probe_oidc_discovery_reuses_caller_session() -> None:
    """probe_auth threads caller session into discover_oauth_config without closing it."""

    async def handle_discovery(_req: web.Request) -> web.Response:
        return web.json_response(
            {
                "issuer": "https://auth.example.com",
                "authorization_endpoint": "https://auth.example.com/authorize",
                "token_endpoint": "https://auth.example.com/token",
            }
        )

    async def handle_propfind(_req: web.Request) -> web.Response:
        return web.Response(
            status=401, headers={"WWW-Authenticate": 'Bearer realm="Test"'}
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/dav/", handle_propfind)
    app.router.add_get("/.well-known/openid-configuration", handle_discovery)

    async with TestServer(app) as server, aiohttp.ClientSession() as session:
        methods = await probe_auth(str(server.make_url("/dav/")), session=session)
        assert not session.closed
        assert len(methods) == 1
        assert methods[0].scheme == "oauth"
        assert methods[0].oauth_config is not None
        assert methods[0].oauth_config.token_uri == "https://auth.example.com/token"
