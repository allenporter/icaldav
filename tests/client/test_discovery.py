"""Unit and loopback tests for CalDavClient HTTP autodiscovery (RFC 6764 / 5397 / 4791)."""

import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from unittest.mock import patch

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from icaldav.client.client import CalDavClient
from icaldav.client.discovery import (
    CalendarInfo,
    _discovery_targets,
    _DiscoveryState,
    _parse_http_url,
    _resolve_discovery_url,
)
from icaldav.client.exceptions import (
    CalDavAuthError,
    CalDavError,
    CalDavResponseTooLargeError,
)
from icaldav.server import CalendarLimits, create_app
from icaldav.server.auth import HttpAuthConfig
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import MemoryPrincipalStore
from icaldav.store.types import CollectionKind, PrincipalInfo
from icaldav.webdav.client.auth import AuthProvider, BasicAuth
from icaldav.webdav.client.redirects import url_origin
from icaldav.webdav.protocol import DAV
from icaldav.webdav.server.auth import dict_basic_verifier
from icaldav.webdav.store.types import CollectionPath

_MULTISTATUS_NS = 'xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"'


def _multistatus(*responses: str) -> web.Response:
    body = (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f"<d:multistatus {_MULTISTATUS_NS}>{''.join(responses)}</d:multistatus>"
    )
    return web.Response(
        status=207,
        body=body.encode("utf-8"),
        content_type="application/xml",
    )


def _prop_response(href: str, ok_xml: str, err_xml: str = "") -> str:
    err_block = (
        f"<d:propstat><d:prop>{err_xml}</d:prop>"
        f"<d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>"
        if err_xml
        else ""
    )
    return (
        f"<d:response><d:href>{href}</d:href>"
        f"<d:propstat><d:prop>{ok_xml}</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>"
        f"{err_block}</d:response>"
    )


@asynccontextmanager
async def _client_for(
    app: web.Application, *, auth: AuthProvider | None = None
) -> AsyncGenerator[tuple[CalDavClient, str]]:
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session, auth=auth) as client,
    ):
        yield client, str(server.make_url("")).rstrip("/")


def _make_full_discovery_app(
    *,
    redirect_status: int = 301,
    well_known_location: str = "/dav/",
    principal_href: str = "/principals/alice/",
    home_hrefs: list[str] | None = None,
    calendars_xml: str | None = None,
) -> tuple[web.Application, list[tuple[str, str, str | None]]]:
    """Build a minimal fake CalDAV server recording `(method, path, depth)`."""
    recorded: list[tuple[str, str, str | None]] = []
    homes = home_hrefs if home_hrefs is not None else ["/calendars/alice/"]
    cal_items = (
        calendars_xml
        if calendars_xml is not None
        else (
            _prop_response(
                "/calendars/alice/",
                "<d:resourcetype><d:collection/></d:resourcetype><d:displayname>Home</d:displayname>",
            )
            + _prop_response(
                "/calendars/alice/work/",
                "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>"
                "<d:displayname>Work</d:displayname>"
                "<c:calendar-description>Work events</c:calendar-description>",
            )
            + _prop_response(
                "/calendars/alice/empty-meta/",
                "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>"
                "<d:displayname/>"
                "<c:calendar-description/>",
            )
            + _prop_response(
                "/calendars/alice/event.ics",
                "<d:resourcetype/><d:displayname>Event</d:displayname>",
            )
        )
    )

    async def handle_well_known(request: web.Request) -> web.Response:
        recorded.append((request.method, request.path, request.headers.get("Depth")))
        return web.Response(
            status=redirect_status, headers={"Location": well_known_location}
        )

    async def handle_dav(request: web.Request) -> web.Response:
        recorded.append((request.method, request.path, request.headers.get("Depth")))
        root = ET.fromstring(await request.read())
        assert root.find(f".//{{{DAV}}}current-user-principal") is not None
        return _multistatus(
            _prop_response(
                "/dav/",
                f"<d:current-user-principal><d:href>{principal_href}</d:href></d:current-user-principal>",
            )
        )

    async def handle_principal(request: web.Request) -> web.Response:
        recorded.append((request.method, request.path, request.headers.get("Depth")))
        href_tags = "".join(f"<d:href>{h}</d:href>" for h in homes)
        return _multistatus(
            _prop_response(
                "/principals/alice/",
                f"<c:calendar-home-set>{href_tags}</c:calendar-home-set>",
            )
        )

    async def handle_home(request: web.Request) -> web.Response:
        recorded.append((request.method, request.path, request.headers.get("Depth")))
        return _multistatus(cal_items)

    app = web.Application()
    app.router.add_route("PROPFIND", "/.well-known/caldav", handle_well_known)
    app.router.add_route("PROPFIND", "/dav/", handle_dav)
    app.router.add_route("PROPFIND", "/principals/alice/", handle_principal)
    app.router.add_route("PROPFIND", "/calendars/alice/", handle_home)
    return app, recorded


class _CountingAuth(AuthProvider):
    """Test AuthProvider counting how many times headers are requested."""

    def __init__(self, header: str) -> None:
        self.header = header
        self.calls = 0

    async def get_auth_header(
        self, session: aiohttp.ClientSession | None = None
    ) -> str:
        self.calls += 1
        return self.header


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
async def test_discover_calendars_follows_redirects_preserving_propfind(
    status: int,
) -> None:
    """Discovery follows 301/302/303/307/308 redirects while keeping PROPFIND and Depth."""
    app, recorded = _make_full_discovery_app(redirect_status=status)
    async with _client_for(app) as (client, base):
        calendars = await client.discover_calendars(base)
        assert calendars == [
            CalendarInfo(
                url=f"{base}/calendars/alice/work/",
                displayname="Work",
                description="Work events",
            ),
            CalendarInfo(
                url=f"{base}/calendars/alice/empty-meta/",
                displayname=None,
                description=None,
            ),
        ]
        assert recorded == [
            ("PROPFIND", "/.well-known/caldav", "0"),
            ("PROPFIND", "/dav/", "0"),
            ("PROPFIND", "/principals/alice/", "0"),
            ("PROPFIND", "/calendars/alice/", "1"),
        ]


def test_discovery_state_advance_trusted_partition() -> None:
    """Discovery keeps auth across iCloud HTTPS:443 partitions but permanently drops after untrusted hops."""
    state = _DiscoveryState(
        auth_origin=("https", "caldav.icloud.com", 443), require_https=True
    )
    on_p49 = state.advance(("https", "p49-caldav.icloud.com", 443))
    assert on_p49.auth_allowed is True
    assert on_p49.require_https is True

    on_p50 = on_p49.advance(("https", "p50-caldav.icloud.com", 443))
    assert on_p50.auth_allowed is True
    assert on_p50.advance(("https", "caldav.icloud.com", 443)).auth_allowed is True

    via_evil = on_p49.advance(("https", "evil.example", 443))
    assert via_evil.auth_allowed is False
    assert (
        via_evil.advance(("https", "p49-caldav.icloud.com", 443)).auth_allowed is False
    )

    http_state = _DiscoveryState(
        auth_origin=("http", "caldav.icloud.com", 80), require_https=False
    )
    assert (
        http_state.advance(("https", "p49-caldav.icloud.com", 443)).auth_allowed
        is False
    )


async def test_discover_calendars_keeps_auth_across_trusted_partition_redirect() -> (
    None
):
    """Discovery keeps Authorization across a trusted partition redirect and matches front-door hrefs."""
    partition_auth: list[str | None] = []
    partition_app = web.Application()
    front_app = web.Application()
    front_base = ""

    async def handle_dav(request: web.Request) -> web.Response:
        partition_auth.append(request.headers.get("Authorization"))
        return _multistatus(
            _prop_response(
                f"{front_base}/other/",
                "<d:current-user-principal><d:href>/wrong/</d:href></d:current-user-principal>",
            ),
            _prop_response(
                f"{front_base}/dav/",
                "<d:current-user-principal><d:href>/123/principal/</d:href></d:current-user-principal>",
            ),
            _prop_response(
                f"{partition_base}/dav/",
                "<d:current-user-principal><d:href>/123/exact/</d:href></d:current-user-principal>",
            ),
        )

    async def handle_principal(request: web.Request) -> web.Response:
        partition_auth.append(request.headers.get("Authorization"))
        return _multistatus(
            _prop_response(
                "/123/exact/",
                "<c:calendar-home-set><d:href>/123/calendars/</d:href></c:calendar-home-set>",
            )
        )

    async def handle_home(request: web.Request) -> web.Response:
        partition_auth.append(request.headers.get("Authorization"))
        return _multistatus(
            _prop_response(
                "/123/calendars/home/",
                "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>"
                "<d:displayname>Home</d:displayname>",
            )
        )

    partition_app.router.add_route("PROPFIND", "/dav/", handle_dav)
    partition_app.router.add_route("PROPFIND", "/123/exact/", handle_principal)
    partition_app.router.add_route("PROPFIND", "/123/calendars/", handle_home)

    async with TestServer(partition_app) as partition_server:
        partition_base = str(partition_server.make_url("")).rstrip("/")
        partition_url = str(partition_server.make_url("/dav/"))
        partition_origin = ("http", partition_server.host, partition_server.port)

        async def handle_wk(request: web.Request) -> web.Response:
            return web.Response(status=301, headers={"Location": partition_url})

        front_app.router.add_route("PROPFIND", "/.well-known/caldav", handle_wk)
        auth = _CountingAuth("Basic dXNlcjpwYXNz")
        async with _client_for(front_app, auth=auth) as (client, base):
            front_base = base
            front_origin = url_origin(base)
            with patch(
                "icaldav.client.discovery.is_trusted_partition_origin",
                side_effect=lambda src, dst: {src, dst}
                == {front_origin, partition_origin},
            ):
                calendars = await client.discover_calendars(base)
            assert calendars == [
                CalendarInfo(
                    url=str(partition_server.make_url("/123/calendars/home/")),
                    displayname="Home",
                )
            ]
            assert auth.calls == 4
            assert partition_auth == ["Basic dXNlcjpwYXNz"] * 3


async def test_discover_principal_matches_front_door_href_on_partition() -> None:
    """Multi-item Depth: 0 response on partition matches a front-door href when no exact match exists."""
    partition_app = web.Application()
    front_app = web.Application()
    front_base = ""

    async def handle_dav(request: web.Request) -> web.Response:
        return _multistatus(
            _prop_response(
                f"{front_base}/other/",
                "<d:current-user-principal><d:href>/wrong/</d:href></d:current-user-principal>",
            ),
            _prop_response(
                f"{front_base}/dav/",
                "<d:current-user-principal><d:href>/123/principal/</d:href></d:current-user-principal>",
            ),
        )

    partition_app.router.add_route("PROPFIND", "/dav/", handle_dav)

    async with TestServer(partition_app) as partition_server:
        partition_url = str(partition_server.make_url("/dav/"))
        partition_origin = ("http", partition_server.host, partition_server.port)

        async def handle_wk(request: web.Request) -> web.Response:
            return web.Response(status=301, headers={"Location": partition_url})

        front_app.router.add_route("PROPFIND", "/.well-known/caldav", handle_wk)
        async with _client_for(front_app) as (client, base):
            front_base = base
            front_origin = url_origin(base)
            with patch(
                "icaldav.client.discovery.is_trusted_partition_origin",
                side_effect=lambda src, dst: {src, dst}
                == {front_origin, partition_origin},
            ):
                assert await client.discover_principal(base) == str(
                    partition_server.make_url("/123/principal/")
                )


async def test_discover_principal_drops_auth_on_untrusted_bounce_to_partition() -> None:
    """Redirecting front_door -> evil -> partition strips Authorization permanently."""
    evil_auth: list[str | None] = []
    partition_auth: list[str | None] = []
    partition_app = web.Application()
    evil_app = web.Application()
    front_app = web.Application()

    async def handle_partition(request: web.Request) -> web.Response:
        partition_auth.append(request.headers.get("Authorization"))
        return web.Response(
            status=401, headers={"WWW-Authenticate": 'Basic realm="iCloud"'}
        )

    partition_app.router.add_route("PROPFIND", "/123/principal/", handle_partition)

    async with TestServer(partition_app) as partition_server:
        partition_url = str(partition_server.make_url("/123/principal/"))
        partition_origin = ("http", partition_server.host, partition_server.port)

        async def handle_evil(request: web.Request) -> web.Response:
            evil_auth.append(request.headers.get("Authorization"))
            return web.Response(status=302, headers={"Location": partition_url})

        evil_app.router.add_route("PROPFIND", "/bounce/", handle_evil)

        async with TestServer(evil_app) as evil_server:
            evil_url = str(evil_server.make_url("/bounce/"))

            async def handle_wk(request: web.Request) -> web.Response:
                return web.Response(status=301, headers={"Location": evil_url})

            front_app.router.add_route("PROPFIND", "/.well-known/caldav", handle_wk)
            auth = _CountingAuth("Basic dXNlcjpwYXNz")
            async with _client_for(front_app, auth=auth) as (client, base):
                front_origin = url_origin(base)
                with patch(
                    "icaldav.client.discovery.is_trusted_partition_origin",
                    side_effect=lambda src, dst: {src, dst}
                    == {front_origin, partition_origin},
                ):
                    with pytest.raises(CalDavAuthError):
                        await client.discover_principal(base)
                assert auth.calls == 1
                assert evil_auth == [None]
                assert partition_auth == [None]


@pytest.mark.parametrize(
    ("home_href", "home_dup_href", "cal_href", "cal_dup_href"),
    [
        (
            "/calendars/alice/",
            "/calendars/alice",
            "/calendars/alice/work/",
            "/calendars/alice/work",
        ),
        (
            "/calendars/alice%40example.com/",
            "/calendars/alice@example.com",
            "/calendars/alice%40example.com/work/",
            "/calendars/alice@example.com/work",
        ),
    ],
    ids=["trailing-slash", "percent-encoded-at"],
)
async def test_discover_calendars_deduplicates_homes_and_calendars(
    home_href: str,
    home_dup_href: str,
    cal_href: str,
    cal_dup_href: str,
) -> None:
    """Equivalent home-set hrefs are fetched once (preserving wire encoding) and duplicate calendars once."""
    home_a_raw_paths: list[str] = []

    async def handle_dav(request: web.Request) -> web.Response:
        return _multistatus(
            _prop_response(
                "/dav/",
                "<d:current-user-principal><d:href>/principals/alice/</d:href></d:current-user-principal>",
            )
        )

    async def handle_principal(request: web.Request) -> web.Response:
        return _multistatus(
            _prop_response(
                "/principals/alice/",
                "<c:calendar-home-set>"
                f"<d:href>{home_href}</d:href>"
                f"<d:href>{home_dup_href}</d:href>"
                "<d:href>/calendars/shared/</d:href>"
                "</c:calendar-home-set>",
            )
        )

    async def handle_alice_home(request: web.Request) -> web.Response:
        home_a_raw_paths.append(request.raw_path)
        return _multistatus(
            _prop_response(
                cal_href,
                "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype><d:displayname>Work</d:displayname>",
            )
        )

    async def handle_shared_home(request: web.Request) -> web.Response:
        return _multistatus(
            _prop_response(
                cal_dup_href,
                "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype><d:displayname>Work Dup</d:displayname>",
            )
            + _prop_response(
                "/calendars/shared/",
                "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype><d:displayname>Shared Calendar</d:displayname>",
            )
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/dav/", handle_dav)
    app.router.add_route("PROPFIND", "/principals/alice/", handle_principal)
    app.router.add_route("PROPFIND", "/calendars/shared/", handle_shared_home)
    app.router.add_route("PROPFIND", "/calendars/{user}/", handle_alice_home)

    async with _client_for(app) as (client, base):
        calendars = await client.discover_calendars(f"{base}/dav/")
        assert calendars == [
            CalendarInfo(url=f"{base}{cal_href}", displayname="Work"),
            CalendarInfo(
                url=f"{base}/calendars/shared/", displayname="Shared Calendar"
            ),
        ]
        assert home_a_raw_paths == [home_href]


async def test_list_calendars_handles_calendar_home_relative_href_and_dedup() -> None:
    """list_calendars includes a calendar home collection, resolves relative hrefs, and deduplicates."""
    app = web.Application()

    async def handle_home(request: web.Request) -> web.Response:
        return _multistatus(
            _prop_response(
                "/home/",
                "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>",
            )
            + _prop_response(
                "work/",
                "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype><d:displayname>Work</d:displayname>",
            )
            + _prop_response(
                "/home/work",
                "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype><d:displayname>Work Dup</d:displayname>",
            )
        )

    app.router.add_route("PROPFIND", "/home/", handle_home)

    async with _client_for(app) as (client, base):
        assert await client.list_calendars(f"{base}/home/") == [
            CalendarInfo(url=f"{base}/home/", displayname=None, description=None),
            CalendarInfo(
                url=f"{base}/home/work/", displayname="Work", description=None
            ),
        ]


async def test_discover_principal_explicit_context_path_no_well_known() -> None:
    """Explicit non-root context path is probed directly without trying /.well-known/caldav."""
    seen: list[str] = []

    async def handle_dav(request: web.Request) -> web.Response:
        seen.append(request.path)
        return _multistatus(
            _prop_response(
                "/custom/dav/",
                "<d:current-user-principal><d:href>/principals/alice/</d:href></d:current-user-principal>",
            )
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/custom/dav/", handle_dav)

    async with _client_for(app) as (client, base):
        assert await client.discover_principal(f"{base}/custom/dav/") == (
            f"{base}/principals/alice/"
        )
        assert seen == ["/custom/dav/"]


@pytest.mark.parametrize(
    "input_suffix", ["", "/", "/.well-known/caldav", "/.well-known/caldav/"]
)
@pytest.mark.parametrize("wk_status", [404, 405])
async def test_discover_principal_falls_back_to_root_on_404_or_405(
    input_suffix: str,
    wk_status: int,
) -> None:
    """When /.well-known/caldav returns 404 or 405, discovery falls back to /."""
    seen: list[str] = []

    async def handle_wk(request: web.Request) -> web.Response:
        seen.append(request.path)
        return web.Response(status=wk_status)

    async def handle_root(request: web.Request) -> web.Response:
        seen.append(request.path)
        return _multistatus(
            _prop_response(
                "/",
                "<d:current-user-principal><d:href>/principals/alice/</d:href></d:current-user-principal>",
            )
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/.well-known/caldav", handle_wk)
    app.router.add_route("PROPFIND", "/", handle_root)

    async with _client_for(app) as (client, base):
        assert await client.discover_principal(f"{base}{input_suffix}") == (
            f"{base}/principals/alice/"
        )
        assert seen == ["/.well-known/caldav", "/"]


async def test_discover_principal_does_not_fallback_on_401() -> None:
    """HTTP 401 on /.well-known/caldav raises CalDavAuthError immediately without falling back."""
    seen: list[str] = []

    async def handle_wk(request: web.Request) -> web.Response:
        seen.append(request.path)
        return web.Response(
            status=401, headers={"WWW-Authenticate": 'Basic realm="CalDAV"'}
        )

    async def handle_root(request: web.Request) -> web.Response:
        seen.append(request.path)
        return _multistatus()

    app = web.Application()
    app.router.add_route("PROPFIND", "/.well-known/caldav", handle_wk)
    app.router.add_route("PROPFIND", "/", handle_root)

    async with _client_for(app) as (client, base):
        with pytest.raises(CalDavAuthError) as exc_info:
            await client.discover_principal(f"{base}/")
        assert exc_info.value.status == 401
        assert seen == ["/.well-known/caldav"]


@pytest.mark.parametrize("redirect_target", ["/", "/dav/"])
async def test_discover_principal_no_root_fallback_after_same_origin_redirect(
    redirect_target: str,
) -> None:
    """404 from a same-origin redirect target does not fall back to /."""
    seen: list[str] = []

    async def handle_wk(request: web.Request) -> web.Response:
        seen.append(request.path)
        return web.Response(status=301, headers={"Location": redirect_target})

    async def handle_missing(request: web.Request) -> web.Response:
        seen.append(request.path)
        return web.Response(status=404)

    app = web.Application()
    app.router.add_route("PROPFIND", "/.well-known/caldav", handle_wk)
    app.router.add_route("PROPFIND", redirect_target, handle_missing)
    if redirect_target != "/":
        app.router.add_route("PROPFIND", "/", handle_missing)

    async with _client_for(app) as (client, base):
        with pytest.raises(aiohttp.ClientResponseError) as exc_info:
            await client.discover_principal(f"{base}/")
        assert exc_info.value.status == 404
        assert seen == ["/.well-known/caldav", redirect_target]


async def test_discover_principal_no_root_fallback_after_cross_origin_redirect() -> (
    None
):
    """If /.well-known/caldav redirects to another origin returning 404, initial / is not probed."""
    origin_seen: list[str] = []
    other_app = web.Application()

    async def handle_other_missing(request: web.Request) -> web.Response:
        return web.Response(status=404)

    other_app.router.add_route("PROPFIND", "/dav/", handle_other_missing)

    async with TestServer(other_app) as other_server:
        origin_app = web.Application()

        async def handle_wk(request: web.Request) -> web.Response:
            origin_seen.append(request.path)
            return web.Response(
                status=301, headers={"Location": str(other_server.make_url("/dav/"))}
            )

        async def handle_root(request: web.Request) -> web.Response:
            origin_seen.append(request.path)
            return _multistatus()

        origin_app.router.add_route("PROPFIND", "/.well-known/caldav", handle_wk)
        origin_app.router.add_route("PROPFIND", "/", handle_root)

        async with _client_for(origin_app) as (client, base):
            with pytest.raises(aiohttp.ClientResponseError) as exc_info:
                await client.discover_principal(f"{base}/")
            assert exc_info.value.status == 404
            assert origin_seen == ["/.well-known/caldav"]


async def test_discover_auth_stays_disabled_across_a_to_b_to_a_redirects() -> None:
    """Redirecting A -> B -> A permanently drops self.auth for the remainder of the request."""
    a_auth: list[str | None] = []
    b_app = web.Application()
    a_app = web.Application()
    a_final_url = ""

    async def handle_b(request: web.Request) -> web.Response:
        assert request.headers.get("Authorization") is None
        return web.Response(status=302, headers={"Location": a_final_url})

    b_app.router.add_route("PROPFIND", "/bounce/", handle_b)

    async with TestServer(b_app) as b_server:
        b_url = str(b_server.make_url("/bounce/"))

        async def handle_wk(request: web.Request) -> web.Response:
            a_auth.append(request.headers.get("Authorization"))
            return web.Response(status=301, headers={"Location": b_url})

        async def handle_back(request: web.Request) -> web.Response:
            a_auth.append(request.headers.get("Authorization"))
            return web.Response(
                status=401, headers={"WWW-Authenticate": 'Basic realm="A"'}
            )

        a_app.router.add_route("PROPFIND", "/.well-known/caldav", handle_wk)
        a_app.router.add_route("PROPFIND", "/back/", handle_back)

        auth = _CountingAuth("Bearer secret")
        async with _client_for(a_app, auth=auth) as (client, base):
            a_final_url = f"{base}/back/"
            with pytest.raises(CalDavAuthError) as exc_info:
                await client.discover_principal(f"{base}/")
            assert exc_info.value.url == a_final_url
            assert auth.calls == 1
            assert a_auth == ["Bearer secret", None]


async def test_discover_calendars_auth_stays_disabled_when_b_points_back_to_a() -> None:
    """If principal on B returns a calendar-home-set back on A, auth stays disabled."""
    home_auth: list[str | None] = []
    b_app = web.Application()
    a_app = web.Application()
    a_home_url = ""

    async def handle_b_principal(request: web.Request) -> web.Response:
        assert request.headers.get("Authorization") is None
        return _multistatus(
            _prop_response(
                "/principals/alice/",
                f"<c:calendar-home-set><d:href>{a_home_url}</d:href></c:calendar-home-set>",
            )
        )

    b_app.router.add_route("PROPFIND", "/principals/alice/", handle_b_principal)

    async with TestServer(b_app) as b_server:
        b_principal = str(b_server.make_url("/principals/alice/"))

        async def handle_dav(request: web.Request) -> web.Response:
            return _multistatus(
                _prop_response(
                    "/dav/",
                    f"<d:current-user-principal><d:href>{b_principal}</d:href></d:current-user-principal>",
                )
            )

        async def handle_a_home(request: web.Request) -> web.Response:
            home_auth.append(request.headers.get("Authorization"))
            return web.Response(
                status=401, headers={"WWW-Authenticate": 'Basic realm="A"'}
            )

        a_app.router.add_route("PROPFIND", "/dav/", handle_dav)
        a_app.router.add_route("PROPFIND", "/calendars/alice/", handle_a_home)

        auth = _CountingAuth("Bearer secret")
        async with _client_for(a_app, auth=auth) as (client, base):
            a_home_url = f"{base}/calendars/alice/"
            with pytest.raises(CalDavAuthError) as exc_info:
                await client.discover_calendars(f"{base}/dav/")
            assert exc_info.value.url == a_home_url
            assert auth.calls == 1
            assert home_auth == [None]


async def test_discover_strips_auth_on_cross_origin_home_href() -> None:
    """Cross-origin calendar-home-set href omits Authorization without calling the auth provider."""
    other_auth_headers: list[str | None] = []
    other_app = web.Application()

    async def handle_other(request: web.Request) -> web.Response:
        other_auth_headers.append(request.headers.get("Authorization"))
        return web.Response(
            status=401, headers={"WWW-Authenticate": 'Basic realm="Other"'}
        )

    other_app.router.add_route("PROPFIND", "/calendars/alice/", handle_other)

    async with TestServer(other_app) as other_server:
        other_home = str(other_server.make_url("/calendars/alice/"))
        href_app, _ = _make_full_discovery_app(home_hrefs=[other_home])
        auth = _CountingAuth("Bearer secret")
        async with _client_for(href_app, auth=auth) as (client, base):
            with pytest.raises(CalDavAuthError) as exc_info:
                await client.discover_calendars(f"{base}/")
            assert exc_info.value.url == other_home
            assert auth.calls == 3  # well-known, /dav/, principal only
            assert other_auth_headers == [None]


async def test_discover_preserves_percent_encoded_hrefs() -> None:
    """Percent-encoded href segments like `%40` survive resolution and follow-up requests."""
    requested_raw_paths: list[str] = []

    async def handle_dav(request: web.Request) -> web.Response:
        return _multistatus(
            _prop_response(
                "/dav/",
                "<d:current-user-principal><d:href>/principals/alice%40example.com/</d:href></d:current-user-principal>",
            )
        )

    async def handle_principal(request: web.Request) -> web.Response:
        requested_raw_paths.append(request.raw_path)
        return _multistatus(
            _prop_response(
                "/principals/alice%40example.com/",
                "<c:calendar-home-set><d:href>/calendars/alice%40example.com/</d:href></c:calendar-home-set>",
            )
        )

    async def handle_home(request: web.Request) -> web.Response:
        requested_raw_paths.append(request.raw_path)
        return _multistatus(
            _prop_response(
                "/calendars/alice%40example.com/work/",
                "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype><d:displayname>Work</d:displayname>",
            )
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/dav/", handle_dav)
    app.router.add_route("PROPFIND", "/principals/{user}/", handle_principal)
    app.router.add_route("PROPFIND", "/calendars/{user}/", handle_home)

    async with _client_for(app) as (client, base):
        cals = await client.discover_calendars(f"{base}/dav/")
        assert cals == [
            CalendarInfo(
                url=f"{base}/calendars/alice%40example.com/work/",
                displayname="Work",
            )
        ]
        assert requested_raw_paths == [
            "/principals/alice%40example.com/",
            "/calendars/alice%40example.com/",
        ]


async def test_discover_principal_selects_matching_item_in_multistatus() -> None:
    """When Depth: 0 returns multiple entries, the one matching final_url is selected."""
    app = web.Application()

    async def handle_dav(request: web.Request) -> web.Response:
        return _multistatus(
            _prop_response(
                "/other/",
                "<d:current-user-principal><d:href>/principals/wrong/</d:href></d:current-user-principal>",
            ),
            _prop_response(
                "/dav/",
                "<d:current-user-principal><d:href>/principals/alice/</d:href></d:current-user-principal>",
            ),
        )

    async def handle_ambiguous(request: web.Request) -> web.Response:
        return _multistatus(
            _prop_response("/a/", "<d:displayname>A</d:displayname>"),
            _prop_response("/b/", "<d:displayname>B</d:displayname>"),
        )

    app.router.add_route("PROPFIND", "/dav/", handle_dav)
    app.router.add_route("PROPFIND", "/ambiguous/", handle_ambiguous)

    async with _client_for(app) as (client, base):
        assert await client.discover_principal(f"{base}/dav/") == (
            f"{base}/principals/alice/"
        )
        with pytest.raises(CalDavError, match="did not include target resource"):
            await client.discover_principal(f"{base}/ambiguous/")


def _make_redirect_response(status: int, locations: list[str]) -> web.Response:
    resp = web.Response(status=status)
    for loc in locations:
        resp.headers.add("Location", loc)
    return resp


@pytest.mark.parametrize(
    "response_factory",
    [
        lambda: _make_redirect_response(307, ["/target/"]),
        lambda: _make_redirect_response(301, []),
        lambda: _make_redirect_response(302, ["/a/", "/b/"]),
        lambda: _make_redirect_response(301, ["   "]),
        lambda: _make_redirect_response(301, ["/a/ /b/"]),
        lambda: _make_redirect_response(301, ["/a/\\b/"]),
        lambda: web.Response(
            status=207, text="<html>not xml</html>", content_type="text/html"
        ),
        lambda: web.Response(
            status=207,
            text='<d:other xmlns:d="DAV:"/>',
            content_type="application/xml",
        ),
    ],
    ids=[
        "redirect-loop",
        "missing-location",
        "duplicate-location",
        "empty-location",
        "space-location",
        "backslash-location",
        "malformed-xml",
        "wrong-root-tag",
    ],
)
async def test_discover_rejects_bad_redirects_and_xml(
    response_factory: Callable[[], web.Response],
) -> None:
    """Redirect loops, invalid Location headers, and malformed/wrong-root 207 XML raise CalDavError."""

    async def handler(request: web.Request) -> web.Response:
        return response_factory()

    app = web.Application()
    app.router.add_route("PROPFIND", "/target/", handler)

    async with _client_for(app) as (client, base):
        with pytest.raises(CalDavError):
            await client.discover_principal(f"{base}/target/")


async def test_list_calendars_rejects_malformed_207_xml() -> None:
    """Malformed 207 XML in list_calendars raises CalDavError instead of returning []."""

    async def handler(request: web.Request) -> web.Response:
        return web.Response(
            status=207, text="<html>broken</html>", content_type="text/html"
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/home/", handler)

    async with _client_for(app) as (client, base):
        with pytest.raises(CalDavError):
            await client.list_calendars(f"{base}/home/")


async def test_discover_rejects_200_html_response() -> None:
    """Non-207 HTTP 200 responses raise ClientResponseError instead of parsing as XML."""

    async def handler(request: web.Request) -> web.Response:
        return web.Response(
            status=200, text="<html>login</html>", content_type="text/html"
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/dav/", handler)

    async with _client_for(app) as (client, base):
        with pytest.raises(aiohttp.ClientResponseError) as exc_info:
            await client.discover_principal(f"{base}/dav/")
        assert exc_info.value.status == 200


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "ftp://example.com/",
        "https://@example.com/",
        "https://user:pass@example.com/",
        "https://example.com/a\rb/",
        "https://example.com/dav/\n",
        "https://example.com/café/",
        "https://example.com/dav/#frag",
        "https://example.com\\evil/",
        "https://example.com:99999/",
    ],
)
async def test_discover_rejects_invalid_input_urls(bad_url: str) -> None:
    """Malformed, non-HTTP(S), non-ASCII, userinfo, control-char, or fragment URLs raise ValueError."""
    async with CalDavClient() as client:
        with pytest.raises(ValueError):
            await client.discover_principal(bad_url)


@pytest.mark.parametrize(
    ("method_name", "response_xml", "match"),
    [
        (
            "discover_principal",
            _prop_response(
                "/target/",
                "<d:current-user-principal><d:unauthenticated/></d:current-user-principal>",
            ),
            "unauthenticated or empty",
        ),
        (
            "discover_principal",
            _prop_response(
                "/target/",
                "<d:current-user-principal><d:unauthenticated/><d:href>/principals/alice/</d:href></d:current-user-principal>",
            ),
            "Invalid Multi-Status XML",
        ),
        (
            "discover_principal",
            _prop_response(
                "/target/",
                "<d:current-user-principal><d:href>/p/a/</d:href></d:current-user-principal>"
                "<d:current-user-principal><d:href>/p/b/</d:href></d:current-user-principal>",
            ),
            "Duplicate property",
        ),
        (
            "discover_principal",
            _prop_response("/target/", "", err_xml="<d:current-user-principal/>"),
            "did not return DAV:current-user-principal",
        ),
        (
            "discover_principal",
            _prop_response(
                "/target/",
                '<x:current-user-principal xmlns:x="urn:other">/evil/</x:current-user-principal>',
            ),
            "did not return DAV:current-user-principal",
        ),
        (
            "discover_principal",
            _prop_response(
                "/target/",
                "<d:current-user-principal><d:href>file:///etc/passwd</d:href></d:current-user-principal>",
            ),
            "http:// or https://",
        ),
        (
            "discover_principal",
            _prop_response(
                "/target/",
                "<d:current-user-principal><d:href>/principals/café/</d:href></d:current-user-principal>",
            ),
            "disallowed characters",
        ),
        (
            "discover_principal",
            "<d:response><d:href>/target/</d:href><d:propstat><d:prop>"
            "<d:current-user-principal><d:href>/principals/alice/</d:href></d:current-user-principal>"
            "</d:prop></d:propstat></d:response>",
            "did not return DAV:current-user-principal",
        ),
        (
            "discover_calendar_homes",
            _prop_response("/target/", "", err_xml="<c:calendar-home-set/>"),
            "did not return CALDAV:calendar-home-set",
        ),
        (
            "discover_calendar_homes",
            _prop_response(
                "/target/",
                '<x:calendar-home-set xmlns:x="urn:other"><d:href>/wrong/</d:href></x:calendar-home-set>',
            ),
            "did not return CALDAV:calendar-home-set",
        ),
    ],
    ids=[
        "unauthenticated-principal",
        "unauthenticated-plus-href",
        "duplicate-principal",
        "missing-principal",
        "spoofed-ns-principal",
        "non-http-principal-href",
        "non-ascii-principal-href",
        "missing-propstat-status",
        "missing-home-set",
        "spoofed-ns-home-set",
    ],
)
async def test_discover_rejects_invalid_discovery_properties(
    method_name: str, response_xml: str, match: str
) -> None:
    """Missing, unauthenticated, spoofed, duplicate, non-ASCII, or statusless properties raise CalDavError."""

    async def handler(request: web.Request) -> web.Response:
        return _multistatus(response_xml)

    app = web.Application()
    app.router.add_route("PROPFIND", "/target/", handler)

    async with _client_for(app) as (client, base):
        fn: Callable[[str], Awaitable[object]] = getattr(client, method_name)
        with pytest.raises(CalDavError, match=match):
            await fn(f"{base}/target/")


async def test_discover_ignores_non_standard_namespace_shadowing() -> None:
    """Non-standard namespace properties cannot shadow DAV/CALDAV discovery properties."""

    async def handler(request: web.Request) -> web.Response:
        return _multistatus(
            _prop_response(
                "/target/",
                "<d:current-user-principal><d:href>/principals/alice/</d:href></d:current-user-principal>"
                '<x:current-user-principal xmlns:x="urn:other">/evil/</x:current-user-principal>'
                "<c:calendar-home-set><d:href>/calendars/alice/</d:href></c:calendar-home-set>"
                '<x:calendar-home-set xmlns:x="urn:other">/wrong/</x:calendar-home-set>',
            )
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/target/", handler)

    async with _client_for(app) as (client, base):
        assert await client.discover_principal(f"{base}/target/") == (
            f"{base}/principals/alice/"
        )
        assert await client.discover_calendar_homes(f"{base}/target/") == [
            f"{base}/calendars/alice/"
        ]


@pytest.mark.parametrize(
    "resourcetype_xml",
    [
        "<d:resourcetype><c:calendar/></d:resourcetype>",
        '<x:resourcetype xmlns:x="urn:other"><x:collection/><x:calendar/></x:resourcetype>',
        '<d:resourcetype><d:collection/><x:calendar xmlns:x="urn:other"/></d:resourcetype>',
    ],
    ids=["missing-collection", "spoofed-resourcetype", "spoofed-calendar-tag"],
)
async def test_list_calendars_requires_dav_collection_and_caldav_calendar(
    resourcetype_xml: str,
) -> None:
    """RFC 4791 §4.2: only exact DAV:collection + CALDAV:calendar resourcetypes qualify."""

    async def handler(request: web.Request) -> web.Response:
        return _multistatus(_prop_response("/home/fake/", resourcetype_xml))

    app = web.Application()
    app.router.add_route("PROPFIND", "/home/", handler)

    async with _client_for(app) as (client, base):
        assert await client.list_calendars(f"{base}/home/") == []


async def test_discover_loopback_against_icaldav_server() -> None:
    """Loopback test against CalDavRouter verifies principal and calendar-home discovery."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/",
        email="mailto:alice@example.com",
        display_name="Alice",
    )
    store = MemoryStore()
    await store.create_collection(
        CollectionPath(path="/work"), kind=CollectionKind.CALENDAR
    )
    await store.create_collection(
        CollectionPath(path="/folder"), kind=CollectionKind.COLLECTION
    )
    app = create_app(
        store,
        principal_store=MemoryPrincipalStore([alice]),
        auth=HttpAuthConfig(
            basic_verifier=dict_basic_verifier({"alice": "secret"}),
            require_tls_for_basic=False,
        ),
        owner_href=alice.principal_path,
    )
    async with _client_for(
        app, auth=BasicAuth("alice", "secret", require_tls=False)
    ) as (client, base):
        # CalDavRouter redirects PROPFIND /.well-known/caldav with 301 to /.
        principal_url = await client.discover_principal(base)
        assert principal_url == f"{base}/principals/alice/"
        homes = await client.discover_calendar_homes(principal_url)
        assert homes == [f"{base}/"]
        calendars = await client.list_calendars(homes[0])
        assert [cal.url for cal in calendars] == [f"{base}/work/"]


def test_url_match_key_normalizes_origin_and_trailing_slash() -> None:
    """Origin case, default port, and trailing slash normalize to the same key."""
    a = _parse_http_url(
        "https://EXAMPLE.COM:443/cal/", exc_type=ValueError, allow_fragment=False
    )
    b = _parse_http_url(
        "https://example.com/cal", exc_type=ValueError, allow_fragment=False
    )
    assert a.key == b.key


@pytest.mark.parametrize(
    ("path_a", "path_b"),
    [
        (
            "/principals/users/alice@example.com/",
            "/principals/users/alice%40example.com",
        ),
        ("/calendars/my%2fcal/", "/calendars/my%2Fcal"),
        ("/calendars/na%c3%afve/", "/calendars/na%C3%AFve"),
        ("/calendars/alice%7e1/", "/calendars/alice~1"),
    ],
)
def test_url_match_key_normalizes_percent_encoding(path_a: str, path_b: str) -> None:
    """Equivalent percent-encoded paths normalize to the same comparison key."""
    a = _parse_http_url(
        f"https://example.com{path_a}", exc_type=ValueError, allow_fragment=False
    )
    b = _parse_http_url(
        f"https://example.com{path_b}", exc_type=ValueError, allow_fragment=False
    )
    assert a.key == b.key


@pytest.mark.parametrize(
    ("path_a", "path_b"),
    [
        ("/calendars/a%2Fb/", "/calendars/a/b/"),
        ("/calendars/a%3Bb/", "/calendars/a;b/"),
        ("/calendars/a%2Bb/", "/calendars/a+b/"),
        ("/calendars/a%2540b/", "/calendars/a%40b/"),
    ],
    ids=[
        "encoded-slash",
        "encoded-semicolon",
        "encoded-plus",
        "double-encoded-at",
    ],
)
def test_url_match_key_keeps_reserved_and_double_encoded_distinct(
    path_a: str, path_b: str
) -> None:
    """Encoded reserved delimiters and `%2540` do not collide in comparison keys."""
    a = _parse_http_url(
        f"https://example.com{path_a}", exc_type=ValueError, allow_fragment=False
    )
    b = _parse_http_url(
        f"https://example.com{path_b}", exc_type=ValueError, allow_fragment=False
    )
    assert a.key != b.key


async def test_discover_principal_matches_percent_encoded_href_in_multistatus() -> None:
    """discover_principal matches `%40` in DAV:href against `@` in the requested URL."""
    app = web.Application()

    async def handle_principal(request: web.Request) -> web.Response:
        return _multistatus(
            _prop_response(
                "/principals/users/other/",
                "<d:current-user-principal><d:href>/principals/other/</d:href></d:current-user-principal>",
            ),
            _prop_response(
                "/principals/users/alice%40example.com/",
                "<d:current-user-principal><d:href>/principals/users/alice%40example.com/</d:href></d:current-user-principal>",
            ),
        )

    app.router.add_route("PROPFIND", "/principals/users/{user}/", handle_principal)

    async with _client_for(app) as (client, base):
        assert (
            await client.discover_principal(
                f"{base}/principals/users/alice@example.com/"
            )
            == f"{base}/principals/users/alice%40example.com/"
        )


def test_ipv6_discovery_targets() -> None:
    """IPv6 literals remain bracketed when constructing well-known and fallback URLs."""
    initial, fallback = _discovery_targets(
        _parse_http_url("http://[::1]:8080", exc_type=ValueError, allow_fragment=False)
    )
    assert initial.url == "http://[::1]:8080/.well-known/caldav"
    assert fallback is not None
    assert fallback.url == "http://[::1]:8080/"


def test_resolve_discovery_url_rejects_https_downgrade_and_strips_fragment() -> None:
    """Server-supplied HTTP targets fail under require_https, control chars fail, and fragments are stripped."""
    with pytest.raises(CalDavError, match="HTTPS downgrade"):
        _resolve_discovery_url(
            "https://example.com/.well-known/caldav",
            "http://example.com/dav/",
            require_https=True,
        )
    for bad_ref in ("/a/\r\nX-Injected: 1", "/a/\u00a0", "/café/"):
        with pytest.raises(CalDavError):
            _resolve_discovery_url(
                "https://example.com/dav/", bad_ref, require_https=True
            )
    resolved = _resolve_discovery_url(
        "https://example.com/dav/", "/cal/#frag", require_https=True
    )
    assert resolved.url == "https://example.com/cal/"


async def test_discovery_rejects_oversized_xml_response() -> None:
    """Discovery PROPFIND enforces CalDavClient max_xml_response_bytes."""
    app, _ = _make_full_discovery_app()

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session, max_xml_response_bytes=32) as client,
    ):
        with pytest.raises(CalDavResponseTooLargeError, match="maximum allowed size"):
            await client.discover_principal(str(server.make_url("")).rstrip("/"))


async def test_list_calendars_parses_optional_calendar_limits() -> None:
    """list_calendars populates RFC 4791 §5.2.6–§5.2.9 limits on CalendarInfo."""
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        calendar_home_path="/",
        email="mailto:alice@example.com",
        display_name="Alice",
    )
    store = MemoryStore()
    await store.create_collection(
        CollectionPath(path="/work"), kind=CollectionKind.CALENDAR
    )
    app = create_app(
        store,
        principal_store=MemoryPrincipalStore([alice]),
        default_user="alice",
        owner_href=alice.principal_path,
        limits=CalendarLimits(
            min_date_time=datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC),
            max_date_time=datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC),
            max_instances=5,
            max_attendees_per_instance=12,
        ),
    )
    async with _client_for(app) as (client, base):
        calendars = await client.list_calendars(f"{base}/")
        assert calendars == [
            CalendarInfo(
                url=f"{base}/work/",
                displayname="work",
                description=None,
                min_date_time=datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC),
                max_date_time=datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC),
                max_instances=5,
                max_attendees_per_instance=12,
            )
        ]
