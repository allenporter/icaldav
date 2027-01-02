"""Unit tests for CalDavClient public interface and authentication."""

import asyncio
import functools
import gzip
import json
import time
import warnings
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import BaseTestServer, TestClient, TestServer
from aiohttp.typedefs import Handler

from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import (
    CalDavAuthError,
    CalDavConstraintError,
    CalDavError,
    CalDavInvalidDataError,
    CalDavPreconditionError,
    CalDavResponseTooLargeError,
    CalDavSyncTokenError,
    CalDavUidConflictError,
)
from icaldav.engine.models import ReportMultiStatus, ReportResource
from icaldav.protocol import CALDAV, CalDavPrivilege, CalDavProp
from icaldav.protocol import CalDavError as CalDavErrorTag
from icaldav.server.auth import HttpAuthConfig, dict_basic_verifier
from icaldav.server.router import CalDavRouter, create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.principal import MemoryPrincipalStore
from icaldav.store.types import CollectionKind, PrincipalInfo
from icaldav.webdav.auth import AuthChallenge, parse_www_authenticate
from icaldav.webdav.client.auth import (
    AuthProfile,
    AuthStore,
    BasicAuth,
    BearerAuth,
    OAuthAuth,
)
from icaldav.webdav.client.transport import RetryPolicy
from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    flatten_non_abstract_privileges,
)
from icaldav.webdav.engine.paths import format_origin
from icaldav.webdav.protocol import (
    DAV,
    DavPrivilege,
    DavProp,
    Depth,
    LockScope,
    LockType,
    Overwrite,
)
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.error import build_dav_error_xml
from icaldav.webdav.xml.lock import LockEntry
from icaldav.xml.codec import parse_supported_calendar_component_set
from icaldav.xml.report import (
    build_report_response,
    parse_calendar_multiget,
    parse_sync_collection,
)


async def test_client_context_manager() -> None:
    """Test CalDavClient lifecycle and operations using async context manager."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/work"))
        items = await client.propfind(url, depth=0)
        assert len(items) == 1
        assert items[0].is_collection is True


async def test_client_auth_error_challenge_parsing() -> None:
    """Test that 401 response with WWW-Authenticate header raises CalDavAuthError with parsed challenges."""

    async def handle_401(request: web.Request) -> web.Response:
        headers = {
            "WWW-Authenticate": 'Basic realm="TestRealm", Bearer realm="OAuthRealm"'
        }
        return web.Response(status=401, headers=headers)

    app = web.Application()
    app.router.add_route("PROPFIND", "/protected", handle_401)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/protected"))
        with pytest.raises(CalDavAuthError) as exc_info:
            await client.propfind(url)

        err = exc_info.value
        assert err.status == 401
        assert err.url == url
        assert len(err.challenges) > 0
        assert err.parse_schemes(err.challenges) == ["Basic", "Bearer"]


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        (
            ['basic realm="Acme, Inc", bearer realm="OAuth, v2"'],
            [
                AuthChallenge("basic", {"realm": "Acme, Inc"}),
                AuthChallenge("bearer", {"realm": "OAuth, v2"}),
            ],
        ),
        (
            ['Basic realm="a\\"b\\\\c, Negotiate"'],
            [AuthChallenge("Basic", {"realm": 'a"b\\c, Negotiate'})],
        ),
        (
            ['Basic realm = Acme , Error = "bad", Stale=true'],
            [
                AuthChallenge(
                    "Basic", {"realm": "Acme", "error": "bad", "stale": "true"}
                )
            ],
        ),
        (
            ['Basic realm="first", REALM="second"'],
            [AuthChallenge("Basic", {"realm": "first"})],
        ),
        (
            ['Negotiate, Basic realm="a", Digest, Bearer realm="b"'],
            [
                AuthChallenge("Negotiate", {}),
                AuthChallenge("Basic", {"realm": "a"}),
                AuthChallenge("Digest", {}),
                AuthChallenge("Bearer", {"realm": "b"}),
            ],
        ),
        (
            ['Bearer realm="one"', 'Bearer realm="two"'],
            [
                AuthChallenge("Bearer", {"realm": "one"}),
                AuthChallenge("Bearer", {"realm": "two"}),
            ],
        ),
        (
            ["Basic YII="],
            [AuthChallenge("Basic", {}, token="YII=")],
        ),
        (
            ["Basic YII= , Negotiate"],
            [
                AuthChallenge("Basic", {}, token="YII="),
                AuthChallenge("Negotiate", {}),
            ],
        ),
        (
            ['Basic realm="a", Bearer token68=='],
            [
                AuthChallenge("Basic", {"realm": "a"}),
                AuthChallenge("Bearer", {}, token="token68=="),
            ],
        ),
        (
            ["Basic a=b"],
            [AuthChallenge("Basic", {"a": "b"})],
        ),
        (
            ["Negotiate abcdef"],
            [AuthChallenge("Negotiate", {}, token="abcdef")],
        ),
        (
            ["Negotiate, abcdef"],
            [AuthChallenge("Negotiate", {}), AuthChallenge("abcdef", {})],
        ),
        (
            [", ,", ' , Basic realm="a", , charset="UTF-8" , '],
            [AuthChallenge("Basic", {"realm": "a", "charset": "UTF-8"})],
        ),
        (['Basic realm="unterminated'], []),
        (['Basic realm="abc\\'], []),
        # Per RFC 9110 §11.2, "realm=" is valid token68 syntax (unlike "realm =").
        (["Basic realm="], [AuthChallenge("Basic", {}, token="realm=")]),
        (["Basic realm ="], []),
        (["Basic =bad"], []),
        (['Basic realm="a" junk'], []),
        (["Bearer token==extra"], []),
        (['Basic realm="a\nb"'], []),
        (
            ['Basic realm="a", Basic realm="b"'],
            [
                AuthChallenge("Basic", {"realm": "a"}),
                AuthChallenge("Basic", {"realm": "b"}),
            ],
        ),
        (
            [
                'Newauth realm="apps", type=1, title="Login to \\"apps\\"", Basic realm="simple"'
            ],
            [
                AuthChallenge(
                    "Newauth",
                    {"realm": "apps", "type": "1", "title": 'Login to "apps"'},
                ),
                AuthChallenge("Basic", {"realm": "simple"}),
            ],
        ),
        (
            ['Basic realm="a\xe9\t!"'],
            [AuthChallenge("Basic", {"realm": "a\xe9\t!"})],
        ),
        (['Basic\trealm="a"'], []),
        (['Basic realm="a\x7fb"'], []),
        (['Basic realm="a\x00b"'], []),
        (["Basic foo!bar"], []),
        (
            ['Basic realm="a", =bad'],
            [AuthChallenge("Basic", {"realm": "a"})],
        ),
        (['Basic =bad, Bearer realm="ok"'], [AuthChallenge("Bearer", {"realm": "ok"})]),
    ],
)
def test_parse_www_authenticate(
    headers: list[str], expected: list[AuthChallenge]
) -> None:
    """Test RFC 9110 WWW-Authenticate challenge parsing across valid and malformed inputs."""
    assert parse_www_authenticate(headers) == expected


def test_caldav_auth_error_parse_schemes_deduplicates_title_case() -> None:
    """Test parse_schemes deduplicates schemes in first-seen order using title case."""
    assert CalDavAuthError.parse_schemes(
        ['basic realm="a", BASIC realm="b", bearer realm="c", negotiate']
    ) == ["Basic", "Bearer", "Negotiate"]


async def test_client_with_auth_providers() -> None:
    """Test CalDavClient accepts BasicAuth and BearerAuth providers."""
    basic_auth = BasicAuth("alice", "secretpassword")
    client_basic = CalDavClient(auth=basic_auth)
    assert client_basic.auth is basic_auth

    bearer_auth = BearerAuth("token123")
    client_bearer = CalDavClient(auth=bearer_auth)
    assert client_bearer.auth is bearer_auth


@asynccontextmanager
async def _report_client(
    handler: Handler,
    path: str = "/work/",
) -> AsyncGenerator[tuple[CalDavClient, str]]:
    """Spin up a lightweight REPORT test server and yield `(client, url)`."""
    app = web.Application()
    app.router.add_route("REPORT", path, handler)
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        yield client, str(server.make_url(path))


def _sync_response(
    *,
    items: list[ReportResource] | None = None,
    deleted_hrefs: list[str] | None = None,
    sync_token: str | None = None,
    truncated_href: str | None = None,
) -> web.Response:
    """Build a 207 Multi-Status sync-collection response via `build_report_response`."""
    body = build_report_response(
        ReportMultiStatus(
            responses=items or [],
            deleted_hrefs=deleted_hrefs or [],
            sync_token=sync_token,
            has_more=truncated_href is not None,
            collection_href=truncated_href,
        )
    )
    return web.Response(status=207, body=body, content_type="application/xml")


async def test_sync_collection_stops_immediately_without_507() -> None:
    """auto_paginate=True issues only 1 request when no 507 truncation entry is returned."""
    seen_tokens: list[str] = []

    async def handle_report(request: web.Request) -> web.Response:
        seen_tokens.append(parse_sync_collection(await request.read()).sync_token)
        return _sync_response(
            items=[ReportResource(href="/work/a.ics", etag="e1")],
            sync_token="https://example.com/sync/2",
        )

    async with _report_client(handle_report) as (client, url):
        page = await client.sync_collection(
            url, sync_token="https://example.com/sync/1", auto_paginate=True
        )

    assert seen_tokens == ["https://example.com/sync/1"]
    assert [r.href for r in page.resources] == ["/work/a.ics"]
    assert page.deleted_hrefs == []
    assert page.sync_token == "https://example.com/sync/2"
    assert page.has_more is False


async def test_sync_collection_follows_507_with_base_url_and_empty_page() -> None:
    """auto_paginate=True matches 507 against str(resp.url) and continues past empty pages."""
    pages = [
        _sync_response(
            items=[ReportResource(href="/caldav/work/a.ics", etag="e1")],
            sync_token="data:,1",
            truncated_href="/caldav/work/",
        ),
        _sync_response(sync_token="data:,2", truncated_href="/caldav/work/"),
        _sync_response(
            items=[ReportResource(href="/caldav/work/b.ics", etag="e2")],
            sync_token="data:,3",
        ),
    ]
    seen_tokens: list[str] = []

    async def handle_report(request: web.Request) -> web.Response:
        seen_tokens.append(parse_sync_collection(await request.read()).sync_token)
        return pages[len(seen_tokens) - 1]

    app = web.Application()
    app.router.add_route("REPORT", "/caldav/work/", handle_report)

    async with TestServer(app) as server:
        base_url = str(server.make_url("/caldav/"))
        async with (
            aiohttp.ClientSession(base_url=base_url) as session,
            CalDavClient(session=session) as client,
        ):
            page = await client.sync_collection(
                "work/", sync_token="", limit=None, auto_paginate=True
            )

    assert seen_tokens == ["", "data:,1", "data:,2"]
    assert [r.href for r in page.resources] == [
        "/caldav/work/a.ics",
        "/caldav/work/b.ics",
    ]
    assert page.deleted_hrefs == []
    assert page.sync_token == "data:,3"
    assert page.has_more is False


async def test_sync_collection_no_507_missing_token_returns_none() -> None:
    """Non-truncated response omitting sync-token returns None instead of prior token."""

    async def handle_report(_request: web.Request) -> web.Response:
        return _sync_response(
            items=[ReportResource(href="/work/a.ics", etag="e1")], sync_token=None
        )

    async with _report_client(handle_report) as (client, url):
        page = await client.sync_collection(
            url, sync_token="data:,1", auto_paginate=True
        )

    assert [r.href for r in page.resources] == ["/work/a.ics"]
    assert page.deleted_hrefs == []
    assert page.sync_token is None
    assert page.has_more is False


@pytest.mark.parametrize(
    ("initial_token", "page_tokens"),
    [
        ("", [None]),
        ("", [""]),
        ("  data:,1  ", ["data:,1"]),
        ("", ["data:,1", "data:,1"]),
        ("", ["data:,1", "data:,2", "data:,1"]),
    ],
)
async def test_sync_collection_507_without_advancing_token_raises(
    initial_token: str,
    page_tokens: list[str | None],
) -> None:
    """Truncated 507 responses that omit or repeat sync_token raise CalDavError."""
    calls = 0

    async def handle_report(_request: web.Request) -> web.Response:
        nonlocal calls
        tok = page_tokens[calls]
        calls += 1
        return _sync_response(sync_token=tok, truncated_href="/work/")

    async with _report_client(handle_report) as (client, url):
        with pytest.raises(CalDavError, match="did not return a new sync token"):
            await client.sync_collection(
                url, sync_token=initial_token, auto_paginate=True
            )

    assert calls == len(page_tokens)


async def test_sync_collection_matches_507_after_redirect() -> None:
    """507 truncation href is matched against the final redirected resp.url."""
    seen_tokens: list[str] = []

    async def handle_redirect(_request: web.Request) -> web.Response:
        raise web.HTTPPermanentRedirect("/real/work/")

    async def handle_report(request: web.Request) -> web.Response:
        tok = parse_sync_collection(await request.read()).sync_token
        seen_tokens.append(tok)
        if tok == "":
            return _sync_response(
                items=[ReportResource(href="/real/work/a.ics", etag="e1")],
                sync_token="data:,1",
                truncated_href="/real/work/",
            )
        return _sync_response(
            items=[ReportResource(href="/real/work/b.ics", etag="e2")],
            sync_token="data:,2",
        )

    app = web.Application()
    app.router.add_route("REPORT", "/old/", handle_redirect)
    app.router.add_route("REPORT", "/real/work/", handle_report)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        page = await client.sync_collection(
            str(server.make_url("/old/")), auto_paginate=True
        )

    assert seen_tokens == ["", "data:,1"]
    assert [r.href for r in page.resources] == [
        "/real/work/a.ics",
        "/real/work/b.ics",
    ]
    assert page.deleted_hrefs == []
    assert page.sync_token == "data:,2"
    assert page.has_more is False


async def test_sync_collection_reconciles_paginated_changes_and_deletions() -> None:
    """auto_paginate=True applies last-wins reconciliation across paginated changes and tombstones."""
    page1_xml = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<d:multistatus xmlns:d="DAV:">'
        b"<d:response><d:href>/work/add-then-del.ics</d:href>"
        b"<d:propstat><d:prop><d:getetag>&quot;e1&quot;</d:getetag></d:prop>"
        b"<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
        b"<d:response><d:href>/work/keep.ics</d:href>"
        b"<d:propstat><d:prop><d:getetag>&quot;k1&quot;</d:getetag></d:prop>"
        b"<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
        b"<d:response><d:href>/work/same%20page.ics</d:href>"
        b"<d:propstat><d:prop><d:getetag>&quot;s1&quot;</d:getetag></d:prop>"
        b"<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
        b"<d:response><d:href>/work/del-then-add.ics</d:href>"
        b"<d:status>HTTP/1.1 404 Not Found</d:status></d:response>"
        b"<d:response><d:href>/work/removed.ics</d:href>"
        b"<d:status>HTTP/1.1 404 Not Found</d:status></d:response>"
        b"<d:response><d:href>/work/same page.ics</d:href>"
        b"<d:status>HTTP/1.1 404 Not Found</d:status></d:response>"
        b"<d:response><d:href>/work/</d:href>"
        b"<d:status>HTTP/1.1 507 Insufficient Storage</d:status>"
        b"<d:error><d:number-of-matches-within-limits/></d:error></d:response>"
        b"<d:sync-token>data:,1</d:sync-token>"
        b"</d:multistatus>"
    )
    pages = [
        web.Response(status=207, body=page1_xml, content_type="application/xml"),
        _sync_response(
            items=[ReportResource(href="/work/del-then-add.ics", etag="r2")],
            deleted_hrefs=["/work/add-then-del.ics", "/work/removed.ics"],
            sync_token="data:,2",
        ),
    ]
    calls = 0

    async def handle_report(_request: web.Request) -> web.Response:
        nonlocal calls
        resp = pages[calls]
        calls += 1
        return resp

    async with _report_client(handle_report) as (client, url):
        page = await client.sync_collection(url, sync_token="", auto_paginate=True)

    assert [(r.href, r.etag) for r in page.resources] == [
        ("/work/keep.ics", "k1"),
        ("/work/del-then-add.ics", "r2"),
    ]
    assert page.deleted_hrefs == [
        "/work/removed.ics",
        "/work/same page.ics",
        "/work/add-then-del.ics",
    ]
    assert page.sync_token == "data:,2"
    assert page.has_more is False


@pytest.mark.parametrize(
    ("status", "condition", "content_type"),
    [
        (403, "valid-sync-token", "application/xml"),
        (409, "valid-sync-token", "application/xml"),
        (412, "valid-sync-token", "application/xml"),
        (403, "supported-report", "application/xml"),
        (403, "valid-sync-token", "text/plain"),
    ],
)
async def test_sync_collection_raises_precondition_error(
    status: int,
    condition: str,
    content_type: str,
) -> None:
    """403/409/412 `<DAV:error>` sync/report preconditions raise CalDavPreconditionError."""
    body = build_dav_error_xml(DAV, condition)

    async def handle_report(_request: web.Request) -> web.Response:
        return web.Response(status=status, body=body, content_type=content_type)

    async with _report_client(handle_report) as (client, url):
        with pytest.raises(CalDavPreconditionError) as exc_info:
            await client.sync_collection(url, sync_token="data:,expired")

    err = exc_info.value
    assert not isinstance(err, CalDavAuthError)
    assert err.status == status
    assert err.url == url
    assert err.conditions == (PropertyTag(DAV, condition),)


@pytest.mark.parametrize(
    ("body", "headers", "content_type"),
    [
        (b"Forbidden", {}, "text/plain"),
        (b"<html>403</html>", {}, "text/html"),
        (build_dav_error_xml(DAV, "need-privileges"), {}, "application/xml"),
        (
            b'<d:error xmlns:d="DAV:"><d:valid-sync-token/><d:need-privileges/></d:error>',
            {},
            "application/xml",
        ),
        (
            build_dav_error_xml(DAV, "valid-sync-token"),
            {"WWW-Authenticate": 'Bearer error="insufficient_scope"'},
            "application/xml",
        ),
        (
            b'<d:error xmlns:d="DAV:" xmlns:x="urn:other"><x:valid-sync-token/></d:error>',
            {},
            "application/xml",
        ),
        (
            b'<d:error xmlns:d="DAV:"><d:valid-sync-token/>'
            + b" "
            * (
                64 * 1024
                + 1
                - len(b'<d:error xmlns:d="DAV:"><d:valid-sync-token/></d:error>')
            )
            + b"</d:error>",
            {},
            "application/xml",
        ),
        (
            b"not-valid-gzip",
            {"Content-Encoding": "gzip"},
            "application/xml",
        ),
    ],
)
async def test_sync_collection_403_keeps_auth_error(
    body: bytes,
    headers: dict[str, str],
    content_type: str,
) -> None:
    """Non-precondition, privilege, WWW-Authenticate, oversized, or unreadable 403s stay CalDavAuthError."""

    async def handle_report(_request: web.Request) -> web.Response:
        return web.Response(
            status=403, body=body, headers=headers, content_type=content_type
        )

    async with _report_client(handle_report) as (client, url):
        with pytest.raises(CalDavAuthError) as exc_info:
            await client.sync_collection(url, sync_token="data:,1")

    assert exc_info.value.status == 403


@pytest.mark.parametrize(
    ("status", "expected_exc"),
    [
        (409, aiohttp.ClientResponseError),
        (412, CalDavPreconditionError),
    ],
)
@pytest.mark.parametrize(
    ("body", "headers"),
    [
        (b"Conflict", {}),
        (b"not-valid-gzip", {"Content-Encoding": "gzip"}),
    ],
)
async def test_sync_collection_409_412_without_dav_error_classification(
    status: int,
    expected_exc: type[aiohttp.ClientResponseError] | type[CalDavPreconditionError],
    body: bytes,
    headers: dict[str, str],
) -> None:
    """Bare 409 stays ClientResponseError while bare 412 raises CalDavPreconditionError."""

    async def handle_report(_request: web.Request) -> web.Response:
        return web.Response(status=status, body=body, headers=headers)

    async with _report_client(handle_report) as (client, url):
        with pytest.raises(expected_exc) as exc_info:
            await client.sync_collection(url, sync_token="data:,1")

    assert exc_info.value.status == status


@pytest.mark.parametrize("status", [409, 412])
async def test_sync_collection_409_412_no_uid_conflict_raises_typed_error(
    status: int,
) -> None:
    """409/412 `<CALDAV:no-uid-conflict>` bodies classify as CalDavUidConflictError."""

    async def handle_report(_request: web.Request) -> web.Response:
        return web.Response(
            status=status,
            body=build_dav_error_xml(
                CALDAV, "no-uid-conflict", href="/work/existing.ics"
            ),
            content_type="application/xml",
        )

    async with _report_client(handle_report) as (client, url):
        with pytest.raises(CalDavUidConflictError) as exc_info:
            await client.sync_collection(url, sync_token="data:,1")

    assert exc_info.value.status == status
    assert exc_info.value.hrefs == ("/work/existing.ics",)


async def test_non_sync_method_403_valid_sync_token_raises_sync_token_error() -> None:
    """Non-sync_collection requests classify 403 `<DAV:valid-sync-token/>` as CalDavSyncTokenError."""

    async def handle_propfind(_request: web.Request) -> web.Response:
        return web.Response(
            status=403,
            body=build_dav_error_xml(DAV, "valid-sync-token"),
            content_type="application/xml",
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/work/", handle_propfind)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        with pytest.raises(CalDavSyncTokenError) as exc_info:
            await client.propfind(str(server.make_url("/work/")))

    assert exc_info.value.status == 403


@pytest.mark.parametrize(
    ("condition", "expected_cls"),
    [
        ("no-uid-conflict", CalDavUidConflictError),
        ("supported-calendar-data", CalDavInvalidDataError),
        ("valid-calendar-data", CalDavInvalidDataError),
        ("valid-calendar-object-resource", CalDavInvalidDataError),
        ("supported-calendar-component", CalDavInvalidDataError),
        ("calendar-collection-location-ok", CalDavConstraintError),
        ("max-resource-size", CalDavConstraintError),
        ("min-date-time", CalDavConstraintError),
        ("max-date-time", CalDavConstraintError),
        ("max-instances", CalDavConstraintError),
        ("max-attendees-per-instance", CalDavConstraintError),
    ],
)
async def test_put_resource_classifies_caldav_preconditions(
    condition: str, expected_cls: type[CalDavPreconditionError]
) -> None:
    """CalDavClient maps RFC 4791 §5.3.2.1 `<DAV:error>` conditions to typed exceptions."""

    async def handle_put(_request: web.Request) -> web.Response:
        return web.Response(
            status=403,
            body=build_dav_error_xml(CALDAV, condition, href="/work/other.ics"),
            content_type="application/xml",
        )

    app = web.Application()
    app.router.add_put("/work/new.ics", handle_put)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        with pytest.raises(expected_cls) as exc_info:
            await client.put_resource(
                str(server.make_url("/work/new.ics")), "BEGIN:VCALENDAR"
            )

    assert exc_info.value.conditions == (PropertyTag(CALDAV, condition),)
    assert exc_info.value.hrefs == ("/work/other.ics",)


async def test_caldav_client_forwards_resilience_options() -> None:
    """CalDavClient passes timeout, ssl, and retry_policy to its WebDavClient."""
    policy = RetryPolicy(max_retries=1, backoff_factor=0.0, jitter=0.0)
    calls = 0

    async def handle_get(_request: web.Request) -> web.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return web.Response(status=429, headers={"Retry-After": "0"})
        return web.Response(
            status=200, text="BEGIN:VCALENDAR", headers={"ETag": '"e1"'}
        )

    app = web.Application()
    app.router.add_get("/work/a.ics", handle_get)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(
            session=test_client.session,
            timeout=5.0,
            ssl=False,
            retry_policy=policy,
        ) as client,
    ):
        assert client.webdav.timeout == aiohttp.ClientTimeout(total=5.0)
        assert client.webdav.ssl is False
        assert client.webdav.retry_policy is policy
        ics, etag = await client.get_resource(str(server.make_url("/work/a.ics")))

    assert ics == "BEGIN:VCALENDAR"
    assert etag == "e1"
    assert calls == 2


def _multistatus_response() -> web.Response:
    body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:multistatus xmlns:D="DAV:">'
        "<D:response><D:href>/work/</D:href>"
        "<D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop>"
        "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "</D:multistatus>"
    )
    return web.Response(
        status=207, text=body, content_type="application/xml", charset="utf-8"
    )


def _make_oauth_app(
    *,
    entered: asyncio.Event | None = None,
    release: asyncio.Event | None = None,
) -> tuple[web.Application, list[str], list[str | None]]:
    """Build a test web app recording OAuth refresh tokens and PROPFIND Auth headers."""
    seen_refresh_tokens: list[str] = []
    seen_auth: list[str | None] = []

    async def handle_refresh(request: web.Request) -> web.Response:
        data = await request.post()
        seen_refresh_tokens.append(str(data["refresh_token"]))
        count = len(seen_refresh_tokens)
        if entered is not None:
            entered.set()
        if release is not None:
            await release.wait()
        return web.json_response(
            {
                "access_token": f"access-{count}",
                "refresh_token": f"refresh-{count + 1}",
                "expires_in": 3600,
            }
        )

    async def handle_propfind(request: web.Request) -> web.Response:
        seen_auth.append(request.headers.get("Authorization"))
        return _multistatus_response()

    app = web.Application()
    app.router.add_post("/token", handle_refresh)
    app.router.add_route("PROPFIND", "/work", handle_propfind)
    return app, seen_refresh_tokens, seen_auth


def _expired_oauth_profile(server: BaseTestServer) -> AuthProfile:
    """Create an expired OAuth AuthProfile pointing at `server`."""
    return AuthProfile(
        server_url=str(server.make_url("")),
        token="expired-token",
        refresh_token="refresh-1",
        token_uri=str(server.make_url("/token")),
        token_expires_at=0.0,
    )


async def test_client_oauth_refresh_preserves_caller_owned_session() -> None:
    """Test OAuth token refresh never closes or replaces a caller-owned session."""
    app, seen_refresh_tokens, seen_auth = _make_oauth_app()

    async with TestServer(app) as server, TestClient(server) as test_client:
        shared_session = test_client.session
        work_url = str(server.make_url("/work"))
        profile = _expired_oauth_profile(server)
        async with CalDavClient(
            session=shared_session, auth=OAuthAuth(profile, require_tls=False)
        ) as client:
            await client.propfind(work_url, depth=0)
            assert shared_session.closed is False

            # Force a second expiry and verify rotated refresh token is used.
            profile.token_expires_at = 0.0
            await client.propfind(work_url, depth=0)
            assert shared_session.closed is False

        assert shared_session.closed is False
        async with shared_session.request("PROPFIND", work_url) as resp:
            assert resp.status == 207

    assert seen_refresh_tokens == ["refresh-1", "refresh-2"]
    assert seen_auth == ["Bearer access-1", "Bearer access-2", None]


async def test_client_owned_session_sends_refreshed_token() -> None:
    """Test an internally created session refreshes OAuth tokens and closes cleanly."""
    app, _, seen_auth = _make_oauth_app()

    async with TestServer(app) as server:
        async with CalDavClient(
            auth=OAuthAuth(_expired_oauth_profile(server), require_tls=False)
        ) as c:
            await c.propfind(str(server.make_url("/work")), depth=0)

    assert seen_auth == ["Bearer access-1"]


async def test_client_caller_closed_session_raises_without_refresh() -> None:
    """Test a closed caller-owned session fails fast without rotating refresh tokens."""
    app, seen_refresh_tokens, _ = _make_oauth_app()

    async with TestServer(app) as server:
        session = aiohttp.ClientSession()
        await session.close()
        client = CalDavClient(
            session=session,
            auth=OAuthAuth(_expired_oauth_profile(server), require_tls=False),
        )
        with pytest.raises(RuntimeError, match="closed"):
            await client.propfind(str(server.make_url("/work")), depth=0)

    assert seen_refresh_tokens == []


async def test_client_concurrent_oauth_refresh_single_flight() -> None:
    """Test concurrent requests refresh once and keep the shared session open."""
    entered_refresh = asyncio.Event()
    release_refresh = asyncio.Event()
    app, seen_refresh_tokens, seen_auth = _make_oauth_app(
        entered=entered_refresh, release=release_refresh
    )

    async with TestServer(app) as server, TestClient(server) as test_client:
        url = str(server.make_url("/work"))
        async with CalDavClient(
            session=test_client.session,
            auth=OAuthAuth(_expired_oauth_profile(server), require_tls=False),
        ) as client:
            leader = asyncio.create_task(client.propfind(url, depth=0))
            await entered_refresh.wait()
            followers = [
                asyncio.create_task(client.propfind(url, depth=0)) for _ in range(3)
            ]
            await asyncio.sleep(0)
            release_refresh.set()
            await asyncio.gather(leader, *followers)
            assert test_client.session.closed is False

    assert seen_refresh_tokens == ["refresh-1"]
    assert seen_auth == ["Bearer access-1"] * 4


async def test_client_per_request_auth_headers_and_override() -> None:
    """Test per-request Authorization headers override lowercase session defaults."""
    app, _, seen_auth = _make_oauth_app()
    token_auth_headers: list[str | None] = []

    async def handle_token(request: web.Request) -> web.Response:
        token_auth_headers.append(request.headers.get("Authorization"))
        return web.json_response({"access_token": "oauth-fresh", "expires_in": 3600})

    app.router.add_post("/isolated-token", handle_token)

    async with TestServer(app) as server:
        url = str(server.make_url("/work"))
        basic_auth = BasicAuth("alice", "secret", require_tls=False)
        bearer_auth = BearerAuth("tok-123", require_tls=False)
        oauth_auth = OAuthAuth(
            AuthProfile(
                server_url=url,
                token="expired",
                refresh_token="rt-1",
                token_uri=str(server.make_url("/isolated-token")),
                token_expires_at=0.0,
            ),
            require_tls=False,
        )

        # Lowercase default Authorization header is overridden per request and
        # never leaked to the OAuth token endpoint on refresh.
        async with aiohttp.ClientSession(
            headers={"authorization": "Bearer stale"}
        ) as session:
            async with CalDavClient(session=session, auth=basic_auth) as c:
                await c.propfind(url, depth=0)
            async with CalDavClient(session=session, auth=bearer_auth) as c:
                await c.propfind(url, depth=0)
            async with CalDavClient(session=session, auth=oauth_auth) as c:
                await c.propfind(url, depth=0)

        # Combining ClientSession(auth=...) with auth fails loudly per aiohttp.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            basic_auth_session = aiohttp.ClientSession(
                auth=aiohttp.BasicAuth("alice", "secret")
            )
        async with (
            basic_auth_session,
            CalDavClient(session=basic_auth_session, auth=basic_auth) as c,
        ):
            with pytest.raises(ValueError, match="AUTHORIZATION"):
                await c.propfind(url, depth=0)

    assert token_auth_headers == [None]
    assert seen_auth == [
        "Basic YWxpY2U6c2VjcmV0",
        "Bearer tok-123",
        "Bearer oauth-fresh",
    ]


async def test_client_persists_rotated_refresh_token_to_auth_store(
    tmp_path: Path,
) -> None:
    """Test OAuthAuth persists rotated OAuth tokens to AuthStore."""
    config_file = tmp_path / "auth.json"
    store = AuthStore(config_file)
    app, seen_refresh_tokens, _ = _make_oauth_app()

    async with TestServer(app) as server, TestClient(server) as test_client:
        url = str(server.make_url("/work"))
        profile = _expired_oauth_profile(server)
        store.save_profile(profile)

        async with CalDavClient(
            session=test_client.session,
            auth=OAuthAuth(profile, store=store, require_tls=False),
        ) as client:
            await client.propfind(url, depth=0)

        reloaded = store.get_profile(url)
        assert reloaded is not None
        assert reloaded.token == "access-1"
        assert reloaded.refresh_token == "refresh-2"
        assert reloaded.token_expires_at is not None
        assert reloaded.token_expires_at > time.time()

    assert seen_refresh_tokens == ["refresh-1"]
    raw = json.loads(config_file.read_text(encoding="utf-8"))
    assert raw["default"]["refresh_token"] == "refresh-2"


_MULTISTATUS_CALLS: list[
    tuple[str, str, Callable[[CalDavClient, str], Awaitable[object]]]
] = [
    ("propfind", "PROPFIND", lambda c, u: c.propfind(u, depth=0)),
    (
        "proppatch",
        "PROPPATCH",
        lambda c, u: c.proppatch(u, set_props={PropertyTag(DAV, "displayname"): "x"}),
    ),
    ("calendar_query", "REPORT", lambda c, u: c.calendar_query(u)),
    ("calendar_multiget", "REPORT", lambda c, u: c.calendar_multiget(u, hrefs=[u])),
    (
        "principal_property_search",
        "REPORT",
        lambda c, u: c.principal_property_search(u, match="alice"),
    ),
    ("sync_collection", "REPORT", lambda c, u: c.sync_collection(u)),
]


@pytest.mark.parametrize(
    ("_name", "http_method", "call"),
    _MULTISTATUS_CALLS,
    ids=[name for name, _, _ in _MULTISTATUS_CALLS],
)
@pytest.mark.parametrize(
    ("bad_status", "response_factory"),
    [
        (
            200,
            lambda: web.Response(
                status=200, text="<html>login</html>", content_type="text/html"
            ),
        ),
        (204, lambda: web.Response(status=204)),
    ],
    ids=["200-html", "204-no-content"],
)
async def test_multistatus_methods_reject_non_207_status(
    _name: str,
    http_method: str,
    call: Callable[[CalDavClient, str], Awaitable[object]],
    bad_status: int,
    response_factory: Callable[[], web.Response],
) -> None:
    """Multistatus methods reject non-207 2xx responses (such as 200 HTML login pages)."""

    async def handle(_request: web.Request) -> web.Response:
        return response_factory()

    app = web.Application()
    app.router.add_route(http_method, "/work/", handle)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        with pytest.raises(aiohttp.ClientResponseError, match="Expected HTTP 207") as e:
            await call(client, str(server.make_url("/work/")))

    assert e.value.status == bad_status


@pytest.mark.parametrize(
    ("http_method", "call"),
    [
        ("GET", lambda c, u: c.get_resource(u)),
        (
            "REPORT",
            lambda c, u: c.free_busy_query(u, "20260101T000000Z", "20260102T000000Z"),
        ),
    ],
    ids=["get_resource", "free_busy_query"],
)
@pytest.mark.parametrize("bad_status", [204, 207])
async def test_200_methods_reject_non_200_status(
    http_method: str,
    call: Callable[[CalDavClient, str], Awaitable[object]],
    bad_status: int,
) -> None:
    """GET and free-busy-query reject non-200 2xx responses."""

    async def handle(_request: web.Request) -> web.Response:
        return web.Response(status=bad_status)

    app = web.Application()
    app.router.add_route(http_method, "/work/", handle)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        with pytest.raises(aiohttp.ClientResponseError, match="Expected HTTP 200") as e:
            await call(client, str(server.make_url("/work/")))

    assert e.value.status == bad_status


async def test_expected_status_preserves_401_and_404_errors() -> None:
    """401 still raises CalDavAuthError and 404 keeps aiohttp's status error."""

    async def handle_401(_request: web.Request) -> web.Response:
        return web.Response(status=401, headers={"WWW-Authenticate": 'Basic realm="r"'})

    async def handle_404(_request: web.Request) -> web.Response:
        return web.Response(status=404, text="Missing")

    app = web.Application()
    app.router.add_route("PROPFIND", "/auth", handle_401)
    app.router.add_route("PROPFIND", "/missing", handle_404)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        with pytest.raises(CalDavAuthError) as auth_exc:
            await client.propfind(str(server.make_url("/auth")))
        assert auth_exc.value.status == 401

        with pytest.raises(aiohttp.ClientResponseError) as nf_exc:
            await client.propfind(str(server.make_url("/missing")))
        assert nf_exc.value.status == 404


_CONDITIONAL_CALLS: list[
    tuple[
        str,
        str,
        Callable[[], web.Response],
        Callable[[CalDavClient, str, str | None, str | None], Awaitable[object]],
    ]
] = [
    (
        "put_resource",
        "PUT",
        lambda: web.Response(status=204),
        lambda c, u, e, inm: c.put_resource(u, "BEGIN:VCALENDAR", e, if_none_match=inm),
    ),
    (
        "delete_resource",
        "DELETE",
        lambda: web.Response(status=204),
        lambda c, u, e, inm: c.delete_resource(u, e, if_none_match=inm),
    ),
    (
        "copy_resource",
        "COPY",
        lambda: web.Response(status=204),
        lambda c, u, e, inm: c.copy_resource(u, "/dst.ics", etag=e, if_none_match=inm),
    ),
    (
        "move_resource",
        "MOVE",
        lambda: web.Response(status=204),
        lambda c, u, e, inm: c.move_resource(u, "/dst.ics", etag=e, if_none_match=inm),
    ),
    (
        "proppatch",
        "PROPPATCH",
        _multistatus_response,
        lambda c, u, e, inm: c.proppatch(
            u,
            set_props={PropertyTag(DAV, "displayname"): "x"},
            etag=e,
            if_none_match=inm,
        ),
    ),
]


@pytest.mark.parametrize(
    ("header_name", "to_args"),
    [
        ("If-Match", lambda v: (v, None)),
        ("If-None-Match", lambda v: (None, v)),
    ],
    ids=["if-match", "if-none-match"],
)
@pytest.mark.parametrize(
    ("_name", "http_method", "response_factory", "call"),
    _CONDITIONAL_CALLS,
    ids=[name for name, _, _, _ in _CONDITIONAL_CALLS],
)
async def test_client_if_etag_header_formatting(
    header_name: str,
    to_args: Callable[[str | None], tuple[str | None, str | None]],
    _name: str,
    http_method: str,
    response_factory: Callable[[], web.Response],
    call: Callable[[CalDavClient, str, str | None, str | None], Awaitable[object]],
) -> None:
    """Conditional client methods format If-Match and If-None-Match without corrupting weak ETags or '*'."""
    cases: list[tuple[str | None, str | None]] = [
        (None, None),
        ("", None),
        ("abc", '"abc"'),
        ('W/"abc"', 'W/"abc"'),
        ("*", "*"),
        (" * ", "*"),
    ]
    seen: list[str | None] = []

    async def handle(request: web.Request) -> web.Response:
        seen.append(request.headers.get(header_name))
        return response_factory()

    app = web.Application()
    app.router.add_route(http_method, "/item.ics", handle)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/item.ics"))
        for etag_arg, _ in cases:
            etag, if_none_match = to_args(etag_arg)
            await call(client, url, etag, if_none_match)

    assert seen == [expected for _, expected in cases]


async def test_client_rejects_whitespace_only_etag_in_if_match() -> None:
    """Whitespace-only etag or if_none_match fails loudly before creating or using a session."""
    client = CalDavClient()
    with pytest.raises(ValueError, match="whitespace-only"):
        await client.put_resource("http://example.test/item.ics", "BEGIN", etag="   ")
    with pytest.raises(ValueError, match="whitespace-only"):
        await client.put_resource(
            "http://example.test/item.ics", "BEGIN", if_none_match="   "
        )
    with pytest.raises(ValueError, match="whitespace-only"):
        await client.delete_resource("http://example.test/item.ics", etag="  \t ")


async def test_caldav_delete_resource_forwards_custom_headers_and_preconditions() -> (
    None
):
    """CalDavClient.delete_resource sends custom headers alongside precondition headers."""
    seen: list[tuple[str | None, list[str], list[str], list[str]]] = []

    async def handle(request: web.Request) -> web.Response:
        seen.append(
            (
                request.headers.get("X-NC-CalDAV-No-Trashbin"),
                list(request.headers.getall("If-Match", ())),
                list(request.headers.getall("If-None-Match", ())),
                list(request.headers.getall("If", ())),
            )
        )
        return web.Response(status=204)

    app = web.Application()
    app.router.add_route("DELETE", "/cal/", handle)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/cal/"))
        await client.delete_resource(
            url,
            etag="e1",
            if_none_match="*",
            if_header="(<urn:uuid:new>)",
            headers={
                "X-NC-CalDAV-No-Trashbin": "1",
                "if-match": '"stale"',
            },
        )
        await client.delete_resource(
            url,
            headers={"X-NC-CalDAV-No-Trashbin": "1"},
        )

    assert seen == [
        ("1", ['"e1"'], ["*"], ["(<urn:uuid:new>)"]),
        ("1", [], [], []),
    ]


@pytest.mark.parametrize(
    ("http_method", "call"),
    [
        ("GET", lambda c, u: c.get_resource(u)),
        ("PUT", lambda c, u: c.put_resource(u, "BEGIN:VCALENDAR")),
    ],
    ids=["get_resource", "put_resource"],
)
@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({"ETag": '"abc"'}, "abc"),
        ({"ETag": 'W/"abc"'}, 'W/"abc"'),
        ({"ETag": 'W/""'}, 'W/""'),
        ({}, ""),
    ],
)
async def test_client_get_and_put_preserve_weak_etags(
    http_method: str,
    call: Callable[[CalDavClient, str], Awaitable[tuple[str, str] | str]],
    headers: dict[str, str],
    expected: str,
) -> None:
    """get_resource and put_resource unquote strong ETags while keeping weak ETags intact."""

    async def handle(_request: web.Request) -> web.Response:
        return web.Response(status=200, text="BEGIN:VCALENDAR", headers=headers)

    app = web.Application()
    app.router.add_route(http_method, "/item.ics", handle)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        result = await call(client, str(server.make_url("/item.ics")))

    etag = result[1] if isinstance(result, tuple) else result
    assert etag == expected


@pytest.mark.parametrize(
    ("method", "call", "overwrite", "expected_overwrite"),
    [
        (
            "COPY",
            lambda c, s, d, ow: c.copy_resource(s, d, overwrite=ow, etag="e1"),
            True,
            "T",
        ),
        (
            "COPY",
            lambda c, s, d, ow: c.copy_resource(s, d, overwrite=ow, etag="e1"),
            False,
            "F",
        ),
        (
            "MOVE",
            lambda c, s, d, ow: c.move_resource(s, d, overwrite=ow, etag="e1"),
            True,
            "T",
        ),
        (
            "MOVE",
            lambda c, s, d, ow: c.move_resource(s, d, overwrite=ow, etag="e1"),
            False,
            "F",
        ),
    ],
)
async def test_copy_and_move_send_expected_headers(
    method: str,
    call: Callable[[CalDavClient, str, str, bool], Awaitable[int]],
    overwrite: bool,
    expected_overwrite: str,
) -> None:
    """copy_resource and move_resource send matching method, Destination, Overwrite, and If-Match."""
    recorded: dict[str, str | None] = {}

    async def handle(request: web.Request) -> web.Response:
        recorded["method"] = request.method
        recorded["destination"] = request.headers.get("Destination")
        recorded["overwrite"] = request.headers.get("Overwrite")
        recorded["if_match"] = request.headers.get("If-Match")
        return web.Response(status=201)

    app = web.Application()
    app.router.add_route(method, "/src.ics", handle)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        src = str(server.make_url("/src.ics"))
        dst = str(server.make_url("/dst.ics"))
        status = await call(client, src, dst, overwrite)

    assert status == 201
    assert recorded == {
        "method": method,
        "destination": dst,
        "overwrite": expected_overwrite,
        "if_match": '"e1"',
    }


@pytest.mark.parametrize(
    ("method", "call", "expected_depth", "expected_overwrite"),
    [
        (
            "COPY",
            lambda c, s, d: c.copy_collection(
                s,
                d,
                depth=Depth.ZERO,
                overwrite=Overwrite.FALSE,
                if_header="(<urn:uuid:1>)",
            ),
            "0",
            "F",
        ),
        (
            "MOVE",
            lambda c, s, d: c.move_collection(
                s,
                d,
                overwrite=Overwrite.TRUE,
                if_header="(<urn:uuid:1>)",
            ),
            "infinity",
            "T",
        ),
    ],
)
async def test_copy_and_move_collection_send_expected_headers(
    method: str,
    call: Callable[[CalDavClient, str, str], Awaitable[int]],
    expected_depth: str,
    expected_overwrite: str,
) -> None:
    """CalDavClient collection COPY/MOVE delegate Depth, Overwrite, Destination, and If headers."""
    recorded: dict[str, str | None] = {}

    async def handle(request: web.Request) -> web.Response:
        recorded["method"] = request.method
        recorded["destination"] = request.headers.get("Destination")
        recorded["depth"] = request.headers.get("Depth")
        recorded["overwrite"] = request.headers.get("Overwrite")
        recorded["if"] = request.headers.get("If")
        return web.Response(status=201)

    app = web.Application()
    app.router.add_route(method, "/src/", handle)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        src = str(server.make_url("/src/"))
        dst = str(server.make_url("/dst/"))
        status = await call(client, src, dst)

    assert status == 201
    assert recorded == {
        "method": method,
        "destination": dst,
        "depth": expected_depth,
        "overwrite": expected_overwrite,
        "if": "(<urn:uuid:1>)",
    }


@pytest.mark.parametrize("bad_limit", [0, -1, True, False, 1.5])
def test_client_rejects_invalid_xml_response_limit(bad_limit: Any) -> None:
    """CalDavClient rejects non-positive, boolean, or non-integer max_xml_response_bytes."""
    with pytest.raises(ValueError, match="max_xml_response_bytes"):
        CalDavClient(max_xml_response_bytes=bad_limit)


def _report_payload(size: int) -> bytes:
    """Build a 207 Multi-Status REPORT payload containing an `ics_data` body of `size` bytes."""
    return build_report_response(
        ReportMultiStatus(
            responses=[
                ReportResource(href="/work/a.ics", etag="e1", ics_data="X" * size)
            ]
        )
    )


async def _content_length_response(
    payload: bytes, _request: web.Request
) -> web.StreamResponse:
    return web.Response(status=207, body=payload, content_type="application/xml")


async def _chunked_response(payload: bytes, request: web.Request) -> web.StreamResponse:
    midpoint = len(payload) // 2
    stream = web.StreamResponse(status=207, headers={"Content-Type": "application/xml"})
    await stream.prepare(request)
    await stream.write(payload[:midpoint])
    await stream.write(payload[midpoint:])
    await stream.write_eof()
    return stream


@pytest.mark.parametrize(
    "handler_fn",
    [_content_length_response, _chunked_response],
    ids=["content-length", "chunked"],
)
async def test_xml_request_rejects_oversized_response(
    handler_fn: Callable[[bytes, web.Request], Awaitable[web.StreamResponse]],
) -> None:
    """XML requests raise CalDavResponseTooLargeError on oversized Content-Length or multi-chunk responses."""
    # Exceed the 64 KiB read chunk size so chunked streaming crosses multiple iterations.
    payload = _report_payload(70 * 1024)
    limit = len(payload) - 1

    app = web.Application()
    app.router.add_route("REPORT", "/work/", functools.partial(handler_fn, payload))

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(
            session=test_client.session, max_xml_response_bytes=limit
        ) as client,
    ):
        with pytest.raises(CalDavResponseTooLargeError, match="maximum allowed size"):
            await client.sync_collection(str(server.make_url("/work/")))


async def test_xml_request_rejects_oversized_gzip_response() -> None:
    """XML requests enforce max_xml_response_bytes after gzip decompression."""
    payload = _report_payload(70 * 1024)
    compressed = gzip.compress(payload)
    limit = len(payload) - 1
    assert len(compressed) < limit

    async def handle(_request: web.Request) -> web.Response:
        return web.Response(
            status=207,
            body=compressed,
            content_type="application/xml",
            headers={"Content-Encoding": "gzip"},
        )

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(
            session=test_client.session, max_xml_response_bytes=limit
        ) as client,
    ):
        with pytest.raises(CalDavResponseTooLargeError, match="maximum allowed size"):
            await client.sync_collection(str(server.make_url("/work/")))


async def test_xml_request_allows_exact_multi_chunk_size_limit() -> None:
    """XML requests accept a multi-chunk 207 response whose length equals max_xml_response_bytes."""
    payload = _report_payload(70 * 1024)

    app = web.Application()
    app.router.add_route(
        "REPORT", "/work/", functools.partial(_chunked_response, payload)
    )

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(
            session=test_client.session, max_xml_response_bytes=len(payload)
        ) as client,
    ):
        page = await client.sync_collection(str(server.make_url("/work/")))
        assert len(page.resources) == 1


async def test_xml_request_allows_unlimited_size_when_none() -> None:
    """Setting max_xml_response_bytes=None disables the client XML response size limit."""
    payload = _report_payload(128)

    app = web.Application()
    app.router.add_route(
        "REPORT", "/work/", functools.partial(_content_length_response, payload)
    )

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(
            session=test_client.session, max_xml_response_bytes=None
        ) as client,
    ):
        page = await client.sync_collection(str(server.make_url("/work/")))
        assert len(page.resources) == 1


@pytest.mark.parametrize(
    ("status", "exc_type", "chunked"),
    [
        (403, CalDavAuthError, False),
        (409, aiohttp.ClientResponseError, False),
        (409, aiohttp.ClientResponseError, True),
        (412, CalDavPreconditionError, False),
    ],
    ids=[
        "403-content-length",
        "409-content-length",
        "409-chunked",
        "412-content-length",
    ],
)
async def test_oversized_error_body_preserves_http_error(
    status: int,
    exc_type: type[Exception],
    chunked: bool,
) -> None:
    """Oversized 403/409/412 error bodies are ignored during precondition inspection."""
    body = b"x" * (65 * 1024)

    async def handle_content_length(_request: web.Request) -> web.StreamResponse:
        return web.Response(status=status, body=body, content_type="application/xml")

    async def handle_chunked(request: web.Request) -> web.StreamResponse:
        stream = web.StreamResponse(
            status=status, headers={"Content-Type": "application/xml"}
        )
        await stream.prepare(request)
        await stream.write(body)
        await stream.write_eof()
        return stream

    app = web.Application()
    app.router.add_route(
        "REPORT",
        "/work/",
        handle_chunked if chunked else handle_content_length,
    )

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        with pytest.raises(exc_type):
            await client.sync_collection(str(server.make_url("/work/")))


async def test_client_options_loopback() -> None:
    """CalDavClient.options discovers Allow methods and DAV capability tags."""
    app = create_app(MemoryStore(), default_user="user")
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        opts = await client.options(str(server.make_url("/")))

    assert opts.status == 200
    assert "calendar-access" in opts.dav
    assert "MKCALENDAR" in opts.allow


async def test_client_mkcalendar_bodyless_and_with_properties() -> None:
    """mkcalendar supports bodyless creation and initializing CalDAV properties."""
    # Use LF because XML 1.0 §2.11 normalizes unescaped CRLF to LF on parse.
    sample_tz = (
        "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Test//Test//EN\n"
        "BEGIN:VTIMEZONE\nTZID:UTC\nBEGIN:STANDARD\n"
        "DTSTART:19700101T000000\nTZOFFSETFROM:+0000\nTZOFFSETTO:+0000\n"
        "END:STANDARD\nEND:VTIMEZONE\nEND:VCALENDAR\n"
    )
    store = MemoryStore()
    app = create_app(store, default_user="user")
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        plain_url = str(server.make_url("/plain/"))
        props_url = str(server.make_url("/work/"))
        assert await client.mkcalendar(plain_url) == 201
        assert (
            await client.mkcalendar(
                props_url,
                displayname="Work",
                description="Work events",
                supported_components=["vevent", "VEVENT", "VTODO"],
                timezone=sample_tz,
                set_props={PropertyTag("urn:example:ns", "color"): "#ff0000"},
            )
            == 201
        )
        items = await client.propfind(
            props_url,
            depth=0,
            props=[
                f"{{{DAV}}}resourcetype",
                f"{{{DAV}}}displayname",
                f"{{{CALDAV}}}calendar-description",
                "{urn:example:ns}color",
            ],
        )
        stored_props = await store.get_properties("/work")

    assert len(items) == 1
    assert items[0].displayname == "Work"
    props = items[0].propstats[0].properties
    assert props[PropertyTag(CALDAV, "calendar-description")] == "Work events"
    assert props[PropertyTag("urn:example:ns", "color")] == "#ff0000"
    assert items[0].is_calendar
    assert parse_supported_calendar_component_set(
        stored_props[PropertyTag(CALDAV, "supported-calendar-component-set")]
    ) == ("VEVENT", "VTODO")
    assert stored_props[PropertyTag(CALDAV, "calendar-timezone")] == sample_tz


async def test_client_mkcalendar_omits_content_type_without_body_and_rejects_207() -> (
    None
):
    """mkcalendar omits Content-Type when bodyless and raises on 207 failure responses."""
    seen_content_types: list[str | None] = []

    async def handle_plain(request: web.Request) -> web.Response:
        seen_content_types.append(request.headers.get("Content-Type"))
        return web.Response(status=201)

    async def handle_207(_request: web.Request) -> web.Response:
        return web.Response(
            status=207,
            content_type="application/xml",
            body=(
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<d:multistatus xmlns:d="DAV:"><d:response><d:href>/bad/</d:href>'
                b"<d:propstat><d:prop><d:displayname/></d:prop>"
                b"<d:status>HTTP/1.1 403 Forbidden</d:status></d:propstat>"
                b"</d:response></d:multistatus>"
            ),
        )

    app = web.Application()
    app.router.add_route("MKCALENDAR", "/plain/", handle_plain)
    app.router.add_route("MKCALENDAR", "/bad/", handle_207)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        assert await client.mkcalendar(str(server.make_url("/plain/"))) == 201
        with pytest.raises(aiohttp.ClientResponseError) as exc:
            await client.mkcalendar(
                str(server.make_url("/bad/")), displayname="Rejected"
            )

    assert seen_content_types == [None]
    assert exc.value.status == 207


async def test_client_mkcalendar_validates_arguments() -> None:
    """mkcalendar rejects duplicate properties and invalid supported_components."""
    client = CalDavClient()
    with pytest.raises(ValueError, match="Duplicate MKCALENDAR properties"):
        await client.mkcalendar(
            "http://example.test/cal/",
            displayname="A",
            set_props={PropertyTag(DAV, "displayname"): "B"},
        )
    with pytest.raises(TypeError, match="sequence of strings"):
        await client.mkcalendar(
            "http://example.test/cal/",
            supported_components="VEVENT",
        )
    with pytest.raises(ValueError, match="at least one component"):
        await client.mkcalendar("http://example.test/cal/", supported_components=[])
    with pytest.raises(ValueError, match="Invalid CALDAV:comp name attribute"):
        await client.mkcalendar(
            "http://example.test/cal/", supported_components=[" VEVENT "]
        )


async def test_client_put_if_none_match_star_loopback() -> None:
    """If-None-Match: * allows creating a new event once and fails with 412 on overwrite."""
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:create-only-1\r\nDTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260101T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    app = create_app(MemoryStore(), default_user="user")
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        cal_url = str(server.make_url("/cal/"))
        await client.mkcalendar(cal_url)
        item_url = str(server.make_url("/cal/ev.ics"))
        assert await client.put_resource(item_url, ics, if_none_match="*")
        with pytest.raises(CalDavPreconditionError) as exc:
            await client.put_resource(item_url, ics, if_none_match="*")

    assert exc.value.status == 412


async def test_calendar_multiget_batching_and_empty_short_circuit() -> None:
    """calendar_multiget batches hrefs sequentially, omits Depth, and skips empty requests."""
    requests_seen: list[tuple[list[str], str | None]] = []

    async def handle(request: web.Request) -> web.Response:
        hrefs = parse_calendar_multiget(await request.read()).hrefs
        requests_seen.append((hrefs, request.headers.get("Depth")))
        body = build_report_response(
            ReportMultiStatus(
                responses=[
                    ReportResource(href=h, etag=f"e-{i}", ics_data=f"ICS:{h}")
                    for i, h in enumerate(hrefs)
                ]
            )
        )
        return web.Response(status=207, body=body, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/work/", handle)

    hrefs = [f"/work/e{i}.ics" for i in range(5)]
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/work/"))
        assert await client.calendar_multiget(url, []) == []
        batched = await client.calendar_multiget(url, tuple(hrefs), batch_size=2)
        unbatched = await client.calendar_multiget(url, hrefs, batch_size=None)

    assert requests_seen == [
        (["/work/e0.ics", "/work/e1.ics"], None),
        (["/work/e2.ics", "/work/e3.ics"], None),
        (["/work/e4.ics"], None),
        (hrefs, None),
    ]
    assert [r.href for r in batched] == hrefs
    assert [r.href for r in unbatched] == hrefs


@pytest.mark.parametrize("bad_batch_size", [0, -1, True])
async def test_calendar_multiget_rejects_invalid_batch_size(
    bad_batch_size: Any,
) -> None:
    """calendar_multiget rejects invalid batch_size even when hrefs is empty."""
    client = CalDavClient()
    with pytest.raises(ValueError, match="batch_size"):
        await client.calendar_multiget(
            "http://example.test/work/", [], batch_size=bad_batch_size
        )


async def test_calendar_multiget_rejects_bare_string_hrefs() -> None:
    """calendar_multiget rejects bare str/bytes instead of iterating characters."""
    client = CalDavClient()
    with pytest.raises(TypeError, match="sequence of strings"):
        await client.calendar_multiget("http://example.test/work/", "/work/e1.ics")


async def test_calendar_query_uid_filter_roundtrip() -> None:
    """calendar_query sends the UID prop-filter and returns matching resources."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    ics_a = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:abc\r\nDTSTART:20260101T090000Z\r\n"
        "DTEND:20260101T100000Z\r\nSUMMARY:A\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    ics_b = ics_a.replace("UID:abc", "UID:other").replace("SUMMARY:A", "SUMMARY:B")

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/work/"))
        await client.put_resource(f"{url}a.ics", ics_a)
        await client.put_resource(f"{url}b.ics", ics_b)

        results = await client.calendar_query(url, component="VEVENT", uid="abc")

    assert [r.extracted_uid for r in results] == ["abc"]


async def test_caldav_client_propfind_lock_properties_loopback() -> None:
    """CalDavClient.propfind exposes typed supportedlock and lockdiscovery from CalDavRouter."""
    store = MemoryStore()
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    app = create_app(store, default_user="user")
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:lock-test\r\nDTSTART:20260101T090000Z\r\n"
        "DTEND:20260101T100000Z\r\nSUMMARY:Locked\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/work/lock-test.ics"))
        await client.put_resource(url, ics)

        before = await client.propfind(
            url, depth=0, props=[DavProp.SUPPORTEDLOCK, DavProp.LOCKDISCOVERY]
        )
        assert len(before) == 1
        assert before[0].supportedlock == [
            LockEntry(scope=LockScope.EXCLUSIVE, lock_type=LockType.WRITE),
            LockEntry(scope=LockScope.SHARED, lock_type=LockType.WRITE),
        ]
        assert before[0].lockdiscovery == []

        created = await client.webdav.lock(
            url,
            scope=LockScope.EXCLUSIVE,
            depth=Depth.ZERO,
            timeout="Second-300",
            owner="alice",
        )
        during = await client.propfind(
            url, depth=0, props=[DavProp.SUPPORTEDLOCK, DavProp.LOCKDISCOVERY]
        )
        webdav_during = await client.webdav.propfind(
            url, depth=0, props=[DavProp.SUPPORTEDLOCK, DavProp.LOCKDISCOVERY]
        )
        assert webdav_during[0].lockdiscovery == during[0].lockdiscovery
        assert webdav_during[0].supportedlock == before[0].supportedlock
        assert during[0].lockdiscovery is not None
        assert len(during[0].lockdiscovery) == 1
        active = during[0].lockdiscovery[0]
        assert active.token == created.token
        assert active.scope is LockScope.EXCLUSIVE
        assert active.lock_type is LockType.WRITE
        assert active.depth == "0"
        assert active.lock_root == "/work/lock-test.ics"
        assert active.owner_xml == '<d:owner xmlns:d="DAV:">alice</d:owner>'
        assert active.timeout is not None and active.timeout.startswith("Second-")

        await client.webdav.unlock(url, created.token)
        after = await client.propfind(url, depth=0, props=[DavProp.LOCKDISCOVERY])
        assert after[0].lockdiscovery == []


@pytest.mark.parametrize(
    "bad_body",
    [
        b"",
        b"<d:multistatus",
        b'<e:multistatus xmlns:e="urn:evil"/>',
        b'<!DOCTYPE d><d:multistatus xmlns:d="DAV:"/>',
    ],
    ids=["empty", "malformed", "wrong-root", "doctype"],
)
async def test_client_reports_raise_caldav_error_on_invalid_multistatus_xml(
    bad_body: bytes,
) -> None:
    """RFC 4918 §8.2: CalDavClient raises CalDavError on invalid REPORT 207 XML."""

    async def handle_report(_request: web.Request) -> web.Response:
        return web.Response(status=207, body=bad_body, content_type="application/xml")

    app = web.Application()
    app.router.add_route("REPORT", "/cal/", handle_report)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/cal/"))
        with pytest.raises(CalDavError, match="Invalid Multi-Status response XML"):
            await client.calendar_query(url)
        with pytest.raises(CalDavError, match="Invalid Multi-Status response XML"):
            await client.calendar_multiget(url, ["/cal/a.ics"])


@pytest.mark.parametrize(
    ("scheme", "host", "port", "expected"),
    [
        ("https", "example.com", None, "https://example.com"),
        ("https", "example.com", 443, "https://example.com"),
        ("http", "example.com", 80, "http://example.com"),
        ("https", "example.com", 8443, "https://example.com:8443"),
        ("http", "::1", 8080, "http://[::1]:8080"),
        ("https", "[::1]", 443, "https://[::1]"),
    ],
)
def test_format_origin(scheme: str, host: str, port: int | None, expected: str) -> None:
    """format_origin omits default HTTP/HTTPS ports and brackets IPv6 hosts once."""
    assert format_origin(scheme, host, port) == expected


async def test_client_queries_accept_aware_datetime_and_reject_naive() -> None:
    """calendar_query and free_busy_query convert aware datetimes to UTC and reject naive ones."""
    captured: list[tuple[str, bytes]] = []

    async def handle_report(request: web.Request) -> web.Response:
        captured.append((request.headers.get("Depth", ""), await request.read()))
        if b"free-busy-query" in captured[-1][1]:
            return web.Response(
                status=200,
                text="BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n",
                content_type="text/calendar",
            )
        return web.Response(
            status=207,
            body=b'<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"/>',
            content_type="application/xml",
        )

    app = web.Application()
    app.router.add_route("REPORT", "/cal/", handle_report)

    tz_plus2 = timezone(timedelta(hours=2))
    start = datetime(2026, 7, 1, 12, 0, tzinfo=tz_plus2)
    end = datetime(2026, 7, 1, 14, 0, tzinfo=tz_plus2)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/cal/"))
        await client.calendar_query(url, time_start=start, time_end=end)
        await client.free_busy_query(
            url, time_start=start, time_end=end, depth=Depth.ZERO
        )
        assert b'start="20260701T100000Z"' in captured[0][1]
        assert b'end="20260701T120000Z"' in captured[0][1]
        assert captured[1][0] == "0"
        assert b'start="20260701T100000Z"' in captured[1][1]

        naive = start.replace(tzinfo=None)
        with pytest.raises(ValueError, match="timezone-aware"):
            await client.calendar_query(url, time_start=naive)
        with pytest.raises(ValueError, match="timezone-aware"):
            await client.free_busy_query(url, time_start=naive, time_end=end)


async def test_propfind_accepts_depth_enum_and_tuple_props() -> None:
    """CalDavClient.propfind and WebDavClient.propfind accept Depth enums and Sequence[str]."""
    seen_depths: list[str] = []

    async def handle_propfind(request: web.Request) -> web.Response:
        seen_depths.append(request.headers.get("Depth", ""))
        return web.Response(
            status=207,
            body=b'<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"/>',
            content_type="application/xml",
        )

    app = web.Application()
    app.router.add_route("PROPFIND", "/cal/", handle_propfind)

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        url = str(server.make_url("/cal/"))
        await client.propfind(url, depth=Depth.ZERO, props=(DavProp.DISPLAYNAME,))
        await client.webdav.propfind(
            url, depth=Depth.INFINITY, props=(DavProp.GETETAG,)
        )
        assert seen_depths == ["0", "infinity"]


async def test_caldav_client_add_member_loopback_with_base_path() -> None:
    """CalDavClient.add_member creates a .ics member via POST and parses DAV:add-member."""
    router = CalDavRouter(MemoryStore(), default_user="user", base_path="/dav")
    root_app = web.Application()
    root_app.add_subapp("/dav", router.create_app())
    ics = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//Test//Test//EN\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:post-client-1@example.com\r\n"
        "DTSTAMP:20260701T100000Z\r\n"
        "DTSTART:20260701T100000Z\r\n"
        "DTEND:20260701T110000Z\r\n"
        "SUMMARY:Posted Event\r\n"
        "END:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )

    async with (
        TestServer(root_app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        coll_url = str(server.make_url("/dav/work/"))
        assert await client.mkcalendar(coll_url) == 201

        items = await client.propfind(
            coll_url, depth=Depth.ZERO, props=[DavProp.ADD_MEMBER]
        )
        assert items[0].add_member == "/dav/work/"

        created = await client.add_member(coll_url, ics)
        assert created.location.startswith(coll_url)
        assert created.location.endswith(".ics")
        assert created.etag

        fetched_ics, fetched_etag = await client.get_resource(created.location)
        assert fetched_ics == ics
        assert fetched_etag == created.etag

        with pytest.raises(CalDavPreconditionError):
            await client.add_member(coll_url, ics)


async def test_client_rfc7809_headers_reports_and_validation() -> None:
    """CalDavClient RFC 7809 helpers cover OPTIONS false, T/F/None headers, add_member stripping, and errors."""
    # 1. Server without calendar-no-timezone -> supports_timezones_by_reference returns False.
    no_tzref_app = web.Application()

    async def _options_no_tzref(_request: web.Request) -> web.Response:
        return web.Response(status=200, headers={"DAV": "1, calendar-access"})

    no_tzref_app.router.add_route("OPTIONS", "/{tail:.*}", _options_no_tzref)
    async with (
        TestServer(no_tzref_app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        assert (
            await client.supports_timezones_by_reference(str(server.make_url("/")))
            is False
        )

    # 2. Live CalDavRouter: get_resource(T/None), calendar_query/multiget(F), add_member strip, error paths.
    store = MemoryStore()
    seen_headers: list[tuple[str, str | None]] = []

    @web.middleware
    async def _record(request: web.Request, handler: Handler) -> web.StreamResponse:
        seen_headers.append((request.method, request.headers.get("CalDAV-Timezones")))
        return await handler(request)

    app = create_app(store, default_user="alice")
    app.middlewares.append(_record)
    ny_ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VTIMEZONE\r\nTZID:America/New_York\r\n"
        "BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\n"
        "TZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\n"
        "END:VTIMEZONE\r\n"
        "BEGIN:VEVENT\r\nUID:client-unit-7809\r\nDTSTAMP:20260715T000000Z\r\n"
        "DTSTART;TZID=America/New_York:20260715T100000\r\n"
        "DTEND;TZID=America/New_York:20260715T110000\r\n"
        "SUMMARY:NY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(session=test_client.session) as client,
    ):
        cal_url = str(server.make_url("/work/"))
        assert await client.mkcalendar(cal_url, timezone_id="America/New_York") == 201

        # mkcalendar validation guards
        with pytest.raises(
            ValueError, match="Cannot specify both timezone and timezone_id"
        ):
            await client.mkcalendar(
                cal_url, timezone="BEGIN:VCALENDAR", timezone_id="UTC"
            )
        with pytest.raises(
            ValueError, match="Cannot specify both timezone and timezone_id"
        ):
            await client.mkcalendar(
                cal_url,
                timezone_id="UTC",
                set_props={PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE): "x"},
            )
        with pytest.raises(ValueError, match="Duplicate MKCALENDAR"):
            await client.mkcalendar(
                cal_url,
                timezone_id="UTC",
                set_props={PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE_ID): "UTC"},
            )
        with pytest.raises(ValueError, match="timezone_id"):
            await client.mkcalendar(cal_url, timezone_id=" ")

        # add_member with strip_standard_timezones=True strips America/New_York VTIMEZONE
        created = await client.add_member(
            cal_url, ny_ics, strip_standard_timezones=True
        )
        get_t, _ = await client.get_resource(created.location, include_timezones=True)
        assert "BEGIN:VTIMEZONE" in get_t
        assert ("GET", "T") in seen_headers

        get_none, _ = await client.get_resource(created.location)
        assert "BEGIN:VTIMEZONE" in get_none
        assert ("GET", None) in seen_headers

        q_f = await client.calendar_query(cal_url, include_timezones=False)
        assert len(q_f) == 1 and q_f[0].ics_data is not None
        assert "BEGIN:VTIMEZONE" not in q_f[0].ics_data
        assert ("REPORT", "F") in seen_headers

        mg_f = await client.calendar_multiget(
            cal_url, [q_f[0].href], include_timezones=False
        )
        assert len(mg_f) == 1 and mg_f[0].ics_data is not None
        assert "BEGIN:VTIMEZONE" not in mg_f[0].ics_data

        with pytest.raises(CalDavInvalidDataError) as exc_info:
            await client.calendar_query(cal_url, timezone_id="Not/A_Zone")
        assert (
            PropertyTag(CALDAV, CalDavErrorTag.VALID_TIMEZONE)
            in exc_info.value.conditions
        )


async def test_caldav_client_acl_round_trip() -> None:
    """CalDavClient reads CalDAV ACL properties and shares a calendar read-only."""
    store = MemoryStore()
    await store.create_collection("/shared", kind=CollectionKind.CALENDAR)
    alice = PrincipalInfo(
        user_id="alice",
        principal_path="/principals/alice/",
        display_name="Alice",
        calendar_home_path="/",
    )
    bob = PrincipalInfo(
        user_id="bob",
        principal_path="/principals/bob/",
        display_name="Bob",
        calendar_home_path="/",
    )
    app = create_app(
        store,
        principal_store=MemoryPrincipalStore([alice, bob]),
        auth=HttpAuthConfig(
            basic_verifier=dict_basic_verifier({"alice": "pw", "bob": "pw"}),
            require_tls_for_basic=False,
        ),
        owner_href="/principals/alice/",
    )

    async with (
        TestServer(app) as server,
        TestClient(server) as test_client,
        CalDavClient(
            session=test_client.session,
            auth=BasicAuth("alice", "pw", require_tls=False),
        ) as alice_client,
        CalDavClient(
            session=test_client.session,
            auth=BasicAuth("bob", "pw", require_tls=False),
        ) as bob_client,
    ):
        cal_url = str(server.make_url("/shared/"))
        assert await alice_client.get_owner(cal_url) == "/principals/alice/"

        supported = await alice_client.get_supported_privilege_set(cal_url)
        read_free_busy = PropertyTag(CALDAV, CalDavPrivilege.READ_FREE_BUSY)
        assert read_free_busy in flatten_non_abstract_privileges(tuple(supported))
        alice_privs = await alice_client.get_current_user_privilege_set(cal_url)
        assert read_free_busy in alice_privs
        assert PropertyTag(DAV, DavPrivilege.WRITE_CONTENT) in alice_privs

        desired = [
            AccessControlEntry(
                principal_href="/principals/alice/",
                grant=(PropertyTag(DAV, DavPrivilege.ALL),),
            ),
            AccessControlEntry(
                principal_href="/principals/bob/",
                grant=(
                    PropertyTag(DAV, DavPrivilege.READ),
                    read_free_busy,
                    PropertyTag(DAV, DavPrivilege.READ_CURRENT_USER_PRIVILEGE_SET),
                ),
            ),
        ]
        assert await alice_client.set_acl(cal_url, desired) == 200
        assert await alice_client.get_acl(cal_url) == desired

        bob_privs = await bob_client.get_current_user_privilege_set(cal_url)
        assert PropertyTag(DAV, DavPrivilege.READ) in bob_privs
        assert read_free_busy in bob_privs
        assert PropertyTag(DAV, DavPrivilege.WRITE) not in bob_privs

        items = await alice_client.propfind(
            cal_url,
            depth=0,
            props=[
                DavProp.OWNER,
                DavProp.CURRENT_USER_PRIVILEGE_SET,
                DavProp.SUPPORTED_PRIVILEGE_SET,
                DavProp.ACL,
            ],
        )
        assert len(items) == 1
        assert items[0].owner == "/principals/alice/"
        assert items[0].acl == desired
        assert items[0].current_user_privilege_set == alice_privs
        assert items[0].supported_privilege_set == supported
